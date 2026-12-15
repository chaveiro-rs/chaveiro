// SPDX-License-Identifier: GPL-3.0-or-later

//! Finding the FIDO devices among the HID devices of a Linux system, without udev.
//!
//! The kernel lists each hidraw node under `/sys/class/hidraw/hidrawN`, with the device's
//! HID report descriptor at `device/report_descriptor`. A FIDO device's descriptor begins
//! with the usage page `0xF1D0` and the usage `0x01` (CTAPHID), which is how libfido2 and
//! udev's `fido_id` pick them out. The node itself is `/dev/hidrawN`.
//!
//! Both roots are parameters, so the tests build a tree of files in a temporary directory.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// The usage page of FIDO devices.
pub const FIDO_USAGE_PAGE: u32 = 0xf1d0;
/// The usage of the CTAPHID collection.
pub const FIDO_USAGE_CTAPHID: u32 = 0x01;

/// The longest report descriptor the kernel accepts (`HID_MAX_DESCRIPTOR_SIZE`). A longer
/// file is not one.
const MAX_DESCRIPTOR: u64 = 4096;
/// How many hidraw entries have their descriptor read, lowest number first. A machine has a
/// handful, numbered from 0 up (a number can pass 64 on a machine whose devices came and
/// went); a flood of fake ones must not make each signature read thousands of files. The
/// limit applies to entries read, not to FIDO devices found, so keyboards and mice with
/// lower numbers do not hide a key.
const MAX_ENTRIES_READ: usize = 256;
/// How many FIDO devices are returned, so that a flood of fake keys does not make each
/// signature ask thousands of devices.
const MAX_DEVICES: usize = 16;

/// The first usage page and the first usage a HID report descriptor names, which is where a
/// FIDO device puts `0xF1D0` and `0x01`. `None` when the descriptor names no usage page
/// or no usage before it ends or breaks off.
///
/// The descriptor is a sequence of items: a prefix byte of tag (4 bits), type (2 bits: 0 main,
/// 1 global, 2 local) and size (2 bits: 0, 1, 2, or 4 bytes), then that many bytes,
/// little-endian. A long item (prefix `0xFE`) carries its own size and is skipped.
#[must_use]
pub fn first_usage(descriptor: &[u8]) -> Option<(u32, u32)> {
    let mut page = None;
    let mut usage = None;
    let mut rest = descriptor;
    while let Some((&prefix, after)) = rest.split_first() {
        if prefix == 0xfe {
            // A long item: the size byte, the tag byte, then the data.
            let (&size, after) = after.split_first()?;
            rest = after.get(1 + usize::from(size)..)?;
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            other => usize::from(other),
        };
        let (data, after) = after.split_at_checked(size)?;
        let value = data.iter().rev().fold(0u32, |sum, byte| sum << 8 | u32::from(*byte));
        match (prefix >> 2 & 0x03, prefix >> 4) {
            (1, 0) if page.is_none() => page = Some(value),
            (2, 0) if usage.is_none() => usage = Some(value),
            _ => {}
        }
        if let (Some(page), Some(usage)) = (page, usage) {
            return Some((page, usage));
        }
        rest = after;
    }
    None
}

/// Whether `descriptor` is a FIDO device's.
#[must_use]
pub fn is_fido_descriptor(descriptor: &[u8]) -> bool {
    first_usage(descriptor) == Some((FIDO_USAGE_PAGE, FIDO_USAGE_CTAPHID))
}

/// Where the FIDO devices of a system come from: the nodes the opener can open.
pub trait HidDiscovery: Send + Sync {
    /// The nodes of the FIDO devices that are plugged in, in the order they are asked. At
    /// most a bounded number are listed, from a bounded number read; none when the system
    /// has no such device or cannot list them.
    fn devices(&self) -> Vec<PathBuf>;

    /// What a user whose request was refused access to a device has to do, as the end of the
    /// message that says so.
    fn permission_advice(&self) -> String;
}

impl HidDiscovery for Discovery {
    fn devices(&self) -> Vec<PathBuf> {
        Self::devices(self)
    }

    fn permission_advice(&self) -> String {
        "Give your user access to the security key with a udev rule (a `uaccess` tag for \
         hidraw devices of FIDO keys), then unplug the key and plug it in again; see \
         \"Security keys on Linux\" in docs/security.md"
            .to_owned()
    }
}

/// Where the hidraw devices of a system are listed, and where their nodes are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    sysfs_hidraw: PathBuf,
    device_nodes: PathBuf,
}

impl Discovery {
    /// The real system: `/sys/class/hidraw` and `/dev`.
    #[must_use]
    pub fn system() -> Self {
        Self::new(Path::new("/sys/class/hidraw"), Path::new("/dev"))
    }

    /// A system whose hidraw entries are under `sysfs_hidraw` (each `hidrawN/device/
    /// report_descriptor`) and whose nodes are under `device_nodes`.
    #[must_use]
    pub fn new(sysfs_hidraw: &Path, device_nodes: &Path) -> Self {
        Self { sysfs_hidraw: sysfs_hidraw.to_owned(), device_nodes: device_nodes.to_owned() }
    }

    /// The nodes of the FIDO devices, in the order of their numbers (`hidraw2` before
    /// `hidraw10`). An entry whose descriptor cannot be read, or is not a FIDO device's, is
    /// not listed; neither is anything when the system has no hidraw at all. At most 256
    /// descriptors are read and 16 devices listed.
    #[must_use]
    pub fn devices(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(&self.sysfs_hidraw) else {
            return Vec::new();
        };
        let mut numbered: Vec<(u64, String)> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let number = name.strip_prefix("hidraw")?.parse::<u64>().ok()?;
                Some((number, name))
            })
            .collect();
        numbered.sort();
        numbered
            .into_iter()
            .take(MAX_ENTRIES_READ)
            .filter(|(_, name)| {
                read_descriptor(&self.sysfs_hidraw.join(name).join("device/report_descriptor"))
                    .is_some_and(|descriptor| is_fido_descriptor(&descriptor))
            })
            .map(|(_, name)| self.device_nodes.join(name))
            .take(MAX_DEVICES)
            .collect()
    }
}

/// The report descriptor at `path`, or `None` when it cannot be read or is longer than the
/// kernel allows.
fn read_descriptor(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path).ok()?.take(MAX_DESCRIPTOR + 1).read_to_end(&mut bytes).ok()?;
    (u64::try_from(bytes.len()).ok()? <= MAX_DESCRIPTOR).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::super::scripted::{FIDO_DESCRIPTOR, FakeSysfs};
    use super::*;

    /// A boot keyboard's descriptor start: generic desktop page, keyboard usage.
    const KEYBOARD_DESCRIPTOR: &[u8] =
        &[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0xc0];

    #[test]
    fn a_fido_descriptor_names_page_f1d0_and_usage_1() {
        assert_eq!(first_usage(FIDO_DESCRIPTOR), Some((0xf1d0, 0x01)));
        assert!(is_fido_descriptor(FIDO_DESCRIPTOR));
        assert_eq!(first_usage(KEYBOARD_DESCRIPTOR), Some((0x01, 0x06)));
        assert!(!is_fido_descriptor(KEYBOARD_DESCRIPTOR));
    }

    #[test]
    fn a_page_alone_or_a_usage_alone_is_not_enough() {
        assert_eq!(first_usage(&[0x06, 0xd0, 0xf1]), None);
        assert_eq!(first_usage(&[0x09, 0x01]), None);
        assert_eq!(first_usage(&[]), None);
        assert!(!is_fido_descriptor(&[0x06, 0xd0, 0xf1, 0x09, 0x02]));
        assert!(!is_fido_descriptor(&[0x06, 0xd1, 0xf1, 0x09, 0x01]));
    }

    #[test]
    fn items_of_every_size_and_long_items_are_stepped_over_to_the_usage() {
        // A one-byte usage page of 0xff then a long item of three data bytes, then a
        // four-byte usage: 0x000100f1d0 would not fit a page, so use page 0x01.
        let descriptor = [
            0x05, 0xff, // usage page, 1 byte
            0xfe, 0x03, 0x10, 0xaa, 0xbb, 0xcc, // a long item
            0x0b, 0x06, 0x00, 0x01, 0x00, // usage, 4 bytes
        ];
        assert_eq!(first_usage(&descriptor), Some((0xff, 0x0001_0006)));
        // A main item (input, 0x81 0x02) before the usage is stepped over as well.
        assert_eq!(first_usage(&[0x81, 0x02, 0x05, 0x01, 0x09, 0x02]), Some((1, 2)));
        // The first page and the first usage are the ones that count.
        assert_eq!(
            first_usage(&[0x06, 0xd0, 0xf1, 0x09, 0x01, 0x06, 0x00, 0xff, 0x09, 0x05]),
            Some((0xf1d0, 1))
        );
    }

    #[test]
    fn a_descriptor_cut_in_an_item_gives_nothing_and_does_not_panic() {
        // Every prefix of a valid descriptor, and of one with a long item, is read without
        // a panic, and only the ones that hold both the page and the usage name them.
        for cut in 0..FIDO_DESCRIPTOR.len() {
            let found = first_usage(&FIDO_DESCRIPTOR[..cut]);
            assert_eq!(found.is_some(), cut >= 5, "(cut at {cut}): received {found:?}");
        }
        assert_eq!(first_usage(&[0xfe]), None);
        assert_eq!(first_usage(&[0xfe, 0xff, 0x00]), None);
        assert_eq!(first_usage(&[0x0b, 0x01]), None);
    }

    #[test]
    fn only_fido_devices_are_listed_as_their_nodes() {
        let system = FakeSysfs::new("only-fido");
        system.add("hidraw0", KEYBOARD_DESCRIPTOR);
        system.add("hidraw1", FIDO_DESCRIPTOR);
        system.add("hidraw2", &[]);
        system.add("hidraw3", FIDO_DESCRIPTOR);

        let devices = system.discovery().devices();

        assert_eq!(devices, [system.node("hidraw1"), system.node("hidraw3")]);
    }

    #[test]
    fn nodes_come_in_numeric_order_not_text_order() {
        let system = FakeSysfs::new("numeric");
        for name in ["hidraw10", "hidraw2", "hidraw1", "hidraw100", "hidraw9"] {
            system.add(name, FIDO_DESCRIPTOR);
        }

        let devices = system.discovery().devices();

        let names: Vec<String> = devices
            .iter()
            .map(|node| node.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["hidraw1", "hidraw2", "hidraw9", "hidraw10", "hidraw100"]);
    }

    #[test]
    fn entries_that_are_not_hidraw_nodes_or_have_no_descriptor_are_skipped() {
        let system = FakeSysfs::new("odd-entries");
        system.add("hidraw4", FIDO_DESCRIPTOR);
        system.add("hidrawX", FIDO_DESCRIPTOR);
        system.add("other5", FIDO_DESCRIPTOR);
        system.add("hidraw-1", FIDO_DESCRIPTOR);
        // An entry with no device directory at all.
        fs::create_dir_all(system.root.join("sys/hidraw6")).unwrap();
        // An entry whose descriptor is a directory.
        fs::create_dir_all(system.root.join("sys/hidraw7/device/report_descriptor")).unwrap();

        assert_eq!(system.discovery().devices(), [system.node("hidraw4")]);
    }

    #[test]
    fn a_descriptor_longer_than_the_kernel_allows_is_not_a_device() {
        let system = FakeSysfs::new("long-descriptor");
        let mut long = FIDO_DESCRIPTOR.to_vec();
        long.resize(4097, 0);
        system.add("hidraw1", &long);
        let mut exact = FIDO_DESCRIPTOR.to_vec();
        exact.resize(4096, 0);
        system.add("hidraw2", &exact);

        assert_eq!(system.discovery().devices(), [system.node("hidraw2")]);
    }

    #[test]
    fn a_system_without_hidraw_has_no_devices() {
        let system = FakeSysfs::new("no-sysfs");
        let missing = Discovery::new(&system.root.join("no-such-class"), &system.root.join("dev"));
        assert!(missing.devices().is_empty());
        assert!(system.discovery().devices().is_empty());
    }

    #[test]
    fn a_flood_of_keys_is_cut_at_the_limit_of_devices() {
        let system = FakeSysfs::new("flood");
        for number in 0..(MAX_DEVICES + 20) {
            system.add(&format!("hidraw{number}"), FIDO_DESCRIPTOR);
        }

        let devices = system.discovery().devices();

        assert_eq!(devices.len(), MAX_DEVICES);
        // The lowest numbers are the ones kept.
        assert_eq!(devices.last(), Some(&system.node(&format!("hidraw{}", MAX_DEVICES - 1))));
    }

    #[test]
    fn a_key_behind_more_than_64_other_nodes_is_found() {
        let system = FakeSysfs::new("behind-many");
        for number in (0..100).filter(|number| *number != 64) {
            system.add(&format!("hidraw{number}"), KEYBOARD_DESCRIPTOR);
        }
        system.add("hidraw64", FIDO_DESCRIPTOR);
        system.add("hidraw100", FIDO_DESCRIPTOR);

        assert_eq!(
            system.discovery().devices(),
            [system.node("hidraw64"), system.node("hidraw100")]
        );
    }

    #[test]
    fn a_flood_of_entries_is_read_only_up_to_the_limit() {
        let system = FakeSysfs::new("flood-read");
        for number in 0..MAX_ENTRIES_READ {
            system.add(&format!("hidraw{number}"), KEYBOARD_DESCRIPTOR);
        }
        // Past the entries that are read, a key is not looked for.
        system.add(&format!("hidraw{MAX_ENTRIES_READ}"), FIDO_DESCRIPTOR);
        system.add("hidrawX", FIDO_DESCRIPTOR);

        assert!(system.discovery().devices().is_empty());
    }

    #[test]
    fn the_hidraw_discovery_serves_the_same_devices_through_the_trait_and_advises_a_udev_rule() {
        let system = FakeSysfs::new("through-trait");
        system.add("hidraw3", FIDO_DESCRIPTOR);
        system.add("hidraw1", KEYBOARD_DESCRIPTOR);
        let discovery: Box<dyn HidDiscovery> = Box::new(system.discovery());

        assert_eq!(discovery.devices(), [system.node("hidraw3")]);
        let advice = discovery.permission_advice();
        assert!(
            advice.contains("udev rule")
                && advice.contains("uaccess")
                && advice.contains("Security keys on Linux"),
            "(advice): expected the udev rule and the docs section | received: {advice}"
        );
    }

    #[test]
    fn the_system_discovery_looks_where_linux_lists_hidraw() {
        assert_eq!(
            Discovery::system(),
            Discovery::new(Path::new("/sys/class/hidraw"), Path::new("/dev"))
        );
    }
}
