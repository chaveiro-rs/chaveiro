// SPDX-License-Identifier: GPL-3.0-or-later

//! A FIDO security key on macOS, through IOKit's `IOHIDManager`, read and written one
//! 64-byte report at a time.
//!
//! macOS has no hidraw nodes. A program reaches a HID device through an `IOHIDManager`,
//! which matches devices by usage page and usage (a FIDO device is page `0xF1D0`, usage
//! `0x01`), and which hands input reports to a callback on a run loop. Nothing here knows
//! CTAP: `IoHidDevice` is the transport the SSH side's CTAPHID framing runs over, as
//! `hidraw` is on Linux.
//!
//! One dedicated thread owns the manager and its `CFRunLoop`; everything that sets up or
//! takes down an IOKit object runs there, as a job posted to a [`mailbox`]. Its callbacks
//! push input reports into a bounded [`report_queue`], which the blocking `read_report`
//! waits on with a timeout. A device that is unplugged closes its queue, and the read that
//! waits on it ends with an error that says so. A callback finds its queue by a number in
//! the [`callback_routes`] of that thread, which outlives no attachment: the [`links`] of the
//! thread hold those, and callers hold only the queue.
//!
//! A write is the one blocking call, and runs on a second thread of its own, so a key that
//! never answers cannot stop the run loop from delivering input reports and running jobs.
//!
//! The IOKit calls are the system's and only run on macOS. What does not need IOKit is here
//! for every system, so that it is tested everywhere: the queue, the mailbox, the links, the routes, the
//! choice of devices from what the manager lists, the mapping of `IOReturn` codes to errors,
//! and the name a device's node is given for the code above.

use std::io;
use std::path::{Path, PathBuf};

pub mod callback_routes;
pub mod links;
pub mod mailbox;
pub mod report_queue;
#[cfg(target_os = "macos")]
mod system;
pub mod write_job;

#[cfg(target_os = "macos")]
pub use system::{IoHidDevice, IoHidManager};

/// The size of a FIDO HID report, which CTAPHID fixes at 64 bytes.
pub const REPORT_SIZE: usize = 64;

/// A FIDO HID report.
pub type Report = [u8; REPORT_SIZE];

/// The usage page of FIDO devices.
pub const FIDO_USAGE_PAGE: u32 = 0xf1d0;
/// The usage of the CTAPHID collection.
pub const FIDO_USAGE_CTAPHID: u32 = 0x01;

/// How many devices of the manager's list are looked at, so that a flood of fake devices
/// does not make each signature read thousands of properties.
pub const MAX_ENTRIES_EXAMINED: usize = 256;
/// How many FIDO devices are returned, so that a flood of fake keys does not make each
/// signature ask thousands of devices.
pub const MAX_DEVICES: usize = 16;

/// The registry entry ID of a device: what IOKit numbers it by for as long as it is
/// plugged in, and the one thing both the listing and the opening agree on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub u64);

/// What a device's node is called: the SSH side finds devices by node, as it does on Linux.
const NODE_PREFIX: &str = "iohid-";
/// The hexadecimal digits of an ID in a node's name.
const NODE_DIGITS: usize = 16;

impl DeviceId {
    /// The node name of this device, `iohid-` and 16 hexadecimal digits. It is not a file.
    #[must_use]
    pub fn node(self) -> PathBuf {
        PathBuf::from(format!("{NODE_PREFIX}{:0width$x}", self.0, width = NODE_DIGITS))
    }

    /// The device a node name from [`Self::node`] stands for, or `None` for any other path.
    #[must_use]
    pub fn from_node(node: &Path) -> Option<Self> {
        let digits = node.to_str()?.strip_prefix(NODE_PREFIX)?;
        // `from_str_radix` also takes a leading sign, which no node name has.
        let all_hex = digits.len() == NODE_DIGITS && digits.bytes().all(|b| b.is_ascii_hexdigit());
        if !all_hex {
            return None;
        }
        u64::from_str_radix(digits, 16).ok().map(Self)
    }
}

/// What the manager says about one device, which is all the choice of devices needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// The device's registry entry ID.
    pub id: DeviceId,
    /// Its primary usage page, when it has one.
    pub usage_page: Option<u32>,
    /// Its primary usage, when it has one.
    pub usage: Option<u32>,
}

/// The FIDO devices among `candidates`, lowest ID first, without a repeat. The manager
/// matches on usage already, and this checks again what it says: a device whose primary
/// usage is not page `0xF1D0`, usage `0x01` is left out. At most [`MAX_ENTRIES_EXAMINED`]
/// candidates are taken from the iterator, whatever they are, and at most [`MAX_DEVICES`]
/// devices are returned, so a keyboard among many fake keys does not hide one, and a flood
/// of them is neither read nor asked in full.
#[must_use]
pub fn select_fido_devices(candidates: impl IntoIterator<Item = Candidate>) -> Vec<DeviceId> {
    let mut found: Vec<DeviceId> = candidates
        .into_iter()
        .take(MAX_ENTRIES_EXAMINED)
        .filter(|candidate| {
            candidate.usage_page == Some(FIDO_USAGE_PAGE)
                && candidate.usage == Some(FIDO_USAGE_CTAPHID)
        })
        .map(|candidate| candidate.id)
        .collect();
    found.sort();
    found.dedup();
    found.truncate(MAX_DEVICES);
    found
}

/// What an `IOReturn` code is, as far as this module treats it differently.
const IO_RETURN_NAMES: &[(u32, &str, io::ErrorKind)] = &[
    (0xe000_02c0, "no device", io::ErrorKind::NotConnected),
    (0xe000_02c1, "not privileged", io::ErrorKind::PermissionDenied),
    (0xe000_02c5, "exclusive access: another program has the device", io::ErrorKind::ResourceBusy),
    (0xe000_02cd, "not open", io::ErrorKind::NotConnected),
    (0xe000_02d5, "busy", io::ErrorKind::ResourceBusy),
    (0xe000_02d6, "timeout", io::ErrorKind::TimedOut),
    (0xe000_02d8, "not ready", io::ErrorKind::NotConnected),
    (0xe000_02d9, "not attached", io::ErrorKind::NotConnected),
    (
        0xe000_02e2,
        "not permitted: allow the program under System Settings, Privacy & Security, Input Monitoring",
        io::ErrorKind::PermissionDenied,
    ),
    (0xe000_02eb, "aborted", io::ErrorKind::Interrupted),
    (0xe000_02ed, "not responding", io::ErrorKind::TimedOut),
];

/// The error for the failed IOKit call `call`, which returned `code`. A device that went
/// away is [`io::ErrorKind::NotConnected`], which the SSH side reads as an unplugged key;
/// a refusal of access is [`io::ErrorKind::PermissionDenied`].
#[must_use]
pub fn io_return_error(call: &str, code: i32) -> io::Error {
    let bits = code.cast_unsigned();
    match IO_RETURN_NAMES.iter().find(|(known, _, _)| *known == bits) {
        Some((_, name, kind)) => io::Error::new(
            *kind,
            format!("({call}): expected success | received: {name} ({bits:#010x})"),
        ),
        None => io::Error::other(format!(
            "({call}): expected success | received: IOReturn {bits:#010x}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fido(id: u64) -> Candidate {
        Candidate {
            id: DeviceId(id),
            usage_page: Some(FIDO_USAGE_PAGE),
            usage: Some(FIDO_USAGE_CTAPHID),
        }
    }

    #[test]
    fn a_node_name_gives_back_the_device_it_was_made_from() {
        for id in [0, 1, 0x1_0000_0abc, u64::MAX] {
            let node = DeviceId(id).node();
            assert_eq!(DeviceId::from_node(&node), Some(DeviceId(id)), "(node): {node:?}");
        }
        assert_eq!(DeviceId(0xab).node(), Path::new("iohid-00000000000000ab"));
    }

    #[test]
    fn a_path_that_is_not_a_node_name_is_no_device() {
        for text in [
            "",
            "iohid-",
            "iohid-1",
            "iohid-00000000000000ab0",
            "iohid-+00000000000000a",
            "iohid-0000000000000-ab",
            "iohid-000000000000000g",
            "/dev/hidraw0",
            "IOHID-00000000000000ab",
        ] {
            assert_eq!(
                DeviceId::from_node(Path::new(text)),
                None,
                "(node {text:?}): expected no device"
            );
        }
    }

    #[test]
    fn only_page_f1d0_usage_1_is_a_fido_device_and_the_lowest_id_comes_first() {
        let keyboard = Candidate { id: DeviceId(1), usage_page: Some(0x01), usage: Some(0x06) };
        let wrong_usage = Candidate { usage: Some(0x02), ..fido(2) };
        let no_usage = Candidate { usage: None, ..fido(3) };
        let no_page = Candidate { usage_page: None, ..fido(4) };

        let found =
            select_fido_devices([fido(9), keyboard, wrong_usage, no_usage, no_page, fido(5)]);

        assert_eq!(found, [DeviceId(5), DeviceId(9)]);
    }

    #[test]
    fn a_device_listed_twice_is_returned_once() {
        assert_eq!(select_fido_devices([fido(7), fido(7), fido(3)]), [DeviceId(3), DeviceId(7)]);
    }

    #[test]
    fn nothing_listed_gives_no_device() {
        assert!(select_fido_devices([]).is_empty());
    }

    #[test]
    fn at_most_16_devices_are_returned() {
        let found = select_fido_devices((1..=100).map(fido));

        assert_eq!(found.len(), MAX_DEVICES);
        assert_eq!(found.first(), Some(&DeviceId(1)));
    }

    #[test]
    fn at_most_256_candidates_are_taken_from_the_list() {
        let mut taken = 0usize;
        let candidates = (1..=10_000u64).map(|id| {
            taken += 1;
            fido(id)
        });

        let _ = select_fido_devices(candidates);

        assert_eq!(taken, MAX_ENTRIES_EXAMINED, "(candidates taken): expected 256");
    }

    #[test]
    fn a_key_after_many_other_devices_within_the_limit_is_still_found() {
        let keyboard = |id| Candidate { id: DeviceId(id), usage_page: Some(1), usage: Some(6) };
        let mut list: Vec<Candidate> = (1..=200).map(keyboard).collect();
        list.push(fido(500));

        assert_eq!(select_fido_devices(list), [DeviceId(500)]);
    }

    #[test]
    fn an_io_return_for_a_missing_device_says_not_connected_and_names_the_call() {
        let error = io_return_error("IOHIDDeviceSetReport", 0xe000_02c0_u32.cast_signed());

        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        let text = error.to_string();
        assert!(
            text.contains("(IOHIDDeviceSetReport)")
                && text.contains("no device")
                && text.contains("0xe00002c0"),
            "(error text): expected the call, the name and the code | received: {text}"
        );
    }

    #[test]
    fn an_io_return_refusing_access_says_permission_denied_with_the_way_out() {
        let error = io_return_error("IOHIDManagerOpen", 0xe000_02e2_u32.cast_signed());

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("Input Monitoring"), "received: {error}");
    }

    #[test]
    fn io_returns_of_a_timeout_and_a_busy_device_have_their_kinds() {
        assert_eq!(
            io_return_error("call", 0xe000_02d6_u32.cast_signed()).kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            io_return_error("call", 0xe000_02c5_u32.cast_signed()).kind(),
            io::ErrorKind::ResourceBusy
        );
    }

    #[test]
    fn an_io_return_this_module_does_not_know_keeps_its_code() {
        let error = io_return_error("IOHIDManagerOpen", 0xe000_0123_u32.cast_signed());

        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(error.to_string().contains("0xe0000123"), "received: {error}");
    }
}
