// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux: dm-crypt under a directory and under the swap areas, from `/sys` and
//! `/proc/swaps`, and Yama from `/proc/sys/kernel/yama/ptrace_scope`. All of them are
//! readable by any user.

use chaveiro_core::explanation::Explanation;
use std::io;
use std::path::{Path, PathBuf};

use super::{MachineSetting, SettingReading, SettingState};

/// The files of `/proc` and `/sys` the readings need.
pub trait SystemFiles {
    /// The text of `path`.
    ///
    /// # Errors
    /// The file cannot be read.
    fn read_text(&self, path: &Path) -> io::Result<String>;
    /// The names in directory `path`.
    ///
    /// # Errors
    /// The directory cannot be read.
    fn entry_names(&self, path: &Path) -> io::Result<Vec<String>>;
    /// The device number, major and minor, of the file system that holds `path`.
    ///
    /// # Errors
    /// `path` cannot be read.
    fn device_of(&self, path: &Path) -> io::Result<(u32, u32)>;
    /// `path` with its links resolved: `/dev/mapper/swap` to `/dev/dm-1`.
    ///
    /// # Errors
    /// `path` cannot be resolved.
    fn resolved(&self, path: &Path) -> io::Result<PathBuf>;
}

/// The system's own files.
#[cfg(target_os = "linux")]
pub struct RealSystemFiles;

#[cfg(target_os = "linux")]
impl SystemFiles for RealSystemFiles {
    fn read_text(&self, path: &Path) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn entry_names(&self, path: &Path) -> io::Result<Vec<String>> {
        std::fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect()
    }

    fn device_of(&self, path: &Path) -> io::Result<(u32, u32)> {
        use std::os::unix::fs::MetadataExt;
        let device = std::fs::metadata(path)?.dev();
        Ok((libc::major(device), libc::minor(device)))
    }

    fn resolved(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::canonicalize(path)
    }
}

/// How deep the stack of devices under one is followed: dm-crypt under LVM under RAID is
/// three.
const MAX_DEVICE_DEPTH: usize = 8;

/// The device mapper uuid prefixes cryptsetup gives a device that encrypts:
/// `CRYPT-<type>-`, for each type of `libcryptsetup.h` but `VERITY` and `INTEGRITY`, which
/// only check what they hold.
const ENCRYPTING_UUID_PREFIXES: [&str; 7] = [
    "CRYPT-LUKS1-",
    "CRYPT-LUKS2-",
    "CRYPT-PLAIN-",
    "CRYPT-LOOPAES-",
    "CRYPT-TCRYPT-",
    "CRYPT-BITLK-",
    "CRYPT-FVAULT2-",
];

/// Whether the block device whose `/sys` directory is `device` is dm-crypt or stands on
/// one: its own `dm/uuid` starts with one of [`ENCRYPTING_UUID_PREFIXES`], or one in its
/// `slaves` does.
fn stands_on_dm_crypt(files: &dyn SystemFiles, device: &Path, depth: usize) -> bool {
    if depth > MAX_DEVICE_DEPTH {
        return false;
    }
    if files.read_text(&device.join("dm/uuid")).is_ok_and(|uuid| {
        ENCRYPTING_UUID_PREFIXES.iter().any(|prefix| uuid.trim().starts_with(prefix))
    }) {
        return true;
    }
    files.entry_names(&device.join("slaves")).unwrap_or_default().iter().any(|lower| {
        stands_on_dm_crypt(files, &Path::new("/sys/class/block").join(lower), depth + 1)
    })
}

/// Encryption of the volume that holds `directory`.
#[must_use]
pub fn disk_encryption(files: &dyn SystemFiles, directory: &Path) -> SettingReading {
    let setting = MachineSetting::DiskEncryption;
    let unknown = |why: Explanation| SettingReading::new(setting, SettingState::Unknown, why);
    let (major, minor) = match files.device_of(directory) {
        Ok(device) => device,
        Err(error) => {
            return unknown(Explanation::CannotRead {
                path: directory.display().to_string(),
                error: error.to_string(),
            });
        }
    };
    // Major 0 is a file system without a block device of its own: btrfs, tmpfs, an
    // overlay. The device number does not tell what lies under it.
    if major == 0 {
        return unknown(Explanation::NoBlockDevice { directory: directory.display().to_string() });
    }
    let device = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    if let Err(error) = files.read_text(&device.join("dev")) {
        return unknown(Explanation::CannotRead {
            path: device.display().to_string(),
            error: error.to_string(),
        });
    }
    if stands_on_dm_crypt(files, &device, 0) {
        SettingReading::new(setting, SettingState::On, Explanation::verbatim("dm-crypt"))
    } else {
        SettingReading::new(
            setting,
            SettingState::Off,
            Explanation::NoDmCrypt { device: format!("{major}:{minor}") },
        )
    }
}

/// Whether every swap area of `/proc/swaps` is encrypted or in memory.
#[must_use]
pub fn swap_encryption(files: &dyn SystemFiles) -> SettingReading {
    let setting = MachineSetting::SwapEncryption;
    let swaps = match files.read_text(Path::new("/proc/swaps")) {
        Ok(text) => text,
        Err(error) => {
            return SettingReading::new(
                setting,
                SettingState::Unknown,
                Explanation::CannotRead {
                    path: "/proc/swaps".to_owned(),
                    error: error.to_string(),
                },
            );
        }
    };
    // A header line, then `<file name> <type> <size> <used> <priority>`, the name with its
    // blanks and backslashes escaped in octal.
    let areas: Vec<(String, String)> = swaps
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            Some((decode_octal_escapes(columns.next()?), columns.next()?.to_owned()))
        })
        .collect();
    if areas.is_empty() {
        return SettingReading::new(setting, SettingState::On, Explanation::NoSwap);
    }
    let mut exposed = Vec::new();
    let mut untold = Vec::new();
    for (name, kind) in &areas {
        match swap_area_is_safe(files, Path::new(name), kind) {
            Some(true) => {}
            Some(false) => exposed.push(name.as_str()),
            None => untold.push(name.as_str()),
        }
    }
    // One area known to be exposed is enough; one that cannot be told keeps the rest from
    // counting as safe.
    if !exposed.is_empty() {
        SettingReading::new(
            setting,
            SettingState::Off,
            Explanation::SwapExposed { areas: exposed.join(", ") },
        )
    } else if !untold.is_empty() {
        SettingReading::new(
            setting,
            SettingState::Unknown,
            Explanation::SwapUntold { areas: untold.join(", ") },
        )
    } else {
        SettingReading::new(setting, SettingState::On, Explanation::SwapSafe)
    }
}

/// `text` with each `\ooo` octal escape, as `/proc/swaps` and `/proc/mounts` write a blank,
/// a tab, a line break or a backslash in a path, turned back into its byte.
fn decode_octal_escapes(text: &str) -> String {
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, after_first)) = rest.split_first() {
        if let Some(byte) = leading_octal_escape(rest) {
            decoded.push(byte);
            rest = rest.get(4..).unwrap_or_default();
        } else {
            decoded.push(first);
            rest = after_first;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// The byte of the `\ooo` escape `bytes` starts with, if they start with one.
fn leading_octal_escape(bytes: &[u8]) -> Option<u8> {
    let [b'\\', digits @ ..] = bytes.get(..4)? else { return None };
    let mut value = 0_u32;
    for digit in digits {
        if !(b'0'..=b'7').contains(digit) {
            return None;
        }
        value = value * 8 + u32::from(digit - b'0');
    }
    u8::try_from(value).ok()
}

/// Whether the swap area `name` of `kind` (`partition` or `file`) is in memory (zram) or
/// on dm-crypt; `None` when what lies under a swap file cannot be told.
fn swap_area_is_safe(files: &dyn SystemFiles, name: &Path, kind: &str) -> Option<bool> {
    let device = if kind == "file" {
        // Major 0 is a file system without a block device of its own (btrfs, for one):
        // the device number does not tell what lies under the file, as for the state
        // directory. A file that cannot be read tells nothing either.
        let (major, minor) = files.device_of(name).ok().filter(|(major, _)| *major != 0)?;
        let device = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
        files.read_text(&device.join("dev")).ok()?;
        device
    } else {
        let resolved = files.resolved(name).unwrap_or_else(|_| name.to_owned());
        let Some(device_name) = resolved.file_name() else { return Some(false) };
        let device_name = device_name.to_string_lossy();
        if device_name.starts_with("zram") {
            return Some(true);
        }
        Path::new("/sys/class/block").join(device_name.as_ref())
    };
    Some(stands_on_dm_crypt(files, &device, 0))
}

/// Yama's `ptrace_scope`: on above 0. A kernel without Yama lets any program of the user
/// attach to another, as 0 does.
#[must_use]
pub fn ptrace_restriction(files: &dyn SystemFiles) -> SettingReading {
    let setting = MachineSetting::PtraceRestriction;
    match files.read_text(Path::new("/proc/sys/kernel/yama/ptrace_scope")) {
        Ok(text) => match text.trim() {
            "0" => SettingReading::new(
                setting,
                SettingState::Off,
                Explanation::verbatim("ptrace_scope 0"),
            ),
            scope @ ("1" | "2" | "3") => SettingReading::new(
                setting,
                SettingState::On,
                Explanation::verbatim(format!("ptrace_scope {scope}")),
            ),
            other => SettingReading::new(
                setting,
                SettingState::Unknown,
                Explanation::PtraceScopeReads { value: format!("{other:?}") },
            ),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            SettingReading::new(setting, SettingState::Off, Explanation::NoYama)
        }
        Err(error) => SettingReading::new(
            setting,
            SettingState::Unknown,
            Explanation::CannotRead { path: "ptrace_scope".to_owned(), error: error.to_string() },
        ),
    }
}

/// The kernel lockdown mode, from `/sys/kernel/security/lockdown`, which lists the modes
/// with the active one in brackets: `none [integrity] confidentiality`. On is
/// `confidentiality`, the mode that keeps root from reading the kernel's memory, where the
/// AF_ALG session keys lie. `none` and `integrity` are off. A file that is missing
/// (securityfs not mounted, no lockdown LSM), cannot be read or lists no known mode is
/// unknown.
#[must_use]
pub fn kernel_lockdown(files: &dyn SystemFiles) -> SettingReading {
    const LOCKDOWN: &str = "/sys/kernel/security/lockdown";
    let setting = MachineSetting::KernelLockdown;
    let text = match files.read_text(Path::new(LOCKDOWN)) {
        Ok(text) => text,
        Err(error) => {
            return SettingReading::new(
                setting,
                SettingState::Unknown,
                Explanation::CannotRead { path: LOCKDOWN.to_owned(), error: error.to_string() },
            );
        }
    };
    let mut selected = text
        .split_whitespace()
        .filter_map(|mode| mode.strip_prefix('[').and_then(|mode| mode.strip_suffix(']')));
    match (selected.next(), selected.next()) {
        (Some("confidentiality"), None) => SettingReading::new(
            setting,
            SettingState::On,
            Explanation::verbatim("lockdown confidentiality"),
        ),
        (Some(mode @ ("none" | "integrity")), None) => SettingReading::new(
            setting,
            SettingState::Off,
            Explanation::verbatim(format!("lockdown {mode}")),
        ),
        _ => SettingReading::new(
            setting,
            SettingState::Unknown,
            Explanation::verbatim(format!(
                "(lockdown): expected one of none, integrity or confidentiality in brackets | \
                 received: {:?}",
                text.trim()
            )),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    /// `/proc` and `/sys` as a map of files, directories, device numbers and links.
    #[derive(Default)]
    struct FakeSystemFiles {
        texts: HashMap<PathBuf, String>,
        directories: HashMap<PathBuf, Vec<String>>,
        devices: HashMap<PathBuf, (u32, u32)>,
        links: HashMap<PathBuf, PathBuf>,
        /// The error every read of a file gives, instead of NotFound for one not there.
        failing: Option<io::ErrorKind>,
    }

    impl FakeSystemFiles {
        fn text(mut self, path: &str, text: &str) -> Self {
            self.texts.insert(PathBuf::from(path), text.to_owned());
            self
        }

        fn directory(mut self, path: &str, names: &[&str]) -> Self {
            self.directories
                .insert(PathBuf::from(path), names.iter().map(|name| (*name).to_owned()).collect());
            self
        }

        fn device(mut self, path: &str, device: (u32, u32)) -> Self {
            self.devices.insert(PathBuf::from(path), device);
            self
        }

        fn link(mut self, path: &str, target: &str) -> Self {
            self.links.insert(PathBuf::from(path), PathBuf::from(target));
            self
        }

        fn missing(path: &Path) -> io::Error {
            io::Error::new(io::ErrorKind::NotFound, format!("{} not found", path.display()))
        }
    }

    impl SystemFiles for FakeSystemFiles {
        fn read_text(&self, path: &Path) -> io::Result<String> {
            if let Some(kind) = self.failing {
                return Err(io::Error::new(kind, "refused"));
            }
            self.texts.get(path).cloned().ok_or_else(|| Self::missing(path))
        }

        fn entry_names(&self, path: &Path) -> io::Result<Vec<String>> {
            self.directories.get(path).cloned().ok_or_else(|| Self::missing(path))
        }

        fn device_of(&self, path: &Path) -> io::Result<(u32, u32)> {
            self.devices.get(path).copied().ok_or_else(|| Self::missing(path))
        }

        fn resolved(&self, path: &Path) -> io::Result<PathBuf> {
            Ok(self.links.get(path).cloned().unwrap_or_else(|| path.to_owned()))
        }
    }

    const STATE: &str = "/home/ana/.local/state/chaveiro";

    /// An ext4 on LVM on LUKS: 253:1 (LVM) stands on dm-0 (`CRYPT-LUKS2-...`).
    fn encrypted_root() -> FakeSystemFiles {
        FakeSystemFiles::default()
            .device(STATE, (253, 1))
            .text("/sys/dev/block/253:1/dev", "253:1\n")
            .text("/sys/dev/block/253:1/dm/uuid", "LVM-abc\n")
            .directory("/sys/dev/block/253:1/slaves", &["dm-0"])
            .text("/sys/class/block/dm-0/dm/uuid", "CRYPT-LUKS2-0123-root\n")
    }

    #[test]
    fn disk_encryption_on_off_and_unknown() {
        let plain = FakeSystemFiles::default()
            .device(STATE, (8, 2))
            .text("/sys/dev/block/8:2/dev", "8:2\n");
        let btrfs = FakeSystemFiles::default().device(STATE, (0, 38));
        let unreadable = FakeSystemFiles::default();
        let cases = [
            ("LUKS under LVM", encrypted_root(), SettingState::On),
            ("a plain partition", plain, SettingState::Off),
            ("btrfs", btrfs, SettingState::Unknown),
            ("a directory that cannot be read", unreadable, SettingState::Unknown),
        ];
        for (case, files, expected) in cases {
            let reading = disk_encryption(&files, Path::new(STATE));
            assert_eq!(
                reading.state, expected,
                "({case}): expected {expected:?} | received: {reading:?}"
            );
        }
    }

    const SWAPS_HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

    #[test]
    fn swap_encryption_on_off_and_unknown() {
        let none = FakeSystemFiles::default().text("/proc/swaps", SWAPS_HEADER);
        let zram_and_crypt = FakeSystemFiles::default()
            .text(
                "/proc/swaps",
                &format!(
                    "{SWAPS_HEADER}/dev/zram0 partition 8388604 0 100\n\
                     /dev/mapper/cryptswap partition 2097148 0 -2\n"
                ),
            )
            .link("/dev/mapper/cryptswap", "/dev/dm-2")
            .text("/sys/class/block/dm-2/dm/uuid", "CRYPT-PLAIN-cryptswap\n");
        let file_on_encrypted_root = encrypted_root()
            .text("/proc/swaps", &format!("{SWAPS_HEADER}/swap\\040file file 1048572 0 -2\n"))
            .device("/swap file", (253, 1));
        let plain_partition = FakeSystemFiles::default()
            .text("/proc/swaps", &format!("{SWAPS_HEADER}/dev/sda3 partition 1048572 0 -2\n"));
        let unreadable = FakeSystemFiles {
            failing: Some(io::ErrorKind::PermissionDenied),
            ..Default::default()
        };
        let cases = [
            ("no swap", none, SettingState::On),
            ("zram and dm-crypt", zram_and_crypt, SettingState::On),
            ("a file on an encrypted root", file_on_encrypted_root, SettingState::On),
            ("a plain partition", plain_partition, SettingState::Off),
            ("/proc/swaps refused", unreadable, SettingState::Unknown),
        ];
        for (case, files, expected) in cases {
            let reading = swap_encryption(&files);
            assert_eq!(
                reading.state, expected,
                "({case}): expected {expected:?} | received: {reading:?}"
            );
        }
        let plain = FakeSystemFiles::default()
            .text("/proc/swaps", &format!("{SWAPS_HEADER}/dev/sda3 partition 1048572 0 -2\n"));
        assert_eq!(swap_encryption(&plain).detail, "not encrypted: /dev/sda3");
    }

    /// A swap file on btrfs (major 0), or one whose device cannot be read, may stand on
    /// dm-crypt or not: that is unknown, not off. An area known to be exposed still makes
    /// the whole reading off.
    #[test]
    fn a_swap_file_whose_device_cannot_be_told_is_unknown() {
        let btrfs_file = FakeSystemFiles::default()
            .text("/proc/swaps", &format!("{SWAPS_HEADER}/swap/swapfile file 1048572 0 -2\n"))
            .device("/swap/swapfile", (0, 40));
        let unreadable_file = FakeSystemFiles::default()
            .text("/proc/swaps", &format!("{SWAPS_HEADER}/swapfile file 1048572 0 -2\n"));
        let device_without_sys_entry = FakeSystemFiles::default()
            .text("/proc/swaps", &format!("{SWAPS_HEADER}/swapfile file 1048572 0 -2\n"))
            .device("/swapfile", (8, 2));
        let btrfs_file_and_plain_partition = FakeSystemFiles::default()
            .text(
                "/proc/swaps",
                &format!(
                    "{SWAPS_HEADER}/swap/swapfile file 1048572 0 -2\n\
                     /dev/sda3 partition 1048572 0 -3\n"
                ),
            )
            .device("/swap/swapfile", (0, 40));
        let cases = [
            (
                "a file on btrfs",
                btrfs_file,
                SettingState::Unknown,
                "cannot tell what lies under: /swap/swapfile",
            ),
            (
                "a file that cannot be read",
                unreadable_file,
                SettingState::Unknown,
                "cannot tell what lies under: /swapfile",
            ),
            (
                "a file on a device /sys lacks",
                device_without_sys_entry,
                SettingState::Unknown,
                "cannot tell what lies under: /swapfile",
            ),
            (
                "a file on btrfs and a plain partition",
                btrfs_file_and_plain_partition,
                SettingState::Off,
                "not encrypted: /dev/sda3",
            ),
        ];
        for (case, files, expected, detail) in cases {
            let reading = swap_encryption(&files);
            assert_eq!(
                (reading.state, reading.detail.as_str()),
                (expected, detail),
                "({case}): expected {expected:?} with {detail:?} | received: {reading:?}"
            );
        }
    }

    #[test]
    fn swap_names_lose_every_octal_escape() {
        assert_eq!(decode_octal_escapes(r"/swap\040file"), "/swap file");
        assert_eq!(decode_octal_escapes(r"/a\011tab\012line\134slash"), "/a\ttab\nline\\slash");
        // A backslash that starts no escape stays as it is.
        assert_eq!(decode_octal_escapes(r"/odd\04"), r"/odd\04");
        assert_eq!(decode_octal_escapes(r"/odd\089"), r"/odd\089");
        assert_eq!(decode_octal_escapes(r"/odd\777"), r"/odd\777");
        let tab_in_name = encrypted_root()
            .text("/proc/swaps", &format!("{SWAPS_HEADER}/swap\\011file file 1048572 0 -2\n"))
            .device("/swap\tfile", (253, 1));
        let reading = swap_encryption(&tab_in_name);
        assert_eq!(
            reading.state,
            SettingState::On,
            "(a swap file with a tab in its name): expected On | received: {reading:?}"
        );
    }

    /// dm-verity and dm-integrity carry a `CRYPT-` uuid from cryptsetup, and check what
    /// they hold without encrypting it.
    #[test]
    fn only_device_mapper_types_that_encrypt_count_as_dm_crypt() {
        let cases = [
            ("CRYPT-LUKS1-0123-root", SettingState::On),
            ("CRYPT-LUKS2-0123-root", SettingState::On),
            ("CRYPT-PLAIN-root", SettingState::On),
            ("CRYPT-LOOPAES-root", SettingState::On),
            ("CRYPT-TCRYPT-root", SettingState::On),
            ("CRYPT-BITLK-root", SettingState::On),
            ("CRYPT-FVAULT2-root", SettingState::On),
            ("CRYPT-VERITY-0123-root", SettingState::Off),
            ("CRYPT-INTEGRITY-root", SettingState::Off),
            ("CRYPT-TEMP-root", SettingState::Off),
            ("LVM-abc", SettingState::Off),
        ];
        for (uuid, expected) in cases {
            let files = FakeSystemFiles::default()
                .device(STATE, (253, 0))
                .text("/sys/dev/block/253:0/dev", "253:0\n")
                .text("/sys/dev/block/253:0/dm/uuid", &format!("{uuid}\n"));
            let reading = disk_encryption(&files, Path::new(STATE));
            assert_eq!(
                reading.state, expected,
                "(dm uuid {uuid}): expected {expected:?} | received: {reading:?}"
            );
        }
    }

    #[test]
    fn ptrace_restriction_on_off_and_unknown() {
        const SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";
        let cases = [
            (FakeSystemFiles::default().text(SCOPE, "1\n"), SettingState::On),
            (FakeSystemFiles::default().text(SCOPE, "3\n"), SettingState::On),
            (FakeSystemFiles::default().text(SCOPE, "0\n"), SettingState::Off),
            // No Yama: nothing stops a program of the user from attaching.
            (FakeSystemFiles::default(), SettingState::Off),
            (FakeSystemFiles::default().text(SCOPE, "x\n"), SettingState::Unknown),
            (
                FakeSystemFiles {
                    failing: Some(io::ErrorKind::PermissionDenied),
                    ..Default::default()
                },
                SettingState::Unknown,
            ),
        ];
        for (files, expected) in cases {
            let reading = ptrace_restriction(&files);
            assert_eq!(reading.state, expected, "(ptrace_scope): received {reading:?}");
        }
    }

    #[test]
    fn kernel_lockdown_on_off_and_unknown() {
        const LOCKDOWN: &str = "/sys/kernel/security/lockdown";
        let cases = [
            ("confidentiality", "none integrity [confidentiality]\n", SettingState::On),
            ("integrity", "none [integrity] confidentiality\n", SettingState::Off),
            ("none", "[none] integrity confidentiality\n", SettingState::Off),
            ("no mode selected", "none integrity confidentiality\n", SettingState::Unknown),
            ("two modes selected", "[none] [integrity] confidentiality\n", SettingState::Unknown),
            ("an unknown mode", "none integrity [paranoid]\n", SettingState::Unknown),
            ("an empty file", "", SettingState::Unknown),
        ];
        for (case, text, expected) in cases {
            let reading = kernel_lockdown(&FakeSystemFiles::default().text(LOCKDOWN, text));
            assert_eq!(
                reading.state, expected,
                "({case}): expected {expected:?} | received: {reading:?}"
            );
            assert_eq!(reading.setting, MachineSetting::KernelLockdown);
        }
        let on = kernel_lockdown(
            &FakeSystemFiles::default().text(LOCKDOWN, "none integrity [confidentiality]\n"),
        );
        assert_eq!(on.detail, "lockdown confidentiality");
        let integrity = kernel_lockdown(
            &FakeSystemFiles::default().text(LOCKDOWN, "none [integrity] confidentiality\n"),
        );
        assert_eq!(integrity.detail, "lockdown integrity", "(off names the mode)");
    }

    #[test]
    fn kernel_lockdown_is_unknown_when_the_file_is_missing_or_unreadable() {
        let unreadable = FakeSystemFiles {
            failing: Some(io::ErrorKind::PermissionDenied),
            ..Default::default()
        };
        for (case, files) in [("missing", FakeSystemFiles::default()), ("unreadable", unreadable)] {
            let reading = kernel_lockdown(&files);
            assert_eq!(
                reading.state,
                SettingState::Unknown,
                "({case}): expected Unknown | received: {reading:?}"
            );
            assert!(
                reading.detail.starts_with("/sys/kernel/security/lockdown cannot be read"),
                "({case}): expected the file named | received: {reading:?}"
            );
        }
    }

    /// The real files answer on this machine, whatever they say.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_system_files_answer() {
        let reading = ptrace_restriction(&RealSystemFiles);
        assert_ne!(reading.state, SettingState::Unknown, "(ptrace_scope): {reading:?}");
        let swap = swap_encryption(&RealSystemFiles);
        assert_ne!(swap.state, SettingState::Unknown, "(swap): {swap:?}");
    }
}
