// SPDX-License-Identifier: GPL-3.0-or-later

//! The WSL distributions the user has registered, read from the registry: asking `wsl.exe`
//! would start WSL.

#![allow(unsafe_code)]

use std::ptr;

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW,
    RegOpenKeyExW,
};

use crate::win32::wide;

/// Where WSL keeps one subkey for each distribution, under `HKEY_CURRENT_USER`.
const LXSS: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";

/// The longest name of a key, and more than the longest name of a distribution.
const NAME_UNITS: usize = 256;

/// The names of the current user's distributions, without the ones Docker Desktop keeps
/// for itself. Empty also when there is no WSL or the key cannot be read.
#[must_use]
pub fn registered() -> Vec<String> {
    under(LXSS)
}

fn under(subkey: &str) -> Vec<String> {
    let subkey = wide(subkey);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `subkey` is NUL-terminated and `key` receives the handle.
    let opened =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut key) };
    if opened != 0 {
        return Vec::new();
    }
    let mut names = Vec::new();
    for index in 0.. {
        let mut child = [0_u16; NAME_UNITS];
        let mut length = NAME_UNITS as u32;
        // SAFETY: `child` holds `length` units; the unused outputs are null.
        let listed = unsafe {
            RegEnumKeyExW(
                key,
                index,
                child.as_mut_ptr(),
                &mut length,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        // The end of the list, or an error that would repeat.
        if listed != 0 {
            break;
        }
        let mut name = [0_u16; NAME_UNITS];
        let mut bytes = size_of_val(&name) as u32;
        let value = wide("DistributionName");
        // SAFETY: `child` is NUL-terminated by the listing, `name` holds `bytes` bytes, and
        // `RRF_RT_REG_SZ` makes the call terminate what it writes.
        let read = unsafe {
            RegGetValueW(
                key,
                child.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                name.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if read == 0 {
            let end = name.iter().position(|unit| *unit == 0).unwrap_or(NAME_UNITS);
            let name = String::from_utf16_lossy(name.get(..end).unwrap_or_default());
            if !name.starts_with("docker-desktop") {
                names.push(name);
            }
        }
    }
    // SAFETY: the handle came from a successful open and is closed once.
    unsafe { RegCloseKey(key) };
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    /// A key of this test's own in the current user's registry, deleted on drop.
    struct ThrowawayKey(String);

    impl ThrowawayKey {
        fn registry(&self, arguments: &[&str]) {
            let status = Command::new("reg")
                .args(arguments)
                .stdout(Stdio::null())
                .status()
                .expect("(reg.exe): expected it to run");
            assert!(status.success(), "(reg {arguments:?}): expected success | received: {status}");
        }

        fn add(&self, child: &str, distribution: &str) {
            let key = format!(r"HKCU\{}\{child}", self.0);
            self.registry(&["add", &key, "/v", "DistributionName", "/d", distribution, "/f"]);
        }
    }

    impl Drop for ThrowawayKey {
        fn drop(&mut self) {
            self.registry(&["delete", &format!(r"HKCU\{}", self.0), "/f"]);
        }
    }

    #[test]
    fn distributions_are_read_by_name_without_dockers_own() {
        let key = ThrowawayKey(format!(r"Software\chaveiro-test\lxss-{}", std::process::id()));
        assert_eq!(under(&key.0), Vec::<String>::new(), "(missing key): expected none");
        key.add("{1}", "Ubuntu");
        key.add("{2}", "docker-desktop-data");
        key.add("{3}", "Debian");

        assert_eq!(under(&key.0), ["Debian", "Ubuntu"]);
    }
}
