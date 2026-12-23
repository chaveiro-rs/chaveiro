// SPDX-License-Identifier: GPL-3.0-or-later

//! The user's own environment variables, which programs started from now on get.
//!
//! Windows keeps them in the registry, under `HKEY_CURRENT_USER\Environment`, and tells
//! running programs about a change with a `WM_SETTINGCHANGE` broadcast, as `setx` does.
//! Elsewhere there is no such store: a shell profile sets the environment, and that file
//! is the user's.

use std::io;

/// A user environment variable as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentValue {
    /// The text.
    pub text: String,
    /// Stored as `REG_EXPAND_SZ`: `%NAME%` in it is expanded when a program starts.
    pub expands: bool,
}

/// Where the user's environment variables are kept.
pub trait UserEnvironment {
    /// The value of `name`, or `None` when the user has none.
    ///
    /// # Errors
    ///
    /// The store cannot be read, or holds something other than text under the name.
    fn get(&self, name: &str) -> io::Result<Option<EnvironmentValue>>;

    /// Sets `name` to `value`.
    ///
    /// # Errors
    ///
    /// The store cannot be written.
    fn set(&self, name: &str, value: &EnvironmentValue) -> io::Result<()>;

    /// Removes `name`. Removing one that is not there succeeds.
    ///
    /// # Errors
    ///
    /// The store cannot be written.
    fn remove(&self, name: &str) -> io::Result<()>;

    /// Tells running programs that the environment changed. Best effort: a program that
    /// misses it gets the new values the next time it is started from one that did not.
    fn announce(&self);
}

#[cfg(windows)]
pub use self::registry::RegistryEnvironment;

#[cfg(windows)]
mod registry {
    // The registry and the broadcast are C interfaces.
    #![allow(unsafe_code)]

    use std::io;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
        RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegDeleteKeyValueW, RegGetValueW, RegSetValueExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };

    use super::{EnvironmentValue, UserEnvironment};

    /// How long each window gets to take the broadcast.
    const BROADCAST_TIMEOUT_MILLISECONDS: u32 = 5000;

    /// The variables under a key of `HKEY_CURRENT_USER`.
    #[derive(Debug, Clone)]
    pub struct RegistryEnvironment {
        subkey: String,
        /// False for a throwaway key in a test, which no program reads.
        broadcasts: bool,
    }

    impl RegistryEnvironment {
        /// The current user's environment.
        #[must_use]
        pub fn current_user() -> Self {
            Self { subkey: "Environment".to_owned(), broadcasts: true }
        }

        /// The values under `subkey`, announced to nobody: for tests.
        #[must_use]
        pub fn under(subkey: &str) -> Self {
            Self { subkey: subkey.to_owned(), broadcasts: false }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn check(call: &str, code: u32) -> io::Result<()> {
        if code == ERROR_SUCCESS {
            return Ok(());
        }
        let error = io::Error::from_raw_os_error(code.cast_signed());
        Err(io::Error::new(error.kind(), format!("({call}): expected success | received: {error}")))
    }

    impl UserEnvironment for RegistryEnvironment {
        fn get(&self, name: &str) -> io::Result<Option<EnvironmentValue>> {
            let (subkey, name) = (wide(&self.subkey), wide(name));
            let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
            let mut length = 0_u32;
            loop {
                let mut data = vec![0_u16; (length as usize).div_ceil(2)];
                let buffer =
                    if data.is_empty() { ptr::null_mut() } else { data.as_mut_ptr().cast() };
                let mut kind = 0_u32;
                let had = length;
                // SAFETY: both strings are NUL-terminated and `buffer` is null or `length`
                // writable bytes, or more.
                let code = unsafe {
                    RegGetValueW(
                        HKEY_CURRENT_USER,
                        subkey.as_ptr(),
                        name.as_ptr(),
                        flags,
                        &raw mut kind,
                        buffer,
                        &raw mut length,
                    )
                };
                if code == ERROR_FILE_NOT_FOUND {
                    return Ok(None);
                }
                // Longer than the last look: ask again with room for it.
                if code == windows_sys::Win32::Foundation::ERROR_MORE_DATA
                    || (code == ERROR_SUCCESS && had == 0 && length > 0)
                {
                    continue;
                }
                check("RegGetValueW", code)?;
                let text: Vec<u16> = data.into_iter().take_while(|&unit| unit != 0).collect();
                return Ok(Some(EnvironmentValue {
                    text: String::from_utf16_lossy(&text),
                    expands: kind == REG_EXPAND_SZ,
                }));
            }
        }

        fn set(&self, name: &str, value: &EnvironmentValue) -> io::Result<()> {
            let (subkey, name) = (wide(&self.subkey), wide(name));
            let mut key: HKEY = ptr::null_mut();
            // SAFETY: `subkey` is NUL-terminated and `key` is a writable handle slot; the
            // other pointers may be null.
            let code = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    0,
                    ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    ptr::null(),
                    &raw mut key,
                    ptr::null_mut(),
                )
            };
            check("RegCreateKeyExW", code)?;
            let data = wide(&value.text);
            let kind = if value.expands { REG_EXPAND_SZ } else { REG_SZ };
            // An environment variable is at most 32,767 characters.
            let length = u32::try_from(data.len() * 2).unwrap_or(u32::MAX);
            // SAFETY: the key is open for setting values, `name` is NUL-terminated and
            // `data` is `length` readable bytes.
            let code = unsafe {
                RegSetValueExW(key, name.as_ptr(), 0, kind, data.as_ptr().cast(), length)
            };
            // SAFETY: the handle came from a successful create and is closed once.
            unsafe { RegCloseKey(key) };
            check("RegSetValueExW", code)
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            let (subkey, name) = (wide(&self.subkey), wide(name));
            // SAFETY: both strings are NUL-terminated.
            let code =
                unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, subkey.as_ptr(), name.as_ptr()) };
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            check("RegDeleteKeyValueW", code)
        }

        fn announce(&self) {
            if !self.broadcasts {
                return;
            }
            let changed = wide("Environment");
            // SAFETY: the string is NUL-terminated and lives through the call, which waits
            // for each window or gives up on it.
            unsafe {
                SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    changed.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    BROADCAST_TIMEOUT_MILLISECONDS,
                    ptr::null_mut(),
                )
            };
        }
    }

    #[cfg(test)]
    mod tests {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;

        use super::*;

        /// A key under `HKEY_CURRENT_USER\Software\chaveiro-test`, deleted when dropped.
        struct ThrowawayKey(String);

        impl ThrowawayKey {
            fn new() -> Self {
                Self(format!(r"Software\chaveiro-test\environment-{}", std::process::id()))
            }
        }

        impl Drop for ThrowawayKey {
            fn drop(&mut self) {
                let subkey = wide(&self.0);
                // SAFETY: `subkey` is NUL-terminated.
                unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, subkey.as_ptr()) };
            }
        }

        #[test]
        fn a_value_is_set_read_back_with_its_kind_and_removed() {
            let key = ThrowawayKey::new();
            let environment = RegistryEnvironment::under(&key.0);
            assert_eq!(environment.get("CHAVEIRO_TEST").unwrap(), None);

            for expands in [false, true] {
                let value = EnvironmentValue { text: r"%TEMP%\a b".into(), expands };
                environment.set("CHAVEIRO_TEST", &value).unwrap();
                environment.announce();
                assert_eq!(environment.get("CHAVEIRO_TEST").unwrap(), Some(value));
            }

            environment.remove("CHAVEIRO_TEST").unwrap();
            environment.remove("CHAVEIRO_TEST").unwrap();
            assert_eq!(environment.get("CHAVEIRO_TEST").unwrap(), None);
        }
    }
}
