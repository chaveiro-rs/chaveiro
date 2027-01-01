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
    // The broadcast is a C interface.
    #![allow(unsafe_code)]

    use std::io;
    use std::ptr;

    use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };

    use super::{EnvironmentValue, UserEnvironment};
    use crate::registry;
    use crate::win32::wide;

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

        /// The values under `subkey`, announced to nobody.
        #[cfg(test)]
        fn under(subkey: &str) -> Self {
            Self { subkey: subkey.to_owned(), broadcasts: false }
        }
    }

    impl UserEnvironment for RegistryEnvironment {
        fn get(&self, name: &str) -> io::Result<Option<EnvironmentValue>> {
            let value = registry::read_text(&self.subkey, name, registry::AS_STORED)?;
            Ok(value.map(|(text, kind)| EnvironmentValue { text, expands: kind == REG_EXPAND_SZ }))
        }

        fn set(&self, name: &str, value: &EnvironmentValue) -> io::Result<()> {
            let kind = if value.expands { REG_EXPAND_SZ } else { REG_SZ };
            registry::write_text(&self.subkey, name, &value.text, kind)
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            registry::remove_value(&self.subkey, name).map(drop)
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
        use super::*;
        use crate::registry::tests::ThrowawayKey;

        #[test]
        fn a_value_is_set_read_back_with_its_kind_and_removed() {
            let key = ThrowawayKey::new("environment");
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
