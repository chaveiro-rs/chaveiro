// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys of the current user's Windows registry that say one thing, in their default value:
//! how a program registers itself with a browser.

use std::io;

/// Keys under `HKEY_CURRENT_USER`, each read and written by its default value.
pub trait UserRegistry {
    /// The default value of `key`; `None` without the key or without a value.
    ///
    /// # Errors
    ///
    /// The registry cannot be read, or the value is not text.
    fn read(&self, key: &str) -> io::Result<Option<String>>;

    /// Makes `value` the default value of `key`, which is made if it has to be.
    ///
    /// # Errors
    ///
    /// The registry cannot be written.
    fn write(&self, key: &str, value: &str) -> io::Result<()>;

    /// Removes `key` with its values. Removing one that is not there succeeds.
    ///
    /// # Errors
    ///
    /// The registry cannot be written, or the key holds other keys.
    fn remove(&self, key: &str) -> io::Result<()>;
}

#[cfg(windows)]
pub use self::windows::CurrentUserRegistry;

#[cfg(windows)]
mod windows {
    use std::io;

    use windows_sys::Win32::System::Registry::REG_SZ;

    use super::UserRegistry;
    use crate::registry;

    /// The name a key's default value has.
    const DEFAULT_VALUE: &str = "";

    /// The registry of the user this process runs as.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct CurrentUserRegistry;

    impl UserRegistry for CurrentUserRegistry {
        fn read(&self, key: &str) -> io::Result<Option<String>> {
            let value = registry::read_text(key, DEFAULT_VALUE, registry::AS_STORED)?;
            Ok(value.map(|(text, _kind)| text))
        }

        fn write(&self, key: &str, value: &str) -> io::Result<()> {
            registry::write_text(key, DEFAULT_VALUE, value, REG_SZ)
        }

        fn remove(&self, key: &str) -> io::Result<()> {
            registry::remove_key(key).map(drop)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::registry::tests::ThrowawayKey;

        #[test]
        fn a_key_is_written_read_back_and_removed_but_not_with_keys_inside() {
            let registry = CurrentUserRegistry;
            let key = ThrowawayKey::new("user-registry");
            let outer = &key.0;
            let inner = format!(r"{outer}\inner");
            assert_eq!(registry.read(&inner).unwrap(), None);

            registry.write(&inner, r"C:\a b\host.json").unwrap();
            assert_eq!(registry.read(&inner).unwrap().as_deref(), Some(r"C:\a b\host.json"));
            assert_eq!(registry.read(outer).unwrap(), None, "expected a key without a value");
            assert!(registry.remove(outer).is_err(), "expected the key inside to keep it");

            registry.remove(&inner).unwrap();
            registry.remove(&inner).unwrap();
            assert_eq!(registry.read(&inner).unwrap(), None);
            registry.remove(outer).unwrap();
        }
    }
}
