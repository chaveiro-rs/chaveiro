// SPDX-License-Identifier: GPL-3.0-or-later

//! Text values under `HKEY_CURRENT_USER`, for the modules that keep or look for something
//! in the user's registry.

#![allow(unsafe_code)]

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_ROUTINE_FLAGS,
    REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteKeyW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW,
};

use crate::win32::wide;

/// A value read as it is stored, `REG_SZ` or `REG_EXPAND_SZ`, with its `%NAME%` left alone.
pub(crate) const AS_STORED: REG_ROUTINE_FLAGS = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;

/// A value read as the program that it is for gets it, with its `%NAME%` expanded.
pub(crate) const EXPANDED: REG_ROUTINE_FLAGS = RRF_RT_REG_SZ;

/// The longest name of a key, with its NUL.
const KEY_NAME_UNITS: usize = 256;

/// A registry call's result as an error naming the call, or `Ok` on success.
fn check(call: &str, code: WIN32_ERROR) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        return Ok(());
    }
    let error = io::Error::from_raw_os_error(code.cast_signed());
    Err(io::Error::new(error.kind(), format!("({call}): expected success | received: {error}")))
}

/// [`check`] for a call on something that may not be there: whether it was.
fn check_found(call: &str, code: WIN32_ERROR) -> io::Result<bool> {
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    check(call, code).map(|()| true)
}

/// An open registry key, closed on drop.
struct OpenKey(HKEY);

impl Drop for OpenKey {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful open or create and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// The text of the value `name` of `subkey` and its type, or `None` when the key or the
/// value does not exist. `flags` is [`AS_STORED`] or [`EXPANDED`].
pub(crate) fn read_text(
    subkey: &str,
    name: &str,
    flags: REG_ROUTINE_FLAGS,
) -> io::Result<Option<(String, REG_VALUE_TYPE)>> {
    let (subkey, name) = (wide(subkey), wide(name));
    let mut length = 0_u32;
    loop {
        let mut data = vec![0_u16; (length as usize).div_ceil(2)];
        let buffer = if data.is_empty() { ptr::null_mut() } else { data.as_mut_ptr().cast() };
        let mut kind = 0;
        // SAFETY: both strings are NUL-terminated, and `buffer` is null, which asks for the
        // length only, or `length` writable bytes or more.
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
        // The length is known now, or the value grew since the last look: ask again with
        // room for it.
        if code == ERROR_MORE_DATA || (code == ERROR_SUCCESS && data.is_empty() && length > 0) {
            continue;
        }
        if !check_found("RegGetValueW", code)? {
            return Ok(None);
        }
        // The system writes the terminating NUL; the text stops before the first one.
        let text = data.split(|&unit| unit == 0).next().unwrap_or_default();
        return Ok(Some((String::from_utf16_lossy(text), kind)));
    }
}

/// Makes `text` the value `name` of `subkey`, of type `kind`. The key is made if it has to
/// be.
pub(crate) fn write_text(
    subkey: &str,
    name: &str,
    text: &str,
    kind: REG_VALUE_TYPE,
) -> io::Result<()> {
    let (subkey, name, data) = (wide(subkey), wide(name), wide(text));
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `subkey` is NUL-terminated and `key` is a writable handle slot; the other
    // pointers may be null.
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
    let key = OpenKey(key);
    // The data is the string with its NUL, in bytes. Neither a path nor an environment
    // variable comes near the limit.
    let length = u32::try_from(data.len() * 2).unwrap_or(u32::MAX);
    // SAFETY: the key is open for setting values, `name` is NUL-terminated and `data` is
    // `length` readable bytes.
    let code =
        unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, kind, data.as_ptr().cast(), length) };
    check("RegSetValueExW", code)
}

/// Removes the value `name` of `subkey`. Returns false when there was none.
pub(crate) fn remove_value(subkey: &str, name: &str) -> io::Result<bool> {
    let (subkey, name) = (wide(subkey), wide(name));
    // SAFETY: both strings are NUL-terminated.
    let code = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, subkey.as_ptr(), name.as_ptr()) };
    check_found("RegDeleteKeyValueW", code)
}

/// Removes `subkey` with its values. Returns false when there was none. A key that holds
/// other keys is an error.
pub(crate) fn remove_key(subkey: &str) -> io::Result<bool> {
    let subkey = wide(subkey);
    // SAFETY: `subkey` is NUL-terminated.
    let code = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, subkey.as_ptr()) };
    check_found("RegDeleteKeyW", code)
}

/// The names of the keys in `subkey`. Empty also when it cannot be opened, and short when
/// the system stops listing.
pub(crate) fn child_keys(subkey: &str) -> Vec<String> {
    let subkey = wide(subkey);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `subkey` is NUL-terminated and `key` is a writable handle slot.
    let opened =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &raw mut key) };
    if opened != ERROR_SUCCESS {
        return Vec::new();
    }
    let key = OpenKey(key);
    let listed = |index| {
        let mut name = [0_u16; KEY_NAME_UNITS];
        let mut length = KEY_NAME_UNITS as u32;
        // SAFETY: `name` holds `length` units; the unused outputs are null.
        let code = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                name.as_mut_ptr(),
                &raw mut length,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        // Anything else is the end of the list, or an error that would repeat.
        (code == ERROR_SUCCESS)
            .then(|| String::from_utf16_lossy(name.get(..length as usize).unwrap_or_default()))
    };
    (0..).map_while(listed).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::thread;

    use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ, RegDeleteTreeW};

    use super::*;

    const PARENT: &str = r"Software\chaveiro-test";

    /// A key under `HKEY_CURRENT_USER\Software\chaveiro-test` that no other test or run
    /// uses, deleted with everything under it when dropped. It is not made.
    pub(crate) struct ThrowawayKey(pub(crate) String);

    impl ThrowawayKey {
        pub(crate) fn new(label: &str) -> Self {
            static NEXT_KEY: AtomicU32 = AtomicU32::new(0);
            let number = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
            let key = Self(format!(r"{PARENT}\{label}-{}-{number}", std::process::id()));
            // One an earlier process with this id left behind.
            key.delete();
            key
        }

        fn delete(&self) {
            let subkey = wide(&self.0);
            // SAFETY: `subkey` is NUL-terminated.
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, subkey.as_ptr()) };
        }
    }

    impl Drop for ThrowawayKey {
        fn drop(&mut self) {
            self.delete();
            // Fails while another test still has a key there, which is fine.
            let _ = remove_key(PARENT);
        }
    }

    #[test]
    fn a_value_is_written_read_both_ways_and_removed() {
        let key = ThrowawayKey::new("registry-value");
        assert_eq!(read_text(&key.0, "v", AS_STORED).unwrap(), None, "(no key)");
        assert!(!remove_value(&key.0, "v").unwrap(), "(remove with no key): expected false");

        let text = r"%SystemRoot%\a b";
        write_text(&key.0, "v", text, REG_EXPAND_SZ).unwrap();
        assert_eq!(read_text(&key.0, "other", AS_STORED).unwrap(), None, "(no value)");
        assert_eq!(
            read_text(&key.0, "v", AS_STORED).unwrap(),
            Some((text.to_owned(), REG_EXPAND_SZ))
        );
        let root = std::env::var("SystemRoot").unwrap();
        let (expanded, _kind) = read_text(&key.0, "v", EXPANDED).unwrap().unwrap();
        assert_eq!(expanded, format!(r"{root}\a b"), "(expanded)");

        write_text(&key.0, "v", "", REG_SZ).unwrap();
        assert_eq!(
            read_text(&key.0, "v", AS_STORED).unwrap(),
            Some((String::new(), REG_SZ)),
            "(empty text): expected it found"
        );
        assert!(remove_value(&key.0, "v").unwrap(), "(remove): expected true");
        assert_eq!(read_text(&key.0, "v", AS_STORED).unwrap(), None, "(removed)");
    }

    /// Regression: the `Run` value was read in two steps, length then text, and the read
    /// failed when the value grew in between.
    #[test]
    fn a_value_that_grows_while_it_is_read_is_read_whole() {
        let key = ThrowawayKey::new("registry-growing");
        let (short, long) = ("s", "l".repeat(2000));
        write_text(&key.0, "v", short, REG_SZ).unwrap();
        let done = AtomicBool::new(false);
        thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    write_text(&key.0, "v", &long, REG_SZ).unwrap();
                    write_text(&key.0, "v", short, REG_SZ).unwrap();
                }
            });
            let wrong = (0..5000).map(|_| read_text(&key.0, "v", EXPANDED)).find(
                |read| !matches!(read, Ok(Some((text, _))) if text == short || *text == long),
            );
            done.store(true, Ordering::Relaxed);
            assert!(
                wrong.is_none(),
                "(value rewritten meanwhile): expected one of its texts | received: {wrong:?}"
            );
        });
    }

    #[test]
    fn keys_are_listed_and_only_an_empty_one_is_removed() {
        let key = ThrowawayKey::new("registry-keys");
        assert_eq!(child_keys(&key.0), Vec::<String>::new(), "(no key)");
        assert!(!remove_key(&key.0).unwrap(), "(remove with no key): expected false");
        for child in ["{1}", "{2}"] {
            write_text(&format!(r"{}\{child}", key.0), "", "text", REG_SZ).unwrap();
        }
        assert_eq!(child_keys(&key.0), ["{1}", "{2}"]);
        let refused = remove_key(&key.0);
        assert!(refused.is_err(), "(key with keys): expected an error | received: {refused:?}");
        assert!(remove_key(&format!(r"{}\{{1}}", key.0)).unwrap());
        assert_eq!(child_keys(&key.0), ["{2}"], "(one removed)");
    }

    #[test]
    fn registry_errors_name_the_call() {
        assert!(check("RegSetValueExW", ERROR_SUCCESS).is_ok());
        let error = check("RegSetValueExW", ERROR_FILE_NOT_FOUND).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().starts_with("(RegSetValueExW): expected success"), "{error}");
    }
}
