// SPDX-License-Identifier: GPL-3.0-or-later

//! The few CoreFoundation calls the macOS code of this crate shares.
//!
//! No crate wraps them; the surface is a handful of functions and constants. [`Owned`]
//! releases what a `Create` or `Copy` call returned, [`string_from_str`] makes a `CFString`
//! and [`text_of`] reads one. [`dictionary`], [`number`], [`data`] and [`SecretData`] build
//! the arguments of the frameworks' calls, and [`CfFailure`] says which step failed and why,
//! for each caller to word in its own terms.

#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_void};
use std::fmt;
use std::io;
use std::ptr;

use zeroize::Zeroize;

pub(crate) type CFTypeRef = *const c_void;
pub(crate) type CFIndex = isize;
pub(crate) type CFErrorRef = *const c_void;
pub(crate) type CFStringRef = *const c_void;
pub(crate) type CFDataRef = *const c_void;
pub(crate) type CFMutableDataRef = *mut c_void;
pub(crate) type CFDictionaryRef = *const c_void;

/// `kCFNumberSInt32Type`.
pub(crate) const CF_NUMBER_SINT32: CFIndex = 3;
/// `kCFStringEncodingUTF8`.
pub(crate) const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

/// The callback tables of `CFDictionaryCreate`, never read here, only passed by address.
#[repr(C)]
pub(crate) struct CFDictionaryCallBacks {
    _opaque: [u8; 0],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub(crate) static kCFTypeDictionaryKeyCallBacks: CFDictionaryCallBacks;
    pub(crate) static kCFTypeDictionaryValueCallBacks: CFDictionaryCallBacks;
    pub(crate) static kCFBooleanTrue: CFTypeRef;
    pub(crate) static kCFBooleanFalse: CFTypeRef;

    pub(crate) fn CFRelease(object: CFTypeRef);
    pub(crate) fn CFRetain(object: CFTypeRef) -> CFTypeRef;
    pub(crate) fn CFDictionaryCreate(
        allocator: CFTypeRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: CFIndex,
        key_callbacks: *const CFDictionaryCallBacks,
        value_callbacks: *const CFDictionaryCallBacks,
    ) -> CFDictionaryRef;
    pub(crate) fn CFNumberCreate(
        allocator: CFTypeRef,
        kind: CFIndex,
        value: *const c_void,
    ) -> CFTypeRef;
    pub(crate) fn CFDataCreate(
        allocator: CFTypeRef,
        bytes: *const u8,
        length: CFIndex,
    ) -> CFDataRef;
    pub(crate) fn CFDataCreateMutable(allocator: CFTypeRef, capacity: CFIndex) -> CFMutableDataRef;
    pub(crate) fn CFDataAppendBytes(data: CFMutableDataRef, bytes: *const u8, length: CFIndex);
    pub(crate) fn CFDataGetLength(data: CFDataRef) -> CFIndex;
    pub(crate) fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
    pub(crate) fn CFDictionaryGetValue(dictionary: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithBytes(
        allocator: CFTypeRef,
        bytes: *const u8,
        length: CFIndex,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFStringRef;
    pub(crate) fn CFStringCreateWithCString(
        allocator: CFTypeRef,
        text: *const c_char,
        encoding: u32,
    ) -> CFStringRef;
    fn CFErrorGetCode(error: CFErrorRef) -> CFIndex;
    fn CFErrorCopyDescription(error: CFErrorRef) -> CFStringRef;
    fn CFStringGetCString(
        string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> u8;
}

/// A step of a framework call that failed: which one, and the system's reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CfFailure {
    /// What was being done.
    pub(crate) step: &'static str,
    /// The `CFError`'s code, when the call gave one.
    pub(crate) code: Option<CFIndex>,
    /// The system's error code and description, or why there is none.
    pub(crate) detail: String,
}

impl fmt::Display for CfFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "(Secure Enclave): expected to {} | received: {}", self.step, self.detail)
    }
}

impl std::error::Error for CfFailure {}

impl CfFailure {
    /// The same failure as an error of `caller`, for code that is not the Secure Enclave's.
    pub(crate) fn in_call_of(self, caller: &str) -> io::Error {
        io::Error::other(format!(
            "({caller}): expected to {} | received: {}",
            self.step, self.detail
        ))
    }
}

/// A CoreFoundation object this code owns one reference to, released on drop. Neither `Send`
/// nor `Sync`: what it holds may belong to one thread, as the run loop objects do.
pub(crate) struct Owned(pub(crate) CFTypeRef);

impl Owned {
    /// Takes over `object`, which a `Create` or `Copy` call returned. Null is the call's
    /// failure: `error`, when it set one, says why.
    pub(crate) fn new(
        object: CFTypeRef,
        step: &'static str,
        error: CFErrorRef,
    ) -> Result<Self, CfFailure> {
        if object.is_null() {
            let (code, detail) = describe_error(error);
            return Err(CfFailure { step, code, detail });
        }
        Ok(Self(object))
    }

    /// Takes over `object`, which `call` returned under the Create or Copy rule, for a call
    /// that gives no `CFError`: null means it ran out of memory.
    pub(crate) fn from_call(object: CFTypeRef, call: &str) -> io::Result<Self> {
        if object.is_null() {
            return Err(io::Error::other(format!(
                "({call}): expected an object | received: null (out of memory)"
            )));
        }
        Ok(Self(object))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `self.0` is non-null (checked by every constructor) and this is the one
        // reference it took over, released exactly once.
        unsafe { CFRelease(self.0) };
    }
}

/// A `CFString` of `text`, which may hold a NUL, unlike the one [`string`] makes.
pub(crate) fn string_from_str(text: &str) -> io::Result<Owned> {
    // SAFETY: `text` is valid for its length and CoreFoundation copies the bytes; a null
    // allocator is the default one. The result follows the Create rule.
    let created = unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            text.as_ptr(),
            // A `str` is never longer than `isize::MAX` bytes.
            text.len().cast_signed(),
            CF_STRING_ENCODING_UTF8,
            0,
        )
    };
    Owned::from_call(created, "CFStringCreateWithBytes")
}

/// The text of `string`, a `CFString` or an `NSString`, which are the same object, or `None`
/// for null or text over 1 KiB.
///
/// # Safety
///
/// `string` is null or a live string.
pub(crate) unsafe fn text_of(string: CFStringRef) -> Option<String> {
    if string.is_null() {
        return None;
    }
    let mut buffer = [0 as c_char; 1024];
    // SAFETY: `string` is live, as the caller promises, and `buffer` is writable for its
    // full size; on success the function wrote a NUL-terminated string within it.
    let written = unsafe {
        CFStringGetCString(
            string,
            buffer.as_mut_ptr(),
            buffer.len() as CFIndex,
            CF_STRING_ENCODING_UTF8,
        )
    };
    // SAFETY: the call above NUL-terminated the buffer.
    (written != 0)
        .then(|| unsafe { CStr::from_ptr(buffer.as_ptr()) }.to_string_lossy().into_owned())
}

/// The code and the text of `error`, a `CFError` the caller owns, which this releases.
/// Null: the call gave no reason, and there is no code.
fn describe_error(error: CFErrorRef) -> (Option<CFIndex>, String) {
    if error.is_null() {
        return (None, "no error from the system".to_owned());
    }
    let error = Owned(error);
    // SAFETY: `error` is a valid CFError.
    let code = unsafe { CFErrorGetCode(error.0) };
    // SAFETY: as above; the result follows the Copy rule.
    let description = unsafe { CFErrorCopyDescription(error.0) };
    let text = if description.is_null() {
        "no description".to_owned()
    } else {
        let description = Owned(description);
        // SAFETY: `description` is a live CFString.
        unsafe { text_of(description.0) }
            .unwrap_or_else(|| "a description longer than 1 KiB".to_owned())
    };
    (Some(code), format!("error {code}: {text}"))
}

/// A `CFDictionary` of `entries` (key, value), which it retains.
pub(crate) fn dictionary(entries: &[(CFTypeRef, CFTypeRef)]) -> Result<Owned, CfFailure> {
    let keys: Vec<CFTypeRef> = entries.iter().map(|(key, _)| *key).collect();
    let values: Vec<CFTypeRef> = entries.iter().map(|(_, value)| *value).collect();
    // SAFETY: `keys` and `values` each hold `entries.len()` valid CoreFoundation objects
    // that outlive the call; the two statics are the framework's standard callback tables,
    // of which only the addresses are taken. The result follows the Create rule.
    let created = unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            entries.len() as CFIndex,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    Owned::new(created, "build a dictionary", ptr::null())
}

/// A `CFData` copy of `bytes`, which are not secret.
pub(crate) fn data(bytes: &[u8], step: &'static str) -> Result<Owned, CfFailure> {
    // SAFETY: `bytes` is valid for its length and CoreFoundation copies it. The result
    // follows the Create rule.
    let created = unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), bytes.len() as CFIndex) };
    Owned::new(created, step, ptr::null())
}

/// The bytes of `data`, a `CFData`, valid while it is borrowed.
pub(crate) fn bytes(data: &Owned) -> &[u8] {
    // SAFETY: `data` owns a valid CFData reference.
    let length = usize::try_from(unsafe { CFDataGetLength(data.0) }).unwrap_or(0);
    if length == 0 {
        return &[];
    }
    // SAFETY: as above.
    let pointer = unsafe { CFDataGetBytePtr(data.0) };
    // SAFETY: the pointer covers `length` bytes for as long as the CFData lives, which the
    // borrow of `data` guarantees.
    unsafe { std::slice::from_raw_parts(pointer, length) }
}

/// A secret in a `CFData` this code made or received and alone refers to, wiped before it
/// is released.
pub(crate) struct SecretData(pub(crate) Owned);

impl SecretData {
    /// A mutable `CFData` with a copy of `secret`. Its capacity is `secret`'s length, so the
    /// one append fills it without growing it, and no copy is left behind in a freed buffer.
    pub(crate) fn copy_of(secret: &[u8], step: &'static str) -> Result<Self, CfFailure> {
        // SAFETY: a null allocator is the default one; a non-zero capacity is a fixed
        // maximum. The result follows the Create rule.
        let created = unsafe { CFDataCreateMutable(ptr::null(), secret.len() as isize) };
        let held = Self(Owned::new(created.cast_const(), step, ptr::null())?);
        // SAFETY: `created` is a valid mutable CFData and `secret` is valid for its length.
        unsafe { CFDataAppendBytes(created, secret.as_ptr(), secret.len() as isize) };
        Ok(held)
    }
}

impl Drop for SecretData {
    fn drop(&mut self) {
        let length = bytes(&self.0).len();
        if length == 0 {
            return;
        }
        // `CFDataGetBytePtr`, not `CFDataGetMutableBytePtr`: the data
        // `SecKeyCreateDecryptedData` returns is immutable, and may be a bridged `NSData`
        // that raises when asked for mutable bytes.
        let pointer = bytes(&self.0).as_ptr().cast_mut();
        // SAFETY: this value holds the only reference to the CFData: either it made it, or
        // `SecKeyCreateDecryptedData` returned it under the Create rule and nothing else
        // has seen it. Its bytes are writable heap memory that no one else reads, and the
        // pointer covers the `length` of them read above.
        unsafe { std::slice::from_raw_parts_mut(pointer, length) }.zeroize();
    }
}

/// A `CFString` of `text`.
pub(crate) fn string(text: &CStr, step: &'static str) -> Result<Owned, CfFailure> {
    // SAFETY: a NUL-terminated string that outlives the call, which copies it. The result
    // follows the Create rule.
    let created =
        unsafe { CFStringCreateWithCString(ptr::null(), text.as_ptr(), CF_STRING_ENCODING_UTF8) };
    Owned::new(created, step, ptr::null())
}

/// A `CFNumber` of the 32-bit `value`.
pub(crate) fn number(value: i32, step: &'static str) -> Result<Owned, CfFailure> {
    // SAFETY: `value` is a live i32, which `CFNumberCreate` copies. The result follows the
    // Create rule.
    let created =
        unsafe { CFNumberCreate(ptr::null(), CF_NUMBER_SINT32, (&raw const value).cast()) };
    Owned::new(created, step, ptr::null())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_holds_the_whole_text() {
        let text = "chaveiro-\u{f1}";
        let made = string_from_str(text).unwrap();
        // SAFETY: `made` is a live CFString.
        assert_eq!(unsafe { text_of(made.0) }.as_deref(), Some(text));
    }

    #[test]
    fn no_string_and_text_over_the_limit_have_no_text() {
        // SAFETY: null is allowed.
        assert_eq!(unsafe { text_of(ptr::null()) }, None, "(null)");
        let long = string_from_str(&"x".repeat(1024)).unwrap();
        // SAFETY: `long` is a live CFString.
        assert_eq!(unsafe { text_of(long.0) }, None, "(1024 bytes and a NUL)");
    }

    #[test]
    fn a_failure_is_worded_for_its_caller() {
        let refused = Owned::new(ptr::null(), "build a dictionary", ptr::null()).map(drop);
        assert_eq!(
            refused.unwrap_err().in_call_of("Keychain").to_string(),
            "(Keychain): expected to build a dictionary | received: no error from the system"
        );
    }

    #[test]
    fn a_null_object_names_the_call_that_made_it() {
        let refused = Owned::from_call(ptr::null(), "CFStringCreateWithBytes").map(drop);
        assert_eq!(
            refused.unwrap_err().to_string(),
            "(CFStringCreateWithBytes): expected an object | received: null (out of memory)"
        );
    }
}
