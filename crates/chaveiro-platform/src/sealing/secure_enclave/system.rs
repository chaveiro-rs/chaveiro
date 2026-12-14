// SPDX-License-Identifier: GPL-3.0-or-later

//! The Secure Enclave of this Mac, through the Security framework.
//!
//! `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave` and `kSecAttrIsPermanent`
//! false makes a P-256 key in the enclave that exists only as long as its reference: no
//! keychain item, so no entitlement to write one, and no access control, so nothing asks
//! the user. `SecKeyCreateEncryptedData` with
//! `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM` wraps a session key
//! to the public half; `SecKeyCreateDecryptedData` asks the enclave to unwrap it.
//!
//! No crate wraps these calls; as in `credentials::keychain`, the surface is a handful of
//! functions and constants.

#![allow(unsafe_code)]
// The framework's own names, kept as they are so they can be searched for in Apple's docs.
#![allow(non_upper_case_globals)]

use std::ffi::{CStr, c_char, c_void};
use std::ptr;

use chaveiro_core::seal::SealError;
use chaveiro_core::secret::SecretBytes;
use zeroize::Zeroize;

use super::{BACKEND, EnclaveKey, SecureEnclave};

type CFTypeRef = *const c_void;
type CFIndex = isize;
type CFErrorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDataRef = *const c_void;
type CFMutableDataRef = *mut c_void;
type CFDictionaryRef = *const c_void;
type SecKeyRef = *const c_void;

/// `kCFNumberSInt32Type`.
const CF_NUMBER_SINT32: CFIndex = 3;
/// `kCFStringEncodingUTF8`.
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

/// The callback tables of `CFDictionaryCreate`, never read here, only passed by address.
#[repr(C)]
struct CFDictionaryCallBacks {
    _opaque: [u8; 0],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CFDictionaryCallBacks;
    static kCFTypeDictionaryValueCallBacks: CFDictionaryCallBacks;
    static kCFBooleanFalse: CFTypeRef;

    fn CFRelease(object: CFTypeRef);
    fn CFDictionaryCreate(
        allocator: CFTypeRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: CFIndex,
        key_callbacks: *const CFDictionaryCallBacks,
        value_callbacks: *const CFDictionaryCallBacks,
    ) -> CFDictionaryRef;
    fn CFNumberCreate(allocator: CFTypeRef, kind: CFIndex, value: *const c_void) -> CFTypeRef;
    fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
    fn CFDataCreateMutable(allocator: CFTypeRef, capacity: CFIndex) -> CFMutableDataRef;
    fn CFDataAppendBytes(data: CFMutableDataRef, bytes: *const u8, length: CFIndex);
    fn CFDataGetLength(data: CFDataRef) -> CFIndex;
    fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
    fn CFErrorGetCode(error: CFErrorRef) -> CFIndex;
    fn CFErrorCopyDescription(error: CFErrorRef) -> CFStringRef;
    fn CFStringGetCString(
        string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> u8;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrKeyType: CFStringRef;
    static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
    static kSecAttrKeySizeInBits: CFStringRef;
    static kSecAttrTokenID: CFStringRef;
    static kSecAttrTokenIDSecureEnclave: CFStringRef;
    static kSecPrivateKeyAttrs: CFStringRef;
    static kSecAttrIsPermanent: CFStringRef;
    static kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM: CFStringRef;

    fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;
    fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;
    fn SecKeyCreateEncryptedData(
        key: SecKeyRef,
        algorithm: CFStringRef,
        plaintext: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
    fn SecKeyCreateDecryptedData(
        key: SecKeyRef,
        algorithm: CFStringRef,
        ciphertext: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
}

/// A CoreFoundation object this code owns one reference to, released on drop.
struct Owned(CFTypeRef);

// SAFETY: the objects held here (keys, data, dictionaries) are immutable once made, and
// CoreFoundation's reference counting is thread-safe; the Security framework documents
// `SecKey` operations as safe to call from any thread.
unsafe impl Send for Owned {}
// SAFETY: as above.
unsafe impl Sync for Owned {}

impl Owned {
    /// Takes over `object`, which a `Create` or `Copy` call returned. Null is the call's
    /// failure: `error`, when it set one, says why.
    fn new(object: CFTypeRef, step: &'static str, error: CFErrorRef) -> Result<Self, SealError> {
        if object.is_null() {
            return Err(SealError::Backend { backend: BACKEND, step, detail: error_text(error) });
        }
        Ok(Self(object))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `self.0` is non-null (checked in `new`) and this is the one reference
        // `new` took over, released exactly once.
        unsafe { CFRelease(self.0) };
    }
}

/// The code and text of `error`, a `CFError` the caller owns, which this releases. Null:
/// the call gave no reason.
fn error_text(error: CFErrorRef) -> String {
    if error.is_null() {
        return "no error from the system".to_owned();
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
        let mut buffer = [0 as c_char; 512];
        // SAFETY: `description` is a valid CFString and `buffer` is writable for its full
        // size; on success the function wrote a NUL-terminated string within it.
        let written = unsafe {
            CFStringGetCString(
                description.0,
                buffer.as_mut_ptr(),
                buffer.len() as CFIndex,
                CF_STRING_ENCODING_UTF8,
            )
        };
        if written == 0 {
            "a description longer than 512 bytes".to_owned()
        } else {
            // SAFETY: the call above NUL-terminated the buffer.
            unsafe { CStr::from_ptr(buffer.as_ptr()) }.to_string_lossy().into_owned()
        }
    };
    format!("error {code}: {text}")
}

/// A `CFDictionary` of `entries` (key, value), which it retains.
fn dictionary(entries: &[(CFTypeRef, CFTypeRef)]) -> Result<Owned, SealError> {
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
    Owned::new(created, "build the key's attributes", ptr::null())
}

/// A `CFData` copy of `bytes`, which are not secret.
fn data(bytes: &[u8], step: &'static str) -> Result<Owned, SealError> {
    // SAFETY: `bytes` is valid for its length and CoreFoundation copies it. The result
    // follows the Create rule.
    let created = unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), bytes.len() as CFIndex) };
    Owned::new(created, step, ptr::null())
}

/// The bytes of `data`, a `CFData`, valid while it is borrowed.
fn bytes(data: &Owned) -> &[u8] {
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
struct SecretData(Owned);

impl SecretData {
    /// A mutable `CFData` with a copy of `secret`. Its capacity is `secret`'s length, so the
    /// one append fills it without growing it, and no copy is left behind in a freed buffer.
    fn copy_of(secret: &[u8]) -> Result<Self, SealError> {
        // SAFETY: a null allocator is the default one; a non-zero capacity is a fixed
        // maximum. The result follows the Create rule.
        let created = unsafe { CFDataCreateMutable(ptr::null(), secret.len() as CFIndex) };
        let held = Self(Owned::new(created.cast_const(), "copy the session key", ptr::null())?);
        // SAFETY: `created` is a valid mutable CFData and `secret` is valid for its length.
        unsafe { CFDataAppendBytes(created, secret.as_ptr(), secret.len() as CFIndex) };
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

/// The Secure Enclave of this Mac.
pub(in crate::sealing) struct SystemSecureEnclave;

impl SecureEnclave for SystemSecureEnclave {
    fn create_key(&self) -> Result<Box<dyn EnclaveKey>, SealError> {
        Ok(Box::new(SystemEnclaveKey::create()?))
    }
}

/// An ephemeral key in the enclave and its public half.
struct SystemEnclaveKey {
    private: Owned,
    public: Owned,
}

impl SystemEnclaveKey {
    fn create() -> Result<Self, SealError> {
        let size: i32 = 256;
        // SAFETY: `size` is a live i32, which `CFNumberCreate` copies. The result follows
        // the Create rule.
        let size =
            unsafe { CFNumberCreate(ptr::null(), CF_NUMBER_SINT32, (&raw const size).cast()) };
        let size = Owned::new(size, "build the key's attributes", ptr::null())?;
        // Not permanent: no keychain item. No `kSecAttrAccessControl`: nothing to prompt for.
        // SAFETY: the statics are constants the framework defines, valid for the whole
        // process; reading them copies the pointer.
        let private_entries = unsafe { [(kSecAttrIsPermanent, kCFBooleanFalse)] };
        let private_attributes = dictionary(&private_entries)?;
        // SAFETY: as above.
        let entries = unsafe {
            [
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrTokenID, kSecAttrTokenIDSecureEnclave),
                (kSecAttrKeySizeInBits, size.0),
                (kSecPrivateKeyAttrs, private_attributes.0),
            ]
        };
        let parameters = dictionary(&entries)?;

        let mut error: CFErrorRef = ptr::null();
        // SAFETY: `parameters` is a valid dictionary and `error` a writable out pointer; the
        // result follows the Create rule, and so does an error it sets.
        let private = unsafe { SecKeyCreateRandomKey(parameters.0, &raw mut error) };
        let private = Owned::new(private, "create a key in the Secure Enclave", error)?;
        // SAFETY: `private` is a valid SecKey; the result follows the Copy rule.
        let public = unsafe { SecKeyCopyPublicKey(private.0) };
        let public = Owned::new(public, "copy the Secure Enclave key's public half", ptr::null())?;
        Ok(Self { private, public })
    }
}

impl EnclaveKey for SystemEnclaveKey {
    fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, SealError> {
        let plaintext = SecretData::copy_of(key)?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: the key, the algorithm constant and the data are valid objects, `error` a
        // writable out pointer; the result and an error follow the Create rule.
        let wrapped = unsafe {
            SecKeyCreateEncryptedData(
                self.public.0,
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                plaintext.0.0,
                &raw mut error,
            )
        };
        let wrapped = Owned::new(wrapped, "wrap the session key", error)?;
        Ok(bytes(&wrapped).to_vec())
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<SecretBytes, SealError> {
        let ciphertext = data(wrapped, "decrypt the session key in the Secure Enclave")?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: as in `wrap`, with the private key, which the enclave uses.
        let opened = unsafe {
            SecKeyCreateDecryptedData(
                self.private.0,
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                ciphertext.0,
                &raw mut error,
            )
        };
        let opened =
            SecretData(Owned::new(opened, "decrypt the session key in the Secure Enclave", error)?);
        Ok(SecretBytes::new(bytes(&opened.0).to_vec()))
    }
}

#[cfg(test)]
mod tests;
