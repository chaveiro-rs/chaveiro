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
//! The CoreFoundation calls it shares with the SSH keys of the enclave are in
//! `crate::corefoundation`; the Security framework's surface is a handful of functions and
//! constants, as in `credentials::keychain`.

#![allow(unsafe_code)]
// The framework's own names, kept as they are so they can be searched for in Apple's docs.
#![allow(non_upper_case_globals)]

use std::ffi::c_void;
use std::ptr;

use chaveiro_core::seal::SealError;
use chaveiro_core::secret::SecretBytes;
use zeroize::Zeroize;

use super::{BACKEND, EnclaveKey, SecureEnclave};
use crate::corefoundation::{
    CFDataAppendBytes, CFDataCreateMutable, CFDataRef, CFDictionaryRef, CFErrorRef, CFStringRef,
    CfFailure, Owned, bytes, data, dictionary, kCFBooleanFalse, number,
};

type SecKeyRef = *const c_void;

impl From<CfFailure> for SealError {
    fn from(failure: CfFailure) -> Self {
        Self::Backend { backend: BACKEND, step: failure.step, detail: failure.detail }
    }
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

/// A secret in a `CFData` this code made or received and alone refers to, wiped before it
/// is released.
struct SecretData(Owned);

impl SecretData {
    /// A mutable `CFData` with a copy of `secret`. Its capacity is `secret`'s length, so the
    /// one append fills it without growing it, and no copy is left behind in a freed buffer.
    fn copy_of(secret: &[u8]) -> Result<Self, SealError> {
        // SAFETY: a null allocator is the default one; a non-zero capacity is a fixed
        // maximum. The result follows the Create rule.
        let created = unsafe { CFDataCreateMutable(ptr::null(), secret.len() as isize) };
        let held = Self(Owned::new(created.cast_const(), "copy the session key", ptr::null())?);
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
        let size = number(256, "build the key's attributes")?;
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
