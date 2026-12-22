// SPDX-License-Identifier: GPL-3.0-or-later

//! The `SecKey` calls of the Security framework that both kinds of Secure Enclave key make:
//! the SSH keys in `enclave_key` and the session key wrapping in `sealing`.
//!
//! Each returns a [`CfFailure`] for its caller to word in its own terms.

#![allow(unsafe_code)]
// The framework's own names, kept as they are so they can be searched for in Apple's docs.
#![allow(non_upper_case_globals)]

use std::ffi::c_void;
use std::ptr;

use chaveiro_core::secret::SecretBytes;

use crate::corefoundation::{
    CFDataRef, CFDictionaryRef, CFErrorRef, CFStringRef, CfFailure, Owned, SecretData, bytes,
};

pub(crate) type SecKeyRef = *const c_void;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    pub(crate) static kSecAttrKeyType: CFStringRef;
    pub(crate) static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
    pub(crate) static kSecAttrKeySizeInBits: CFStringRef;
    pub(crate) static kSecAttrTokenID: CFStringRef;
    pub(crate) static kSecAttrTokenIDSecureEnclave: CFStringRef;
    pub(crate) static kSecPrivateKeyAttrs: CFStringRef;
    pub(crate) static kSecAttrIsPermanent: CFStringRef;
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

/// A new private key made as `parameters` say, in the Secure Enclave when they name it.
///
/// # Safety
///
/// `parameters` holds a `CFDictionary`.
pub(crate) unsafe fn create_random_key(
    parameters: &Owned,
    step: &'static str,
) -> Result<Owned, CfFailure> {
    let mut error: CFErrorRef = ptr::null();
    // SAFETY: a valid dictionary, as the caller ensures, and a writable out pointer; the
    // result and an error follow the Create rule.
    let private = unsafe { SecKeyCreateRandomKey(parameters.0, &raw mut error) };
    Owned::new(private, step, error)
}

/// The public half of `private`.
///
/// # Safety
///
/// `private` holds a `SecKey`.
pub(crate) unsafe fn copy_public_key(
    private: &Owned,
    step: &'static str,
) -> Result<Owned, CfFailure> {
    // SAFETY: a valid SecKey, as the caller ensures; the result follows the Copy rule.
    let public = unsafe { SecKeyCopyPublicKey(private.0) };
    Owned::new(public, step, ptr::null())
}

/// `plaintext` encrypted to `public` with ECIES. The `CFData` copy of the plaintext is wiped
/// before this returns; the caller owns the plaintext itself.
///
/// # Safety
///
/// `public` holds a `SecKey`.
pub(crate) unsafe fn ecies_encrypt(
    public: &Owned,
    plaintext: &[u8],
    copy_step: &'static str,
    step: &'static str,
) -> Result<Vec<u8>, CfFailure> {
    let message = SecretData::copy_of(plaintext, copy_step)?;
    let mut error: CFErrorRef = ptr::null();
    // SAFETY: the key, as the caller ensures, the algorithm constant and the data are valid
    // objects, `error` a writable out pointer; the result and an error follow the Create
    // rule.
    let encrypted = unsafe {
        SecKeyCreateEncryptedData(
            public.0,
            kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
            message.0.0,
            &raw mut error,
        )
    };
    let encrypted = Owned::new(encrypted, step, error)?;
    Ok(bytes(&encrypted).to_vec())
}

/// What `private` opens `ciphertext` to with ECIES. The call waits for the user when the
/// key's access control asks. The framework's copy of the plaintext is wiped before this
/// returns.
///
/// # Safety
///
/// `private` holds a `SecKey` and `ciphertext` a `CFData`.
pub(crate) unsafe fn ecies_decrypt(
    private: &Owned,
    ciphertext: &Owned,
    step: &'static str,
) -> Result<SecretBytes, CfFailure> {
    let mut error: CFErrorRef = ptr::null();
    // SAFETY: the key and the data, as the caller ensures, and the algorithm constant are
    // valid objects, `error` a writable out pointer; the result and an error follow the
    // Create rule.
    let decrypted = unsafe {
        SecKeyCreateDecryptedData(
            private.0,
            kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
            ciphertext.0,
            &raw mut error,
        )
    };
    let decrypted = SecretData(Owned::new(decrypted, step, error)?);
    Ok(SecretBytes::new(bytes(&decrypted.0).to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corefoundation::{data, dictionary, kCFBooleanFalse, number};

    /// A key with no token ID lives in this process only, so this needs neither a Secure
    /// Enclave nor a keychain.
    #[test]
    fn a_software_key_opens_what_is_encrypted_to_its_public_half() {
        let size = number(256, "build a test key's attributes").unwrap();
        // SAFETY: the statics are constants the framework defines; reading them copies
        // the pointer.
        let private_entries = unsafe { [(kSecAttrIsPermanent, kCFBooleanFalse)] };
        let private_attributes = dictionary(&private_entries).unwrap();
        // SAFETY: as above.
        let entries = unsafe {
            [
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrKeySizeInBits, size.0),
                (kSecPrivateKeyAttrs, private_attributes.0),
            ]
        };
        let parameters = dictionary(&entries).unwrap();
        // SAFETY: `dictionary` made it.
        let private = unsafe { create_random_key(&parameters, "create a test key") }.unwrap();
        // SAFETY: a SecKey just made.
        let public = unsafe { copy_public_key(&private, "copy its public half") }.unwrap();

        // SAFETY: a SecKey.
        let encrypted = unsafe { ecies_encrypt(&public, b"session key", "copy", "encrypt") };
        let ciphertext = data(&encrypted.unwrap(), "copy the ciphertext").unwrap();
        // SAFETY: a SecKey and a CFData.
        let opened = unsafe { ecies_decrypt(&private, &ciphertext, "decrypt") }.unwrap();
        assert_eq!(opened.expose(), b"session key");

        let garbage = data(b"not a ciphertext", "copy the garbage").unwrap();
        // SAFETY: a SecKey and a CFData.
        let refused = unsafe { ecies_decrypt(&private, &garbage, "decrypt garbage") };
        assert_eq!(refused.err().map(|failure| failure.step), Some("decrypt garbage"));
    }
}
