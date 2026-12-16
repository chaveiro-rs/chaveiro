// SPDX-License-Identifier: GPL-3.0-or-later

//! The Secure Enclave's SSH keys through the Security framework.
//!
//! - Making a key: `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`, a private key
//!   that is not permanent (no keychain item, so no entitlement) and an access control of
//!   `kSecAccessControlPrivateKeyUsage` plus the user presence or biometry flag asked for.
//!   The blob is the `kSecAttrTokenOID` ("toid") of the key's attributes.
//! - Loading a key: `SecKeyCreateWithData` with the blob as `kSecAttrTokenOID` and the token
//!   attributes. The data argument is ignored once a token ID is given; without the OID the
//!   call would silently make a new key, so a blob that is not accepted is a refusal, and a
//!   key loaded from it is compared with the public half the caller expects.
//! - Signing: `SecKeyCreateSignature` with `kSecKeyAlgorithmECDSASignatureMessageX962SHA256`.
//!
//! `kSecAttrTokenOID` is not in the public SDK headers; its value, "toid", is the one the
//! open source Security framework defines.

#![allow(unsafe_code)]
// The framework's own names, kept as they are so they can be searched for in Apple's docs.
#![allow(non_upper_case_globals)]

use std::ffi::c_void;
use std::ptr;

use chaveiro_core::secret::SecretBytes;

use super::{
    CreatedEnclaveKey, EnclaveAccess, EnclaveFailure, EnclaveKeys, P256_POINT_LENGTH,
    blob_shape_failure, decryption_failure, load_failure, signing_failure,
};
use crate::corefoundation::{
    CFDataRef, CFDictionaryGetValue, CFDictionaryRef, CFErrorRef, CFRetain, CFStringRef, CFTypeRef,
    CfFailure, Owned, SecretData, bytes, data, dictionary, kCFBooleanFalse, number, string,
};

type SecKeyRef = *const c_void;
type SecAccessControlRef = *const c_void;

/// `kSecAccessControlUserPresence`.
const ACCESS_USER_PRESENCE: usize = 1 << 0;
/// `kSecAccessControlBiometryCurrentSet`.
const ACCESS_BIOMETRY_CURRENT_SET: usize = 1 << 3;
/// `kSecAccessControlDevicePasscode`.
const ACCESS_DEVICE_PASSCODE: usize = 1 << 4;
/// `kSecAccessControlOr`: any one of the constraints is enough.
const ACCESS_OR: usize = 1 << 14;
/// `kSecAccessControlPrivateKeyUsage`: the key may be used for signing in the enclave.
const ACCESS_PRIVATE_KEY_USAGE: usize = 1 << 30;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrKeyType: CFStringRef;
    static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
    static kSecAttrKeyClass: CFStringRef;
    static kSecAttrKeyClassPrivate: CFStringRef;
    static kSecAttrKeySizeInBits: CFStringRef;
    static kSecAttrTokenID: CFStringRef;
    static kSecAttrTokenIDSecureEnclave: CFStringRef;
    static kSecPrivateKeyAttrs: CFStringRef;
    static kSecAttrIsPermanent: CFStringRef;
    static kSecAttrAccessControl: CFStringRef;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFTypeRef;
    static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: CFStringRef;
    static kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM: CFStringRef;

    fn SecAccessControlCreateWithFlags(
        allocator: CFTypeRef,
        protection: CFTypeRef,
        flags: usize,
        error: *mut CFErrorRef,
    ) -> SecAccessControlRef;
    fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;
    fn SecKeyCreateWithData(
        key_data: CFDataRef,
        attributes: CFDictionaryRef,
        error: *mut CFErrorRef,
    ) -> SecKeyRef;
    fn SecKeyCopyAttributes(key: SecKeyRef) -> CFDictionaryRef;
    fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;
    fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;
    fn SecKeyCreateSignature(
        key: SecKeyRef,
        algorithm: CFStringRef,
        data_to_sign: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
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

/// The Secure Enclave of this Mac.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEnclaveKeys;

/// The `kSecAttrTokenOID` attribute: a key's wrapped blob.
fn token_oid_attribute() -> Result<Owned, CfFailure> {
    string(c"toid", "name the key's blob attribute")
}

impl SystemEnclaveKeys {
    /// The public half of `private`, as the SEC1 point.
    fn public_point_of(private: &Owned) -> Result<Vec<u8>, CfFailure> {
        // SAFETY: `private` is a valid SecKey; the result follows the Copy rule.
        let public = unsafe { SecKeyCopyPublicKey(private.0) };
        let public = Owned::new(public, "copy the key's public half", ptr::null())?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: a valid SecKey and a writable out pointer; the result and an error follow
        // the Create rule.
        let exported = unsafe { SecKeyCopyExternalRepresentation(public.0, &raw mut error) };
        let exported = Owned::new(exported, "export the key's public half", error)?;
        Ok(bytes(&exported).to_vec())
    }

    /// The key of a blob the caller will encrypt or decrypt with. A load that fails for any
    /// other reason than a blob that is no key must not read as a key that is gone: the
    /// caller deletes the envelope for that.
    fn load_for_use(blob: &[u8]) -> Result<Owned, EnclaveFailure> {
        if let Some(refusal) = blob_shape_failure(blob) {
            return Err(refusal);
        }
        Self::load(blob).map_err(|failure| load_failure(failure.code, failure.to_string()))
    }

    /// The key the blob gives back.
    fn load(blob: &[u8]) -> Result<Owned, CfFailure> {
        let key_data = data(blob, "wrap the key's blob")?;
        let oid = token_oid_attribute()?;
        // SAFETY: the statics are constants the framework defines, valid for the whole
        // process; reading them copies the pointer.
        let entries = unsafe {
            [
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrKeyClass, kSecAttrKeyClassPrivate),
                (kSecAttrTokenID, kSecAttrTokenIDSecureEnclave),
                (oid.0, key_data.0),
            ]
        };
        let attributes = dictionary(&entries)?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: `key_data` and `attributes` are valid objects and `error` a writable out
        // pointer; the result and an error follow the Create rule.
        let key = unsafe { SecKeyCreateWithData(key_data.0, attributes.0, &raw mut error) };
        Owned::new(key, "load the key from its blob", error)
    }
}

impl EnclaveKeys for SystemEnclaveKeys {
    fn create_key(&self, access: EnclaveAccess) -> Result<CreatedEnclaveKey, EnclaveFailure> {
        let no_enclave = |failure: CfFailure| EnclaveFailure::NoEnclave(failure.to_string());
        let flags = ACCESS_PRIVATE_KEY_USAGE
            | match access {
                EnclaveAccess::UserPresence => ACCESS_USER_PRESENCE,
                EnclaveAccess::BiometryCurrentSet => ACCESS_BIOMETRY_CURRENT_SET,
                EnclaveAccess::BiometryCurrentSetOrPasscode => {
                    ACCESS_BIOMETRY_CURRENT_SET | ACCESS_DEVICE_PASSCODE | ACCESS_OR
                }
                EnclaveAccess::Unprompted => 0,
            };
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: the protection is a constant of the framework; `error` is a writable out
        // pointer; the result and an error follow the Create rule.
        let control = unsafe {
            SecAccessControlCreateWithFlags(
                ptr::null(),
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                flags,
                &raw mut error,
            )
        };
        let control =
            Owned::new(control, "make the key's access control", error).map_err(no_enclave)?;
        let size = number(256, "build the key's attributes").map_err(no_enclave)?;
        // Not permanent: no keychain item, so no entitlement. The access control is inside
        // the key's blob, and the enclave enforces it.
        // SAFETY: the statics are constants the framework defines; reading them copies
        // the pointer.
        let private_entries =
            unsafe { [(kSecAttrIsPermanent, kCFBooleanFalse), (kSecAttrAccessControl, control.0)] };
        let private_attributes = dictionary(&private_entries).map_err(no_enclave)?;
        // SAFETY: as above.
        let entries = unsafe {
            [
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrTokenID, kSecAttrTokenIDSecureEnclave),
                (kSecAttrKeySizeInBits, size.0),
                (kSecPrivateKeyAttrs, private_attributes.0),
            ]
        };
        let parameters = dictionary(&entries).map_err(no_enclave)?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: `parameters` is a valid dictionary and `error` a writable out pointer; the
        // result and an error follow the Create rule.
        let private = unsafe { SecKeyCreateRandomKey(parameters.0, &raw mut error) };
        let private =
            Owned::new(private, "create a key in the Secure Enclave", error).map_err(no_enclave)?;

        // SAFETY: `private` is a valid SecKey; the result follows the Copy rule.
        let attributes = unsafe { SecKeyCopyAttributes(private.0) };
        let attributes =
            Owned::new(attributes, "copy the key's attributes", ptr::null()).map_err(no_enclave)?;
        let oid = token_oid_attribute().map_err(no_enclave)?;
        // SAFETY: both are valid; the value, if any, is borrowed from the dictionary, which
        // outlives its use below.
        let blob = unsafe { CFDictionaryGetValue(attributes.0, oid.0) };
        if blob.is_null() {
            return Err(EnclaveFailure::NoEnclave(
                "(Secure Enclave key): expected a kSecAttrTokenOID blob in the key's attributes | received: none".to_owned(),
            ));
        }
        // SAFETY: the dictionary's value is a CFData it retains; taking a reference of our own
        // keeps it valid while the bytes are copied.
        let blob = Owned(unsafe { CFRetain(blob) });
        let blob = bytes(&blob).to_vec();
        let public_point = Self::public_point_of(&private).map_err(no_enclave)?;
        if public_point.len() != P256_POINT_LENGTH {
            return Err(EnclaveFailure::NoEnclave(format!(
                "(Secure Enclave key): expected a {P256_POINT_LENGTH}-byte P-256 point | received: {} bytes",
                public_point.len()
            )));
        }
        Ok(CreatedEnclaveKey { blob, public_point })
    }

    fn public_point(&self, blob: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        let rejected = |failure: CfFailure| EnclaveFailure::BlobRejected(failure.to_string());
        let key = Self::load(blob).map_err(rejected)?;
        Self::public_point_of(&key).map_err(rejected)
    }

    fn encrypt(&self, blob: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        let private = Self::load_for_use(blob)?;
        let failed = |failure: CfFailure| EnclaveFailure::Failed(failure.to_string());
        // SAFETY: `private` is a valid SecKey; the result follows the Copy rule.
        let public = unsafe { SecKeyCopyPublicKey(private.0) };
        let public =
            Owned::new(public, "copy the key's public half", ptr::null()).map_err(failed)?;
        // Wiped once the call returns: the enclave's caller owns the secret, not this copy.
        let message = SecretData::copy_of(plaintext, "copy the data to encrypt").map_err(failed)?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: the key, the algorithm constant and the data are valid objects, `error` a
        // writable out pointer; the result and an error follow the Create rule.
        let encrypted = unsafe {
            SecKeyCreateEncryptedData(
                public.0,
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                message.0.0,
                &raw mut error,
            )
        };
        let encrypted =
            Owned::new(encrypted, "encrypt to the Secure Enclave key", error).map_err(failed)?;
        Ok(bytes(&encrypted).to_vec())
    }

    fn decrypt(&self, blob: &[u8], ciphertext: &[u8]) -> Result<SecretBytes, EnclaveFailure> {
        let key = Self::load_for_use(blob)?;
        let encrypted = data(ciphertext, "copy the data to decrypt")
            .map_err(|failure| EnclaveFailure::Failed(failure.to_string()))?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: as in `encrypt`, with the private key, which the enclave uses; the call
        // waits for the user when the key's access control asks.
        let decrypted = unsafe {
            SecKeyCreateDecryptedData(
                key.0,
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                encrypted.0,
                &raw mut error,
            )
        };
        let decrypted = Owned::new(decrypted, "decrypt with the Secure Enclave key", error)
            .map_err(|failure| decryption_failure(failure.code, &failure.detail))?;
        // The framework's copy is wiped when `decrypted` drops, after the one `SecretBytes`
        // keeps.
        let decrypted = SecretData(decrypted);
        Ok(SecretBytes::new(bytes(&decrypted.0).to_vec()))
    }

    fn sign(&self, blob: &[u8], to_sign: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        let key = Self::load(blob)
            .map_err(|failure| EnclaveFailure::BlobRejected(failure.to_string()))?;
        let message = data(to_sign, "copy the data to sign")
            .map_err(|failure| EnclaveFailure::Failed(failure.to_string()))?;
        let mut error: CFErrorRef = ptr::null();
        // SAFETY: the key, the algorithm constant and the data are valid objects, `error` a
        // writable out pointer; the result and an error follow the Create rule. The call
        // waits for the user when the key's access control asks.
        let signature = unsafe {
            SecKeyCreateSignature(
                key.0,
                kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                message.0,
                &raw mut error,
            )
        };
        let signature = Owned::new(signature, "sign with the Secure Enclave key", error)
            .map_err(|failure| signing_failure(failure.code, &failure.detail))?;
        Ok(bytes(&signature).to_vec())
    }
}

#[cfg(test)]
mod tests;
