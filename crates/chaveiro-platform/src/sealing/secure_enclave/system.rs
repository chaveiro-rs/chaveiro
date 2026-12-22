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
//! The calls it shares with the SSH keys of the enclave are in `crate::sec_key` and
//! `crate::corefoundation`.

#![allow(unsafe_code)]
// The framework's own names, kept as they are so they can be searched for in Apple's docs.
#![allow(non_upper_case_globals)]

use chaveiro_core::seal::SealError;
use chaveiro_core::secret::SecretBytes;

use super::{BACKEND, EnclaveKey, SecureEnclave};
use crate::corefoundation::{CfFailure, Owned, data, dictionary, kCFBooleanFalse, number};
use crate::sec_key::{
    copy_public_key, create_random_key, ecies_decrypt, ecies_encrypt, kSecAttrIsPermanent,
    kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID,
    kSecAttrTokenIDSecureEnclave, kSecPrivateKeyAttrs,
};

impl From<CfFailure> for SealError {
    fn from(failure: CfFailure) -> Self {
        Self::Backend { backend: BACKEND, step: failure.step, detail: failure.detail }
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

// SAFETY: both are `SecKey`s, immutable once made; CoreFoundation's reference counting is
// thread-safe and the Security framework documents `SecKey` operations as safe to call from
// any thread.
unsafe impl Send for SystemEnclaveKey {}
// SAFETY: as above.
unsafe impl Sync for SystemEnclaveKey {}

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

        // SAFETY: `dictionary` made `parameters`.
        let private =
            unsafe { create_random_key(&parameters, "create a key in the Secure Enclave") }?;
        // SAFETY: a SecKey just made.
        let public =
            unsafe { copy_public_key(&private, "copy the Secure Enclave key's public half") }?;
        Ok(Self { private, public })
    }
}

impl EnclaveKey for SystemEnclaveKey {
    fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, SealError> {
        // SAFETY: `public` holds the SecKey `create` copied.
        let wrapped = unsafe {
            ecies_encrypt(&self.public, key, "copy the session key", "wrap the session key")
        }?;
        Ok(wrapped)
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<SecretBytes, SealError> {
        let step = "decrypt the session key in the Secure Enclave";
        let ciphertext = data(wrapped, step)?;
        // SAFETY: `private` holds the SecKey `create` made and `data` gave a CFData.
        Ok(unsafe { ecies_decrypt(&self.private, &ciphertext, step) }?)
    }
}

#[cfg(test)]
mod tests;
