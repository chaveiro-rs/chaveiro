// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock with Touch ID on a Mac: the secret that wraps the vault key is kept under a
//! key of the Secure Enclave, so the enclave opens it only for the fingerprints enrolled
//! when quick unlock was turned on.
//!
//! # The construction
//!
//! Turning it on makes, for the vault, a P-256 key in the enclave with the access control
//! `biometryCurrentSet` and a random 32-byte secret `S` here. `S` is encrypted to the key's
//! public half and the pair is stored: the key's wrapped blob (`chaveiro_platform::enclave_key`
//! explains why that needs no keychain item and no entitlement) and the ciphertext. Opening
//! the vault decrypts the ciphertext in the enclave, which asks for Touch ID, and the
//! provider hands `S` to the envelope the account already keeps: it derives the key that
//! wraps the vault key from `S` as it does from a Windows Hello signature, with the same
//! age and unlock limits, proof record and refusals.
//!
//! The encryption is the one `SecKeyCreateEncryptedData` offers for an enclave key,
//! `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`: ECIES in the
//! variant of SEC 1 v2, section 5.1 (an ephemeral key, cofactor ECDH, the X9.63 KDF with
//! SHA-256, AES-GCM with a variable-length IV). Apple documents it under "Using keys for
//! encryption" and "Protecting keys with the Secure Enclave"; the construction is the
//! DHIES/ECIES of Abdalla, Bellare and Rogaway, and ISO/IEC 18033-2 standardises it. The
//! encryption needs only the public half, so nothing is asked at enrolment until the one
//! decryption that proves it works; the decryption runs in the enclave, where the access
//! control is enforced.
//!
//! A plain ECDH agreement of the enclave key with a stored public point would give no
//! secret: anyone who reads the stored point and the key's public half computes the same
//! agreement without the enclave. Encrypting a random `S` to the key makes the enclave the
//! only place `S` can be read, and nothing here depends on the signature scheme being
//! deterministic, which an ECDSA signature does not promise.
//!
//! # Where it is kept, and what undoes it
//!
//! The blob and the ciphertext are no secret off this Mac's enclave, and they are stored as
//! the Windows Hello key's name is: in the credential store, under the vault's quick unlock
//! credential name. A vault has its own name, so two vaults have two keys, and the secret
//! of one opens nothing of the other. Anything that deletes the envelope deletes them
//! ([`QuickUnlockSystem::forget`]); the enclave key itself is not permanent, so nothing
//! else is left to delete.
//!
//! A fingerprint enrolled later changes the set `biometryCurrentSet` names, the enclave
//! refuses the key, and the account reads that as a credential that is gone: the envelope
//! is deleted and the next unlock says why.

use std::sync::Arc;

use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::credentials::CredentialStore;
use chaveiro_platform::enclave_key::{EnclaveAccess, EnclaveFailure, EnclaveKeys};
use zeroize::Zeroizing;

use super::{
    Availability, CHALLENGE_LEN, ProviderContext, ProviderError, QuickUnlockKeyProvider,
    QuickUnlockSystem,
};
use crate::diagnostics;

/// Bytes of the secret that wraps the vault key: the length the envelope asks for at least.
const SECRET_LENGTH: usize = 32;

/// The first byte of what is stored, so a later layout can tell itself apart.
const MATERIAL_VERSION: u8 = 1;

/// What the line the dialog shows says when a key no longer opens, as after a new
/// fingerprint.
pub(crate) const TURNED_OFF_NOTICE: &str = "Quick unlock turned off: Touch ID no longer opens its \
    key, as after a new fingerprint. Turn it on again once unlocked.";

/// Touch ID on this Mac: where the key of each vault is kept, and the enclave that holds it.
pub struct TouchIdSystem {
    keys: Arc<dyn EnclaveKeys>,
    material: Box<dyn CredentialStore>,
    access: EnclaveAccess,
}

impl TouchIdSystem {
    /// Keys made in `keys`, their blobs and ciphertexts kept in `material`. A key opens for
    /// the fingerprints enrolled now, and for nothing else.
    #[must_use]
    pub fn new(keys: Arc<dyn EnclaveKeys>, material: Box<dyn CredentialStore>) -> Self {
        Self::with_access(keys, material, EnclaveAccess::BiometryCurrentSet)
    }

    /// As [`TouchIdSystem::new`] with the access control `access` for new keys.
    #[must_use]
    pub fn with_access(
        keys: Arc<dyn EnclaveKeys>,
        material: Box<dyn CredentialStore>,
        access: EnclaveAccess,
    ) -> Self {
        Self { keys, material, access }
    }
}

impl std::fmt::Debug for TouchIdSystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TouchIdSystem").field("access", &self.access).finish_non_exhaustive()
    }
}

impl QuickUnlockSystem for TouchIdSystem {
    /// Always: the enclave says at the enrolment whether it can make the key, and the
    /// biometry at the prompt.
    fn ready(&self) -> Result<(), String> {
        Ok(())
    }

    fn availability(&self) -> Availability {
        Availability::Available
    }

    fn forget(&self, name: &str) {
        if let Err(error) = self.material.delete(name) {
            diagnostics::warning(format_args!(
                "quick unlock: the Touch ID key material {name} could not be deleted: {error}"
            ));
        }
    }

    fn mechanism(&self) -> Mechanism {
        Mechanism::TouchId
    }

    fn runs_in_daemon(&self) -> bool {
        true
    }

    fn local_provider(&self, credential: &str) -> Option<Box<dyn QuickUnlockKeyProvider + '_>> {
        Some(Box::new(EnclaveSecret { system: self, credential: credential.to_owned() }))
    }
}

/// What is stored for a vault: the enclave key's blob and what its public half encrypted.
#[derive(Debug, PartialEq, Eq)]
struct Material {
    blob: Vec<u8>,
    sealed: Vec<u8>,
}

impl Material {
    /// `version || blob length (u16, big-endian) || blob || ciphertext`.
    fn encode(&self) -> Result<Vec<u8>, String> {
        let length = u16::try_from(self.blob.len()).map_err(|_| {
            format!(
                "(Touch ID key material): expected a key blob of at most {} bytes | received: {}",
                u16::MAX,
                self.blob.len()
            )
        })?;
        let mut stored = vec![MATERIAL_VERSION];
        stored.extend_from_slice(&length.to_be_bytes());
        stored.extend_from_slice(&self.blob);
        stored.extend_from_slice(&self.sealed);
        Ok(stored)
    }

    fn decode(stored: &[u8]) -> Result<Self, String> {
        let damaged = |received: &str| {
            format!(
                "(Touch ID key material): expected version {MATERIAL_VERSION} | received: {received}"
            )
        };
        let (&version, rest) = stored.split_first().ok_or_else(|| damaged("nothing"))?;
        if version != MATERIAL_VERSION {
            return Err(damaged(&format!("version {version}")));
        }
        let (&length, rest) =
            rest.split_first_chunk::<2>().ok_or_else(|| damaged("a cut-off header"))?;
        let length = usize::from(u16::from_be_bytes(length));
        let (blob, sealed) = rest
            .split_at_checked(length)
            .ok_or_else(|| damaged("a blob longer than what is stored"))?;
        if blob.is_empty() || sealed.is_empty() {
            return Err(damaged("a blob or a ciphertext of no bytes"));
        }
        Ok(Self { blob: blob.to_vec(), sealed: sealed.to_vec() })
    }
}

/// The provider of one vault's quick unlock: the secret behind the enclave key stored under
/// `credential`.
struct EnclaveSecret<'system> {
    system: &'system TouchIdSystem,
    credential: String,
}

impl EnclaveSecret<'_> {
    /// The key material of this vault, or why there is none: a store that cannot be read is
    /// a call that may work later, a missing or damaged entry is a key that is gone.
    fn material(&self) -> Result<Material, ProviderError> {
        let stored = self.system.material.get(&self.credential).map_err(|error| {
            ProviderError::Unavailable {
                reason: format!(
                    "(Touch ID key material {}): expected it read from the credential store | \
                     received: {error}",
                    self.credential
                ),
            }
        })?;
        let Some(stored) = stored else {
            return Err(ProviderError::CredentialGone {
                reason: format!(
                    "(Touch ID key material {}): expected the key made when quick unlock was \
                     turned on | received: none",
                    self.credential
                ),
            });
        };
        Material::decode(stored.expose()).map_err(|reason| ProviderError::CredentialGone { reason })
    }
}

/// What the provider says of an enclave failure: a cancelled prompt and a fingerprint that
/// did not match leave the envelope be, a key the enclave no longer opens deletes it.
fn provider_error(failure: EnclaveFailure) -> ProviderError {
    match failure {
        EnclaveFailure::NoEnclave(reason) => ProviderError::Unavailable { reason },
        EnclaveFailure::Cancelled(_) => ProviderError::Cancelled,
        EnclaveFailure::NotAuthenticated(reason) => ProviderError::Unavailable {
            reason: format!(
                "{reason}; a fingerprint enrolled since quick unlock was turned on makes it \
                 turn itself off at the next unlock"
            ),
        },
        EnclaveFailure::BlobRejected(reason) => ProviderError::CredentialGone { reason },
        EnclaveFailure::Failed(reason) => ProviderError::Failed { reason },
    }
}

impl QuickUnlockKeyProvider for EnclaveSecret<'_> {
    fn availability(&self) -> Availability {
        Availability::Available
    }

    /// A new key and a new secret, replacing the vault's earlier ones. One decryption proves
    /// the key opens what was sealed to it before anything is stored, so a Mac whose
    /// enclave or Touch ID does not work says so now, and the user sees the prompt once
    /// while turning quick unlock on.
    fn enrol(
        &self,
        _challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let keys = &*self.system.keys;
        let created = keys.create_key(self.system.access).map_err(provider_error)?;
        let mut secret = Zeroizing::new([0_u8; SECRET_LENGTH]);
        getrandom::fill(&mut *secret).map_err(|error| ProviderError::Failed {
            reason: format!("(Touch ID secret): expected random bytes | received: {error}"),
        })?;
        let sealed = keys.encrypt(&created.blob, &*secret).map_err(provider_error)?;
        let opened = keys.decrypt(&created.blob, &sealed).map_err(provider_error)?;
        if opened.expose() != secret.as_slice() {
            return Err(ProviderError::Failed {
                reason: "(Touch ID key): expected the key to open what was sealed to it | \
                         received: another value"
                    .to_owned(),
            });
        }
        let stored = Material { blob: created.blob, sealed }
            .encode()
            .map_err(|reason| ProviderError::Failed { reason })?;
        self.system.material.set(&self.credential, &stored).map_err(|error| {
            ProviderError::Failed {
                reason: format!(
                    "(Touch ID key material {}): expected it kept in the credential store | \
                     received: {error}",
                    self.credential
                ),
            }
        })?;
        Ok(SecretBytes::new(secret.to_vec()))
    }

    /// The secret the enclave gives back, after Touch ID. The challenge is not used: the
    /// envelope's own key derivation mixes it in, and the secret is the vault's.
    fn derive(
        &self,
        _challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let Material { blob, sealed } = self.material()?;
        self.system.keys.decrypt(&blob, &sealed).map_err(provider_error)
    }

    fn forget(&self) {
        self.system.forget(&self.credential);
    }
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
