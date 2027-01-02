// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock with Touch ID on a Mac: the secret that wraps the vault key is kept under a
//! key of the Secure Enclave, so the enclave opens it only for the fingerprints enrolled
//! when quick unlock was turned on.
//!
//! # The construction
//!
//! Turning it on makes, for the vault, a P-256 key in the enclave with the access control
//! `biometryCurrentSet` (or, with `quick_unlock_login_password`, `biometryCurrentSet` or
//! `devicePasscode`) and a random 32-byte secret `S` here. `S` is encrypted to the key's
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
//! What is sealed is `S` followed by the vault's credential name, and unlocking checks the
//! name after decrypting. An entry copied under another vault's name then reports a failure
//! and keeps its files, where a key that is gone deletes the envelope.
//!
//! Turning quick unlock on again makes a new key before the new envelope is written, and
//! that write can fail. So each enrolment's key is kept under the challenge its envelope
//! carries, and the keys of the earlier enrolments stay until the new envelope is written
//! ([`QuickUnlockSystem::drop_other_enrolments`]) or an unlock with the newest one shows it
//! is the envelope in use. A failed write leaves the old envelope with its own key.
//!
//! A fingerprint enrolled later changes the set `biometryCurrentSet` names, the enclave
//! refuses the key, and the account reads that as a credential that is gone: the envelope
//! is deleted and the next unlock says why.
//!
//! The access control is fixed inside the key, so `quick_unlock_login_password` takes effect
//! only for a key made after it changed. Turning quick unlock on again is that: the staged
//! slots above keep the old key until the new envelope is written, and each slot records
//! which access control its key was made with. While several are kept,
//! [`QuickUnlockSystem::key_accepts_login_password`] answers for the loosest, as the old key
//! still opens the old envelope when the new one was not written.
//! A key that also opens with the Mac's login password survives a new fingerprint, so the
//! paragraph above holds only for the fingerprint-only variant.

use std::sync::Arc;

use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_core::seal::{SealError, SealingSession};
use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::credentials::CredentialStore;
use chaveiro_platform::enclave_key::{EnclaveAccess, EnclaveFailure, EnclaveKeys};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    Availability, CHALLENGE_LEN, ProviderContext, ProviderError, QuickUnlockKeyProvider,
    QuickUnlockSystem,
};
use crate::diagnostics;

/// Bytes of the secret that wraps the vault key: the length the envelope asks for at least.
const SECRET_LENGTH: usize = 32;

/// The first byte of what is stored, so a later layout can tell itself apart. Version 3 adds
/// the access control byte of each key; version 2, which has none, is read as keys made with
/// the fingerprints only, as every key of that version is.
const MATERIAL_VERSION: u8 = 3;

/// The version before the access control byte of each key.
const MATERIAL_VERSION_WITHOUT_ACCESS: u8 = 2;

/// The access control byte of a key that opens with the fingerprints enrolled when it was
/// made.
const ACCESS_FINGERPRINTS: u8 = 0;

/// The access control byte of a key that also opens with the Mac's login password.
const ACCESS_FINGERPRINTS_OR_LOGIN_PASSWORD: u8 = 1;

/// Bytes of the SHA-256 that ends what is stored.
const DIGEST_LENGTH: usize = 32;

/// How many enrolments' keys are kept at once: the one in use, and the ones made since whose
/// envelope was never written. A run of failed writes drops the oldest.
const MAX_SLOTS: usize = 3;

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

    /// As [`TouchIdSystem::new`] with the access control `access` for new keys. An
    /// enrolment whose context accepts the device's password makes its key with
    /// [`EnclaveAccess::BiometryCurrentSetOrPasscode`] whatever `access` says.
    #[must_use]
    pub fn with_access(
        keys: Arc<dyn EnclaveKeys>,
        material: Box<dyn CredentialStore>,
        access: EnclaveAccess,
    ) -> Self {
        Self { keys, material, access }
    }

    /// The access control an enrolment under `context` makes its key with.
    fn access_for(&self, context: &ProviderContext) -> EnclaveAccess {
        if context.accepts_device_password {
            EnclaveAccess::BiometryCurrentSetOrPasscode
        } else {
            self.access
        }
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

    /// Whether any key kept for `credential` takes the login password. Which envelope is in
    /// use is not known here: when writing the new one failed, the old key still opens it,
    /// so the loosest kept key is what someone with the login password might open.
    fn key_accepts_login_password(&self, credential: &str) -> Option<bool> {
        let material =
            EnclaveSecret { system: self, credential: credential.to_owned() }.material().ok()?;
        (!material.slots.is_empty())
            .then(|| material.slots.iter().any(|slot| slot.accepts_login_password))
    }

    /// Keeps only the key of the enrolment whose envelope was just written: the others
    /// open no envelope, and one of them may take the login password the user turned off.
    fn drop_other_enrolments(&self, credential: &str, challenge: &[u8; CHALLENGE_LEN]) {
        let secret = EnclaveSecret { system: self, credential: credential.to_owned() };
        let Ok(material) = secret.material() else { return };
        let Some(slot) = material.slot_for(challenge) else { return };
        if material.slots.len() == 1 {
            return;
        }
        if let Err(error) = secret.store(&Material { slots: vec![slot.clone()] }) {
            diagnostics::warning(format_args!(
                "quick unlock: the keys of earlier Touch ID enrolments were kept: {error:?}"
            ));
        }
    }
}

/// One enrolment's key: the enclave key's blob, what its public half encrypted, and the
/// challenge the envelope made by that enrolment carries, which tells at unlock which
/// enrolment the envelope belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    challenge: [u8; CHALLENGE_LEN],
    /// Whether the key was made to open with the Mac's login password too.
    accepts_login_password: bool,
    blob: Vec<u8>,
    sealed: Vec<u8>,
}

/// What is stored for a vault: the keys of its last enrolments, the newest last.
///
/// Turning quick unlock on again makes a new key before the new envelope is written, and
/// that write can fail. The earlier slot stays until an unlock shows which envelope is the
/// one in use, so a failed write leaves the old envelope with its own key, not with a new
/// key it cannot open.
#[derive(Debug, PartialEq, Eq)]
struct Material {
    slots: Vec<Slot>,
}

impl Material {
    /// `version || count || per slot: challenge || access (u8) || blob length (u16,
    /// big-endian) || ciphertext length (u16) || blob || ciphertext`, then the SHA-256 of all
    /// of that.
    fn encode(&self) -> Result<Vec<u8>, String> {
        let too_long = |what: &str, length: usize| {
            format!(
                "(Touch ID key material): expected {what} of at most {} bytes | received: {length}",
                u16::MAX
            )
        };
        let count = u8::try_from(self.slots.len()).map_err(|_| {
            format!(
                "(Touch ID key material): expected at most {MAX_SLOTS} keys | received: {}",
                self.slots.len()
            )
        })?;
        let mut stored = vec![MATERIAL_VERSION, count];
        for slot in &self.slots {
            let blob_length = u16::try_from(slot.blob.len())
                .map_err(|_| too_long("a key blob", slot.blob.len()))?;
            let sealed_length = u16::try_from(slot.sealed.len())
                .map_err(|_| too_long("a ciphertext", slot.sealed.len()))?;
            stored.extend_from_slice(&slot.challenge);
            stored.push(if slot.accepts_login_password {
                ACCESS_FINGERPRINTS_OR_LOGIN_PASSWORD
            } else {
                ACCESS_FINGERPRINTS
            });
            stored.extend_from_slice(&blob_length.to_be_bytes());
            stored.extend_from_slice(&sealed_length.to_be_bytes());
            stored.extend_from_slice(&slot.blob);
            stored.extend_from_slice(&slot.sealed);
        }
        let digest = Sha256::digest(&stored);
        stored.extend_from_slice(&digest);
        Ok(stored)
    }

    fn decode(stored: &[u8]) -> Result<Self, String> {
        let damaged = |received: &str| {
            format!(
                "(Touch ID key material): expected version {MATERIAL_VERSION} | received: {received}"
            )
        };
        let (&version, _) = stored.split_first().ok_or_else(|| damaged("nothing"))?;
        if version != MATERIAL_VERSION && version != MATERIAL_VERSION_WITHOUT_ACCESS {
            return Err(damaged(&format!("version {version}")));
        }
        let has_access_byte = version == MATERIAL_VERSION;
        // The blob is Apple's format and the framework alone can judge it, but this file is
        // ours: a cut or flipped byte is told here, and not by the framework's error for a
        // blob it does not know, which is no ground to delete anything for.
        let (body, digest) = stored
            .split_last_chunk::<DIGEST_LENGTH>()
            .ok_or_else(|| damaged("a cut-off header"))?;
        if Sha256::digest(body).as_slice() != digest {
            return Err(damaged("a checksum that does not match"));
        }
        let (_, rest) = body.split_first().ok_or_else(|| damaged("a cut-off header"))?;
        let (&count, mut rest) = rest.split_first().ok_or_else(|| damaged("a cut-off header"))?;
        if count == 0 || usize::from(count) > MAX_SLOTS {
            return Err(damaged(&format!("{count} keys")));
        }
        let mut slots = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (challenge, after) = rest
                .split_first_chunk::<CHALLENGE_LEN>()
                .ok_or_else(|| damaged("a cut-off header"))?;
            let (accepts_login_password, after) = if has_access_byte {
                let (&access, after) =
                    after.split_first().ok_or_else(|| damaged("a cut-off header"))?;
                let accepts = match access {
                    ACCESS_FINGERPRINTS => false,
                    ACCESS_FINGERPRINTS_OR_LOGIN_PASSWORD => true,
                    other => return Err(damaged(&format!("access control {other}"))),
                };
                (accepts, after)
            } else {
                (false, after)
            };
            let (blob_length, after) =
                after.split_first_chunk::<2>().ok_or_else(|| damaged("a cut-off header"))?;
            let (sealed_length, after) =
                after.split_first_chunk::<2>().ok_or_else(|| damaged("a cut-off header"))?;
            let (blob, after) = after
                .split_at_checked(usize::from(u16::from_be_bytes(*blob_length)))
                .ok_or_else(|| damaged("a blob longer than what is stored"))?;
            let (sealed, after) = after
                .split_at_checked(usize::from(u16::from_be_bytes(*sealed_length)))
                .ok_or_else(|| damaged("a ciphertext longer than what is stored"))?;
            if blob.is_empty() || sealed.is_empty() {
                return Err(damaged("a blob or a ciphertext of no bytes"));
            }
            slots.push(Slot {
                challenge: *challenge,
                accepts_login_password,
                blob: blob.to_vec(),
                sealed: sealed.to_vec(),
            });
            rest = after;
        }
        if !rest.is_empty() {
            return Err(damaged("bytes after the last key"));
        }
        Ok(Self { slots })
    }

    /// The key of the enrolment whose envelope carries `challenge`.
    fn slot_for(&self, challenge: &[u8; CHALLENGE_LEN]) -> Option<&Slot> {
        self.slots.iter().find(|slot| &slot.challenge == challenge)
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

    /// The slots kept for this vault: none when nothing, or nothing readable, is stored. A
    /// store that cannot be read is an error, so an enrolment does not drop what it cannot
    /// see.
    fn stored_slots(&self) -> Result<Vec<Slot>, ProviderError> {
        match self.material() {
            Ok(material) => Ok(material.slots),
            Err(ProviderError::CredentialGone { .. }) => Ok(Vec::new()),
            Err(other) => Err(other),
        }
    }

    fn store(&self, material: &Material) -> Result<(), ProviderError> {
        let stored = material.encode().map_err(|reason| ProviderError::Failed { reason })?;
        self.system.material.set(&self.credential, &stored).map_err(|error| ProviderError::Failed {
            reason: format!(
                "(Touch ID key material {}): expected it kept in the credential store | \
                     received: {error}",
                self.credential
            ),
        })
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
        // Not certain enough to delete the envelope for.
        EnclaveFailure::BlobUnreadable(reason) | EnclaveFailure::Failed(reason) => {
            ProviderError::Failed { reason }
        }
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
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let keys = &*self.system.keys;
        // The access control is fixed inside the key: it is chosen here, for this
        // enrolment, and the key keeps it until a new enrolment replaces the key.
        let access = self.system.access_for(context);
        let created = keys.create_key(access).map_err(provider_error)?;
        // Made in the buffer that is sealed: an array of its own would stay in this frame,
        // as dropping one wipes only the copy that was moved into the drop.
        let mut plaintext =
            Zeroizing::new(Vec::with_capacity(SECRET_LENGTH + self.credential.len()));
        plaintext.resize(SECRET_LENGTH, 0_u8);
        getrandom::fill(&mut plaintext).map_err(|error| ProviderError::Failed {
            reason: format!("(Touch ID secret): expected random bytes | received: {error}"),
        })?;
        // What is sealed names the vault after the secret, so an entry copied under another
        // vault's name is told apart from a key that is gone.
        plaintext.extend_from_slice(self.credential.as_bytes());
        let sealed = keys.encrypt(&created.blob, &plaintext).map_err(provider_error)?;
        // The decryption waits for the user, so what it has to give back is sealed until then.
        // Sealing wipes the stack of what the encryption left there.
        let failed = |error: SealError| ProviderError::Failed { reason: error.to_string() };
        let session = SealingSession::start().map_err(failed)?;
        let waiting = session.seal(&plaintext).map_err(failed)?;
        drop(plaintext);
        let opened = keys.decrypt(&created.blob, &sealed).map_err(provider_error)?;
        let expected = waiting.unseal().map_err(failed)?;
        if opened.expose() != expected.expose() {
            return Err(ProviderError::Failed {
                reason: "(Touch ID key): expected the key to open what was sealed to it | \
                         received: another value"
                    .to_owned(),
            });
        }
        // The slots of the earlier enrolments stay: the envelope of the one in use is only
        // replaced when the caller writes the new one, which can fail.
        let mut slots = self.stored_slots()?;
        slots.retain(|slot| &slot.challenge != challenge);
        slots.push(Slot {
            challenge: *challenge,
            accepts_login_password: access == EnclaveAccess::BiometryCurrentSetOrPasscode,
            blob: created.blob,
            sealed,
        });
        if slots.len() > MAX_SLOTS {
            slots.drain(..slots.len() - MAX_SLOTS);
        }
        self.store(&Material { slots })?;
        Ok(SecretBytes::new(expected.expose().iter().take(SECRET_LENGTH).copied().collect()))
    }

    /// The secret the enclave gives back, after Touch ID, for the enrolment whose envelope
    /// carries `challenge`.
    ///
    /// A key that also opens with the Mac's login password is used only while `context`
    /// allows it (`quick_unlock_login_password` in effect): one left behind after the setting
    /// was turned off, by a hand edit while the agent was stopped or a turn-off that could
    /// not change the key, is refused before the sheet shows, and the password is asked.
    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let material = self.material()?;
        if let Some(slot) = material.slot_for(challenge)
            && slot.accepts_login_password
            && !context.accepts_device_password
        {
            return Err(ProviderError::Failed {
                reason: format!(
                    "(Touch ID key {}): expected a key that opens with the fingerprints only, \
                     as quick_unlock_login_password is off | received: one that also opens \
                     with the Mac's login password; turn quick unlock off and on again",
                    self.credential
                ),
            });
        }
        let Some(slot) = material.slot_for(challenge) else {
            // Keys exist but none belongs to this envelope: it cannot open, and deleting
            // either side is for the person to decide.
            return Err(ProviderError::Failed {
                reason: format!(
                    "(Touch ID key material {}): expected a key made with this envelope's \
                     challenge | received: {} keys of other enrolments; turn quick unlock off \
                     and on again",
                    self.credential,
                    material.slots.len()
                ),
            });
        };
        let opened = self.system.keys.decrypt(&slot.blob, &slot.sealed).map_err(provider_error)?;
        let Some((secret, vault)) = opened.expose().split_at_checked(SECRET_LENGTH) else {
            return Err(ProviderError::Failed {
                reason: format!(
                    "(Touch ID key material {}): expected a sealed secret of at least \
                     {SECRET_LENGTH} bytes | received: {} bytes",
                    self.credential,
                    opened.len()
                ),
            });
        };
        if vault != self.credential.as_bytes() {
            return Err(ProviderError::Failed {
                reason: format!(
                    "(Touch ID key material {}): expected a secret sealed for this vault | \
                     received: one sealed for another entry",
                    self.credential
                ),
            });
        }
        let secret = SecretBytes::new(secret.to_vec());
        // This envelope is the one in use: the keys of the other enrolments are the ones
        // whose envelope was never written, or the one it replaced. Best effort.
        let newest = material.slots.last().is_some_and(|last| last.challenge == slot.challenge);
        if newest && material.slots.len() > 1 {
            let kept = Material { slots: vec![slot.clone()] };
            if let Err(error) = self.store(&kept) {
                diagnostics::warning(format_args!(
                    "quick unlock: the keys of earlier Touch ID enrolments were kept: {error:?}"
                ));
            }
        }
        Ok(secret)
    }

    fn forget(&self) {
        self.system.forget(&self.credential);
    }
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
