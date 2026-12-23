// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock with a TPM PIN on Linux: the secret that wraps the vault key is sealed in
//! the TPM behind a PIN, so the TPM gives it back only for that PIN, and counts wrong ones
//! toward its lockout.
//!
//! Turning it on draws a random 32-byte secret `S` here and seals `SHA-256(name) || S`,
//! where `name` is the vault's quick unlock credential, so a blob copied under another
//! vault's name is told apart. The sealed blob is no secret off this TPM and is kept in the
//! credential store under `name`. `S` plays the part of the Windows Hello signature in the
//! envelope the account keeps, with the same limits and proof record.
//!
//! The PIN is asked by the daemon in its own dialog, lent to one provider for one call and
//! wiped when that provider is dropped. It is never stored.
//!
//! As with Touch ID ([`super::touch_id`]), turning it on again seals a new blob before the
//! new envelope is written, so the blobs of earlier enrolments stay under the challenge
//! their envelope carries until the new one is written.

use std::sync::Arc;

use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::credentials::CredentialStore;
use chaveiro_platform::tpm::{TpmFailure, TpmSealer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    Availability, CHALLENGE_LEN, ProviderContext, ProviderError, QuickUnlockKeyProvider,
    QuickUnlockSystem,
};
use crate::diagnostics;

/// What a provider says of a PIN the TPM did not take, so the dialog can ask again.
pub(crate) const WRONG_PIN: &str = "the PIN is not the right one";

/// Bytes of the secret that wraps the vault key.
const SECRET_LENGTH: usize = 32;

/// The first byte of what is stored, so a later layout can tell itself apart.
const MATERIAL_VERSION: u8 = 1;

/// How many enrolments' blobs are kept at once, as for Touch ID.
const MAX_SLOTS: usize = 3;

/// Opens the TPM, asked each time it is used: a TPM or the right to use it can come and go.
pub type OpenTpm = Arc<dyn Fn() -> Result<Arc<dyn TpmSealer>, TpmFailure> + Send + Sync>;

/// The TPM of this machine and where each vault's sealed blob is kept.
pub struct TpmPinSystem {
    open: OpenTpm,
    material: Box<dyn CredentialStore>,
}

impl TpmPinSystem {
    /// Secrets sealed by the TPM `open` gives, their blobs kept in `material`.
    #[must_use]
    pub fn new(open: OpenTpm, material: Box<dyn CredentialStore>) -> Self {
        Self { open, material }
    }

    /// The blobs kept for `name`, newest last: a store that cannot be read is a call that
    /// may work later, a missing or damaged entry is a key that is gone.
    fn slots(&self, name: &str) -> Result<Vec<Slot>, ProviderError> {
        let stored = self.material.get(name).map_err(|error| ProviderError::Unavailable {
            reason: format!(
                "(TPM quick unlock {name}): expected it read from the credential store | \
                 received: {error}"
            ),
        })?;
        let gone = |received: &str| ProviderError::CredentialGone {
            reason: format!(
                "(TPM quick unlock {name}): expected the secret sealed when quick unlock was \
                 turned on | received: {received}"
            ),
        };
        let Some(stored) = stored else { return Err(gone("none")) };
        decode(stored.expose()).ok_or_else(|| gone("damaged bytes"))
    }

    fn store(&self, name: &str, slots: &[Slot]) -> Result<(), ProviderError> {
        self.material.set(name, &encode(slots)).map_err(|error| ProviderError::Failed {
            reason: format!(
                "(TPM quick unlock {name}): expected it kept in the credential store | \
                 received: {error}"
            ),
        })
    }
}

impl std::fmt::Debug for TpmPinSystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmPinSystem").finish_non_exhaustive()
    }
}

impl QuickUnlockSystem for TpmPinSystem {
    fn ready(&self) -> Result<(), String> {
        (self.open)().map(drop).map_err(|failure| failure.to_string())
    }

    fn availability(&self) -> Availability {
        match self.ready() {
            Ok(()) => Availability::Available,
            Err(reason) => Availability::Unavailable { reason },
        }
    }

    fn forget(&self, name: &str) {
        if let Err(error) = self.material.delete(name) {
            diagnostics::warning(format_args!(
                "quick unlock: the sealed secret {name} could not be deleted: {error}"
            ));
        }
    }

    fn mechanism(&self) -> Mechanism {
        Mechanism::TpmPin
    }

    fn runs_in_daemon(&self) -> bool {
        true
    }

    fn asks_pin(&self) -> bool {
        true
    }

    fn provider_with_pin(
        &self,
        name: &str,
        pin: Zeroizing<String>,
    ) -> Option<Box<dyn QuickUnlockKeyProvider + '_>> {
        Some(Box::new(SealedSecret { system: self, name: name.to_owned(), pin }))
    }

    fn drop_other_enrolments(&self, name: &str, challenge: &[u8; CHALLENGE_LEN]) {
        let Ok(mut slots) = self.slots(name) else { return };
        if slots.len() < 2 || !slots.iter().any(|slot| &slot.challenge == challenge) {
            return;
        }
        slots.retain(|slot| &slot.challenge == challenge);
        if let Err(error) = self.store(name, &slots) {
            diagnostics::warning(format_args!(
                "quick unlock: the sealed secrets of earlier enrolments were kept: {error}"
            ));
        }
    }
}

/// One enrolment: the challenge its envelope carries, and the sealed blob.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    challenge: [u8; CHALLENGE_LEN],
    sealed: Vec<u8>,
}

/// `version || per slot: challenge || length (u16, big-endian) || sealed blob`.
fn encode(slots: &[Slot]) -> Vec<u8> {
    let mut stored = vec![MATERIAL_VERSION];
    for slot in slots {
        stored.extend_from_slice(&slot.challenge);
        // A sealed blob is a few hundred bytes.
        let length = u16::try_from(slot.sealed.len()).unwrap_or(u16::MAX);
        stored.extend_from_slice(&length.to_be_bytes());
        stored.extend_from_slice(&slot.sealed);
    }
    stored
}

fn decode(stored: &[u8]) -> Option<Vec<Slot>> {
    let (&version, mut rest) = stored.split_first()?;
    let mut slots = Vec::new();
    while !rest.is_empty() {
        let (challenge, after) = rest.split_first_chunk::<CHALLENGE_LEN>()?;
        let (length, after) = after.split_first_chunk::<2>()?;
        let (sealed, after) = after.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
        slots.push(Slot { challenge: *challenge, sealed: sealed.to_vec() });
        rest = after;
    }
    (version == MATERIAL_VERSION && !slots.is_empty()).then_some(slots)
}

/// The provider of one call: the vault's sealed secret and the PIN just typed.
struct SealedSecret<'system> {
    system: &'system TpmPinSystem,
    name: String,
    pin: Zeroizing<String>,
}

/// What the provider says of a TPM failure: only a TPM that is not the one that sealed the
/// secret deletes the envelope.
fn provider_error(failure: TpmFailure) -> ProviderError {
    match failure {
        TpmFailure::WrongPin => ProviderError::Unavailable { reason: WRONG_PIN.to_owned() },
        TpmFailure::StorageKeyChanged => {
            ProviderError::CredentialGone { reason: failure.to_string() }
        }
        other => ProviderError::Unavailable { reason: other.to_string() },
    }
}

impl QuickUnlockKeyProvider for SealedSecret<'_> {
    fn availability(&self) -> Availability {
        self.system.availability()
    }

    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let tpm = (self.system.open)().map_err(provider_error)?;
        let mut secret = Zeroizing::new(vec![0_u8; SECRET_LENGTH]);
        getrandom::fill(&mut secret).map_err(|error| ProviderError::Failed {
            reason: format!("(TPM quick unlock): expected random bytes | received: {error}"),
        })?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(2 * SECRET_LENGTH));
        plaintext.extend_from_slice(&Sha256::digest(self.name.as_bytes()));
        plaintext.extend_from_slice(&secret);
        let sealed = tpm.seal(&plaintext, &self.pin).map_err(provider_error)?;
        // One unseal proves the TPM opens what it sealed, before anything is stored.
        let opened = tpm.unseal(&sealed, &self.pin).map_err(provider_error)?;
        if *opened != *plaintext {
            return Err(ProviderError::Failed {
                reason: "(TPM quick unlock): expected the TPM to open what it sealed | \
                         received: another value"
                    .to_owned(),
            });
        }
        let mut slots = match self.system.slots(&self.name) {
            Ok(slots) => slots,
            Err(ProviderError::CredentialGone { .. }) => Vec::new(),
            Err(other) => return Err(other),
        };
        slots.retain(|slot| &slot.challenge != challenge);
        slots.push(Slot { challenge: *challenge, sealed });
        let surplus = slots.len().saturating_sub(MAX_SLOTS);
        slots.drain(..surplus);
        self.system.store(&self.name, &slots)?;
        Ok(SecretBytes::new(secret.to_vec()))
    }

    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let slots = self.system.slots(&self.name)?;
        let slot = slots.iter().find(|slot| &slot.challenge == challenge).ok_or_else(|| {
            ProviderError::CredentialGone {
                reason: format!(
                    "(TPM quick unlock {}): expected the secret of this envelope | received: \
                     those of other enrolments",
                    self.name
                ),
            }
        })?;
        let tpm = (self.system.open)().map_err(provider_error)?;
        let opened = tpm.unseal(&slot.sealed, &self.pin).map_err(provider_error)?;
        let name = Sha256::digest(self.name.as_bytes());
        match opened.split_at_checked(name.len()) {
            Some((of, secret)) if of == name.as_slice() && secret.len() == SECRET_LENGTH => {
                Ok(SecretBytes::new(secret.to_vec()))
            }
            _ => Err(ProviderError::Failed {
                reason: format!(
                    "(TPM quick unlock {}): expected the secret sealed for this vault | \
                     received: another's",
                    self.name
                ),
            }),
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// A TPM in memory: what it seals is the PIN's length, the PIN and the secret, and it locks
    /// out after three wrong PINs.
    #[derive(Default)]
    pub(crate) struct FakeSealer {
        wrong: AtomicU32,
    }

    impl TpmSealer for FakeSealer {
        fn seal(&self, secret: &[u8], pin: &str) -> Result<Vec<u8>, TpmFailure> {
            let mut blob = vec![u8::try_from(pin.len()).unwrap()];
            blob.extend_from_slice(pin.as_bytes());
            blob.extend_from_slice(secret);
            Ok(blob)
        }

        fn unseal(&self, sealed: &[u8], pin: &str) -> Result<Zeroizing<Vec<u8>>, TpmFailure> {
            if self.wrong.load(Ordering::SeqCst) >= 3 {
                return Err(TpmFailure::LockedOut);
            }
            let (&length, rest) = sealed.split_first().unwrap();
            let (kept, secret) = rest.split_at(usize::from(length));
            if kept != pin.as_bytes() {
                self.wrong.fetch_add(1, Ordering::SeqCst);
                return Err(TpmFailure::WrongPin);
            }
            Ok(Zeroizing::new(secret.to_vec()))
        }
    }
}

#[cfg(test)]
mod tests;
