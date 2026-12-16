// SPDX-License-Identifier: GPL-3.0-or-later

//! `source = "tpm"`: an ECDSA P-256 key made in the machine's TPM, which signs and never gives
//! out its private half.
//!
//! The configuration holds the key's provider name and its public key, nothing secret.
//! [`TpmKeySource`] signs through a [`TpmKeyStore`] (the Platform Crypto Provider on Windows,
//! the TPM behind `/dev/tpmrm0` on Linux, a named fake in tests): it hashes the data with
//! SHA-256, has the TPM sign the hash, turns the provider's raw `r || s` into the two `mpint`s of an `ecdsa-sha2-nistp256` signature,
//! and checks the result against the listed public key before returning it.
//!
//! Each request reads the key back from the provider and refuses it unless it is still the
//! key that was listed, of the algorithm that was made, with export policy none: a key whose
//! private half could be exported is not the protection this source promises.
//!
//! A key with a PIN signs silently once the provider has the PIN (the provider caches it for
//! the process); until then the signature asks for it in the agent's dialog.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use chaveiro_platform::tpm::{
    ECDSA_P256, P256_SIGNATURE_LENGTH, TpmFailure, TpmKeyDescription, TpmKeyStore,
};
use chaveiro_prompt_proto::Rejection;
use chaveiro_ssh_parse::SignFlags;
use chaveiro_ssh_parse::wire::Writer;
use sha2::{Digest, Sha256};

use crate::device::{DeviceError, SigningSource, ecdsa_p256_public_key, verify_as_sshd_does};
use crate::key::{KeyError, PublicKeyInfo};
use crate::security_key::mpint;
use crate::security_key::pin::{NobodyToAsk, PinAsked, PinAsker, PinCheck, PinQuestion};

/// The algorithm name of the keys and signatures of this source.
pub const TPM_ALGORITHM: &str = "ecdsa-sha2-nistp256";

/// The name of a user's provider key for a configuration entry: the same entry of another
/// Windows account has another key, and so does another entry.
///
/// The provider keeps each account's keys apart already; the account in the name keeps a
/// key of one account from being named by the entry of another when a profile is copied.
/// Anything outside `[A-Za-z0-9_-]` becomes `_`, since the name ends up in a configuration
/// file and in a prompt.
#[must_use]
pub fn tpm_key_name(user: &str, entry: &str) -> String {
    let clean = |text: &str| -> String {
        text.chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') {
                    character
                } else {
                    '_'
                }
            })
            .collect()
    };
    format!("chaveiro-ssh-{}-{}", clean(user), clean(entry))
}

/// The public key of the SEC1 point `point` an ECDSA P-256 key of the provider has.
///
/// # Errors
///
/// [`KeyError::Malformed`] for bytes that are not a P-256 point.
pub fn public_key_of_point(point: &[u8]) -> Result<PublicKeyInfo, KeyError> {
    ecdsa_p256_public_key(point, "TPM public key")
}

/// What a key needs for this source to serve it: the algorithm that was made, and export
/// policy none. The message says which and what the provider reported.
///
/// # Errors
///
/// The reason, as `(what): expected X | received: Y`.
pub fn check_key_is_servable(
    key_name: &str,
    description: &TpmKeyDescription,
) -> Result<(), String> {
    if description.algorithm != ECDSA_P256 {
        return Err(format!(
            "(TPM key {key_name} algorithm): expected {ECDSA_P256} | received: {}",
            description.algorithm
        ));
    }
    if description.export_policy != 0 {
        return Err(format!(
            "(TPM key {key_name} export policy): expected none (0) | received: {:#x}; a key whose private half the provider can export is not served",
            description.export_policy
        ));
    }
    Ok(())
}

/// A key made in the TPM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedTpmKey {
    /// The key's name in the provider.
    pub key_name: String,
    /// The public half, as the agent lists it.
    pub public: PublicKeyInfo,
    /// Whether the key wants a PIN.
    pub pin_required: bool,
}

/// Makes a key named `key_name` in `store`, with `pin` as its PIN when given, and reads it
/// back from the provider: a key that does not read back as an ECDSA P-256 key with export
/// policy none, or that has no PIN when one was asked for, is deleted again and refused.
///
/// # Errors
///
/// [`TpmFailure::KeyExists`] when the name is taken (the existing key is left alone), and
/// otherwise what the provider answered, or [`TpmFailure::Malformed`] with the reason when
/// the key read back is not one to serve.
pub fn create_tpm_key(
    store: &dyn TpmKeyStore,
    key_name: &str,
    pin: Option<&str>,
) -> Result<CreatedTpmKey, TpmFailure> {
    store.create_key(key_name, pin)?;
    // Read back from the provider, not taken from the answer of the creation: what is
    // checked is what a signature will find.
    let description = store.open_key(key_name).inspect_err(|_| {
        let _ = store.delete_key(key_name);
    })?;
    let refusal = check_key_is_servable(key_name, &description).err().or_else(|| {
        (pin.is_some() && !description.pin_required).then(|| {
            format!(
                "(TPM key {key_name} PIN): expected the provider to require the PIN | received: a key that signs without one"
            )
        })
    });
    let public = match refusal {
        None => public_key_of_point(&description.public_point)
            .map_err(|error| TpmFailure::Malformed(error.to_string())),
        Some(reason) => Err(TpmFailure::Malformed(reason)),
    };
    match public {
        Ok(public) => Ok(CreatedTpmKey {
            key_name: key_name.to_owned(),
            public,
            pin_required: description.pin_required,
        }),
        Err(failure) => {
            // Nothing lists a key that was refused, so leaving it would strand a TPM key
            // that only an `NCryptDeleteKey` by name could remove.
            let _ = store.delete_key(key_name);
            Err(failure)
        }
    }
}

/// The SSH signature, in wire encoding, of the provider's raw ECDSA signature `raw`: the
/// algorithm name, then `r` and `s` as two `mpint`s.
///
/// The provider gives `r || s` as two fixed 32-byte big-endian numbers. An `mpint` has no
/// leading zero byte, and gains one when the top bit is set so that it does not read as
/// negative: an `r` or `s` of 32 bytes starting with a byte of `0x80` or more is 33 bytes
/// long here, and one starting with a zero byte is shorter.
///
/// # Errors
///
/// [`DeviceError::Failed`] for a signature that is not 64 bytes.
pub fn ssh_signature_from_raw(raw: &[u8]) -> Result<Vec<u8>, DeviceError> {
    if raw.len() != P256_SIGNATURE_LENGTH {
        return Err(DeviceError::Failed(format!(
            "(TPM signature): expected {P256_SIGNATURE_LENGTH} bytes, r || s | received: {} bytes",
            raw.len()
        )));
    }
    let (r, s) = raw.split_at(P256_SIGNATURE_LENGTH / 2);
    let mut inner = Vec::new();
    Writer::new(&mut inner).string(&mpint(r)).string(&mpint(s));
    let mut signature = Vec::new();
    Writer::new(&mut signature).string(TPM_ALGORITHM.as_bytes()).string(&inner);
    Ok(signature)
}

/// A TPM key served through a [`TpmKeyStore`].
///
/// What the configuration said when the key was listed is what each signature is made for:
/// the provider key name and the public key. Each signature reads the key back and refuses
/// it if it changed, and checks the signature against the listed public key.
pub struct TpmKeySource {
    store: Arc<dyn TpmKeyStore>,
    key_name: String,
    listed: PublicKeyInfo,
}

impl fmt::Debug for TpmKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmKeySource")
            .field("key_name", &self.key_name)
            .field("fingerprint", &self.listed.fingerprint)
            .finish_non_exhaustive()
    }
}

impl TpmKeySource {
    /// Serves the provider key `key_name` as `listed`, which the configuration says it is.
    #[must_use]
    pub fn listing(store: Arc<dyn TpmKeyStore>, key_name: &str, listed: PublicKeyInfo) -> Self {
        Self { store, key_name: key_name.to_owned(), listed }
    }

    /// Reads the key back from the provider and checks it is the listed one, of the
    /// algorithm made, with export policy none.
    ///
    /// # Errors
    ///
    /// [`DeviceError::Missing`] without a TPM, [`DeviceError::KeyUnavailable`] when the
    /// provider has no such key, and [`DeviceError::KeyChanged`] when it is another key or
    /// not one to serve.
    pub fn check_provider_key(&self) -> Result<TpmKeyDescription, DeviceError> {
        let description =
            self.store.open_key(&self.key_name).map_err(|failure| self.device_error(&failure))?;
        check_key_is_servable(&self.key_name, &description).map_err(DeviceError::KeyChanged)?;
        let present = public_key_of_point(&description.public_point)
            .map_err(|error| DeviceError::KeyChanged(error.to_string()))?;
        if present.blob != self.listed.blob {
            return Err(DeviceError::KeyChanged(format!(
                "(TPM key {}): expected the key that was listed, {} | received: a key with fingerprint {}",
                self.key_name, self.listed.fingerprint, present.fingerprint
            )));
        }
        Ok(description)
    }

    /// Checks `signature` over `data` with the listed public key, as `sshd` will.
    fn check_signature(&self, data: &[u8], signature: &[u8]) -> Result<(), DeviceError> {
        let listed = &self.listed;
        verify_as_sshd_does(listed, data, signature).map_err(|error| {
            DeviceError::KeyChanged(format!(
                "(TPM signature): expected one the listed key {} verifies | received: one it does not ({error})",
                listed.fingerprint
            ))
        })
    }

    /// What the provider failing means to the agent.
    fn device_error(&self, failure: &TpmFailure) -> DeviceError {
        let name = &self.key_name;
        match failure {
            TpmFailure::NoTpm(reason) => DeviceError::Missing(reason.clone()),
            TpmFailure::KeyMissing => DeviceError::KeyUnavailable(if cfg!(windows) {
                format!(
                    "(TPM key {name}): expected the key in the Platform Crypto Provider | received: none (it was deleted, or made by another Windows account)"
                )
            } else {
                format!(
                    "(TPM key {name}): expected the key's file in the agent's TPM key directory | received: none (it was deleted, or the agent runs with another state directory)"
                )
            }),
            TpmFailure::Cancelled => DeviceError::Refused(format!(
                "(TPM key {name}): expected the request to finish | received: it was cancelled"
            )),
            other => DeviceError::Failed(format!("(TPM key {name}): {other}")),
        }
    }

    /// Asks for the key's PIN and signs `digest` with each one typed, until the TPM takes it.
    fn sign_asking_for_the_pin(
        &self,
        digest: &[u8; 32],
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
    ) -> Result<Vec<u8>, DeviceError> {
        let name = &self.key_name;
        if !pins.can_ask() {
            return Err(DeviceError::Failed(format!(
                "(TPM key {name} PIN): expected a dialog to ask the PIN in | received: none can open"
            )));
        }
        let mut signed: Option<Vec<u8>> = None;
        let mut stopped: Option<DeviceError> = None;
        let asked = pins.ask(&PinQuestion { retries: None }, cancelled, &mut |typed| {
            let Ok(pin) = std::str::from_utf8(typed) else {
                return PinCheck::Rejected(Rejection::PinNotText.english().to_owned());
            };
            match self.store.sign_digest(name, digest, Some(pin)) {
                Ok(raw) => {
                    signed = Some(raw);
                    PinCheck::Accepted
                }
                // Each wrong PIN counts against the TPM's lockout, shared with everything
                // else the TPM guards: the dialog says so once it is close, not here.
                Err(TpmFailure::WrongPin) => {
                    PinCheck::Rejected(Rejection::WrongPin.english().to_owned())
                }
                Err(failure) => {
                    stopped = Some(self.device_error(&failure));
                    PinCheck::Stop
                }
            }
        });
        match (signed, stopped, asked) {
            (Some(raw), _, PinAsked::Done) => Ok(raw),
            (_, Some(error), _) => Err(error),
            (_, _, PinAsked::Declined | PinAsked::Cancelled) => Err(DeviceError::Refused(format!(
                "(TPM key {name} PIN): expected the PIN | received: the question was declined or cancelled"
            ))),
            (_, _, PinAsked::TimedOut) => Err(DeviceError::TimedOut(format!(
                "(TPM key {name} PIN): expected the PIN in time | received: no answer"
            ))),
            (_, _, PinAsked::Failed(reason)) => Err(DeviceError::Failed(format!(
                "(TPM key {name} PIN): expected the PIN to be asked | received: {reason}"
            ))),
            (_, _, PinAsked::Done) => Err(DeviceError::Failed(format!(
                "(TPM key {name} PIN): expected a signature after the PIN | received: none"
            ))),
        }
    }
}

impl SigningSource for TpmKeySource {
    fn sign(
        &self,
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, DeviceError> {
        self.sign_asking(data, flags, cancelled, &NobodyToAsk)
    }

    fn sign_asking(
        &self,
        data: &[u8],
        _flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
    ) -> Result<Vec<u8>, DeviceError> {
        let refused = || {
            DeviceError::Refused(format!(
                "(TPM key {}): expected the request to finish | received: the client left",
                self.key_name
            ))
        };
        self.check_provider_key()?;
        if cancelled() {
            return Err(refused());
        }
        let digest: [u8; 32] = Sha256::digest(data).into();
        // The provider may already hold the PIN, cached for this process: try without it,
        // and ask only when it is wanted.
        let raw = match self.store.sign_digest(&self.key_name, &digest, None) {
            Ok(raw) => raw,
            Err(TpmFailure::PinRequired | TpmFailure::WrongPin) => {
                self.sign_asking_for_the_pin(&digest, cancelled, pins)?
            }
            Err(failure) => return Err(self.device_error(&failure)),
        };
        // A client that left while the TPM signed gets nothing, and nobody gets the signature.
        if cancelled() {
            return Err(refused());
        }
        let signature = ssh_signature_from_raw(&raw)?;
        self.check_signature(data, &signature)?;
        Ok(signature)
    }
}

/// The TPM of this system, or the reason it offers none, worded for the user.
///
/// `state_dir` is the agent's state directory: on Linux the TPM keeps no key by name, so the
/// key files live in a directory of it. Windows' provider keeps its own and ignores it.
///
/// # Errors
///
/// The reason, in the form `(what): expected X | received: Y`.
pub fn platform_tpm(state_dir: &Path) -> Result<Arc<dyn TpmKeyStore>, TpmFailure> {
    platform::store(state_dir)
}

#[cfg(any(windows, target_os = "linux"))]
mod platform {
    use std::path::Path;
    use std::sync::{Arc, OnceLock};

    use chaveiro_platform::tpm::{SystemTpm, TpmFailure, TpmKeyStore};

    /// The TPM, opened at the first TPM key and kept. A failure is not kept: a reload after
    /// the user turned the TPM on, or joined the `tss` group, tries again.
    pub(super) fn store(state_dir: &Path) -> Result<Arc<dyn TpmKeyStore>, TpmFailure> {
        static PROVIDER: OnceLock<Arc<SystemTpm>> = OnceLock::new();
        if let Some(provider) = PROVIDER.get() {
            return Ok(Arc::clone(provider) as Arc<dyn TpmKeyStore>);
        }
        let opened = Arc::new(open(state_dir)?);
        Ok(Arc::clone(PROVIDER.get_or_init(|| opened)) as Arc<dyn TpmKeyStore>)
    }

    #[cfg(windows)]
    fn open(_state_dir: &Path) -> Result<SystemTpm, TpmFailure> {
        SystemTpm::open()
    }

    #[cfg(target_os = "linux")]
    fn open(state_dir: &Path) -> Result<SystemTpm, TpmFailure> {
        SystemTpm::open(state_dir)
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use std::path::Path;
    use std::sync::Arc;

    use chaveiro_platform::tpm::{TpmFailure, TpmKeyStore};

    pub(super) fn store(_state_dir: &Path) -> Result<Arc<dyn TpmKeyStore>, TpmFailure> {
        Err(TpmFailure::NoTpm(format!(
            "(TPM key): expected Windows' Platform Crypto Provider or Linux's /dev/tpmrm0 | received: none on {}; TPM keys are served on Windows and Linux only",
            std::env::consts::OS
        )))
    }
}

/// A named fake of the provider, for the tests of this crate and of the crates that serve keys.
#[cfg(any(test, feature = "test-support"))]
#[allow(
    clippy::expect_used,
    reason = "test fixture: a failure here is a broken test, and the message says what"
)]
pub mod testing;

#[cfg(test)]
mod tests;
