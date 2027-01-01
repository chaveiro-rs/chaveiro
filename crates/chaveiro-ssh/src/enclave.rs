// SPDX-License-Identifier: GPL-3.0-or-later

//! `source = "secure-enclave"`: an ECDSA P-256 key made in a Mac's Secure Enclave, which signs
//! and never gives out its private half.
//!
//! The configuration holds the wrapped blob that gives the key back (it opens nothing off this
//! Mac's chip, so it is no secret) and the public key. [`EnclaveKeySource`] signs through an
//! [`EnclaveKeys`] (`SecKeyCreateSignature` on macOS, a named fake in tests): the enclave hashes
//! the data with SHA-256 and signs it, asking Touch ID or the password first when the key's
//! access control says so, and this turns its X9.62 DER signature into the two `mpint`s of an
//! `ecdsa-sha2-nistp256` signature. The result is checked against the listed public key before
//! it is returned.
//!
//! Each request loads the key from the blob and refuses it unless it is still the listed one.
//! The agent cannot withdraw a prompt the system is showing: a client that leaves meanwhile
//! gets nothing, and the signature the user approved is discarded.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chaveiro_platform::enclave_key::{
    CreatedEnclaveKey, EnclaveAccess, EnclaveFailure, EnclaveKeys,
};
use chaveiro_ssh_parse::SignFlags;
use chaveiro_ssh_parse::wire::Writer;

use crate::device::{
    DeviceError, SigningSource, ecdsa_p256_public_key, ecdsa_signature_blob, verify_as_sshd_does,
};
use crate::key::{KeyError, PublicKeyInfo};

/// The algorithm name of the keys and signatures of this source.
pub const ENCLAVE_ALGORITHM: &str = "ecdsa-sha2-nistp256";

/// The most bytes of a wrapped blob that the configuration takes. The enclave's blobs are a few
/// hundred bytes; anything much larger is not one.
pub const MAX_BLOB_LENGTH: usize = 4096;

/// The public key of the SEC1 point `point` the enclave key has.
///
/// # Errors
///
/// [`KeyError::Malformed`] for bytes that are not a P-256 point.
pub fn public_key_of_point(point: &[u8]) -> Result<PublicKeyInfo, KeyError> {
    ecdsa_p256_public_key(point, "Secure Enclave public key")
}

/// The reason of a [`KeyError`] from [`public_key_of_point`], without the "key file" wording
/// its `Display` adds: there is no file here.
fn point_error_reason(error: &KeyError) -> String {
    match error {
        KeyError::Malformed(reason) => reason.clone(),
        other => other.to_string(),
    }
}

/// The blob as the configuration writes it: standard base64.
#[must_use]
pub fn encode_blob(blob: &[u8]) -> String {
    STANDARD.encode(blob)
}

/// The blob the configuration's base64 text holds.
///
/// # Errors
///
/// The reason, as `(Secure Enclave blob): expected … | received: …`, for text that is not
/// base64 or decodes to nothing or to more than [`MAX_BLOB_LENGTH`] bytes.
pub fn decode_blob(text: &str) -> Result<Vec<u8>, String> {
    let blob = STANDARD.decode(text.trim()).map_err(|error| {
        format!("(Secure Enclave blob): expected base64 | received: {text:?} ({error})")
    })?;
    if blob.is_empty() || blob.len() > MAX_BLOB_LENGTH {
        return Err(format!(
            "(Secure Enclave blob): expected 1 to {MAX_BLOB_LENGTH} bytes | received: {} bytes",
            blob.len()
        ));
    }
    Ok(blob)
}

/// A key made in the enclave, as the configuration lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedEnclaveSshKey {
    /// The wrapped blob that gives the key back, as the configuration holds it.
    pub blob: String,
    /// The public half, as the agent lists it.
    pub public: PublicKeyInfo,
}

/// Makes a key in `keys` with `access` and loads it back from its blob.
///
/// The load is the check that matters: `SecKeyCreateWithData` makes a new key when it is not
/// handed the blob in the form it wants, so a key that does not come back as the one that was
/// made is refused, not stored.
///
/// # Errors
///
/// [`EnclaveFailure::NoEnclave`] where there is no enclave, and [`EnclaveFailure::Failed`]
/// with the reason when the key made is not a P-256 key, or its blob gives back another.
pub fn create_enclave_key(
    keys: &dyn EnclaveKeys,
    access: EnclaveAccess,
) -> Result<CreatedEnclaveSshKey, EnclaveFailure> {
    let CreatedEnclaveKey { blob, public_point } = keys.create_key(access)?;
    let public = public_key_of_point(&public_point)
        .map_err(|error| EnclaveFailure::Failed(point_error_reason(&error)))?;
    if blob.is_empty() || blob.len() > MAX_BLOB_LENGTH {
        return Err(EnclaveFailure::Failed(format!(
            "(Secure Enclave key): expected a blob of 1 to {MAX_BLOB_LENGTH} bytes | received: {} bytes",
            blob.len()
        )));
    }
    let loaded = keys.public_point(&blob)?;
    if loaded != public_point {
        return Err(EnclaveFailure::Failed(
            "(Secure Enclave key): expected the blob to give back the key that was made | received: another key"
                .to_owned(),
        ));
    }
    Ok(CreatedEnclaveSshKey { blob: encode_blob(&blob), public })
}

/// The DER integer's value without its sign byte: `Err` for an empty or negative one.
fn der_unsigned(integer: &[u8]) -> Result<&[u8], String> {
    match integer {
        [] => Err("an INTEGER of no bytes".to_owned()),
        [first, ..] if first & 0x80 != 0 => Err("a negative INTEGER".to_owned()),
        [0, rest @ ..] if !rest.is_empty() => Ok(rest),
        all => Ok(all),
    }
}

/// Reads one DER element of `tag` at the front of `input`: its content and what follows.
fn der_element(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (&found, rest) = input.split_first().ok_or("nothing where a DER element should be")?;
    if found != tag {
        return Err(format!("tag {found:#04x} where {tag:#04x} should be"));
    }
    let (&first, rest) = rest.split_first().ok_or("a DER element without a length")?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&length, rest) = rest.split_first().ok_or("a DER length cut short")?;
            if length < 0x80 {
                return Err("a long-form length that fits the short form".to_owned());
            }
            (usize::from(length), rest)
        }
        other => return Err(format!("a DER length byte {other:#04x}, more than a signature has")),
    };
    if rest.len() < length {
        return Err(format!("{length} bytes of content in {}", rest.len()));
    }
    Ok(rest.split_at(length))
}

/// The SSH signature, in wire encoding, of the enclave's DER signature `der`: the algorithm
/// name, then `r` and `s` as two `mpint`s.
///
/// `SecKeyCreateSignature` gives X9.62: `SEQUENCE { INTEGER r, INTEGER s }`, each integer
/// minimal with a zero byte in front when its top bit is set. An SSH `mpint` has the same
/// rule for its sign, so the integers carry over, with the leading zero bytes of a short one
/// already gone.
///
/// # Errors
///
/// [`DeviceError::Failed`] for bytes that are not exactly one such sequence.
pub fn ssh_signature_from_der(der: &[u8]) -> Result<Vec<u8>, DeviceError> {
    let bad = |what: String| {
        DeviceError::Failed(format!(
            "(Secure Enclave signature): expected a DER SEQUENCE of two positive INTEGERs | received: {what}"
        ))
    };
    let (sequence, trailing) = der_element(der, 0x30).map_err(&bad)?;
    if !trailing.is_empty() {
        return Err(bad(format!("{} bytes after the sequence", trailing.len())));
    }
    let (r, rest) = der_element(sequence, 0x02).map_err(&bad)?;
    let (s, rest) = der_element(rest, 0x02).map_err(&bad)?;
    if !rest.is_empty() {
        return Err(bad(format!("{} bytes after s", rest.len())));
    }
    let r = der_unsigned(r).map_err(|reason| bad(format!("r is {reason}")))?;
    let s = der_unsigned(s).map_err(|reason| bad(format!("s is {reason}")))?;
    let mut signature = Vec::new();
    Writer::new(&mut signature)
        .string(ENCLAVE_ALGORITHM.as_bytes())
        .string(&ecdsa_signature_blob(r, s));
    Ok(signature)
}

/// A key of the Secure Enclave served through [`EnclaveKeys`].
///
/// What the configuration said when the key was listed is what each signature is made for: the
/// blob and the public key. Each signature loads the key from the blob and refuses it if it is
/// not the listed one, and checks the signature against the listed public key.
pub struct EnclaveKeySource {
    keys: Arc<dyn EnclaveKeys>,
    /// The entry's name, for the messages.
    name: String,
    blob: Vec<u8>,
    listed: PublicKeyInfo,
}

impl fmt::Debug for EnclaveKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnclaveKeySource")
            .field("name", &self.name)
            .field("fingerprint", &self.listed.fingerprint)
            .finish_non_exhaustive()
    }
}

impl EnclaveKeySource {
    /// Serves the key `blob` gives back as `listed`, which the configuration says it is.
    #[must_use]
    pub fn listing(
        keys: Arc<dyn EnclaveKeys>,
        name: &str,
        blob: Vec<u8>,
        listed: PublicKeyInfo,
    ) -> Self {
        Self { keys, name: name.to_owned(), blob, listed }
    }

    /// Loads the key from its blob and checks it is the listed one.
    ///
    /// # Errors
    ///
    /// [`DeviceError::Missing`] without an enclave, [`DeviceError::KeyUnavailable`] for a blob
    /// the enclave does not take or that may be corrupted, and [`DeviceError::KeyChanged`] when
    /// it gives another key.
    pub fn check_blob(&self) -> Result<(), DeviceError> {
        let point =
            self.keys.public_point(&self.blob).map_err(|failure| self.device_error(&failure))?;
        let present = public_key_of_point(&point)
            .map_err(|error| DeviceError::KeyChanged(point_error_reason(&error)))?;
        if present.blob != self.listed.blob {
            return Err(DeviceError::KeyChanged(format!(
                "(Secure Enclave key {}): expected the key that was listed, {} | received: a key with fingerprint {}",
                self.name, self.listed.fingerprint, present.fingerprint
            )));
        }
        Ok(())
    }

    /// What the enclave failing means to the agent.
    fn device_error(&self, failure: &EnclaveFailure) -> DeviceError {
        let name = &self.name;
        match failure {
            EnclaveFailure::NoEnclave(reason) => DeviceError::Missing(reason.clone()),
            EnclaveFailure::BlobRejected(reason) => DeviceError::KeyUnavailable(format!(
                "(Secure Enclave key {name}): expected a blob this Mac's enclave takes | received: {reason}; the key was made on another Mac, or its entry was edited"
            )),
            EnclaveFailure::BlobUnreadable(reason) => DeviceError::KeyUnavailable(format!(
                "(Secure Enclave key {name}): expected a blob this Mac's enclave takes | received: {reason}; the blob may be corrupted: perhaps its entry was edited, or the key was made on another Mac"
            )),
            EnclaveFailure::Cancelled(_) => DeviceError::Refused(format!(
                "(Secure Enclave key {name}): expected the prompt answered | received: it was cancelled"
            )),
            EnclaveFailure::NotAuthenticated(reason) => DeviceError::Refused(format!(
                "(Secure Enclave key {name}): expected the user authenticated | received: {reason}"
            )),
            EnclaveFailure::Failed(reason) => {
                DeviceError::Failed(format!("(Secure Enclave key {name}): {reason}"))
            }
        }
    }
}

impl SigningSource for EnclaveKeySource {
    fn sign(
        &self,
        data: &[u8],
        _flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, DeviceError> {
        let refused = || {
            DeviceError::Refused(format!(
                "(Secure Enclave key {}): expected the request to finish | received: the client left",
                self.name
            ))
        };
        self.check_blob()?;
        if cancelled() {
            return Err(refused());
        }
        // The enclave hashes `data` with SHA-256 and signs the hash, after the prompt of the
        // key's access control. The call waits for the user and cannot be withdrawn.
        let der =
            self.keys.sign(&self.blob, data).map_err(|failure| self.device_error(&failure))?;
        // A client that left while the prompt was open gets nothing, and nobody gets the
        // signature.
        if cancelled() {
            return Err(refused());
        }
        let signature = ssh_signature_from_der(&der)?;
        verify_as_sshd_does(&self.listed, data, &signature).map_err(|error| {
            DeviceError::KeyChanged(format!(
                "(Secure Enclave signature): expected one the listed key {} verifies | received: one it does not ({error})",
                self.listed.fingerprint
            ))
        })?;
        Ok(signature)
    }
}

/// The Secure Enclave of this system, or the reason it offers none, worded for the user.
///
/// # Errors
///
/// [`EnclaveFailure::NoEnclave`] on a system that is not macOS.
pub fn platform_enclave() -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure> {
    platform::keys()
}

#[cfg(target_os = "macos")]
mod platform {
    use std::sync::Arc;

    use chaveiro_platform::enclave_key::{EnclaveFailure, EnclaveKeys, SystemEnclaveKeys};

    pub(super) fn keys() -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure> {
        Ok(Arc::new(SystemEnclaveKeys))
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use std::sync::Arc;

    use chaveiro_platform::enclave_key::{EnclaveFailure, EnclaveKeys};

    pub(super) fn keys() -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure> {
        Err(EnclaveFailure::NoEnclave(format!(
            "(Secure Enclave key): expected a Mac with a Secure Enclave | received: none on {}; Secure Enclave keys are served on macOS only",
            std::env::consts::OS
        )))
    }
}

/// A named fake of the enclave, for the tests of this crate and of the crates that serve keys.
#[cfg(any(test, feature = "test-support"))]
#[allow(
    clippy::expect_used,
    reason = "test fixture: a failure here is a broken test, and the message says what"
)]
pub mod testing;

#[cfg(test)]
mod tests;
