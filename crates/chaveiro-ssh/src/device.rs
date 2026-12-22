// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys whose private half stays in a device: a FIDO security key, a TPM, a Secure Enclave.
//!
//! Such a key has nothing for a [`crate::key::KeySource`] to return. The agent lists it by
//! its public half and hands each approved request to its [`SigningSource`], which asks the
//! device for the signature. Nothing secret passes through the agent, so nothing is
//! retained or sealed for it; the device asks for its own touch or PIN.

use std::fmt;

use chaveiro_ssh_parse::SignFlags;
use chaveiro_ssh_parse::wire::Writer;
use signature::Verifier;
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{PublicKey, Signature};

use crate::key::{KeyError, PublicKeyInfo};
use crate::security_key::mpint;
use crate::security_key::pin::PinAsker;

/// The public key of the SEC1 point `point` an ECDSA P-256 key of a device has. `what` names
/// the device's key in the message.
///
/// # Errors
///
/// [`KeyError::Malformed`] for bytes that are not a P-256 point.
pub(crate) fn ecdsa_p256_public_key(point: &[u8], what: &str) -> Result<PublicKeyInfo, KeyError> {
    // OpenSSH takes the uncompressed form only (`04 || x || y`), and `ssh-key` would pass a
    // compressed point into the listed key, which sshd then refuses.
    if point.first() != Some(&0x04) {
        return Err(KeyError::Malformed(format!(
            "({what}): expected a P-256 point | received: not an uncompressed point (first byte {:?})",
            point.first()
        )));
    }
    let key = EcdsaPublicKey::from_sec1_bytes(point).map_err(|error| {
        KeyError::Malformed(format!("({what}): expected a P-256 point | received: {error}"))
    })?;
    if !matches!(key, EcdsaPublicKey::NistP256(_)) {
        return Err(KeyError::Malformed(format!(
            "({what}): expected a P-256 point | received: another curve"
        )));
    }
    PublicKeyInfo::new(&PublicKey::from(KeyData::Ecdsa(key)))
}

/// The blob of an SSH ECDSA signature (RFC 5656 section 3.1.2): `r` and `s`, unsigned and
/// big-endian, each as an `mpint`.
pub(crate) fn ecdsa_signature_blob(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    Writer::new(&mut blob).string(&mpint(r)).string(&mpint(s));
    blob
}

/// Checks `signature`, in SSH wire encoding, over `data` with the public key `listed`, as
/// `sshd` will.
///
/// # Errors
///
/// The reason sshd would not take it, as the text after `received:`.
pub(crate) fn verify_as_sshd_does(
    listed: &PublicKeyInfo,
    data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let public_key = PublicKey::from_bytes(&listed.blob).map_err(|error| error.to_string())?;
    let signature = Signature::try_from(signature).map_err(|error| error.to_string())?;
    public_key.key_data().verify(data, &signature).map_err(|error| error.to_string())
}

/// A key that its device signs with.
pub trait SigningSource: Send + Sync {
    /// Asks the device to sign `data`, the bytes of an ssh-agent sign request, and returns
    /// the signature in SSH wire encoding. `flags` are the request's; only RSA keys read
    /// them, so a device of another algorithm may ignore them.
    ///
    /// The call may wait for the user to touch the device or answer its prompt, for as
    /// long as the device's own timeout allows. `cancelled` returns true once the client
    /// has gone; a source polls it while it waits and gives up when it does. The agent
    /// discards whatever answer comes after that.
    ///
    /// # Errors
    ///
    /// [`DeviceError`] says whether the device was missing, the user refused or did not
    /// answer in time, the key changed or could not be read, the data is not one this key
    /// may sign, or the device failed.
    fn sign(
        &self,
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, DeviceError>;

    /// [`Self::sign`] for a caller that can ask the user for a PIN, through `pins`, if the
    /// device wants one. A source whose device never asks for a PIN keeps this default.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    fn sign_asking(
        &self,
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
        _pins: &dyn PinAsker,
    ) -> Result<Vec<u8>, DeviceError> {
        self.sign(data, flags, cancelled)
    }
}

/// Why a device gave no signature. Each variant holds the whole message for the user, in
/// the form `(what): expected X | received: Y`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceError {
    /// No device that holds the key could be reached: it is unplugged, or the one that is
    /// plugged in does not hold this key.
    Missing(String),
    /// The user said no: cancelled the system prompt, or the device refused.
    Refused(String),
    /// Nobody answered the device before it gave up.
    TimedOut(String),
    /// What backs the key is no longer the key that was listed, such as a file replaced
    /// by one for another key, or a signature the listed key does not verify. Nothing is
    /// signed with a key the user did not see.
    KeyChanged(String),
    /// What backs the key could not be read, such as a file that was deleted.
    KeyUnavailable(String),
    /// The key may not sign this data: a security key made for a web application signs
    /// only SSH logins and `ssh-keygen -Y` signatures, so a web site's challenge cannot be
    /// passed through the agent.
    NotSshData(String),
    /// Anything else: the device answered with an error, or its answer did not parse.
    Failed(String),
}

impl DeviceError {
    /// Stable identifier of the reason, as written to the audit log.
    #[must_use]
    pub const fn audit_reason(&self) -> &'static str {
        match self {
            Self::Missing(_) => "device-missing",
            Self::Refused(_) => "device-refused",
            Self::TimedOut(_) => "device-timeout",
            Self::KeyChanged(_) => "key-changed",
            Self::KeyUnavailable(_) => "key-unavailable",
            Self::NotSshData(_) => "not-ssh-data",
            Self::Failed(_) => "device-failed",
        }
    }

    /// The outcome the audit log gives the request: the data refused by the key's own
    /// restriction is refused, anything else failed.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(self, Self::NotSshData(_))
    }
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(message)
            | Self::Refused(message)
            | Self::TimedOut(message)
            | Self::KeyChanged(message)
            | Self::KeyUnavailable(message)
            | Self::NotSshData(message)
            | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DeviceError {}

#[cfg(test)]
pub(crate) mod ssh_keygen_interop;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ecdsa_blob_is_r_and_s_as_mpints() {
        // The top bit of r is set, so it gains a zero byte; s loses its leading zero.
        assert_eq!(
            ecdsa_signature_blob(&[0x80, 0x01], &[0x00, 0x05]),
            [0, 0, 0, 3, 0x00, 0x80, 0x01, 0, 0, 0, 1, 0x05]
        );
    }

    #[test]
    fn every_device_error_has_its_own_audit_reason_and_shows_its_message() {
        let errors = [
            DeviceError::Missing("(security key): expected a device | received: none".into()),
            DeviceError::Refused("refused".into()),
            DeviceError::TimedOut("timed out".into()),
            DeviceError::KeyChanged("changed".into()),
            DeviceError::KeyUnavailable("unreadable".into()),
            DeviceError::NotSshData("not ssh".into()),
            DeviceError::Failed("failed".into()),
        ];
        let reasons: Vec<&str> = errors.iter().map(DeviceError::audit_reason).collect();
        assert_eq!(
            reasons,
            [
                "device-missing",
                "device-refused",
                "device-timeout",
                "key-changed",
                "key-unavailable",
                "not-ssh-data",
                "device-failed"
            ]
        );
        let refusals: Vec<&str> = errors
            .iter()
            .filter(|error| error.is_refusal())
            .map(DeviceError::audit_reason)
            .collect();
        assert_eq!(refusals, ["not-ssh-data"], "(refused, not failed): expected only not-ssh-data");
        assert_eq!(
            errors[0].to_string(),
            "(security key): expected a device | received: none",
            "(display): expected the message as given"
        );
    }
}
