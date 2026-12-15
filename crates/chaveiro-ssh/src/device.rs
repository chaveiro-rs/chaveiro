// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys whose private half stays in a device: a FIDO security key, a TPM, a Secure Enclave.
//!
//! Such a key has nothing for a [`crate::key::KeySource`] to return. The agent lists it by
//! its public half and hands each approved request to its [`SigningSource`], which asks the
//! device for the signature. Nothing secret passes through the agent, so nothing is
//! retained or sealed for it; the device asks for its own touch or PIN.

use std::fmt;

use chaveiro_ssh_parse::SignFlags;

/// A key that its device signs with.
pub trait SigningSource: Send + Sync {
    /// Asks the device to sign `data`, the bytes of an ssh-agent sign request, and returns
    /// the signature in SSH wire encoding. `flags` are the request's; only RSA keys read
    /// them, so a device of another algorithm may ignore them.
    ///
    /// The call may wait for the user to touch the device or answer its prompt, for as
    /// long as the device's own timeout allows.
    ///
    /// # Errors
    ///
    /// [`DeviceError`] says whether the device was missing, the user refused or did not
    /// answer in time, the key changed, or the device failed.
    fn sign(&self, data: &[u8], flags: SignFlags) -> Result<Vec<u8>, DeviceError>;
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
    /// by one for another key. Nothing is signed with a key the user did not see.
    KeyChanged(String),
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
            Self::Failed(_) => "device-failed",
        }
    }
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(message)
            | Self::Refused(message)
            | Self::TimedOut(message)
            | Self::KeyChanged(message)
            | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DeviceError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_device_error_has_its_own_audit_reason_and_shows_its_message() {
        let errors = [
            DeviceError::Missing("(security key): expected a device | received: none".into()),
            DeviceError::Refused("refused".into()),
            DeviceError::TimedOut("timed out".into()),
            DeviceError::KeyChanged("changed".into()),
            DeviceError::Failed("failed".into()),
        ];
        let reasons: Vec<&str> = errors.iter().map(DeviceError::audit_reason).collect();
        assert_eq!(
            reasons,
            ["device-missing", "device-refused", "device-timeout", "key-changed", "device-failed"]
        );
        assert_eq!(
            errors[0].to_string(),
            "(security key): expected a device | received: none",
            "(display): expected the message as given"
        );
    }
}
