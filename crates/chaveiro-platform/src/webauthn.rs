// SPDX-License-Identifier: GPL-3.0-or-later

//! Asking a FIDO security key for an assertion through the system's WebAuthn service.
//!
//! Windows owns the USB and NFC channels to a security key (a program without
//! administrator rights cannot open them itself), so a request goes through `webauthn.dll`,
//! which shows the system's own touch and PIN prompt. [`WebAuthnApi`] is that call, split
//! from what the SSH side makes of it so both can be tested without a device:
//! `SystemWebAuthn` (Windows only) is the real one, and the types here, the error
//! classification included, build everywhere.
//!
//! The data to sign goes in as the client data: Windows hashes it with SHA-256, which is
//! the hash OpenSSH's `sk-api` gives a middleware, so the device signs what `sshd` checks.

use std::fmt;
use std::time::Duration;

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::SystemWebAuthn;

/// One assertion to ask of a security key.
#[derive(Clone, PartialEq, Eq)]
pub struct AssertionCall {
    /// The relying party ID: the application the key was made for, such as `ssh:`.
    pub rp_id: String,
    /// The bytes Windows hashes with SHA-256 into the client data hash.
    pub client_data: Vec<u8>,
    /// The credential ID: the key handle of the `id_*_sk` file.
    pub credential_id: Vec<u8>,
    /// Other credentials that do as well: the device signs with whichever it holds.
    pub more_credential_ids: Vec<Vec<u8>>,
    /// Whether the PIN or biometric check is required, rather than discouraged.
    pub user_verification: bool,
    /// How long Windows waits for the touch.
    pub timeout: Duration,
}

impl fmt::Debug for AssertionCall {
    // Lengths only: the data is what a client asked to have signed, and the handle is the
    // key's credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionCall")
            .field("rp_id", &self.rp_id)
            .field("client_data_length", &self.client_data.len())
            .field("credential_id_length", &self.credential_id.len())
            .field("user_verification", &self.user_verification)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// What the device signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAssertion {
    /// The authenticator data: the application hash, the flags, the counter.
    pub authenticator_data: Vec<u8>,
    /// The device's signature: 64 bytes for Ed25519, DER for ECDSA.
    pub signature: Vec<u8>,
    /// The id of the credential that signed.
    pub credential_id: Vec<u8>,
}

/// Names one request in flight, so that another thread can cancel it. A Windows GUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancellationId(pub [u8; 16]);

/// Why Windows gave no assertion: the `HRESULT` it answered, and its name for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnFailure {
    /// The `HRESULT`.
    pub hresult: u32,
    /// The W3C error name Windows gives it (`NotAllowedError`), when it could say.
    pub name: Option<String>,
}

impl fmt::Display for WebAuthnFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Windows WebAuthn error {:#010x}", self.hresult)?;
        match &self.name {
            Some(name) => write!(f, " ({name})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for WebAuthnFailure {}

/// `NTE_EXISTS`.
pub const NTE_EXISTS: u32 = 0x8009_000F;
/// `NTE_NOT_FOUND`: no credential on the device matches the request.
pub const NTE_NOT_FOUND: u32 = 0x8009_0011;
/// `NTE_DEVICE_NOT_FOUND`: no security key is plugged in.
pub const NTE_DEVICE_NOT_FOUND: u32 = 0x8009_0035;
/// `NTE_USER_CANCELLED`: the person closed the prompt.
pub const NTE_USER_CANCELLED: u32 = 0x8009_0036;
/// `HRESULT_FROM_WIN32(ERROR_CANCELLED)`.
pub const HRESULT_ERROR_CANCELLED: u32 = 0x8007_04C7;
/// `HRESULT_FROM_WIN32(ERROR_TIMEOUT)`.
pub const HRESULT_ERROR_TIMEOUT: u32 = 0x8007_05B4;

/// What kind of failure an `HRESULT` is, in the terms the SSH side acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// No security key is plugged in.
    NoDevice,
    /// The device does not know the credential.
    CredentialNotFound,
    /// The prompt was closed, or the request cancelled.
    Cancelled,
    /// Nobody touched the key in time.
    TimedOut,
    /// Anything else.
    Other,
}

impl WebAuthnFailure {
    /// A failure with `hresult` and Windows' name for it.
    #[must_use]
    pub const fn new(hresult: u32, name: Option<String>) -> Self {
        Self { hresult, name }
    }

    /// What the `HRESULT` means. Windows answers `NotAllowedError` for all of these, so the
    /// name does not tell them apart and the code does.
    #[must_use]
    pub const fn kind(&self) -> FailureKind {
        match self.hresult {
            NTE_DEVICE_NOT_FOUND => FailureKind::NoDevice,
            NTE_NOT_FOUND => FailureKind::CredentialNotFound,
            NTE_USER_CANCELLED | HRESULT_ERROR_CANCELLED => FailureKind::Cancelled,
            HRESULT_ERROR_TIMEOUT => FailureKind::TimedOut,
            _ => FailureKind::Other,
        }
    }
}

/// The calls of the WebAuthn service a security key signature takes.
pub trait WebAuthnApi: Send + Sync {
    /// A fresh identifier for the request about to be made.
    ///
    /// # Errors
    ///
    /// [`WebAuthnFailure`] when the service cannot make one.
    fn new_cancellation_id(&self) -> Result<CancellationId, WebAuthnFailure>;

    /// Asks the device for an assertion and waits for the touch, for as long as
    /// [`AssertionCall::timeout`]. Blocks the calling thread, which shows no window of its
    /// own: Windows shows the prompt.
    ///
    /// # Errors
    ///
    /// [`WebAuthnFailure`] says why the device gave none.
    fn get_assertion(
        &self,
        call: &AssertionCall,
        cancellation: &CancellationId,
    ) -> Result<RawAssertion, WebAuthnFailure>;

    /// Cancels the request made with `cancellation`, which then fails as cancelled. A
    /// request that is not in flight is left alone.
    fn cancel(&self, cancellation: &CancellationId);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_hresult_windows_gives_a_security_key_maps_to_what_to_do() {
        let cases = [
            (NTE_DEVICE_NOT_FOUND, FailureKind::NoDevice),
            (NTE_NOT_FOUND, FailureKind::CredentialNotFound),
            (NTE_USER_CANCELLED, FailureKind::Cancelled),
            (HRESULT_ERROR_CANCELLED, FailureKind::Cancelled),
            (HRESULT_ERROR_TIMEOUT, FailureKind::TimedOut),
            // `NTE_EXISTS`, a device that is busy or refused for another reason, and an
            // `HRESULT` nothing here knows.
            (NTE_EXISTS, FailureKind::Other),
            (0x8000_4005, FailureKind::Other),
            (0, FailureKind::Other),
        ];
        for (hresult, expected) in cases {
            assert_eq!(
                WebAuthnFailure::new(hresult, None).kind(),
                expected,
                "(kind of {hresult:#010x}): expected {expected:?}"
            );
        }
    }

    #[test]
    fn a_failure_says_its_code_and_the_name_windows_gave_it() {
        let named = WebAuthnFailure::new(NTE_DEVICE_NOT_FOUND, Some("NotAllowedError".into()));
        assert_eq!(named.to_string(), "Windows WebAuthn error 0x80090035 (NotAllowedError)");
        let unnamed = WebAuthnFailure::new(0x8000_4005, None);
        assert_eq!(unnamed.to_string(), "Windows WebAuthn error 0x80004005");
    }

    #[test]
    fn a_call_shows_its_lengths_and_never_its_data_or_handle() {
        let call = AssertionCall {
            more_credential_ids: Vec::new(),
            rp_id: "ssh:".into(),
            client_data: b"the data a client asked to sign".to_vec(),
            credential_id: b"a key handle".to_vec(),
            user_verification: true,
            timeout: Duration::from_secs(30),
        };
        let shown = format!("{call:?}");
        assert!(
            shown.contains("client_data_length: 31") && shown.contains("credential_id_length: 12"),
            "(debug of a call): expected the lengths | received: {shown}"
        );
        assert!(
            !shown.contains("asked to sign") && !shown.contains("key handle"),
            "(debug of a call): expected no data | received: {shown}"
        );
    }
}
