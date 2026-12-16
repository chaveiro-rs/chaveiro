// SPDX-License-Identifier: GPL-3.0-or-later

//! SSH keys kept in the Secure Enclave of a Mac, as a blob the caller stores.
//!
//! A P-256 key made in the enclave never leaves the chip: root on the Mac can ask the enclave
//! to sign while the key is usable, and with an access control of user presence or biometry
//! the enclave itself asks for Touch ID or the password at each signature, but nobody can
//! copy the key to another machine.
//!
//! The key is not a keychain item. A permanent enclave key lives in the data protection
//! keychain, which needs the `keychain-access-groups` entitlement and so a Developer ID build
//! with a provisioning profile. A key made with `kSecAttrIsPermanent` false has no item, and
//! its `kSecAttrTokenOID` attribute is an opaque blob the enclave wrapped to this chip: it is
//! what CryptoKit hands out as `SecureEnclave.P256.Signing.PrivateKey.dataRepresentation` and
//! `age-plugin-se` keeps in a file. Handing the blob back to `SecKeyCreateWithData` gives the
//! same key again, on this Mac only, with no entitlement; an ad hoc signed build does it too.
//! The blob is no secret off the chip, since nothing but this Mac's enclave can use it, but
//! the access control inside it is what asks the user.
//!
//! [`EnclaveKeys`] is that surface, split from what the SSH side makes of it so both can be
//! tested without an enclave: `SystemEnclaveKeys` (macOS only) is the real one, and the types
//! here, the error classification included, build everywhere.
//!
//! Sources: Apple, "Protecting keys with the Secure Enclave" and "Storing CryptoKit Keys in
//! the Keychain" (the enclave's data representation is an encrypted block only the same
//! enclave can restore the key from); the open source Security framework, `SecCTKKey`'s
//! `initWithAttributes:error:`, which loads the token object of `kSecAttrTokenOID` when the
//! attribute is present and makes a new key when it is not.

use std::fmt;

#[cfg(target_os = "macos")]
mod system;

#[cfg(target_os = "macos")]
pub use system::SystemEnclaveKeys;

/// Length of the SEC1 uncompressed point of a P-256 public key: `0x04 || X || Y`.
pub const P256_POINT_LENGTH: usize = 1 + 32 + 32;

/// What the enclave asks of the user for each signature with a key. The key's wrapped blob
/// carries it, and the enclave enforces it, not this program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnclaveAccess {
    /// Touch ID, Apple Watch or the Mac's password: `kSecAccessControlUserPresence`.
    UserPresence,
    /// Touch ID of the fingers enrolled when the key was made, and no fallback to a password:
    /// `kSecAccessControlBiometryCurrentSet`. Enrolling another finger makes the key
    /// unusable for good.
    BiometryCurrentSet,
    /// Nothing asked: the key signs for any process of the user that can load its blob. Not
    /// offered by the configuration or the command line; it exists so that a runner without
    /// a person at the screen can sign.
    Unprompted,
}

/// A key just made: the blob that gives it back, and its public half.
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedEnclaveKey {
    /// The wrapped key: store it, it opens nothing off this Mac's enclave.
    pub blob: Vec<u8>,
    /// The public key as a SEC1 uncompressed point.
    pub public_point: Vec<u8>,
}

impl fmt::Debug for CreatedEnclaveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedEnclaveKey")
            .field("blob_length", &self.blob.len())
            .field("public_point_length", &self.public_point.len())
            .finish()
    }
}

/// Why the enclave did not do what it was asked. Each variant holds the whole reason for the
/// user, as `(what): expected X | received: Y`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnclaveFailure {
    /// There is no usable Secure Enclave: a Mac without one (Intel without a T2 chip), a
    /// system that is not macOS, or a system that refuses to make a key.
    NoEnclave(String),
    /// The blob is not one this Mac's enclave takes: a key made on another Mac, a corrupted
    /// blob, or an enclave that cannot be reached.
    BlobRejected(String),
    /// The user cancelled the prompt of the key's access control.
    Cancelled(String),
    /// The enclave refused the user's fingerprint or password, or biometry is locked out.
    NotAuthenticated(String),
    /// Anything else.
    Failed(String),
}

impl EnclaveFailure {
    /// The reason, for the user.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::NoEnclave(reason)
            | Self::BlobRejected(reason)
            | Self::Cancelled(reason)
            | Self::NotAuthenticated(reason)
            | Self::Failed(reason) => reason,
        }
    }
}

impl fmt::Display for EnclaveFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for EnclaveFailure {}

/// The Secure Enclave of this Mac, as far as this program uses it for SSH keys.
pub trait EnclaveKeys: Send + Sync {
    /// Makes a P-256 key in the enclave with `access` and returns the blob that gives it
    /// back and its public half.
    ///
    /// # Errors
    ///
    /// [`EnclaveFailure::NoEnclave`] where there is no enclave to make a key in.
    fn create_key(&self, access: EnclaveAccess) -> Result<CreatedEnclaveKey, EnclaveFailure>;

    /// The public half of the key `blob` gives back, as a SEC1 uncompressed point. Asks the
    /// enclave to load the key, which it does without asking the user.
    ///
    /// # Errors
    ///
    /// [`EnclaveFailure::BlobRejected`] for a blob this Mac's enclave does not take.
    fn public_point(&self, blob: &[u8]) -> Result<Vec<u8>, EnclaveFailure>;

    /// Signs `data` with the key `blob` gives back: ECDSA over its SHA-256, as the DER
    /// `SEQUENCE { r INTEGER, s INTEGER }` of X9.62 that `SecKeyCreateSignature` returns.
    /// The enclave asks the user as the key's access control says, and the call waits for the
    /// answer.
    ///
    /// # Errors
    ///
    /// [`EnclaveFailure::Cancelled`] and [`EnclaveFailure::NotAuthenticated`] for a prompt
    /// the user closed or failed, [`EnclaveFailure::BlobRejected`] for a blob the enclave does
    /// not take, and [`EnclaveFailure::Failed`] for the rest.
    fn sign(&self, blob: &[u8], data: &[u8]) -> Result<Vec<u8>, EnclaveFailure>;
}

/// `errSecUserCanceled`.
const ERR_SEC_USER_CANCELED: isize = -128;
/// `LAErrorUserCancel`, of the LocalAuthentication domain the framework may report instead.
const LA_ERROR_USER_CANCEL: isize = -2;
/// `errSecAuthFailed`.
const ERR_SEC_AUTH_FAILED: isize = -25_293;
/// `LAErrorAuthenticationFailed`.
const LA_ERROR_AUTHENTICATION_FAILED: isize = -1;
/// `LAErrorBiometryLockout`.
const LA_ERROR_BIOMETRY_LOCKOUT: isize = -8;
/// `errSecInteractionNotAllowed`: the prompt cannot be shown, such as before the first
/// unlock after a boot or in a session without a screen.
const ERR_SEC_INTERACTION_NOT_ALLOWED: isize = -25_308;

/// The failure of a signature the framework refused with `code` and `detail`.
#[must_use]
pub fn signing_failure(code: Option<isize>, detail: &str) -> EnclaveFailure {
    let described = |expected: &str| {
        format!("(Secure Enclave signature): expected {expected} | received: {detail}")
    };
    match code {
        Some(ERR_SEC_USER_CANCELED | LA_ERROR_USER_CANCEL) => {
            EnclaveFailure::Cancelled(described("the prompt answered"))
        }
        Some(ERR_SEC_AUTH_FAILED | LA_ERROR_AUTHENTICATION_FAILED | LA_ERROR_BIOMETRY_LOCKOUT) => {
            EnclaveFailure::NotAuthenticated(described(
                "the user's fingerprint or password accepted",
            ))
        }
        Some(ERR_SEC_INTERACTION_NOT_ALLOWED) => EnclaveFailure::Failed(described(
            "a prompt the system can show; unlock the Mac and run the request again",
        )),
        _ => EnclaveFailure::Failed(described("a signature")),
    }
}

#[cfg(test)]
mod tests;
