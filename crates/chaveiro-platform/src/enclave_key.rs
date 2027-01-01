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
//! The same key also decrypts, which is how quick unlock with Touch ID keeps a secret: the
//! caller encrypts 32 random bytes to the public key with
//! `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM` (SEC 1 v2 section 5.1
//! with the ANSI X9.63 KDF over SHA-256 and AES-GCM, the DHIES of Abdalla, Bellare and
//! Rogaway, ISO/IEC 18033-2) and stores the ciphertext; only this enclave, after the access
//! control is met, gets the bytes back. A bare ECDH against a stored point would give the
//! same secret to anyone who has the public key and the point, and an ECDSA signature is not
//! guaranteed deterministic, so neither can stand for a secret kept by the chip.
//!
//! Sources: Apple, "Protecting keys with the Secure Enclave" and "Storing CryptoKit Keys in
//! the Keychain" (the enclave's data representation is an encrypted block only the same
//! enclave can restore the key from) and "Using keys for encryption" (`SecKeyAlgorithm`);
//! the open source Security framework, `SecCTKKey`'s `initWithAttributes:error:`, which
//! loads the token object of `kSecAttrTokenOID` when the attribute is present and makes a
//! new key when it is not.

use std::fmt;

use chaveiro_core::secret::SecretBytes;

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
    /// Touch ID of the fingers enrolled when the key was made, or the Mac's password:
    /// `kSecAccessControlBiometryCurrentSet | kSecAccessControlDevicePasscode` joined with
    /// `kSecAccessControlOr`. Unlike [`EnclaveAccess::BiometryCurrentSet`] a new fingerprint
    /// does not make the key unusable, since the password still opens it: whoever knows the
    /// Mac's password can use the key.
    BiometryCurrentSetOrPasscode,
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
    /// The system says the blob is corrupted, with a code that does not say for certain that it
    /// comes from the enclave. The key may be gone, so nothing that depends on it is deleted
    /// for this.
    BlobUnreadable(String),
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
            | Self::BlobUnreadable(reason)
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
    /// [`EnclaveFailure::BlobRejected`] for a blob this Mac's enclave does not take, and
    /// [`EnclaveFailure::BlobUnreadable`] for one that may be corrupted. The other calls that
    /// take a blob load it too, and fail in the same way.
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

    /// Encrypts `plaintext` to the key `blob` gives back, as ECIES: an ephemeral key, ECDH
    /// with the key's public half, the X9.63 KDF with SHA-256 and AES-GCM
    /// (`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). It needs the
    /// public half only, so the enclave asks the user nothing, and it takes whatever the
    /// key's access control. Only the enclave can decrypt the result, and then only as the
    /// key's access control allows.
    ///
    /// # Errors
    ///
    /// [`EnclaveFailure::BlobRejected`] for a blob the enclave does not take, and
    /// [`EnclaveFailure::Failed`] for the rest.
    fn encrypt(&self, blob: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EnclaveFailure>;

    /// Decrypts what [`EnclaveKeys::encrypt`] made for the key `blob` gives back. The enclave
    /// asks the user as the key's access control says, and the call waits for the answer.
    /// The plaintext is wiped when the returned value is dropped.
    ///
    /// # Errors
    ///
    /// [`EnclaveFailure::Cancelled`] and [`EnclaveFailure::NotAuthenticated`] for a prompt
    /// the user closed or failed, [`EnclaveFailure::BlobRejected`] for a blob the enclave
    /// does not take or a key it no longer lets anyone use (fingerprints enrolled since,
    /// for a key made with [`EnclaveAccess::BiometryCurrentSet`]), and
    /// [`EnclaveFailure::Failed`] for the rest, a ciphertext made for another key included.
    fn decrypt(&self, blob: &[u8], ciphertext: &[u8]) -> Result<SecretBytes, EnclaveFailure>;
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
/// `errSecItemNotFound`.
const ERR_SEC_ITEM_NOT_FOUND: isize = -25_300;
/// `LAErrorBiometryNotEnrolled`.
const LA_ERROR_BIOMETRY_NOT_ENROLLED: isize = -7;
/// `errSecParam`: what the framework answers for bytes that are no key.
const ERR_SEC_PARAM: isize = -50;
/// `errSecDecode`.
const ERR_SEC_DECODE: isize = -26_275;
/// `TKErrorCodeCorruptedData`, of CryptoTokenKit's `TKErrorDomain`.
const TK_ERROR_CORRUPTED_DATA: isize = -3;
/// The longest blob the callers store: their stored form gives its length two bytes.
const MAX_BLOB_LENGTH: usize = 65_535;

/// The failure of a signature the framework refused with `code` and `detail`.
#[must_use]
pub fn signing_failure(code: Option<isize>, detail: &str) -> EnclaveFailure {
    prompted_failure("signature", "a signature", code, detail)
}

/// The failure of loading a key from its blob, as the framework worded it in `message`.
///
/// Only the codes that say the blob is not a key of this enclave (`errSecParam`,
/// `errSecDecode`, `errSecItemNotFound`) are [`EnclaveFailure::BlobRejected`], which callers
/// act on by deleting what depended on the key. Any other code is a call that may work
/// later, such as the token daemon not being ready early in a login, and is
/// [`EnclaveFailure::Failed`]: it must never cost anyone their envelope.
///
/// `-3` is [`EnclaveFailure::BlobUnreadable`], which tells the user more and deletes nothing
/// either. The token answers it for a blob it does not know ("corrupted
/// objectID detected", seen on a macOS runner for 40 bytes of garbage). It is
/// `TKErrorCodeCorruptedData` in CryptoTokenKit's `TKErrorDomain` (Apple's `TKError.Code`:
/// "the system identified the data as corrupted"), but the code reaches here without its
/// domain, and a bare `-3` is not specific enough to delete an envelope for. A blob that is
/// plainly not one is refused by [`blob_shape_failure`] before the framework is asked.
#[must_use]
pub fn load_failure(code: Option<isize>, message: String) -> EnclaveFailure {
    match code {
        Some(ERR_SEC_PARAM | ERR_SEC_DECODE | ERR_SEC_ITEM_NOT_FOUND) => {
            EnclaveFailure::BlobRejected(message)
        }
        Some(TK_ERROR_CORRUPTED_DATA) => EnclaveFailure::BlobUnreadable(message),
        _ => EnclaveFailure::Failed(message),
    }
}

/// The refusal of a blob that cannot be a key's wrapped blob whatever the framework says:
/// none, or longer than the callers store. `None` for any other length, which only the
/// framework can judge; its format is Apple's and is not documented.
#[must_use]
pub fn blob_shape_failure(blob: &[u8]) -> Option<EnclaveFailure> {
    (blob.is_empty() || blob.len() > MAX_BLOB_LENGTH).then(|| {
        EnclaveFailure::BlobRejected(format!(
            "(Secure Enclave key blob): expected 1 to {MAX_BLOB_LENGTH} bytes | received: {} bytes",
            blob.len()
        ))
    })
}

/// The failure of a decryption the framework refused with `code` and `detail`.
///
/// A key whose access control no longer holds (`errSecItemNotFound`, which is what the
/// framework answers for a token object it no longer finds, and `LAErrorBiometryNotEnrolled`)
/// is a blob the enclave does not take any more, not a prompt the user failed: it never
/// opens again.
#[must_use]
pub fn decryption_failure(code: Option<isize>, detail: &str) -> EnclaveFailure {
    match code {
        Some(ERR_SEC_ITEM_NOT_FOUND | LA_ERROR_BIOMETRY_NOT_ENROLLED) => {
            EnclaveFailure::BlobRejected(format!(
                "(Secure Enclave decryption): expected a key the enclave still lets open | \
                 received: {detail}; its fingerprints changed, or this is another Mac"
            ))
        }
        _ => prompted_failure("decryption", "a decryption", code, detail),
    }
}

/// The failure of a call that may have asked the user, as `what` and `otherwise` word it.
fn prompted_failure(
    what: &str,
    otherwise: &str,
    code: Option<isize>,
    detail: &str,
) -> EnclaveFailure {
    let described = |expected: &str| {
        format!("(Secure Enclave {what}): expected {expected} | received: {detail}")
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
        _ => EnclaveFailure::Failed(described(otherwise)),
    }
}

#[cfg(test)]
mod tests;
