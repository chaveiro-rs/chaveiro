// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock: unlocking the vault with something other than the master password, such
//! as Windows Hello or Touch ID, without making the password optional.
//!
//! The account keeps a sealed copy of the user key (the *envelope*) in its token store
//! under the entry `quick-unlock`. It opens with a key that only a
//! [`QuickUnlockKeyProvider`] can produce, and the provider produces it only after the user
//! proves presence to the operating system (a face, a fingerprint, a PIN). The envelope is:
//!
//! - a format version;
//! - a random 32-byte *challenge*, which the provider turns into its secret: the same
//!   challenge gives the same secret on the same device and user, and no other input does;
//! - `created_at`: when the envelope was made, which takes the master password
//!   ([`Account::enable_quick_unlock`](super::Account::enable_quick_unlock));
//! - an unlock count, kept only when [`QuickUnlockLimits::max_unlocks`] is set;
//! - the user key, as the text form of an `EncString` (type 2) under the *wrapping key*.
//!
//! The wrapping key is HKDF-SHA256 of the provider's secret, salted with the challenge,
//! over an info string that holds a digest of the account (user id, KDF settings, salt and
//! wrapped user key as the cache has them), `created_at` and the unlock count. So:
//!
//! - a changed master password, KDF, salt or user key changes the digest, the wrapping key
//!   is another one and the envelope no longer opens;
//! - `created_at` and the count are authenticated: editing either makes the envelope fail
//!   to open;
//! - the provider's secret is never stored, and the envelope alone, without the user's
//!   presence, opens nothing.
//!
//! The age limit counts from the last time the master password opened the account, which
//! a second entry records (`quick-unlock-proof`, see the `proof` module): written after
//! every password unlock and at enrolment, never by a quick unlock, and authenticated by a
//! MAC under a key made from the user key, so a quick unlock checks it once the envelope
//! has opened. A missing, unreadable or unverified record means the master password is
//! needed.
//!
//! What this does not stop: whoever can run code as the user on an unlocked session can
//! ask the provider for the secret as the daemon does, and a same-user attacker who saved
//! an older envelope can put it back, which resets the unlock count. Putting back an older
//! password record only shortens the age window. Quick unlock replaces the typing of the
//! master password at unlock and nothing else; approvals that ask for the master password
//! keep asking for the typed one.
//!
//! The entries do not depend on the account: [`QuickUnlockEntries`] (the `entries` module)
//! does everything that needs only a token store, a clock reading, a binding digest and the
//! limits, and the account's flow (the `flow` module) adds the state checks around it. Any
//! other source of a secret, a database file for one, seals its own key with the same
//! envelope, record, limits and refusals through the same type, under a binding made with
//! [`source_binding`] and a system credential named by [`source_credential_id`].

use std::fmt;
use std::sync::Mutex;

use chaveiro_core::secret::SecretBytes;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cache::CacheIndex;
use crate::crypto::encoding::{b64_decode, b64_encode};
use crate::crypto::keys::SymmetricKey;
use crate::crypto::{CryptoError, EncString};
use rand_core::CryptoRng;

mod entries;
mod flow;
mod proof;

pub use entries::{
    OpenedQuickUnlockKey, QuickUnlockEnrolment, QuickUnlockEntries, QuickUnlockOpenFailure,
    QuickUnlockRefusal, QuickUnlockWording, QuickUnlockWriteError, SealedQuickUnlockKey,
};
pub use flow::{
    EnableQuickUnlockTicket, EnabledQuickUnlock, QuickUnlockAttempt, QuickUnlockTicket,
};

/// Token store entry of the envelope.
pub(super) const ENTRY: &str = "quick-unlock";
/// The envelope format this code writes and reads.
const ENVELOPE_VERSION: u32 = 1;
/// The size of the challenge, in bytes.
pub const CHALLENGE_LEN: usize = 32;
/// The shortest provider secret accepted, in bytes: shorter than the key it protects is
/// a weaker lock than the password's own.
pub const MIN_SECRET_LEN: usize = 32;
// The error text of `wrapping_key` names this size as a literal.
const _: () = assert!(MIN_SECRET_LEN == 32);
/// An envelope dated further ahead than this is not believed: a clock that was set back
/// would otherwise stretch its age limit.
const FUTURE_SKEW_SECONDS: u64 = 300;
/// Domain separation of the wrapping key.
const WRAPPING_INFO: &[u8] = b"chaveiro quick-unlock v1";
/// Domain separation of the account digest.
const BINDING_LABEL: &[u8] = b"chaveiro quick-unlock account v1";
/// Domain separation of the credential id.
const CREDENTIAL_LABEL: &[u8] = b"chaveiro quick-unlock credential v1";
/// Domain separation of the digest of a source that is not an account.
const SOURCE_BINDING_LABEL: &[u8] = b"chaveiro quick-unlock source v1";
/// Domain separation of the credential id of a source that is not an account.
const SOURCE_CREDENTIAL_LABEL: &[u8] = b"chaveiro quick-unlock source credential v1";
/// A master password checked without an unlock rewrites the record of the last one only
/// when that record is at least this old: an hour.
const PROOF_REFRESH_SECONDS: u64 = 60 * 60;

/// How long an envelope may be used after the master password last proved it: 14 days,
/// the configuration's default.
pub const DEFAULT_MAX_AGE_SECONDS: u64 =
    chaveiro_core::config::VaultConfig::DEFAULT_QUICK_UNLOCK_MAX_AGE.as_secs();

/// When an envelope stops being accepted. Both bounds are checked on every quick unlock;
/// the envelope is deleted when one is crossed, and the master password is needed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuickUnlockLimits {
    /// Seconds since the master password was last proved ([`DEFAULT_MAX_AGE_SECONDS`]).
    pub max_age_seconds: u64,
    /// How many quick unlocks one proof of the password allows, when limited. Counting
    /// rewrites the envelope at each unlock, which costs a token store write (about a
    /// quarter of a second in Windows Credential Manager), so it is off by default.
    pub max_unlocks: Option<u32>,
}

impl Default for QuickUnlockLimits {
    fn default() -> Self {
        Self { max_age_seconds: DEFAULT_MAX_AGE_SECONDS, max_unlocks: None }
    }
}

/// Extra input of a provider call.
///
/// Windows Hello can parent its dialog to a window of the caller, which keeps it from
/// opening behind other windows; a provider that cannot ignores the field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProviderContext {
    /// The native handle of the window to parent the user-presence dialog to, as an
    /// integer (an `HWND` on Windows).
    pub window: Option<u64>,
    /// The key an [`enrol`](QuickUnlockKeyProvider::enrol) makes also opens with the
    /// device's own password (the Mac's login password), not only with the fingerprints
    /// enrolled now. The key's access control is fixed when it is made; on a
    /// [`derive`](QuickUnlockKeyProvider::derive), `false` means a key made that way is
    /// refused, so one left from before the setting was turned off opens nothing. A provider
    /// that has no such choice ignores it.
    pub accepts_device_password: bool,
}

impl ProviderContext {
    /// This context for an enrolment whose key also opens with the device's password.
    #[must_use]
    pub const fn accepting_device_password(self) -> Self {
        Self { accepts_device_password: true, ..self }
    }
}

/// Whether a provider can be used on this device now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// The device can prove the user's presence and make the secret.
    Available,
    /// It cannot, and why.
    Unavailable {
        /// What is missing, as the system said it.
        reason: String,
    },
}

/// Why a provider call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderError {
    /// The user dismissed the prompt or did not pass it. Nothing is invalidated: they can
    /// try again.
    Cancelled,
    /// The mechanism cannot be used now (no Hello set up, the device is busy). Nothing is
    /// invalidated.
    Unavailable {
        /// Why.
        reason: String,
    },
    /// The system has no credential for this challenge any more, because it was deleted
    /// or reset (a new PIN or enrolment). The envelope cannot open again and is deleted.
    CredentialGone {
        /// Why.
        reason: String,
    },
    /// Any other failure. Nothing is invalidated.
    Failed {
        /// What went wrong, without secret material.
        reason: String,
    },
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str(
                "(quick unlock): expected the user to pass the system prompt | received: \
                 cancelled",
            ),
            Self::Unavailable { reason } => write!(
                f,
                "(quick unlock): expected the system prompt to be available | received: {reason}"
            ),
            Self::CredentialGone { reason } => write!(
                f,
                "(quick unlock credential): expected the system credential of the envelope | \
                 received: {reason}"
            ),
            Self::Failed { reason } => {
                write!(
                    f,
                    "(quick unlock): expected the system to make the key | received: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for ProviderError {}

/// The operating system side of quick unlock: a key that exists only after the user proves
/// presence.
///
/// The account calls it with a challenge and uses the bytes it returns as input key
/// material for HKDF. A provider has to guarantee:
///
/// - the same challenge always gives the same secret, on this device, for this user, until
///   [`forget`](Self::forget) or a reset of the system credential;
/// - the secret is at least [`MIN_SECRET_LEN`] bytes and unpredictable without the
///   system's check of the user;
/// - nothing is kept by the provider beyond what the system holds.
///
/// A mechanism whose determinism the platform does not promise (Windows Hello's RSA
/// signature) has to prove it in [`enrol`](Self::enrol), by making the secret twice and
/// comparing, and fail otherwise: a secret that cannot be made again locks the user out of
/// quick unlock only, as the master password stays the root secret.
///
/// Calls block, can take seconds (the user is answering a prompt) and may run on any
/// thread.
pub trait QuickUnlockKeyProvider: Send + Sync {
    /// Whether the device can do quick unlock now.
    fn availability(&self) -> Availability;

    /// Makes a new system credential, replacing the one of an earlier enrolment, and
    /// returns the secret it gives for `challenge`.
    ///
    /// # Errors
    /// [`ProviderError`]: the user cancelled, the mechanism is unavailable, or it failed.
    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError>;

    /// The secret the system credential gives for `challenge`, after it checks the user.
    ///
    /// # Errors
    /// [`ProviderError::CredentialGone`] when the credential no longer exists; the other
    /// variants as for [`enrol`](Self::enrol).
    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError>;

    /// Deletes the system credential. Called when the user turns quick unlock off; the
    /// envelope is useless without it. A credential that is gone already is not an error,
    /// and a failure here changes nothing for the caller.
    fn forget(&self) {}
}

/// What the account says about its envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockStatus {
    /// No envelope.
    NotEnrolled,
    /// An envelope the limits still accept. It may fail to open later: only the provider
    /// and the account can tell.
    Enrolled {
        /// When the envelope was made, by the master password.
        created_at: u64,
        /// The quick unlocks counted since, when [`QuickUnlockLimits::max_unlocks`] is set.
        unlocks: u32,
        /// When the master password last opened the account, as the stored record claims;
        /// the unlock verifies it. The age limit counts from here.
        password_proved_at: u64,
    },
    /// An envelope that no unlock will accept, and why. The next quick unlock deletes it.
    Unusable {
        /// Why, in the form of an error's received part.
        reason: String,
    },
}

/// Why a quick unlock did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuickUnlockError {
    /// No envelope: quick unlock was never turned on, or an earlier failure deleted it.
    NotEnrolled,
    /// The user cancelled the system prompt. The envelope is kept.
    Cancelled,
    /// The mechanism cannot be used now. The envelope is kept.
    ProviderUnavailable {
        /// Why.
        reason: String,
    },
    /// The system failed to make the key. The envelope is kept.
    ProviderFailed {
        /// Why.
        reason: String,
    },
    /// The envelope cannot be used and was deleted: expired, edited, for another
    /// password or KDF, or its system credential is gone. The master password unlocks and
    /// quick unlock has to be turned on again.
    Invalidated {
        /// Why.
        reason: String,
    },
    /// The master password was last typed longer ago than the age limit, so the envelope
    /// was deleted: quick unlock is off until it is turned on again.
    Expired {
        /// The age limit it ran past, in seconds.
        max_age_seconds: u64,
    },
    /// The account changed while the system prompt was open (a lock, a logout, an unlock
    /// by the password, a session that ended, and for an enrolment new key settings), so
    /// the result was thrown away. Nothing was applied or deleted.
    Superseded {
        /// What the account is now.
        received: String,
    },
}

impl fmt::Display for QuickUnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnrolled => f.write_str(
                "(quick unlock): expected quick unlock turned on | received: no envelope; unlock \
                 with the master password",
            ),
            Self::Cancelled => f.write_str(
                "(quick unlock): expected the user to pass the system prompt | received: \
                 cancelled",
            ),
            Self::ProviderUnavailable { reason } => write!(
                f,
                "(quick unlock): expected the system prompt to be available | received: {reason}"
            ),
            Self::ProviderFailed { reason } => write!(
                f,
                "(quick unlock): expected the system to make the key | received: {reason}"
            ),
            Self::Invalidated { reason } => write!(
                f,
                "(quick unlock): expected a usable envelope | received: {reason}; it was \
                 deleted, unlock with the master password"
            ),
            Self::Expired { max_age_seconds } => write!(
                f,
                "(quick unlock): expected the master password typed within the last \
                 {max_age_seconds} seconds | received: longer ago; quick unlock turned off, \
                 unlock with the master password and turn it on again"
            ),
            Self::Superseded { received } => write!(
                f,
                "(quick unlock result): expected the vault as the prompt found it | \
                 received: {received}; nothing applied, try again"
            ),
        }
    }
}

impl std::error::Error for QuickUnlockError {}

/// The stored form of the envelope. Unknown fields are refused: an envelope of a newer
/// format must not be half understood.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Envelope {
    v: u32,
    /// Base64 of the 32-byte challenge.
    challenge: String,
    created_at: u64,
    unlocks: u32,
    /// Text form of the `EncString` holding the user key.
    wrapped: String,
}

/// An envelope after its fields were read and checked for shape.
pub(super) struct ParsedEnvelope {
    pub(super) challenge: [u8; CHALLENGE_LEN],
    pub(super) created_at: u64,
    pub(super) unlocks: u32,
    pub(super) wrapped: EncString,
}

impl Envelope {
    /// An envelope holding `user_key` under the wrapping key made from `secret`.
    pub(super) fn seal(
        user_key: &SymmetricKey,
        secret: &SecretBytes,
        challenge: &[u8; CHALLENGE_LEN],
        binding: &[u8; 32],
        created_at: u64,
        unlocks: u32,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, CryptoError> {
        let wrapping = wrapping_key(secret, challenge, binding, created_at, unlocks)?;
        let wrapped = user_key.wrap_with(&wrapping, rng)?;
        Ok(Self {
            v: ENVELOPE_VERSION,
            challenge: b64_encode(challenge),
            created_at,
            unlocks,
            wrapped: wrapped.to_string(),
        })
    }

    pub(super) fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
        serde_json::to_vec(self).map(Zeroizing::new)
    }

    /// Reads stored bytes. The error is the received part of a message.
    pub(super) fn parse(bytes: &[u8]) -> Result<ParsedEnvelope, String> {
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("an unreadable envelope ({error})"))?;
        if envelope.v != ENVELOPE_VERSION {
            return Err(format!(
                "envelope version {}, this build reads {ENVELOPE_VERSION}",
                envelope.v
            ));
        }
        let challenge = b64_decode("quick unlock challenge", &envelope.challenge)
            .map_err(|error| error.to_string())?;
        let challenge: [u8; CHALLENGE_LEN] = challenge.try_into().map_err(|rest: Vec<u8>| {
            format!("a challenge of {} bytes, expected {CHALLENGE_LEN}", rest.len())
        })?;
        let wrapped = envelope
            .wrapped
            .parse::<EncString>()
            .map_err(|error| format!("an unreadable sealed key ({error})"))?;
        Ok(ParsedEnvelope {
            challenge,
            created_at: envelope.created_at,
            unlocks: envelope.unlocks,
            wrapped,
        })
    }
}

impl ParsedEnvelope {
    /// Why the unlock count of the limits does not accept this envelope, if it does not.
    /// The age is not judged here: it counts from the last master password unlock, which
    /// the envelope does not know (see [`proof`]).
    pub(super) fn count_refusal(&self, limits: &QuickUnlockLimits) -> Option<String> {
        let max = limits.max_unlocks?;
        (self.unlocks >= max)
            .then(|| format!("{} quick unlocks used, the limit is {max}", self.unlocks))
    }

    /// Opens the envelope: the user key it holds.
    pub(super) fn open(
        &self,
        secret: &SecretBytes,
        binding: &[u8; 32],
    ) -> Result<SymmetricKey, CryptoError> {
        let wrapping =
            wrapping_key(secret, &self.challenge, binding, self.created_at, self.unlocks)?;
        SymmetricKey::unwrap_with(&wrapping, &self.wrapped)
    }
}

/// SHA-256 over the parts of the cache that make the user key what it is: the user id, the
/// KDF settings, the salt and the wrapped user key. Each field is length-prefixed, so no
/// two accounts hash the same bytes.
pub(super) fn account_binding(index: &CacheIndex) -> [u8; 32] {
    fn optional(hash: &mut Sha256, value: Option<u32>) {
        match value {
            Some(value) => {
                hash.update([1]);
                hash.update(value.to_be_bytes());
            }
            None => hash.update([0]),
        }
    }
    let mut hash = Sha256::new();
    hash_field(&mut hash, BINDING_LABEL);
    hash_field(&mut hash, index.user_id.as_bytes());
    hash.update(index.kdf.kdf_type.to_be_bytes());
    hash.update(index.kdf.iterations.to_be_bytes());
    optional(&mut hash, index.kdf.memory);
    optional(&mut hash, index.kdf.parallelism);
    hash_field(&mut hash, index.salt.as_bytes());
    hash_field(&mut hash, index.wrapped_user_key.as_bytes());
    hash.finalize().into()
}

/// 16 hex digits of SHA-256 over the server and the user id, length-prefixed: a name for
/// the account's system credential that says nothing about the account to whoever lists
/// the credentials, and stays the same across logins of the same account.
pub(super) fn credential_id(index: &CacheIndex) -> String {
    credential_name(CREDENTIAL_LABEL, &[index.server.as_bytes(), index.user_id.as_bytes()])
}

/// The binding of a source that is not an account: SHA-256 over a label of this use, the
/// `kind` of source ("keepass-database") and the `fields` that make it what it is, each
/// length-prefixed so that no two sources hash the same bytes. Put in the fields whatever,
/// once changed, must stop the envelope from opening (for a database file: its identity and
/// the digest of its key), and nothing that changes between two runs.
///
/// Another label than an account's, so a source never binds to the digest of an account.
#[must_use]
pub fn source_binding(kind: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash_field(&mut hash, SOURCE_BINDING_LABEL);
    hash_field(&mut hash, kind.as_bytes());
    for field in fields {
        hash_field(&mut hash, field);
    }
    hash.finalize().into()
}

/// The name of the system credential of a source that is not an account, from the same
/// inputs as [`source_binding`]: 16 hex digits, as for an account's credential, that say
/// nothing about the source to whoever lists the credentials and stay the same across runs.
/// Put in the fields what names the source and not what changes it (a path, not a digest).
///
/// Another label than an account's, so a source never takes the credential of an account.
#[must_use]
pub fn source_credential_id(kind: &str, fields: &[&[u8]]) -> String {
    let named: Vec<&[u8]> =
        std::iter::once(kind.as_bytes()).chain(fields.iter().copied()).collect();
    credential_name(SOURCE_CREDENTIAL_LABEL, &named)
}

/// Domain separation of the MAC half of [`source_sealed_key`].
const SOURCE_KEY_LABEL: &[u8] = b"chaveiro quick-unlock source key v1";

/// The MAC key that goes with a source's 32-byte secret: HKDF-SHA256 of it.
fn source_mac_key(secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut mac_key = Zeroizing::new([0u8; 32]);
    // 32 bytes is within what HKDF-SHA256 expands to, so this cannot fail; a failure
    // would leave zeros, which `source_secret` then refuses.
    let _ = Hkdf::<Sha256>::new(None, secret).expand(SOURCE_KEY_LABEL, mac_key.as_mut_slice());
    mac_key
}

/// The key the entries seal for a source whose own secret is 32 bytes, such as the digest
/// of a database's composite key: the secret, then a MAC key made from it, so the
/// envelope and the record of the last password are keyed as an account's are.
///
/// # Errors
/// [`CryptoError`] when the key type refuses the bytes, which 64 bytes never are.
pub fn source_sealed_key(secret: &[u8; 32]) -> Result<SymmetricKey, CryptoError> {
    let mut bytes = Zeroizing::new([0u8; 64]);
    let (first, second) = bytes.split_at_mut(32);
    first.copy_from_slice(secret);
    second.copy_from_slice(source_mac_key(secret).as_slice());
    SymmetricKey::from_bytes(bytes.as_slice())
}

/// The secret [`source_sealed_key`] packed into `key`. `None` for a key it did not make:
/// another size, or a MAC half that is not the secret's.
#[must_use]
pub fn source_secret(key: &SymmetricKey) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = key.to_bytes();
    let (first, second) = bytes.split_at_checked(32)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    if first.len() != 32 || second.len() != 32 {
        return None;
    }
    secret.copy_from_slice(first);
    let expected = source_mac_key(&secret);
    let differing = second
        .iter()
        .zip(expected.iter())
        .fold(0u8, |differing, (one, other)| differing | (one ^ other));
    (differing == 0).then_some(secret)
}

/// Hashes `bytes` behind their length, so the end of one field is never the start of the
/// next.
fn hash_field(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

/// The first 8 bytes of SHA-256 over `label` and `fields`, length-prefixed, as hex.
fn credential_name(label: &[u8], fields: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    hash_field(&mut hash, label);
    for field in fields {
        hash_field(&mut hash, field);
    }
    let digest = hash.finalize();
    crate::crypto::encoding::hex_encode(digest.get(..8).unwrap_or_default())
}

/// The 64-byte key that seals the user key: HKDF-SHA256 of `secret`, salted with the
/// challenge, with the account digest, `created_at` and the count in the info.
pub(super) fn wrapping_key(
    secret: &SecretBytes,
    challenge: &[u8; CHALLENGE_LEN],
    binding: &[u8; 32],
    created_at: u64,
    unlocks: u32,
) -> Result<SymmetricKey, CryptoError> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(CryptoError::malformed(
            "quick unlock secret",
            "at least 32 bytes",
            format!("{} bytes", secret.len()),
        ));
    }
    let mut info = Vec::with_capacity(WRAPPING_INFO.len() + 32 + 8 + 4);
    info.extend_from_slice(WRAPPING_INFO);
    info.extend_from_slice(binding);
    info.extend_from_slice(&created_at.to_be_bytes());
    info.extend_from_slice(&unlocks.to_be_bytes());
    let hkdf = Hkdf::<Sha256>::new(Some(challenge), secret.expose());
    let mut key = Zeroizing::new([0u8; 64]);
    hkdf.expand(&info, key.as_mut_slice()).map_err(|_| {
        CryptoError::malformed("quick unlock key", "a 64-byte HKDF output", "a refused length")
    })?;
    SymmetricKey::from_bytes(key.as_slice())
}

/// Why a provider's secret is not usable, if it is not.
pub(super) fn check_secret(secret: &SecretBytes) -> Result<(), ProviderError> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(ProviderError::Failed {
            reason: format!(
                "a secret of {} bytes, expected at least {MIN_SECRET_LEN}",
                secret.len()
            ),
        });
    }
    Ok(())
}

/// A [`QuickUnlockKeyProvider`] that makes its secrets from a seed instead of asking the
/// system. For tests of the account and of what builds on it.
///
/// Enrolling makes a new credential (a new seed), so the secret of an earlier envelope
/// stops matching, as with a real credential that was replaced.
#[derive(Debug, Default)]
pub struct FakeQuickUnlockProvider {
    state: Mutex<FakeState>,
}

#[derive(Debug, Default)]
struct FakeState {
    /// Seed of the credential, when there is one.
    credential: Option<[u8; 32]>,
    enrols: u32,
    derives: u32,
    forgets: u32,
    /// The window of the latest call.
    window: Option<u64>,
    /// [`ProviderContext::accepts_device_password`] of each `enrol`, in order.
    enrol_device_passwords: Vec<bool>,
    /// [`ProviderContext::accepts_device_password`] of each `derive`, in order.
    derive_device_passwords: Vec<bool>,
    /// Makes every call fail with this, while set.
    unavailable: Option<String>,
    /// Makes the next `derive` fail with this.
    next_derive_error: Option<ProviderError>,
    /// The size of the secrets, 64 bytes unless a test says otherwise.
    secret_len: Option<usize>,
}

impl FakeQuickUnlockProvider {
    /// A provider with no credential.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes every call fail as unavailable with `reason`, until [`Self::set_available`].
    pub fn set_unavailable(&self, reason: &str) {
        self.state().unavailable = Some(reason.to_owned());
    }

    /// Undoes [`Self::set_unavailable`].
    pub fn set_available(&self) {
        self.state().unavailable = None;
    }

    /// Makes the next `derive` fail with `error`; later ones work again.
    pub fn fail_next_derive(&self, error: ProviderError) {
        self.state().next_derive_error = Some(error);
    }

    /// Deletes the credential as the system does when the user resets Hello: `derive`
    /// then reports [`ProviderError::CredentialGone`].
    pub fn lose_credential(&self) {
        self.state().credential = None;
    }

    /// Makes later secrets `length` bytes long, to test the minimum.
    pub fn set_secret_len(&self, length: usize) {
        self.state().secret_len = Some(length);
    }

    /// How many times `enrol` succeeded.
    #[must_use]
    pub fn enrols(&self) -> u32 {
        self.state().enrols
    }

    /// How many times `derive` was called, whatever it answered.
    #[must_use]
    pub fn derives(&self) -> u32 {
        self.state().derives
    }

    /// How many times `forget` was called.
    #[must_use]
    pub fn forgets(&self) -> u32 {
        self.state().forgets
    }

    /// The window the latest `enrol` or `derive` was given.
    #[must_use]
    pub fn last_window(&self) -> Option<u64> {
        self.state().window
    }

    /// What each successful `enrol` was told about the device's password
    /// ([`ProviderContext::accepts_device_password`]), oldest first.
    #[must_use]
    pub fn enrolled_with_device_password(&self) -> Vec<bool> {
        self.state().enrol_device_passwords.clone()
    }

    /// What each `derive` was told about the device's password
    /// ([`ProviderContext::accepts_device_password`]), oldest first.
    #[must_use]
    pub fn derived_with_device_password(&self) -> Vec<bool> {
        self.state().derive_device_passwords.clone()
    }

    fn secret_for(state: &FakeState, seed: &[u8; 32], challenge: &[u8]) -> SecretBytes {
        let length = state.secret_len.unwrap_or(64);
        let mut bytes = Vec::with_capacity(length);
        let mut block = 0u32;
        while bytes.len() < length {
            let mut hash = Sha256::new();
            hash.update(b"fake quick unlock provider");
            hash.update(seed);
            hash.update(challenge);
            hash.update(block.to_be_bytes());
            bytes.extend_from_slice(&hash.finalize());
            block += 1;
        }
        bytes.truncate(length);
        SecretBytes::new(bytes)
    }
}

impl QuickUnlockKeyProvider for FakeQuickUnlockProvider {
    fn availability(&self) -> Availability {
        match &self.state().unavailable {
            Some(reason) => Availability::Unavailable { reason: reason.clone() },
            None => Availability::Available,
        }
    }

    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let mut state = self.state();
        state.window = context.window;
        if let Some(reason) = &state.unavailable {
            return Err(ProviderError::Unavailable { reason: reason.clone() });
        }
        state.enrols += 1;
        state.enrol_device_passwords.push(context.accepts_device_password);
        let mut hash = Sha256::new();
        hash.update(b"fake credential");
        hash.update(state.enrols.to_be_bytes());
        let seed: [u8; 32] = hash.finalize().into();
        state.credential = Some(seed);
        Ok(Self::secret_for(&state, &seed, challenge))
    }

    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let mut state = self.state();
        state.window = context.window;
        state.derives += 1;
        state.derive_device_passwords.push(context.accepts_device_password);
        if let Some(error) = state.next_derive_error.take() {
            return Err(error);
        }
        if let Some(reason) = &state.unavailable {
            return Err(ProviderError::Unavailable { reason: reason.clone() });
        }
        let Some(seed) = state.credential else {
            return Err(ProviderError::CredentialGone {
                reason: "the fake credential was deleted".into(),
            });
        };
        Ok(Self::secret_for(&state, &seed, challenge))
    }

    fn forget(&self) {
        let mut state = self.state();
        state.forgets += 1;
        state.credential = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::cache::CachedSshKey;
    use crate::model::wire::KdfRecord;

    fn index() -> CacheIndex {
        CacheIndex {
            format: 1,
            server: "https://vault.example".into(),
            email: "me@example.org".into(),
            user_id: "user-1".into(),
            kdf: KdfRecord { kdf_type: 0, iterations: 600_000, memory: None, parallelism: None },
            salt: "me@example.org".into(),
            wrapped_user_key: "2.aXY=|Y3Q=|bWFj".into(),
            account_keys: Default::default(),
            security_stamp: None,
            last_sync: 0,
            sync_file: "sync-0000000000000000.json".into(),
            sync_sha256: String::new(),
            ssh_keys: Vec::<CachedSshKey>::new(),
        }
    }

    fn secret(byte: u8, length: usize) -> SecretBytes {
        SecretBytes::new(vec![byte; length])
    }

    const CHALLENGE: [u8; CHALLENGE_LEN] = [7; CHALLENGE_LEN];

    fn key_bytes(key: &SymmetricKey) -> Vec<u8> {
        key.material().to_vec()
    }

    #[test]
    fn binding_changes_with_every_account_field() {
        let base = account_binding(&index());
        assert_eq!(base, account_binding(&index()), "the digest is deterministic");
        let mut changed = Vec::new();
        let mut edit = |change: &dyn Fn(&mut CacheIndex)| {
            let mut other = index();
            change(&mut other);
            changed.push(account_binding(&other));
        };
        edit(&|other| other.user_id = "user-2".into());
        edit(&|other| other.kdf.kdf_type = 1);
        edit(&|other| other.kdf.iterations += 1);
        edit(&|other| other.kdf.memory = Some(64));
        edit(&|other| other.kdf.parallelism = Some(4));
        edit(&|other| other.salt = "other@example.org".into());
        edit(&|other| other.wrapped_user_key = "2.aXY=|Y3Q=|bWFk".into());
        for (position, digest) in changed.iter().enumerate() {
            assert_ne!(*digest, base, "(binding field {position}): expected a changed digest");
        }
        // Moving a byte between two adjacent fields must not give the same digest.
        let mut moved = index();
        moved.user_id = "user-1me".into();
        moved.salt = "@example.org".into();
        assert_ne!(account_binding(&moved), base, "(binding): expected length-prefixed fields");
    }

    /// The digest and the credential id of `index()`, as the first release computed them.
    /// An envelope on a user's machine opens only while the digest is the same, and the
    /// system credential is found only while the id is: changing either one locks every
    /// enrolled user out of quick unlock, so a change here is a format change.
    #[test]
    fn the_account_binding_and_credential_id_keep_their_released_values() {
        let digest = crate::crypto::encoding::hex_encode(&account_binding(&index()));
        assert_eq!(
            digest, "6628655f6151e8e3aa992e0706212e80e667a76a423215e44cebbf0a7f24a0a6",
            "(account binding of the fixture index): expected the released digest"
        );
        assert_eq!(
            credential_id(&index()),
            "530c6ed75aceb97d",
            "(credential id of the fixture index): expected the released id"
        );
    }

    #[test]
    fn a_source_binding_is_pinned_and_depends_on_its_kind_and_every_field() {
        let base = source_binding("keepass-database", &[b"vault.kdbx", b"digest"]);
        assert_eq!(
            crate::crypto::encoding::hex_encode(&base),
            "fecbeead560940a1d16f31443d0181acaf1354ee60b521fc829197b62e9c30b7",
            "(source binding of a fixture): expected SHA-256 of the length-prefixed label, \
             kind and fields"
        );
        let others = [
            source_binding("other-kind", &[b"vault.kdbx", b"digest"]),
            source_binding("keepass-database", &[b"other.kdbx", b"digest"]),
            source_binding("keepass-database", &[b"vault.kdbx", b"other"]),
            source_binding("keepass-database", &[b"vault.kdbx"]),
            source_binding("keepass-database", &[b"vault.kdbx", b"digest", b""]),
            // Moving a byte between two adjacent fields must not give the same digest.
            source_binding("keepass-database", &[b"vault.kdbxd", b"igest"]),
        ];
        for (position, other) in others.into_iter().enumerate() {
            assert_ne!(other, base, "(source binding variant {position}): expected another digest");
        }
        assert_eq!(base, source_binding("keepass-database", &[b"vault.kdbx", b"digest"]));
    }

    #[test]
    fn a_source_secret_comes_back_from_the_key_it_was_sealed_as_and_from_no_other() {
        let secret = [0x5a; 32];
        let key = source_sealed_key(&secret).unwrap();
        assert_eq!(source_secret(&key).as_deref(), Some(&secret));
        // Stable across runs: an envelope sealed today opens after an update.
        assert_eq!(
            hex_of(key.to_bytes().get(32..).unwrap()),
            "943e2c336e20765bc6ab275cb97a8948c337d6d4e1536aaa2cfad8bd927cd81b"
        );
        assert_ne!(key_bytes(&key), key_bytes(&source_sealed_key(&[0x5b; 32]).unwrap()));

        // An account's key, or any 64 bytes, is not a source's secret.
        assert!(source_secret(&user_key()).is_none());
        let mut edited = key.to_bytes();
        edited[40] ^= 1;
        assert!(source_secret(&SymmetricKey::from_bytes(&edited).unwrap()).is_none());
    }

    #[test]
    fn a_source_credential_id_is_pinned_and_never_an_accounts() {
        let id = source_credential_id("keepass-database", &[b"vault.kdbx"]);
        assert_eq!(
            id, "2e9cd89ddfa54793",
            "(source credential id of a fixture): expected the pinned id"
        );
        assert_eq!(id.len(), 16, "(credential id): expected 16 hex digits | received: {id}");
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()), "(credential id): {id}");
        for other in [
            source_credential_id("other-kind", &[b"vault.kdbx"]),
            source_credential_id("keepass-database", &[b"other.kdbx"]),
            source_credential_id("keepass-database", &[b"vault.kdbx", b""]),
            source_credential_id("keepass-database", &[b"vault.kd", b"bx"]),
        ] {
            assert_ne!(other, id, "(credential id variant): expected another id");
        }
        // The labels keep a source apart from an account with the same fields.
        let account = index();
        assert_ne!(
            source_credential_id("", &[account.server.as_bytes(), account.user_id.as_bytes()]),
            credential_id(&account),
            "(source credential id): expected another label than an account's"
        );
        assert_ne!(
            source_binding("", &[account.user_id.as_bytes(), account.salt.as_bytes()]),
            account_binding(&account),
            "(source binding): expected another label than an account's"
        );
    }

    #[test]
    fn wrapping_key_depends_on_every_input() {
        let binding = [1u8; 32];
        let base = key_bytes(&wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 100, 0).unwrap());
        assert_eq!(base.len(), 64);
        let same = wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 100, 0).unwrap();
        assert_eq!(key_bytes(&same), base, "the same inputs make the same key");
        let others = [
            wrapping_key(&secret(8, 64), &CHALLENGE, &binding, 100, 0),
            wrapping_key(&secret(9, 64), &[8; CHALLENGE_LEN], &binding, 100, 0),
            wrapping_key(&secret(9, 64), &CHALLENGE, &[2; 32], 100, 0),
            wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 101, 0),
            wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 100, 1),
        ];
        for (position, other) in others.into_iter().enumerate() {
            assert_ne!(
                key_bytes(&other.unwrap()),
                base,
                "(wrapping input {position}): expected another key"
            );
        }
    }

    #[test]
    fn wrapping_key_refuses_a_short_secret() {
        let error = wrapping_key(&secret(9, 31), &CHALLENGE, &[0; 32], 0, 0).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(quick unlock secret): expected at least 32 bytes | received: 31 bytes"
        );
        assert!(wrapping_key(&secret(9, 32), &CHALLENGE, &[0; 32], 0, 0).is_ok());
    }

    #[test]
    fn check_secret_names_the_size() {
        assert_eq!(check_secret(&secret(1, 32)), Ok(()));
        assert_eq!(
            check_secret(&secret(1, 5)).unwrap_err().to_string(),
            "(quick unlock): expected the system to make the key | received: a secret of 5 \
             bytes, expected at least 32"
        );
    }

    fn user_key() -> SymmetricKey {
        let mut rng = crate::crypto::test_rng::HashRng::new(3);
        SymmetricKey::generate_aes256_cbc_hmac(&mut rng)
    }

    fn sealed(created_at: u64, unlocks: u32) -> (SymmetricKey, Envelope) {
        let key = user_key();
        let mut rng = crate::crypto::test_rng::HashRng::new(4);
        let envelope = Envelope::seal(
            &key,
            &secret(5, 64),
            &CHALLENGE,
            &[6; 32],
            created_at,
            unlocks,
            &mut rng,
        )
        .unwrap();
        (key, envelope)
    }

    #[test]
    fn an_envelope_round_trips_and_opens_only_with_its_secret_and_binding() {
        let (key, envelope) = sealed(1_000, 2);
        let stored = envelope.to_json().unwrap();
        let parsed = Envelope::parse(&stored).unwrap();
        assert_eq!((parsed.created_at, parsed.unlocks, parsed.challenge), (1_000, 2, CHALLENGE));
        let opened = parsed.open(&secret(5, 64), &[6; 32]).unwrap();
        assert_eq!(key_bytes(&opened), key_bytes(&key));
        assert!(parsed.open(&secret(4, 64), &[6; 32]).is_err(), "another secret");
        assert!(parsed.open(&secret(5, 64), &[7; 32]).is_err(), "another account");
        let text = String::from_utf8(stored.to_vec()).unwrap();
        assert!(!text.contains(&hex_of(&key_bytes(&key))), "the key is not stored in the clear");
    }

    fn hex_of(bytes: &[u8]) -> String {
        crate::crypto::encoding::hex_encode(bytes)
    }

    #[test]
    fn editing_the_age_or_the_count_in_the_stored_text_breaks_the_envelope() {
        let (_, envelope) = sealed(1_000, 2);
        let stored = String::from_utf8(envelope.to_json().unwrap().to_vec()).unwrap();
        for (from, to) in
            [("\"createdAt\":1000", "\"createdAt\":9000"), ("\"unlocks\":2", "\"unlocks\":0")]
        {
            assert!(stored.contains(from), "(fixture): expected {from} in {stored}");
            let edited = Envelope::parse(stored.replace(from, to).as_bytes()).unwrap();
            assert!(
                edited.open(&secret(5, 64), &[6; 32]).is_err(),
                "(edit {from} -> {to}): expected the envelope to stop opening"
            );
        }
    }

    #[test]
    fn parse_names_what_is_wrong() {
        let parse = |text: &str| Envelope::parse(text.as_bytes()).err().unwrap_or_default();
        assert!(parse("not json").starts_with("an unreadable envelope"));
        let (_, envelope) = sealed(1, 0);
        let stored = String::from_utf8(envelope.to_json().unwrap().to_vec()).unwrap();
        assert_eq!(
            parse(&stored.replace("\"v\":1", "\"v\":2")),
            "envelope version 2, this build reads 1"
        );
        assert!(parse(&stored.replace("}", ",\"extra\":1}")).starts_with("an unreadable envelope"));
        let short = b64_encode(&[1u8; 5]);
        let challenge = b64_encode(&CHALLENGE);
        assert_eq!(
            parse(&stored.replace(&challenge, &short)),
            "a challenge of 5 bytes, expected 32"
        );
        assert!(
            parse(&stored.replace("\"wrapped\":\"2.", "\"wrapped\":\"9."))
                .starts_with("an unreadable sealed key")
        );
    }

    #[test]
    fn the_count_limit_refuses_an_envelope_that_used_it_up() {
        let parsed = |unlocks| {
            let (_, envelope) = sealed(1_000, unlocks);
            Envelope::parse(&envelope.to_json().unwrap()).unwrap()
        };
        let limits = QuickUnlockLimits { max_unlocks: Some(3), ..QuickUnlockLimits::default() };
        assert_eq!(parsed(2).count_refusal(&limits), None);
        assert_eq!(
            parsed(3).count_refusal(&limits).as_deref(),
            Some("3 quick unlocks used, the limit is 3")
        );
        assert_eq!(parsed(50).count_refusal(&QuickUnlockLimits::default()), None, "no limit");
        // The age is no business of the envelope: it counts from the password record.
        assert_eq!(
            parsed(0).count_refusal(&QuickUnlockLimits { max_age_seconds: 0, ..limits }),
            None
        );
        assert_eq!(QuickUnlockLimits::default().max_age_seconds, 14 * 24 * 3600);
        assert_eq!(QuickUnlockLimits::default().max_unlocks, None);
    }

    #[test]
    fn error_messages_follow_the_house_form() {
        let errors = [
            QuickUnlockError::NotEnrolled.to_string(),
            QuickUnlockError::Cancelled.to_string(),
            QuickUnlockError::ProviderUnavailable { reason: "no Hello".into() }.to_string(),
            QuickUnlockError::ProviderFailed { reason: "boom".into() }.to_string(),
            QuickUnlockError::Invalidated { reason: "old".into() }.to_string(),
            QuickUnlockError::Superseded { received: "the account locked".into() }.to_string(),
            ProviderError::Cancelled.to_string(),
            ProviderError::Unavailable { reason: "no Hello".into() }.to_string(),
            ProviderError::CredentialGone { reason: "reset".into() }.to_string(),
            ProviderError::Failed { reason: "boom".into() }.to_string(),
        ];
        for message in errors {
            assert!(
                message.starts_with('(')
                    && message.contains("): expected ")
                    && message.contains(" | received: "),
                "(error message): expected `(subject): expected … | received: …` | received: {message}"
            );
        }
        assert!(
            QuickUnlockError::Invalidated { reason: "old".into() }
                .to_string()
                .ends_with("it was deleted, unlock with the master password")
        );
    }

    #[test]
    fn the_fake_gives_a_stable_secret_per_credential_and_challenge() {
        let provider = FakeQuickUnlockProvider::new();
        let context = ProviderContext::default();
        assert_eq!(
            provider.derive(&CHALLENGE, &context).unwrap_err(),
            ProviderError::CredentialGone { reason: "the fake credential was deleted".into() }
        );
        let enrolled = provider.enrol(&CHALLENGE, &context).unwrap();
        assert_eq!(enrolled.len(), 64);
        let again = provider.derive(&CHALLENGE, &context).unwrap();
        assert_eq!(enrolled.expose(), again.expose());
        let other = provider.derive(&[8; CHALLENGE_LEN], &context).unwrap();
        assert_ne!(enrolled.expose(), other.expose());
        // A new enrolment is a new credential.
        let replaced = provider.enrol(&CHALLENGE, &context).unwrap();
        assert_ne!(enrolled.expose(), replaced.expose());
        assert_eq!((provider.enrols(), provider.derives()), (2, 3));
    }

    #[test]
    fn the_fake_records_whether_each_enrolment_accepted_the_device_password() {
        let provider = FakeQuickUnlockProvider::new();
        let plain = ProviderContext::default();
        assert!(
            !plain.accepts_device_password,
            "(default context): expected the device password refused | received: accepted"
        );
        provider.enrol(&CHALLENGE, &plain).unwrap();
        provider.enrol(&CHALLENGE, &plain.accepting_device_password()).unwrap();
        assert_eq!(provider.enrolled_with_device_password(), [false, true]);
    }

    #[test]
    fn the_fake_fails_on_demand_and_records_the_window() {
        let provider = FakeQuickUnlockProvider::new();
        assert_eq!(provider.availability(), Availability::Available);
        let context = ProviderContext { window: Some(77), ..ProviderContext::default() };
        provider.enrol(&CHALLENGE, &context).unwrap();
        assert_eq!(provider.last_window(), Some(77));

        provider.fail_next_derive(ProviderError::Cancelled);
        assert_eq!(provider.derive(&CHALLENGE, &context).unwrap_err(), ProviderError::Cancelled);
        assert!(provider.derive(&CHALLENGE, &context).is_ok(), "the failure was one-shot");

        provider.set_unavailable("no Hello");
        assert_eq!(
            provider.availability(),
            Availability::Unavailable { reason: "no Hello".into() }
        );
        assert!(matches!(
            provider.derive(&CHALLENGE, &context),
            Err(ProviderError::Unavailable { .. })
        ));
        assert!(matches!(
            provider.enrol(&CHALLENGE, &context),
            Err(ProviderError::Unavailable { .. })
        ));
        provider.set_available();

        provider.set_secret_len(8);
        assert_eq!(provider.derive(&CHALLENGE, &context).unwrap().len(), 8);

        provider.lose_credential();
        assert!(matches!(
            provider.derive(&CHALLENGE, &context),
            Err(ProviderError::CredentialGone { .. })
        ));
        provider.forget();
        assert_eq!(provider.forgets(), 1);
    }
}
