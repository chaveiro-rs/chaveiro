// SPDX-License-Identifier: GPL-3.0-or-later

//! The part of quick unlock that needs no account: the envelope and the password record in
//! a [`TokenStore`], the limits, and the secret a [`QuickUnlockKeyProvider`] makes.
//!
//! An [`Account`](crate::account::Account) keeps its vault key in them, and any other source
//! of secrets can do the same: a database file that seals the digest of its key, say. The
//! owner brings what the entries cannot know:
//!
//! - a *binding*, 32 bytes that say which source the envelope was made for, so it stops
//!   opening when the source changes ([`source_binding`](super::source_binding) for anything that is not an
//!   account);
//! - the time, as seconds since the epoch, on every call that judges an age;
//! - the system credential of the envelope, which only it knows how to forget: the entries
//!   refuse and say when the envelope has to go ([`QuickUnlockRefusal`]), and the owner
//!   deletes it with [`QuickUnlockEntries::delete_entries`] and has the credential
//!   forgotten.
//!
//! A quick unlock runs in three steps, so that the system prompt is not held under the
//! owner's lock:
//!
//! 1. under the lock, [`QuickUnlockEntries::read`] gives a [`SealedQuickUnlockKey`], which
//!    holds no secret and no borrow of the store;
//! 2. without it, [`SealedQuickUnlockKey::derive`] asks the provider and opens the
//!    envelope, giving an [`OpenedQuickUnlockKey`];
//! 3. under the lock again, [`OpenedQuickUnlockKey::check_age`] judges the verified record,
//!    the owner checks that it is still the source the start saw, and
//!    [`QuickUnlockEntries::count_unlock`] counts the unlock.
//!
//! Turning it on is [`QuickUnlockEnrolment::enrol`] without the lock and
//! [`QuickUnlockEntries::store_enrolment`] under it. A password that opened the source is
//! recorded with [`QuickUnlockEntries::record_password_proof`] or
//! [`QuickUnlockEntries::refresh_password_proof`].

use std::fmt;

use chaveiro_core::seal::{SealError, SealedValue, SealingSession};
use chaveiro_core::secret::{SecretBytes, scrub_call_stack};
use rand_core::CryptoRng;

use super::{
    CHALLENGE_LEN, ENTRY, Envelope, PROOF_REFRESH_SECONDS, ParsedEnvelope, ProviderContext,
    ProviderError, QuickUnlockKeyProvider, QuickUnlockLimits, QuickUnlockStatus, check_secret,
    proof,
};
use crate::account::{TokenStore, TokenStoreError};
use crate::crypto::CryptoError;
use crate::crypto::keys::SymmetricKey;

/// Why an envelope without a record is unusable.
const MISSING_PROOF: &str =
    "no record of the last master password unlock, which the age limit counts from";

/// The words an unusable envelope is explained in, which name the source it protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuickUnlockWording<'text> {
    /// What changing makes the envelope stop opening, as a noun phrase: "the master
    /// password, the KDF or the account key".
    pub changed: &'text str,
    /// What the record of the last password unlock was written for, in "written for
    /// another …": "account".
    pub source: &'text str,
}

impl QuickUnlockWording<'static> {
    /// The words of a Bitwarden account.
    pub const ACCOUNT: Self =
        Self { changed: "the master password, the KDF or the account key", source: "account" };
}

/// Why the entries refuse a quick unlock before the provider is asked, or after the record
/// is verified. The owner decides what the user is told; what it has to do is in each
/// variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockRefusal {
    /// No envelope: nothing to delete, and the credential is not the entries' business.
    NotEnrolled,
    /// The envelope or its record cannot be used again (unreadable, over its unlock count,
    /// no record, a record dated ahead of the clock). The owner deletes the entries and
    /// forgets the system credential.
    Invalid {
        /// Why, in the form of an error's received part.
        reason: String,
    },
    /// The password was last proved longer ago than the age limit. The owner deletes the
    /// entries and forgets the system credential, and tells the user quick unlock turned
    /// off.
    Expired {
        /// The age limit it ran past, in seconds.
        max_age_seconds: u64,
    },
    /// The token store failed. Nothing is invalidated.
    Store(TokenStoreError),
}

impl From<TokenStoreError> for QuickUnlockRefusal {
    fn from(error: TokenStoreError) -> Self {
        Self::Store(error)
    }
}

impl fmt::Display for QuickUnlockRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnrolled => f.write_str(
                "(quick unlock): expected quick unlock turned on | received: no envelope",
            ),
            Self::Invalid { reason } => {
                write!(f, "(quick unlock): expected a usable envelope | received: {reason}")
            }
            Self::Expired { max_age_seconds } => write!(
                f,
                "(quick unlock): expected the password proved within the last \
                 {max_age_seconds} seconds | received: longer ago"
            ),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for QuickUnlockRefusal {}

/// Why [`SealedQuickUnlockKey::derive`] or [`SealedQuickUnlockKey::open`] gave no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockOpenFailure {
    /// The provider did not answer with a usable secret: it failed, was cancelled, or the
    /// secret is shorter than [`MIN_SECRET_LEN`](super::MIN_SECRET_LEN). The envelope is
    /// kept, except for [`ProviderError::CredentialGone`], which the owner treats like
    /// [`QuickUnlockRefusal::Invalid`].
    Provider(ProviderError),
    /// The provider answered, and the envelope or its record cannot be used again: the
    /// owner deletes the entries and forgets the system credential.
    Unusable {
        /// Why, in the form of an error's received part.
        reason: String,
    },
}

impl fmt::Display for QuickUnlockOpenFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(error) => error.fmt(f),
            Self::Unusable { reason } => {
                write!(f, "(quick unlock): expected a usable envelope | received: {reason}")
            }
        }
    }
}

impl std::error::Error for QuickUnlockOpenFailure {}

/// Why the entries could not be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockWriteError {
    /// The key could not be sealed.
    Crypto(CryptoError),
    /// An entry could not be put into its stored form.
    Unwritable {
        /// What failed.
        detail: String,
    },
    /// The token store failed.
    Store(TokenStoreError),
}

impl From<TokenStoreError> for QuickUnlockWriteError {
    fn from(error: TokenStoreError) -> Self {
        Self::Store(error)
    }
}

impl From<CryptoError> for QuickUnlockWriteError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl fmt::Display for QuickUnlockWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(error) => error.fmt(f),
            Self::Unwritable { detail } => {
                write!(f, "(quick unlock): expected the entries to be written | received: {detail}")
            }
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for QuickUnlockWriteError {}

/// The quick unlock entries of one source in a token store: the envelope (`quick-unlock`)
/// and the record of the last password unlock (`quick-unlock-proof`).
///
/// One store serves one source, as it does for an account. The type holds the store and
/// nothing else, so it is built where it is used.
pub struct QuickUnlockEntries<'store> {
    tokens: &'store dyn TokenStore,
}

impl fmt::Debug for QuickUnlockEntries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickUnlockEntries").finish_non_exhaustive()
    }
}

impl<'store> QuickUnlockEntries<'store> {
    /// The entries kept in `tokens`.
    #[must_use]
    pub const fn new(tokens: &'store dyn TokenStore) -> Self {
        Self { tokens }
    }

    /// What the store holds, judged by `limits` at `now`.
    ///
    /// The date of the last password unlock is read without the key, so it is a claim, not
    /// proof: the unlock itself checks it. An envelope that this says is usable can still be
    /// refused; one it says is unusable would be.
    ///
    /// # Errors
    /// Token store failures.
    pub fn status(
        &self,
        limits: &QuickUnlockLimits,
        now: u64,
    ) -> Result<QuickUnlockStatus, TokenStoreError> {
        let Some(stored) = self.tokens.get(ENTRY)? else {
            return Ok(QuickUnlockStatus::NotEnrolled);
        };
        let unusable = |reason: String| Ok(QuickUnlockStatus::Unusable { reason });
        let envelope = match Envelope::parse(&stored) {
            Ok(envelope) => envelope,
            Err(reason) => return unusable(reason),
        };
        if let Some(reason) = envelope.count_refusal(limits) {
            return unusable(reason);
        }
        let Some(record) = self.tokens.get(proof::ENTRY)? else {
            return unusable(MISSING_PROOF.to_owned());
        };
        let record = match proof::parse(&record) {
            Ok(record) => record,
            Err(reason) => return unusable(reason),
        };
        if let Some(reason) = proof::age_refusal(record.proved_at, limits, now) {
            return unusable(reason);
        }
        Ok(QuickUnlockStatus::Enrolled {
            created_at: envelope.created_at,
            unlocks: envelope.unlocks,
            password_proved_at: record.proved_at,
        })
    }

    /// Reads the envelope and the record of the last password unlock for a quick unlock at
    /// `now`, and checks them against `limits` as far as they can be checked without the
    /// key: the unlock count, and the age of the record as it claims to be.
    ///
    /// Nothing is deleted here: the refusals say when the owner has to.
    ///
    /// # Errors
    /// [`QuickUnlockRefusal`].
    pub fn read(
        &self,
        limits: &QuickUnlockLimits,
        now: u64,
    ) -> Result<SealedQuickUnlockKey, QuickUnlockRefusal> {
        let Some(stored) = self.tokens.get(ENTRY)? else {
            return Err(QuickUnlockRefusal::NotEnrolled);
        };
        let envelope =
            Envelope::parse(&stored).map_err(|reason| QuickUnlockRefusal::Invalid { reason })?;
        if let Some(reason) = envelope.count_refusal(limits) {
            return Err(QuickUnlockRefusal::Invalid { reason });
        }
        // A record that is missing, unreadable, too old or dated ahead leaves an envelope
        // no prompt can make usable.
        let Some(stored) = self.tokens.get(proof::ENTRY)? else {
            return Err(QuickUnlockRefusal::Invalid { reason: MISSING_PROOF.to_owned() });
        };
        let record =
            proof::parse(&stored).map_err(|reason| QuickUnlockRefusal::Invalid { reason })?;
        age_check(record.proved_at, limits, now)?;
        Ok(SealedQuickUnlockKey { envelope, proof: record })
    }

    /// Stores a new envelope and the record of the password that proved it, both dated
    /// `now`, for the source `binding` names. Replaces any earlier ones.
    ///
    /// The record goes first: an envelope without one would only ever be refused.
    ///
    /// # Errors
    /// [`QuickUnlockWriteError`].
    pub fn store_enrolment(
        &self,
        enrolment: &QuickUnlockEnrolment,
        binding: &[u8; 32],
        now: u64,
        rng: &mut impl CryptoRng,
    ) -> Result<(), QuickUnlockWriteError> {
        let user_key = enrolment.held.user_key().map_err(QuickUnlockWriteError::Crypto)?;
        let secret = enrolment.held.secret().map_err(QuickUnlockWriteError::Crypto)?;
        let envelope =
            Envelope::seal(&user_key, &secret, &enrolment.challenge, binding, now, 0, rng)?;
        self.store_proof(&user_key, binding, now)?;
        self.store_envelope(&envelope)
    }

    /// Counts the unlock of `opened` when `limits` set [`QuickUnlockLimits::max_unlocks`],
    /// by sealing the envelope again with the count raised: do it before the source opens,
    /// so an unlock whose write fails does not happen. Without a limit it writes nothing.
    ///
    /// A same-user attacker who kept an older envelope can restore it and reset the count;
    /// the age limit holds, as the record is authenticated.
    ///
    /// # Errors
    /// [`QuickUnlockWriteError`].
    pub fn count_unlock(
        &self,
        opened: &OpenedQuickUnlockKey,
        limits: &QuickUnlockLimits,
        binding: &[u8; 32],
        rng: &mut impl CryptoRng,
    ) -> Result<(), QuickUnlockWriteError> {
        if limits.max_unlocks.is_none() {
            return Ok(());
        }
        let user_key = opened.held.user_key().map_err(QuickUnlockWriteError::Crypto)?;
        let secret = opened.held.secret().map_err(QuickUnlockWriteError::Crypto)?;
        let counted = Envelope::seal(
            &user_key,
            &secret,
            &opened.challenge,
            binding,
            opened.created_at,
            opened.unlocks.saturating_add(1),
            rng,
        )?;
        self.store_envelope(&counted)
    }

    /// Writes the record of a password that just opened the source, when quick unlock is
    /// on. Best effort: a store that fails to write leaves the older record, which only
    /// shortens the window.
    pub fn record_password_proof(&self, user_key: &SymmetricKey, binding: &[u8; 32], now: u64) {
        if self.is_enrolled() {
            let _ = self.store_proof(user_key, binding, now);
        }
    }

    /// Like [`Self::record_password_proof`], for a password checked against the source
    /// without opening it, which can happen on every approval. The record is written only
    /// when the stored one is older than an hour, or does not verify: a Credential Manager
    /// write costs about a quarter of a second, and a read nothing. The window this gives
    /// away is that hour at most, and only ever shortens it.
    pub fn refresh_password_proof(&self, user_key: &SymmetricKey, binding: &[u8; 32], now: u64) {
        if !self.is_enrolled() {
            return;
        }
        let recent = self
            .tokens
            .get(proof::ENTRY)
            .ok()
            .flatten()
            .and_then(|stored| proof::parse(&stored).ok())
            .is_some_and(|record| {
                record.proved_at <= now
                    && now - record.proved_at < PROOF_REFRESH_SECONDS
                    && record.verify(user_key, binding)
            });
        if !recent {
            let _ = self.store_proof(user_key, binding, now);
        }
    }

    /// Deletes the envelope and the record of the last password unlock, both even when the
    /// first delete fails. The system credential is the owner's to forget.
    ///
    /// # Errors
    /// The first failure to delete an entry.
    pub fn delete_entries(&self) -> Result<(), TokenStoreError> {
        let envelope = self.tokens.delete(ENTRY);
        let record = self.tokens.delete(proof::ENTRY);
        envelope.and(record)
    }

    /// Whether an envelope is stored. A store that cannot be read says no.
    fn is_enrolled(&self) -> bool {
        matches!(self.tokens.get(ENTRY), Ok(Some(_)))
    }

    fn store_proof(
        &self,
        user_key: &SymmetricKey,
        binding: &[u8; 32],
        proved_at: u64,
    ) -> Result<(), QuickUnlockWriteError> {
        let record = proof::seal(user_key, binding, proved_at).map_err(|error| {
            QuickUnlockWriteError::Unwritable {
                detail: format!("the master password record could not be written ({error})"),
            }
        })?;
        Ok(self.tokens.set(proof::ENTRY, &record)?)
    }

    fn store_envelope(&self, envelope: &Envelope) -> Result<(), QuickUnlockWriteError> {
        let json = envelope.to_json().map_err(|error| QuickUnlockWriteError::Unwritable {
            detail: format!("the quick unlock envelope could not be written ({error})"),
        })?;
        Ok(self.tokens.set(ENTRY, &json)?)
    }
}

/// Judges a password proved at `proved_at` against the age limit at `now`:
/// [`QuickUnlockRefusal::Expired`] when the limit ran out, so the user can be told quick
/// unlock turned off, and [`QuickUnlockRefusal::Invalid`] for a record dated ahead of the
/// clock.
fn age_check(
    proved_at: u64,
    limits: &QuickUnlockLimits,
    now: u64,
) -> Result<(), QuickUnlockRefusal> {
    match proof::age_refusal(proved_at, limits, now) {
        None => Ok(()),
        Some(_) if proof::is_expired(proved_at, limits, now) => {
            Err(QuickUnlockRefusal::Expired { max_age_seconds: limits.max_age_seconds })
        }
        Some(reason) => Err(QuickUnlockRefusal::Invalid { reason }),
    }
}

/// An envelope and its password record, read and checked for shape, that no secret has
/// opened yet. Holds no secret and no borrow of the store, so it can leave the owner's lock
/// while the system prompt is open.
pub struct SealedQuickUnlockKey {
    envelope: ParsedEnvelope,
    proof: proof::ParsedProof,
}

impl fmt::Debug for SealedQuickUnlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedQuickUnlockKey").finish_non_exhaustive()
    }
}

impl SealedQuickUnlockKey {
    /// The challenge the provider is asked to turn into its secret. Not a secret: the
    /// envelope stores it in the clear. A caller whose provider runs in another process
    /// sends it there, and hands the answer back through a provider that relays it.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.envelope.challenge
    }

    /// Asks `provider` for the secret of [`Self::challenge`] and opens with it
    /// ([`Self::open`]). Runs without the owner's lock and can take as long as the user
    /// takes.
    ///
    /// # Errors
    /// [`QuickUnlockOpenFailure::Provider`] with the provider's error, else as
    /// [`Self::open`].
    pub fn derive(
        self,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
        binding: &[u8; 32],
        wording: &QuickUnlockWording<'_>,
    ) -> Result<OpenedQuickUnlockKey, QuickUnlockOpenFailure> {
        let secret = provider
            .derive(&self.envelope.challenge, context)
            .map_err(QuickUnlockOpenFailure::Provider)?;
        self.open(secret, binding, wording)
    }

    /// Opens the envelope with `secret` for the source `binding` names, and verifies the
    /// password record with the key it holds.
    ///
    /// A secret shorter than [`MIN_SECRET_LEN`](super::MIN_SECRET_LEN) is refused here,
    /// whatever made it.
    ///
    /// # Errors
    /// [`QuickUnlockOpenFailure::Provider`] for a short secret;
    /// [`QuickUnlockOpenFailure::Unusable`] when the envelope did not open, or the record did
    /// not verify.
    pub fn open(
        self,
        secret: SecretBytes,
        binding: &[u8; 32],
        wording: &QuickUnlockWording<'_>,
    ) -> Result<OpenedQuickUnlockKey, QuickUnlockOpenFailure> {
        check_secret(&secret).map_err(QuickUnlockOpenFailure::Provider)?;
        let Ok(user_key) = self.envelope.open(&secret, binding) else {
            return Err(QuickUnlockOpenFailure::Unusable {
                reason: format!(
                    "the envelope did not open: {} changed since it was made, or its system \
                     credential was replaced",
                    wording.changed
                ),
            });
        };
        // The key is what the record's MAC is keyed with, so this is where it can first be
        // checked.
        if !self.proof.verify(&user_key, binding) {
            return Err(QuickUnlockOpenFailure::Unusable {
                reason: format!(
                    "the record of the last master password unlock did not verify: it was \
                     edited, or written for another {}",
                    wording.source
                ),
            });
        }
        let held = HeldKeyAndSecret::seal(&user_key, &secret).map_err(|error| {
            QuickUnlockOpenFailure::Provider(ProviderError::Failed { reason: error.to_string() })
        })?;
        Ok(OpenedQuickUnlockKey {
            held,
            proved_at: self.proof.proved_at,
            challenge: self.envelope.challenge,
            created_at: self.envelope.created_at,
            unlocks: self.envelope.unlocks,
        })
    }
}

/// A user key and the provider's secret that seals it, held sealed in memory between the
/// step that has them (the provider answered) and the step that uses them (the account is
/// free again), which can be apart as long as another request holds the account. Dropping
/// it ends their session.
struct HeldKeyAndSecret {
    // Held for its lifetime: dropping it is what makes the two values stop opening.
    _session: SealingSession,
    user_key: SealedValue,
    secret: SealedValue,
}

impl HeldKeyAndSecret {
    fn seal(user_key: &SymmetricKey, secret: &SecretBytes) -> Result<Self, SealError> {
        let session = SealingSession::start()?;
        Ok(Self {
            user_key: session.seal(&user_key.to_bytes())?,
            secret: session.seal(secret.expose())?,
            _session: session,
        })
    }

    /// The user key, opened for one use.
    fn user_key(&self) -> Result<SymmetricKey, CryptoError> {
        SymmetricKey::from_bytes(self.user_key.unseal()?.expose())
    }

    /// The provider's secret, opened for one use.
    fn secret(&self) -> Result<SecretBytes, CryptoError> {
        Ok(self.secret.unseal()?)
    }
}

/// A key an envelope opened, whose password record verified. Holds the key and the
/// provider's secret sealed in memory, and is wiped when dropped.
pub struct OpenedQuickUnlockKey {
    held: HeldKeyAndSecret,
    proved_at: u64,
    challenge: [u8; CHALLENGE_LEN],
    created_at: u64,
    unlocks: u32,
}

impl fmt::Debug for OpenedQuickUnlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedQuickUnlockKey").finish_non_exhaustive()
    }
}

impl OpenedQuickUnlockKey {
    /// The key the envelope held, opened for one use: to open the source with.
    ///
    /// # Errors
    /// [`CryptoError::Sealing`] when the sealed copy does not open.
    pub fn user_key(&self) -> Result<SymmetricKey, CryptoError> {
        self.held.user_key()
    }

    /// When the password last proved the source, by the record that verified.
    #[must_use]
    pub const fn proved_at(&self) -> u64 {
        self.proved_at
    }

    /// Judges the verified record against the age limit at `now`: the stored text read at
    /// the start could have been edited to extend it, this one cannot. A quick unlock never
    /// writes the record: only a password does.
    ///
    /// # Errors
    /// [`QuickUnlockRefusal::Expired`] or [`QuickUnlockRefusal::Invalid`], both of which
    /// have the owner delete the entries.
    pub fn check_age(
        &self,
        limits: &QuickUnlockLimits,
        now: u64,
    ) -> Result<(), QuickUnlockRefusal> {
        age_check(self.proved_at, limits, now)
    }
}

/// A new system credential and the key it will seal, for
/// [`QuickUnlockEntries::store_enrolment`]. Holds the key and the provider's secret sealed
/// in memory, and is wiped when dropped.
pub struct QuickUnlockEnrolment {
    held: HeldKeyAndSecret,
    challenge: [u8; CHALLENGE_LEN],
}

impl fmt::Debug for QuickUnlockEnrolment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickUnlockEnrolment").finish_non_exhaustive()
    }
}

impl QuickUnlockEnrolment {
    /// A new random challenge for [`Self::enrol`].
    #[must_use]
    pub fn new_challenge(rng: &mut impl CryptoRng) -> [u8; CHALLENGE_LEN] {
        let mut challenge = [0u8; CHALLENGE_LEN];
        rng.fill_bytes(&mut challenge);
        challenge
    }

    /// Asks `provider` for a new credential and the secret it gives for `challenge`, to
    /// seal `user_key` with. Runs without the owner's lock and can take as long as the user
    /// takes: the key is sealed meanwhile. The key has to be proved by the owner first (a password check): the entries
    /// seal whatever they are given.
    ///
    /// # Errors
    /// The provider's [`ProviderError`], including one for a secret shorter than
    /// [`MIN_SECRET_LEN`](super::MIN_SECRET_LEN).
    pub fn enrol(
        provider: &dyn QuickUnlockKeyProvider,
        challenge: [u8; CHALLENGE_LEN],
        context: &ProviderContext,
        user_key: SymmetricKey,
    ) -> Result<Self, ProviderError> {
        let failed = |error: SealError| ProviderError::Failed { reason: error.to_string() };
        let session = SealingSession::start().map_err(failed)?;
        let sealed_user_key = session.seal(&user_key.to_bytes()).map_err(failed)?;
        drop(user_key);
        // The caller worked the key out from the password just now, and the system prompt
        // stays open for as long as the user takes. Most backends wipe the stack as they
        // seal; on Linux the kernel does the sealing and nothing of the stack is wiped.
        scrub_call_stack();
        let secret = provider.enrol(&challenge, context)?;
        check_secret(&secret)?;
        let secret = session.seal(secret.expose()).map_err(failed)?;
        let held = HeldKeyAndSecret { _session: session, user_key: sealed_user_key, secret };
        Ok(Self { held, challenge })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use zeroize::Zeroizing;

    use super::*;
    use crate::account::MemoryTokenStore;
    use crate::account::quick_unlock::{FakeQuickUnlockProvider, source_binding};
    use crate::account::token_store::FailingTokenStore;
    use crate::crypto::test_rng::HashRng;

    const FIRST_PASSWORD_AT: u64 = 1_000;
    const LIMITS: QuickUnlockLimits = QuickUnlockLimits { max_age_seconds: 100, max_unlocks: None };
    const DATABASE_WORDING: QuickUnlockWording<'static> =
        QuickUnlockWording { changed: "the database key", source: "database" };

    /// A [`TokenStore`] over memory that logs the names written and can refuse writes.
    #[derive(Default)]
    struct LoggingTokenStore {
        inner: MemoryTokenStore,
        writes: Mutex<Vec<String>>,
        refuse_writes: AtomicBool,
    }

    impl LoggingTokenStore {
        fn writes(&self) -> Vec<String> {
            self.writes.lock().unwrap().clone()
        }
    }

    impl TokenStore for LoggingTokenStore {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
            self.inner.get(name)
        }

        fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
            if self.refuse_writes.load(Ordering::SeqCst) {
                return Err(TokenStoreError {
                    detail: format!("injected write failure of {name}"),
                });
            }
            self.writes.lock().unwrap().push(name.to_owned());
            self.inner.set(name, value)
        }

        fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
            self.inner.delete(name)
        }
    }

    /// A source that is not an account, with a store, a provider and a random source.
    struct DatabaseSource {
        tokens: LoggingTokenStore,
        provider: FakeQuickUnlockProvider,
        rng: Mutex<HashRng>,
    }

    impl DatabaseSource {
        fn new() -> Self {
            Self {
                tokens: LoggingTokenStore::default(),
                provider: FakeQuickUnlockProvider::new(),
                rng: Mutex::new(HashRng::new(11)),
            }
        }

        fn entries(&self) -> QuickUnlockEntries<'_> {
            QuickUnlockEntries::new(&self.tokens)
        }

        fn binding() -> [u8; 32] {
            source_binding("database", &[b"vault.kdbx", b"digest-1"])
        }

        fn secret_key(seed: u8) -> SymmetricKey {
            SymmetricKey::from_bytes(&[seed; 64]).unwrap()
        }

        /// Turns quick unlock on for `secret_key(seed)` at `now`.
        fn enrol(&self, seed: u8, now: u64) {
            let mut rng = self.rng.lock().unwrap();
            let challenge = QuickUnlockEnrolment::new_challenge(&mut *rng);
            let enrolment = QuickUnlockEnrolment::enrol(
                &self.provider,
                challenge,
                &ProviderContext::default(),
                Self::secret_key(seed),
            )
            .unwrap();
            self.entries().store_enrolment(&enrolment, &Self::binding(), now, &mut *rng).unwrap();
        }

        /// Reads the entries and asks the provider, as an unlock does.
        fn unlock(
            &self,
            limits: &QuickUnlockLimits,
            now: u64,
            binding: &[u8; 32],
        ) -> Result<OpenedQuickUnlockKey, QuickUnlockOpenFailure> {
            let sealed = self.entries().read(limits, now).expect("(read): expected a sealed key");
            sealed.derive(&self.provider, &ProviderContext::default(), binding, &DATABASE_WORDING)
        }

        fn stored(&self, name: &str) -> String {
            String::from_utf8(self.tokens.get(name).unwrap().unwrap().to_vec()).unwrap()
        }

        fn edit(&self, name: &str, from: &str, to: &str) {
            let text = self.stored(name);
            assert!(text.contains(from), "(stored {name}): expected {from} in {text}");
            self.tokens.set(name, text.replace(from, to).as_bytes()).unwrap();
        }
    }

    fn read_refusal(
        source: &DatabaseSource,
        limits: &QuickUnlockLimits,
        now: u64,
    ) -> QuickUnlockRefusal {
        match source.entries().read(limits, now) {
            Err(refusal) => refusal,
            Ok(_) => panic!("(read at {now}): expected a refusal | received: a sealed key"),
        }
    }

    #[test]
    fn a_source_without_an_account_enrols_and_unlocks() {
        let source = DatabaseSource::new();
        assert_eq!(
            source.entries().status(&LIMITS, FIRST_PASSWORD_AT).unwrap(),
            QuickUnlockStatus::NotEnrolled
        );
        source.enrol(7, FIRST_PASSWORD_AT);
        assert_eq!(source.tokens.writes(), ["quick-unlock-proof", "quick-unlock"], "(write order)");
        assert_eq!(
            source.entries().status(&LIMITS, FIRST_PASSWORD_AT + 10).unwrap(),
            QuickUnlockStatus::Enrolled {
                created_at: FIRST_PASSWORD_AT,
                unlocks: 0,
                password_proved_at: FIRST_PASSWORD_AT
            }
        );

        let sealed = source.entries().read(&LIMITS, FIRST_PASSWORD_AT + 50).unwrap();
        let challenge = *sealed.challenge();
        let opened = source
            .unlock(&LIMITS, FIRST_PASSWORD_AT + 50, &DatabaseSource::binding())
            .expect("(unlock): expected the sealed key to open");
        assert_eq!(opened.proved_at(), FIRST_PASSWORD_AT);
        assert_eq!(opened.check_age(&LIMITS, FIRST_PASSWORD_AT + 50), Ok(()));
        assert_eq!(
            opened.user_key().unwrap().to_bytes().as_slice(),
            DatabaseSource::secret_key(7).to_bytes().as_slice(),
            "(opened key): expected the key that was sealed"
        );
        assert_eq!(
            opened.user_key().unwrap().to_bytes().as_slice(),
            [7u8; 64].as_slice(),
            "(opened key bytes, a second time): expected the 64 bytes that were sealed"
        );
        assert_ne!(challenge, [0u8; CHALLENGE_LEN], "(challenge): expected a random one");
    }

    #[test]
    fn a_challenge_comes_from_the_rng_and_differs_each_time() {
        let mut rng = HashRng::new(1);
        let first = QuickUnlockEnrolment::new_challenge(&mut rng);
        let second = QuickUnlockEnrolment::new_challenge(&mut rng);
        assert_ne!(first, second, "(two challenges): expected different bytes");
    }

    #[test]
    fn another_binding_does_not_open_the_envelope() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        let other = source_binding("database", &[b"vault.kdbx", b"digest-2"]);
        let failure = source.unlock(&LIMITS, FIRST_PASSWORD_AT, &other).unwrap_err();
        assert_eq!(
            failure,
            QuickUnlockOpenFailure::Unusable {
                reason: "the envelope did not open: the database key changed since it was made, \
                         or its system credential was replaced"
                    .into()
            },
            "(open with another binding): expected the caller's wording"
        );
    }

    #[test]
    fn the_account_wording_is_the_one_accounts_always_had() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        let sealed = source.entries().read(&LIMITS, FIRST_PASSWORD_AT).unwrap();
        let secret =
            source.provider.derive(sealed.challenge(), &ProviderContext::default()).unwrap();
        let failure = sealed.open(secret, &[9; 32], &QuickUnlockWording::ACCOUNT).unwrap_err();
        assert_eq!(
            failure,
            QuickUnlockOpenFailure::Unusable {
                reason: "the envelope did not open: the master password, the KDF or the account \
                         key changed since it was made, or its system credential was replaced"
                    .into()
            }
        );
    }

    #[test]
    fn an_edited_age_or_count_stops_the_envelope_from_opening() {
        for (from, to) in
            [("\"createdAt\":1000", "\"createdAt\":1090"), ("\"unlocks\":0", "\"unlocks\":9")]
        {
            let source = DatabaseSource::new();
            source.enrol(7, FIRST_PASSWORD_AT);
            source.edit("quick-unlock", from, to);
            let failure =
                source.unlock(&LIMITS, FIRST_PASSWORD_AT, &DatabaseSource::binding()).unwrap_err();
            assert!(
                matches!(&failure, QuickUnlockOpenFailure::Unusable { reason }
                    if reason.starts_with("the envelope did not open: ")),
                "(edit {from} -> {to}): expected the envelope to stop opening | received: {failure:?}"
            );
        }
    }

    #[test]
    fn an_edited_password_record_does_not_verify() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        source.edit("quick-unlock-proof", "\"provedAt\":1000", "\"provedAt\":1090");
        let failure =
            source.unlock(&LIMITS, FIRST_PASSWORD_AT + 95, &DatabaseSource::binding()).unwrap_err();
        assert_eq!(
            failure,
            QuickUnlockOpenFailure::Unusable {
                reason: "the record of the last master password unlock did not verify: it was \
                         edited, or written for another database"
                    .into()
            },
            "(edited provedAt): expected the record to be refused"
        );
    }

    #[test]
    fn a_record_that_is_too_old_expires_the_envelope_without_deleting_it() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        assert!(
            source.entries().read(&LIMITS, FIRST_PASSWORD_AT + 100).is_ok(),
            "(read at the limit): expected the envelope to be accepted"
        );
        assert_eq!(
            read_refusal(&source, &LIMITS, FIRST_PASSWORD_AT + 101),
            QuickUnlockRefusal::Expired { max_age_seconds: 100 },
            "(read past the limit)"
        );
        assert!(
            matches!(
                source.entries().status(&LIMITS, FIRST_PASSWORD_AT + 101).unwrap(),
                QuickUnlockStatus::Unusable { .. }
            ),
            "(status past the limit): expected an unusable envelope"
        );
        assert_eq!(
            source.tokens.inner.names().len(),
            2,
            "(entries after a refused read): expected the owner to delete them, not the read"
        );
        source.entries().delete_entries().unwrap();
        assert!(source.tokens.inner.names().is_empty(), "(entries after delete_entries)");
        assert_eq!(
            read_refusal(&source, &LIMITS, FIRST_PASSWORD_AT),
            QuickUnlockRefusal::NotEnrolled
        );
    }

    #[test]
    fn a_record_dated_ahead_of_the_clock_is_invalid_not_expired() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        let refusal = read_refusal(&source, &LIMITS, FIRST_PASSWORD_AT - 400);
        assert_eq!(
            refusal,
            QuickUnlockRefusal::Invalid {
                reason: "a master password proof dated 400 seconds ahead of the clock".into()
            }
        );
    }

    #[test]
    fn the_age_is_judged_again_on_the_verified_record_at_the_finish() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        let opened =
            source.unlock(&LIMITS, FIRST_PASSWORD_AT + 100, &DatabaseSource::binding()).unwrap();
        assert_eq!(opened.check_age(&LIMITS, FIRST_PASSWORD_AT + 100), Ok(()));
        assert_eq!(
            opened.check_age(&LIMITS, FIRST_PASSWORD_AT + 101),
            Err(QuickUnlockRefusal::Expired { max_age_seconds: 100 }),
            "(check_age after the prompt ran past the limit)"
        );
        assert!(
            matches!(
                opened.check_age(&LIMITS, FIRST_PASSWORD_AT - 400),
                Err(QuickUnlockRefusal::Invalid { .. })
            ),
            "(check_age with the clock set back): expected Invalid"
        );
    }

    #[test]
    fn the_unlock_count_is_written_back_and_ends_the_envelope() {
        let source = DatabaseSource::new();
        let limits = QuickUnlockLimits { max_age_seconds: 100, max_unlocks: Some(3) };
        source.enrol(7, FIRST_PASSWORD_AT);
        let binding = DatabaseSource::binding();
        for used in 0..3u32 {
            let opened = source.unlock(&limits, FIRST_PASSWORD_AT, &binding).unwrap();
            let mut rng = source.rng.lock().unwrap();
            source.entries().count_unlock(&opened, &limits, &binding, &mut *rng).unwrap();
            drop(rng);
            let status = source.entries().status(&limits, FIRST_PASSWORD_AT).unwrap();
            let expected = if used < 2 {
                QuickUnlockStatus::Enrolled {
                    created_at: FIRST_PASSWORD_AT,
                    unlocks: used + 1,
                    password_proved_at: FIRST_PASSWORD_AT,
                }
            } else {
                QuickUnlockStatus::Unusable {
                    reason: "3 quick unlocks used, the limit is 3".into(),
                }
            };
            assert_eq!(status, expected, "(status after unlock {})", used + 1);
        }
        assert_eq!(
            read_refusal(&source, &limits, FIRST_PASSWORD_AT),
            QuickUnlockRefusal::Invalid { reason: "3 quick unlocks used, the limit is 3".into() }
        );
    }

    #[test]
    fn without_a_count_limit_an_unlock_writes_nothing() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        let binding = DatabaseSource::binding();
        let before = source.stored("quick-unlock");
        let opened = source.unlock(&LIMITS, FIRST_PASSWORD_AT, &binding).unwrap();
        let mut rng = source.rng.lock().unwrap();
        source.entries().count_unlock(&opened, &LIMITS, &binding, &mut *rng).unwrap();
        drop(rng);
        assert_eq!(source.stored("quick-unlock"), before, "(envelope without max_unlocks)");
        assert_eq!(source.tokens.writes().len(), 2, "(writes after enrolment and one unlock)");
    }

    #[test]
    fn a_failed_count_write_is_reported_so_the_unlock_does_not_happen() {
        let source = DatabaseSource::new();
        let limits = QuickUnlockLimits { max_age_seconds: 100, max_unlocks: Some(5) };
        source.enrol(7, FIRST_PASSWORD_AT);
        let binding = DatabaseSource::binding();
        let opened = source.unlock(&limits, FIRST_PASSWORD_AT, &binding).unwrap();
        source.tokens.refuse_writes.store(true, Ordering::SeqCst);
        let mut rng = source.rng.lock().unwrap();
        let error =
            source.entries().count_unlock(&opened, &limits, &binding, &mut *rng).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(token store): expected the store to answer | received: injected write failure of \
             quick-unlock"
        );
        assert!(matches!(error, QuickUnlockWriteError::Store(_)), "(error): {error:?}");
    }

    #[test]
    fn a_secret_shorter_than_32_bytes_is_refused_at_enrolment_and_at_open() {
        let source = DatabaseSource::new();
        source.provider.set_secret_len(31);
        let challenge = [3u8; CHALLENGE_LEN];
        let enrolment = QuickUnlockEnrolment::enrol(
            &source.provider,
            challenge,
            &ProviderContext::default(),
            DatabaseSource::secret_key(7),
        );
        assert_eq!(
            enrolment.unwrap_err(),
            ProviderError::Failed { reason: "a secret of 31 bytes, expected at least 32".into() },
            "(enrolment with a 31-byte secret)"
        );
        assert!(source.tokens.writes().is_empty(), "(nothing is stored for a refused secret)");

        // A secret that shrinks after enrolment is refused by `open` itself, whoever
        // passes it, and does not count as an unusable envelope.
        source.provider.set_secret_len(64);
        source.enrol(7, FIRST_PASSWORD_AT);
        let sealed = source.entries().read(&LIMITS, FIRST_PASSWORD_AT).unwrap();
        let failure = sealed
            .open(SecretBytes::new(vec![1; 31]), &DatabaseSource::binding(), &DATABASE_WORDING)
            .unwrap_err();
        assert_eq!(
            failure,
            QuickUnlockOpenFailure::Provider(ProviderError::Failed {
                reason: "a secret of 31 bytes, expected at least 32".into()
            }),
            "(open with a 31-byte secret)"
        );
        source.provider.set_secret_len(16);
        let failure =
            source.unlock(&LIMITS, FIRST_PASSWORD_AT, &DatabaseSource::binding()).unwrap_err();
        assert!(
            matches!(failure, QuickUnlockOpenFailure::Provider(ProviderError::Failed { .. })),
            "(derive of a 16-byte secret): expected the provider's failure | received: {failure:?}"
        );
    }

    #[test]
    fn the_providers_answer_is_passed_on_as_it_is() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        source.provider.fail_next_derive(ProviderError::Cancelled);
        assert_eq!(
            source.unlock(&LIMITS, FIRST_PASSWORD_AT, &DatabaseSource::binding()).unwrap_err(),
            QuickUnlockOpenFailure::Provider(ProviderError::Cancelled)
        );
        source.provider.lose_credential();
        assert!(matches!(
            source.unlock(&LIMITS, FIRST_PASSWORD_AT, &DatabaseSource::binding()).unwrap_err(),
            QuickUnlockOpenFailure::Provider(ProviderError::CredentialGone { .. })
        ));
        source.provider.set_unavailable("no Hello");
        let enrolment = QuickUnlockEnrolment::enrol(
            &source.provider,
            [1; CHALLENGE_LEN],
            &ProviderContext::default(),
            DatabaseSource::secret_key(7),
        );
        assert_eq!(
            enrolment.unwrap_err(),
            ProviderError::Unavailable { reason: "no Hello".into() }
        );
    }

    #[test]
    fn refreshing_the_record_writes_only_when_it_is_older_than_an_hour() {
        let source = DatabaseSource::new();
        let binding = DatabaseSource::binding();
        let key = DatabaseSource::secret_key(7);
        let proved_at = |source: &DatabaseSource, now: u64| match source
            .entries()
            .status(&QuickUnlockLimits { max_age_seconds: u64::MAX / 2, max_unlocks: None }, now)
            .unwrap()
        {
            QuickUnlockStatus::Enrolled { password_proved_at, .. } => password_proved_at,
            other => panic!("(status): expected an enrolled envelope | received: {other:?}"),
        };

        // Without an envelope there is nothing to refresh, and nothing is written.
        source.entries().refresh_password_proof(&key, &binding, 5_000);
        source.entries().record_password_proof(&key, &binding, 5_000);
        assert!(source.tokens.writes().is_empty(), "(refresh and record without an envelope)");

        source.enrol(7, FIRST_PASSWORD_AT);
        let writes = source.tokens.writes().len();
        source.entries().refresh_password_proof(&key, &binding, FIRST_PASSWORD_AT + 3_599);
        assert_eq!(
            source.tokens.writes().len(),
            writes,
            "(refresh 3599 seconds after the record): expected no write"
        );
        source.entries().refresh_password_proof(&key, &binding, FIRST_PASSWORD_AT + 3_600);
        assert_eq!(source.tokens.writes().len(), writes + 1, "(refresh an hour after)");
        assert_eq!(proved_at(&source, 9_999), FIRST_PASSWORD_AT + 3_600);

        // A record the key did not write does not count as recent.
        let writes = source.tokens.writes().len();
        source.entries().refresh_password_proof(
            &DatabaseSource::secret_key(8),
            &binding,
            FIRST_PASSWORD_AT + 3_700,
        );
        assert_eq!(
            source.tokens.writes().len(),
            writes + 1,
            "(refresh with a key that did not write the record): expected a write"
        );
        // A record dated after `now` does not count either, and the rewrite shortens it.
        source.entries().refresh_password_proof(&key, &binding, FIRST_PASSWORD_AT);
        assert_eq!(
            proved_at(&source, 9_999),
            FIRST_PASSWORD_AT,
            "(refresh with the clock set back)"
        );

        // Recording always writes while an envelope is there.
        source.entries().record_password_proof(&key, &binding, FIRST_PASSWORD_AT + 50);
        assert_eq!(proved_at(&source, 9_999), FIRST_PASSWORD_AT + 50, "(record)");
        source.tokens.refuse_writes.store(true, Ordering::SeqCst);
        source.entries().record_password_proof(&key, &binding, FIRST_PASSWORD_AT + 60);
        assert_eq!(
            proved_at(&source, 9_999),
            FIRST_PASSWORD_AT + 50,
            "(record on a store that refuses writes): expected the older record, no panic"
        );
    }

    #[test]
    fn status_says_why_an_envelope_is_unusable() {
        let source = DatabaseSource::new();
        let reason = |source: &DatabaseSource, limits: &QuickUnlockLimits, now| match source
            .entries()
            .status(limits, now)
            .unwrap()
        {
            QuickUnlockStatus::Unusable { reason } => reason,
            other => panic!("(status): expected an unusable envelope | received: {other:?}"),
        };
        source.tokens.set("quick-unlock", b"nope").unwrap();
        assert!(reason(&source, &LIMITS, 0).starts_with("an unreadable envelope"));

        source.enrol(7, FIRST_PASSWORD_AT);
        let counted = QuickUnlockLimits { max_age_seconds: 100, max_unlocks: Some(0) };
        assert_eq!(
            reason(&source, &counted, FIRST_PASSWORD_AT),
            "0 quick unlocks used, the limit is 0"
        );
        assert_eq!(
            reason(&source, &LIMITS, FIRST_PASSWORD_AT + 101),
            "the master password was last proved 101 seconds ago, the limit is 100"
        );
        source.tokens.inner.delete("quick-unlock-proof").unwrap();
        assert_eq!(
            reason(&source, &LIMITS, FIRST_PASSWORD_AT),
            "no record of the last master password unlock, which the age limit counts from"
        );
        assert_eq!(
            read_refusal(&source, &LIMITS, FIRST_PASSWORD_AT),
            QuickUnlockRefusal::Invalid {
                reason: "no record of the last master password unlock, which the age limit \
                         counts from"
                    .into()
            }
        );
    }

    #[test]
    fn a_store_that_cannot_be_read_is_a_store_failure_not_an_invalid_envelope() {
        let store = FailingTokenStore::new(MemoryTokenStore::new(), &["quick-unlock"]);
        let entries = QuickUnlockEntries::new(&store);
        let error = entries.status(&LIMITS, 0).unwrap_err();
        assert_eq!(error.detail, "injected read failure of quick-unlock");
        match entries.read(&LIMITS, 0) {
            Err(QuickUnlockRefusal::Store(error)) => {
                assert_eq!(error.detail, "injected read failure of quick-unlock");
            }
            other => panic!("(read of an unreadable store): expected Store | received: {other:?}"),
        }
    }

    #[test]
    fn enrolling_again_replaces_the_envelope_and_a_refused_write_is_reported() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        let first = source.stored("quick-unlock");
        source.enrol(7, FIRST_PASSWORD_AT + 10);
        assert_ne!(source.stored("quick-unlock"), first, "(envelope after enrolling again)");

        source.tokens.refuse_writes.store(true, Ordering::SeqCst);
        let mut rng = source.rng.lock().unwrap();
        let enrolment = QuickUnlockEnrolment::enrol(
            &source.provider,
            [5; CHALLENGE_LEN],
            &ProviderContext::default(),
            DatabaseSource::secret_key(7),
        )
        .unwrap();
        let error = source
            .entries()
            .store_enrolment(&enrolment, &DatabaseSource::binding(), 5_000, &mut *rng)
            .unwrap_err();
        assert_eq!(
            error,
            QuickUnlockWriteError::Store(TokenStoreError {
                detail: "injected write failure of quick-unlock-proof".into()
            }),
            "(store_enrolment on a store that refuses writes): the record goes first"
        );
    }

    #[test]
    fn errors_and_wording_follow_the_house_form() {
        let messages = [
            QuickUnlockRefusal::NotEnrolled.to_string(),
            QuickUnlockRefusal::Invalid { reason: "old".into() }.to_string(),
            QuickUnlockRefusal::Expired { max_age_seconds: 5 }.to_string(),
            QuickUnlockRefusal::Store(TokenStoreError { detail: "busy".into() }).to_string(),
            QuickUnlockOpenFailure::Provider(ProviderError::Cancelled).to_string(),
            QuickUnlockOpenFailure::Unusable { reason: "old".into() }.to_string(),
            QuickUnlockWriteError::Unwritable { detail: "json".into() }.to_string(),
            QuickUnlockWriteError::Store(TokenStoreError { detail: "busy".into() }).to_string(),
            QuickUnlockWriteError::Crypto(CryptoError::malformed("x", "y", "z")).to_string(),
        ];
        for message in messages {
            assert!(
                message.starts_with('(')
                    && message.contains("): expected ")
                    && message.contains(" | received: "),
                "(error message): expected `(subject): expected … | received: …` | received: {message}"
            );
        }
        assert_eq!(QuickUnlockWording::ACCOUNT.source, "account");
    }

    #[test]
    fn debug_output_shows_no_key_material() {
        let source = DatabaseSource::new();
        source.enrol(7, FIRST_PASSWORD_AT);
        let sealed = source.entries().read(&LIMITS, FIRST_PASSWORD_AT).unwrap();
        let sealed_text = format!("{sealed:?} {:?}", source.entries());
        let opened = source.unlock(&LIMITS, FIRST_PASSWORD_AT, &DatabaseSource::binding()).unwrap();
        let enrolment = QuickUnlockEnrolment::enrol(
            &source.provider,
            [1; CHALLENGE_LEN],
            &ProviderContext::default(),
            DatabaseSource::secret_key(7),
        )
        .unwrap();
        let text = format!("{sealed_text} {opened:?} {enrolment:?}");
        assert_eq!(
            text,
            "SealedQuickUnlockKey { .. } QuickUnlockEntries { .. } OpenedQuickUnlockKey { .. } \
             QuickUnlockEnrolment { .. }",
            "(Debug of the key holders): expected type names only"
        );
    }

    #[test]
    fn a_held_key_and_secret_open_until_they_are_dropped() {
        let key = DatabaseSource::secret_key(7);
        let secret = SecretBytes::new(vec![3; 32]);
        let held = HeldKeyAndSecret::seal(&key, &secret).unwrap();
        assert_eq!(held.user_key().unwrap().to_bytes().as_slice(), key.to_bytes().as_slice());
        assert_eq!(held.secret().unwrap().expose(), secret.expose());

        // A copy of the sealed bytes outlives the holder, as one left in freed memory would.
        let HeldKeyAndSecret { _session: session, user_key, secret: sealed_secret } = held;
        drop(session);
        for (what, value) in [("user key", &user_key), ("secret", &sealed_secret)] {
            let error = value.unseal().unwrap_err();
            assert!(
                matches!(error, SealError::SessionEnded { .. }),
                "(held {what} after the holder ended): expected SessionEnded | received: {error}"
            );
        }
    }
}
