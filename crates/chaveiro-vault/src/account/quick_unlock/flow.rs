// SPDX-License-Identifier: GPL-3.0-or-later

//! What an [`Account`] does for quick unlock: turning it on, unlocking with it, reading
//! its status and turning it off.
//!
//! Both halves that wait for the user are split like a sync is, so a caller that keeps
//! the account behind a lock does not hold it while a system prompt is open or the master
//! key is derived: a *start* under the account, a ticket that runs without it, and a
//! *finish* under the account that refuses the result when the account changed since the
//! start (a lock, a logout, another unlock, a session that ended). The one-call forms
//! ([`Account::quick_unlock`], [`Account::enable_quick_unlock`]) do the three in a row.
//!
//! The entries and the rules on them are [`QuickUnlockEntries`]'s; what stays here is what
//! needs the account: its state and generation, the cache, the user key that unlocks it,
//! and the system credential its envelope owns.

use rand_core::CryptoRng;

use super::{
    CHALLENGE_LEN, OpenedQuickUnlockKey, ProviderContext, ProviderError, QuickUnlockEnrolment,
    QuickUnlockEntries, QuickUnlockError, QuickUnlockKeyProvider, QuickUnlockLimits,
    QuickUnlockOpenFailure, QuickUnlockRefusal, QuickUnlockStatus, QuickUnlockWording,
    QuickUnlockWriteError, SealedQuickUnlockKey, account_binding, credential_id,
};
use crate::account::cache::CacheIndex;
use crate::account::{
    Account, AccountError, Clock, QuickUnlockForget, Report, State, TokenStore, TokenStoreError,
    next_generation, user_key_from,
};
use crate::api::HttpTransport;
use crate::crypto::keys::SymmetricKey;

impl From<QuickUnlockWriteError> for AccountError {
    fn from(error: QuickUnlockWriteError) -> Self {
        match error {
            QuickUnlockWriteError::Crypto(error) => Self::Crypto(error),
            QuickUnlockWriteError::Unwritable { detail } => Self::Cache { detail },
            QuickUnlockWriteError::Store(error) => Self::TokenStore(error),
        }
    }
}

/// A quick unlock started: what the account read, for [`QuickUnlockTicket::derive`]. It
/// holds no secret, and is valid only for the account state it was started in.
pub struct QuickUnlockTicket {
    generation: u64,
    binding: [u8; 32],
    limits: QuickUnlockLimits,
    sealed: SealedQuickUnlockKey,
}

impl std::fmt::Debug for QuickUnlockTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickUnlockTicket").finish_non_exhaustive()
    }
}

/// What the provider and the envelope said, for [`Account::finish_quick_unlock`]. Holds
/// the user key when the envelope opened, and is wiped when dropped.
pub struct QuickUnlockAttempt {
    generation: u64,
    binding: [u8; 32],
    limits: QuickUnlockLimits,
    outcome: Result<OpenedQuickUnlockKey, QuickUnlockOpenFailure>,
}

impl std::fmt::Debug for QuickUnlockAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickUnlockAttempt").finish_non_exhaustive()
    }
}

impl QuickUnlockTicket {
    /// The challenge the provider is asked to turn into its secret. Not a secret: the
    /// envelope stores it in the clear. A caller whose provider runs in another process
    /// sends it there, and hands the answer back through a provider that relays it.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        self.sealed.challenge()
    }

    /// Asks `provider` for the key, opens the envelope with it and checks the password
    /// record. Runs without the account and can take as long as the user takes.
    #[must_use]
    pub fn derive(
        self,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> QuickUnlockAttempt {
        let Self { generation, binding, limits, sealed } = self;
        let outcome = sealed.derive(provider, context, &binding, &QuickUnlockWording::ACCOUNT);
        QuickUnlockAttempt { generation, binding, limits, outcome }
    }
}

/// Turning quick unlock on, started: for [`EnableQuickUnlockTicket::enrol`].
pub struct EnableQuickUnlockTicket {
    enrolment_generation: u64,
    index: CacheIndex,
    challenge: [u8; CHALLENGE_LEN],
}

impl std::fmt::Debug for EnableQuickUnlockTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnableQuickUnlockTicket").finish_non_exhaustive()
    }
}

/// A new system credential and the user key it will seal, for
/// [`Account::finish_enable_quick_unlock`]. Wiped when dropped.
pub struct EnabledQuickUnlock {
    enrolment_generation: u64,
    binding: [u8; 32],
    enrolment: QuickUnlockEnrolment,
}

impl std::fmt::Debug for EnabledQuickUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnabledQuickUnlock").finish_non_exhaustive()
    }
}

impl EnableQuickUnlockTicket {
    /// The challenge the new credential is asked to sign, as for
    /// [`QuickUnlockTicket::challenge`].
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.challenge
    }

    /// Proves `password`, then asks `provider` for a new credential. Runs without the
    /// account: the key derivation and the system prompt are what take the time.
    ///
    /// The ticket stays usable after a failure, so a caller can try again with another
    /// password without starting over: the password is the user's only proof here, and
    /// the key derivation runs once per try. A password given by value is dropped before
    /// the provider is asked, which waits for the user.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`](crate::crypto::CryptoError::WrongPassword) for a
    /// wrong password, with the provider not asked; [`QuickUnlockError::Cancelled`],
    /// [`QuickUnlockError::ProviderUnavailable`] or [`QuickUnlockError::ProviderFailed`]
    /// from the provider.
    pub fn enrol(
        &self,
        password: impl AsRef<str>,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<EnabledQuickUnlock, AccountError> {
        let user_key = user_key_from(&self.index, password.as_ref())?;
        drop(password);
        let enrolment = QuickUnlockEnrolment::enrol(provider, self.challenge, context, user_key)
            .map_err(|error| provider_failure(&error))?;
        Ok(EnabledQuickUnlock {
            enrolment_generation: self.enrolment_generation,
            binding: account_binding(&self.index),
            enrolment,
        })
    }
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: CryptoRng,
{
    /// A name for the system credential of this account's quick unlock: 16 hex digits
    /// of a digest of the server and the user id, the same on every device and every run.
    /// `None` when logged out.
    #[must_use]
    pub fn quick_unlock_credential_id(&self) -> Option<String> {
        self.cached_index().map(credential_id)
    }

    /// Has `forget` called with [`Account::quick_unlock_credential_id`] whenever the account
    /// deletes its envelope by itself (a logout, a session the server ended, a cache that
    /// is gone, an envelope that cannot open), so the system credential goes with it.
    pub fn on_quick_unlock_dropped(&mut self, forget: QuickUnlockForget) {
        self.quick_unlock_forget = Some(forget);
    }

    /// Starts turning quick unlock on: checks the state and takes the account's index and
    /// a new challenge. Run [`EnableQuickUnlockTicket::enrol`] on the ticket without the
    /// account, then [`Account::finish_enable_quick_unlock`].
    ///
    /// # Errors
    /// [`AccountError::WrongState`] when logged out.
    pub fn start_enable_quick_unlock(&mut self) -> Result<EnableQuickUnlockTicket, AccountError> {
        let index = self
            .cached_index()
            .ok_or_else(|| self.wrong_state("enable quick unlock", "locked or unlocked"))?
            .clone();
        let challenge = QuickUnlockEnrolment::new_challenge(&mut self.rng);
        let enrolment_generation = self.enrolment_generation;
        Ok(EnableQuickUnlockTicket { enrolment_generation, index, challenge })
    }

    /// Stores the envelope and the password record of an enrolment, dated now. Works on a
    /// locked or an unlocked account; replaces any earlier envelope.
    ///
    /// # Errors
    /// [`QuickUnlockError::Superseded`], with nothing stored, when since the start the
    /// account was locked, unlocked, logged in or out, lost its session, had quick unlock
    /// turned off, or a sync brought other key settings; token store failures.
    pub fn finish_enable_quick_unlock(
        &mut self,
        enabled: EnabledQuickUnlock,
    ) -> Result<(), AccountError> {
        let EnabledQuickUnlock { enrolment_generation, binding, enrolment } = enabled;
        // A sync can change the key settings, and the password was proved against the ones
        // at the start: the envelope would never open.
        let current = self.cached_index().map(account_binding);
        if self.enrolment_generation != enrolment_generation || current != Some(binding) {
            return Err(self.superseded());
        }
        let now = self.clock.now_unix();
        QuickUnlockEntries::new(&self.tokens).store_enrolment(
            &enrolment,
            &binding,
            now,
            &mut self.rng,
        )?;
        Ok(())
    }

    /// Turns quick unlock on, or replaces the envelope: proves `password`, asks `provider`
    /// for a new credential, and stores the user key sealed under it, dated now. This is
    /// [`Account::start_enable_quick_unlock`], [`EnableQuickUnlockTicket::enrol`] and
    /// [`Account::finish_enable_quick_unlock`] in a row, holding the account throughout.
    ///
    /// The password proves the account at this moment, so enabling again with a typed
    /// password starts the age limit over, as a password unlock does.
    ///
    /// # Errors
    /// As those three.
    pub fn enable_quick_unlock(
        &mut self,
        password: &str,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<(), AccountError> {
        let enabled = self.start_enable_quick_unlock()?.enrol(password, provider, context)?;
        self.finish_enable_quick_unlock(enabled)
    }

    /// Starts a quick unlock of a locked account: reads the envelope and the record of the
    /// last master password unlock, and checks them against `limits` as far as they can be
    /// checked without the key. Run [`QuickUnlockTicket::derive`] on the ticket without the
    /// account, then [`Account::finish_quick_unlock`].
    ///
    /// The cache is not read here: a large vault takes a while to load, and this runs
    /// before the dialog opens. [`Account::finish_quick_unlock`] reads it.
    ///
    /// The envelope is deleted when it is unreadable, over its unlock count, or its record
    /// is missing, unreadable, too old or dated ahead of the clock.
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless locked; [`QuickUnlockError::NotEnrolled`];
    /// [`QuickUnlockError::Invalidated`]; [`QuickUnlockError::Expired`]; token store
    /// failures.
    pub fn start_quick_unlock(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockTicket, AccountError> {
        let binding = match &self.state {
            State::Locked { index, .. } => account_binding(index),
            State::LoggedOut { .. } | State::Unlocked { .. } => {
                return Err(self.wrong_state("quick unlock", "locked"));
            }
        };
        let now = self.clock.now_unix();
        let read = QuickUnlockEntries::new(&self.tokens).read(limits, now);
        match read {
            Ok(sealed) => Ok(QuickUnlockTicket {
                generation: self.generation,
                binding,
                limits: *limits,
                sealed,
            }),
            Err(refusal) => Err(self.refused(refusal)),
        }
    }

    /// Applies a quick unlock that came back, and unlocks as [`Account::unlock`] does.
    ///
    /// The age limit is checked here against the record that verified, so the stored text
    /// cannot extend it. A quick unlock never writes the record: only a password does.
    ///
    /// The envelope is deleted when it cannot open again: it did not open, its record did
    /// not verify or is too old, the user key does not open the account keys, or the system
    /// credential is gone. It is kept when the user cancelled, the provider is unavailable
    /// or failed, or the account changed since the start.
    ///
    /// With [`QuickUnlockLimits::max_unlocks`] set, the count is written back before the
    /// account unlocks, and an unlock whose write fails does not happen. A same-user
    /// attacker who kept an older envelope can restore it and reset the count; the age
    /// limit holds, as the record is authenticated.
    ///
    /// # Errors
    /// [`QuickUnlockError::Superseded`] when the account is not the locked account the
    /// start saw; [`AccountError::QuickUnlock`] otherwise as above; token store failures.
    pub fn finish_quick_unlock(
        &mut self,
        attempt: QuickUnlockAttempt,
    ) -> Result<Report, AccountError> {
        let QuickUnlockAttempt { generation, binding, limits, outcome } = attempt;
        self.require_generation(generation)?;
        let opened = match outcome {
            Ok(opened) => opened,
            Err(QuickUnlockOpenFailure::Provider(error)) => {
                return Err(self.provider_error(&error));
            }
            Err(QuickUnlockOpenFailure::Unusable { reason }) => {
                return Err(self.invalidate(&reason));
            }
        };
        if let Err(refusal) = opened.check_age(&limits, self.clock.now_unix()) {
            return Err(self.refused(refusal));
        }
        // A cache that is gone or unusable logs the account out and takes the envelope.
        let cached = self.load_locked_cache("quick unlock")?;
        if account_binding(&cached.index) != binding {
            return Err(self.invalidate(
                "the cache names another account, KDF or user key than the envelope was made for",
            ));
        }
        QuickUnlockEntries::new(&self.tokens).count_unlock(
            &opened,
            &limits,
            &binding,
            &mut self.rng,
        )?;
        // A sealing failure is the agent's, not the envelope's: it is kept.
        let user_key = opened.user_key()?;
        drop(opened);
        match self.unlock_with_user_key(user_key, cached) {
            Err(AccountError::Crypto(error)) => {
                // The user key opened the envelope but not the account: it is not this
                // account's key any more.
                Err(self.invalidate(&format!("the account keys did not open ({error})")))
            }
            other => other,
        }
    }

    /// Unlocks with the quick unlock envelope instead of the master password: `provider`
    /// checks the user and makes the key that opens it. This is
    /// [`Account::start_quick_unlock`], [`QuickUnlockTicket::derive`] and
    /// [`Account::finish_quick_unlock`] in a row, holding the account throughout.
    ///
    /// # Errors
    /// As those three.
    pub fn quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
        limits: &QuickUnlockLimits,
        context: &ProviderContext,
    ) -> Result<Report, AccountError> {
        let attempt = self.start_quick_unlock(limits)?.derive(provider, context);
        self.finish_quick_unlock(attempt)
    }

    /// What the account holds for quick unlock, judged by `limits` at the clock's now.
    ///
    /// The date of the last master password unlock is read without the key, so it is a
    /// claim, not proof: the unlock itself checks it. An envelope that this says is
    /// usable can still be refused; one it says is unusable would be.
    ///
    /// # Errors
    /// Token store failures.
    pub fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, AccountError> {
        Ok(QuickUnlockEntries::new(&self.tokens).status(limits, self.clock.now_unix())?)
    }

    /// Turns quick unlock off: deletes the envelope and its record and asks `provider` to
    /// delete its system credential. The credential is asked even when a delete fails, and
    /// a provider that cannot delete it changes nothing here.
    ///
    /// A quick unlock or an enrolment started before is refused when it finishes
    /// ([`QuickUnlockError::Superseded`]): it would otherwise write the envelope back.
    ///
    /// # Errors
    /// Token store failures.
    pub fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), AccountError> {
        self.generation = next_generation();
        self.enrolment_generation = next_generation();
        let deleted = QuickUnlockEntries::new(&self.tokens).delete_entries();
        provider.forget();
        Ok(deleted?)
    }

    /// Writes the record of a master password that just opened the account, when quick
    /// unlock is on. Best effort: a store that fails to write leaves the older record,
    /// which only shortens the window.
    pub(in crate::account) fn record_password_proof(
        &self,
        user_key: &SymmetricKey,
        binding: &[u8; 32],
    ) {
        QuickUnlockEntries::new(&self.tokens).record_password_proof(
            user_key,
            binding,
            self.clock.now_unix(),
        );
    }

    /// Like [`Account::record_password_proof`], for a master password checked against the
    /// account without unlocking it ([`Account::check_password`]), which happens on every
    /// approval that asks for it. The record is written only when the stored one is older
    /// than an hour, or does not verify: see
    /// [`QuickUnlockEntries::refresh_password_proof`].
    pub(in crate::account) fn refresh_password_proof(
        &self,
        user_key: &SymmetricKey,
        binding: &[u8; 32],
    ) {
        QuickUnlockEntries::new(&self.tokens).refresh_password_proof(
            user_key,
            binding,
            self.clock.now_unix(),
        );
    }

    /// Refuses a result whose start saw another account than this one.
    fn require_generation(&self, generation: u64) -> Result<(), AccountError> {
        if self.generation == generation {
            return Ok(());
        }
        Err(self.superseded())
    }

    /// The refusal of a result whose start saw another account than this one.
    fn superseded(&self) -> AccountError {
        QuickUnlockError::Superseded {
            received: format!("the account {}, changed since", self.state.name()),
        }
        .into()
    }

    /// The account's error for what the entries refused, deleting the envelope and its
    /// record where the refusal says it cannot be used again: [`QuickUnlockError::Expired`]
    /// when the age limit ran out, so the user can be told quick unlock turned off, and
    /// [`QuickUnlockError::Invalidated`] for the rest.
    fn refused(&mut self, refusal: QuickUnlockRefusal) -> AccountError {
        match refusal {
            QuickUnlockRefusal::NotEnrolled => QuickUnlockError::NotEnrolled.into(),
            QuickUnlockRefusal::Invalid { reason } => self.invalidate(&reason),
            QuickUnlockRefusal::Expired { max_age_seconds } => {
                let _ = self.drop_quick_unlock();
                QuickUnlockError::Expired { max_age_seconds }.into()
            }
            QuickUnlockRefusal::Store(error) => error.into(),
        }
    }

    /// Deletes the envelope and its record and says so. A store that fails to delete them
    /// leaves what the next check refuses again.
    pub(in crate::account) fn invalidate(&mut self, reason: &str) -> AccountError {
        let _ = self.drop_quick_unlock();
        QuickUnlockError::Invalidated { reason: reason.to_owned() }.into()
    }

    /// Deletes the envelope and its record, as every path that gives up on them does (a
    /// logout, a session the server ended, a cache that is gone, an envelope that cannot
    /// open), and has the system credential deleted through
    /// [`Account::on_quick_unlock_dropped`]: nothing can use it any more. The credential is
    /// asked for even without an envelope, since an enrolment that never finished can leave
    /// one behind. Turning quick unlock off asks its own provider instead.
    ///
    /// # Errors
    /// The first failure to delete an entry; the hook is called either way.
    pub(in crate::account) fn drop_quick_unlock(&self) -> Result<(), TokenStoreError> {
        let deleted = QuickUnlockEntries::new(&self.tokens).delete_entries();
        if let (Some(forget), Some(credential)) =
            (&self.quick_unlock_forget, self.quick_unlock_credential_id())
        {
            forget(&credential);
        }
        deleted
    }

    /// The account's error for a provider failure; a credential that is gone also deletes
    /// the envelope.
    fn provider_error(&mut self, error: &ProviderError) -> AccountError {
        match error {
            ProviderError::CredentialGone { reason } => {
                self.invalidate(&format!("the system credential is gone ({reason})"))
            }
            other => provider_failure(other),
        }
    }
}

/// The account's error for a provider failure that keeps the envelope.
fn provider_failure(error: &ProviderError) -> AccountError {
    match error {
        ProviderError::Cancelled => QuickUnlockError::Cancelled,
        ProviderError::Unavailable { reason } => {
            QuickUnlockError::ProviderUnavailable { reason: reason.clone() }
        }
        // A credential that is gone at enrolment is a failure to make one.
        ProviderError::CredentialGone { reason } | ProviderError::Failed { reason } => {
            QuickUnlockError::ProviderFailed { reason: reason.clone() }
        }
    }
    .into()
}
