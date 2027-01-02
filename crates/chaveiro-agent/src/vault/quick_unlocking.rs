// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock as the service runs it: an unlock or an enrolment starts under the account,
//! waits for the system prompt without it and finishes under it. The providers are in
//! [`quick_unlock`](super::quick_unlock), [`touch_id`](super::touch_id) and
//! [`tpm_pin`](super::tpm_pin).

use std::any::Any;
use std::fmt;
use std::sync::{MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use zeroize::Zeroizing;

use super::account::account_handoff;
use super::{
    CHALLENGE_LEN, ProviderContext, QuickUnlockKeyProvider, QuickUnlockLimits, QuickUnlockStatus,
    VaultAccount, VaultChange, VaultError, VaultService, VaultWarning,
};

/// Why quick unlock did not happen or could not be turned on. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockFailure {
    /// The master password given to turn quick unlock on is wrong.
    WrongPassword,
    /// The user cancelled the system prompt. Nothing changed.
    Cancelled,
    /// Quick unlock is not turned on, or an earlier failure removed it.
    NotEnrolled,
    /// The stored envelope cannot be used and was deleted, with the reason: the master
    /// password unlocks, and quick unlock has to be turned on again.
    Invalidated(String),
    /// Anything else, in words that name what was expected and what was found. The
    /// envelope is kept.
    Unavailable(String),
    /// The vault was locked, logged out or unlocked by another way while the system prompt
    /// was open, so the answer was thrown away, with the reason. Nothing was applied.
    Superseded(String),
    /// The master password was last typed longer ago than the age limit, in seconds: the
    /// envelope was deleted, and quick unlock is off until it is turned on again.
    Expired {
        /// The age limit, in seconds.
        max_age_seconds: u64,
    },
}

account_handoff! {
    /// What a quick unlock or an enrolment hands from its first half to its last, as
    /// [`FetchedVault`](super::FetchedVault) does for a sync. Holds secrets and is wiped when
    /// dropped.
    QuickUnlockHandoff
}

/// The half of a quick unlock that asks the provider for the key and opens the envelope
/// with it. Runs without the account.
pub struct QuickUnlockPrompt {
    /// What the provider is asked to sign. The dialog that runs Windows Hello needs it
    /// before the provider is called.
    pub challenge: [u8; CHALLENGE_LEN],
    /// Asks the provider and opens the envelope.
    pub derive: QuickUnlockDerive,
}

/// What [`QuickUnlockPrompt::derive`] is.
pub type QuickUnlockDerive =
    Box<dyn FnOnce(&dyn QuickUnlockKeyProvider, &ProviderContext) -> QuickUnlockHandoff + Send>;

impl fmt::Debug for QuickUnlockPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickUnlockPrompt").finish_non_exhaustive()
    }
}

/// The half of an enrolment that proves the master password and asks the provider for a
/// new credential. Runs without the account, as often as the user needs to type the
/// password right.
pub struct QuickUnlockEnrolment {
    /// What the provider is asked to sign, as for [`QuickUnlockPrompt::challenge`].
    pub challenge: [u8; CHALLENGE_LEN],
    /// Proves the password, drops it, then asks the provider.
    pub enrol: QuickUnlockEnrol,
}

/// What [`QuickUnlockEnrolment::enrol`] is.
pub type QuickUnlockEnrol = Box<
    dyn Fn(
            Zeroizing<String>,
            &dyn QuickUnlockKeyProvider,
            &ProviderContext,
        ) -> Result<QuickUnlockHandoff, QuickUnlockFailure>
        + Send,
>;

impl fmt::Debug for QuickUnlockEnrolment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickUnlockEnrolment").finish_non_exhaustive()
    }
}

/// The failure of an account that has no quick unlock.
fn quick_unlock_unsupported() -> QuickUnlockFailure {
    QuickUnlockFailure::Unavailable(
        "(quick unlock): expected a vault that supports it | received: this vault".to_owned(),
    )
}

/// The quick unlock of `account`, or why it has none.
fn quick_unlocking(
    account: &mut dyn VaultAccount,
) -> Result<&mut dyn VaultQuickUnlocking, QuickUnlockFailure> {
    account.quick_unlock_capability().ok_or_else(quick_unlock_unsupported)
}

/// How often a quick unlock waiting for the turn asks whether its caller gave up.
pub const QUICK_TURN_POLL: Duration = Duration::from_millis(50);

/// What a quick unlock did to the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickUnlockOutcome {
    /// The vault was locked and is unlocked now.
    Unlocked,
    /// Another unlock got there first, while the prompt was open or before it started: the
    /// vault is unlocked, and nothing here did it.
    AlreadyUnlocked,
}

/// A quick unlock started by [`VaultService::start_quick_unlock`]: the challenge is known,
/// the provider not asked yet. Holds the quick unlock turn until finished or dropped.
pub struct PendingQuickUnlock<'service> {
    service: &'service VaultService,
    _turn: MutexGuard<'service, ()>,
    prompt: QuickUnlockPrompt,
    /// The lock requests counted at the start: one more by the finish throws the answer
    /// away.
    lock_requests: u64,
}

impl fmt::Debug for PendingQuickUnlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingQuickUnlock").finish_non_exhaustive()
    }
}

impl PendingQuickUnlock<'_> {
    /// What the provider is asked to sign.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.prompt.challenge
    }

    /// Asks `provider` for the key, without the account, then unlocks and announces it, as
    /// [`VaultService::quick_unlock`] does.
    pub fn finish(
        self,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<QuickUnlockOutcome, QuickUnlockFailure> {
        let Self { service, _turn, prompt, lock_requests } = self;
        let answer = (prompt.derive)(provider, context);
        {
            let mut account = service.account();
            if service.lock_requests().count != lock_requests {
                return Err(QuickUnlockFailure::Superseded(
                    "(quick unlock result): expected no lock request while the prompt was open | \
                     received: one; the answer was thrown away and the vault stays locked"
                        .to_owned(),
                ));
            }
            let finished = quick_unlocking(account.as_mut())
                .and_then(|quick_unlock| quick_unlock.finish_quick_unlock(answer));
            match finished {
                Ok(reported) => service.kept_warnings().take(reported),
                // Another unlock won: nothing to apply and nothing to announce.
                Err(QuickUnlockFailure::Superseded(_)) if account.state().is_unlocked() => {
                    return Ok(QuickUnlockOutcome::AlreadyUnlocked);
                }
                Err(failure) => return Err(failure),
            }
        }
        service.mark_used();
        service.announce(VaultChange::Unlocked);
        Ok(QuickUnlockOutcome::Unlocked)
    }
}

/// An enrolment started by [`VaultService::start_enable_quick_unlock`]. Holds the quick
/// unlock turn until finished or dropped.
pub struct PendingQuickUnlockEnrolment<'service> {
    service: &'service VaultService,
    _turn: MutexGuard<'service, ()>,
    enrolment: QuickUnlockEnrolment,
}

impl fmt::Debug for PendingQuickUnlockEnrolment<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingQuickUnlockEnrolment").finish_non_exhaustive()
    }
}

impl PendingQuickUnlockEnrolment<'_> {
    /// What the provider is asked to sign.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.enrolment.challenge
    }

    /// Proves `password` and asks `provider` for the credential, without the account, then
    /// stores the envelope, as [`VaultService::enable_quick_unlock`] does.
    ///
    /// A wrong password ([`QuickUnlockFailure::WrongPassword`]) leaves the enrolment to
    /// try again, with the provider not asked. The password is proved here only, so the
    /// key derivation runs once per try, and it is dropped before the provider is asked:
    /// that waits for the user. Nothing here unlocks a locked vault.
    pub fn finish(
        &mut self,
        password: Zeroizing<String>,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<(), QuickUnlockFailure> {
        let enrolled = (self.enrolment.enrol)(password, provider, context)?;
        quick_unlocking(self.service.account().as_mut())?.finish_enable_quick_unlock(enrolled)?;
        self.service.password_proved();
        Ok(())
    }
}

impl fmt::Display for QuickUnlockFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("wrong master password"),
            Self::Cancelled => f.write_str(
                "(quick unlock): expected the user to pass the system prompt | received: \
                 cancelled",
            ),
            Self::NotEnrolled => f.write_str(
                "(quick unlock): expected quick unlock turned on | received: no envelope; \
                 unlock with the master password",
            ),
            Self::Invalidated(reason) | Self::Unavailable(reason) | Self::Superseded(reason) => {
                f.write_str(reason)
            }
            Self::Expired { max_age_seconds } => write!(
                f,
                "(quick unlock): expected the master password typed within the last \
                 {max_age_seconds} seconds | received: longer ago; quick unlock turned off, \
                 unlock with the master password and turn it on again"
            ),
        }
    }
}

impl std::error::Error for QuickUnlockFailure {}

/// What a vault that seals its key under a system credential adds.
pub trait VaultQuickUnlocking {
    /// Starts a quick unlock of a locked vault: reads what the account holds and returns
    /// the half that asks a provider for the key, which runs without the account and for as
    /// long as the user takes. Hand what that returns to
    /// [`VaultQuickUnlocking::finish_quick_unlock`]. Without the network, as
    /// [`VaultAccount::unlock`].
    fn start_quick_unlock(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockPrompt, QuickUnlockFailure>;

    /// Applies what the prompt of [`VaultQuickUnlocking::start_quick_unlock`] brought back and
    /// unlocks, with the warnings of [`VaultAccount::unlock`]. A result for an account that
    /// changed since the start is [`QuickUnlockFailure::Superseded`], with nothing applied.
    fn finish_quick_unlock(
        &mut self,
        answer: QuickUnlockHandoff,
    ) -> Result<Vec<VaultWarning>, QuickUnlockFailure>;

    /// Starts turning quick unlock on, or replacing the envelope: returns the half that
    /// proves the password and asks a provider for a new credential, which runs without the
    /// account. Works locked or unlocked. Hand what that returns to
    /// [`VaultQuickUnlocking::finish_enable_quick_unlock`].
    fn start_enable_quick_unlock(&mut self) -> Result<QuickUnlockEnrolment, QuickUnlockFailure>;

    /// Stores what the enrolment of [`VaultQuickUnlocking::start_enable_quick_unlock`] made. An
    /// account that was locked, unlocked or logged in or out since the start is
    /// [`QuickUnlockFailure::Superseded`], with nothing stored. A sync in between is not
    /// such a change: one ends while the dialogs are open.
    fn finish_enable_quick_unlock(
        &mut self,
        enrolled: QuickUnlockHandoff,
    ) -> Result<(), QuickUnlockFailure>;

    /// Turns quick unlock off: deletes the envelope and the credential of `provider`. A
    /// quick unlock or enrolment started before is discarded when it comes back.
    fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), VaultError>;

    /// What the account holds for quick unlock, judged by `limits` now.
    fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, VaultError>;

    /// What names the account's system credential: stable for one account on one server,
    /// absent while logged out.
    fn quick_unlock_credential_id(&self) -> Option<String>;
}

impl VaultService {
    /// Unlocks a locked vault with quick unlock, as [`VaultQuickUnlocking::start_quick_unlock`]
    /// and [`VaultQuickUnlocking::finish_quick_unlock`], and announces the unlock.
    ///
    /// The account is held only to start and to finish: the system prompt can stay open
    /// as long as the user likes while the state, the key list and `lock` go on. One quick
    /// unlock or enrolment runs at a time; another waits for it.
    ///
    /// The answer is thrown away, and the vault stays locked, when a lock was asked for
    /// while the prompt was open ([`QuickUnlockFailure::Superseded`]): the user who locked
    /// it did not mean it to unlock a moment later. A vault that another unlock opened
    /// meanwhile is [`QuickUnlockOutcome::AlreadyUnlocked`], not a failure.
    pub fn quick_unlock(
        &self,
        provider: &dyn QuickUnlockKeyProvider,
        limits: &QuickUnlockLimits,
        context: &ProviderContext,
    ) -> Result<QuickUnlockOutcome, QuickUnlockFailure> {
        match self.start_quick_unlock(limits)? {
            Some(pending) => pending.finish(provider, context),
            None => Ok(QuickUnlockOutcome::AlreadyUnlocked),
        }
    }

    /// The first half of [`VaultService::quick_unlock`], for a caller that needs the
    /// challenge before the provider answers: the dialog that runs Windows Hello gets it in
    /// its request. `None` when the vault is unlocked already.
    ///
    /// The pending unlock holds the quick unlock turn until it is finished or dropped.
    pub fn start_quick_unlock(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<Option<PendingQuickUnlock<'_>>, QuickUnlockFailure> {
        self.start_quick_unlock_unless(limits, &|| false)
    }

    /// [`VaultService::start_quick_unlock`] for a caller that may go away while another
    /// quick unlock holds the turn, with its dialog open for as long as the user takes:
    /// `give_up` is asked every [`QUICK_TURN_POLL`] while it waits, and `None` comes back
    /// once it says so.
    pub fn start_quick_unlock_unless(
        &self,
        limits: &QuickUnlockLimits,
        give_up: &dyn Fn() -> bool,
    ) -> Result<Option<PendingQuickUnlock<'_>>, QuickUnlockFailure> {
        let turn = loop {
            match self.quick_turn.try_lock() {
                Ok(turn) => break turn,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    if give_up() {
                        return Ok(None);
                    }
                    std::thread::sleep(QUICK_TURN_POLL);
                }
            }
        };
        let mut account = self.account();
        if account.state().is_unlocked() {
            return Ok(None);
        }
        let prompt = quick_unlocking(account.as_mut())?.start_quick_unlock(limits)?;
        let lock_requests = self.lock_requests().count;
        drop(account);
        Ok(Some(PendingQuickUnlock { service: self, _turn: turn, prompt, lock_requests }))
    }

    /// Turns quick unlock on, as [`VaultQuickUnlocking::start_enable_quick_unlock`] and
    /// [`VaultQuickUnlocking::finish_enable_quick_unlock`]. The account is held only to start and
    /// to finish: the key derivation and the system prompt run without it, and a lock,
    /// logout or unlock in between discards the result ([`QuickUnlockFailure::Superseded`]).
    pub fn enable_quick_unlock(
        &self,
        password: &str,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<(), QuickUnlockFailure> {
        self.start_enable_quick_unlock()?.finish(
            Zeroizing::new(password.to_owned()),
            provider,
            context,
        )
    }

    /// The first half of [`VaultService::enable_quick_unlock`], for a caller that needs
    /// the challenge first, as [`VaultService::start_quick_unlock`].
    pub fn start_enable_quick_unlock(
        &self,
    ) -> Result<PendingQuickUnlockEnrolment<'_>, QuickUnlockFailure> {
        let turn = self.quick_turn.lock().unwrap_or_else(PoisonError::into_inner);
        let enrolment = quick_unlocking(self.account().as_mut())?.start_enable_quick_unlock()?;
        Ok(PendingQuickUnlockEnrolment { service: self, _turn: turn, enrolment })
    }

    /// The name of the system credential of the account on this device, such as
    /// `chaveiro-quick-unlock-1f2e3d4c5b6a7980`. `None` while logged out.
    #[must_use]
    pub fn quick_unlock_credential(&self) -> Option<String> {
        self.account()
            .quick_unlock_capability()
            .and_then(|quick_unlock| quick_unlock.quick_unlock_credential_id())
            .map(|id| chaveiro_core::quick_unlock::credential_name(&self.credential_namespace, &id))
    }

    /// Turns quick unlock off, as [`VaultQuickUnlocking::disable_quick_unlock`].
    pub fn disable_quick_unlock(
        &self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), VaultError> {
        // Nothing to turn off where there is no quick unlock.
        match self.account().quick_unlock_capability() {
            Some(quick_unlock) => quick_unlock.disable_quick_unlock(provider),
            None => Ok(()),
        }
    }

    /// What the account holds for quick unlock, as [`VaultQuickUnlocking::quick_unlock_status`].
    pub fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, VaultError> {
        match self.account().quick_unlock_capability() {
            Some(quick_unlock) => quick_unlock.quick_unlock_status(limits),
            None => Ok(QuickUnlockStatus::NotEnrolled),
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
