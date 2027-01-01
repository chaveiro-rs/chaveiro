// SPDX-License-Identifier: GPL-3.0-or-later

//! Proving the master password: the key is derived with the account free, and the result is
//! applied only to the account it was typed for.

use std::any::Any;
use std::fmt;
use std::sync::{MutexGuard, PoisonError};

use zeroize::Zeroizing;

use super::account::account_handoff;
use super::{VaultChange, VaultError, VaultService};

/// The half of an unlock, or of a password check, that derives a key from the master
/// password. Runs without the account.
pub type PasswordDerive = Box<dyn FnOnce(&str) -> DerivedPassword + Send>;

account_handoff! {
    /// What a [`PasswordDerive`] made, on its way back to the account it came from. It holds
    /// key material, wiped when this is dropped, applied or not.
    DerivedPassword
}

/// The half of [`VaultAccount::start_derived_key`](super::VaultAccount::start_derived_key) that
/// derives from the master password. Runs without the account.
pub type KeyDerive = Box<dyn FnOnce(&str) -> Result<Zeroizing<[u8; 32]>, VaultError> + Send>;

/// A half of a password derivation handed to another account than the one that started it.
/// The service pairs them, so this does not happen; it is refused rather than guessed at.
pub(super) fn foreign_derivation() -> VaultError {
    VaultError::Unavailable(
        "(password result): expected what this account's own derivation made | received: one \
         from another kind of vault"
            .to_owned(),
    )
}

/// Why the finish of a password derivation applied nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordFinishError {
    /// The account changed since the start, as the text says, so the password was not
    /// judged. Starting again derives against the account as it is now.
    Superseded(String),
    /// The account was as the start found it, and this is its answer.
    Refused(VaultError),
}

impl From<VaultError> for PasswordFinishError {
    fn from(error: VaultError) -> Self {
        Self::Refused(error)
    }
}

impl From<PasswordFinishError> for VaultError {
    fn from(error: PasswordFinishError) -> Self {
        match error {
            PasswordFinishError::Superseded(changed) => password_superseded(&changed),
            PasswordFinishError::Refused(error) => error,
        }
    }
}

/// What a derivation from the master password gets when the vault is not as it was at the
/// start: `changed` says what happened.
pub(super) fn password_superseded(changed: &str) -> VaultError {
    VaultError::Unavailable(format!(
        "(password result): expected the vault as the password was typed for | received: \
         {changed}; nothing applied, try again"
    ))
}

/// The most derivations one proof of the master password runs: a vault whose account
/// changes under each of them is reported instead of chased.
const PASSWORD_ROUNDS: u32 = 3;

impl VaultService {
    /// The key of [`VaultAccount::derived_key`](super::VaultAccount::derived_key) for `label`, when
    /// the vault is unlocked and its source has one. A key missing because the memory sealer failed
    /// locks the vault.
    #[must_use]
    pub fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let key = self.account().derived_key(label);
        if key.is_none() {
            self.lock_if_sealer_failed();
        }
        key
    }

    /// The key [`VaultAccount::derived_key`](super::VaultAccount::derived_key) gives for `label`,
    /// as `password` derives it from the account on this device, locked or unlocked, see
    /// [`VaultAccount::start_derived_key`](super::VaultAccount::start_derived_key). A wrong
    /// password is [`VaultError::WrongPassword`]; the password and the key stay in this call.
    ///
    /// The account is held only to start and to finish, as for
    /// [`VaultService::prove_password`]. A lock, a logout or a login during the derivation
    /// throws the key away.
    pub fn derived_key_for_password(
        &self,
        password: &str,
        label: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let closings = self.closings().count;
        let _turn = self.password_turn();
        let derive = {
            let account = self.account();
            self.check_open_since(closings)?;
            account.start_derived_key(label)?
        };
        let key = derive(password);
        let _account = self.account();
        // Before the result is looked at: the key is then dropped, wiped, unused.
        self.check_open_since(closings)?;
        key
    }

    fn password_turn(&self) -> MutexGuard<'_, ()> {
        #[cfg(test)]
        self.password_turn_arrivals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.password_turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Proves the master password: unlocks a locked vault, and checks the password against
    /// an unlocked one without changing it.
    ///
    /// The account is held only to start and to finish: the key is derived without it, so
    /// the state, the key list, signatures and `lock` go on meanwhile. One derivation runs
    /// at a time; another waits for it and then looks at the vault as it is.
    ///
    /// A change of the account during the derivation (a sync, another unlock) throws the
    /// result away and derives again from the account as it now is, as a caller that had
    /// waited would have found it, up to three derivations in all. It does not go on once
    /// the vault was closed after the call: a lock asked for, a logout or a login, or the
    /// vault locking itself. The call then fails and nothing is proved. Only a derivation
    /// whose account did not change judges the password.
    pub fn prove_password(&self, password: &str) -> Result<(), VaultError> {
        let proved = self.derive_and_apply(password);
        let unlocked_now = self.sealer_checked(proved)?;
        self.password_proved();
        self.mark_used();
        if unlocked_now {
            self.announce(VaultChange::Unlocked);
        }
        Ok(())
    }

    /// The unlock or the check of [`VaultService::prove_password`]; `true` when it
    /// unlocked the vault.
    fn derive_and_apply(&self, password: &str) -> Result<bool, VaultError> {
        // Read before anything is waited for: whatever closes the vault from here on ends
        // the proof, also while it queues for the turn.
        let closings = self.closings().count;
        let _turn = self.password_turn();
        let mut account = self.account();
        let mut changed = String::new();
        for _ in 0..PASSWORD_ROUNDS {
            self.check_open_since(closings)?;
            let unlocking = !account.state().is_unlocked();
            let derive = if unlocking {
                account.start_unlock()?
            } else {
                match account.start_password_check() {
                    Some(derive) => derive?,
                    // Nothing to derive: answered here.
                    None => return account.verify_password(password).map(|()| false),
                }
            };
            drop(account);
            let derived = derive(password);
            account = self.account();
            // Before the result is looked at: `derived` is then dropped, its key wiped,
            // unused.
            self.check_open_since(closings)?;
            let finished = if unlocking {
                account.finish_unlock(derived).map(|reported| {
                    // Kept under the account, as in `sync_once`.
                    self.kept_warnings().take(reported);
                })
            } else {
                account.finish_password_check(derived)
            };
            match finished {
                Ok(()) => return Ok(unlocking),
                Err(PasswordFinishError::Superseded(how)) => changed = how,
                Err(PasswordFinishError::Refused(error)) => return Err(error),
            }
        }
        Err(password_superseded(&changed))
    }

    /// Whether the master password opened or proved the account since this service
    /// started: an unlock, a login, a password check.
    #[must_use]
    pub fn password_proved_since_start(&self) -> bool {
        self.password_since_start.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn password_proved(&self) {
        self.password_since_start.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
