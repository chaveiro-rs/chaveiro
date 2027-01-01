// SPDX-License-Identifier: GPL-3.0-or-later

//! What an [`Account`] does with a typed master password: unlocking from the cache, and
//! checking it against the account.
//!
//! Each costs one KDF run. Both are split as quick unlock is, so a caller that keeps the
//! account behind a lock does not hold it meanwhile: a *start* under the account, a ticket
//! that derives without it, and a *finish* under the account that refuses the result when
//! the account changed since the start (a logout, another unlock, a sync, a login). A lock
//! of a locked account changes nothing here: a caller that wants it to stop a pending
//! unlock keeps count of the requests itself. [`Account::unlock`] and
//! [`Account::check_password`] do the three in a row.

use std::fmt;

use rand_core::CryptoRng;

use super::{
    Account, AccountError, CacheIndex, CachedAccount, Clock, Report, TokenStore, quick_unlock,
    user_key_from,
};
use crate::api::HttpTransport;
use crate::crypto::keys::SymmetricKey;

/// An unlock started: the cache of the locked account, as read, for
/// [`UnlockTicket::derive`].
pub struct UnlockTicket {
    generation: u64,
    cached: CachedAccount,
}

/// The user key the password opened, or why none, for [`Account::finish_unlock`]. The key
/// is wiped when this is dropped, applied or not.
pub struct DerivedUnlock {
    generation: u64,
    cached: CachedAccount,
    user_key: Result<SymmetricKey, AccountError>,
}

/// A password check started: the cached account the password is checked against, for
/// [`PasswordCheckTicket::derive`].
pub struct PasswordCheckTicket {
    generation: u64,
    index: CacheIndex,
}

/// What a password check derived, for [`Account::finish_password_check`]. The key is wiped
/// when this is dropped.
pub struct DerivedPasswordCheck {
    generation: u64,
    /// The account the key was derived for: the proof is recorded for it and no other.
    binding: [u8; 32],
    user_key: Result<SymmetricKey, AccountError>,
}

impl fmt::Debug for UnlockTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockTicket").finish_non_exhaustive()
    }
}

impl fmt::Debug for DerivedUnlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedUnlock").finish_non_exhaustive()
    }
}

impl fmt::Debug for PasswordCheckTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordCheckTicket").finish_non_exhaustive()
    }
}

impl fmt::Debug for DerivedPasswordCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedPasswordCheck").finish_non_exhaustive()
    }
}

impl UnlockTicket {
    /// Derives the master key from `password` and opens the cached user key with it. Runs
    /// without the account and costs one KDF run.
    #[must_use]
    pub fn derive(self, password: &str) -> DerivedUnlock {
        let Self { generation, cached } = self;
        let user_key = user_key_from(&cached.index, password);
        DerivedUnlock { generation, cached, user_key }
    }
}

impl PasswordCheckTicket {
    /// Derives the master key from `password` and opens the cached user key with it. Runs
    /// without the account and costs one KDF run.
    #[must_use]
    pub fn derive(self, password: &str) -> DerivedPasswordCheck {
        let Self { generation, index } = self;
        DerivedPasswordCheck {
            generation,
            binding: quick_unlock::account_binding(&index),
            user_key: user_key_from(&index, password),
        }
    }
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: CryptoRng,
{
    /// Unlocks from the cache, without the network. This is [`Account::start_unlock`],
    /// [`UnlockTicket::derive`] and [`Account::finish_unlock`] in a row, holding the
    /// account throughout.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`](crate::crypto::CryptoError::WrongPassword) for a
    /// wrong password; [`AccountError::WrongState`] unless locked; [`AccountError::Cache`]
    /// when the cache became unusable, which also logs the account out with the reason, or
    /// failed to read, which does not.
    pub fn unlock(&mut self, password: &str) -> Result<Report, AccountError> {
        let derived = self.start_unlock()?.derive(password);
        self.finish_unlock(derived)
    }

    /// Starts an unlock of a locked account: reads the cache. Run [`UnlockTicket::derive`]
    /// on the ticket without the account, then [`Account::finish_unlock`].
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless locked; [`AccountError::Cache`] when the cache
    /// became unusable, which also logs the account out with the reason, or failed to read,
    /// which does not.
    pub fn start_unlock(&mut self) -> Result<UnlockTicket, AccountError> {
        let cached = self.load_locked_cache("unlock")?;
        Ok(UnlockTicket { generation: self.generation, cached })
    }

    /// Unlocks with what the password derived, and records that the password was proved.
    ///
    /// # Errors
    /// [`AccountError::PasswordSuperseded`] when the account changed since the start, with
    /// nothing applied; otherwise what the derivation or the account keys said, as
    /// [`Account::unlock`].
    pub fn finish_unlock(&mut self, derived: DerivedUnlock) -> Result<Report, AccountError> {
        let DerivedUnlock { generation, cached, user_key } = derived;
        self.require_unchanged(generation)?;
        let user_key = user_key?;
        // The password just opened the account: when quick unlock is on, that is the date
        // its age limit counts from (see `quick_unlock`).
        let proof_key = user_key.duplicate();
        let binding = quick_unlock::account_binding(&cached.index);
        let report = self.unlock_with_user_key(user_key, cached)?;
        self.record_password_proof(&proof_key, &binding);
        Ok(report)
    }

    /// Checks `password` against the account and changes nothing: the proof that the user
    /// is present when a key asks for the master password while the vault is unlocked.
    ///
    /// It derives the master key and opens the wrapped user key as an unlock does, so it
    /// costs one KDF run. This is [`Account::start_password_check`],
    /// [`PasswordCheckTicket::derive`] and [`Account::finish_password_check`] in a row.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`](crate::crypto::CryptoError::WrongPassword) for a
    /// wrong password; [`AccountError::WrongState`] when logged out.
    pub fn check_password(&self, password: &str) -> Result<(), AccountError> {
        let derived = self.start_password_check()?.derive(password);
        self.finish_password_check(derived)
    }

    /// Starts a password check: takes the cached account. Run
    /// [`PasswordCheckTicket::derive`] on the ticket without the account, then
    /// [`Account::finish_password_check`].
    ///
    /// # Errors
    /// [`AccountError::WrongState`] when logged out.
    pub fn start_password_check(&self) -> Result<PasswordCheckTicket, AccountError> {
        let index = self
            .cached_index()
            .ok_or_else(|| self.wrong_state("check password", "locked or unlocked"))?;
        Ok(PasswordCheckTicket { generation: self.generation, index: index.clone() })
    }

    /// Judges what the password derived, and records that the password was proved.
    ///
    /// # Errors
    /// [`AccountError::PasswordSuperseded`] when the account changed since the start, so
    /// that the password of an earlier account proves nothing about this one;
    /// [`CryptoError::WrongPassword`](crate::crypto::CryptoError::WrongPassword) for a
    /// wrong password.
    pub fn finish_password_check(&self, derived: DerivedPasswordCheck) -> Result<(), AccountError> {
        let DerivedPasswordCheck { generation, binding, user_key } = derived;
        self.require_unchanged(generation)?;
        // The password was proved, as by an unlock: the age limit of quick unlock may count
        // from here.
        self.refresh_password_proof(&user_key?, &binding);
        Ok(())
    }

    /// Refuses a derivation whose start saw another account than this one.
    fn require_unchanged(&self, generation: u64) -> Result<(), AccountError> {
        if self.generation == generation {
            return Ok(());
        }
        Err(AccountError::PasswordSuperseded {
            received: format!("the account {}, changed since", self.state.name()),
        })
    }
}
