// SPDX-License-Identifier: GPL-3.0-or-later

//! Changing the master password or the key file of a vault that is a database file.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use super::{SentWrite, VaultAccount, VaultChange, VaultService, WriteError, WriteSend};

/// The key change of `account`, or why it has none.
fn key_changing(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultKeyChanging, WriteError> {
    if let Some(reason) = account.write_unavailable() {
        return Err(WriteError::Refused(reason));
    }
    account.key_change_capability().ok_or_else(|| {
        WriteError::Refused(
            "(master key): expected a KeePass database | received: a vault whose key chaveiro \
             does not change"
                .to_owned(),
        )
    })
}

/// The new master key of a [`VaultKeyChanging::start_key_change`]. The password and the key
/// file are each kept, replaced or, for the key file, dropped. `Debug` prints neither
/// password.
#[derive(Clone, Copy)]
pub struct MasterKeyChange<'a> {
    /// The master password as the user typed it to approve the change: it must make the key
    /// the vault is unlocked with.
    pub current_password: &'a str,
    /// The new password; `None` keeps the current one, or no password where there is none.
    pub new_password: Option<&'a str>,
    /// What becomes of the key file.
    pub key_file: KeyFileChange<'a>,
}

impl fmt::Debug for MasterKeyChange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeyChange")
            .field("current_password", &"<redacted>")
            .field("new_password", &self.new_password.map(|_| "<redacted>"))
            .field("key_file", &self.key_file)
            .finish()
    }
}

/// What a [`MasterKeyChange`] does to the key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileChange<'a> {
    /// The database keeps the key file it has, or keeps having none.
    Keep,
    /// The database needs no key file any more.
    Remove,
    /// The database needs this key file from now on. It exists by the time the change
    /// starts.
    Use(&'a Path),
}

/// What a master key change left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChanged {
    /// The key file the database needs now.
    pub key_file: Option<PathBuf>,
    /// The key file is another than the one the configuration named, or none now.
    pub key_file_changed: bool,
    /// The vault is locked now, though the file holds the new key: it was locked or
    /// unlocked again while the file was saved, or another program saved right after.
    /// The next unlock takes the new key.
    pub locked: bool,
    /// Where the copies of the database from before are, which open with the old key.
    pub old_copies: Option<PathBuf>,
}

/// Why a master key change failed, and whether that proves the database file was left
/// as it was. A key file made for the new key can go only when it was: a file that may
/// hold the new key needs it.
#[derive(Debug)]
pub struct KeyChangeError {
    /// What went wrong.
    pub error: WriteError,
    /// The database file is the one the change started from, read again after the
    /// failure: nothing under the new key took its place.
    pub nothing_written: bool,
}

impl KeyChangeError {
    /// A failure before anything was written.
    #[must_use]
    pub fn before_writing(error: WriteError) -> Self {
        Self { error, nothing_written: true }
    }
}

/// What a vault whose master key the user can change adds: a KeePass database.
pub trait VaultKeyChanging {
    /// Checks `change.current_password` against the key the vault is unlocked with, makes
    /// the new key and returns the half that saves the file under it, which derives the key
    /// and so runs without the account. Hand what that returns to
    /// [`VaultKeyChanging::finish_key_change`].
    fn start_key_change(&mut self, change: &MasterKeyChange<'_>) -> Result<WriteSend, WriteError>;

    /// Takes what the save brought back: from now on the account opens the file with the
    /// new key, and quick unlock, which sealed the old one, is off (its envelope and its
    /// system credential deleted).
    ///
    /// # Errors
    /// [`KeyChangeError`], which says whether the file is proved untouched.
    fn finish_key_change(&mut self, sent: SentWrite) -> Result<KeyChanged, KeyChangeError>;
}

impl VaultService {
    /// Changes the master key of the vault's file, as [`VaultKeyChanging`] does: the
    /// account is held only to start and to finish, and the change takes the turn of a
    /// write, so no write saves the file under the old key meanwhile. The vault has to be
    /// unlocked when it starts.
    pub fn change_master_key(
        &self,
        change: &MasterKeyChange<'_>,
    ) -> Result<KeyChanged, KeyChangeError> {
        let changed = self.change_master_key_once(change);
        self.sealer_checked(changed)
    }

    /// [`VaultService::change_master_key`], before a failure is looked into.
    fn change_master_key_once(
        &self,
        change: &MasterKeyChange<'_>,
    ) -> Result<KeyChanged, KeyChangeError> {
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        let send = {
            let mut account = self.account();
            key_changing(account.as_mut()).map_err(KeyChangeError::before_writing)?;
            let state = account.state();
            if !state.is_unlocked() {
                return Err(KeyChangeError::before_writing(WriteError::not_unlocked(
                    "vault write",
                    &state,
                )));
            }
            key_changing(account.as_mut())
                .and_then(|account| account.start_key_change(change))
                .map_err(KeyChangeError::before_writing)?
        };
        let sent = send();
        // Without the read-only check of the start: the file may hold the new key already,
        // and the account must learn it whatever happened to the file since.
        let changed = {
            let mut account = self.account();
            let finishing = account.key_change_capability().ok_or_else(|| KeyChangeError {
                error: WriteError::Unavailable(
                    "(master key): expected the vault that started the change | received: \
                     one that no longer changes its key"
                        .to_owned(),
                ),
                // The file may hold the new key: nothing says otherwise.
                nothing_written: false,
            })?;
            finishing.finish_key_change(sent)?
        };
        self.mark_used();
        // An unlocked vault lists the same keys, but a client shows what quick unlock does
        // now.
        self.announce(if changed.locked { VaultChange::Locked } else { VaultChange::Replaced });
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_master_key_change_prints_no_password() {
        let change = MasterKeyChange {
            current_password: "current secret",
            new_password: Some("new secret"),
            key_file: KeyFileChange::Keep,
        };
        let printed = format!("{change:?}");
        assert!(
            !printed.contains("current secret") && !printed.contains("new secret"),
            "(MasterKeyChange debug): expected the passwords redacted | received: {printed}"
        );
        assert!(printed.contains("Keep"), "(MasterKeyChange debug): expected the key file change");
    }
}
