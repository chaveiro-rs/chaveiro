// SPDX-License-Identifier: GPL-3.0-or-later

//! Bringing the newer copy of a vault from its source.

use std::any::Any;
use std::fmt;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use chaveiro_core::secret::scrub_call_stack;

use super::account::account_handoff;
use super::{NetworkUse, VaultAccount, VaultChange, VaultService, VaultState, VaultWarning};

/// The sync of `account`, or why it has none.
fn syncing(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultSync, SyncError> {
    account.sync_capability().ok_or_else(|| {
        SyncError::Unavailable(
            "(vault sync): expected a vault with a newer copy to bring | received: one that \
             has no other copy"
                .to_owned(),
        )
    })
}

/// Why a sync brought nothing. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// The server ended the session: a login comes first. What is on the device stays
    /// usable.
    LoginRequired(String),
    /// The account was locked or logged out before the sync started, or locked, logged
    /// out or synced by someone else while the server answered. Nothing was applied, and
    /// nothing is wrong.
    Superseded(String),
    /// Anything else, in words that name what was expected and what was found.
    Unavailable(String),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoginRequired(reason) | Self::Superseded(reason) | Self::Unavailable(reason) => {
                f.write_str(reason)
            }
        }
    }
}

impl std::error::Error for SyncError {}

account_handoff! {
    /// What the network half of a sync brought back. Only the account that started the sync
    /// knows what is inside.
    FetchedVault
}

/// The network half of a sync, from [`VaultSync::start_sync`]. It runs without the
/// account, so the account is free while the server answers.
pub type VaultFetch = Box<dyn FnOnce() -> FetchedVault + Send>;

/// What a vault with a newer copy elsewhere adds: when its copy came, and how to bring
/// another.
pub trait VaultSync {
    /// When the offline copy last came from the server, in Unix seconds. `None` when
    /// logged out.
    fn last_sync(&self) -> Option<u64>;

    /// Starts a sync of an unlocked vault and returns its network half. Run that without
    /// the account, then hand what it returns to [`VaultSync::finish_sync`].
    fn start_sync(&mut self) -> Result<VaultFetch, SyncError>;

    /// Checks what the network half of a sync brought back and makes it the vault.
    /// Returns warnings as [`VaultAccount::unlock`] does.
    fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError>;

    /// The look at whether there is a newer copy, for a source where looking costs next
    /// to nothing: a file. The daemon then looks every [`WATCHED_SOURCE_LOOK_INTERVAL`]
    /// and syncs when there is one, and nobody is offered a sync to ask for. `None` is
    /// the default: only a sync can tell, as with a server, so one runs every
    /// `sync_interval` and when someone asks.
    fn newer_copy_watch(&self) -> Option<Arc<dyn NewerCopyWatch>> {
        None
    }
}

/// How often the daemon asks a [`NewerCopyWatch`]. Reading a file's metadata is cheap,
/// and a key added with another program should be served within a breath.
pub const WATCHED_SOURCE_LOOK_INTERVAL: Duration = Duration::from_secs(2);

/// A look at whether a vault's source holds a newer copy than the one in memory. It runs
/// without the account, so a file on a share that stopped answering holds nothing up.
pub trait NewerCopyWatch: Send + Sync {
    /// Whether the source changed since the account last read it, or since this last
    /// said so. One change is reported once: a copy that cannot be read is not read again
    /// every few seconds, only when it changes again.
    fn has_newer_copy(&self) -> bool;
}

impl VaultService {
    pub(super) fn set_sync_problem(&self, problem: Option<String>) {
        *self.sync_problem.lock().unwrap_or_else(PoisonError::into_inner) = problem;
    }

    /// Why the latest sync brought nothing, if it did not.
    #[must_use]
    pub fn sync_problem(&self) -> Option<String> {
        self.sync_problem.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// When the offline copy last came from the server, in Unix seconds.
    #[must_use]
    pub fn last_sync(&self) -> Option<u64> {
        self.account().sync_capability().and_then(|sync| sync.last_sync())
    }

    /// Brings the vault from the server. The account is held only to start and to finish:
    /// signatures go on while the server answers. One sync runs at a time; another waits
    /// for it and then runs.
    pub fn sync(&self) -> Result<(), SyncError> {
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.sync_in_turn()
    }

    /// [`VaultService::sync`], for a caller that holds the sync turn.
    pub(super) fn sync_in_turn(&self) -> Result<(), SyncError> {
        let result = self.sync_once();
        let result = self.sealer_checked(result);
        match &result {
            Ok(()) => {
                // The copy is the server's now, trash included.
                self.trashed().clear();
                self.set_sync_problem(None);
                self.announce(VaultChange::Replaced);
            }
            // Nothing failed: the vault this sync was for is no longer there.
            Err(SyncError::Superseded(_)) => {}
            Err(error) => {
                self.set_sync_problem(Some(error.to_string()));
                self.announce(VaultChange::SyncFailed);
            }
        }
        result
    }

    fn sync_once(&self) -> Result<(), SyncError> {
        if let Some(refusal) = self.network_refusal(NetworkUse::Sync) {
            return Err(SyncError::Unavailable(refusal));
        }
        // Each guard is dropped at the end of its statement or block, so the fetch runs
        // unlocked.
        let fetch = {
            let mut account = self.account();
            // Whoever asked saw the vault unlocked; a lock or logout may have come since.
            // There is then no vault to sync, which is not a sync that failed.
            let state = account.state();
            if !state.is_unlocked() {
                return Err(SyncError::Superseded(not_unlocked_for_sync(&state)));
            }
            syncing(account.as_mut())?.start_sync()?
        };
        // A write, a move or an import syncs first, after it checked a password or read items.
        scrub_call_stack();
        let fetched = fetch();
        let mut account = self.account();
        let reported = syncing(account.as_mut())?.finish_sync(fetched)?;
        // Kept under the account, as `lock` clears the change notice: a lock coming in
        // between would otherwise be undone by this sync's report.
        self.kept_warnings().take(reported);
        drop(account);
        Ok(())
    }
}

/// What a sync says of an account that is not unlocked when it starts. The email stays
/// out: the text goes to the log.
fn not_unlocked_for_sync(state: &VaultState) -> String {
    let received = match state {
        VaultState::LoggedOut { .. } => "logged out",
        VaultState::Locked { .. } => "locked",
        VaultState::Unlocked { .. } => "unlocked",
    };
    format!("(sync): expected the account unlocked | received: {received}")
}

#[cfg(test)]
mod tests;
