// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the configuration the user approved names the vault's source, and what is refused
//! or recorded while it does not. The command that approves one is in
//! [`approve_source`](super::approve_source).

use std::sync::{MutexGuard, PoisonError};

use chaveiro_prompt_proto as proto;

use super::VaultService;

/// What [`VaultService::on_network_refusal`] is told: what was refused, and the source.
pub(crate) type RefusalAuditor = Box<dyn Fn(NetworkUse, &str) + Send + Sync>;

/// What a vault sends its server, as [`VaultService::network_refusal`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkUse {
    /// A sync, with its token refresh.
    Sync,
    /// A write of an item, and the sync after it.
    Write,
}

/// What [`VaultService::unapproved_source`] reads.
#[derive(Debug, Default)]
pub(super) struct SourceApproval {
    /// What the dialogs show while the source is not approved.
    notice: Option<proto::UnapprovedVaultSource>,
    /// The audit log has the first unlock of the unapproved source.
    unlock_recorded: bool,
    /// The vault was seen locked while its source was unapproved, so an unlock since then
    /// went through the warning. A source that becomes unapproved while the vault is open,
    /// as when a baseline fails its MAC, was unlocked without one: that is no first unlock.
    seen_locked: bool,
    /// The unlock of this vault checks the baseline read at start, which names its source,
    /// so the dialog of a local unlock does not warn (see
    /// [`VaultService::unapproved_source_for_unlock`]).
    unlock_checks_the_floor: bool,
    /// A sync or a write was refused for the unapproved source, and none was tried since:
    /// one is due once the source is approved.
    network_refused: bool,
    /// The audit log has the first refusal of the run.
    network_refusal_recorded: bool,
}

impl VaultService {
    /// The vault's source, while the configuration the user last approved does not name
    /// it: every dialog that takes its master password, a key or a new password says so.
    #[must_use]
    pub fn unapproved_source(&self) -> Option<proto::UnapprovedVaultSource> {
        self.source_approval().notice.clone()
    }

    /// As [`VaultService::unapproved_source`], for a dialog whose password unlocks the
    /// vault from what the device holds and goes nowhere else. `None` while that unlock
    /// checks the baseline read at start that names this source: a forged one is caught
    /// before any secret leaves the device. A login, a database written or created, never
    /// take this: their secret leaves first.
    #[must_use]
    pub fn unapproved_source_for_unlock(&self) -> Option<proto::UnapprovedVaultSource> {
        let approval = self.source_approval();
        approval.notice.clone().filter(|_| !approval.unlock_checks_the_floor)
    }

    fn source_approval(&self) -> MutexGuard<'_, SourceApproval> {
        self.source_approval.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets what [`VaultService::unapproved_source`] says: the daemon follows the baseline
    /// of the configuration. `None` once the user approved the source.
    pub(crate) fn set_unapproved_source(
        &self,
        notice: Option<proto::UnapprovedVaultSource>,
        unlock_checks_the_floor: bool,
    ) {
        // Read first: the state takes the account's lock, which comes before this one.
        let locked = !self.state().is_unlocked();
        let mut approval = self.source_approval();
        if notice.is_none() {
            // A source that becomes unapproved again is another first unlock.
            approval.unlock_recorded = false;
            approval.seen_locked = false;
        } else if locked {
            approval.seen_locked = true;
        }
        approval.notice = notice;
        approval.unlock_checks_the_floor = unlock_checks_the_floor;
    }

    /// Why nothing may go to the server now: the source is not approved. Unchecked, the
    /// cache index that names the server is a file any program running as the user can
    /// edit, and the session it holds would go wherever the file points: so no sync, no
    /// token refresh and no write until the baseline is verified or the user approves the
    /// source in a dialog. `None` when the source is approved.
    pub(super) fn network_refusal(&self, refused: NetworkUse) -> Option<String> {
        // Only a source that talks to a server has a session to keep: a KeePass database
        // is read and written on the device.
        if !self.capabilities.login {
            return None;
        }
        let (refusal, first) = {
            let mut approval = self.source_approval();
            let source = approval.notice.as_ref()?.source.clone();
            approval.network_refused = true;
            let first = !approval.network_refusal_recorded;
            approval.network_refusal_recorded = true;
            (source, first)
        };
        if first
            && let Some(audit) =
                &*self.refusal_auditor.lock().unwrap_or_else(PoisonError::into_inner)
        {
            audit(refused, &refusal);
        }
        Some(format!(
            "(vault server): expected a source the configuration you approved names before \
             the session goes to it | received: {refusal}, not approved yet; nothing was sent \
             until an unlock verifies the configuration baseline or you approve the source in \
             the agent's dialog; a terminal cannot approve it"
        ))
    }

    /// Whether a sync or a write would be refused now, for an unapproved source.
    pub(crate) fn refuses_network(&self) -> bool {
        self.capabilities.login && self.source_approval().notice.is_some()
    }

    /// Sets what is told of the first sync or write refused in a run.
    pub(crate) fn on_network_refusal(&self, audit: RefusalAuditor) {
        *self.refusal_auditor.lock().unwrap_or_else(PoisonError::into_inner) = Some(audit);
    }

    /// True when a sync was refused for the unapproved source and the source is approved
    /// now: the sync it held back is due. Clears the note.
    pub(crate) fn take_held_back_sync(&self) -> bool {
        let mut approval = self.source_approval();
        let due = approval.network_refused && approval.notice.is_none();
        if due {
            approval.network_refused = false;
        }
        due
    }

    /// The unapproved source of an unlocked vault, the first time it is asked for since
    /// the source became unapproved: the audit log records that unlock once. `None` for an
    /// approved source, a locked vault, and every later time.
    pub(crate) fn first_unapproved_unlock(&self) -> Option<proto::UnapprovedVaultSource> {
        if !self.state().is_unlocked() {
            return None;
        }
        let mut approval = self.source_approval();
        // An unlock whose dialog did not warn is no unlock past the warning.
        if approval.unlock_recorded || !approval.seen_locked || approval.unlock_checks_the_floor {
            return None;
        }
        let notice = approval.notice.clone()?;
        approval.unlock_recorded = true;
        Some(notice)
    }
}

#[cfg(test)]
mod tests;
