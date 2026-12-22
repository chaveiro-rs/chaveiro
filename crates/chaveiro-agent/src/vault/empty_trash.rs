// SPDX-License-Identifier: GPL-3.0-or-later

//! Emptying the recycle bin of a KeePass database over the control channel:
//! `vault-trash-empty`.
//!
//! It deletes every item and folder in the bin for good, so it is the write that asks the
//! most plainly: the dialog counts what goes, starts on the answer that keeps it, and says
//! that nothing restores it. The file records a deleted object for each, as KeePassXC does,
//! so that another program syncing the file does not bring them back; the editor makes the
//! change, and the save refuses when another program changed what the bin holds since the
//! file was read (the rule of the module `keepass::write`).
//!
//! What can be refused without the user is refused before the dialog: a vault that is not a
//! KeePass database, that is not unlocked, or whose bin is empty. Every request that gets
//! past those is one audit record naming the database. Never a value: the bin's items are
//! counted, not named.
//!
//! An account on a server keeps no way to delete for good from here: its client has no
//! permanent delete, so the request says so rather than empty the trash another way.

use std::collections::BTreeSet;

use chaveiro_core::audit::{AuditEvent, AuditOutcome, AuditSink};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultKind, VaultTrashEmptied};

use super::commands::open_vault;
use super::items::Refusal;
use super::write::{
    SeenDeletion, Target, approve_about, check_unlocked, write_event, write_failure,
};
use super::{CheckedWriteError, Deletion, PlannedWrite};
use crate::control::{Caller, count};
use crate::daemon::{DaemonState, OpenVault};

/// The command's words, for the messages that say what was asked.
const OPERATION: &str = "vault trash empty";

/// Answers `vault-trash-empty`.
pub(crate) fn empty(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultTrashEmptied, ControlError> {
    let vault = open_vault(state, caller)?;
    let target = Target { name: vault.source.clone(), id: None, purpose: "empty trash".to_owned() };
    let refuse = |refusal: Refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            ..write_event(caller, AuditOutcome::Refused, &target)
        });
        refusal.error.with_reason(refusal.reason)
    };
    check_keepass(vault).map_err(refuse)?;
    check_unlocked(vault).map_err(refuse)?;
    let shown = bin_contents(vault).map_err(refuse)?;
    let (items, folders) = (shown.items.len(), shown.folders.len());
    // Ids stay when another program changes what an item holds: the content is compared too.
    let seen = SeenDeletion::take(vault, OPERATION, Deletion::RecycleBin).map_err(refuse)?;

    let action = prompt::Action::EmptyTrash { items: count(items), folders: count(folders) };
    let approval = approve_about(
        state,
        vault,
        caller,
        OPERATION,
        action,
        crate::vault::database_subject(&vault.source),
        &target,
    )?;

    // What goes is what the dialog counted, as it was then: another client's write or a
    // reload of the file while the user read it must not add to it or change it.
    let unchanged = || {
        let now = match bin_contents(vault) {
            Ok(now) => now,
            // Emptied by another client meanwhile.
            Err(refusal) if refusal.reason == "nothing-to-empty" => {
                BinContents { items: BTreeSet::new(), folders: BTreeSet::new() }
            }
            Err(refusal) => return Err(refusal.error.to_string()),
        };
        if now == shown {
            return seen.check_unchanged(vault, OPERATION);
        }
        Err(format!(
            "({OPERATION}): expected the recycle bin as the dialog counted it, {items} item(s) \
             and {folders} folder(s) | received: {} item(s) and {} folder(s) now, or other \
             ones; nothing was deleted, run it again to see what the bin holds",
            now.items.len(),
            now.folders.len()
        ))
    };
    let written = match vault.service.write_if_unchanged(&PlannedWrite::EmptyTrash, &unchanged) {
        Ok(written) => written,
        Err(CheckedWriteError::Changed(problem)) => {
            state.audit.record(AuditEvent {
                reason: Some("conflict".to_owned()),
                approval: Some(approval.to_owned()),
                ..write_event(caller, AuditOutcome::Refused, &target)
            });
            return Err(ControlError::new(ErrorCode::Failed, problem).with_reason("conflict"));
        }
        Err(CheckedWriteError::Write(error)) => {
            let keyring_problem = vault.service.keyring_problem();
            let (reason, failure) = write_failure(
                OPERATION,
                &vault.source,
                vault.kind,
                keyring_problem.as_deref(),
                &error,
            );
            state.audit.record(AuditEvent {
                reason: Some(reason.to_owned()),
                approval: Some(approval.to_owned()),
                ..write_event(caller, AuditOutcome::Failed, &target)
            });
            return Err(failure.with_reason(reason));
        }
    };
    // An SSH key item that was in the bin was not served; the list is rebuilt all the same,
    // since the file the write left is what the vault holds now.
    state.rebuild_keys();
    state.audit.record(AuditEvent {
        approval: Some(approval.to_owned()),
        ..write_event(caller, AuditOutcome::Allowed, &target)
    });
    Ok(VaultTrashEmptied {
        items: count(items),
        folders: count(folders),
        sync_problem: written.sync_problem,
    })
}

/// Refuses a vault that is not a KeePass database: an account on a server cannot delete
/// for good from here.
fn check_keepass(vault: &OpenVault) -> Result<(), Refusal> {
    if vault.kind == VaultKind::Keepass {
        return Ok(());
    }
    Err(Refusal::new(
        "not-a-keepass-database",
        format!(
            "({OPERATION}): expected a KeePass database, whose recycle bin is emptied from here \
             | received: vault {:?}, a Bitwarden account; its trash is emptied in the web vault",
            vault.source
        ),
    ))
}

/// What the recycle bin holds: the ids of its items and of its folders, those in its
/// folders included. Compared whole, so a bin that changed while the dialog was open is
/// told from the one the user was asked about even when the counts agree.
#[derive(Debug, PartialEq, Eq)]
struct BinContents {
    items: BTreeSet<String>,
    folders: BTreeSet<String>,
}

/// Reads what the bin holds. Refuses an empty bin: there is nothing to ask about.
fn bin_contents(vault: &OpenVault) -> Result<BinContents, Refusal> {
    let unavailable = |error: &dyn std::fmt::Display| {
        Refusal::new("unavailable", format!("({OPERATION}): {error}"))
    };
    let items = vault
        .service
        .trashed_items()
        .map_err(|error| unavailable(&error))?
        .into_iter()
        .map(|item| item.id)
        .collect::<BTreeSet<_>>();
    let folders = vault
        .service
        .folders()
        .map_err(|error| unavailable(&error))?
        .into_iter()
        .filter(|folder| folder.trashed)
        .map(|folder| folder.id)
        .collect::<BTreeSet<_>>();
    if items.is_empty() && folders.is_empty() {
        return Err(Refusal::new(
            "nothing-to-empty",
            format!("({OPERATION}): expected something in the recycle bin | received: it is empty"),
        ));
    }
    Ok(BinContents { items, folders })
}
