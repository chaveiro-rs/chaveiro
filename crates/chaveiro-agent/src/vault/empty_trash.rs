// SPDX-License-Identifier: GPL-3.0-or-later

//! Emptying the trash over the control channel: `vault-trash-empty`.
//!
//! In a KeePass database it deletes every item and folder in the recycle bin for good, so it is the write that asks the
//! most plainly: the dialog counts what goes, starts on the answer that keeps it, and says
//! that nothing restores it. The file records a deleted object for each, as KeePassXC does,
//! so that another program syncing the file does not bring them back; the editor makes the
//! change, and the save refuses when another program changed what the bin holds since the
//! file was read (the rule of the module `keepass::write`).
//!
//! An account on a server loses its own trashed items, and keeps those of an
//! organization, which the answer counts. The vault is synced before each request to the
//! server, and nothing is sent for an item that another client has restored meanwhile.
//!
//! What can be refused without the user is refused before the dialog: a vault that is not
//! unlocked, or whose bin holds nothing to delete. Every request that gets past those is one
//! audit record naming the vault. Never a value: the bin's items are counted, not named.

use std::collections::BTreeSet;

use chaveiro_core::audit::WritePurpose;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, VaultTrashEmptied};
use chaveiro_vault::account::MAX_DELETED_AT_ONCE;

use super::commands::open_vault;
use super::items::Refusal;
use super::write::{
    Recheck, SeenDeletion, Target, WriteRecords, approve_about, check_still_trashed,
    check_unlocked, write_approved,
};
use super::{Deletion, PlannedWrite, VaultItem};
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
    let target = Target {
        name: vault.source.clone(),
        id: None,
        purpose: WritePurpose::EmptyTrash.to_string(),
        reprompt: false,
    };
    let records = WriteRecords { state, caller };
    let refuse = |refusal: Refusal| records.refused(&target, refusal);
    check_unlocked(vault).map_err(refuse)?;
    if vault.kind != chaveiro_proto::VaultKind::Keepass {
        return empty_account(state, caller, vault, target);
    }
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
    let written = write_approved(vault, &PlannedWrite::EmptyTrash, Recheck::Unchanged(&unchanged));
    let written = records.settled(vault, OPERATION, &target, approval, written)?;
    // An SSH key item that was in the bin was not served; the list is rebuilt all the same,
    // since the file the write left is what the vault holds now.
    state.rebuild_keys();
    records.allowed(&target, approval);
    Ok(VaultTrashEmptied {
        items: count(items),
        folders: count(folders),
        left: 0,
        sync_problem: written.sync_problem,
    })
}

/// [`empty`] for an account on a server, unlocked.
fn empty_account(
    state: &DaemonState,
    caller: &Caller<'_>,
    vault: &OpenVault,
    mut target: Target,
) -> Result<VaultTrashEmptied, ControlError> {
    let records = WriteRecords { state, caller };
    let trashed = vault.service.trashed_items().map_err(|error| {
        records.refused(&target, Refusal::new("unavailable", format!("({OPERATION}): {error}")))
    })?;
    let (deleted, left): (Vec<VaultItem>, Vec<VaultItem>) = trashed
        .into_iter()
        .partition(|item| item.organization_id.is_none() && item.restore_refusal.is_none());
    if deleted.is_empty() {
        let received = if left.is_empty() {
            "it is empty".to_owned()
        } else {
            format!(
                "{} item(s) that cannot be deleted from here, such as an organization's",
                left.len()
            )
        };
        let refusal = Refusal::new(
            "nothing-to-empty",
            format!(
                "({OPERATION}): expected something in the trash to delete | received: {received}"
            ),
        );
        return Err(records.refused(&target, refusal));
    }
    // As for one item: what asks for the master password again keeps asking.
    target.reprompt = deleted.iter().any(|item| item.reprompt);
    let ids: Vec<String> = deleted.into_iter().map(|item| item.id).collect();
    let action = prompt::Action::EmptyTrash { items: count(ids.len()), folders: 0 };
    let approval = approve_about(
        state,
        vault,
        caller,
        OPERATION,
        action,
        crate::vault::database_subject(&vault.source),
        &target,
    )?;

    let mut done = 0;
    let mut sync_problem = None;
    for chunk in ids.chunks(MAX_DELETED_AT_ONCE) {
        let unchanged = || check_still_trashed(vault, OPERATION, chunk);
        let written = write_approved(
            vault,
            &PlannedWrite::Delete { ids: chunk },
            Recheck::Unchanged(&unchanged),
        );
        let written = records.settled(vault, OPERATION, &target, approval, written).map_err(
            |mut error| {
                if done > 0 {
                    let message = &error.message;
                    error.message = format!(
                        "{message}; {done} of {} item(s) were deleted before that",
                        ids.len()
                    );
                }
                error
            },
        )?;
        done += chunk.len();
        sync_problem = written.sync_problem;
    }
    state.rebuild_keys();
    records.allowed(&target, approval);
    Ok(VaultTrashEmptied { items: count(done), folders: 0, left: count(left.len()), sync_problem })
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
