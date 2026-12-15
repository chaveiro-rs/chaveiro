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

use chaveiro_core::audit::{AuditEvent, AuditOutcome, AuditSink};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, VaultKind, VaultTrashEmptied};

use super::PlannedWrite;
use super::commands::open_vault;
use super::items::Refusal;
use super::write::{Target, approve_about, check_unlocked, write_event, write_failure};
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
    let (items, folders) = bin_contents(vault).map_err(refuse)?;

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

    let written = match vault.service.write(&PlannedWrite::EmptyTrash) {
        Ok(written) => written,
        Err(error) => {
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

/// How many items and folders the bin holds, those in its folders included. Refuses an
/// empty bin: there is nothing to ask about.
fn bin_contents(vault: &OpenVault) -> Result<(usize, usize), Refusal> {
    let unavailable = |error: &dyn std::fmt::Display| {
        Refusal::new("unavailable", format!("({OPERATION}): {error}"))
    };
    let items = vault.service.trashed_items().map_err(|error| unavailable(&error))?.len();
    let folders = vault
        .service
        .folders()
        .map_err(|error| unavailable(&error))?
        .iter()
        .filter(|folder| folder.trashed)
        .count();
    if items == 0 && folders == 0 {
        return Err(Refusal::new(
            "nothing-to-empty",
            format!("({OPERATION}): expected something in the recycle bin | received: it is empty"),
        ));
    }
    Ok((items, folders))
}
