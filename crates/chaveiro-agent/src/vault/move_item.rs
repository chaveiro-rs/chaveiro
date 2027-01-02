// SPDX-License-Identifier: GPL-3.0-or-later

//! A move of an item to another vault, as a new item there (#211).
//!
//! The daemon does all of it: it reads the item from the source vault, secrets included,
//! writes it into the target vault and reads it back, and only then moves the original to
//! the source's trash. No client holds a secret on the way, and every copy of one the move
//! makes is wiped when dropped: the item types and the private key text zeroize.
//!
//! The order is what keeps an item from being lost: a target write that fails or does not
//! read back as written leaves the original where it was, and a source trash that fails
//! after the target holds the item leaves it in both vaults. Either error says which, and
//! names both vaults and both ids. Nothing is ever deleted from the source before the target
//! is known to hold the item.
//!
//! What can be refused without the user is refused before the dialog: a vault that is not
//! unlocked or not written, the same vault twice, an item the source would not write (an
//! organization's, a sealed blob, an account at security version 2 or more) or of a type
//! the daemon does not write, what a move does not carry (attachments, passkeys, the master
//! password re-prompt, a linked custom field), what the target cannot store as it is (a
//! checkbox field, a favorite or a URI match type in a KeePass database), a folder the
//! target has no place for, and an SSH key item a `[keys.<name>]` entry names.
//!
//! What a move leaves behind on purpose, and the dialog names: an item's history and a
//! KeePass entry's tags, which stay with the original in the trash, and the folder of an SSH
//! key item, since a new SSH key item goes in no folder.
//!
//! One dialog asks for the whole move, as strictly as the stricter of the two vaults'
//! `cli_gate` wants a write asked, and marks a target that asks less than the source. The
//! audit log gets one `write` record about the source item whose purpose starts with `move
//! to` and names the target vault, the new id and the parts moved by name; never a value.
//!
//! # Merging into an item (#328)
//!
//! A move may name an item of the target to merge into instead of making a new one. The
//! picks decide each field the two items hold differently (see [`merge`]); the dialog names
//! the target item and the fields that change, never a value. The order differs from a new
//! item's in one place: the target item is *edited*, so it is written with
//! `VaultService::write_if_unchanged`, which reads both items again under the target's
//! sync turn and refuses with the reason `conflict` when either is not as the dialog
//! showed it. The password the target gives up goes to its history, and so does the source's
//! when the target's stays. As for a new item, the original is trashed only once the target
//! reads back as merged, and a failure after the target was written leaves it in place.

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink, WritePurpose};
use chaveiro_core::config::{Config, KeySource as ConfiguredSource};
use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::Gate;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultMergePick, VaultMergePreview, VaultMoved};
use chaveiro_ssh::agent::{Judgement, QuestionOutcome};
use chaveiro_vault::model::{
    CustomField, CustomValue, FieldKind, IdentityItem, ItemType, NoteItem, SecretField, SshKeyItem,
};
use std::sync::PoisonError;

use zeroize::Zeroizing;

use super::commands::{audit_outcome_of, judge_master_password, not_answered, vault_event};
use super::items::{Refusal, find_item, may_be_named, shown_name};
use super::transfer::ItemContent;
use super::write::{
    WRITTEN_TYPES, check_unlocked, expiry, folder_reason, identity_words, number_change_of,
    person_name, refusal_of, write_failure, write_question,
};
use super::{
    CheckedTrashError, CheckedWriteError, ClosedVault, EditableItem, OldValuesKept, PlannedWrite,
    VaultItem, VaultSshKey, VaultWrite, WriteError, Written, selects,
};
use crate::control::{Caller, count};
use crate::daemon::{DaemonState, OpenVault};

mod merge;

/// The command line's name for a move, which its error messages start with.
const OPERATION: &str = "vault move";

/// A move worked out before anything is written: what goes into the target, and what the
/// dialog and the audit log say of it.
struct Prepared {
    /// What the source holds, which a merge reads from and a new item is made of.
    content: ItemContent,
    /// What the dialog shows of the change: values only where they are not secret.
    changes: Vec<prompt::LoginChange>,
    /// What stays with the original.
    left_behind: Vec<prompt::LeftBehind>,
    /// The parts moved, by name, for the audit log.
    parts: Vec<String>,
    /// When the source last changed the item, as it dates it, for the check before the
    /// trash.
    revision: Option<String>,
    /// The merge, when the move goes into an item of the target.
    merge: Option<Merge>,
}

/// A merge worked out before anything is written. Wiped when dropped, as the items are.
#[derive(Debug, PartialEq, Eq)]
struct Merge {
    /// The item of the target, as it was read: what the write checks it still is.
    before: EditableItem,
    /// What it holds once the merge is applied.
    merged: EditableItem,
    /// A password of the source the target does not keep, for its history.
    earlier_password: Option<Zeroizing<String>>,
    /// When the target last changed the item, as it dates it.
    revision: Option<String>,
}

impl Merge {
    /// The write that makes item `id` of the target hold the merged item.
    fn write<'a>(&'a self, id: &'a str) -> VaultWrite<'a> {
        match (&self.merged, &self.earlier_password) {
            (EditableItem::Login(item), Some(earlier)) => {
                VaultWrite::UpdateLoginWithEarlierPassword { id, item, earlier_password: earlier }
            }
            (merged, _) => merged.update(id),
        }
    }
}

/// The two vaults of a move and the item, once found.
struct Route<'a> {
    source: &'a OpenVault,
    target: &'a OpenVault,
    /// The item as the source lists it.
    found: VaultItem,
    /// The item of the target a merge goes into, as the target lists it.
    into: Option<VaultItem>,
}

/// Answers `vault-move`: moves `item` of the vault `caller` names to the vault `to`, as a
/// new item or, with `into`, merged into that item of `to` as `picks` decide.
pub(crate) fn move_item(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    to: &str,
    into: Option<&str>,
    picks: &[VaultMergePick],
) -> Result<VaultMoved, ControlError> {
    let source = state.vault_for(caller.vault)?;
    let record =
        |outcome: AuditOutcome, subject: &str, id: Option<&str>, purpose: String| AuditEvent {
            subject_id: id.map(str::to_owned),
            purpose: Some(purpose),
            ..vault_event(AuditAction::Write, outcome, subject, caller)
        };
    let moving = |route: &str| WritePurpose::Move(route).to_string();
    let to_words = match into {
        Some(into) => moving(&format!("{to:?} into {into:?}")),
        None => moving(&format!("{to:?}")),
    };
    let refuse = |subject: &str, id: Option<&str>, refusal: Refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            ..record(AuditOutcome::Refused, subject, id, to_words.clone())
        });
        refusal.into_error()
    };
    if into.is_none() && !picks.is_empty() {
        let refusal = Refusal::new(
            "invalid-pick",
            format!(
                "({OPERATION} {item:?}): expected picks only for a merge into an item | \
                 received: {} pick(s) and no item to merge into",
                picks.len()
            ),
        );
        return Err(refuse(item, None, refusal));
    }
    let target = state.vault_for(Some(to)).map_err(|error| {
        refuse(item, None, Refusal { reason: "no-vault", error: error.clone() })
    })?;
    if target.name == source.name {
        let refusal = Refusal::new(
            "same-vault",
            format!(
                "({OPERATION} {item:?}): expected another vault than the one the item is in | \
                 received: {to:?} for both"
            ),
        );
        return Err(refuse(item, None, refusal));
    }
    for vault in [source, target] {
        check_unlocked(vault).map_err(|refusal| refuse(item, None, refusal))?;
    }
    let route = find(source, target, item, into).map_err(|refusal| refuse(item, None, refusal))?;
    let name = shown_name(&route.found).to_owned();
    let id = route.found.id.clone();
    // One move of an item at a time: a second would copy it twice, and two merges into each
    // other's item would trash both originals.
    let mut items = vec![(source.name.clone(), id.clone())];
    items.extend(route.into.as_ref().map(|into| (target.name.clone(), into.id.clone())));
    let _moving =
        MoveInProgress::start(state, items).map_err(|refusal| refuse(&name, Some(&id), refusal))?;
    let config = state.config_in_effect();
    check_no_entry_names(&config, &route).map_err(|refusal| refuse(&name, Some(&id), refusal))?;
    let deletes_for_good = source.service.trash_deletes_for_good();
    let action = prepare(&route, picks)
        .map(|prepared| action_of(state, &route, &prepared, deletes_for_good))
        .map_err(|refusal| refuse(&name, Some(&id), refusal))?;
    // The id of the item the merge goes into, which names it in the audit log from here on.
    let into_id = route.into.as_ref().map(|into| into.id.clone());

    // The dialog. Nothing of the item's secrets is held while it is open: `prepare` is
    // done again once the user approved, and what it read now is wiped already.
    let approval = approve(state, caller, &route, action.clone()).map_err(|(outcome, error)| {
        if let Some(outcome) = outcome {
            state.audit.record(AuditEvent {
                reason: outcome.audit_reason().map(str::to_owned),
                ..record(audit_outcome_of(&outcome), &name, Some(&id), to_words.clone())
            });
        }
        error
    })?;

    // Read again: the item, the vaults or the configuration may have changed while the
    // dialog was open. A move that no longer is the one the user approved is refused.
    let refuse_approved = |refusal: Refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            approval: Some(approval.to_owned()),
            ..record(AuditOutcome::Refused, &name, Some(&id), to_words.clone())
        });
        refusal.into_error()
    };
    for vault in [source, target] {
        check_unlocked(vault).map_err(&refuse_approved)?;
    }
    let route = find(source, target, &id, into_id.as_deref()).map_err(&refuse_approved)?;
    check_no_entry_names(&state.config_in_effect(), &route).map_err(&refuse_approved)?;
    let prepared = prepare(&route, picks).map_err(&refuse_approved)?;
    let deletes_for_good_now = source.service.trash_deletes_for_good();
    if action_of(state, &route, &prepared, deletes_for_good_now) != action {
        return Err(refuse_approved(Refusal::new(
            "changed-while-asked",
            format!(
                "({OPERATION} {name:?}): expected the item and both vaults as the dialog showed \
                 them | received: something changed while it was open; nothing was written, \
                 run the command again"
            ),
        )));
    }
    let parts = prepared.parts.join(", ");
    let merging = prepared.merge.is_some();
    let moved_words = |to_id: &str| match &into_id {
        Some(into_id) => moving(&format!("{to:?} into {into_id}: {parts}")),
        None => moving(&format!("{to:?} as {to_id}: {parts}")),
    };
    // Once the writes start, each record goes in the logs of both vaults: either one's
    // log shows the move, whichever the user reads.
    let file = |event: AuditEvent| {
        state.audit.record(event.clone());
        state.audit.record(AuditEvent { vault: target.audit_name(), ..event });
    };

    // 1. The new item, in the target. The record before it says a move began, so an agent
    // that stops half way leaves a trace of the copy it may have made.
    file(AuditEvent {
        approval: Some(approval.to_owned()),
        ..record(AuditOutcome::Allowed, &name, Some(&id), format!("{to_words}: started"))
    });
    let failed = |reason: &str, purpose: String, error: ControlError| {
        file(AuditEvent {
            reason: Some(reason.to_owned()),
            approval: Some(approval.to_owned()),
            ..record(AuditOutcome::Failed, &name, Some(&id), purpose)
        });
        error.with_reason(reason)
    };
    let attempt = match &prepared.merge {
        Some(merge) => write_merge(&MergeWrite {
            state,
            source,
            target,
            id: &id,
            into_id: into_id.as_deref().unwrap_or_default(),
            merge,
            prepared: &prepared,
            action: &action,
            picks,
        }),
        None => target
            .service
            .write(&prepared.content.planned())
            .map_err(|error| (target, CheckedWriteError::Write(error))),
    };
    let written = match attempt {
        Ok(written) => written,
        // The target item is not what the dialog showed: nothing was written.
        Err((_, CheckedWriteError::Changed(problem))) => {
            file(AuditEvent {
                reason: Some("conflict".to_owned()),
                approval: Some(approval.to_owned()),
                ..record(AuditOutcome::Refused, &name, Some(&id), to_words.clone())
            });
            return Err(ControlError::new(
                ErrorCode::Failed,
                format!(
                    "({OPERATION} {name:?}): expected both items as the dialog showed them | \
                     received: {problem}; nothing was written and the item stays in vault {:?}, \
                     run the command again",
                    source.name
                ),
            )
            .with_reason("conflict"));
        }
        Err((vault, CheckedWriteError::Write(error))) => {
            let keyring_problem = vault.service.keyring_problem();
            let (reason, failure) = write_failure(
                OPERATION,
                &vault.source,
                vault.kind,
                keyring_problem.as_deref(),
                &error,
                &|command| vault.command(command),
            );
            // A write that got no answer may have been taken: the target may hold it.
            let unanswered =
                matches!(error, WriteError::Unavailable(_) | WriteError::OutcomeUnknown(_));
            let reason = if unanswered { "target-unanswered" } else { reason };
            let may_hold = if merging {
                format!(
                    "vault {to:?} may hold the merge in its item {} even so",
                    into_id.as_deref().unwrap_or_default()
                )
            } else {
                format!("vault {to:?} may hold a copy named {name:?} even so")
            };
            let failure = if unanswered {
                ControlError::new(
                    failure.code,
                    format!(
                        "{}; the original stays in vault {:?}, but {may_hold}: look there \
                         before you move it again",
                        failure.message, source.name
                    ),
                )
            } else {
                ControlError::new(
                    failure.code,
                    format!(
                        "{}; the item stays in vault {:?} only, as it was{}",
                        failure.message,
                        source.name,
                        if merging { ", and the item it merges into is unchanged" } else { "" }
                    ),
                )
            };
            return Err(failed(reason, to_words.clone(), failure));
        }
    };
    let to_id = written.item_id.clone();

    // 2. Read back. Until the target holds what was written, the original stays.
    let read = match &prepared.merge {
        Some(merge) => read_back_item(target, &to_id, &merge.merged),
        None => read_back(target, &to_id, &prepared.content),
    };
    if let Err(problem) = read {
        let (what, written_as) =
            if merging { ("item", "the merge") } else { ("new item", "written") };
        let message = format!(
            "({OPERATION} {name:?}): expected the {what} in vault {to:?} to read back as \
             {written_as} | received: {problem}; the original stays in vault {from:?} (item \
             {id}), and what was written is item {to_id} in {to:?}: look at it there{}",
            if merging { "" } else { " and remove it if it is wrong" },
            from = source.name,
        );
        return Err(failed(
            "read-back-mismatch",
            moved_words(&to_id),
            ControlError::new(ErrorCode::Failed, message),
        ));
    }
    // 3. The original, read once more and trashed only as it was copied: a change made
    // elsewhere since it was read would be lost with it. The source syncs first, and no
    // write of this daemon to it comes between the check and the trash.
    let unchanged = || {
        let changed = |problem: String| CheckedTrashError::Changed(problem);
        let listed = source
            .service
            .items()
            .map_err(|error| changed(format!("the vault did not list its items: {error}")))?;
        if !listed.iter().any(|item| item.id == id) {
            return Err(CheckedTrashError::Gone(
                "it is no longer in the vault: another move or a trash removed it".to_owned(),
            ));
        }
        // A merge is read as the source alone: the target holds the merged values by now.
        let again = find(source, target, &id, None)
            .and_then(|route| reread_source(&route, merging))
            .map_err(|refusal| changed(refusal.error.message))?;
        if again.content != prepared.content {
            return Err(changed("its content differs from what was copied".to_owned()));
        }
        // An SSH key item's key is no part of its content: the original goes to the trash
        // only while it still holds the key the target keeps.
        if merging && let ItemContent::Item(read) = &again.content {
            check_same_ssh_key(source, &id, target, &to_id, read, "the original's key")
                .map_err(|refusal| changed(refusal.error.message))?;
        }
        if again.revision != prepared.revision {
            return Err(changed(format!(
                "its revision is {:?}, not {:?} as copied",
                again.revision, prepared.revision
            )));
        }
        // What the dialog promised of the original: where it goes, and what stays with it.
        let deletes_for_good_at_trash = source.service.trash_deletes_for_good();
        if deletes_for_good_at_trash != deletes_for_good_now {
            return Err(changed(
                if deletes_for_good_at_trash {
                    "the vault deletes what it trashes for good now (its recycle bin was \
                     turned off), where the dialog said the original goes to its trash"
                } else {
                    "the vault has a trash now, where the dialog said the original is deleted \
                     for good"
                }
                .to_owned(),
            ));
        }
        // What a merge leaves out is told by the values compared above, not by the vault.
        let promised = prepared.left_behind.iter().filter(|part| {
            !matches!(
                part,
                prompt::LeftBehind::LeftOut { .. } | prompt::LeftBehind::Replaced { .. }
            )
        });
        if !again.left_behind.iter().eq(promised) {
            return Err(changed(
                "what stays with the original changed since the dialog".to_owned(),
            ));
        }
        Ok(())
    };
    let trashed = source.service.trash_if_unchanged(&id, &unchanged);
    // The secrets are written and checked: wiped now.
    drop(prepared);
    state.rebuild_keys();
    // Where the item is once the target holds it, for the errors of the trash.
    let in_both = |from: &str| {
        if merging {
            format!(
                "the item is in both vaults now, as item {id} in {from:?} and merged into item \
                 {to_id} in {to:?}"
            )
        } else {
            format!(
                "the item is in both vaults now, as item {id} in {from:?} and item {to_id} in \
                 {to:?}"
            )
        }
    };
    let trashed = match trashed {
        Ok(trashed) => trashed,
        Err(CheckedTrashError::Changed(problem)) => {
            let message = format!(
                "({OPERATION} {name:?}): expected the original in vault {from:?} as it was \
                 copied | received: {problem}; it stays there, so {}; keep the one you want and \
                 remove the other",
                in_both(&source.name),
                from = source.name,
            );
            return Err(failed(
                "source-changed",
                moved_words(&to_id),
                ControlError::new(ErrorCode::Failed, message),
            ));
        }
        Err(CheckedTrashError::Gone(problem)) => {
            let message = format!(
                "({OPERATION} {name:?}): expected the original in vault {from:?} to trash it | \
                 received: {problem}; the item is in vault {to:?} now, as item {to_id}, and no \
                 longer in {from:?}",
                from = source.name,
            );
            return Err(failed(
                "source-gone",
                moved_words(&to_id),
                ControlError::new(ErrorCode::Failed, message),
            ));
        }
        // No answer, and no sync to look: the trash may have taken it.
        Err(CheckedTrashError::Write(error @ WriteError::OutcomeUnknown(_))) => {
            let message = format!(
                "({OPERATION} {name:?}): expected the original moved to the trash of vault \
                 {from:?} once vault {to:?} held the item | received: {error}; the item is in \
                 vault {to:?} as item {to_id}, and may or may not still be in vault {from:?} \
                 as item {id}: run `chaveiro vault sync --vault {from}` and look there",
                from = source.name,
            );
            return Err(failed(
                "source-not-removed",
                moved_words(&to_id),
                ControlError::new(ErrorCode::Failed, message),
            ));
        }
        // The vault closed before the original was checked again, so it may hold an edit that
        // the copy does not.
        Err(CheckedTrashError::Write(
            error @ (WriteError::NotUnlocked(..) | WriteError::LoginRequired(_)),
        )) => {
            let open = match error {
                WriteError::NotUnlocked(ClosedVault::Locked, _) => "unlock",
                _ => "login",
            };
            let message = format!(
                "({OPERATION} {name:?}): expected the original moved to the trash of vault \
                 {from:?} once vault {to:?} held the item | received: {error}; {}; open \
                 {from:?} with {}, compare the two and remove one",
                in_both(&source.name),
                source.command(open),
                from = source.name,
            );
            return Err(failed(
                "source-not-removed",
                moved_words(&to_id),
                ControlError::new(ErrorCode::Failed, message),
            ));
        }
        Err(CheckedTrashError::Write(error)) => {
            let message = format!(
                "({OPERATION} {name:?}): expected the original moved to the trash of vault \
                 {from:?} once vault {to:?} held the item | received: {error}; {}; remove the \
                 one in {from:?} with `chaveiro vault rm --vault {from} {id}`",
                in_both(&source.name),
                from = source.name,
            );
            return Err(failed(
                "source-not-removed",
                moved_words(&to_id),
                ControlError::new(ErrorCode::Failed, message),
            ));
        }
    };
    file(AuditEvent {
        approval: Some(approval.to_owned()),
        ..record(AuditOutcome::Allowed, &name, Some(&id), moved_words(&to_id))
    });
    Ok(VaultMoved {
        item: name,
        from: source.name.clone(),
        from_id: id,
        to: target.name.clone(),
        to_id,
        deleted_for_good: deletes_for_good_now,
        sync_problem_vaults: vaults_to_sync([(&target.name, &written), (&source.name, &trashed)]),
        sync_problem: written.sync_problem.or(trashed.sync_problem),
        merged: merging,
    })
}

/// The vaults of `writes` whose sync after the write did not go through.
fn vaults_to_sync(writes: [(&str, &Written); 2]) -> Vec<String> {
    writes
        .into_iter()
        .filter(|(_, write)| write.sync_problem.is_some())
        .map(|(vault, _)| vault.to_owned())
        .collect()
}

/// What [`write_merge`] needs: the move so far.
struct MergeWrite<'a> {
    state: &'a DaemonState,
    source: &'a OpenVault,
    target: &'a OpenVault,
    /// The id of the item that moves.
    id: &'a str,
    /// The id of the item of the target it merges into.
    into_id: &'a str,
    merge: &'a Merge,
    /// The move as approved.
    prepared: &'a Prepared,
    action: &'a prompt::Action,
    picks: &'a [VaultMergePick],
}

/// Writes the merge into the target item, once both items are found as the dialog showed
/// them. The source is synced first, outside the target's sync turn, so that the check
/// inside it reads the source as the server holds it; the check then reads both items again.
///
/// An error comes with the vault it is about: the source when that one did not sync or was
/// closed before the check was over, the target otherwise.
fn write_merge<'a>(write: &MergeWrite<'a>) -> Result<Written, (&'a OpenVault, CheckedWriteError)> {
    let MergeWrite { state, source, target, id, into_id, merge, prepared, action, picks } = write;
    let (source, target) = (*source, *target);
    let times_closed = source.service.times_closed();
    source.service.sync().map_err(|error| {
        let failure = match source.service.closed_since(times_closed, Some(&error)) {
            Some(closed) => CheckedWriteError::Write(closed),
            None => CheckedWriteError::Changed(format!(
                "vault {:?} did not sync before the check: {error}",
                source.name
            )),
        };
        (source, failure)
    })?;
    let unchanged = || -> Result<(), String> {
        for vault in [source, target] {
            check_unlocked(vault).map_err(|refusal| refusal.error.message)?;
        }
        let route =
            find(source, target, id, Some(into_id)).map_err(|refusal| refusal.error.message)?;
        check_no_entry_names(&state.config_in_effect(), &route)
            .map_err(|refusal| refusal.error.message)?;
        let again = prepare(&route, picks).map_err(|refusal| refusal.error.message)?;
        if again.content != prepared.content || again.revision != prepared.revision {
            return Err("the item that moves changed since the dialog".to_owned());
        }
        if again.merge != prepared.merge {
            return Err("the item it merges into changed since the dialog".to_owned());
        }
        if &action_of(state, &route, &again, source.service.trash_deletes_for_good()) != *action {
            return Err("what the dialog described changed".to_owned());
        }
        Ok(())
    };
    // The target item as the merge was worked out from: a write that finds another one
    // writes nothing.
    let change = |current: EditableItem| {
        if current == merge.before {
            Ok(merge.merged.clone())
        } else {
            Err(WriteError::Refused(format!(
                "(vault item {into_id}): expected the item as the merge read it | received: \
                 another content"
            )))
        }
    };
    let plan = match &merge.earlier_password {
        Some(earlier_password) => {
            PlannedWrite::EditWithEarlierPassword { id: into_id, change: &change, earlier_password }
        }
        None => PlannedWrite::Edit { id: into_id, change: &change },
    };
    target.service.write_if_unchanged(&plan, &unchanged).map_err(|error| {
        // What a failed check says of a source that was closed is about the lock.
        match (error, source.service.closed_since(times_closed, None)) {
            (CheckedWriteError::Changed(_), Some(closed)) => {
                (source, CheckedWriteError::Write(closed))
            }
            (error, _) => (target, error),
        }
    })
}

/// Answers `vault-merge-preview`: the fields of `item` of the caller's vault and of the item
/// `into` of the vault `to`, and where they differ, never a value. Nothing is asked of the
/// user and nothing is written, so it is refused only as the move would refuse it before its
/// dialog: for what the two items cannot carry or do not merge.
pub(crate) fn merge_preview(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    to: &str,
    into: &str,
) -> Result<VaultMergePreview, ControlError> {
    let as_error = Refusal::into_error;
    let source = state.vault_for(caller.vault)?;
    let target = state.vault_for(Some(to))?;
    if target.name == source.name {
        return Err(as_error(Refusal::new(
            "same-vault",
            format!(
                "({OPERATION} {item:?}): expected another vault than the one the item is in | \
                 received: {to:?} for both"
            ),
        )));
    }
    for vault in [source, target] {
        check_unlocked(vault).map_err(as_error)?;
    }
    let route = find(source, target, item, Some(into)).map_err(as_error)?;
    let Some(into_item) = &route.into else {
        return Err(ControlError::new(ErrorCode::Failed, "(merge preview): no target item"));
    };
    let name = shown_name(&route.found).to_owned();
    let context = format!("{OPERATION} {name:?} into {:?}", shown_name(into_item));
    let read = read_source(&route).map_err(as_error)?;
    let (before, _) = read_target(&route, into_item, &context).map_err(as_error)?;
    check_same_ssh_key(source, &route.found.id, target, &into_item.id, &read.read, &context)
        .map_err(as_error)?;
    let fields = merge::preview(&read.read, &before, &context).map_err(as_error)?;
    Ok(VaultMergePreview {
        item: name,
        into: shown_name(into_item).to_owned(),
        into_id: into_item.id.clone(),
        fields,
    })
}

/// The items of one move, entered in [`DaemonState::moves_in_progress`] while it runs.
struct MoveInProgress<'a> {
    state: &'a DaemonState,
    items: Vec<(String, String)>,
}

impl<'a> MoveInProgress<'a> {
    /// Enters a move of `items`, each a vault and an item id: the one moved and the one it
    /// merges into. Refused, with none entered, while another move has one of them.
    fn start(state: &'a DaemonState, items: Vec<(String, String)>) -> Result<Self, Refusal> {
        let mut moving = state.moves_in_progress.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((vault, id)) = items.iter().find(|item| moving.contains(item)) {
            return Err(Refusal::new(
                "move-in-progress",
                format!(
                    "({OPERATION} item {id} of vault {vault:?}): expected no other move of it \
                     | received: one is running; wait for it to end"
                ),
            ));
        }
        moving.extend(items.iter().cloned());
        Ok(Self { state, items })
    }
}

impl Drop for MoveInProgress<'_> {
    fn drop(&mut self) {
        let mut moving =
            self.state.moves_in_progress.lock().unwrap_or_else(PoisonError::into_inner);
        moving.retain(|item| !self.items.contains(item));
    }
}

/// The item `asked` names in `source`, refused when the source would not write it or the
/// daemon does not write its type.
///
/// For a merge, also the item `into` names in `target`, refused when the target would not
/// edit it.
fn find<'a>(
    source: &'a OpenVault,
    target: &'a OpenVault,
    asked: &str,
    into: Option<&str>,
) -> Result<Route<'a>, Refusal> {
    let items = source
        .service
        .items_matching(false, &may_be_named(asked))
        .map_err(|error| Refusal::new("unavailable", error.to_string()))?;
    let found = find_item(&items, asked, &|next| source.command(next))?.clone();
    refuse_shared(&found)?;
    refusal_of(&found, OPERATION, WRITTEN_TYPES, found.trash_refusal.as_deref(), source.kind)?;
    // An account refuses an SSH key item's edit, which says nothing of whether its parts
    // read: those are read as a note's below.
    if found.item_type != ItemType::SshKey {
        refusal_of(&found, OPERATION, WRITTEN_TYPES, found.edit_refusal.as_deref(), source.kind)?;
    }
    let into = into
        .map(|asked| {
            let items = target
                .service
                .items_matching(false, &may_be_named(asked))
                .map_err(|error| Refusal::new("unavailable", error.to_string()))?;
            let into = find_item(&items, asked, &|next| target.command(next))?.clone();
            refuse_shared(&into)?;
            // An account lets no SSH key item be edited, and a merge edits the target's.
            if into.item_type == ItemType::SshKey
                && let Some(refusal) = &into.edit_refusal
            {
                return Err(Refusal::new(
                    "not-mergeable",
                    format!(
                        "({OPERATION} {:?}): expected an SSH key item that vault {:?} lets \
                         chaveiro edit, which a merge needs | received: {refusal}; merge into a \
                         vault that keeps SSH keys as entries, or move the item as a new one",
                        shown_name(&into),
                        target.name
                    ),
                ));
            }
            refusal_of(&into, OPERATION, WRITTEN_TYPES, into.edit_refusal.as_deref(), target.kind)?;
            Ok::<_, Refusal>(into)
        })
        .transpose()?;
    Ok(Route { source, target, found, into })
}

/// Refuses an organization's item as either side of a move. It may be edited or trashed
/// where it is, but a move would take it from the other members, or merge into what they
/// share under a dialog that does not say so.
fn refuse_shared(item: &VaultItem) -> Result<(), Refusal> {
    let Some(organization) = &item.organization else { return Ok(()) };
    Err(Refusal::new(
        "refused",
        format!(
            "({OPERATION} {:?}): expected a personal item | received: an item of organization \
             {organization}; move it in the web vault",
            shown_name(item)
        ),
    ))
}

/// Refuses moving an SSH key item a `[keys.<name>]` entry names in the source vault: the
/// entry would name an item that is gone, and its tighter policy would no longer apply.
/// The user changes the entry first, then moves the item.
fn check_no_entry_names(config: &Config, route: &Route<'_>) -> Result<(), Refusal> {
    let found = &route.found;
    if found.item_type != ItemType::SshKey {
        return Ok(());
    }
    // Matched as the key loader matches an entry to an item, the fingerprint taken from
    // the public key itself.
    let listed = VaultSshKey {
        id: found.id.clone(),
        name: found.name.clone(),
        public_key: found.public_key.clone(),
        policy: None,
    };
    let entry = config.keys.iter().find(|key| {
        let ConfiguredSource::Vault { selector, .. } = &key.source else { return false };
        key.source.is_held_by_vault(&route.source.name) && selects(selector, &listed)
    });
    match entry {
        Some(entry) => Err(Refusal::new(
            "named-by-entry",
            format!(
                "({OPERATION} {:?}): expected an SSH key item no configured key names | \
                 received: [keys.{}] names it in vault {:?}; set vault = {:?} in that entry \
                 once the item has moved, or remove the entry, then run the command again",
                shown_name(found),
                entry.name,
                route.source.name,
                route.target.name
            ),
        )),
        None => Ok(()),
    }
}

/// Why a move does not carry something of the item that moves.
fn not_carried(route: &Route<'_>, expected: &str, received: String) -> Refusal {
    Refusal::new(
        "not-carried",
        format!(
            "({OPERATION} {:?}): expected {expected}, which a move does not carry | received: \
             {received}; change it in vault {:?} first, or keep the item there",
            shown_name(&route.found),
            route.source.name
        ),
    )
}

/// Refuses a `write` the target cannot hold as it is: one it would refuse or store less of,
/// and one with text it would read as a field reference, which shows another entry's values
/// there whatever vault it came from. `refused` words what the target says of the first.
fn check_target_holds(
    route: &Route<'_>,
    write: VaultWrite<'_>,
    refused: impl Fn(WriteError) -> Refusal,
) -> Result<(), Refusal> {
    let target = route.target;
    target.service.check_create(write).map_err(&refused)?;
    let references = target.service.field_references_in(write).map_err(&refused)?;
    if references.is_empty() {
        return Ok(());
    }
    let named: Vec<String> =
        references.iter().map(|key| format!("a field reference in the string {key:?}")).collect();
    Err(not_carried(
        route,
        &format!("text that vault {:?} keeps as written, without {{REF:", target.name),
        named.join(", "),
    ))
}

/// The refusal for a vault that did not answer a read of the item that moves.
fn unavailable(route: &Route<'_>, error: String) -> Refusal {
    Refusal::new("unavailable", format!("({OPERATION} {:?}): {error}", shown_name(&route.found)))
}

/// What the source holds of the item that moves, once what a move cannot carry is refused.
struct SourceRead {
    /// The item as an edit reads it.
    read: EditableItem,
    /// What stays with the original.
    left_behind: Vec<prompt::LeftBehind>,
    /// When the source last changed it, as it dates it.
    revision: Option<String>,
}

/// Reads the item from the source and works out the move, refusing what it cannot carry. A
/// move into an item of the target is a merge; one without is a new item.
fn prepare(route: &Route<'_>, picks: &[VaultMergePick]) -> Result<Prepared, Refusal> {
    let read = read_source(route)?;
    match &route.into {
        Some(into) => prepare_merge(route, into, read, picks),
        None => prepare_new(route, read),
    }
}

/// What a merge asks of the source's side again, once the target holds the merged item: the
/// source alone, as [`prepare`] read it.
struct SourceNow {
    content: ItemContent,
    left_behind: Vec<prompt::LeftBehind>,
    revision: Option<String>,
}

/// The source's item read again for the check before its trash. A merge does not work the
/// merge out again, which the target's merged item would no longer match.
fn reread_source(route: &Route<'_>, merging: bool) -> Result<SourceNow, Refusal> {
    if merging {
        let read = read_source(route)?;
        return Ok(SourceNow {
            content: ItemContent::Item(read.read),
            left_behind: merge_left_behind(read.left_behind),
            revision: read.revision,
        });
    }
    let prepared = prepare(route, &[])?;
    Ok(SourceNow {
        content: prepared.content,
        left_behind: prepared.left_behind,
        revision: prepared.revision,
    })
}

/// What stays with the original of a merge. Not what a new item would say: the target keeps
/// its own folder, password date and protection, and no passphrase is moved.
fn merge_left_behind(left_behind: Vec<prompt::LeftBehind>) -> Vec<prompt::LeftBehind> {
    left_behind
        .into_iter()
        .filter(|part| {
            !matches!(
                part,
                prompt::LeftBehind::Folder { .. }
                    | prompt::LeftBehind::Passphrase
                    | prompt::LeftBehind::PasswordDate
                    | prompt::LeftBehind::QualityCheckOff
                    | prompt::LeftBehind::Protection { .. }
            )
        })
        .collect()
}

/// Reads the item that moves from the source, refusing what a move cannot carry.
fn read_source(route: &Route<'_>) -> Result<SourceRead, Refusal> {
    let Route { source, found, .. } = route;
    let unavailable = |error: String| unavailable(route, error);
    let not_carried = |expected: &str, received: String| not_carried(route, expected, received);
    let extras =
        source.service.item_extras(&found.id).map_err(|error| unavailable(error.to_string()))?;
    if extras.attachments > 0 {
        return Err(not_carried(
            "an item without attachments",
            format!("{} attachment(s)", extras.attachments),
        ));
    }
    if extras.passkeys > 0 {
        return Err(not_carried(
            "a login without passkeys",
            format!("{} passkey(s)", extras.passkeys),
        ));
    }
    if extras.reprompt {
        return Err(not_carried(
            "an item without the master password re-prompt",
            "the re-prompt turned on".to_owned(),
        ));
    }
    if !extras.uncarried.is_empty() {
        return Err(not_carried(
            "every part of the entry in a form the move carries",
            extras.uncarried.join(", "),
        ));
    }
    if let Some(linked) = found.custom_fields.iter().find(|field| field.kind == FieldKind::Linked) {
        return Err(not_carried(
            "custom fields that hold a value",
            format!("the linked field {:?}", linked.name),
        ));
    }

    let read =
        source.service.editable_item(&found.id).map_err(|error| unavailable(error.to_string()))?;
    let mut left_behind = Vec::new();
    if extras.history > 0 {
        left_behind.push(prompt::LeftBehind::History { count: count(extras.history) });
    }
    if extras.tags > 0 {
        left_behind.push(prompt::LeftBehind::Tags { count: count(extras.tags) });
    }
    if extras.expires {
        left_behind.push(prompt::LeftBehind::Expiry);
    }
    if extras.auto_type {
        left_behind.push(prompt::LeftBehind::AutoType);
    }
    if extras.autofill_on_page_load {
        left_behind.push(prompt::LeftBehind::AutofillOnPageLoad);
    }
    left_behind.extend(extras.settings.iter().cloned());
    if extras.referenced_by > 0 {
        // A remove for good leaves the references pointing at nothing.
        if source.service.trash_deletes_for_good() {
            return Err(not_carried(
                "an entry no other entry refers to, in a database without a recycle bin",
                format!("{} entr(ies) with a field reference to it", extras.referenced_by),
            ));
        }
        left_behind.push(prompt::LeftBehind::References { count: count(extras.referenced_by) });
    }
    // The read for an edit is a projection: what it leaves out would be lost, and the
    // read-back, which goes through the same projection, would not see it.
    match unread_part(found, &read) {
        Unread::Nothing => {}
        Unread::Passphrase => left_behind.push(prompt::LeftBehind::Passphrase),
        Unread::Part(part) => {
            return Err(not_carried(
                "every part of the item read as the edit reads it",
                format!("{part} in a form the agent does not read for an edit"),
            ));
        }
    }
    Ok(SourceRead { read, left_behind, revision: extras.revision })
}

/// Works out a move as a new item in the target.
fn prepare_new(route: &Route<'_>, read: SourceRead) -> Result<Prepared, Refusal> {
    let Route { source, target, found, into: _ } = route;
    let name = shown_name(found);
    let unavailable = |error: String| unavailable(route, error);
    let SourceRead { read, mut left_behind, revision } = read;
    let content = match read {
        EditableItem::SshKey(parts) => {
            let (Some(public_key), Some(fingerprint)) = (&found.public_key, &found.fingerprint)
            else {
                return Err(unavailable(
                    "expected an SSH key item with a public key the agent reads | received: none"
                        .to_owned(),
                ));
            };
            let text = source
                .service
                .private_key_for_move(&found.id)
                .map_err(|error| unavailable(error.to_string()))?;
            let private_key = std::str::from_utf8(text.expose())
                .map(|text| Zeroizing::new(text.trim().to_owned()))
                .map_err(|_| {
                    unavailable(
                        "(stored private key): expected text | received: bytes that are not UTF-8"
                            .to_owned(),
                    )
                })?;
            // A moved SSH key item goes in no folder; the dialog says the item leaves its own.
            if let Some(folder) = &found.folder {
                left_behind.push(prompt::LeftBehind::Folder { folder: folder.clone() });
            }
            let NoteItem { name, notes, fields, favorite, folder_id: _ } = parts;
            ItemContent::SshKey(SshKeyItem {
                name,
                private_key,
                public_key: public_key.clone(),
                fingerprint: fingerprint.clone(),
                notes,
                fields,
                favorite,
                folder_id: None,
            })
        }
        mut item => {
            // The source's folder id means nothing in the target: the folder is looked up
            // there by its name, or the item goes in none.
            let folder = match &found.folder {
                Some(folder) => Some(target.service.folder(folder).map_err(|error| {
                    let reason = folder_reason(&error);
                    // A name two of the target's folders share is told apart from one it
                    // has none of, as every write that names a folder does. The error of the
                    // first already says what to rename, so it needs no advice of its own.
                    let message = if matches!(error, WriteError::AmbiguousFolder(_)) {
                        format!("({OPERATION} {name:?} to vault {:?}): {error}", target.name)
                    } else {
                        format!(
                            "({OPERATION} {name:?}): expected a folder {folder:?} vault {:?} \
                             can hold | received: {error}; make it there, or take the item out \
                             of the folder first",
                            target.name
                        )
                    };
                    Refusal::new(reason, message)
                })?),
                None => None,
            };
            item.set_folder_id(folder.as_ref().map(|chosen| chosen.id.clone()));
            ItemContent::Item(item)
        }
    };
    check_target_holds(route, content.create(), |error| {
        Refusal::new(
            "not-storable",
            format!("({OPERATION} {name:?} to vault {:?}) {error}", target.name),
        )
    })?;
    let folder_name = match &content {
        ItemContent::Item(_) => found.folder.clone(),
        ItemContent::SshKey(_) => None,
    };
    let (changes, parts) = described(&content, folder_name);
    Ok(Prepared { content, changes, left_behind, parts, revision, merge: None })
}

/// Works out a move as a merge into `into`, an item of the target: reads it, applies the
/// picks, and asks the target whether it would take the result.
fn prepare_merge(
    route: &Route<'_>,
    into: &VaultItem,
    read: SourceRead,
    picks: &[VaultMergePick],
) -> Result<Prepared, Refusal> {
    let Route { source, target, found, .. } = route;
    let context = format!("{OPERATION} {:?} into {:?}", shown_name(found), shown_name(into));
    let (before, revision) = read_target(route, into, &context)?;
    check_same_ssh_key(source, &found.id, target, &into.id, &read.read, &context)?;
    let mut merged = merge::merge(&read.read, &before, picks, &source.name, &context)?;
    // The moved password that loses goes to the target's history. Where that would not keep
    // it, it goes in a hidden field, as with a pick of `both`: no secret is dropped.
    let kept = |earlier: Option<&str>| target.service.old_values_kept(&into.id, earlier);
    let earlier = merged.earlier_password.as_deref().map(String::as_str);
    if earlier.is_some() && kept(earlier) == OldValuesKept::Nothing {
        let mut picks = picks.to_vec();
        for pick in picks.iter_mut().filter(|pick| pick.field == "password") {
            pick.keep = chaveiro_proto::VaultMergeKeep::Both;
        }
        merged = merge::merge(&read.read, &before, &picks, &source.name, &context)?;
    }
    let merge::Merged { item: merged, earlier_password, mut changed, discarded, mut replaced } =
        merged;
    // The secrets a pick overwrites and the history does not keep are lost, which the dialog
    // must say.
    use prompt::ItemPart;
    match kept(None) {
        OldValuesKept::Every => replaced.clear(),
        OldValuesKept::Passwords => replaced.retain(|named| named.part != ItemPart::Password),
        OldValuesKept::Nothing => changed.retain(|named| named.part != ItemPart::PasswordHistory),
    }
    let merge = Merge { before, merged, earlier_password, revision };
    check_target_holds(route, merge.write(&into.id), |error| {
        Refusal::new(
            "not-storable",
            format!(
                "({OPERATION} {:?} into {:?} in vault {:?}) {error}",
                shown_name(found),
                shown_name(into),
                target.name
            ),
        )
    })?;
    // What the target's pick leaves out is named in the dialog and the audit record, so the
    // user sees it before the original goes to the trash.
    let mut parts: Vec<String> = changed.iter().map(|named| named.words.clone()).collect();
    parts.extend(discarded.iter().map(|named| format!("{} left out", named.words)));
    parts.extend(
        replaced.iter().map(|named| format!("{} replaced, old value not kept", named.words)),
    );
    if parts.is_empty() {
        parts.push("nothing new".to_owned());
    }
    let changes = changed.iter().map(|part| named_part(&part.words, &part.part)).collect();
    let mut left_behind = merge_left_behind(read.left_behind);
    left_behind.extend(discarded.into_iter().map(|merge::Named { words, part }| {
        prompt::LeftBehind::LeftOut { what: words, part: Some(part) }
    }));
    left_behind.extend(replaced.into_iter().map(|merge::Named { words, part }| {
        prompt::LeftBehind::Replaced { what: words, part: Some(part) }
    }));
    Ok(Prepared {
        content: ItemContent::Item(read.read),
        changes,
        left_behind,
        parts,
        revision: read.revision,
        merge: Some(merge),
    })
}

/// The public half of the key the SSH key item `id` of `vault` holds, worked out from its
/// private key, so that two items that store one key in two layouts (a comment, line ends)
/// still compare equal. Never a part of the private key leaves this function.
fn public_key_held_by(vault: &OpenVault, id: &str) -> Result<Vec<u8>, String> {
    let text = vault.service.private_key_for_move(id).map_err(|error| error.to_string())?;
    let text = std::str::from_utf8(text.expose())
        .map_err(|_| "(stored private key): expected text | received: bytes that are not UTF-8")?;
    let (info, _) = chaveiro_ssh::key::inspect_private_key_text(text)
        .map_err(|error| format!("(stored private key): {error}"))?;
    Ok(info.blob)
}

/// Refuses a merge of two SSH key items that hold different private keys. A merge keeps the
/// target's key and trashes the source, so a different key of the source would be lost with
/// it; two keys are not one item. Nothing for an item that is not an SSH key item.
fn check_same_ssh_key(
    source: &OpenVault,
    source_id: &str,
    target: &OpenVault,
    target_id: &str,
    read: &EditableItem,
    context: &str,
) -> Result<(), Refusal> {
    if !matches!(read, EditableItem::SshKey(_)) {
        return Ok(());
    }
    let unavailable = |error: String| Refusal::new("unavailable", format!("({context}): {error}"));
    let held_by_source = public_key_held_by(source, source_id).map_err(unavailable)?;
    let held_by_target = public_key_held_by(target, target_id).map_err(unavailable)?;
    if held_by_source == held_by_target {
        return Ok(());
    }
    Err(Refusal::new(
        "not-mergeable",
        format!(
            "({context}): expected two SSH key items that hold the same private key, which a \
             merge needs | received: two different keys; the merged item keeps one key only, so \
             move the item as a new one, or delete the one you do not want"
        ),
    ))
}

/// Reads the item `into` of the target for a merge, refusing what an edit would lose of it.
/// Returns it with the revision the target dates it with.
fn read_target(
    route: &Route<'_>,
    into: &VaultItem,
    context: &str,
) -> Result<(EditableItem, Option<String>), Refusal> {
    let target = route.target;
    let unavailable = |error: String| Refusal::new("unavailable", format!("({context}): {error}"));
    let item =
        target.service.editable_item(&into.id).map_err(|error| unavailable(error.to_string()))?;
    // An edit that does not read a part of the item would write it back without it.
    match unread_part(into, &item) {
        Unread::Nothing | Unread::Passphrase => {}
        Unread::Part(part) => {
            return Err(Refusal::new(
                "not-mergeable",
                format!(
                    "({context}): expected every part of the item in vault {:?} read as an edit \
                     reads it | received: {part} in a form the agent does not read for an edit",
                    target.name
                ),
            ));
        }
    }
    let extras =
        target.service.item_extras(&into.id).map_err(|error| unavailable(error.to_string()))?;
    Ok((item, extras.revision))
}

/// What the read of an item for an edit leaves out of what its listing says it holds.
#[derive(Debug, PartialEq, Eq)]
enum Unread {
    Nothing,
    /// The password of a KeePass SSH key entry: the key's passphrase, which the move
    /// does not need, since it carries the key decrypted.
    Passphrase,
    /// A part that would be lost, by name.
    Part(&'static str),
}

/// Compares what the listing of `found` says it holds with `read`, the item as an edit
/// reads it: a TOTP in a layout the edit does not read, or a URI or custom field it
/// skips, would be lost by a move. Only what the listing has and the read lacks counts:
/// an empty value is read as empty, and a read that holds more loses nothing. A KeePass
/// entry is classified string by string as well, in its own `item_extras`.
fn unread_part(found: &VaultItem, read: &EditableItem) -> Unread {
    let holds = |secret: SecretField| found.stored_secrets.contains(&secret);
    let lacks =
        |secret: SecretField, value: &Option<Zeroizing<String>>| holds(secret) && value.is_none();
    let listed_uris = found.uris.iter().filter(|uri| !uri.trim().is_empty()).count();
    let listed_username = found.username.as_deref().is_some_and(|name| !name.trim().is_empty());
    let read_username = |name: &Option<String>| name.as_deref().is_some_and(|n| !n.is_empty());
    // What only a login carries: any of it on another item would be lost.
    let login_parts = || {
        if holds(SecretField::Totp) {
            Some("the TOTP")
        } else if listed_uris > 0 {
            Some("a URI")
        } else {
            None
        }
    };
    let (fields, notes) = match read {
        EditableItem::Login(login) => {
            if lacks(SecretField::Totp, &login.totp) {
                return Unread::Part("the TOTP");
            }
            if lacks(SecretField::Password, &login.password) {
                return Unread::Part("the password");
            }
            let read_uris = login
                .uris
                .iter()
                .filter(|uri| uri.uri.as_deref().is_some_and(|u| !u.trim().is_empty()));
            if read_uris.count() < listed_uris {
                return Unread::Part("a URI");
            }
            if listed_username && !read_username(&login.username) {
                return Unread::Part("the user name");
            }
            (&login.fields, &login.notes)
        }
        EditableItem::Note(NoteItem { fields, notes, .. })
        | EditableItem::Card(chaveiro_vault::model::CardItem { fields, notes, .. }) => {
            if let Some(part) = login_parts() {
                return Unread::Part(part);
            }
            if holds(SecretField::Password) {
                return Unread::Part("the password");
            }
            if listed_username {
                return Unread::Part("the user name");
            }
            (fields, notes)
        }
        EditableItem::Identity(item) => {
            if let Some(part) = login_parts() {
                return Unread::Part(part);
            }
            if holds(SecretField::Password) {
                return Unread::Part("the password");
            }
            if listed_username && !read_username(&item.username) {
                return Unread::Part("the user name");
            }
            (&item.fields, &item.notes)
        }
        EditableItem::SshKey(item) => {
            if let Some(part) = login_parts() {
                return Unread::Part(part);
            }
            if listed_username {
                return Unread::Part("the user name");
            }
            (&item.fields, &item.notes)
        }
    };
    if fields.len() < found.custom_fields.len() {
        return Unread::Part("a custom field");
    }
    if lacks(SecretField::Notes, notes) {
        return Unread::Part("the notes");
    }
    if matches!(read, EditableItem::SshKey(_)) && holds(SecretField::Password) {
        return Unread::Passphrase;
    }
    Unread::Nothing
}

/// How strictly a gate asks, for comparing two: none, a click, a password.
const fn strictness(gate: Gate) -> u8 {
    match gate {
        Gate::None => 0,
        Gate::Confirm => 1,
        Gate::Master | Gate::Passphrase => 2,
    }
}

/// The vault whose `cli_gate` asks the stricter question, the source on a tie: whose master
/// password a dialog that wants one asks for.
fn stricter<'a>(state: &DaemonState, route: &Route<'a>) -> &'a OpenVault {
    let source = strictness(state.vault_cli_gate(&route.source.name));
    let target = strictness(state.vault_cli_gate(&route.target.name));
    if target > source { route.target } else { route.source }
}

/// What the dialog asks to do.
fn action_of(
    state: &DaemonState,
    route: &Route<'_>,
    prepared: &Prepared,
    deletes_for_good: bool,
) -> prompt::Action {
    let looser = strictness(state.vault_cli_gate(&route.target.name))
        < strictness(state.vault_cli_gate(&route.source.name));
    prompt::Action::MoveItem {
        from: route.source.name.clone(),
        to: route.target.name.clone(),
        into: route.into.as_ref().map(|into| shown_name(into).to_owned()),
        changes: prepared.changes.clone(),
        left_behind: prepared.left_behind.clone(),
        deletes_for_good,
        looser,
    }
}

/// Asks the user about the move: one question for both writes, as strict as the stricter
/// vault's gate wants a write asked. Returns the approval for the audit log; on a refusal,
/// the outcome worth recording, if any, and the client's error.
fn approve(
    state: &DaemonState,
    caller: &Caller<'_>,
    route: &Route<'_>,
    action: prompt::Action,
) -> Result<&'static str, (Option<QuestionOutcome>, ControlError)> {
    let asked_of = stricter(state, route);
    let (mut ask, mut approval) = write_question(state.vault_cli_gate(&asked_of.name));
    // A terminal never answers yes or no: the master password stands in for the click.
    if ask == prompt::Ask::Confirm
        && state.agent.prompter_with(caller.terminal) == Prompter::Terminal
    {
        (ask, approval) = (prompt::Ask::MasterPassword, "master-password");
    }
    let question = caller.question(
        ask,
        prompt::Subject::VaultItem { item: shown_name(&route.found).to_owned() },
        action,
        // The vault whose master password is asked for; a click names both in the action.
        (ask == prompt::Ask::MasterPassword).then(|| asked_of.name.clone()),
        // A master password typed for a source the user did not approve: said so, as a
        // write in that vault says it.
        asked_of.service.unapproved_source().filter(|_| ask == prompt::Ask::MasterPassword),
    );
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            match ask {
                prompt::Ask::MasterPassword => judge_master_password(asked_of, response),
                _ => Judgement::Accept,
            }
        });
    if outcome == QuestionOutcome::Accepted {
        return Ok(approval);
    }
    let wanted = if ask == prompt::Ask::Confirm { "an approval" } else { "the master password" };
    let asker = state.agent.prompter_with(caller.terminal);
    let recorded = outcome.is_worth_recording().then(|| outcome.clone());
    Err((recorded, not_answered(OPERATION, wanted, outcome, asker)))
}

/// The dialog's lines of a new item and the names of its parts, built side by side.
#[derive(Default)]
struct Described {
    shown: Vec<prompt::LoginChange>,
    parts: Vec<String>,
}

impl Described {
    /// A part the dialog shows on a line of its own, with its value.
    fn shown(&mut self, part: &str, line: prompt::LoginChange) {
        self.shown.push(line);
        self.parts.push(part.to_owned());
    }

    /// A part the dialog names without its value, when `present`: in English as the audit
    /// record spells it, and as the part a dialog words in its own language.
    fn named(&mut self, part: &str, kind: &prompt::ItemPart, present: bool) {
        if present {
            self.shown.push(named_part(part, kind));
            self.parts.push(part.to_owned());
        }
    }
}

/// A line of the dialog that names `part` by its English `words` and, beside them, as the
/// [`prompt::ItemPart`] the dialog words in its own language. Never a value.
fn named_part(words: &str, part: &prompt::ItemPart) -> prompt::LoginChange {
    prompt::LoginChange::Named { what: words.to_owned(), part: Some(part.clone()) }
}

/// What the dialog shows of the new item, and the names of its parts for the audit log:
/// the user name, the URIs, a card's brand, last digits and expiry, an identity's name and
/// email, the folder; every secret and custom field by name only.
fn described(
    content: &ItemContent,
    folder: Option<String>,
) -> (Vec<prompt::LoginChange>, Vec<String>) {
    use prompt::ItemPart;
    let mut out = Described { shown: Vec::new(), parts: vec!["name".to_owned()] };
    let set = |value: &Option<Zeroizing<String>>| value.as_ref().is_some_and(|v| !v.is_empty());
    let text = |value: &Option<String>| {
        value.as_deref().filter(|value| !value.trim().is_empty()).map(str::to_owned)
    };
    let (notes, fields, favorite) = match content {
        ItemContent::Item(EditableItem::Login(login)) => {
            if let Some(username) = text(&login.username) {
                out.shown("user name", prompt::LoginChange::Username { username: Some(username) });
            }
            for uri in login.uris.iter().filter_map(|uri| uri.uri.as_deref()) {
                if !uri.is_empty() {
                    out.shown("URI", prompt::LoginChange::UriAdded { uri: uri.to_owned() });
                }
            }
            out.named("password", &ItemPart::Password, set(&login.password));
            out.named("TOTP", &ItemPart::Totp, set(&login.totp));
            (&login.notes, &login.fields, login.favorite)
        }
        ItemContent::Item(EditableItem::Note(note) | EditableItem::SshKey(note)) => {
            (&note.notes, &note.fields, note.favorite)
        }
        ItemContent::Item(EditableItem::Card(card)) => {
            if let Some(brand) = text(&card.brand) {
                out.shown("brand", prompt::LoginChange::Brand { brand: Some(brand) });
            }
            let number = card.number.as_ref().filter(|number| !number.is_empty());
            if let Some(line) = number.and_then(|number| number_change_of(number)) {
                out.shown("card number", line);
            }
            if let Some(expiry) = expiry(card.exp_month.as_deref(), card.exp_year.as_deref()) {
                out.shown("expiry", prompt::LoginChange::Expiry { expiry: Some(expiry) });
            }
            out.named(
                "cardholder name",
                &ItemPart::CardholderName,
                text(&card.cardholder_name).is_some(),
            );
            out.named("security code", &ItemPart::CardSecurityCode, set(&card.code));
            (&card.notes, &card.fields, card.favorite)
        }
        ItemContent::Item(EditableItem::Identity(identity)) => {
            if let Some(person) = person_name(&[], Some(identity)) {
                out.shown("person name", prompt::LoginChange::PersonName { name: Some(person) });
            }
            if let Some(email) = text(&identity.email) {
                out.shown("email", prompt::LoginChange::Email { email: Some(email) });
            }
            for (field, value) in identity.wire_fields() {
                if let Some((words, part)) = identity_words(field) {
                    out.named(words, &part, value.is_some_and(|value| !value.trim().is_empty()));
                }
            }
            (&identity.notes, &identity.fields, identity.favorite)
        }
        ItemContent::SshKey(key) => {
            out.named("private key", &ItemPart::PrivateKey, true);
            (&key.notes, &key.fields, key.favorite)
        }
    };
    out.named("notes", &ItemPart::Notes, set(notes));
    for field in fields {
        let merge::Named { words, part } = merge::custom_named(field);
        out.named(&words, &part, true);
    }
    out.named("favorite", &ItemPart::Favorite, favorite);
    if let Some(folder) = folder {
        out.shown("folder", prompt::LoginChange::Folder { folder: Some(folder) });
    }
    // One `URI` for all of them.
    out.parts.dedup();
    (out.shown, out.parts)
}

/// Checks that item `to_id` of `target` holds what `written` was: every part, compared
/// after the differences of storage that change nothing (an empty value read as none).
///
/// # Errors
/// What does not read back, by name and never by value.
fn read_back(target: &OpenVault, to_id: &str, written: &ItemContent) -> Result<(), String> {
    let read = target
        .service
        .editable_item(to_id)
        .map_err(|error| format!("it does not read: {error}"))?;
    match (written, read) {
        (ItemContent::Item(written), read) => compared(written, read),
        (ItemContent::SshKey(written), EditableItem::SshKey(read)) => {
            let parts = NoteItem {
                name: written.name.clone(),
                notes: written.notes.clone(),
                fields: written.fields.clone(),
                favorite: written.favorite,
                folder_id: None,
            };
            let read = NoteItem { folder_id: None, ..read };
            differing_part(
                &normalized(EditableItem::SshKey(parts)),
                &normalized(EditableItem::SshKey(read)),
            )?;
            let listed = target
                .service
                .items()
                .map_err(|error| format!("the item list does not read: {error}"))?;
            let fingerprint = listed
                .iter()
                .find(|item| item.id == to_id)
                .and_then(|item| item.fingerprint.clone());
            if fingerprint.as_deref() != Some(written.fingerprint.as_str()) {
                return Err("its key's fingerprint differs".to_owned());
            }
            let key = target
                .service
                .private_key_for_move(to_id)
                .map_err(|error| format!("its private key does not read: {error}"))?;
            if key.expose().trim_ascii() != written.private_key.trim().as_bytes() {
                return Err("its private key differs".to_owned());
            }
            Ok(())
        }
        (ItemContent::SshKey(_), other) => {
            Err(format!("an item of another type: {:?}", other.item_type()))
        }
    }
}

/// Checks that item `to_id` of `target` holds `written`, as [`read_back`] does for a new
/// item: after a merge, the target item is the merged one.
///
/// # Errors
/// What does not read back, by name and never by value.
fn read_back_item(target: &OpenVault, to_id: &str, written: &EditableItem) -> Result<(), String> {
    let read = target
        .service
        .editable_item(to_id)
        .map_err(|error| format!("it does not read: {error}"))?;
    compared(written, read)
}

/// `written` against `read`, after the differences of storage that change nothing.
fn compared(written: &EditableItem, read: EditableItem) -> Result<(), String> {
    differing_part(&normalized(written.clone()), &normalized(read))
}

/// The first part in which `written` and `read` differ, by name.
fn differing_part(written: &EditableItem, read: &EditableItem) -> Result<(), String> {
    if written == read {
        return Ok(());
    }
    let of_its_type = match (written, read) {
        (EditableItem::Login(a), EditableItem::Login(b)) => {
            if a.username != b.username {
                Some("the user name")
            } else if a.password != b.password {
                Some("the password")
            } else if a.totp != b.totp {
                Some("the TOTP seed")
            } else if a.uris != b.uris {
                Some("the URIs")
            } else {
                None
            }
        }
        (EditableItem::Note(_), EditableItem::Note(_))
        | (EditableItem::SshKey(_), EditableItem::SshKey(_)) => None,
        (EditableItem::Card(a), EditableItem::Card(b)) => {
            if a.number != b.number || a.code != b.code {
                Some("the card number or code")
            } else if (&a.cardholder_name, &a.brand, &a.exp_month, &a.exp_year)
                != (&b.cardholder_name, &b.brand, &b.exp_month, &b.exp_year)
            {
                Some("the cardholder, brand or expiry")
            } else {
                None
            }
        }
        (EditableItem::Identity(a), EditableItem::Identity(b)) => {
            if let Some(((field, _), _)) =
                a.wire_fields().iter().zip(b.wire_fields()).find(|(x, y)| x.1 != y.1)
            {
                return Err(format!("the identity's {field} differs"));
            }
            None
        }
        (written, read) => {
            return Err(format!(
                "an item of another type: expected {:?} | received: {:?}",
                written.item_type(),
                read.item_type()
            ));
        }
    };
    let (a, b) = (common_parts(written), common_parts(read));
    let part = of_its_type.unwrap_or(if a.0 != b.0 {
        "the name"
    } else if a.1 != b.1 {
        "the notes"
    } else if a.2 != b.2 {
        "the custom fields"
    } else if a.3 != b.3 {
        "the favorite mark"
    } else if a.4 != b.4 {
        "the folder"
    } else {
        "another part"
    });
    Err(format!("{part} differs"))
}

/// What every item has: its name, notes, custom fields, favorite mark and folder.
fn common_parts(
    item: &EditableItem,
) -> (&str, Option<&Zeroizing<String>>, &[CustomField], bool, Option<&str>) {
    match item {
        EditableItem::Login(i) => {
            (&i.name, i.notes.as_ref(), &i.fields, i.favorite, i.folder_id.as_deref())
        }
        EditableItem::Note(i) | EditableItem::SshKey(i) => {
            (&i.name, i.notes.as_ref(), &i.fields, i.favorite, i.folder_id.as_deref())
        }
        EditableItem::Card(i) => {
            (&i.name, i.notes.as_ref(), &i.fields, i.favorite, i.folder_id.as_deref())
        }
        EditableItem::Identity(i) => {
            (&i.name, i.notes.as_ref(), &i.fields, i.favorite, i.folder_id.as_deref())
        }
    }
}

/// `item` with the differences of storage that change nothing taken out: an empty text and
/// an empty secret read as none, a URI without an address dropped. A KeePass entry keeps an
/// empty string where an account keeps none.
fn normalized(item: EditableItem) -> EditableItem {
    fn plain(value: &mut Option<String>) {
        if value.as_deref().is_some_and(str::is_empty) {
            *value = None;
        }
    }
    fn secret(value: &mut Option<Zeroizing<String>>) {
        if value.as_deref().is_some_and(|value| value.is_empty()) {
            *value = None;
        }
    }
    fn fields(fields: &mut [CustomField]) {
        for field in fields {
            match &mut field.value {
                CustomValue::Text(text) => plain(text),
                CustomValue::Hidden(text) => secret(text),
                CustomValue::Boolean(_) | CustomValue::Linked(_) => {}
            }
        }
    }
    match item {
        EditableItem::Login(mut login) => {
            secret(&mut login.notes);
            plain(&mut login.username);
            secret(&mut login.password);
            secret(&mut login.totp);
            login.uris.retain(|uri| uri.uri.as_deref().is_some_and(|uri| !uri.is_empty()));
            fields(&mut login.fields);
            EditableItem::Login(login)
        }
        EditableItem::Note(mut note) => {
            secret(&mut note.notes);
            fields(&mut note.fields);
            EditableItem::Note(note)
        }
        EditableItem::SshKey(mut note) => {
            secret(&mut note.notes);
            fields(&mut note.fields);
            EditableItem::SshKey(note)
        }
        EditableItem::Card(mut card) => {
            secret(&mut card.notes);
            for value in [
                &mut card.cardholder_name,
                &mut card.brand,
                &mut card.exp_month,
                &mut card.exp_year,
            ] {
                plain(value);
            }
            secret(&mut card.number);
            secret(&mut card.code);
            fields(&mut card.fields);
            EditableItem::Card(card)
        }
        EditableItem::Identity(mut identity) => {
            let IdentityItem {
                notes,
                title,
                first_name,
                middle_name,
                last_name,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                company,
                email,
                phone,
                ssn,
                username,
                passport_number,
                license_number,
                fields: custom,
                ..
            } = identity.as_mut();
            for value in [
                title,
                first_name,
                middle_name,
                last_name,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                company,
                email,
                phone,
                username,
            ] {
                plain(value);
            }
            for value in [notes, ssn, passport_number, license_number] {
                secret(value);
            }
            fields(custom);
            EditableItem::Identity(identity)
        }
    }
}

#[cfg(test)]
mod tests;
