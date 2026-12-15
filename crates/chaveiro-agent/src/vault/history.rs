// SPDX-License-Identifier: GPL-3.0-or-later

//! The earlier versions of an item of a KeePass database, listed and changed over the control
//! channel: `vault-history`, `vault-history-restore` and `vault-history-remove`.
//!
//! An entry of a KeePass database keeps the versions it had before each edit. They hold old
//! passwords, so nothing here carries a value: a listing names the fields a version differs
//! from the item in, and a dialog names the fields a restore changes. The comparison runs
//! inside the editor over its wiped strings (see [`chaveiro_kdbx::Editor::history_differences`]),
//! and what comes out is names.
//!
//! A restore and a removal go through the same write path as any item's: the vault has to be
//! unlocked and writable, the user is asked in a dialog that names the item, and the save
//! meets another program's save by the editor's rule. A restore puts the item as it is now
//! into the history first, so restoring that version again undoes it. A removal is for good:
//! the dialog starts on the answer that keeps the versions.
//!
//! A version is named by its number, 1 for the oldest, which [`index_of`] turns into the
//! editor's own index in this one place.
//!
//! Only a KeePass database keeps history this way. A Bitwarden item's revisions are not
//! readable from here, so these requests say so rather than do nothing.

use std::time::{Duration, UNIX_EPOCH};

use chaveiro_core::audit::{AuditEvent, AuditOutcome, AuditSink};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, VaultHistory, VaultHistoryField, VaultHistoryVersion,
    VaultHistoryWritten, VaultKind, rfc3339_utc, utc_time_words,
};

use super::commands::{logged_out, open_vault, unlock};
use super::items::{Refusal, find_item, shown_name};
use super::write::{Target, approve_about, check_unlocked, write_event, write_failure};
use super::{CheckedWriteError, HistoryVersion, HistoryWrite, PlannedWrite, VaultState};
use crate::control::{Caller, count};
use crate::daemon::{DaemonState, OpenVault};

/// What a request asks to do to the versions of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wanted<'a> {
    /// Bring version `number` back.
    Restore { item: &'a str, number: u32 },
    /// Delete version `number`, or every version.
    Remove { item: &'a str, number: Option<u32> },
}

impl Wanted<'_> {
    const fn item(&self) -> &str {
        match self {
            Self::Restore { item, .. } | Self::Remove { item, .. } => item,
        }
    }

    /// The version a request names, if it names one.
    const fn number(&self) -> Option<u32> {
        match self {
            Self::Restore { number, .. } => Some(*number),
            Self::Remove { number, .. } => *number,
        }
    }

    /// The command's words, for the messages that say what was asked.
    const fn operation(&self) -> &'static str {
        match self {
            Self::Restore { .. } => "vault history restore",
            Self::Remove { .. } => "vault history remove",
        }
    }

    /// What the audit log records as the purpose.
    const fn purpose(&self) -> &'static str {
        match self {
            Self::Restore { .. } => "restore history",
            Self::Remove { number: Some(_), .. } => "delete history version",
            Self::Remove { number: None, .. } => "delete history",
        }
    }
}

/// The editor's index of version `number`: the protocol counts from 1, the editor from 0.
const fn index_of(number: u32) -> Option<usize> {
    match number.checked_sub(1) {
        Some(index) => Some(index as usize),
        None => None,
    }
}

/// The number a version at `index` is asked for by; the other half of [`index_of`].
fn number_of(index: usize) -> u32 {
    count(index).saturating_add(1)
}

/// Answers `vault-history`: the item's earlier versions, oldest first. A locked vault is
/// unlocked first when `prompt` allows a dialog, as for a list of items.
pub(crate) fn list(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    prompt: bool,
) -> Result<VaultHistory, ControlError> {
    let vault = open_vault(state, caller)?;
    check_keepass(vault, "vault history").map_err(Refusal::into_error)?;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "list the history")),
        VaultState::Locked { .. } if !prompt => {
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to list the history without \
                     asking | received: locked",
                    vault.source
                ),
            )
            .with_reason("vault-locked"));
        }
        VaultState::Locked { .. } => {
            unlock(state, caller)?;
        }
        VaultState::Unlocked { .. } => {}
    }
    let items = vault
        .service
        .items()
        .map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    let found = find_item(&items, item).map_err(Refusal::into_error)?;
    let versions = vault
        .service
        .history(&found.id)
        .map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    Ok(VaultHistory {
        id: found.id.clone(),
        item: shown_name(found).to_owned(),
        versions: versions
            .iter()
            .enumerate()
            .map(|(index, version)| VaultHistoryVersion {
                number: number_of(index),
                saved: version.saved.and_then(rfc3339_of),
                differs: version.differs.clone(),
            })
            .collect(),
    })
}

/// Answers `vault-history-restore`.
pub(crate) fn restore(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    number: u32,
) -> Result<VaultHistoryWritten, ControlError> {
    carry_out(state, caller, &Wanted::Restore { item, number })
}

/// Answers `vault-history-remove`.
pub(crate) fn remove(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    number: Option<u32>,
) -> Result<VaultHistoryWritten, ControlError> {
    carry_out(state, caller, &Wanted::Remove { item, number })
}

/// Refuses a vault that is not a KeePass database: an account on a server keeps no history
/// that is read or changed from here.
fn check_keepass(vault: &OpenVault, operation: &str) -> Result<(), Refusal> {
    if vault.kind == VaultKind::Keepass {
        return Ok(());
    }
    Err(Refusal::new(
        "not-a-keepass-database",
        format!(
            "({operation}): expected a KeePass database, whose entries keep earlier versions | \
             received: vault {:?}, a Bitwarden account; its item history is read in the web vault",
            vault.source
        ),
    ))
}

fn carry_out(
    state: &DaemonState,
    caller: &Caller<'_>,
    wanted: &Wanted<'_>,
) -> Result<VaultHistoryWritten, ControlError> {
    let vault = open_vault(state, caller)?;
    let refuse = |target: &Target, refusal: Refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            ..write_event(caller, AuditOutcome::Refused, target)
        });
        refusal.error.with_reason(refusal.reason)
    };
    // The item as the request names it, until it is found.
    let asked =
        Target { name: wanted.item().to_owned(), id: None, purpose: wanted.purpose().to_owned() };
    check_keepass(vault, wanted.operation()).map_err(|refusal| refuse(&asked, refusal))?;
    check_unlocked(vault).map_err(|refusal| refuse(&asked, refusal))?;

    let items = vault
        .service
        .items()
        .map_err(|error| refuse(&asked, Refusal::new("unavailable", error.to_string())))?;
    let found = find_item(&items, wanted.item()).map_err(|refusal| refuse(&asked, refusal))?;
    let target = Target {
        name: shown_name(found).to_owned(),
        id: Some(found.id.clone()),
        purpose: asked.purpose,
    };
    let versions = vault.service.history(&found.id).map_err(|error| {
        refuse(&target, Refusal::new("unavailable", format!("({}): {error}", wanted.operation())))
    })?;
    let chosen = check_versions(wanted, &target.name, &versions)
        .map_err(|refusal| refuse(&target, refusal))?;

    let saved_words = |version: &HistoryVersion| {
        version.saved.and_then(|seconds| u64::try_from(seconds).ok()).map(utc_time_words)
    };
    let action = match (wanted, chosen) {
        (Wanted::Restore { number, .. }, Some(index)) => prompt::Action::RestoreHistory {
            number: *number,
            saved: versions.get(index).and_then(saved_words),
            fields: versions
                .get(index)
                .map(|version| field_words(&version.differs))
                .unwrap_or_default(),
        },
        (Wanted::Remove { number, .. }, Some(index)) => prompt::Action::RemoveHistory {
            number: *number,
            versions: 1,
            saved: versions.get(index).and_then(saved_words),
        },
        (_, None) => prompt::Action::RemoveHistory {
            number: None,
            versions: count(versions.len()),
            saved: None,
        },
    };
    let subject = prompt::Subject::VaultItem { item: target.name.clone() };
    let approval =
        approve_about(state, vault, caller, wanted.operation(), action, subject, &target)?;

    let id = found.id.as_str();
    let write = match (wanted, chosen) {
        (Wanted::Restore { .. }, Some(index)) => HistoryWrite::Restore { id, index },
        (Wanted::Remove { .. }, index) => HistoryWrite::Remove { id, index },
        // `check_versions` gives a restore the index of its version; without one the
        // request would turn into the removal of every version.
        (Wanted::Restore { .. }, None) => {
            let message = format!(
                "(vault history restore): internal error, no version index for version {} of \
                 {:?}; nothing was changed",
                wanted.number().unwrap_or_default(),
                target.name
            );
            state.audit.record(AuditEvent {
                reason: Some("internal".to_owned()),
                approval: Some(approval.to_owned()),
                ..write_event(caller, AuditOutcome::Failed, &target)
            });
            return Err(ControlError::new(ErrorCode::Failed, message).with_reason("internal"));
        }
    };
    // What goes or comes back is what the dialog named: another write meanwhile can push
    // the oldest version out or shift the numbers, which would make the number name another
    // version.
    let unchanged = || {
        let now = vault
            .service
            .history(&found.id)
            .map_err(|error| format!("({}): {error}", wanted.operation()))?;
        if now == versions {
            return Ok(());
        }
        Err(format!(
            "({}): expected the {} version(s) of {:?} the dialog showed | received: it has {} \
             now, or other ones; nothing was changed, list them again with \
             `chaveiro vault history`",
            wanted.operation(),
            versions.len(),
            target.name,
            now.len()
        ))
    };
    let written = match vault.service.write_if_unchanged(&PlannedWrite::History(write), &unchanged)
    {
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
                wanted.operation(),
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
    // A restored SSH key item serves the key it had then.
    state.rebuild_keys();
    // How many versions the file has now, as the file the write left says.
    let kept = vault.service.history(&target.id.clone().unwrap_or_default()).map_or_else(
        |_| match wanted {
            Wanted::Restore { .. } => versions.len() + 1,
            Wanted::Remove { number: Some(_), .. } => versions.len().saturating_sub(1),
            Wanted::Remove { number: None, .. } => 0,
        },
        |after| after.len(),
    );
    state.audit.record(AuditEvent {
        approval: Some(approval.to_owned()),
        ..write_event(caller, AuditOutcome::Allowed, &target)
    });
    Ok(VaultHistoryWritten {
        item: target.name,
        number: match wanted {
            Wanted::Restore { number, .. } => Some(*number),
            Wanted::Remove { number, .. } => *number,
        },
        removed: match wanted {
            Wanted::Restore { .. } => 0,
            Wanted::Remove { number: Some(_), .. } => 1,
            Wanted::Remove { number: None, .. } => count(versions.len()),
        },
        versions: count(kept),
        sync_problem: written.sync_problem,
    })
}

/// The index of the version `wanted` names, or `None` for all of them, refusing what the
/// item's versions do not have: before the dialog, so that the user is never asked about a
/// change that cannot be made.
fn check_versions(
    wanted: &Wanted<'_>,
    item: &str,
    versions: &[HistoryVersion],
) -> Result<Option<usize>, Refusal> {
    let operation = wanted.operation();
    if versions.is_empty() {
        return Err(Refusal::new(
            "no-history",
            format!(
                "({operation}): expected an item with earlier versions | received: {item:?} \
                 has none"
            ),
        ));
    }
    let (Wanted::Restore { number, .. } | Wanted::Remove { number: Some(number), .. }) = wanted
    else {
        return Ok(None);
    };
    let unknown = || {
        Refusal::new(
            "unknown-version",
            format!(
                "({operation}): expected a version from 1 to {} of {item:?} | received: {number}; \
                 `chaveiro vault history` lists them",
                versions.len()
            ),
        )
    };
    let index = index_of(*number).filter(|index| *index < versions.len()).ok_or_else(unknown)?;
    // Restoring a version the item already equals would write nothing.
    let equals_the_item = versions.get(index).is_some_and(|version| version.differs.is_empty());
    if matches!(wanted, Wanted::Restore { .. }) && equals_the_item {
        return Err(Refusal::new(
            "nothing-to-change",
            format!(
                "({operation}): expected a version that differs from {item:?} | received: \
                 version {number}, which it already equals"
            ),
        ));
    }
    Ok(Some(index))
}

/// The fields a restore changes, in words for the dialog and the terminal.
fn field_words(differs: &[VaultHistoryField]) -> Vec<String> {
    differs
        .iter()
        .map(|field| match field {
            VaultHistoryField::Title => "title".to_owned(),
            VaultHistoryField::UserName => "user name".to_owned(),
            VaultHistoryField::Password => "password".to_owned(),
            VaultHistoryField::Url => "URL".to_owned(),
            VaultHistoryField::Notes => "notes".to_owned(),
            VaultHistoryField::Custom { name } => format!("field {name}"),
            VaultHistoryField::Attachment { name } => format!("attachment {name}"),
            VaultHistoryField::Tags => "tags".to_owned(),
            VaultHistoryField::Other => "other settings".to_owned(),
        })
        .collect()
}

/// `seconds` since the Unix epoch as RFC 3339 in UTC; `None` before 1970.
fn rfc3339_of(seconds: i64) -> Option<String> {
    let seconds = u64::try_from(seconds).ok()?;
    Some(rfc3339_utc(UNIX_EPOCH + Duration::from_secs(seconds)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_numbers_count_from_one_and_the_editor_from_zero() {
        assert_eq!(index_of(0), None, "(number 0): expected none, the protocol starts at 1");
        assert_eq!(index_of(1), Some(0));
        assert_eq!(index_of(3), Some(2));
        for number in 1..=5 {
            assert_eq!(index_of(number).map(number_of), Some(number), "(number {number})");
        }
    }

    #[test]
    fn a_field_is_worded_without_its_value() {
        let words = field_words(&[
            VaultHistoryField::Password,
            VaultHistoryField::UserName,
            VaultHistoryField::Custom { name: "Pin".into() },
            VaultHistoryField::Attachment { name: "a.txt".into() },
            VaultHistoryField::Other,
        ]);
        assert_eq!(
            words,
            ["password", "user name", "field Pin", "attachment a.txt", "other settings"]
        );
    }

    #[test]
    fn a_time_before_1970_is_no_time() {
        assert_eq!(rfc3339_of(-1), None);
        assert_eq!(rfc3339_of(0).as_deref(), Some("1970-01-01T00:00:00.000Z"));
    }
}
