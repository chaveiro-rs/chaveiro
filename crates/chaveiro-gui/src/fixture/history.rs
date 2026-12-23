// SPDX-License-Identifier: GPL-3.0-or-later

//! The history of the items of a KeePass fixture, and the recycle bin emptied for good:
//! what `vault-history` lists, what `vault-history-restore` changes, and `vault-trash-empty`,
//! answered as the agent answers them. `vault-history-remove` is a command of the CLI and
//! the window sends none.
//!
//! A scenario's `history.json` names, by item id, the earlier versions oldest first: when
//! each was saved and the fields it differs from the item in. A restore keeps the version
//! and puts the item as it was into the history as the newest one, with the fields that
//! changed, so restoring it again undoes it. Only field names and times pass through here,
//! never a value.
//!
//! The checks run in the agent's order and give its reasons: the kind of the vault, then
//! whether it is unlocked, then the item, then the version, then the dialog. An item whose
//! id `fixture.json` lists in `write_conflicts`, or `recycle-bin` for the recycle bin, fails
//! after the dialog, as when the file changed under the agent.

use std::collections::HashMap;

use chaveiro_core::audit::WritePurpose;
use chaveiro_proto::{
    AuditAction, AuditEvent, AuditOutcome, ErrorCode, Response, SecretText, VaultFieldValue,
    VaultHistory, VaultHistoryField, VaultHistoryVersion, VaultHistoryWritten, VaultKind,
    VaultState, VaultTrashEmptied,
};
use serde::Deserialize;

use super::{FixtureDaemon, refusal_for};
use crate::daemon::{DaemonError, Withdrawal};

/// What a scenario holds for the history of its items, by item id.
pub(super) type Histories = HashMap<String, Vec<EarlierVersion>>;

/// One earlier version of an item.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EarlierVersion {
    /// When it was saved, RFC 3339 in UTC; absent for a file that does not say.
    #[serde(default)]
    saved: Option<String>,
    /// What it differs from the item in. Empty for a version equal to the item.
    #[serde(default)]
    differs: Vec<VaultHistoryField>,
}

/// The name of the recycle bin in `write_conflicts`.
const RECYCLE_BIN: &str = "recycle-bin";

fn failed(reason: &str, message: String) -> DaemonError {
    refusal_for(ErrorCode::Failed, reason, message)
}

impl FixtureDaemon {
    /// Refuses a vault that is not a KeePass database, as the agent does. `what` says why
    /// the request is for a database.
    fn require_keepass_for(
        &self,
        operation: &str,
        what: &str,
    ) -> Result<chaveiro_proto::VaultStatus, DaemonError> {
        let vault = self.vault_status()?;
        if vault.kind == VaultKind::Keepass {
            return Ok(vault);
        }
        Err(failed(
            "not-a-keepass-database",
            format!(
                "({operation}): expected a KeePass database, where {what} | received: vault                  {:?}, a Bitwarden account; the web vault keeps its own",
                vault.server
            ),
        ))
    }

    /// Answers `vault-history-password`: a made-up value that names the item and the
    /// entry.
    pub(super) fn history_password(
        &self,
        asked: &str,
        number: u32,
    ) -> Result<Response, DaemonError> {
        let operation = "vault history show";
        self.require_state(VaultState::Unlocked, "release an entry of its history")?;
        let item = self.find_written(asked, operation, false)?;
        let kept = self.state().histories.get(&item.id).map_or(0, Vec::len);
        if number == 0 || usize::try_from(number).is_ok_and(|entry| entry > kept) {
            return Err(failed(
                "unknown-version",
                format!(
                    "({operation}): expected a history entry from 1 to {kept} | received: \
                     {number}"
                ),
            ));
        }
        Ok(Response::VaultField(VaultFieldValue {
            value: SecretText::new(format!("previous-password-{number}-of-{}", item.name)),
            field: format!("previous password {number}"),
            item: item.name,
            item_id: item.id,
            seconds_remaining: None,
        }))
    }

    /// Answers `vault-history`.
    pub(super) fn list_history(&self, asked: &str) -> Result<Response, DaemonError> {
        let operation = "vault history";
        self.require_state(VaultState::Unlocked, "list its history")?;
        let item = self.find_written(asked, operation, false)?;
        let state = self.state();
        let versions = state
            .histories
            .get(&item.id)
            .map(|held| {
                held.iter()
                    .zip(1_u32..)
                    .map(|(version, number)| VaultHistoryVersion {
                        number,
                        saved: version.saved.clone(),
                        differs: version.differs.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Response::VaultHistory(VaultHistory { id: item.id, item: item.name, versions }))
    }

    /// Answers `vault-history-restore`: the checks, the dialog, then the change in memory.
    pub(super) fn restore_history(
        &self,
        asked: &str,
        number: u32,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        let operation = "vault history restore";
        let purpose = &WritePurpose::RestoreHistory.to_string();
        self.require_keepass_for(operation, "its history is an entry's")?;
        self.require_state(VaultState::Unlocked, "write to it")?;
        let item = self.find_written(asked, operation, false)?;
        let held = self.state().histories.get(&item.id).cloned().unwrap_or_default();
        if held.is_empty() {
            return Err(failed(
                "no-history",
                format!(
                    "({operation}): expected an item with earlier versions | received: {:?} has \
                     none",
                    item.name
                ),
            ));
        }
        let index = usize::try_from(number)
            .ok()
            .and_then(|number| number.checked_sub(1))
            .filter(|index| *index < held.len())
            .ok_or_else(|| {
                failed(
                    "unknown-version",
                    format!(
                        "({operation}): expected a version from 1 to {} of {:?} | received: \
                         {number}; `chaveiro vault history` lists them",
                        held.len(),
                        item.name
                    ),
                )
            })?;
        let restored = held.get(index).map(|version| version.differs.clone()).unwrap_or_default();
        if restored.is_empty() {
            return Err(failed(
                "nothing-to-change",
                format!(
                    "({operation}): expected a version that differs from {:?} | received: version \
                     {number} is the same",
                    item.name
                ),
            ));
        }
        self.ask_in_dialog(operation, purpose, &item.name, withdrawal)?;
        if self.scenario.write_conflicts.contains(&item.id) {
            self.record_audit(AuditEvent {
                subject: Some(item.name.clone()),
                subject_id: Some(item.id.clone()),
                purpose: Some(purpose.to_owned()),
                reason: Some("conflict".to_owned()),
                approval: Some("confirm".to_owned()),
                ..AuditEvent::new(AuditAction::Write, AuditOutcome::Failed)
            });
            return Err(failed(
                "conflict",
                format!(
                    "({operation}): expected the database as this device last read it | \
                     received: a newer one; nothing was written; `chaveiro vault sync` brings \
                     the newer one, then run the command again"
                ),
            ));
        }
        let versions = {
            let mut state = self.state();
            let versions = state.histories.entry(item.id.clone()).or_default();
            // The item as it was goes in last, differing from the restored one in the same
            // fields; the restored version now equals the item.
            if let Some(version) = versions.get_mut(index) {
                version.differs.clear();
            }
            versions.push(EarlierVersion {
                saved: Some(chaveiro_proto::rfc3339_utc(std::time::SystemTime::now())),
                differs: restored,
            });
            u32::try_from(versions.len()).unwrap_or(u32::MAX)
        };
        self.publish_vault(chaveiro_proto::VaultChange::Replaced);
        self.record_audit(AuditEvent {
            subject: Some(item.name.clone()),
            subject_id: Some(item.id),
            purpose: Some(purpose.to_owned()),
            approval: Some("confirm".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Allowed)
        });
        Ok(Response::VaultHistoryWritten(VaultHistoryWritten {
            item: item.name,
            number: Some(number),
            removed: 0,
            versions,
            sync_problem: self.scenario.sync_problem.clone(),
        }))
    }

    /// Answers `vault-delete`: the checks, the dialog, then the item gone from memory.
    pub(super) fn delete_trashed(
        &self,
        asked: &str,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        let operation = "vault trash delete";
        let purpose = &WritePurpose::Delete.to_string();
        let vault = self.vault_status()?;
        if vault.kind == VaultKind::Keepass {
            return Err(failed(
                "not-a-server-account",
                format!(
                    "({operation}): expected a Bitwarden account | received: vault {:?}, a \
                     KeePass database",
                    vault.server
                ),
            ));
        }
        self.require_state(VaultState::Unlocked, "write to it")?;
        let item = self.find_written(asked, operation, true)?;
        self.ask_in_dialog(operation, purpose, &item.name, withdrawal)?;
        {
            let mut state = self.state();
            state.trash.retain(|kept| kept.id != item.id);
            state.secrets.remove(&item.id);
        }
        self.publish_vault(chaveiro_proto::VaultChange::Replaced);
        self.record_audit(AuditEvent {
            subject: Some(item.name.clone()),
            subject_id: Some(item.id.clone()),
            purpose: Some(purpose.to_owned()),
            approval: Some("confirm".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Allowed)
        });
        Ok(Response::VaultWritten(chaveiro_proto::VaultWritten {
            item: item.name,
            item_id: item.id,
            sync_problem: self.scenario.sync_problem.clone(),
            deleted_for_good: true,
        }))
    }

    /// Answers `vault-trash-empty`: the checks, the dialog, then the bin emptied in memory.
    pub(super) fn empty_trash(
        &self,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        let operation = "vault trash empty";
        let purpose = &WritePurpose::EmptyTrash.to_string();
        let vault = self.vault_status()?;
        self.require_state(VaultState::Unlocked, "write to it")?;
        let (items, folders) = {
            let state = self.state();
            (state.trash.len(), state.folders.bin_count())
        };
        if items == 0 && folders == 0 {
            return Err(failed(
                "nothing-to-empty",
                format!(
                    "({operation}): expected something in the recycle bin | received: it is \
                     empty"
                ),
            ));
        }
        self.ask_in_dialog(operation, purpose, "recycle bin", withdrawal)?;
        if self.scenario.write_conflicts.iter().any(|name| name == RECYCLE_BIN) {
            self.record_audit(AuditEvent {
                subject: Some(vault.server),
                purpose: Some(purpose.to_owned()),
                reason: Some("conflict".to_owned()),
                approval: Some("confirm".to_owned()),
                ..AuditEvent::new(AuditAction::Write, AuditOutcome::Failed)
            });
            return Err(failed(
                "conflict",
                format!(
                    "({operation}): expected the database as this device last read it | \
                     received: a newer one; nothing was written; `chaveiro vault sync` brings \
                     the newer one, then run the command again"
                ),
            ));
        }
        {
            let mut state = self.state();
            let gone: Vec<String> = state.trash.drain(..).map(|item| item.id).collect();
            for id in gone {
                state.secrets.remove(&id);
                state.histories.remove(&id);
            }
            state.folders.empty_bin();
        }
        self.publish_vault(chaveiro_proto::VaultChange::Replaced);
        self.record_audit(AuditEvent {
            subject: Some(vault.server),
            purpose: Some(purpose.to_owned()),
            approval: Some("confirm".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Allowed)
        });
        Ok(Response::VaultTrashEmptied(VaultTrashEmptied {
            items: u32::try_from(items).unwrap_or(u32::MAX),
            folders: u32::try_from(folders).unwrap_or(u32::MAX),
            sync_problem: self.scenario.sync_problem.clone(),
            left: 0,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use chaveiro_proto::Request;

    use super::super::Scenario;
    use super::*;
    use crate::daemon::Daemon;

    const INTRANET: &str = "6e1a0c01-3b7d-4f20-8a11-c0d2e4f60a01";
    const PAYROLL: &str = "6e1a0c02-3b7d-4f20-8a11-c0d2e4f60a02";

    /// The `keepass` scenario with dialogs that answer at once.
    fn keepass_daemon(adjust: impl FnOnce(&mut Scenario)) -> FixtureDaemon {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass");
        FixtureDaemon::with_scenario(&directory, |scenario| {
            scenario.dialog_ms = 0;
            adjust(scenario);
        })
        .unwrap_or_else(|message| {
            panic!("(fixture keepass): expected it to open | received: {message}")
        })
    }

    fn history(item: &str) -> Request {
        Request::VaultHistory { item: item.into(), prompt: false }
    }

    fn restore(item: &str, number: u32) -> Request {
        Request::VaultHistoryRestore { item: item.into(), number }
    }

    fn listed(daemon: &FixtureDaemon, item: &str) -> VaultHistory {
        match daemon.call(&history(item)) {
            Ok(Response::VaultHistory(listed)) => listed,
            other => panic!("(vault-history {item}): expected the versions | received: {other:?}"),
        }
    }

    /// The reason of the refusal `request` gets.
    fn refused_with(daemon: &FixtureDaemon, request: &Request) -> String {
        match daemon.call(request) {
            Err(DaemonError::Refused(error)) => error.reason.unwrap_or_default(),
            other => panic!("({}): expected a refusal | received: {other:?}", request.name()),
        }
    }

    #[test]
    fn the_history_lists_each_version_with_its_time_and_the_fields_it_differs_in() {
        let listed = listed(&keepass_daemon(|_| {}), INTRANET);
        assert_eq!(listed.item, "Intranet");
        let rows: Vec<(u32, bool, usize)> = listed
            .versions
            .iter()
            .map(|version| (version.number, version.saved.is_some(), version.differs.len()))
            .collect();
        assert_eq!(
            rows,
            [(1, true, 2), (2, true, 1)],
            "(history of Intranet): expected two versions, oldest first, numbered from 1"
        );
    }

    #[test]
    fn an_item_never_changed_has_an_empty_history_and_an_unknown_item_is_refused() {
        let daemon = keepass_daemon(|_| {});
        assert!(listed(&daemon, "deploy").versions.is_empty());
        assert_eq!(refused_with(&daemon, &history("nowhere")), "unknown-item");
    }

    #[test]
    fn a_bitwarden_vault_refuses_the_history_with_the_agents_reason() {
        let daemon = FixtureDaemon::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("vault"),
        )
        .unwrap_or_else(|message| panic!("(fixture vault): expected it to open | {message}"));
        assert_eq!(
            refused_with(&daemon, &restore("GitHub", 1)),
            "not-a-keepass-database",
            "(restore): expected the agent's reason for a Bitwarden account"
        );
    }

    #[test]
    fn a_restore_puts_the_item_as_it_was_into_the_history_and_equals_the_version() {
        let daemon = keepass_daemon(|_| {});
        let Ok(Response::VaultHistoryWritten(written)) = daemon.call(&restore(INTRANET, 1)) else {
            panic!("(restore): expected the change written");
        };
        assert_eq!(
            (written.item.as_str(), written.number, written.removed, written.versions),
            ("Intranet", Some(1), 0, 3),
            "(restore answer): expected the version and the new count"
        );
        let after = listed(&daemon, INTRANET);
        let differs: Vec<usize> =
            after.versions.iter().map(|version| version.differs.len()).collect();
        assert_eq!(
            differs,
            [0, 1, 2],
            "(history after): expected version 1 equal to the item and the old item last"
        );
        assert_eq!(
            refused_with(&daemon, &restore(INTRANET, 1)),
            "nothing-to-change",
            "(restore again): expected the equal version refused"
        );
    }

    #[test]
    fn a_restore_is_refused_before_the_dialog_for_each_wrong_ask() {
        let daemon = keepass_daemon(|_| {});
        for (request, reason) in [
            (restore("deploy", 1), "no-history"),
            (restore(INTRANET, 0), "unknown-version"),
            (restore(INTRANET, 3), "unknown-version"),
            (restore("nowhere", 1), "unknown-item"),
        ] {
            assert_eq!(refused_with(&daemon, &request), reason, "(restore {request:?})");
        }
        assert_eq!(
            daemon.state().write_dialogs,
            0,
            "(refusals): expected none of them to open the dialog"
        );
    }

    #[test]
    fn a_conflicting_restore_fails_after_the_dialog_and_changes_nothing() {
        let daemon = keepass_daemon(|scenario| scenario.write_conflicts = vec![PAYROLL.to_owned()]);
        assert_eq!(refused_with(&daemon, &restore(PAYROLL, 1)), "conflict");
        assert_eq!(daemon.state().write_dialogs, 1, "(conflict): expected the dialog answered");
        assert_eq!(
            listed(&daemon, PAYROLL).versions.len(),
            1,
            "(conflict): expected no new version"
        );
    }

    #[test]
    fn emptying_the_bin_deletes_its_items_and_folders_and_counts_them() {
        let daemon = keepass_daemon(|_| {});
        let Ok(Response::VaultTrashEmptied(emptied)) = daemon.call(&Request::VaultTrashEmpty)
        else {
            panic!("(empty): expected the bin emptied");
        };
        assert_eq!((emptied.items, emptied.folders), (2, 1), "(counts): {emptied:?}");
        match daemon.call(&Request::VaultTrashed { search: None, prompt: false }) {
            Ok(Response::VaultItems { items }) => {
                assert!(items.is_empty(), "(trash after): expected nothing | received: {items:?}");
            }
            other => panic!("(vault-trashed): expected items | received: {other:?}"),
        }
        match daemon.call(&Request::VaultFolders { prompt: false }) {
            Ok(Response::VaultFolders { folders }) => {
                assert!(
                    folders.iter().all(|folder| !folder.trashed),
                    "(folders after): expected none in the bin | received: {folders:?}"
                );
            }
            other => panic!("(vault-folders): expected folders | received: {other:?}"),
        }
        assert_eq!(
            refused_with(&daemon, &Request::VaultTrashEmpty),
            "nothing-to-empty",
            "(empty again): expected the empty bin refused"
        );
    }

    /// The window titles the record of an emptied bin by its purpose and the database.
    #[test]
    fn an_emptied_bin_is_recorded_as_the_agent_records_it() {
        let daemon = keepass_daemon(|_| {});
        daemon.call(&Request::VaultTrashEmpty).unwrap();
        let Ok(Response::AuditTail { records }) = daemon.call(&Request::AuditTail { limit: 1 })
        else {
            panic!("(audit-tail): expected records");
        };
        let database = daemon.vault_status().unwrap().server;
        let recorded: Vec<_> = records
            .iter()
            .map(|record| (record.event.purpose.as_deref(), record.event.subject.as_deref()))
            .collect();
        assert_eq!(recorded, [(Some("empty trash"), Some(database.as_str()))], "(newest record)");
    }

    #[test]
    fn a_conflicting_emptying_deletes_nothing() {
        let daemon =
            keepass_daemon(|scenario| scenario.write_conflicts = vec![RECYCLE_BIN.to_owned()]);
        assert_eq!(refused_with(&daemon, &Request::VaultTrashEmpty), "conflict");
        match daemon.call(&Request::VaultTrashed { search: None, prompt: false }) {
            Ok(Response::VaultItems { items }) => assert_eq!(items.len(), 2),
            other => panic!("(vault-trashed): expected items | received: {other:?}"),
        }
    }

    #[test]
    fn an_agent_older_than_the_history_does_not_know_its_requests() {
        let daemon = keepass_daemon(|scenario| scenario.without_item_types = true);
        for request in [history(INTRANET), restore(INTRANET, 1), Request::VaultTrashEmpty] {
            match daemon.call(&request) {
                Err(DaemonError::Refused(error)) => assert_eq!(
                    error.code,
                    ErrorCode::UnknownRequest,
                    "({}): expected the old agent's answer",
                    request.name()
                ),
                other => panic!("({}): expected a refusal | received: {other:?}", request.name()),
            }
        }
    }
}
