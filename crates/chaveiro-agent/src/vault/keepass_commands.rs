// SPDX-License-Identifier: GPL-3.0-or-later

//! The KeePass commands of the control channel: a new database file, and a new master key
//! for the database the vault is.
//!
//! Both ask for a new password in the daemon's own dialog, which has it typed twice, or in
//! the client's terminal, which does the same; it never travels on the control channel.
//! What can be refused without the user (a path that is taken, a key file that does not
//! read, a vault that is not a KeePass database) is refused before anything is asked.

use std::fs;
use std::path::Path;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink, WritePurpose};
use chaveiro_platform::safe_replace::SystemSteps;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, KeepassCreated, KeepassKeyChanged, SourceOperation};
use chaveiro_ssh::agent::{Judgement, QuestionOutcome};
use zeroize::Zeroizing;

use super::commands::{
    caller_event, judge_master_password, logged_out, not_answered, not_for_this_vault, open_vault,
    record_question,
};
use super::items::Refusal;
use super::keepass::{
    NewDatabaseFile, check_key_file, check_key_file_for, check_new_database, create_database,
    make_key_file, new_database_key_derivation,
};
use super::write::{check_stayed_open, write_failure};
use super::{KeyChangeError, KeyFileChange, MasterKeyChange, QuickUnlockStatus, VaultState};
use crate::control::Caller;
use crate::daemon::DaemonState;

/// What the dialog says when the new password is empty.
const EMPTY_NEW_PASSWORD: prompt::Rejection = prompt::Rejection::EmptyNewPassword;

/// A record about the database at `path`, on behalf of `caller`.
fn database_event(
    outcome: AuditOutcome,
    path: &str,
    purpose: WritePurpose<'_>,
    caller: &Caller<'_>,
) -> AuditEvent {
    caller_event(
        AuditEvent {
            // The whole path: the dialog cuts it to fit, the log does not.
            subject: Some(path.to_owned()),
            purpose: Some(purpose.to_string()),
            ..AuditEvent::new(AuditAction::Write, outcome)
        },
        caller,
    )
}

/// A refusal before anything was asked, for `operation`.
fn refused(operation: &str, reason: &str) -> ControlError {
    ControlError::new(ErrorCode::Failed, format!("({operation}): {reason}")).with_reason("refused")
}

/// Answers `vault-keepass-create`: asks for the new master password and creates the
/// database. Needs no vault.
pub(crate) fn create(
    state: &DaemonState,
    caller: &Caller<'_>,
    path: &str,
    key_file: Option<&str>,
) -> Result<KeepassCreated, ControlError> {
    const OPERATION: &str = "vault keepass create";
    let new = NewDatabaseFile { path: Path::new(path), key_file: key_file.map(Path::new) };
    check_new_database(&new).map_err(|reason| refused(OPERATION, &reason))?;
    let key_file_new = new.key_file.is_some_and(|file| fs::symlink_metadata(file).is_err());
    let question = caller.question(
        prompt::Ask::NewPassword,
        crate::vault::database_subject(path),
        prompt::Action::CreateDatabase {
            key_file: key_file.map(str::to_owned),
            key_file_new,
            key_derivation: new_database_key_derivation(),
        },
        None,
        // The file a vault reads whose source the user has not approved: the new password
        // would protect a database someone else chose.
        state.unapproved_source_of_database(Path::new(path)),
    );
    let mut created = None;
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            let password = response.secret.as_ref().map_or("", prompt::Secret::expose);
            if password.is_empty() {
                return Judgement::Retry(EMPTY_NEW_PASSWORD.into());
            }
            // The derivation and the write, while the dialog waits: a failure shows in it.
            match create_database(&new, password, &SystemSteps::new()) {
                Ok(done) => {
                    created = Some(done);
                    Judgement::Accept
                }
                Err(reason) => Judgement::Stop(reason),
            }
        });
    match created {
        Some(done) if outcome == QuestionOutcome::Accepted => {
            state.audit.record(AuditEvent {
                approval: Some("new-password".to_owned()),
                ..database_event(AuditOutcome::Allowed, path, WritePurpose::CreateDatabase, caller)
            });
            Ok(KeepassCreated {
                path: path.to_owned(),
                key_file: key_file.map(str::to_owned),
                key_file_created: done.key_file_created,
                key_derivation: done.key_derivation,
            })
        }
        _ => {
            record_question(state, &outcome, |outcome| {
                database_event(outcome, path, WritePurpose::CreateDatabase, caller)
            });
            let asker = state.agent.prompter_with(caller.terminal);
            Err(not_answered(OPERATION, "a new master password", outcome, asker))
        }
    }
}

/// What `vault-keepass-change-key` asks for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeyChangeRequest<'a> {
    pub(crate) key_file: Option<&'a str>,
    pub(crate) remove_key_file: bool,
    pub(crate) keep_password: bool,
}

impl KeyChangeRequest<'_> {
    /// Why the request changes nothing or contradicts itself.
    fn problem(&self) -> Option<&'static str> {
        if self.remove_key_file && self.key_file.is_some() {
            return Some(
                "expected a new key file or none | received: both a key file and its removal",
            );
        }
        if self.keep_password && self.key_file.is_none() && !self.remove_key_file {
            return Some(
                "expected something to change | received: the password kept and the key file \
                 too; name a key file, or remove it",
            );
        }
        None
    }
}

/// Answers `vault-keepass-change-key`: asks for the current master password, then for the
/// new one unless it stays, and saves the database under the new key.
pub(crate) fn change_key(
    state: &DaemonState,
    caller: &Caller<'_>,
    request: KeyChangeRequest<'_>,
) -> Result<KeepassKeyChanged, ControlError> {
    const OPERATION: &str = "vault keepass change-key";
    let vault = open_vault(state, caller)?;
    if !vault.service.capabilities().key_change {
        return Err(not_for_this_vault(vault, SourceOperation::ChangeKey));
    }
    if let Some(problem) = request.problem() {
        return Err(ControlError::new(ErrorCode::Malformed, format!("({OPERATION}): {problem}")));
    }
    if let Some(key_file) = request.key_file {
        // Before anything is asked: a key file that is the database locks the user out.
        check_key_file_for(Path::new(key_file), Path::new(&vault.source))
            .and_then(|()| check_key_file(Path::new(key_file)))
            .map_err(|reason| refused(OPERATION, &reason))?;
    }
    match vault.service.state() {
        VaultState::Unlocked { .. } => {}
        VaultState::Locked { .. } => {
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to change its master key | \
                     received: locked; unlock it first",
                    vault.source
                ),
            ));
        }
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "change its master key")),
    }
    let times_closed = vault.service.times_closed();
    let path = vault.source.clone();
    let key_file_new = request.key_file.is_some_and(|file| fs::symlink_metadata(file).is_err());
    let question = |ask| {
        caller.question(
            ask,
            crate::vault::database_subject(&path),
            prompt::Action::ChangeMasterKey {
                new_password: !request.keep_password,
                key_file: request.key_file.map(str::to_owned),
                key_file_new,
                remove_key_file: request.remove_key_file,
            },
            state.vault_name_for_dialog(vault),
            vault.service.unapproved_source(),
        )
    };
    let not_approved = |outcome: QuestionOutcome, wanted: &str| {
        record_question(state, &outcome, |outcome| {
            database_event(outcome, &path, WritePurpose::ChangeMasterKey, caller)
        });
        let asker = state.agent.prompter_with(caller.terminal);
        not_answered(OPERATION, wanted, outcome, asker)
    };

    // The current password first: it proves the change is the user's, and a kept password
    // is part of the new key.
    let mut current = Zeroizing::new(String::new());
    let outcome = state.agent.ask_question(
        question(prompt::Ask::MasterPassword),
        caller.terminal,
        caller.hung_up,
        &mut |response| {
            let judged = judge_master_password(vault, response);
            if judged == Judgement::Accept {
                let typed = response.secret.as_ref().map_or("", prompt::Secret::expose);
                typed.clone_into(&mut *current);
            }
            judged
        },
    );
    if outcome != QuestionOutcome::Accepted {
        return Err(not_approved(outcome, "the current master password"));
    }
    // Held sealed while the dialog for the new one is open, and no longer than the vault
    // stays unlocked.
    let waiting = vault
        .service
        .seal_while_waiting(current.as_bytes())
        .map_err(|error| refused(OPERATION, &error.to_string()))?;
    drop(current);
    let mut new_password: Option<Zeroizing<String>> = None;
    if !request.keep_password {
        let outcome = state.agent.ask_question(
            question(prompt::Ask::NewPassword),
            caller.terminal,
            caller.hung_up,
            &mut |response| {
                let typed = response.secret.as_ref().map_or("", prompt::Secret::expose);
                if typed.is_empty() {
                    return Judgement::Retry(EMPTY_NEW_PASSWORD.into());
                }
                new_password = Some(Zeroizing::new(typed.to_owned()));
                Judgement::Accept
            },
        );
        if outcome != QuestionOutcome::Accepted {
            return Err(not_approved(outcome, "a new master password"));
        }
    }

    let opened = check_stayed_open(vault, OPERATION, times_closed).and_then(|()| {
        waiting.open().map_err(|error| {
            Refusal::new("vault-locked", format!("({OPERATION}): {error}; nothing was written"))
        })
    });
    let current = opened.map_err(|refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            approval: Some("master-password".to_owned()),
            ..database_event(AuditOutcome::Refused, &path, WritePurpose::ChangeMasterKey, caller)
        });
        refusal.into_error()
    })?;

    // Typed as text, so this does not fail.
    let current_password = std::str::from_utf8(&current)
        .map_err(|error| refused(OPERATION, &format!("(master password): {error}")))?;

    // An envelope no unlock would accept, or no place for one, was not on to begin with.
    let quick_unlock_was_on = matches!(
        vault.service.quick_unlock_status(&state.quick_unlock_settings(&vault.name).limits),
        Ok(QuickUnlockStatus::Enrolled { .. })
    );
    let key_file = request.key_file.map(Path::new);
    let key_file_created = match key_file {
        Some(file) => make_key_file(file, &SystemSteps::new()).map_err(|reason| {
            state.audit.record(AuditEvent {
                reason: Some("unavailable".to_owned()),
                ..database_event(AuditOutcome::Failed, &path, WritePurpose::ChangeMasterKey, caller)
            });
            ControlError::new(
                ErrorCode::Failed,
                format!("({OPERATION}): {reason}; the master key is unchanged"),
            )
        })?,
        None => false,
    };
    let change = MasterKeyChange {
        current_password,
        new_password: new_password.as_deref().map(String::as_str),
        key_file: match (key_file, request.remove_key_file) {
            (Some(file), _) => KeyFileChange::Use(file),
            (None, true) => KeyFileChange::Remove,
            (None, false) => KeyFileChange::Keep,
        },
    };
    let changed = match vault.service.change_master_key(&change) {
        Ok(changed) => changed,
        Err(KeyChangeError { error, nothing_written }) => {
            let (reason, mut failure) =
                write_failure(OPERATION, &vault.source, vault.kind, None, &error, &|next| {
                    vault.command(next)
                });
            if key_file_created && let Some(file) = key_file {
                if nothing_written {
                    // Made for a key the database proved not to take.
                    let _ = fs::remove_file(file);
                } else {
                    // The file may hold the new key now, and opens with nothing else.
                    failure.message.push_str(&format!(
                        "; the key file {} made for the new key is kept: the database may \
                         need it now",
                        file.display()
                    ));
                }
            }
            state.audit.record(AuditEvent {
                reason: Some(reason.to_owned()),
                ..database_event(AuditOutcome::Failed, &path, WritePurpose::ChangeMasterKey, caller)
            });
            return Err(failure);
        }
    };
    state.audit.record(AuditEvent {
        approval: Some("master-password".to_owned()),
        ..database_event(AuditOutcome::Allowed, &path, WritePurpose::ChangeMasterKey, caller)
    });
    vault
        .key_file_in_use
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone_from(&changed.key_file);
    if changed.locked {
        // The next unlock offers the new key, and the baseline is sealed with it then.
        state.rebuild_keys();
    } else {
        state.reseal_baseline_after_key_change();
    }
    Ok(KeepassKeyChanged {
        path,
        password_changed: !request.keep_password,
        key_file: changed.key_file.map(|file| file.display().to_string()),
        key_file_changed: changed.key_file_changed,
        key_file_created,
        quick_unlock_turned_off: quick_unlock_was_on,
        vault_locked: changed.locked,
        old_copies: changed.old_copies.map(|directory| directory.display().to_string()),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use chaveiro_platform::safe_replace::ReplaceSteps;

    use chaveiro_kdbx::CompositeKey;
    use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestGroup, database_xml};
    use chaveiro_proto::{Request, Response};
    use chaveiro_ssh::agent::Requester;

    use super::*;
    use crate::control::respond;
    use crate::daemon::tests::{KEEPASS_VAULT_SECTION, Sandbox, config_with_key};
    use crate::daemon::{Daemon, Replacements};
    use crate::test_support::freed_memory::following_live_blocks;
    use crate::test_support::{
        DialogAnswer, ScriptedDialog, client_caller, start_with, stop, wait_until,
    };
    use crate::vault::VaultAccount as _;
    use crate::vault::keepass::{KeePassAccount, KeePassLocation};

    const OLD_PASSWORD: &str = "old password";

    /// A daemon whose vault is a database of one login under [`OLD_PASSWORD`], unlocked
    /// unless `locked`, with the dialog answering `answers`.
    struct DatabaseDaemon {
        daemon: Daemon,
        dialog: ScriptedDialog,
        database: PathBuf,
        sandbox: Sandbox,
    }

    /// The account of `database`, keeping its copies under `cache`.
    fn account_of(database: &Path, cache: &Path) -> KeePassAccount {
        let location = KeePassLocation {
            database: database.to_owned(),
            key_file: None,
            accept_weak_kdf: true,
        };
        KeePassAccount::open(location, cache)
    }

    /// A daemon on `sandbox` whose only vault is `account`, asking through `dialog`.
    fn start_over(sandbox: &Sandbox, dialog: &ScriptedDialog, account: KeePassAccount) -> Daemon {
        let replacements =
            Replacements { vault_account: Some(Box::new(account)), ..Replacements::default() };
        start_with(sandbox, dialog, replacements)
    }

    impl DatabaseDaemon {
        fn start(label: &str, answers: &[DialogAnswer], locked: bool) -> Self {
            Self::start_saving_with(label, answers, locked, None)
        }

        /// [`Self::start`], with the database put in place by `steps` when it is saved.
        fn start_saving_with(
            label: &str,
            answers: &[DialogAnswer],
            locked: bool,
            steps: Option<Arc<dyn ReplaceSteps + Send + Sync>>,
        ) -> Self {
            let config = format!("{}{KEEPASS_VAULT_SECTION}", config_with_key("work"));
            let sandbox = Sandbox::new(label, &config);
            let database = sandbox.options.home.join("work.kdbx");
            let writer = Kdbx4Writer::new();
            let root = TestGroup {
                uuid: [1; 16],
                name: "Root".into(),
                entries: vec![TestEntry::login(1, "alpha", "a", "a")],
                groups: Vec::new(),
            };
            let xml = database_xml("Written", None, &root, &mut writer.protector());
            let key = CompositeKey::new(Some(OLD_PASSWORD), None).unwrap();
            fs::write(&database, writer.write(&key, &xml)).unwrap();
            let mut account = account_of(&database, &sandbox.options.paths.cache_dir);
            if let Some(steps) = steps {
                account = account.with_replace_steps(steps);
            }
            if !locked {
                account.unlock(OLD_PASSWORD).unwrap();
            }
            let dialog = ScriptedDialog::answering(answers);
            let daemon = start_over(&sandbox, &dialog, account);
            Self { daemon, dialog, database, sandbox }
        }

        /// Stops the daemon and starts it again over the same files, with the vault
        /// unlocked by `password`, as a restart and the first unlock after it do.
        fn restarted_unlocked_with(self, password: &str) -> Self {
            let Self { daemon, dialog, database, sandbox } = self;
            stop(daemon);
            let mut account = account_of(&database, &sandbox.options.paths.cache_dir);
            account.unlock(password).unwrap();
            let daemon = start_over(&sandbox, &dialog, account);
            Self { daemon, dialog, database, sandbox }
        }

        fn respond(&self, request: &Request) -> Response {
            let requester = Requester::default();
            respond(self.daemon.state(), request, &client_caller(&requester))
        }

        /// The write records of the audit log.
        fn audit(&self) -> Vec<String> {
            fs::read_to_string(self.sandbox.options.paths.audit_log())
                .unwrap_or_default()
                .lines()
                .filter(|line| line.contains(r#""action":"write""#))
                .map(str::to_owned)
                .collect()
        }

        fn opens_with(&self, password: &str) -> bool {
            let cache = self.sandbox.options.home.join("check-cache");
            let mut account = account_of(&self.database, &cache);
            account.unlock(password).is_ok()
        }
    }

    #[test]
    fn a_new_database_is_asked_for_in_the_dialog_retried_when_empty_and_recorded() {
        let daemon = DatabaseDaemon::start(
            "keepass-create",
            &[DialogAnswer::Secret(""), DialogAnswer::Secret("new password")],
            true,
        );
        let path = daemon.sandbox.options.home.join("new.kdbx");
        let key_file = daemon.sandbox.options.home.join("new.keyx");
        let request = Request::VaultKeepassCreate {
            path: path.display().to_string(),
            key_file: Some(key_file.display().to_string()),
        };

        let answer = daemon.respond(&request);

        let Response::KeepassCreated(created) = &answer else {
            panic!("(vault-keepass-create): expected keepass-created | received: {answer:?}");
        };
        assert!(
            created.key_file_created && created.key_derivation.starts_with("Argon2id"),
            "(answer): expected a key file made and Argon2id | received: {created:?}"
        );
        let shown = daemon.dialog.shown();
        let Some(first) = shown.first() else {
            panic!("(dialog): expected the new password asked for | received: nothing shown");
        };
        assert_eq!(
            (first.ask, &first.subject),
            (
                prompt::Ask::NewPassword,
                &crate::vault::database_subject(&path.display().to_string())
            ),
            "(dialog): (ask, subject)"
        );
        assert!(
            matches!(&first.action, prompt::Action::CreateDatabase { key_file_new: true, .. }),
            "(dialog action): expected a new database with a key file made now | received: {:?}",
            first.action
        );
        let mut account = KeePassAccount::open(
            KeePassLocation {
                database: path.clone(),
                key_file: Some(key_file),
                accept_weak_kdf: false,
            },
            &daemon.sandbox.options.home.join("new-cache"),
        );
        account.unlock("new password").unwrap();
        let audit = daemon.audit();
        assert!(
            audit.len() == 1
                && audit[0].contains(r#""outcome":"allowed""#)
                && audit[0].contains(r#""purpose":"create database""#)
                && audit[0].contains(r#""approval":"new-password""#),
            "(audit): expected one allowed write to create a database | received: {audit:?}"
        );
    }

    #[test]
    fn a_new_database_over_an_existing_file_is_refused_before_anything_is_asked() {
        let daemon = DatabaseDaemon::start("keepass-create-taken", &[], true);
        let before = fs::read(&daemon.database).unwrap();
        let request = Request::VaultKeepassCreate {
            path: daemon.database.display().to_string(),
            key_file: None,
        };

        let answer = daemon.respond(&request);

        let Response::Error(error) = &answer else {
            panic!("(taken path): expected an error | received: {answer:?}");
        };
        assert!(
            error.code == ErrorCode::Failed
                && error.message.contains("expected a path where nothing is"),
            "(taken path): expected the refusal | received: {error:?}"
        );
        assert!(daemon.dialog.shown().is_empty(), "(taken path): expected no dialog");
        assert_eq!(fs::read(&daemon.database).unwrap(), before, "(taken path): file untouched");
    }

    #[test]
    fn a_key_change_asks_the_current_password_then_the_new_one_and_opens_only_with_it() {
        let daemon = DatabaseDaemon::start(
            "keepass-change-key",
            &[
                DialogAnswer::Secret("not it"),
                DialogAnswer::Secret(OLD_PASSWORD),
                DialogAnswer::Secret("brand new"),
            ],
            false,
        );
        let request = Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: false,
            keep_password: false,
        };

        let answer = daemon.respond(&request);

        let Response::KeepassKeyChanged(changed) = &answer else {
            panic!(
                "(vault-keepass-change-key): expected keepass-key-changed | received: {answer:?}"
            );
        };
        assert!(
            changed.password_changed
                && changed.key_file.is_none()
                && !changed.key_file_changed
                && !changed.quick_unlock_turned_off
                && !changed.vault_locked,
            "(answer): expected the password alone changed | received: {changed:?}"
        );
        let asks: Vec<prompt::Ask> = daemon.dialog.shown().iter().map(|shown| shown.ask).collect();
        // The wrong current password is asked again in the same dialog.
        assert_eq!(
            asks,
            [prompt::Ask::MasterPassword, prompt::Ask::NewPassword],
            "(dialogs): the current password, then the new one"
        );
        assert!(daemon.opens_with("brand new"), "(file): expected the new password to open it");
        assert!(!daemon.opens_with(OLD_PASSWORD), "(file): expected the old password refused");
        let audit = daemon.audit();
        assert!(
            audit.len() == 1
                && audit[0].contains(r#""purpose":"change master key""#)
                && audit[0].contains(r#""approval":"master-password""#),
            "(audit): expected one allowed change of master key | received: {audit:?}"
        );
        // The vault stays unlocked under the new key.
        let status = daemon.respond(&Request::VaultStatus);
        assert!(
            matches!(&status, Response::Vault(vault) if vault.state == chaveiro_proto::VaultState::Unlocked),
            "(vault after the change): expected unlocked | received: {status:?}"
        );
    }

    const NEW_PASSWORD_ONLY: Request = Request::VaultKeepassChangeKey {
        key_file: None,
        remove_key_file: false,
        keep_password: false,
    };

    /// Regression: the current master password stayed in the clear while the dialog for the
    /// new one was open.
    #[test]
    fn a_key_change_holds_no_current_password_while_it_asks_for_the_new_one() {
        let daemon = DatabaseDaemon::start(
            "keepass-change-key-held",
            &[DialogAnswer::Secret(OLD_PASSWORD), DialogAnswer::Secret("brand new")],
            false,
        );
        let held = daemon.dialog.copies_held_while_open(OLD_PASSWORD, 2);

        let answer = following_live_blocks(|| daemon.respond(&NEW_PASSWORD_ONLY));

        assert!(matches!(&answer, Response::KeepassKeyChanged(_)), "(change): {answer:?}");
        assert_eq!(
            *held.lock().unwrap(),
            [0, 0],
            "(copies of the current password held in each dialog): expected none"
        );
        assert!(daemon.opens_with("brand new"), "(file): expected the new password to open it");
    }

    /// Whether the vault takes writes is looked at once, as the agent starts. A key change
    /// looks at the file as it is now, so it does not wait for a restart.
    #[test]
    fn a_database_that_was_read_only_at_the_start_takes_a_key_change_once_it_is_not() {
        let daemon = DatabaseDaemon::start(
            "keepass-change-key-was-read-only",
            &[DialogAnswer::Secret(OLD_PASSWORD), DialogAnswer::Secret("brand new")],
            false,
        );
        let database = daemon.database.clone();
        let writable = fs::metadata(&database).unwrap().permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&database, read_only).unwrap();
        let daemon = daemon.restarted_unlocked_with(OLD_PASSWORD);
        let takes_writes =
            daemon.daemon.state().default_vault().unwrap().service.capabilities().write;
        fs::set_permissions(&database, writable).unwrap();
        assert!(!takes_writes, "(read-only file at the start): expected no writes");

        let answer = daemon.respond(&NEW_PASSWORD_ONLY);

        assert!(matches!(&answer, Response::KeepassKeyChanged(_)), "(change): {answer:?}");
        assert!(daemon.opens_with("brand new"), "(file): expected the new password to open it");
    }

    #[test]
    fn a_lock_while_a_key_change_asks_for_the_new_password_ends_it() {
        let daemon = DatabaseDaemon::start(
            "keepass-change-key-locked",
            &[DialogAnswer::Secret(OLD_PASSWORD), DialogAnswer::Secret("brand new")],
            false,
        );
        let service = Arc::clone(&daemon.daemon.state().default_vault().unwrap().service);
        let dialog = daemon.dialog.clone();
        daemon.dialog.while_open(move || {
            dialog.while_open(move || {
                assert!(service.lock("test"), "(lock in the dialog): expected it unlocked");
                service.prove_password(OLD_PASSWORD).unwrap();
            });
        });
        let before = fs::read(&daemon.database).unwrap();

        let answer = daemon.respond(&NEW_PASSWORD_ONLY);

        let Response::Error(error) = &answer else {
            panic!("(locked meanwhile): expected an error | received: {answer:?}");
        };
        assert!(error.message.contains("expected the vault to stay unlocked"), "{error:?}");
        assert_eq!(fs::read(&daemon.database).unwrap(), before, "(file): expected it unchanged");
        let audit = daemon.audit();
        assert!(
            audit.len() == 1
                && audit[0].contains(r#""outcome":"refused""#)
                && audit[0].contains(r#""reason":"vault-locked""#),
            "(audit): expected the refused change | received: {audit:?}"
        );
    }

    /// The command says to write the new key file in the configuration: the reload after
    /// that must not say the agent still uses the old one.
    #[test]
    fn a_key_file_written_after_a_key_change_to_it_waits_for_no_restart() {
        let daemon = DatabaseDaemon::start(
            "keepass-change-key-file",
            &[DialogAnswer::Secret(OLD_PASSWORD)],
            false,
        );
        let in_home = |name: &str| daemon.sandbox.options.home.join(name).display().to_string();
        let key_file = in_home("new.keyx");
        let waiting = |key_file: &str| -> Vec<String> {
            // The [vault] table ends the file.
            let mut text = fs::read_to_string(&daemon.sandbox.options.config_file).unwrap();
            text.push_str(&format!("key_file = '{key_file}'\n"));
            let problems = daemon.daemon.state().fixed_at_start_problems(&text.parse().unwrap());
            problems.into_iter().map(|problem| problem.name).collect()
        };
        assert_eq!(waiting(&key_file), ["vault.key_file"], "(before the change)");

        let answer = daemon.respond(&Request::VaultKeepassChangeKey {
            key_file: Some(key_file.clone()),
            remove_key_file: false,
            keep_password: true,
        });

        assert!(
            matches!(&answer, Response::KeepassKeyChanged(changed) if changed.key_file_changed),
            "(change): expected another key file | received: {answer:?}"
        );
        assert_eq!(waiting(&key_file), Vec::<String>::new(), "(the key file in use)");
        assert_eq!(waiting(&in_home("another.keyx")), ["vault.key_file"], "(another key file)");
    }

    #[test]
    fn a_key_change_refused_in_the_dialog_leaves_the_file_and_is_recorded() {
        let daemon = DatabaseDaemon::start(
            "keepass-change-key-denied",
            &[DialogAnswer::Secret(OLD_PASSWORD), DialogAnswer::Deny],
            false,
        );
        let before = fs::read(&daemon.database).unwrap();
        let request = Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: false,
            keep_password: false,
        };

        let answer = daemon.respond(&request);

        assert!(
            matches!(&answer, Response::Error(error) if error.code == ErrorCode::NotApproved),
            "(denied new password): expected a denial | received: {answer:?}"
        );
        assert_eq!(fs::read(&daemon.database).unwrap(), before, "(denied): file untouched");
        let audit = daemon.audit();
        assert!(
            audit.len() == 1
                && audit[0].contains(r#""outcome":"denied""#)
                && audit[0].contains(r#""purpose":"change master key""#),
            "(audit): expected the denial recorded | received: {audit:?}"
        );
    }

    #[test]
    fn a_key_change_of_a_locked_vault_or_one_that_changes_nothing_asks_nothing() {
        let daemon = DatabaseDaemon::start("keepass-change-key-refused", &[], true);
        let locked = daemon.respond(&Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: false,
            keep_password: false,
        });
        assert!(
            matches!(&locked, Response::Error(error) if error.code == ErrorCode::VaultLocked),
            "(locked vault): expected vault-locked | received: {locked:?}"
        );
        let nothing = daemon.respond(&Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: false,
            keep_password: true,
        });
        assert!(
            matches!(&nothing, Response::Error(error) if error.code == ErrorCode::Malformed),
            "(nothing to change): expected malformed | received: {nothing:?}"
        );
        assert!(daemon.dialog.shown().is_empty(), "(refusals): expected no dialog");
    }

    #[test]
    fn a_key_change_request_names_what_contradicts_itself() {
        let request = |key_file, remove_key_file, keep_password| KeyChangeRequest {
            key_file,
            remove_key_file,
            keep_password,
        };
        assert!(request(Some("/k"), true, false).problem().is_some(), "(key file and removal)");
        assert!(request(None, false, true).problem().is_some(), "(nothing changes)");
        assert_eq!(request(None, true, true).problem(), None, "(key file removed only)");
        assert_eq!(request(None, false, false).problem(), None, "(password only)");
    }

    #[test]
    fn a_key_file_made_for_a_change_that_may_have_landed_is_kept_and_named() {
        let steps = Arc::new(crate::vault::keepass::tests::rekey::RenameLandsThenFails {
            real: SystemSteps::new(),
        });
        let daemon = DatabaseDaemon::start_saving_with(
            "keepass-change-key-landed",
            &[DialogAnswer::Secret(OLD_PASSWORD), DialogAnswer::Secret("brand new")],
            false,
            Some(steps),
        );
        let key_file = daemon.sandbox.options.home.join("made.keyx");
        let request = Request::VaultKeepassChangeKey {
            key_file: Some(key_file.display().to_string()),
            remove_key_file: false,
            keep_password: false,
        };

        let answer = daemon.respond(&request);

        let Response::Error(error) = &answer else {
            panic!("(rename that landed and failed): expected an error | received: {answer:?}");
        };
        assert!(
            key_file.exists(),
            "(key file made for the new key): expected it kept | received: deleted; error: {error:?}"
        );
        assert!(
            error.message.contains("made for the new key is kept"),
            "(error): expected the kept key file named | received: {}",
            error.message
        );
    }

    #[test]
    fn after_a_key_change_the_baseline_is_trusted_at_the_next_start() {
        let daemon = DatabaseDaemon::start(
            "keepass-change-key-baseline",
            &[DialogAnswer::Secret(OLD_PASSWORD), DialogAnswer::Secret("brand new")],
            false,
        );
        let baseline = daemon.sandbox.options.paths.config_baseline();
        // The first unlock's key reaches the baseline on a thread of its own.
        wait_until("the baseline sealed by the vault", || baseline.exists());
        let answer = daemon.respond(&Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: false,
            keep_password: false,
        });
        assert!(
            matches!(answer, Response::KeepassKeyChanged(_)),
            "(change): expected keepass-key-changed | received: {answer:?}"
        );

        let restarted = daemon.restarted_unlocked_with("brand new");

        // The unlock's key reaches the baseline on a thread of its own, as before the
        // change, so the standing is read until it is verified. One left tampered never is.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let Response::Status(status) = restarted.respond(&Request::Status) else {
                panic!("(status): expected a status");
            };
            let standing = status.configuration.expect("(status): expected the baseline standing");
            if standing.verified {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "(baseline after the key change and a restart): expected it trusted within \
                 10 s | received: {}",
                standing.detail
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let audit = fs::read_to_string(restarted.sandbox.options.paths.audit_log()).unwrap();
        assert!(
            !audit.contains("baseline-mac"),
            "(audit log): expected no refusal of the baseline's authentication code | received: \
             {audit}"
        );
    }
}
