// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of the history requests against a KeePass database through a daemon: what the list
//! names and never holds, what a restore and a removal ask and leave in the file, what is
//! refused before the dialog, what another program's save does to the write, and that no old
//! password is left in freed memory.

use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ErrorCode, Request, Response, VaultHistory, VaultHistoryField, VaultHistoryWritten,
};

use super::folders::{
    FolderDaemon, NEWER_PASSWORD, OLDEST_PASSWORD, Shape, database_of_folders, only_question,
    refusal_reason,
};
use super::write::string_of;
use super::*;
use crate::test_support::DialogAnswer;
use crate::test_support::freed_memory::unwiped_copies_freed;

/// A database whose `build-server` has two earlier versions, as KeePassXC saves them.
fn with_history() -> Shape {
    Shape { with_history: true, ..Shape::default() }
}

fn listed(response: Response) -> VaultHistory {
    match response {
        Response::VaultHistory(history) => history,
        other => panic!("(response): expected vault-history | received: {other:?}"),
    }
}

fn written(response: Response) -> VaultHistoryWritten {
    match response {
        Response::VaultHistoryWritten(written) => written,
        other => panic!("(response): expected vault-history-written | received: {other:?}"),
    }
}

fn history_of(running: &FolderDaemon, item: &str) -> VaultHistory {
    listed(running.call(&Request::VaultHistory { item: item.into(), prompt: false }))
}

fn restore(item: &str, number: u32) -> Request {
    Request::VaultHistoryRestore { item: item.into(), number }
}

fn remove(item: &str, number: Option<u32>) -> Request {
    Request::VaultHistoryRemove { item: item.into(), number }
}

#[test]
fn the_list_names_what_each_version_differs_in_and_holds_no_value() {
    let running = FolderDaemon::start("history-list", with_history(), &[]);

    let history = history_of(&running, "build-server");

    assert_eq!(history.item, "build-server");
    let differs: Vec<_> = history.versions.iter().map(|version| &version.differs).collect();
    assert_eq!(
        differs,
        [
            &vec![VaultHistoryField::Password],
            &vec![VaultHistoryField::UserName, VaultHistoryField::Password]
        ],
        "(differences, oldest first)"
    );
    assert_eq!(history.versions.iter().map(|version| version.number).collect::<Vec<_>>(), [1, 2]);
    // Nothing in the answer, in any form it travels in, is a password the file holds.
    let text = serde_json::to_string(&Response::VaultHistory(history)).unwrap();
    for secret in [OLDEST_PASSWORD, NEWER_PASSWORD, "pw-build\"", "ci-bot"] {
        assert!(!text.contains(secret), "(list): expected no value {secret:?} | received: {text}");
    }
    assert!(running.dialog.shown().is_empty(), "(dialog): a list asks nothing");
    assert!(running.writes_audited().is_empty(), "(audit): a list is no write");
}

#[test]
fn an_item_never_changed_has_an_empty_list_and_an_unknown_one_is_refused() {
    let running = FolderDaemon::start("history-none", with_history(), &[]);

    assert_eq!(history_of(&running, "prod-box").versions, []);

    let response =
        running.call(&Request::VaultHistory { item: "nothing-here".into(), prompt: false });
    let (reason, _) = refusal_reason(response, ErrorCode::Failed);
    assert_eq!(reason, "unknown-item");
}

#[test]
fn a_locked_vault_lists_nothing_without_a_prompt() {
    let running = FolderDaemon::start_with(
        "history-locked",
        "",
        false,
        &database_of_folders(with_history()),
        &[],
    );

    let response =
        running.call(&Request::VaultHistory { item: "build-server".into(), prompt: false });

    let (reason, _) = refusal_reason(response, ErrorCode::VaultLocked);
    assert_eq!(reason, "vault-locked");
}

#[test]
fn restoring_a_version_asks_which_fields_change_and_keeps_the_item_as_it_was_in_the_history() {
    let running = FolderDaemon::start(
        "history-restore",
        with_history(),
        // The second is for the restore that undoes the first.
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    let id = history_of(&running, "build-server").id;

    let done = written(running.call(&restore("build-server", 1)));

    assert_eq!(
        (done.number, done.removed, done.versions, done.sync_problem),
        (Some(1), 0, 3, None)
    );
    let asked = running.dialog.shown().remove(0);
    let prompt::Action::RestoreHistory { number, saved: _, fields } = &asked.action else {
        panic!("(dialog): expected a restore of history | received: {:?}", asked.action);
    };
    assert_eq!((*number, fields.as_slice()), (1, ["password".to_owned()].as_slice()));
    // The database written here keeps no time for its history items, so the dialog has none.
    assert_eq!(asked.subject, prompt::Subject::VaultItem { item: "build-server".into() });
    let after = running.file();
    assert_eq!(string_of(&after, &id, "Password").as_deref(), Some(OLDEST_PASSWORD));
    // What was current is the newest version now, so a restore of it undoes this one.
    let history = history_of(&running, "build-server");
    assert_eq!(history.versions.len(), 3);
    undone(&running, &id);
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 2, "(audit): received: {audit:?}");
    assert!(audit[0].contains(r#""purpose":"restore history""#), "received: {}", audit[0]);
    for line in &audit {
        for secret in [OLDEST_PASSWORD, NEWER_PASSWORD, "pw-build\""] {
            assert!(!line.contains(secret), "(audit): expected no value | received: {line}");
        }
    }
}

/// Restores the version that holds the password the item had before the restore.
fn undone(running: &FolderDaemon, id: &str) {
    written(running.call(&restore("build-server", 3)));
    let after = running.file();
    assert_eq!(string_of(&after, id, "Password").as_deref(), Some("pw-build"));
}

#[test]
fn a_version_the_item_already_equals_is_refused_before_the_dialog() {
    let running = FolderDaemon::start("history-equal", with_history(), &[DialogAnswer::Approve]);
    written(running.call(&restore("build-server", 1)));

    // Version 1 is now what the item holds.
    let (reason, message) =
        refusal_reason(running.call(&restore("build-server", 1)), ErrorCode::Failed);

    assert_eq!(reason, "nothing-to-change");
    assert!(message.contains("version 1, which it already equals"), "received: {message}");
    assert_eq!(running.dialog.shown().len(), 1, "(dialog): expected the first question only");
}

#[test]
fn a_number_outside_the_list_and_an_item_without_history_are_refused_before_the_dialog() {
    let running = FolderDaemon::start("history-bad-number", with_history(), &[]);

    for (request, expected) in [
        (restore("build-server", 0), "unknown-version"),
        (restore("build-server", 3), "unknown-version"),
        (remove("build-server", Some(3)), "unknown-version"),
        (restore("prod-box", 1), "no-history"),
        (remove("prod-box", None), "no-history"),
        (restore("nothing-here", 1), "unknown-item"),
    ] {
        let (reason, message) = refusal_reason(running.call(&request), ErrorCode::Failed);
        assert_eq!(reason, expected, "({request:?}): received: {message}");
    }
    let (_, message) = refusal_reason(running.call(&restore("build-server", 3)), ErrorCode::Failed);
    assert!(
        message.contains("expected a version from 1 to 2 of \"build-server\" | received: 3"),
        "received: {message}"
    );
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(running.writes_audited().len(), 7, "(audit): each refusal is recorded");
}

#[test]
fn removing_one_version_deletes_that_one_and_asks_first() {
    let running =
        FolderDaemon::start("history-remove-one", with_history(), &[DialogAnswer::Approve]);

    let done = written(running.call(&remove("build-server", Some(1))));

    assert_eq!((done.number, done.removed, done.versions), (Some(1), 1, 1), "(removed one of two)");
    let asked = only_question(&running.dialog);
    assert!(
        matches!(
            asked.action,
            prompt::Action::RemoveHistory { number: Some(1), versions: 1, saved: None }
        ),
        "(dialog): received: {:?}",
        asked.action
    );
    // The newer version is number 1 now, and it still differs in the user name.
    let history = history_of(&running, "build-server");
    assert_eq!(history.versions.len(), 1);
    assert_eq!(
        history.versions[0].differs,
        [VaultHistoryField::UserName, VaultHistoryField::Password]
    );
    let audit = running.writes_audited();
    assert!(
        audit[0].contains(r#""purpose":"delete history version""#),
        "(audit): received: {}",
        audit[0]
    );
}

#[test]
fn removing_every_version_counts_them_in_the_dialog_and_leaves_the_item() {
    let running =
        FolderDaemon::start("history-remove-all", with_history(), &[DialogAnswer::Approve]);
    let id = history_of(&running, "build-server").id;

    let done = written(running.call(&remove("build-server", None)));

    assert_eq!((done.number, done.removed, done.versions), (None, 2, 0));
    let asked = only_question(&running.dialog);
    assert_eq!(
        asked.action,
        prompt::Action::RemoveHistory { number: None, versions: 2, saved: None }
    );
    assert_eq!(history_of(&running, "build-server").versions, []);
    assert_eq!(string_of(&running.file(), &id, "Password").as_deref(), Some("pw-build"));
}

#[test]
fn a_denied_removal_changes_nothing_and_is_audited_as_denied() {
    let running = FolderDaemon::start("history-denied", with_history(), &[DialogAnswer::Deny]);
    let before = fs::read(&running.database).unwrap();

    let (reason, _) =
        refusal_reason(running.call(&remove("build-server", None)), ErrorCode::NotApproved);

    assert_eq!(reason, "user-denied");
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "(audit): received: {audit:?}");
    assert!(audit[0].contains(r#""outcome":"denied""#), "(audit): received: {}", audit[0]);
}

#[test]
fn a_restore_after_another_program_changed_the_item_puts_their_version_in_the_history() {
    let running = FolderDaemon::start("history-conflict", with_history(), &[DialogAnswer::Approve]);
    let id = history_of(&running, "build-server").id;
    // Another program saves a new password for the item while the user reads the dialog.
    // The versions the dialog named are the same, so the restore goes on from what the file
    // holds now, and what it replaces is kept as the newest version.
    let database = running.database.clone();
    let theirs = database_of_folders(Shape { build_password: "pw-theirs", ..with_history() });
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());

    let done = written(running.call(&restore("build-server", 1)));

    assert_eq!((done.number, done.versions), (Some(1), 3), "(restored over theirs)");
    assert_eq!(string_of(&running.file(), &id, "Password").as_deref(), Some(OLDEST_PASSWORD));
}

/// Another program saves the file with the oldest version gone while the dialog is open, so
/// the number the user approved names the version that was number 2.
fn while_the_oldest_version_goes(running: &FolderDaemon) {
    let database = running.database.clone();
    let theirs = database_of_folders(Shape { oldest_trimmed: true, ..with_history() });
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());
}

#[test]
fn a_removal_of_a_version_the_numbers_moved_from_is_refused_and_deletes_nothing() {
    let running =
        FolderDaemon::start("history-moved-remove", with_history(), &[DialogAnswer::Approve]);
    while_the_oldest_version_goes(&running);

    let (reason, message) =
        refusal_reason(running.call(&remove("build-server", Some(2))), ErrorCode::Failed);

    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(
        message.contains("expected the 2 version(s)") && message.contains("it has 1 now"),
        "(message): expected the versions shown and found | received: {message}"
    );
    let history = history_of(&running, "build-server");
    assert_eq!(history.versions.len(), 1, "(versions): expected theirs kept | {history:?}");
    let audit = running.writes_audited();
    assert!(audit.last().is_some_and(|line| line.contains(r#""outcome":"refused""#)), "{audit:?}");
}

#[test]
fn a_restore_of_a_version_the_numbers_moved_from_is_refused_and_restores_nothing() {
    let running =
        FolderDaemon::start("history-moved-restore", with_history(), &[DialogAnswer::Approve]);
    let id = history_of(&running, "build-server").id;
    while_the_oldest_version_goes(&running);

    let (reason, message) =
        refusal_reason(running.call(&restore("build-server", 2)), ErrorCode::Failed);

    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert_eq!(string_of(&running.file(), &id, "Password").as_deref(), Some("pw-build"));
    assert_eq!(history_of(&running, "build-server").versions.len(), 1);
}

#[test]
fn a_removal_keeps_what_another_program_changed_elsewhere_in_the_file() {
    let running =
        FolderDaemon::start("history-theirs-elsewhere", with_history(), &[DialogAnswer::Approve]);
    let id = history_of(&running, "build-server").id;
    // Theirs: the same database with a new item in the bin, which this write does not touch.
    let database = running.database.clone();
    let theirs = database_of_folders(Shape { late_in_bin: true, ..with_history() });
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());

    written(running.call(&remove("build-server", None)));

    let after = running.file();
    assert_eq!(string_of(&after, &id, "Password").as_deref(), Some("pw-build"));
    assert_eq!(after.trashed_items().unwrap().len(), 2, "(bin): expected their item kept");
    assert_eq!(history_of(&running, "build-server").versions, []);
}

#[test]
fn listing_and_restoring_leave_no_old_password_in_freed_memory() {
    // The list and the dialog hold names only; the restore reads and writes the old
    // password inside the editor, whose strings are wiped as they are dropped. A plain copy
    // of it left in a freed block is a leak: this looks for one, over the whole of both
    // requests on this thread.
    let running = FolderDaemon::start("history-freed", with_history(), &[DialogAnswer::Approve]);
    let mut listed_answer = None;
    let mut written_answer = None;

    let freed = unwiped_copies_freed(OLDEST_PASSWORD.as_bytes(), || {
        listed_answer = Some(
            running.call(&Request::VaultHistory { item: "build-server".into(), prompt: false }),
        );
        written_answer = Some(running.call(&restore("build-server", 1)));
    });

    listed(listed_answer.unwrap());
    written(written_answer.unwrap());
    assert_eq!(
        freed, 0,
        "(history list and restore): expected no unwiped copy of the old password freed | \
         received: {freed}"
    );
}
