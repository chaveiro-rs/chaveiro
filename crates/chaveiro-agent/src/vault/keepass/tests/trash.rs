// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of `vault-trash-empty` against a KeePass database through a daemon: what the dialog
//! says goes, what the file holds afterwards, what is refused before the dialog, and what
//! another program's save does to the write.

use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Request, Response, VaultTrashEmptied};

use super::folders::{FolderDaemon, Shape, database_of_folders, only_question, refusal_reason};
use super::*;
use crate::test_support::DialogAnswer;

fn emptied(response: Response) -> VaultTrashEmptied {
    match response {
        Response::VaultTrashEmptied(emptied) => emptied,
        other => panic!("(response): expected vault-trash-emptied | received: {other:?}"),
    }
}

#[test]
fn emptying_the_bin_deletes_what_it_holds_and_the_dialog_counted_it_first() {
    let shape = Shape { late_in_bin: true, ..Shape::default() };
    let running = FolderDaemon::start("trash-empty", shape, &[DialogAnswer::Approve]);

    let done = emptied(running.call(&Request::VaultTrashEmpty));

    // `late` is in the bin itself, `stale` in its folder `Old`.
    assert_eq!(done, VaultTrashEmptied { items: 2, folders: 1, sync_problem: None });
    let asked = only_question(&running.dialog);
    assert_eq!(
        (asked.ask, asked.action),
        (prompt::Ask::Confirm, prompt::Action::EmptyTrash { items: 2, folders: 1 })
    );
    // The sandbox's home holds the database, so the dialog names it as the home-relative path.
    assert_eq!(asked.subject, prompt::Subject::Database { path: "~/work.kdbx".into() });
    let file = running.file();
    assert!(file.trashed_items().unwrap().is_empty(), "(trash): expected it empty");
    assert!(file.folders().unwrap().iter().all(|folder| !folder.trashed));
    // What was outside the bin stays.
    let kept: Vec<String> = file.items().unwrap().into_iter().map(|item| item.name).collect();
    assert_eq!(kept.len(), 2, "(items outside the bin): expected build-server and prod-box");
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "(audit): received: {audit:?}");
    assert!(audit[0].contains(r#""outcome":"allowed""#), "(audit): received: {}", audit[0]);
    assert!(audit[0].contains(r#""purpose":"empty trash""#), "(audit): received: {}", audit[0]);
}

#[test]
fn the_bin_group_stays_and_a_second_empty_is_refused_before_the_dialog() {
    let running = FolderDaemon::start("trash-twice", Shape::default(), &[DialogAnswer::Approve]);
    emptied(running.call(&Request::VaultTrashEmpty));

    let (reason, message) =
        refusal_reason(running.call(&Request::VaultTrashEmpty), ErrorCode::Failed);

    assert_eq!(reason, "nothing-to-empty");
    assert_eq!(
        message,
        "(vault trash empty): expected something in the recycle bin | received: it is empty"
    );
    assert_eq!(running.dialog.shown().len(), 1, "(dialog): expected the first question only");
}

#[test]
fn a_database_with_no_recycle_bin_has_nothing_to_empty() {
    let shape = Shape { with_bin: false, ..Shape::default() };
    let running = FolderDaemon::start("trash-no-bin", shape, &[]);
    let before = fs::read(&running.database).unwrap();

    let (reason, _) = refusal_reason(running.call(&Request::VaultTrashEmpty), ErrorCode::Failed);

    assert_eq!(reason, "nothing-to-empty");
    assert!(running.dialog.shown().is_empty());
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
    let audit = running.writes_audited();
    assert!(audit.len() == 1 && audit[0].contains(r#""outcome":"refused""#), "{audit:?}");
}

#[test]
fn a_denied_empty_changes_nothing_and_is_audited_as_denied() {
    let running = FolderDaemon::start("trash-denied", Shape::default(), &[DialogAnswer::Deny]);
    let before = fs::read(&running.database).unwrap();

    let (reason, _) =
        refusal_reason(running.call(&Request::VaultTrashEmpty), ErrorCode::NotApproved);

    assert_eq!(reason, "user-denied");
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "(audit): received: {audit:?}");
    assert!(audit[0].contains(r#""outcome":"denied""#), "(audit): received: {}", audit[0]);
    assert!(audit[0].contains(r#""purpose":"empty trash""#), "(audit): received: {}", audit[0]);
}

#[test]
fn emptying_the_bin_of_a_locked_vault_asks_to_unlock_first_without_a_dialog() {
    let running = FolderDaemon::start_with(
        "trash-locked",
        "",
        false,
        &database_of_folders(Shape::default()),
        &[],
    );

    let (reason, _) =
        refusal_reason(running.call(&Request::VaultTrashEmpty), ErrorCode::VaultLocked);

    assert_eq!(reason, "vault-locked");
    assert!(running.dialog.shown().is_empty());
}

#[test]
fn a_bin_another_program_filled_meanwhile_is_not_emptied() {
    let running = FolderDaemon::start("trash-conflict", Shape::default(), &[DialogAnswer::Approve]);
    // Another client moves an item to the bin while the dialog is open: the user was not
    // shown it, and did not approve its deletion.
    let database = running.database.clone();
    let theirs = database_of_folders(Shape { late_in_bin: true, ..Shape::default() });
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());

    let (reason, message) =
        refusal_reason(running.call(&Request::VaultTrashEmpty), ErrorCode::Failed);

    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(
        message
            .contains("as the dialog counted it, 1 item(s) and 1 folder(s) | received: 2 item(s)"),
        "(message): expected the counts shown and found | received: {message}"
    );
    // Their save stands, whole: the item they binned is still there.
    let trashed: Vec<String> =
        running.file().trashed_items().unwrap().into_iter().map(|item| item.name).collect();
    assert!(trashed.contains(&"late".to_owned()), "(trash): received: {trashed:?}");
    let audit = running.writes_audited();
    assert!(audit.last().is_some_and(|line| line.contains(r#""outcome":"refused""#)), "{audit:?}");
}

#[test]
fn a_bin_another_program_already_emptied_is_left_as_theirs() {
    let running = FolderDaemon::start("trash-theirs", Shape::default(), &[DialogAnswer::Approve]);
    let database = running.database.clone();
    // Theirs: the same database, its bin already emptied by another client.
    let theirs = {
        let other =
            FolderDaemon::start("trash-theirs-source", Shape::default(), &[DialogAnswer::Approve]);
        emptied(other.call(&Request::VaultTrashEmpty));
        fs::read(&other.database).unwrap()
    };
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());

    // The user approved deleting one item and one folder; nothing is left to be that.
    let (reason, message) =
        refusal_reason(running.call(&Request::VaultTrashEmpty), ErrorCode::Failed);

    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(message.contains("received: 0 item(s) and 0 folder(s) now"), "(message): {message}");
    assert!(running.file().trashed_items().unwrap().is_empty());
}
