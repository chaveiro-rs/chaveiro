// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of `vault-trash-empty` and `vault-trash` against a KeePass database through a
//! daemon: what the dialog says goes, what the file holds afterwards, what is refused before
//! the dialog, and what another program's save does to the write.

use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Request, Response, VaultTrashEmptied};

use super::folders::{
    Arrival, FolderDaemon, Shape, assert_deletion_refused, database_of_folders, only_question,
    refusal_reason, reloaded_while_open,
};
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
    assert_eq!(done, VaultTrashEmptied { items: 2, folders: 1, left: 0, sync_problem: None });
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
fn an_item_approved_for_the_bin_is_not_deleted_for_good_when_the_bin_is_turned_off() {
    let running = FolderDaemon::start("rm-bin-off", Shape::default(), &[DialogAnswer::Approve]);
    reloaded_while_open(
        &running,
        database_of_folders(Shape { with_bin: false, ..Shape::default() }),
    );

    let response = running.call(&Request::VaultTrash { item: "build-server".into() });

    let (reason, message) = refusal_reason(response, ErrorCode::Failed);
    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(message.contains("deletes for good now"), "(message): received: {message}");
    let items = running.file().items().unwrap();
    assert!(
        items.iter().any(|item| item.name == "build-server"),
        "(items): expected build-server kept | received: {items:?}"
    );
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1
            && audit[0].contains(r#""outcome":"refused""#)
            && audit[0].contains(r#""reason":"conflict""#)
            && audit[0].contains(r#""approval":"confirm""#),
        "(audit): expected one approved removal refused as a conflict | received: {audit:?}"
    );
}

#[test]
fn an_item_approved_for_deletion_is_not_put_in_a_bin_turned_on_meanwhile() {
    let shape = Shape { with_bin: false, ..Shape::default() };
    let running = FolderDaemon::start("rm-bin-on", shape, &[DialogAnswer::Approve]);
    reloaded_while_open(&running, database_of_folders(Shape::default()));

    let response = running.call(&Request::VaultTrash { item: "build-server".into() });

    let (reason, message) = refusal_reason(response, ErrorCode::Failed);
    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(message.contains("moves to the recycle bin now"), "(message): received: {message}");
    assert!(running.file().items().unwrap().iter().any(|item| item.name == "build-server"));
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

/// Removes `build-server` for good while another program changes its password.
fn assert_item_not_deleted(label: &str, arrival: Arrival) {
    let ours = Shape { with_bin: false, ..Shape::default() };
    let theirs = Shape { build_password: "pw-theirs", ..ours };
    let request = Request::VaultTrash { item: "build-server".into() };
    assert_deletion_refused(label, &request, ours, arrival, theirs);
}

#[test]
fn an_item_edited_in_the_file_while_the_dialog_is_open_is_not_deleted_for_good() {
    assert_item_not_deleted("rm-edit-saved", Arrival::Saved);
}

#[test]
fn an_item_edited_and_reloaded_while_the_dialog_is_open_is_not_deleted_for_good() {
    assert_item_not_deleted("rm-edit-reloaded", Arrival::Reloaded);
}

/// Empties the bin while another program changes the password of an item in it.
fn assert_bin_not_emptied(label: &str, arrival: Arrival) {
    let theirs = Shape { stale_password: "pw-theirs", ..Shape::default() };
    let request = Request::VaultTrashEmpty;
    assert_deletion_refused(label, &request, Shape::default(), arrival, theirs);
}

#[test]
fn a_bin_with_an_item_edited_in_the_file_is_not_emptied() {
    assert_bin_not_emptied("trash-edit-saved", Arrival::Saved);
}

#[test]
fn a_bin_with_an_item_edited_and_reloaded_is_not_emptied() {
    assert_bin_not_emptied("trash-edit-reloaded", Arrival::Reloaded);
}

/// Trashes `build-server`, with the bin on, while another program changes its password.
fn assert_item_not_binned(label: &str, arrival: Arrival) {
    let theirs = Shape { build_password: "pw-theirs", ..Shape::default() };
    let request = Request::VaultTrash { item: "build-server".into() };
    assert_deletion_refused(label, &request, Shape::default(), arrival, theirs);
}

#[test]
fn an_item_edited_in_the_file_while_the_dialog_is_open_is_not_put_in_the_bin() {
    assert_item_not_binned("rm-bin-edit-saved", Arrival::Saved);
}

#[test]
fn an_item_edited_and_reloaded_while_the_dialog_is_open_is_not_put_in_the_bin() {
    assert_item_not_binned("rm-bin-edit-reloaded", Arrival::Reloaded);
}

/// Asks for `request` on a database that is read and cannot be edited: expects `reason`,
/// recorded, with no question asked and the file untouched.
fn assert_uneditable_refused(label: &str, request: &Request, reason: &str) {
    let shape = Shape { uneditable: true, ..Shape::default() };
    let running = FolderDaemon::start(label, shape, &[DialogAnswer::Approve]);
    let before = fs::read(&running.database).unwrap();

    let (received, message) = refusal_reason(running.call(request), ErrorCode::Failed);

    assert_eq!(received, reason, "(message): received: {message}");
    assert!(message.contains("attachment reference"), "(message): received: {message}");
    let shown = running.dialog.shown();
    assert!(shown.is_empty(), "(dialog): expected no question | received: {shown:?}");
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1
            && audit[0].contains(r#""outcome":"refused""#)
            && audit[0].contains(&format!(r#""reason":"{reason}""#)),
        "(audit): expected one refusal for {reason} | received: {audit:?}"
    );
}

#[test]
fn vault_rm_on_a_database_that_cannot_be_edited_is_refused_before_the_dialog() {
    let request = Request::VaultTrash { item: "build-server".into() };
    assert_uneditable_refused("rm-uneditable", &request, "refused");
}

#[test]
fn emptying_the_bin_of_a_database_that_cannot_be_edited_is_refused_before_the_dialog() {
    assert_uneditable_refused("trash-uneditable", &Request::VaultTrashEmpty, "unavailable");
}

/// Regression: of two entries with one id the first answered for it, so a change that put the
/// other first, or left it alone, made the id give another entry's password and serve its key.
#[test]
fn an_id_two_entries_share_never_names_another_entry_after_a_folder_changes() {
    let id = "07".repeat(16);
    let config = format!("\n[keys.deploy]\nsource = \"vault\"\nitem_id = \"{id}\"\n");
    let remove = || Request::VaultFolderRemove { folder: "A".into() };
    let into_b = Request::VaultFolderMove { folder: "A".into(), parent: Some("B".into()) };
    let restore = Request::VaultFolderRestore { folder: "A".into() };
    // Alone with the id after the first is gone for good, the second is an ordinary entry.
    for (case, bin, a_in_bin, request, alone) in [
        ("move", true, false, into_b, false),
        ("remove for good", false, false, remove(), true),
        ("restore", true, true, restore, false),
        ("empty the bin", true, true, Request::VaultTrashEmpty, true),
    ] {
        let mut writer = Kdbx4Writer::new();
        let mut holding = |byte: u8, name: &str, title: &str, key: &str| TestGroup {
            uuid: [byte; 16],
            name: name.to_owned(),
            entries: vec![ssh_entry(&mut writer, 7, title, title, &ssh_fixture(key), Vec::new())],
            groups: Vec::new(),
        };
        let a = holding(2, "A", "first", "id_ed25519_plain");
        let b = holding(3, "B", "second", "id_ed25519_plain_second");
        let group = |byte: u8, name: &str, groups| TestGroup {
            uuid: [byte; 16],
            name: name.to_owned(),
            entries: Vec::new(),
            groups,
        };
        let groups = match (bin, a_in_bin) {
            (true, true) => vec![group(9, "Recycle Bin", vec![a]), b],
            (true, false) => vec![a, b, group(9, "Recycle Bin", Vec::new())],
            (false, _) => vec![a, b],
        };
        let root = group(1, "Root", groups);
        let bin = bin.then_some([9; 16]);
        let xml = database_xml("Written", bin, &root, &mut writer.protector());
        let bytes = writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), None).unwrap(), &xml);
        let label = format!("shared-id-{}", case.replace(' ', "-"));
        let running =
            FolderDaemon::start_with(&label, &config, true, &bytes, &[DialogAnswer::Approve]);
        let password_of_id = || {
            let read = running.file().reveal(&id, SecretField::Password, 0);
            read.ok().flatten().map(|secret| secret.value.to_string())
        };

        assert_eq!(password_of_id(), None, "({case}, before): expected the id to name none");
        let served = running.served_keys();
        assert!(!served.contains(&"deploy".to_owned()), "({case}, before): received {served:?}");
        let problems = running.daemon.state().problems();
        assert!(
            problems
                .iter()
                .any(|problem| problem.name == "deploy" && problem.message.contains(&id)),
            "({case}): expected the entry's problem | received: {problems:?}"
        );
        let asked = running.call(&Request::VaultTrash { item: id.clone() });
        let (reason, message) = refusal_reason(asked, ErrorCode::Failed);
        assert_eq!(reason, "unreadable-item", "({case}): received: {message}");
        assert!(running.dialog.shown().is_empty(), "({case}): expected no dialog yet");

        let answered = running.call(&request);
        assert!(!matches!(answered, Response::Error(_)), "({case}): received: {answered:?}");
        assert_eq!(running.dialog.shown().len(), 1, "({case}): expected one dialog");
        let expected = alone.then(|| "second".to_owned());
        assert_eq!(password_of_id(), expected, "({case}, after)");
        let served = running.served_keys();
        assert_eq!(served.contains(&"deploy".to_owned()), alone, "({case}): received {served:?}");
    }
}
