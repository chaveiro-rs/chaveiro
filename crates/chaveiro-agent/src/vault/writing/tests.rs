// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::{Arc, mpsc};
use std::time::Duration;

use chaveiro_vault::model::SecretField;
use zeroize::Zeroizing;

use super::*;
use crate::vault::LoginItem;
use crate::vault::tests::{FakeVaultAccount, FakeVaultServer, login_item, service};

#[test]
fn a_vault_that_is_written_but_is_no_database_refuses_what_only_a_database_takes() {
    let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
    let refused = |text: &str| WriteError::Refused(text.to_owned());
    let trash = refused(
        "(vault trash): expected a KeePass database, whose recycle bin is emptied from here \
         | received: a vault whose trash is not emptied from here",
    );
    let history = refused(
        "(vault history): expected a KeePass database, whose entries keep earlier versions \
         | received: a vault whose item history is not read or changed from here",
    );
    let settings = refused(
        "(database settings): expected a KeePass database, whose key derivation, cipher and \
         limits are set here | received: a vault whose settings are not changed from here",
    );
    assert_eq!(service.write(&PlannedWrite::EmptyTrash).map(|_| ()), Err(trash));
    assert_eq!(service.history("item-1").map(|_| ()), Err(history));
    let deletion = refused(
        "(vault delete): expected a KeePass database, which is deleted from for good here | \
         received: a vault whose content is not deleted for good from here",
    );
    assert_eq!(service.deletion_digest(Deletion::RecycleBin, &[0; 32]), Err(deletion));
    assert_eq!(service.database_settings().map(|_| ()), Err(settings));
}

/// An unlocked account holding login `login-1`, GitHub, with password `hunter2`, and
/// the service around it with its announcements drained.
fn service_with_a_login() -> (Arc<VaultService>, mpsc::Receiver<VaultChange>, Arc<FakeVaultServer>)
{
    let account = FakeVaultAccount::locked()
        .already_unlocked()
        .with_item_of(login_item("login-1", "GitHub"), &[(SecretField::Password, "hunter2")]);
    let server = account.server();
    let (service, changes) = service(account);
    (service, changes, server)
}

fn new_login(name: &str) -> LoginItem {
    LoginItem {
        name: name.into(),
        password: Some(Zeroizing::new("correct horse".into())),
        ..LoginItem::default()
    }
}

#[test]
fn a_created_login_is_listed_once_the_write_syncs() {
    let (service, changes, server) = service_with_a_login();
    let login = new_login("Mail");

    let written = service.write(&PlannedWrite::Create(&EditableItem::Login(login))).unwrap();

    assert_eq!(written, Written { item_id: "new-login-1".into(), sync_problem: None });
    assert_eq!(server.writes(), ["create Mail"]);
    let names: Vec<String> = service.items().unwrap().into_iter().map(|item| item.name).collect();
    assert_eq!(names, ["GitHub", "Mail"]);
    assert_eq!(changes.try_recv(), Ok(VaultChange::Replaced));
}

#[test]
fn an_edit_starts_from_the_item_as_the_account_holds_it() {
    let (service, _changes, server) = service_with_a_login();
    let change = |item: EditableItem| match item {
        EditableItem::Login(mut item) => {
            item.username = Some("ana.new".into());
            Ok(EditableItem::Login(item))
        }
        other => Ok(other),
    };

    service.write(&PlannedWrite::Edit { id: "login-1", change: &change }).unwrap();

    let sent = server.written_login("login-1").unwrap();
    assert_eq!(sent.username.as_deref(), Some("ana.new"));
    assert_eq!(
        sent.password.as_deref().map(String::as_str),
        Some("hunter2"),
        "(edit of the user name): expected the password kept"
    );
}

#[test]
fn a_failed_write_changes_nothing_on_the_device_and_says_why() {
    type FailWrites = fn(&FakeVaultServer);
    let cases: [(FailWrites, &str); 3] = [
        (FakeVaultServer::answer_writes_with_a_conflict, "Conflict"),
        (FakeVaultServer::answer_writes_as_item_missing, "ItemMissing"),
        (FakeVaultServer::refuse_writes, "Refused"),
    ];
    for (fail, kind) in cases {
        let (service, changes, server) = service_with_a_login();
        fail(&server);

        let error = service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap_err();

        assert!(format!("{error:?}").starts_with(kind), "(expected {kind}) received: {error:?}");
        assert_eq!(server.writes(), Vec::<String>::new());
        assert_eq!(service.items().unwrap().len(), 1, "({kind}): expected the item kept");
        assert_eq!(service.sync_problem(), None);
        assert!(changes.try_recv().is_err(), "({kind}): expected no change announced");
    }
}

#[test]
fn a_checked_trash_syncs_first_and_keeps_other_writes_out_until_it_is_done() {
    let (service, _changes, server) = service_with_a_login();
    let syncs_before = server.syncs_started();
    let (done, finished) = mpsc::channel();
    std::thread::scope(|scope| {
        let unchanged = || {
            assert_eq!(
                server.syncs_started(),
                syncs_before + 1,
                "(checked trash): expected a sync before the check"
            );
            // A write of the same vault, started during the check, waits for the turn.
            let done = done.clone();
            let service = &service;
            scope.spawn(move || {
                let keep = |item: EditableItem| Ok(item);
                let edit = service.write(&PlannedWrite::Edit { id: "login-1", change: &keep });
                done.send(edit.map(|_| ())).unwrap();
            });
            assert!(
                finished.recv_timeout(Duration::from_millis(300)).is_err(),
                "(checked trash): expected the other write to wait for the trash"
            );
            Ok(())
        };
        let trashed = service.trash_if_unchanged("login-1", &unchanged);
        assert!(trashed.is_ok(), "(checked trash): received: {trashed:?}");
    });
    // The edit came after: the item it edits is gone by then.
    let edit = finished.recv().unwrap();
    assert!(
        matches!(&edit, Err(WriteError::ItemMissing(_))),
        "(edit after the trash): expected ItemMissing | received: {edit:?}"
    );
    assert_eq!(server.writes(), ["trash login-1"]);
}

#[test]
fn a_checked_trash_that_finds_a_change_writes_nothing() {
    let (service, _changes, server) = service_with_a_login();
    let changed =
        || Err(CheckedTrashError::Changed("its content differs from what was copied".into()));
    let trashed = service.trash_if_unchanged("login-1", &changed);
    assert!(
        matches!(&trashed, Err(CheckedTrashError::Changed(reason)) if reason.contains("differs")),
        "(changed): expected Changed with the check's words | received: {trashed:?}"
    );
    assert!(server.writes().is_empty(), "(changed): expected nothing written");
}

/// Regression: a lock between the sync and the trash counted as a change of the item.
#[test]
fn a_checked_trash_of_a_vault_locked_during_the_check_says_it_was_locked() {
    let (service, _changes, server) = service_with_a_login();
    let locked = || {
        assert!(service.lock("test"), "(lock during the check): expected the vault unlocked");
        Err(CheckedTrashError::Changed("the vault did not list its items".into()))
    };
    let trashed = service.trash_if_unchanged("login-1", &locked);
    assert!(
        matches!(
            &trashed,
            Err(CheckedTrashError::Write(WriteError::NotUnlocked(ClosedVault::Locked, _)))
        ),
        "(locked during the check): expected NotUnlocked | received: {trashed:?}"
    );
    assert!(server.writes().is_empty(), "(locked): expected nothing written");
}

/// Regression: a sync that closed the vault had its reason dropped, and the advice was an
/// unlock also where only a login helps.
#[test]
fn a_sync_before_the_check_that_closes_the_vault_keeps_its_reason() {
    type CloseAtSync = fn(&FakeVaultServer);
    let cases: [(CloseAtSync, WriteError); 2] = [
        (
            FakeVaultServer::end_the_session_at_next_sync,
            WriteError::LoginRequired("locked, the security stamp changed".into()),
        ),
        (
            FakeVaultServer::change_account_keys_at_next_sync,
            WriteError::NotUnlocked(
                ClosedVault::Locked,
                "(vault write): expected an unlocked vault | received: locked, (sync): expected \
                 account keys the user key opens | received: others; locked"
                    .into(),
            ),
        ),
    ];
    for (close_at_sync, expected) in cases {
        let (service, _changes, server) = service_with_a_login();
        close_at_sync(&server);
        let plan = PlannedWrite::Trash { id: "login-1" };
        let written = service.write_if_unchanged(&plan, &|| Ok(()));
        assert!(
            matches!(&written, Err(CheckedWriteError::Write(error)) if *error == expected),
            "(checked write): expected {expected:?} | received: {written:?}"
        );

        let (service, _changes, server) = service_with_a_login();
        close_at_sync(&server);
        let trashed = service.trash_if_unchanged("login-1", &|| Ok(()));
        assert!(
            matches!(&trashed, Err(CheckedTrashError::Write(error)) if *error == expected),
            "(checked trash): expected {expected:?} | received: {trashed:?}"
        );
        assert!(server.writes().is_empty(), "(checked trash): expected nothing written");
    }
}

#[test]
fn a_checked_write_syncs_first_and_writes_nothing_when_the_check_finds_a_change() {
    let (service, _changes, server) = service_with_a_login();
    let syncs_before = server.syncs_started();
    let changed = || Err("the bin holds 4 items now, not the 3 shown".to_owned());
    let written = service.write_if_unchanged(&PlannedWrite::Trash { id: "login-1" }, &changed);
    assert!(
        matches!(&written, Err(CheckedWriteError::Changed(reason)) if reason.contains("not the 3")),
        "(changed): expected Changed with the check's words | received: {written:?}"
    );
    assert_eq!(server.syncs_started(), syncs_before + 1, "(changed): expected a sync first");
    assert!(server.writes().is_empty(), "(changed): expected nothing written");

    let unchanged = || Ok(());
    let written = service.write_if_unchanged(&PlannedWrite::Trash { id: "login-1" }, &unchanged);
    assert!(written.is_ok(), "(unchanged): received: {written:?}");
    assert_eq!(server.writes(), ["trash login-1"]);
}

#[test]
fn a_locked_vault_is_not_written() {
    let (service, _changes, server) = service_with_a_login();
    assert!(service.lock("test"));
    let error = service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap_err();
    assert_eq!(
        error,
        WriteError::NotUnlocked(
            ClosedVault::Locked,
            "(vault write): expected an unlocked vault | received: locked".into()
        )
    );
    assert_eq!(server.syncs_started(), 0);
}

#[test]
fn a_write_says_whether_the_vault_was_locked_or_logged_out() {
    let state = |state: &VaultState| match WriteError::not_unlocked("vault write", state) {
        WriteError::NotUnlocked(closed, reason) => (closed, reason),
        other => panic!("(not unlocked): received: {other:?}"),
    };
    let words = |received: &str| {
        format!("(vault write): expected an unlocked vault | received: {received}")
    };
    let locked = VaultState::Locked { email: "ana@example.com".into(), login_required: false };
    assert_eq!(state(&locked), (ClosedVault::Locked, words("locked")));
    let logged_out = VaultState::LoggedOut { reason: None };
    assert_eq!(state(&logged_out), (ClosedVault::LoggedOut, words("logged out")));
    let unreadable = VaultState::LoggedOut { reason: Some("no such file".into()) };
    assert_eq!(state(&unreadable), (ClosedVault::LoggedOut, words("logged out, no such file")));
}

#[test]
fn an_item_gone_since_the_write_was_asked_for_is_missing_not_refused() {
    let (service, _changes, server) = service_with_a_login();
    let keep = |item: EditableItem| Ok(item);

    let edit = service.write(&PlannedWrite::Edit { id: "login-9", change: &keep });
    let trash = service.write(&PlannedWrite::Trash { id: "login-9" });
    let restore = service.write(&PlannedWrite::Restore { id: "login-9" });

    for error in [edit.unwrap_err(), trash.unwrap_err(), restore.unwrap_err()] {
        assert!(
            matches!(&error, WriteError::ItemMissing(reason) if reason.contains("login-9")),
            "(item gone): expected ItemMissing naming it | received: {error:?}"
        );
    }
    assert_eq!(server.syncs_started(), 0);
}

/// Regression: the check that a write's item is still there built every item of the
/// vault to find one id.
#[test]
fn a_write_looks_for_its_item_without_listing_the_vault() {
    let (service, _changes, server) = service_with_a_login();
    let keep = |item: EditableItem| Ok(item);

    service.write(&PlannedWrite::Edit { id: "login-1", change: &keep }).unwrap();
    service.write(&PlannedWrite::Restore { id: "login-9" }).unwrap_err();
    service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap();

    assert_eq!(server.writes().len(), 2, "received: {:?}", server.writes());
    assert_eq!(server.full_listings(), 0, "(full listings): expected none for a write");
}

#[test]
fn a_write_whose_sync_fails_stands_and_reports_the_sync_problem() {
    let (service, changes, server) = service_with_a_login();
    server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));

    let written = service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap();

    assert_eq!(written.sync_problem.as_deref(), Some("(sync): offline"));
    assert_eq!(server.writes(), ["trash login-1"]);
    assert_eq!(service.sync_problem().as_deref(), Some("(sync): offline"));
    assert_eq!(changes.try_recv(), Ok(VaultChange::SyncFailed));
}

#[test]
fn the_account_is_free_while_a_write_is_on_the_network() {
    let (service, changes, server) = service_with_a_login();
    let network = server.hold_the_network();
    let writing = {
        let service = Arc::clone(&service);
        std::thread::spawn(move || service.write(&PlannedWrite::Trash { id: "login-1" }))
    };
    while server.syncs_started() == 0 {
        std::thread::yield_now();
    }
    // A write that kept the account would block these until the server answered.
    assert!(service.state().is_unlocked());
    assert_eq!(service.items().unwrap().len(), 1);
    // A sync waits for the write's turn: it would otherwise make the write's own
    // sync stale.
    let syncing = {
        let service = Arc::clone(&service);
        std::thread::spawn(move || service.sync())
    };
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(server.syncs_started(), 1, "(sync during a write): expected it to wait");
    drop(network);

    let written = writing.join().unwrap().unwrap();
    assert_eq!(written.sync_problem, None);
    syncing.join().unwrap().unwrap();
    assert!(service.items().unwrap().is_empty(), "(trashed item): expected it gone");
    assert_eq!(changes.try_recv(), Ok(VaultChange::Replaced));
}
