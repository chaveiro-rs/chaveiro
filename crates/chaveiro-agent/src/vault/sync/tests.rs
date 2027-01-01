// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::mpsc;

use chaveiro_core::policy::KeyPolicy;

use super::*;
use crate::vault::tests::{
    FakeNewerCopyWatch, FakeVaultAccount, MASTER_PASSWORD, ReadOnlyFakeAccount, read_only_service,
    service, strict_policy,
};
use crate::vault::{PlannedWrite, VaultError, WriteError};

#[test]
fn a_source_that_is_watched_syncs_by_itself_and_offers_no_sync() {
    let watch = Arc::new(FakeNewerCopyWatch::default());
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let (changed, _changes) = mpsc::channel();
    let service =
        VaultService::new(Box::new(ReadOnlyFakeAccount::new(account).watched_by(&watch)), changed);

    assert!(!service.capabilities().sync, "(capabilities): expected no sync to ask for");
    let held = service.newer_copy_watch().expect("the watch of the account");
    assert!(!held.has_newer_copy());
    watch.announce_a_newer_copy();
    assert!(held.has_newer_copy());
    assert!(!held.has_newer_copy(), "(watch): expected one change reported once");

    // The sync itself is the account's, as for any source.
    service.prove_password(MASTER_PASSWORD).unwrap();
    service.sync().unwrap();
    assert_eq!(server.fetches(), 1);
    assert!(read_only_service().newer_copy_watch().is_none());
}

#[test]
fn an_account_without_a_sync_or_writes_refuses_them() {
    let service = read_only_service();
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert_eq!(
        service.sync(),
        Err(SyncError::Unavailable(
            "(vault sync): expected a vault with a newer copy to bring | received: one that \
             has no other copy"
                .into()
        ))
    );
    assert_eq!(service.last_sync(), None);
    let read_only = "(vault write): expected a vault chaveiro changes | received: one it \
                     only reads; change it with the program that owns it";
    assert_eq!(
        service.write(&PlannedWrite::Trash { id: "item-1" }),
        Err(WriteError::Refused(read_only.into()))
    );
    assert_eq!(
        service.editable_item("item-1").map(|_| ()),
        Err(VaultError::Unavailable(read_only.into()))
    );
    // Refused locked too, before anything says "unlock first".
    service.lock("user");
    assert_eq!(
        service.write(&PlannedWrite::Trash { id: "item-1" }),
        Err(WriteError::Refused(read_only.into()))
    );
}

#[test]
fn a_sync_brings_what_the_server_holds_and_announces_it() {
    let account = FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy());
    let server = account.server();
    let (service, changes) = service(account);
    service.prove_password(MASTER_PASSWORD).unwrap();
    let before = service.last_sync();
    server.hold_only_the_rsa_key("item-2", "backup", KeyPolicy::vault_default());
    while changes.try_recv().is_ok() {}

    service.sync().unwrap();

    let names: Vec<String> = service.ssh_keys().into_iter().map(|key| key.name).collect();
    assert_eq!(names, ["backup"]);
    assert_eq!(changes.try_recv(), Ok(VaultChange::Replaced));
    assert_eq!(service.sync_problem(), None);
    assert_eq!(service.last_sync(), before.map(|time| time + 60));
}

#[test]
fn a_token_store_that_failed_at_open_is_the_sync_problem_until_a_sync_succeeds() {
    let problem = "(token store, api-key): expected the stored login to read back | \
                   received: busy";
    let account = FakeVaultAccount::locked()
        .with_key("item-1", "deploy", strict_policy())
        .with_token_store_problem(problem);
    let (service, _changes) = service(account);
    assert_eq!(
        service.sync_problem().as_deref(),
        Some(problem),
        "(sync problem at start): expected the store's error"
    );
    assert_eq!(service.login_method(), None, "(login method): expected unknown, not a guess");
    service.prove_password(MASTER_PASSWORD).unwrap();
    service.sync().unwrap();
    assert_eq!(service.sync_problem(), None, "(after a sync): expected no problem");
}

#[test]
fn the_account_is_free_while_a_sync_is_on_the_network() {
    let account = FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy());
    let server = account.server();
    let (service, changes) = service(account);
    service.prove_password(MASTER_PASSWORD).unwrap();
    while changes.try_recv().is_ok() {}

    let network = server.hold_the_network();
    let syncing = {
        let service = Arc::clone(&service);
        std::thread::spawn(move || service.sync())
    };
    while server.syncs_started() == 0 {
        std::thread::yield_now();
    }
    // A sync that kept the account would block these two until the server answered,
    // which it does not before the guard is dropped.
    assert!(service.state().is_unlocked());
    assert!(service.lock("test"));
    drop(network);

    // The vault it was for is locked now: nothing is applied, and nothing is wrong.
    let outcome = syncing.join().unwrap();
    assert!(matches!(outcome, Err(SyncError::Superseded(_))), "received: {outcome:?}");
    assert_eq!(service.sync_problem(), None);
    assert_eq!(changes.try_recv(), Ok(VaultChange::Locked));
    assert!(changes.try_recv().is_err(), "(late sync): expected no change announced");
}

/// The sync after an unlock runs on its own thread: a lock can land between its look
/// at the state and its start.
#[test]
fn a_sync_of_a_vault_locked_before_it_starts_is_not_a_failure() {
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let (service, changes) = service(account);
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert!(service.lock("test"));
    while changes.try_recv().is_ok() {}

    assert_eq!(
        service.sync(),
        Err(SyncError::Superseded(
            "(sync): expected the account unlocked | received: locked".into()
        ))
    );

    assert_eq!(service.sync_problem(), None);
    assert!(changes.try_recv().is_err(), "(refused sync): expected no change announced");
    assert_eq!(server.syncs_started(), 0, "(refused sync): expected the server not asked");
}

#[test]
fn not_unlocked_for_sync_names_the_state_and_no_account() {
    let locked = VaultState::Locked { email: "ana@example.com".into(), login_required: false };
    assert_eq!(
        not_unlocked_for_sync(&locked),
        "(sync): expected the account unlocked | received: locked"
    );
    assert_eq!(
        not_unlocked_for_sync(&VaultState::LoggedOut { reason: Some("a reason".into()) }),
        "(sync): expected the account unlocked | received: logged out"
    );
}

#[test]
fn a_sync_that_fails_is_remembered_until_one_works() {
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let (service, changes) = service(account);
    service.prove_password(MASTER_PASSWORD).unwrap();
    while changes.try_recv().is_ok() {}

    let offline = SyncError::Unavailable("(server): expected an answer | received: none".into());
    server.fail_syncs_with(Some(offline.clone()));
    assert_eq!(service.sync(), Err(offline));
    assert_eq!(
        service.sync_problem().as_deref(),
        Some("(server): expected an answer | received: none")
    );
    assert_eq!(
        changes.try_iter().collect::<Vec<_>>(),
        [VaultChange::SyncFailed],
        "(failed sync): expected the failure announced, and nothing replaced"
    );

    let ended = SyncError::LoginRequired("the server refused to renew the session".into());
    server.fail_syncs_with(Some(ended.clone()));
    assert_eq!(service.sync(), Err(ended));
    assert_eq!(
        service.state(),
        VaultState::Unlocked { email: "ana@example.com".into(), login_required: true }
    );

    server.fail_syncs_with(None);
    service.sync().unwrap();
    assert_eq!(service.sync_problem(), None);
}

#[test]
fn what_a_fetch_brought_back_opens_only_as_what_it_is() {
    assert_eq!(FetchedVault::new(7_u32).into_inner::<u32>(), Some(7));
    assert_eq!(FetchedVault::new(7_u32).into_inner::<String>(), None);
    assert_eq!(format!("{:?}", FetchedVault::new("secret")), "FetchedVault { .. }");
}
