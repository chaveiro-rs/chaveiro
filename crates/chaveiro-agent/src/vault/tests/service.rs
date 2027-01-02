// SPDX-License-Identifier: GPL-3.0-or-later

//! [`VaultService`] itself: its state, its locks, and what it reads from an account.

use std::fs;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use chaveiro_prompt_proto as proto;
use chaveiro_vault::model::{ItemType, SecretField};

use crate::test_support::stack_residue::leave_a_key_schedule;
use crate::vault::items::{find_item, may_be_named};
use crate::vault::tests::{
    FAKE_TOTP_CODE, FakeVaultAccount, MASTER_PASSWORD, SERVER, config, load_vault_keys, login_item,
    read_only_service, service, strict_policy,
};
use crate::vault::{
    KeptWarnings, LoginError, PRIVATE_KEY_REFUSAL, PlannedWrite, VaultCapabilities, VaultChange,
    VaultError, VaultItem, VaultService, VaultState, VaultWarning, database_subject, read_wiped,
};

/// #323: a database's dialog names it as the source warnings do: cleaned, and cut in
/// the folders above the one holding the file when long.
#[test]
fn a_database_dialog_names_the_file_as_the_warnings_do() {
    assert_eq!(
        database_subject("~/vault\u{202e}.kdbx"),
        proto::Subject::Database { path: "~/vault.kdbx".into() }
    );
    let long = format!("/home/ana/{}team/vault.kdbx", "folder/".repeat(20));
    let proto::Subject::Database { path } = database_subject(&long) else {
        panic!("(long path): expected a database subject");
    };
    assert_eq!(
        path,
        chaveiro_core::source_words::database_words(&long, chaveiro_core::source_words::Fit::Cut)
    );
    let plain = path.replace(['\u{2068}', '\u{2069}'], "");
    assert!(
        plain.contains('\u{2026}') && plain.ends_with("/team/vault.kdbx"),
        "(long path): expected its folder and file whole | received: {plain}"
    );
}

#[test]
fn warnings_that_hold_follow_the_latest_report_and_notices_last_until_a_lock() {
    let weak = VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() };
    let weakened = VaultWarning::KdfWeakened { before: "a".into(), now: "b".into() };
    let mut kept = KeptWarnings::default();
    kept.take(vec![weak.clone(), weakened.clone(), VaultWarning::KdfChanged]);
    assert_eq!(kept.list(), [weak.clone(), weakened.clone(), VaultWarning::KdfChanged]);
    // A report that repeats a notice does not double it; one without the weakness
    // says the weakness is gone.
    kept.take(vec![VaultWarning::KdfChanged]);
    assert_eq!(kept.list(), [weakened, VaultWarning::KdfChanged]);
    kept.take(vec![weak.clone()]);
    kept.locked();
    assert_eq!(kept.list(), [weak]);
}

#[test]
fn a_service_reports_the_capabilities_of_its_account() {
    let (changed, _changes) = mpsc::channel();
    let full = VaultService::new(Box::new(FakeVaultAccount::locked()), changed);
    assert_eq!(
        full.capabilities(),
        VaultCapabilities {
            login: true,
            sync: true,
            write: true,
            quick_unlock: true,
            key_change: false
        }
    );
    assert_eq!(
        read_only_service().capabilities(),
        VaultCapabilities {
            login: false,
            sync: false,
            write: false,
            quick_unlock: false,
            key_change: false
        }
    );
}

#[test]
fn states_read_as_a_line_for_the_log() {
    let cases = [
        (VaultState::LoggedOut { reason: None }, "logged out"),
        (
            VaultState::LoggedOut { reason: Some("the cache is gone".into()) },
            "logged out (the cache is gone)",
        ),
        (
            VaultState::Locked { email: "ana@example.com".into(), login_required: false },
            "locked, ana@example.com",
        ),
        (
            VaultState::Unlocked { email: "ana@example.com".into(), login_required: true },
            "unlocked, ana@example.com, needs a new login to sync",
        ),
    ];
    for (state, line) in cases {
        assert_eq!(state.to_string(), line);
    }
}

#[test]
fn lock_announces_a_change_only_when_the_vault_was_unlocked() {
    let (service, changes) = service(FakeVaultAccount::locked());
    assert!(!service.lock("test"));
    assert!(changes.try_recv().is_err());

    service.prove_password(MASTER_PASSWORD).unwrap();
    let _ = changes.try_recv();
    assert!(service.lock("test"));
    assert_eq!(changes.try_recv(), Ok(VaultChange::Locked));
    assert!(!service.state().is_unlocked());
}

#[test]
fn only_a_use_of_the_secrets_that_worked_counts_as_use() {
    let (service, _changes) =
        service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
    let loaded = load_vault_keys(&service, &config(SERVER), &[], None);
    let source = loaded.entries[0].source.private_key_source().unwrap();
    // Lets the clock move, so a later use reads as later.
    let used_after = |what: &str, since: Instant, uses: &dyn Fn()| {
        std::thread::sleep(Duration::from_millis(2));
        uses();
        let used = service.last_used();
        assert!(used > since, "({what}): expected it to count as use | received: not");
        used
    };
    let started = service.last_used();

    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
    assert!(source.ready().is_none());
    let _ = (service.state(), service.ssh_keys(), service.last_sync());
    assert_eq!(service.last_used(), started, "(nothing worked): expected no use counted");

    let unlocked = used_after("unlock", started, &|| {
        service.prove_password(MASTER_PASSWORD).unwrap();
    });
    let checked = used_after("password check", unlocked, &|| {
        service.prove_password(MASTER_PASSWORD).unwrap();
    });
    let signed = used_after("a key to sign with", checked, &|| {
        assert!(source.ready().is_some());
    });
    // A sync is the daemon's own doing.
    service.sync().unwrap();
    assert_eq!(service.last_used(), signed);
}

#[test]
fn a_name_looked_up_in_either_half_of_the_vault_answers_as_its_whole_list_does() {
    let account = FakeVaultAccount::locked()
        .already_unlocked()
        .with_item_of(login_item("0b9c1a6e-0000-4000-8000-000000000001", "GitHub"), &[])
        .with_item_of(login_item("0b9c1a6e-0000-4000-8000-000000000002", "github"), &[])
        .with_item_of(login_item("7f1e2d3c-0000-4000-8000-000000000003", "Mail"), &[])
        .with_item_of(login_item("7f1e2d3c-0000-4000-8000-000000000004", "GitHub"), &[])
        .with_trashed("0b9c1a6e-0000-4000-8000-000000000002")
        .with_trashed("7f1e2d3c-0000-4000-8000-000000000003")
        .with_trashed("7f1e2d3c-0000-4000-8000-000000000004");
    let server = account.server();
    let (service, _changes) = service(account);
    let outcome = |items: &[VaultItem], asked: &str| {
        find_item(items, asked, &|command| crate::daemon::vault_command(None, command))
            .map(|item| item.id.clone())
            .map_err(|refusal| (refusal.reason, refusal.error.message))
    };

    for trashed in [false, true] {
        for asked in [
            "GITHUB",
            "mail",
            "0B9C1A6E",
            "7f1e2d3c",
            "7f1e2d3c-0000-4000-8000-000000000004",
            "nothing",
        ] {
            let listed = server.full_listings();
            let named = service.items_matching(trashed, &may_be_named(asked)).unwrap();
            assert_eq!(server.full_listings(), listed, "(full listings): expected none");
            let all = if trashed { service.trashed_items() } else { service.items() };
            assert_eq!(
                outcome(&named, asked),
                outcome(&all.unwrap(), asked),
                "(asked {asked:?}, trashed {trashed})"
            );
        }
    }
}

#[test]
fn kept_warnings_follow_the_latest_report_and_keep_a_change_until_a_lock() {
    let weak = VaultWarning::KdfBelowRecommended { iterations: 5000 };
    let mut kept = KeptWarnings::default();
    assert_eq!(kept.list(), []);

    kept.take(vec![weak.clone(), VaultWarning::KdfChanged]);
    assert_eq!(kept.list(), [weak.clone(), VaultWarning::KdfChanged]);
    // The next report no longer finds the KDF weak; the change notice stays.
    kept.take(Vec::new());
    assert_eq!(kept.list(), [VaultWarning::KdfChanged]);

    kept.take(vec![weak.clone()]);
    kept.locked();
    assert_eq!(kept.list(), [weak], "(after a lock): expected the weak KDF only");
}

#[test]
fn a_weak_kdf_is_reported_while_it_holds_and_a_logout_clears_it() {
    let (service, _changes) = service(FakeVaultAccount::locked().with_weak_kdf(5000));
    assert_eq!(service.warnings(), [], "(locked, never unlocked): expected no warning");

    service.prove_password(MASTER_PASSWORD).unwrap();
    let weak = [VaultWarning::KdfBelowRecommended { iterations: 5000 }];
    assert_eq!(service.warnings(), weak);
    service.sync().unwrap();
    assert!(service.lock("test"));
    assert_eq!(service.warnings(), weak, "(locked): expected the weak KDF still reported");

    service.logout().unwrap();
    assert_eq!(service.warnings(), [], "(logged out): expected no warning");
}

#[test]
fn a_kdf_change_a_sync_took_is_reported_until_the_vault_is_locked() {
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let (service, _changes) = service(account);
    service.prove_password(MASTER_PASSWORD).unwrap();

    server.change_kdf_at_next_sync();
    service.sync().unwrap();
    assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);
    // A later sync without a change does not take the notice back.
    service.sync().unwrap();
    assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);

    assert!(service.lock("test"));
    assert_eq!(service.warnings(), [], "(after a lock): expected the notice gone");
}

#[test]
fn a_login_that_accepts_a_kdf_change_reports_it() {
    let (service, _changes) = service(FakeVaultAccount::logged_out().with_changed_kdf());
    service.login("ana@example.com", MASTER_PASSWORD, None, true).unwrap();
    assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);

    // A failed login leaves what was kept alone.
    assert_eq!(
        service.login("ana@example.com", "wrong", None, true),
        Err(LoginError::WrongCredentials)
    );
    assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);
}

#[test]
fn a_file_is_read_whole_and_one_that_grew_since_it_was_measured_is_refused() {
    let scratch = crate::test_support::ScratchDirectory::created("read-wiped");
    let path = scratch.path().join("secret");
    fs::write(&path, b"eight by").unwrap();
    let open = || fs::File::open(&path).unwrap();

    assert_eq!(read_wiped(open(), 8).unwrap().as_slice(), b"eight by");
    let grown = read_wiped(open(), 5).unwrap_err();
    assert_eq!(grown.to_string(), "a file that is still being written", "(5 bytes measured)");
}

fn account_with_a_login() -> FakeVaultAccount {
    FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()).with_item_of(
        login_item("item-2", "GitHub"),
        &[
            (SecretField::Password, "hunter2"),
            (SecretField::Totp, "JBSWY3DPEHPK3PXP"),
            (SecretField::Notes, ""),
        ],
    )
}

#[test]
fn items_and_their_secrets_are_read_from_an_unlocked_vault_only() {
    let (service, _changes) = service(account_with_a_login());
    let locked = "(vault items): expected an unlocked vault | received: locked";
    assert_eq!(service.items(), Err(VaultError::Unavailable(locked.into())));
    let refused = service.reveal("item-2", SecretField::Password, 0).map(|_| ()).unwrap_err();
    assert_eq!(refused, VaultError::Unavailable(locked.into()));

    service.prove_password(MASTER_PASSWORD).unwrap();

    let items = service.items().unwrap();
    let listed: Vec<(&str, ItemType)> =
        items.iter().map(|item| (item.name.as_str(), item.item_type)).collect();
    assert_eq!(listed, [("deploy", ItemType::SshKey), ("GitHub", ItemType::Login)]);
    let password = service.reveal("item-2", SecretField::Password, 0).unwrap().unwrap();
    assert_eq!(password.value.as_str(), "hunter2");
    assert_eq!(format!("{password:?}"), "RevealedSecret { seconds_remaining: None, .. }");
}

#[test]
fn a_totp_field_reveals_the_current_code_and_how_long_it_lasts() {
    let (service, _changes) = service(account_with_a_login());
    service.prove_password(MASTER_PASSWORD).unwrap();

    let code = service.reveal("item-2", SecretField::Totp, 1_000_000_007).unwrap().unwrap();

    assert_eq!(code.value.as_str(), FAKE_TOTP_CODE);
    // 17 seconds into a 30-second step.
    assert_eq!(code.seconds_remaining, Some(13));
}

#[test]
fn a_revealed_secret_counts_as_use_and_an_absent_or_empty_one_does_not() {
    let (service, _changes) = service(account_with_a_login());
    service.prove_password(MASTER_PASSWORD).unwrap();
    let unlocked = service.last_used();
    std::thread::sleep(Duration::from_millis(2));

    // Notes stored empty, and no card number at all.
    assert!(service.reveal("item-2", SecretField::Notes, 0).unwrap().is_none());
    assert!(service.reveal("item-2", SecretField::CardNumber, 0).unwrap().is_none());
    assert_eq!(service.last_used(), unlocked, "(nothing revealed): expected no use counted");

    assert!(service.reveal("item-2", SecretField::Password, 0).unwrap().is_some());
    assert!(service.last_used() > unlocked, "(password revealed): expected a use counted");
}

#[test]
fn the_private_key_of_an_ssh_key_item_is_never_revealed() {
    let (service, _changes) = service(account_with_a_login());
    service.prove_password(MASTER_PASSWORD).unwrap();

    // The account would hand it over; the service does not ask.
    let refused = service.reveal("item-1", SecretField::SshPrivateKey, 0).map(|_| ()).unwrap_err();

    assert_eq!(refused, VaultError::Unavailable(PRIVATE_KEY_REFUSAL.into()));
}

/// Regression: what opening a key left on the stack stayed there while the server answered,
/// which can take minutes.
#[test]
fn nothing_a_key_left_on_the_stack_is_there_while_the_network_is_waited_for() {
    let account = FakeVaultAccount::locked()
        .already_unlocked()
        .with_item_of(login_item("login-1", "GitHub"), &[])
        .with_attachment("login-1", "notes.txt", b"text");
    let server = account.server();
    let (service, _changes) = service(account);
    server.mark_the_stack();
    let waits: [(&str, &dyn Fn()); 3] = [
        ("write", &|| drop(service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap())),
        ("attachment", &|| drop(service.attachment("login-1", "notes.txt").unwrap())),
        ("sync", &|| {
            // What the request did before it synced, such as the check of a password.
            leave_a_key_schedule();
            service.sync().unwrap();
        }),
    ];

    for (_, wait) in &waits {
        wait();
    }

    let left: Vec<(&str, usize)> =
        waits.iter().map(|(what, _)| *what).zip(server.residue_at_waits()).collect();
    assert_eq!(
        left,
        [("write", 0), ("attachment", 0), ("sync", 0)],
        "(marker bytes on the stack as each waits for the network)"
    );
}
