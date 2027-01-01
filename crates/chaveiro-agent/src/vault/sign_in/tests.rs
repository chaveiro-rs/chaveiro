// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::{Arc, mpsc};
use std::time::Instant;

use chaveiro_core::policy::KeyPolicy;
use chaveiro_ssh::certificate::testing::CertificateSpec;

use super::*;
use crate::vault::tests::{
    FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET, FAKE_SSO_CODE, FakeVaultAccount, FakeVaultServer,
    LOGGED_OUT_DURING_LOGIN, LOGIN_CODE, MASTER_PASSWORD, PROMPTLY, fixture_key_certificate,
    login_with_meanwhile, read_only_service, service, strict_policy,
    wait_for_a_login_on_the_network,
};
use crate::vault::{PlannedWrite, SyncError};

#[test]
fn an_account_without_a_login_refuses_to_log_in_and_out() {
    let service = read_only_service();
    let no_login = "(vault login): expected a vault with an account on a server | received: \
                    one that has none, such as a database file; unlock it instead";
    assert_eq!(
        service.login("ana@example.com", MASTER_PASSWORD, None, false),
        Err(LoginError::Unavailable(no_login.into()))
    );
    assert_eq!(
        service.send_login_email("ana@example.com", MASTER_PASSWORD, false),
        Err(LoginError::Unavailable(no_login.into()))
    );
    assert_eq!(service.logout(), Err(VaultError::Unavailable(no_login.into())));
    assert_eq!(service.login_method(), None);
    // The password still opens it: unlocking is not a login.
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert!(service.state().is_unlocked());
}

const KEYRING_PROBLEM: &str = "(secret service collection \"Login\"): expected it unlocked | \
                               received: locked, and the provider would unlock it only \
                               with a prompt";

/// The tokens may be in a keyring this run could not use: an account that finds no
/// session says so, until a login puts one in the store this run uses.
#[test]
fn a_login_wanted_while_the_keyring_was_passed_over_is_blamed_on_the_keyring_until_a_login() {
    let account = FakeVaultAccount::locked().with_login_required();
    let (service, _changes) = service(account);
    assert_eq!(service.keyring_problem(), None, "(before it is noted): expected none");

    service.note_keyring_problem(Some(KEYRING_PROBLEM.to_owned()));
    assert_eq!(
        service.keyring_problem().as_deref(),
        Some(KEYRING_PROBLEM),
        "(keyring problem of an account that needs a login)"
    );

    service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
    assert_eq!(service.keyring_problem(), None, "(after a login): expected none");
}

#[test]
fn a_logout_forgets_the_keyring_problem() {
    let account = FakeVaultAccount::locked().with_login_required();
    let (service, _changes) = service(account);
    service.note_keyring_problem(Some(KEYRING_PROBLEM.to_owned()));
    service.logout().unwrap();
    assert_eq!(service.keyring_problem(), None, "(after a logout): expected none");
}

/// An account that found its tokens in the files has them: a login it wants later is
/// the server's doing, whatever the keyring was at start.
#[test]
fn an_account_that_found_its_tokens_is_never_blamed_on_the_keyring() {
    let (service, _changes) = service(FakeVaultAccount::locked());
    service.note_keyring_problem(Some(KEYRING_PROBLEM.to_owned()));
    assert_eq!(
        service.keyring_problem(),
        None,
        "(keyring problem of an account that needs no login): expected none"
    );
}

/// Runs `network_step` on its own thread while `server` holds the network, and checks
/// from a third thread that the account answers meanwhile. A step that kept the
/// account fails the check after [`PROMPTLY`] instead of hanging the test.
fn assert_account_free_during<R: Send + 'static>(
    what: &str,
    service: &Arc<VaultService>,
    server: &FakeVaultServer,
    network_step: impl FnOnce(&VaultService) -> R + Send + 'static,
) -> R {
    let network = server.hold_the_network();
    let before = server.logins_started();
    let stepping = {
        let service = Arc::clone(service);
        std::thread::spawn(move || network_step(&service))
    };
    let reached = wait_for_a_login_on_the_network(server, before);
    let (answered, answer) = mpsc::channel();
    {
        let service = Arc::clone(service);
        // Both read the account: the key list an `ssh` request asks for, and the
        // state `vault status` and the window show.
        std::thread::spawn(move || answered.send((service.state(), service.ssh_keys())));
    }
    let answer = answer.recv_timeout(PROMPTLY);
    // Let the step finish whatever the outcome, so a failure does not leave it hanging.
    drop(network);
    let result = stepping.join().unwrap();
    assert!(reached, "({what}): expected it to reach the network | received: it never did");
    assert!(
        answer.is_ok(),
        "(account during {what}): expected free | received: held for {}s",
        PROMPTLY.as_secs()
    );
    result
}

/// Regression (#33): a login held the account through its network calls, so the key
/// list for an `ssh` request, `vault status` and the window waited for the server.
#[test]
fn the_account_is_free_while_a_login_is_on_the_network() {
    let account = FakeVaultAccount::locked()
        .with_login_required()
        .with_key("item-1", "deploy", strict_policy())
        .asking_for(CodeRequest::Email { address: None });
    let server = account.server();
    let (service, _changes) = service(account);

    let asked = assert_account_free_during("password login", &service, &server, |service| {
        service.login("ana@example.com", MASTER_PASSWORD, None, false)
    });
    assert_eq!(asked, Err(LoginError::CodeRequired(CodeRequest::Email { address: None })));
    assert_account_free_during("login email", &service, &server, |service| {
        service.send_login_email("ana@example.com", MASTER_PASSWORD, false)
    })
    .unwrap();
    let code =
        LoginCode { request: CodeRequest::Email { address: None }, code: LOGIN_CODE.to_owned() };
    assert_account_free_during("login with a code", &service, &server, move |service| {
        service.login("ana@example.com", MASTER_PASSWORD, Some(&code), false)
    })
    .unwrap();
    assert!(service.state().is_unlocked());
}

/// Regression (#33): the API key grant and the download held the account too.
#[test]
fn the_account_is_free_while_an_api_key_login_is_on_the_network() {
    let account = FakeVaultAccount::logged_out();
    let server = account.server();
    let (service, _changes) = service(account);
    let key = ApiKey::new(FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET).unwrap();

    let pending = assert_account_free_during("API key login", &service, &server, |service| {
        service.start_api_key_login(key)
    })
    .unwrap();
    assert_eq!(
        service.finish_downloaded_login(&pending, "wrong", false),
        Err(LoginError::WrongCredentials)
    );
    assert!(!service.state().is_unlocked(), "(wrong password): expected nothing applied");
    service.finish_downloaded_login(&pending, MASTER_PASSWORD, false).unwrap();
    assert!(service.state().is_unlocked());
    assert_eq!(service.login_method(), Some(LoginMethod::ApiKey));
}

/// Regression: a login brings the server's copy as a sync does, but an item trashed
/// before it, and restored on the server since, stayed out of the key list.
#[test]
fn a_login_lists_a_key_restored_since_it_was_trashed_and_a_failed_one_does_not() {
    let account =
        FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let server = account.server();
    let (service, _changes) = service(account);
    service.prove_password(MASTER_PASSWORD).unwrap();
    server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));
    service.write(&PlannedWrite::Trash { id: "item-1" }).unwrap();
    let listed = || service.ssh_keys().into_iter().map(|key| key.name).collect::<Vec<_>>();
    assert!(listed().is_empty(), "(after the trash): expected no key | received: {:?}", listed());

    service.login("ana@example.com", "wrong", None, false).unwrap_err();
    assert!(listed().is_empty(), "(failed login): expected no key | received: {:?}", listed());

    // The fake's copy still holds the item, as the server's does once it is restored.
    service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
    assert_eq!(listed(), ["deploy"], "(keys after the login)");
}

/// A key trashed while a login is on the network, its sync failing: the copy the login
/// brings may be older than the trash, so the key stays out of the list.
#[test]
fn a_login_does_not_list_a_key_trashed_while_it_was_on_the_network() {
    let account =
        || FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let trash = |service: &VaultService, server: &FakeVaultServer| {
        server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));
        service.write(&PlannedWrite::Trash { id: "item-1" }).unwrap();
    };
    let listed = |service: &VaultService| {
        service.ssh_keys().into_iter().map(|key| key.name).collect::<Vec<_>>()
    };
    let none: Vec<String> = Vec::new();

    let by_password = account();
    let server = by_password.server();
    let (service, _changes) = service(by_password);
    service.prove_password(MASTER_PASSWORD).unwrap();
    login_with_meanwhile(&service, &server, || trash(&service, &server)).unwrap();
    assert_eq!(none, listed(&service), "(keys after a password login)");

    // Downloaded before the trash, finished with the master password after it.
    let by_api_key = account();
    let server = by_api_key.server();
    let (service, _changes) = self::service(by_api_key);
    service.prove_password(MASTER_PASSWORD).unwrap();
    let key = ApiKey::new(FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET).unwrap();
    let pending = service.start_api_key_login(key).unwrap();
    trash(&service, &server);
    service.finish_downloaded_login(&pending, MASTER_PASSWORD, false).unwrap();
    assert_eq!(none, listed(&service), "(keys after an API key login)");

    // A login started after the trash brings what the server holds now.
    let sign_in = service.start_sso_login(None, "http://localhost:8065".into()).unwrap();
    let pending = service.redeem_sign_in(&*sign_in, FAKE_SSO_CODE, None).unwrap();
    service.finish_downloaded_login(&pending, MASTER_PASSWORD, false).unwrap();
    assert_eq!(vec!["deploy".to_owned()], listed(&service), "(keys after a later login)");
}

/// Regression (review of #33): a lock while a login was on the network found the vault
/// locked, did nothing, and the login then unlocked it behind a locked screen. The
/// lock now wins: the login is applied, and the vault locked.
#[test]
fn a_login_that_comes_back_after_a_lock_is_applied_locked() {
    let account = FakeVaultAccount::locked().with_login_required().with_changed_kdf();
    let server = account.server();
    let (service, changes) = service(account);

    let login = login_with_meanwhile(&service, &server, || {
        assert!(
            !service.lock("screen-lock"),
            "(lock during the login): expected the vault locked already"
        );
    });

    login.unwrap();
    assert_eq!(service.take_lock_applied_by_login().as_deref(), Some("screen-lock"));
    assert_eq!(service.take_lock_applied_by_login(), None, "(taken twice): expected once");
    assert_eq!(
        service.state(),
        VaultState::Locked { email: "ana@example.com".into(), login_required: false },
        "(after the login): expected its session applied and the vault locked"
    );
    assert_eq!(service.login_method(), Some(LoginMethod::Password));
    assert_eq!(service.warnings(), [], "(locked): expected the change notice seen");
    assert_eq!(
        changes.try_iter().collect::<Vec<_>>(),
        [VaultChange::Replaced, VaultChange::Locked],
        "(the login, then the lock it owed): expected both announced"
    );
    // A later login, with no lock in between, leaves the vault unlocked.
    login_with_meanwhile(&service, &server, || {}).unwrap();
    assert!(service.state().is_unlocked());
    assert_eq!(service.take_lock_applied_by_login(), None, "(no lock): expected none to record");
}

/// Regression (review of #111): the lock a login applies when one came in meanwhile
/// took the custom fields with it, and the certificates of the vault's keys were lost
/// until the next unlock.
#[test]
fn a_login_that_is_applied_locked_keeps_the_certificates_of_the_vault() {
    let line = fixture_key_certificate(&CertificateSpec::default());
    let account = FakeVaultAccount::locked()
        .with_login_required()
        .with_changed_kdf()
        .with_key("item-1", "deploy", strict_policy())
        .with_certificate("item-1", &line);
    let server = account.server();
    let (service, _changes) = service(account);

    login_with_meanwhile(&service, &server, || {
        service.lock("screen-lock");
    })
    .unwrap();

    assert_eq!(
        service.state(),
        VaultState::Locked { email: "ana@example.com".into(), login_required: false },
        "(after the login): expected the vault locked"
    );
    assert_eq!(
        service.ssh_key_certificates().get("item-1"),
        Some(&line),
        "(locked by the login): expected the certificate of item-1 kept"
    );
}

/// A lock asked for while nothing was logging in is not one a later login applied.
#[test]
fn a_lock_of_a_locked_vault_before_a_login_is_not_one_the_login_applied() {
    let account = FakeVaultAccount::locked().with_login_required();
    let server = account.server();
    let (service, _changes) = service(account);
    assert!(!service.lock("idle"));
    login_with_meanwhile(&service, &server, || {}).unwrap();
    assert!(service.state().is_unlocked());
    assert_eq!(service.take_lock_applied_by_login(), None);
}

#[test]
fn a_second_login_waits_for_the_first_to_finish() {
    let account = FakeVaultAccount::locked().with_login_required();
    let server = account.server();
    let (service, _changes) = service(account);

    let login = login_with_meanwhile(&service, &server, || {
        let second = {
            let service = Arc::clone(&service);
            std::thread::spawn(move || {
                service.send_login_email("ana@example.com", MASTER_PASSWORD, false)
            })
        };
        // Started, the second would reach the network at once: it never does while
        // the first holds its turn.
        assert!(
            !wait_for_a_login_on_the_network(&server, 1),
            "(second login while the first is on the network): expected it to wait | \
             received: it reached the network"
        );
        // Joined on its own thread: it runs once the first finishes, after this returns.
        std::thread::spawn(move || second.join().unwrap().unwrap());
    });

    login.unwrap();
    let deadline = Instant::now() + PROMPTLY;
    while server.logins_started() < 2 && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(server.logins_started(), 2, "(second login): expected it to run after");
}

/// A logout while a login is on the network wins: it is the user's later action, and
/// the login must not bring back what it removed.
#[test]
fn a_login_that_comes_back_after_a_logout_is_refused_and_still_announced() {
    let account = FakeVaultAccount::locked().with_login_required();
    let server = account.server();
    let (service, changes) = service(account);

    let login = login_with_meanwhile(&service, &server, || service.logout().unwrap());

    assert_eq!(login, Err(LoginError::Unavailable(LOGGED_OUT_DURING_LOGIN.to_owned())));
    assert_eq!(service.state(), VaultState::LoggedOut { reason: None });
    assert_eq!(service.warnings(), [], "(refused login): expected nothing kept");
    assert_eq!(
        changes.try_iter().collect::<Vec<_>>(),
        [VaultChange::Replaced, VaultChange::Replaced],
        "(logout, then the refused login): expected both announced"
    );
}

#[test]
fn what_a_login_brought_back_opens_only_as_what_it_is() {
    assert_eq!(FetchedLogin::new(7_u32).into_inner::<u32>(), Some(7));
    assert_eq!(FetchedLogin::new(7_u32).into_inner::<String>(), None);
    assert_eq!(format!("{:?}", FetchedLogin::new("secret")), "FetchedLogin { .. }");
}
