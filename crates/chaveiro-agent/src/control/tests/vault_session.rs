// SPDX-License-Identifier: GPL-3.0-or-later

//! Unlocking, syncing, logging in to and out of a vault over the control channel.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_platform::ipc::Stream;
use chaveiro_proto::{
    ErrorCode, Request, Response, SecretText, SshKeyState, TerminalAction, TerminalCodeSource,
    TerminalSecret, TerminalSubject, VaultLoginMethod, VaultState, VaultStatus,
};
use chaveiro_ssh::security_key::testing::{Scripted, ScriptedAuthenticator};
use chaveiro_ssh::security_key::{Authenticator, AuthenticatorError};
use chaveiro_vault::api::{SecurityKeyChallenge, ServerUrl};

use crate::control::tests::{TypingUser, account_with_a_key, refusal, vault_config, vault_of};
use crate::daemon::tests::{
    KEEPASS_VAULT_SECTION, Sandbox, config_with_key, scripted, start_headless_with_vault,
    start_with_vault,
};
use crate::daemon::{Daemon, Replacements};
use crate::test_support::audit_lines;
use crate::vault::tests::{
    FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET, FakeVaultAccount, LOGIN_CODE, MASTER_PASSWORD,
    ReadOnlyFakeAccount,
};
use crate::vault::{CodeRequest, SyncError};

#[test]
fn a_vault_unlocks_and_logs_in_through_the_terminal_with_no_display() {
    let sandbox = Sandbox::new("control-vault-terminal", &vault_config());
    let _daemon = start_headless_with_vault(&sandbox, account_with_a_key());
    let mut control = sandbox.control();

    // Without a terminal the answer is as before.
    let error = refusal(control.call(&Request::VaultUnlock));
    assert!(error.message.ends_with("the client offered no terminal"), "received: {error}");

    let mut user = TypingUser::typing(&["wrong", MASTER_PASSWORD]);
    let vault = vault_of(user.call(&mut control, &Request::VaultUnlock));
    assert_eq!(vault.state, VaultState::Unlocked);
    assert_eq!(user.rejections(), [None, Some("Wrong master password. Try again.")]);
    assert_eq!(
        (user.asked[0].ask, user.asked[0].action),
        (TerminalSecret::MasterPassword, TerminalAction::Unlock)
    );

    // A refusal in the terminal is a denial, and says where it happened.
    assert_eq!(vault_of(control.call(&Request::VaultLock)).state, VaultState::Locked);
    let error = refusal(TypingUser::typing(&[]).call(&mut control, &Request::VaultUnlock));
    assert_eq!(
        error.message,
        "(vault unlock): expected the master password in the terminal | received: it was refused"
    );

    let sandbox = Sandbox::new("control-login-terminal", &vault_config());
    let account = FakeVaultAccount::logged_out().asking_for(CodeRequest::Authenticator);
    let _daemon = start_headless_with_vault(&sandbox, account);
    let mut user = TypingUser::typing(&[MASTER_PASSWORD, LOGIN_CODE]);
    let vault = vault_of(user.call(&mut sandbox.control(), &login_as("ana@example.com")));
    assert_eq!(vault.state, VaultState::Unlocked);
    let asked: Vec<_> =
        user.asked.iter().map(|ask| (ask.ask, ask.action, ask.code_source.clone())).collect();
    assert_eq!(
        asked,
        [
            (TerminalSecret::MasterPassword, TerminalAction::Login, None),
            (TerminalSecret::Code, TerminalAction::Login, Some(TerminalCodeSource::Authenticator)),
        ]
    );

    // With an API key, the terminal is asked for the master password only, for the
    // account the key belongs to.
    let sandbox = Sandbox::new("control-login-api-key-terminal", &vault_config());
    let account = FakeVaultAccount::logged_out().asking_for(CodeRequest::Authenticator);
    let _daemon = start_headless_with_vault(&sandbox, account);
    let mut user = TypingUser::typing(&["wrong", MASTER_PASSWORD]);
    let vault = vault_of(user.call(&mut sandbox.control(), &the_fake_key()));
    assert_eq!(vault.login_method, Some(VaultLoginMethod::ApiKey));
    let asked: Vec<_> =
        user.asked.iter().map(|ask| (ask.ask, ask.subject.clone(), ask.rejected.clone())).collect();
    let subject = TerminalSubject::Vault {
        account: "ana@example.com".into(),
        server: "vault.example.com".into(),
    };
    assert_eq!(
        asked,
        [
            (TerminalSecret::MasterPassword, subject.clone(), None),
            (
                TerminalSecret::MasterPassword,
                subject,
                Some("Wrong master password. Try again.".into())
            ),
        ]
    );
}

#[test]
fn a_vault_that_is_only_read_says_so_and_refuses_the_rest_unasked() {
    let config = format!("{}{KEEPASS_VAULT_SECTION}", config_with_key("work"));
    let sandbox = Sandbox::new("control-vault-read-only", &config);
    // One answer in the script, for the unlock at the end: a refusal that asked the
    // user first would use it up.
    let script = format!("secret:{MASTER_PASSWORD}");
    let account = ReadOnlyFakeAccount::new(account_with_a_key());
    let _daemon = start_with_vault(&sandbox, &script, account);
    let mut control = sandbox.control();

    let status = vault_of(control.call(&Request::VaultStatus));
    assert_eq!(status.server, "~/work.kdbx");
    assert_eq!(status.kind, chaveiro_proto::VaultKind::Keepass);
    assert_eq!(
        status.supports,
        chaveiro_proto::VaultSupport {
            login: false,
            sync: false,
            write: false,
            quick_unlock: false
        }
    );
    assert_eq!((status.synced_seconds_ago, status.login_method), (None, None));

    let secret = |text: &str| SecretText::new(text.to_owned());
    let refused = [
        (
            Request::VaultLogin { email: None, accept_kdf_change: false },
            "unsupported-by-vault",
            "(vault ~/work.kdbx): expected a vault with an account on a server to log in | \
             received: a KeePass database file",
        ),
        (
            Request::VaultLoginApiKey {
                client_id: secret(FAKE_API_CLIENT_ID),
                client_secret: secret(FAKE_API_CLIENT_SECRET),
                accept_kdf_change: false,
            },
            "unsupported-by-vault",
            "(vault ~/work.kdbx): expected a vault with an account on a server to log in | \
             received: a KeePass database file",
        ),
        (
            Request::VaultLogout,
            "unsupported-by-vault",
            "(vault ~/work.kdbx): expected a vault with an account on a server to log out | \
             received: a KeePass database file",
        ),
        (
            Request::VaultSync,
            "unsupported-by-vault",
            "(vault ~/work.kdbx): expected a vault with a newer copy elsewhere to sync | \
             received: a KeePass database file",
        ),
        (
            Request::VaultQuickUnlockEnable,
            "unsupported-by-vault",
            "(vault ~/work.kdbx): expected a vault that seals its key under a system \
             credential to turn quick unlock on | received: a KeePass database file",
        ),
        (
            Request::VaultTrash { item: "deploy".into() },
            "read-only-vault",
            "(vault ~/work.kdbx): expected a vault chaveiro changes to write to it | \
             received: a KeePass database file",
        ),
    ];
    for (request, reason, message) in refused {
        let error = refusal(control.call(&request));
        assert_eq!(
            (error.code, error.reason.as_deref(), error.message.as_str()),
            (ErrorCode::NotAllowed, Some(reason), message),
            "{}",
            request.name()
        );
    }

    // What every vault does still works, and the script's one answer is still there.
    let unlocked = vault_of(control.call(&Request::VaultUnlock));
    assert_eq!(unlocked.state, VaultState::Unlocked);
}

#[test]
fn a_weak_kdf_reaches_the_client_once_the_vault_unlocks_and_stays_after_a_lock() {
    let sandbox = Sandbox::new("control-vault-weak-kdf", &vault_config());
    let script = format!("secret:{MASTER_PASSWORD}");
    let _daemon = start_with_vault(&sandbox, &script, account_with_a_key().with_weak_kdf(5000));
    let mut control = sandbox.control();
    let weak = [chaveiro_proto::VaultWarning::KdfBelowRecommended { iterations: 5000 }];

    assert_eq!(vault_of(control.call(&Request::VaultStatus)).warnings, []);
    assert_eq!(vault_of(control.call(&Request::VaultUnlock)).warnings, weak);
    assert_eq!(vault_of(control.call(&Request::VaultLock)).warnings, weak);
}

#[test]
fn the_vault_unlocks_through_the_dialog_and_locks_on_request() {
    let sandbox = Sandbox::new("control-vault", &vault_config());
    let script = format!("secret:wrong,secret:{MASTER_PASSWORD}");
    let _daemon = start_with_vault(&sandbox, &script, account_with_a_key());
    let mut control = sandbox.control();
    let vault_key_gate = |control: &mut chaveiro_proto::Client<Stream>| {
        let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
            panic!("expected the keys");
        };
        let key = keys.into_iter().find(|key| key.name == "deploy").unwrap();
        (key.state, key.policy.gate)
    };

    let locked = vault_of(control.call(&Request::VaultStatus));
    assert_eq!(
        locked,
        VaultStatus {
            server: "https://vault.example.com".into(),
            kind: chaveiro_proto::VaultKind::Bitwarden,
            supports: chaveiro_proto::VaultSupport::default(),
            state: VaultState::Locked,
            account: Some("ana@example.com".into()),
            login_required: false,
            reason: None,
            ssh_keys: 1,
            synced_seconds_ago: Some(0),
            sync_problem: None,
            // The configuration names no email and leaves the rest to the defaults.
            configured_email: None,
            cli_gate: Some("confirm".into()),
            clipboard_clear_seconds: Some(30),
            login_method: Some(VaultLoginMethod::Password),
            warnings: Vec::new(),
            keyring_problem: None,
            trash_deletes_for_good: false,
        }
    );
    assert_eq!(vault_key_gate(&mut control), (SshKeyState::Locked, "confirm".to_owned()));
    // The vault, not a passphrase of its own, is what unlocks a vault key.
    let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
        panic!("expected the keys");
    };
    let deploy = keys.iter().find(|key| key.name == "deploy").map(|key| key.passphrase);
    assert_eq!(deploy, Some(Some(false)), "(vault key deploy): expected no passphrase");

    // A wrong password first: the dialog asks again and the second one opens it.
    let unlocked = vault_of(control.call(&Request::VaultUnlock));
    assert_eq!(unlocked, VaultStatus { state: VaultState::Unlocked, ..locked.clone() });
    // The answer comes after the keys took the policies the vault revealed.
    assert_eq!(
        vault_key_gate(&mut control),
        (SshKeyState::Unlocked { remaining_seconds: None }, "none".to_owned())
    );
    let Response::Status(status) = control.call(&Request::Status).unwrap() else {
        panic!("expected a status");
    };
    assert_eq!(status.vault, Some(unlocked.clone()));
    assert_eq!((status.keys, status.unlocked_keys), (2, 1));

    // Unlocking what is unlocked asks nobody: the script has no answer left to give.
    assert_eq!(vault_of(control.call(&Request::VaultUnlock)), unlocked);

    assert_eq!(vault_of(control.call(&Request::VaultLock)), locked);
    assert_eq!(vault_key_gate(&mut control), (SshKeyState::Locked, "confirm".to_owned()));
    // Locking what is locked is not an event.
    assert_eq!(vault_of(control.call(&Request::VaultLock)), locked);

    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 2, "received: {audit:?}");
    assert!(
        audit[0].contains(r#""action":"unlock","outcome":"allowed""#)
            && audit[0].contains(r#""subject":"ana@example.com""#)
            && audit[0].contains(r#""approval":"master-password""#)
            && audit[0].contains(r#""process":{"pid":"#),
        "received: {}",
        audit[0]
    );
    assert!(
        audit[1].contains(r#""action":"lock","outcome":"allowed","reason":"user""#),
        "received: {}",
        audit[1]
    );
}

#[test]
fn a_vault_unlock_that_the_user_does_not_finish_leaves_it_locked_and_says_why() {
    let cases = [
        ("deny", "the dialog was denied", "denied", "user-denied"),
        ("secret:a,secret:b,secret:c", "a wrong one too many times", "denied", "too-many-attempts"),
    ];
    for (index, (script, received, outcome, reason)) in cases.into_iter().enumerate() {
        let sandbox = Sandbox::new(&format!("control-vault-no-{index}"), &vault_config());
        let _daemon = start_with_vault(&sandbox, script, account_with_a_key());
        let mut control = sandbox.control();

        let error = refusal(control.call(&Request::VaultUnlock));

        assert_eq!(error.code, ErrorCode::NotApproved);
        assert_eq!(
            error.message,
            format!(
                "(vault unlock): expected the master password in the dialog | received: {received}"
            )
        );
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(&format!(
                r#""action":"unlock","outcome":"{outcome}","reason":"{reason}""#
            )),
            "received: {}",
            audit[0]
        );
    }
}

#[test]
fn locking_the_ssh_keys_locks_the_vault_that_holds_some_of_them() {
    let sandbox = Sandbox::new("control-vault-ssh-lock", &vault_config());
    let script = format!("secret:{MASTER_PASSWORD}");
    let _daemon = start_with_vault(&sandbox, &script, account_with_a_key());
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    // The key from a file is locked already; only the vault's is counted.
    let locked = control.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
    assert_eq!(locked, Response::SshLocked { locked: 0 });
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);

    let locked = control.call(&Request::SshLock { key: Some("deploy".into()) }).unwrap();
    assert_eq!(locked, Response::SshLocked { locked: 1 });
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
}

#[test]
fn vault_requests_say_when_there_is_no_vault_or_no_account() {
    let sandbox = Sandbox::new("control-no-vault", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted("deny")).unwrap();
    let mut control = sandbox.control();
    for request in [Request::VaultStatus, Request::VaultUnlock, Request::VaultLock] {
        let error = refusal(control.call(&request));
        assert_eq!(error.code, ErrorCode::NoVault, "received for {request:?}: {error}");
        assert!(
            error.message.starts_with("(vault): expected a [vault] section"),
            "received: {error}"
        );
        // What to do about it: name the setting, the file, and that a restart is needed.
        let file = sandbox.options.config_file.display();
        assert!(
            error
                .message
                .contains(&format!("add `server = \"<url>\"` under [vault] in {file} and"))
                && error.message.contains("restart the agent"),
            "(missing [vault]): expected the fix and the restart | received: {error}"
        );
    }
    let Response::Status(status) = control.call(&Request::Status).unwrap() else {
        panic!("expected a status");
    };
    assert_eq!(status.vault, None);

    let sandbox = Sandbox::new("control-vault-logged-out", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
    let mut control = sandbox.control();
    let status = vault_of(control.call(&Request::VaultStatus));
    assert_eq!((status.state, status.account, status.ssh_keys), (VaultState::LoggedOut, None, 0));
    let error = refusal(control.call(&Request::VaultUnlock));
    assert_eq!(error.code, ErrorCode::VaultLoggedOut);
    assert_eq!(
        error.message,
        "(vault https://vault.example.com): expected a logged-in account to unlock | received: logged out"
    );
}

fn served_names(control: &mut chaveiro_proto::Client<Stream>) -> Vec<String> {
    let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
        panic!("expected the keys");
    };
    keys.into_iter().map(|key| key.name).collect()
}

#[test]
fn a_sync_on_request_serves_what_the_server_holds_now() {
    let sandbox = Sandbox::new("control-vault-sync", &vault_config());
    let account = account_with_a_key();
    let server = account.server();
    let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
    let mut control = sandbox.control();

    let locked = refusal(control.call(&Request::VaultSync));
    assert_eq!(locked.code, ErrorCode::VaultLocked);
    assert_eq!(
        locked.message,
        "(vault https://vault.example.com): expected an unlocked vault to sync | received: \
         locked; `chaveiro vault unlock` first"
    );
    assert_eq!(server.syncs_started(), 0, "(locked vault): expected no sync started");

    vault_of(control.call(&Request::VaultUnlock));
    assert_eq!(served_names(&mut control), ["work", "deploy"]);
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    server.hold_only_the_rsa_key("item-2", "backup", free);

    // The answer already counts the keys the sync brought.
    let synced = vault_of(control.call(&Request::VaultSync));
    assert_eq!((synced.state, synced.ssh_keys), (VaultState::Unlocked, 1));
    assert_eq!(synced.sync_problem, None);
    assert_eq!(served_names(&mut control), ["work", "backup"]);
}

#[test]
fn a_sync_that_fails_says_why_and_the_status_keeps_saying_it() {
    let sandbox = Sandbox::new("control-vault-sync-fails", &vault_config());
    let account = account_with_a_key();
    let server = account.server();
    server.fail_syncs_with(Some(SyncError::Unavailable(
        "(server): expected an answer | received: none".into(),
    )));
    let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let offline = refusal(control.call(&Request::VaultSync));
    assert_eq!(offline.code, ErrorCode::Failed);
    assert_eq!(
        offline.message,
        "(vault sync): expected the vault from https://vault.example.com | received: \
         (server): expected an answer | received: none"
    );
    let status = vault_of(control.call(&Request::VaultStatus));
    assert_eq!(
        status.sync_problem.as_deref(),
        Some("(server): expected an answer | received: none")
    );
    // What the device holds is still served.
    assert_eq!(served_names(&mut control), ["work", "deploy"]);

    server.fail_syncs_with(Some(SyncError::LoginRequired(
        "the server refused to renew the session".into(),
    )));
    let ended = refusal(control.call(&Request::VaultSync));
    assert_eq!(
        ended.message,
        "(vault sync): expected a session the server accepts | received: the server \
         refused to renew the session; `chaveiro vault login` starts a new one"
    );
    assert!(vault_of(control.call(&Request::VaultStatus)).login_required);

    let sandbox = Sandbox::new("control-vault-sync-logged-out", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
    let logged_out = refusal(sandbox.control().call(&Request::VaultSync));
    assert_eq!(logged_out.code, ErrorCode::VaultLoggedOut);
    assert_eq!(
        logged_out.message,
        "(vault https://vault.example.com): expected a logged-in account to sync | received: logged out"
    );
}

/// The agent fell back to files because the keyring was locked, so the session the
/// account holds is out of reach: the status and the sync say the keyring, not the
/// server, until a login.
#[test]
fn a_login_wanted_for_a_locked_keyring_is_reported_as_such() {
    const PROBLEM: &str = "(secret service collection \"Login\"): expected it unlocked | \
                           received: locked, and the provider would unlock it only with a \
                           prompt";
    let sandbox = Sandbox::new("control-vault-keyring-problem", &vault_config());
    let account = FakeVaultAccount::locked().with_login_required();
    let server = account.server();
    server.fail_syncs_with(Some(SyncError::LoginRequired("no stored session".into())));
    let script = format!("secret:{MASTER_PASSWORD},secret:{MASTER_PASSWORD}");
    let daemon = start_with_vault(&sandbox, &script, account);
    daemon.state().default_vault().unwrap().service.note_keyring_problem(Some(PROBLEM.into()));
    let mut control = sandbox.control();

    let status = vault_of(control.call(&Request::VaultStatus));
    assert_eq!(
        (status.login_required, status.keyring_problem.as_deref()),
        (true, Some(PROBLEM)),
        "(status of an account that needs a login with the keyring passed over)"
    );
    vault_of(control.call(&Request::VaultUnlock));
    let sync = refusal(control.call(&Request::VaultSync)).message;
    assert!(
        sync.contains("unlock the keyring and restart the agent") && sync.contains(PROBLEM),
        "(vault sync): expected the keyring named, not the server | received: {sync}"
    );

    // The server takes the new session from here on. Left failing, a sync the
    // daemon starts after the login would mark the login as wanted again before
    // the status is read (#155).
    server.fail_syncs_with(None);
    control.call(&login_as("ana@example.com")).unwrap();
    let status = vault_of(control.call(&Request::VaultStatus));
    assert_eq!(
        (status.login_required, status.keyring_problem),
        (false, None),
        "(status after a login): expected the keyring problem gone"
    );
}

fn login_as(email: &str) -> Request {
    Request::VaultLogin { email: Some(email.into()), accept_kdf_change: false }
}

#[test]
fn a_login_downloads_the_vault_and_leaves_it_unlocked() {
    let sandbox = Sandbox::new("control-login", &vault_config());
    let script = format!("secret:wrong,secret:{MASTER_PASSWORD}");
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    let account = FakeVaultAccount::logged_out().with_key("item-1", "deploy", free);
    let _daemon = start_with_vault(&sandbox, &script, account);
    let mut control = sandbox.control();
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).ssh_keys, 0);

    let vault = vault_of(control.call(&login_as(" ana@example.com ")));

    assert_eq!(
        (vault.state, vault.account.as_deref(), vault.ssh_keys),
        (VaultState::Unlocked, Some("ana@example.com"), 1)
    );
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(
        audit[0].contains(r#""action":"login","outcome":"allowed""#)
            && audit[0].contains(r#""subject":"ana@example.com""#)
            && audit[0].contains(r#""approval":"master-password""#),
        "received: {}",
        audit[0]
    );

    // The session is good: a second login asks nothing, and the script has no
    // answer left that would be accepted.
    assert_eq!(vault_of(control.call(&login_as("ana@example.com"))), vault);
    assert_eq!(audit_lines(&sandbox).len(), 1);
}

#[test]
fn a_login_asks_for_the_code_the_server_wants() {
    let cases = [
        (CodeRequest::Authenticator, 0),
        (CodeRequest::Email { address: Some("a***@example.com".into()) }, 1),
        (CodeRequest::NewDevice, 0),
        (CodeRequest::YubiKey, 0),
    ];
    for (index, (request, emails)) in cases.into_iter().enumerate() {
        let sandbox = Sandbox::new(&format!("control-login-code-{index}"), &vault_config());
        // A refused code first, then the right one as people type it: in two groups.
        let script = format!(
            "secret:{MASTER_PASSWORD};code=secret:000000,secret:{} {}",
            &LOGIN_CODE[..3],
            &LOGIN_CODE[3..]
        );
        let account = FakeVaultAccount::logged_out().asking_for(request.clone());
        let emails_sent = account.emails_sent();
        let _daemon = start_with_vault(&sandbox, &script, account);

        let vault = vault_of(sandbox.control().call(&login_as("ana@example.com")));

        assert_eq!(vault.state, VaultState::Unlocked, "received for {request:?}");
        assert_eq!(emails_sent.load(Ordering::Relaxed), emails, "received for {request:?}");
        let audit = audit_lines(&sandbox);
        assert!(
            audit[0].contains(r#""approval":"master-password+code""#),
            "received: {}",
            audit[0]
        );
    }
}

fn security_key_request(relying_party: &str) -> CodeRequest {
    let details = serde_json::json!({
        "rpId": relying_party,
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": [{"type": "public-key", "id": "a2V5"}],
    });
    let server = ServerUrl::parse("https://vault.example.com").unwrap();
    let challenge = SecurityKeyChallenge::from_details(&details, &server).unwrap();
    CodeRequest::SecurityKey(Box::new(challenge))
}

fn start_with_security_key(
    sandbox: &Sandbox,
    script: &str,
    relying_party: &str,
    device: &Arc<ScriptedAuthenticator>,
) -> Daemon {
    let account = FakeVaultAccount::logged_out().asking_for(security_key_request(relying_party));
    let replacements = Replacements {
        approver: scripted(script),
        vault_account: Some(Box::new(account)),
        authenticator: Some(Arc::clone(device) as Arc<dyn Authenticator>),
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

#[test]
fn a_login_with_a_security_key_has_it_sign_the_servers_challenge() {
    let sandbox = Sandbox::new("control-login-security-key", &vault_config());
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let script = format!("secret:{MASTER_PASSWORD};confirm=approve");
    let _daemon = start_with_security_key(&sandbox, &script, "vault.example.com", &device);

    let vault = vault_of(sandbox.control().call(&login_as("ana@example.com")));

    assert_eq!(vault.state, VaultState::Unlocked);
    let seen = device.seen();
    assert_eq!(seen.len(), 1, "(assertions): received: {seen:?}");
    assert_eq!(seen[0].application, "vault.example.com");
    assert!(seen[0].user_presence && !seen[0].user_verification, "received: {seen:?}");
    let audit = audit_lines(&sandbox);
    assert!(
        audit[0].contains(r#""approval":"master-password+security-key""#),
        "received: {}",
        audit[0]
    );
}

#[test]
fn a_security_key_that_does_not_sign_or_another_relying_party_fails_the_login() {
    let cases = [
        (
            "vault.example.com",
            Some(Scripted::Fails(AuthenticatorError::NoDevice)),
            "confirm=approve",
            "received: none plugged in",
            1,
        ),
        ("evil.example", None, "confirm=approve", "its own host, vault.example.com", 0),
        ("vault.example.com", None, "confirm=deny", "the dialog was denied", 0),
    ];
    for (index, (relying_party, scripted_answer, confirm, expected, assertions)) in
        cases.into_iter().enumerate()
    {
        let sandbox = Sandbox::new(&format!("control-login-security-key-{index}"), &vault_config());
        let device = Arc::new(ScriptedAuthenticator::ed25519());
        if let Some(answer) = scripted_answer {
            device.next(answer);
        }
        let script = format!("secret:{MASTER_PASSWORD};{confirm}");
        let _daemon = start_with_security_key(&sandbox, &script, relying_party, &device);

        let failed = refusal(sandbox.control().call(&login_as("ana@example.com")));

        assert!(failed.message.contains(expected), "received: {failed}");
        assert_eq!(device.seen().len(), assertions, "({expected})");
    }
}

#[test]
fn a_login_that_does_not_go_through_says_which_step_stopped_it() {
    let wrong_code = "secret:open sesame;code=secret:1,secret:2,secret:3";
    let cases = [
        (
            "secret:a,secret:b,secret:c",
            None,
            "(vault login): expected the master password in the dialog | received: a wrong one too many times",
            r#""action":"login","outcome":"denied","reason":"too-many-attempts""#,
        ),
        (
            "deny",
            None,
            "(vault login): expected the master password in the dialog | received: the dialog was denied",
            r#""outcome":"denied","reason":"user-denied""#,
        ),
        (
            wrong_code,
            Some(CodeRequest::Authenticator),
            "(vault login): expected the code in the dialog | received: a wrong one too many times",
            r#""outcome":"denied","reason":"too-many-attempts""#,
        ),
        (
            "secret:open sesame;code=deny",
            Some(CodeRequest::NewDevice),
            "(vault login): expected the code in the dialog | received: the dialog was denied",
            r#""outcome":"denied","reason":"user-denied""#,
        ),
    ];
    for (index, (script, second_step, message, record)) in cases.into_iter().enumerate() {
        let sandbox = Sandbox::new(&format!("control-login-no-{index}"), &vault_config());
        let mut account = FakeVaultAccount::logged_out();
        if let Some(request) = second_step {
            account = account.asking_for(request);
        }
        let _daemon = start_with_vault(&sandbox, script, account);
        let mut control = sandbox.control();

        let error = refusal(control.call(&login_as("ana@example.com")));

        assert_eq!(error.code, ErrorCode::NotApproved, "received: {error}");
        assert_eq!(error.message, message);
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::LoggedOut);
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(audit[0].contains(record), "received: {}", audit[0]);
    }
}

#[test]
fn a_login_refused_for_single_sign_on_says_so_and_names_it_to_the_client() {
    let sandbox = Sandbox::new("control-login-sso-required", &vault_config());
    let account = FakeVaultAccount::logged_out().requiring_sso();
    let script = format!("secret:{MASTER_PASSWORD},deny");
    let _daemon = start_with_vault(&sandbox, &script, account);
    let mut control = sandbox.control();

    let error = refusal(control.call(&login_as("ana@example.com")));

    assert_eq!(
        error.message,
        "(vault login): expected the master password in the dialog | received: (server): \
         expected success | received: HTTP 400: Sso authentication is required."
    );
    assert_eq!(error.reason.as_deref(), Some("sso-required acme"));
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::LoggedOut);
}

#[test]
fn a_login_refuses_changed_key_derivation_until_told_to_accept_it() {
    let sandbox = Sandbox::new("control-login-kdf", &vault_config());
    let script = format!("secret:{MASTER_PASSWORD}");
    let account = FakeVaultAccount::logged_out().with_changed_kdf();
    let _daemon = start_with_vault(&sandbox, &script, account);
    let mut control = sandbox.control();

    let error = refusal(control.call(&login_as("ana@example.com")));
    assert_eq!(error.code, ErrorCode::KdfChanged);
    assert_eq!(
        error.message,
        "(vault login): expected the master password in the dialog | received: (server KDF): expected the cached settings or stronger | received: weaker ones"
    );
    let audit = audit_lines(&sandbox);
    assert!(
        audit[0].contains(r#""outcome":"failed","reason":"unavailable""#),
        "received: {}",
        audit[0]
    );

    let accepting =
        Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: true };
    assert_eq!(vault_of(control.call(&accepting)).state, VaultState::Unlocked);
}

fn login_with_key(client_id: &str, client_secret: &str) -> Request {
    Request::VaultLoginApiKey {
        client_id: SecretText::new(client_id.into()),
        client_secret: SecretText::new(client_secret.into()),
        accept_kdf_change: false,
    }
}

fn the_fake_key() -> Request {
    login_with_key(FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET)
}

#[test]
fn an_api_key_login_asks_only_the_master_password_and_says_how_it_logged_in() {
    let sandbox = Sandbox::new("control-login-api-key", &vault_config());
    let script = format!("secret:wrong,secret:{MASTER_PASSWORD}");
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    // An account whose second step could not be answered: the key skips it.
    let account = FakeVaultAccount::logged_out()
        .asking_for(CodeRequest::Authenticator)
        .with_key("item-1", "deploy", free);
    let _daemon = start_with_vault(&sandbox, &script, account);
    let mut control = sandbox.control();

    let vault = vault_of(control.call(&the_fake_key()));

    assert_eq!(
        (vault.state, vault.account.as_deref(), vault.ssh_keys, vault.login_method),
        (VaultState::Unlocked, Some("ana@example.com"), 1, Some(VaultLoginMethod::ApiKey))
    );
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(
        audit[0].contains(r#""action":"login","outcome":"allowed""#)
            && audit[0].contains(r#""subject":"ana@example.com""#)
            && audit[0].contains(r#""approval":"api-key+master-password""#),
        "received: {}",
        audit[0]
    );
    for secret in [FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET] {
        assert!(!audit[0].contains(secret), "(audit): expected no key | received: {}", audit[0]);
    }

    // The session is good: a second login asks nothing, and the key is not checked.
    assert_eq!(vault_of(control.call(&login_with_key(FAKE_API_CLIENT_ID, "other"))), vault);
}

#[test]
fn an_api_key_the_server_refuses_fails_before_the_master_password_is_asked() {
    let sandbox = Sandbox::new("control-login-api-key-refused", &vault_config());
    // A script that would log in if it were asked: it must not be.
    let script = format!("secret:{MASTER_PASSWORD}");
    let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::logged_out());
    let mut control = sandbox.control();

    let error = refusal(control.call(&login_with_key(FAKE_API_CLIENT_ID, "notTheSecret")));

    assert_eq!((error.code, error.reason.as_deref()), (ErrorCode::Failed, Some("api-key-refused")));
    assert_eq!(
        error.message,
        "(vault login): expected an API key the server accepts | received: a refusal; check \
         client_id and client_secret, or get the key again from the web vault"
    );
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::LoggedOut);
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(
        audit[0].contains(r#""action":"login","outcome":"failed","reason":"api-key-refused""#)
            && !audit[0].contains("subject")
            && !audit[0].contains("notTheSecret"),
        "received: {}",
        audit[0]
    );
}

#[test]
fn an_api_key_of_the_wrong_shape_or_another_account_is_refused_without_asking() {
    let sandbox = Sandbox::new("control-login-api-key-shape", &vault_config());
    let script = format!("secret:{MASTER_PASSWORD}");
    let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::logged_out());
    let error = refusal(sandbox.control().call(&login_with_key("organization.1", "s")));
    assert_eq!(error.code, ErrorCode::Malformed);
    assert!(
        error.message.starts_with(
            "(client_id): expected user.<uuid>, the personal API key of the account | \
             received: \"organization.…\""
        ),
        "received: {error}"
    );
    assert!(audit_lines(&sandbox).is_empty(), "nothing was attempted");

    let sandbox = Sandbox::new("control-login-api-key-other", &vault_config());
    // The device holds ana, whose session ended: a login is due, for ana only.
    let held = FakeVaultAccount::locked().with_login_required().with_api_key_of("bob@example.com");
    let _daemon = start_with_vault(&sandbox, &script, held);
    let error = refusal(sandbox.control().call(&the_fake_key()));
    assert_eq!(
        (error.code, error.message.as_str()),
        (
            ErrorCode::Failed,
            "(vault login): expected ana@example.com, the account on this device | received: \
             bob@example.com; log out first to change accounts"
        )
    );
}

#[test]
fn a_login_takes_the_account_from_the_request_the_configuration_or_the_device() {
    // Nobody names one.
    let sandbox = Sandbox::new("control-login-nobody", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
    let anonymous = Request::VaultLogin { email: None, accept_kdf_change: false };
    let error = refusal(sandbox.control().call(&anonymous));
    assert_eq!(error.code, ErrorCode::Malformed);
    assert_eq!(
        error.message,
        "(vault login): expected the account's email, in the request or as `email` in [vault] | received: neither"
    );
    assert!(audit_lines(&sandbox).is_empty(), "nothing was attempted");

    // The configuration does.
    let config = format!("{}email = \"ana@example.com\"\n", vault_config());
    let sandbox = Sandbox::new("control-login-config", &config);
    let script = format!("secret:{MASTER_PASSWORD}");
    let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::logged_out());
    assert_eq!(vault_of(sandbox.control().call(&anonymous)).state, VaultState::Unlocked);

    // The device holds another account: a login would replace it.
    let sandbox = Sandbox::new("control-login-other", &vault_config());
    let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::locked());
    let error = refusal(sandbox.control().call(&login_as("bob@example.com")));
    assert_eq!(error.code, ErrorCode::Failed);
    assert_eq!(
        error.message,
        "(vault login): expected ana@example.com, the account on this device | received: bob@example.com; log out first to change accounts"
    );
}

#[test]
fn the_vault_status_tells_a_client_the_settings_it_follows() {
    let config = format!(
        "{}email = \"ana@example.com\"\ncli_gate = \"master\"\nclipboard_clear = \"45s\"\n",
        vault_config()
    );
    let sandbox = Sandbox::new("control-vault-settings", &config);
    let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
    let vault = vault_of(sandbox.control().call(&Request::VaultStatus));
    assert_eq!(
        (vault.configured_email.as_deref(), vault.cli_gate.as_deref()),
        (Some("ana@example.com"), Some("master")),
        "received: {vault:?}"
    );
    assert_eq!(vault.clipboard_clear_seconds, Some(45), "received: {vault:?}");
}

#[test]
fn a_logout_takes_the_account_and_its_keys_off_the_device() {
    let sandbox = Sandbox::new("control-logout", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", account_with_a_key());
    let mut control = sandbox.control();
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).ssh_keys, 1);

    let vault = vault_of(control.call(&Request::VaultLogout));

    assert_eq!((vault.state, vault.account, vault.ssh_keys), (VaultState::LoggedOut, None, 0));
    let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
        panic!("expected the keys");
    };
    let names: Vec<&str> = keys.iter().map(|key| key.name.as_str()).collect();
    assert_eq!(names, ["work"]);
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(
        audit[0].contains(r#""action":"logout","outcome":"allowed","reason":"user""#)
            && audit[0].contains(r#""subject":"ana@example.com""#),
        "received: {}",
        audit[0]
    );
    // Nothing is left to log out of.
    assert_eq!(vault_of(control.call(&Request::VaultLogout)).state, VaultState::LoggedOut);
    assert_eq!(audit_lines(&sandbox).len(), 1);
}
