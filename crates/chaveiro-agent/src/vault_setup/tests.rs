// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::thread;
use std::time::Duration;

use chaveiro_core::policy::Gate;
use chaveiro_platform::safe_replace::SystemSteps;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{NewVaultSource, Request, Response};

use crate::daemon::Daemon;
use crate::daemon::tests::Sandbox;
use crate::test_support::{
    DialogAnswer, ScriptedDialog, ask_from_the_window, config_text, copy_key_fixture, expect_error,
    gate_of, policy_audit_lines, start, start_with_account, stop, wait_until,
};
use crate::vault::keepass::{NewDatabaseFile, create_database};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD};

const PASSWORD: &str = "a new password";

/// A database in the sandbox's home, which the configuration names `~/vault.kdbx`.
fn database(sandbox: &Sandbox) {
    let path = sandbox.options.home.join("vault.kdbx");
    let new = NewDatabaseFile { path: &path, key_file: None };
    create_database(&new, PASSWORD, &SystemSteps::new()).unwrap();
}

fn set_up_keepass(path: &str) -> Request {
    Request::VaultSetup {
        source: NewVaultSource::Keepass { path: path.to_owned(), key_file: None },
    }
}

fn vaults_of(daemon: &Daemon) -> usize {
    match ask_from_the_window(daemon, &Request::Status) {
        Response::Status(status) => status.vaults.len(),
        other => panic!("(status): expected it | received: {other:?}"),
    }
}

#[test]
fn an_approved_first_vault_is_written_and_unlocks_without_a_restart() {
    let sandbox = Sandbox::new("setup-keepass", "# mine\n");
    database(&sandbox);
    let dialog =
        ScriptedDialog::answering(&[DialogAnswer::Approve, DialogAnswer::Secret(PASSWORD)]);
    let daemon = start(&sandbox, &dialog);

    let answer = ask_from_the_window(&daemon, &set_up_keepass("~/vault.kdbx"));

    assert!(matches!(answer, Response::VaultSetUp { .. }), "(setup): received: {answer:?}");
    assert_eq!(
        config_text(&sandbox),
        "# mine\n\n[vault]\nkind = \"keepass\"\npath = \"~/vault.kdbx\"\n"
    );
    assert_eq!(vaults_of(&daemon), 1, "(vaults of the running agent)");
    assert_eq!(dialog.shown().len(), 1, "(dialogs): expected the approval alone");
    assert!(
        matches!(
            dialog.shown()[0].action,
            prompt::Action::ReloadConfiguration { first_vault: true, .. }
        ),
        "(approval): expected it worded as the first vault's setup | received: {:?}",
        dialog.shown()[0].action
    );
    let records = policy_audit_lines(&sandbox);
    assert!(
        records.iter().any(|record| record.contains("vault none")),
        "(audit): expected the setup recorded | received: {records:?}"
    );
    let unlocked = ask_from_the_window(&daemon, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(unlock): received: {unlocked:?}");
    assert!(
        daemon.state().vaults()[0].service.state().is_unlocked(),
        "(vault after the unlock): expected it unlocked"
    );
}

#[test]
fn a_first_vault_is_taken_when_there_was_no_configuration_file() {
    let sandbox = Sandbox::new("setup-no-file", "");
    fs::remove_file(&sandbox.options.config_file).unwrap();
    database(&sandbox);
    let daemon = start(&sandbox, &ScriptedDialog::answering(&[DialogAnswer::Approve]));

    let answer = ask_from_the_window(&daemon, &set_up_keepass("~/vault.kdbx"));

    assert!(matches!(answer, Response::VaultSetUp { .. }), "(setup): received: {answer:?}");
    assert!(config_text(&sandbox).starts_with("[vault]\n"), "(file made)");
}

#[test]
fn a_denied_setup_writes_nothing_and_takes_no_vault() {
    let sandbox = Sandbox::new("setup-denied", "");
    database(&sandbox);
    let daemon = start(&sandbox, &ScriptedDialog::answering(&[DialogAnswer::Deny]));

    let answer = ask_from_the_window(&daemon, &set_up_keepass("~/vault.kdbx"));

    let Response::Error(error) = &answer else {
        panic!("(denied setup): expected an error | received: {answer:?}");
    };
    assert_eq!(error.code, chaveiro_proto::ErrorCode::NotApproved, "received: {error:?}");
    assert_eq!(config_text(&sandbox), "", "(denied): expected the file untouched");
    assert_eq!(vaults_of(&daemon), 0, "(denied): expected no vault");
}

#[test]
fn a_missing_database_and_a_bad_server_are_refused_before_any_dialog() {
    let sandbox = Sandbox::new("setup-refused", "");
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);

    expect_error(
        &ask_from_the_window(&daemon, &set_up_keepass("~/none.kdbx")),
        chaveiro_proto::ErrorCode::Failed,
        "no-such-file",
    );
    let server = Request::VaultSetup {
        source: NewVaultSource::Bitwarden { server: "not an address".to_owned(), email: None },
    };
    expect_error(
        &ask_from_the_window(&daemon, &server),
        chaveiro_proto::ErrorCode::InvalidConfiguration,
        "invalid-setting",
    );
    assert!(dialog.shown().is_empty(), "(refused setup): expected no dialog");
    assert_eq!(config_text(&sandbox), "");
}

#[test]
fn a_second_vault_is_refused() {
    let sandbox = Sandbox::new("setup-second", "");
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start_with_account(&sandbox, &dialog, FakeVaultAccount::locked());
    let account = Request::VaultSetup {
        source: NewVaultSource::Bitwarden {
            server: "https://vault.example.com".to_owned(),
            email: Some(" ana@example.com ".to_owned()),
        },
    };
    let answer = ask_from_the_window(&daemon, &account);
    assert!(matches!(answer, Response::VaultSetUp { .. }), "(setup): received: {answer:?}");
    assert!(config_text(&sandbox).contains("email = \"ana@example.com\""), "(trimmed email)");

    expect_error(
        &ask_from_the_window(&daemon, &account),
        chaveiro_proto::ErrorCode::NotAllowed,
        "vault-exists",
    );
    assert_eq!(dialog.shown().len(), 1, "(second setup): expected no second dialog");
}

const WORK: &str = "https://work.example.com";

/// A sandbox after a session that unlocked the vault at [`WORK`], whose `cli_gate` was
/// `master`, and so sealed a baseline with its key; then `file` was written over its
/// configuration.
fn after_a_session_with_a_vault(label: &str, file: &str) -> Sandbox {
    let sandbox =
        Sandbox::new(label, &format!("[vault]\nserver = \"{WORK}\"\ncli_gate = \"master\"\n"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let first = start_with_account(&sandbox, &dialog, FakeVaultAccount::locked());
    let unlocked = ask_from_the_window(&first, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(first unlock): received: {unlocked:?}");
    let baseline = sandbox.options.paths.config_baseline();
    wait_until("the baseline", || baseline.exists());
    stop(first);
    sandbox.write_config(file);
    sandbox
}

/// What the status and the served settings say of the configuration.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    verified: bool,
    detail: String,
    cli_gate: Gate,
    /// The dialogs about the configuration, besides the one of the setup.
    reload_dialogs: usize,
}

fn held(daemon: &Daemon, dialog: &ScriptedDialog) -> Held {
    let Response::Status(status) = ask_from_the_window(daemon, &Request::Status) else {
        panic!("(status): expected it");
    };
    let configuration = status.configuration.expect("(status): expected the configuration");
    Held {
        verified: configuration.verified,
        detail: configuration.detail,
        cli_gate: daemon.state().vault_cli_gate("default"),
        reload_dialogs: dialog
            .shown()
            .iter()
            .filter(|shown| {
                matches!(
                    &shown.action,
                    prompt::Action::ReloadConfiguration { settings, .. }
                        if settings.iter().any(|change| change.setting == "vault.cli_gate")
                )
            })
            .count(),
    }
}

/// The state after the first unlock of the vault at `server`, in an agent that takes it by
/// the setup (`hot`) and in one started with the same file. `dialogs` is how many follow
/// the unlock's password; they are denied.
fn after_the_first_unlock(label: &str, server: &str, hot: bool, dialogs: usize) -> Held {
    let file = format!("[vault]\nserver = \"{server}\"\n");
    let sandbox = after_a_session_with_a_vault(label, if hot { "" } else { &file });
    let mut answers = vec![DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Deny];
    if hot {
        answers.insert(0, DialogAnswer::Approve);
    }
    let dialog = ScriptedDialog::answering(&answers);
    let daemon = start_with_account(&sandbox, &dialog, FakeVaultAccount::locked());
    if hot {
        let source = NewVaultSource::Bitwarden { server: server.to_owned(), email: None };
        let answer = ask_from_the_window(&daemon, &Request::VaultSetup { source });
        assert!(matches!(answer, Response::VaultSetUp { .. }), "(setup): received: {answer:?}");
    }
    let unlocked = ask_from_the_window(&daemon, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(unlock): received: {unlocked:?}");
    // The baseline is checked, and the file asked about, on a thread of their own.
    let asked = dialogs + usize::from(hot) + 1;
    wait_until("the dialogs after the unlock", || dialog.shown().len() >= asked);
    thread::sleep(Duration::from_millis(500));
    let state = held(&daemon, &dialog);
    stop(daemon);
    state
}

#[test]
fn the_same_vault_set_up_again_is_checked_against_its_baseline_as_after_a_restart() {
    let restarted = after_the_first_unlock("setup-same-restart", WORK, false, 1);
    let set_up = after_the_first_unlock("setup-same-hot", WORK, true, 1);

    assert_eq!(set_up, restarted, "(set up against restarted)");
    assert_eq!(
        (restarted.verified, restarted.cli_gate, restarted.reload_dialogs),
        (true, Gate::Master, 1),
        "(a looser file, denied): {restarted:?}"
    );
}

#[test]
fn another_vault_leaves_the_old_baseline_unchecked_and_says_so_as_after_a_restart() {
    let other = "https://other.example.com";
    let restarted = after_the_first_unlock("setup-other-restart", other, false, 0);
    let set_up = after_the_first_unlock("setup-other-hot", other, true, 0);

    assert_eq!(set_up, restarted, "(set up against restarted)");
    assert!(
        !restarted.verified && restarted.detail.contains("chaveiro reload"),
        "(baseline of another vault): {restarted:?}"
    );
}

/// The setup compares the keys before its dialog and loads them after it. With nothing to
/// check a baseline with until then, there is no start's floor to hold them to either.
#[test]
fn a_key_file_put_back_while_the_setup_asks_is_not_served_as_the_file_says() {
    let sandbox = Sandbox::new(
        "setup-key-came-back",
        "[keys.back]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\ngate = \"none\"\n",
    );
    database(&sandbox);
    let home = sandbox.options.home.clone();
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    dialog.while_open(move || drop(copy_key_fixture("id_ed25519_plain", &home)));

    let answer = ask_from_the_window(&daemon, &set_up_keepass("~/vault.kdbx"));

    assert!(matches!(answer, Response::VaultSetUp { .. }), "(setup): received: {answer:?}");
    assert_eq!(gate_of(&daemon, "back"), "confirm", "(key not shown): expected the default gate");
}
