// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

use chaveiro_core::burst::{Lineage, ProcessIdentity, ProcessSystem, TerminalSession};
use chaveiro_core::policy::KeyPolicy;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{Request, Response};
use chaveiro_ssh::agent::Requester;

use crate::control::respond;
use crate::daemon::tests::{Sandbox, VAULT_SECTION};
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{
    DialogAnswer, PASSPHRASE, ScriptedDialog, client_caller, copy_key_fixture, gate_of,
    policy_audit_lines, refusal, start_with,
};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD};

const HEADER: &str = "[agent]\nprompter = \"{prompter}\"\n";

/// The encrypted fixture key, `id_ed25519`, under `name` with `gate`.
fn work_key(name: &str, gate: &str) -> String {
    format!("\n[keys.{name}]\npath = \"~/id_ed25519\"\ngate = \"{gate}\"\n")
}

/// The unencrypted fixture key, copied into the sandbox, with `gate`.
fn plain_key(sandbox: &Sandbox, gate: &str) -> String {
    copy_key_fixture("id_ed25519_plain", &sandbox.options.home);
    format!(
        "\n[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\ngate = \"{gate}\"\n"
    )
}

fn start(sandbox: &Sandbox, dialog: &ScriptedDialog, account: Option<FakeVaultAccount>) -> Daemon {
    let vault_account = account.map(|account| Box::new(account) as _);
    start_with(sandbox, dialog, Replacements { vault_account, ..Replacements::default() })
}

/// A client process the pause after a refusal can tell apart.
fn client_process() -> Requester {
    Requester {
        lineage: Some(Lineage {
            system: ProcessSystem::Host,
            process: ProcessIdentity { pid: 4242, start_time: Some(9) },
            process_group: None,
            session: TerminalSession::NotOnThisSystem,
            ancestors: Vec::new(),
        }),
        ..Requester::default()
    }
}

fn reload_as(daemon: &Daemon, requester: &Requester) -> Response {
    respond(daemon.state(), &Request::Reload, &client_caller(requester))
}

fn reload(daemon: &Daemon) -> Response {
    reload_as(daemon, &Requester::default())
}

fn reload_action(
    request: &prompt::PromptRequest,
) -> (Vec<(String, bool)>, Vec<String>, Option<String>) {
    match &request.action {
        prompt::Action::ReloadConfiguration { keys, settings, passphrase_of, .. } => (
            keys.iter().map(|key| (key.name.clone(), key.added)).collect(),
            settings.iter().map(|change| change.setting.clone()).collect(),
            passphrase_of.clone(),
        ),
        other => panic!("(dialog): expected a reload-configuration action | received: {other:?}"),
    }
}

/// A second encrypted fixture key, copied into the sandbox as a key file the new
/// configuration adds, with `gate`.
fn added_encrypted_key(sandbox: &Sandbox, name: &str, gate: &str) -> String {
    copy_key_fixture("id_ecdsa_p256", &sandbox.options.home);
    format!("\n[keys.{name}]\npath = \"~/id_ecdsa_p256\"\ngate = \"{gate}\"\n")
}

#[test]
fn the_passphrase_asked_for_is_of_a_key_served_now_never_of_one_the_file_adds() {
    let sandbox =
        Sandbox::new("reload-proof-served", &format!("{HEADER}{}", work_key("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let daemon = start(&sandbox, &dialog, None);

    // Whoever wrote the file lists a key of their own first, with a passphrase they know.
    sandbox.write_config(&format!(
        "{HEADER}{}{}",
        added_encrypted_key(&sandbox, "aaa-theirs", "none"),
        work_key("work", "none")
    ));
    let response = reload(&daemon);

    assert!(matches!(response, Response::Reloaded { keys: 2, .. }), "received: {response:?}");
    let shown = dialog.shown();
    assert_eq!(shown[0].ask, prompt::Ask::Passphrase);
    let (keys, _, passphrase_of) = reload_action(&shown[0]);
    assert_eq!(keys, [("aaa-theirs".to_owned(), true), ("work".to_owned(), false)]);
    assert_eq!(
        passphrase_of.as_deref(),
        Some("work"),
        "(proof): expected the passphrase of the key served before the reload"
    );
}

#[test]
fn an_added_key_with_a_passphrase_is_no_proof_for_what_else_loosens() {
    let sandbox = Sandbox::new("reload-proof-added", HEADER);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, None);

    sandbox.write_config(&format!(
        "[agent]\nprompter = \"{{prompter}}\"\nburst = \"5m\"\n{}",
        added_encrypted_key(&sandbox, "theirs", "none")
    ));
    let response = reload(&daemon);

    assert!(matches!(response, Response::Reloaded { keys: 1, .. }), "received: {response:?}");
    let shown = dialog.shown();
    assert_eq!(
        shown[0].ask,
        prompt::Ask::Confirm,
        "(proof): expected a click, as no served key with a passphrase loosens"
    );
    assert_eq!(reload_action(&shown[0]).2, None);
}

#[test]
fn a_reload_that_loosens_nothing_is_loaded_without_a_dialog_or_a_record() {
    let sandbox =
        Sandbox::new("reload-tighten", &format!("{HEADER}{}", work_key("work", "confirm")));
    let dialog = ScriptedDialog::default();
    let daemon = start(&sandbox, &dialog, None);

    // Stricter, renamed, and the burst shorter: nothing loosens.
    sandbox.write_config(&format!(
        "[agent]\nprompter = \"{{prompter}}\"\nburst = \"10s\"\n{}",
        work_key("laptop", "passphrase").replace("gate", "retain = \"never\"\ngate")
    ));
    let response = reload(&daemon);

    assert!(matches!(response, Response::Reloaded { keys: 1, .. }), "received: {response:?}");
    assert_eq!(gate_of(&daemon, "laptop"), "passphrase");
    assert_eq!(dialog.shown().len(), 0, "(tightening reload): expected no dialog");
    assert_eq!(policy_audit_lines(&sandbox), Vec::<String>::new());
}

#[test]
fn a_loosening_reload_asks_once_for_every_key_with_one_passphrase() {
    let sandbox =
        Sandbox::new("reload-loosen", &format!("{HEADER}{}", work_key("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret("wrong"),
        DialogAnswer::Secret(PASSPHRASE),
    ]);
    let daemon = start(&sandbox, &dialog, None);

    // The served key is renamed and loosened, and a new one comes with no approval.
    let loosened = format!("{HEADER}{}{}", work_key("laptop", "none"), plain_key(&sandbox, "none"));
    sandbox.write_config(&loosened);
    let response = reload(&daemon);

    assert!(matches!(response, Response::Reloaded { keys: 2, .. }), "received: {response:?}");
    assert_eq!(
        (gate_of(&daemon, "laptop"), gate_of(&daemon, "plain")),
        ("none".into(), "none".into())
    );
    let shown = dialog.shown();
    assert_eq!(shown.len(), 1, "(dialog): expected one for both keys | received: {shown:?}");
    assert_eq!(shown[0].ask, prompt::Ask::Passphrase);
    assert!(
        matches!(&shown[0].subject, prompt::Subject::Configuration { path } if path.ends_with("config.toml")),
        "(subject): expected the configuration file | received: {:?}",
        shown[0].subject
    );
    let (keys, settings, passphrase_of) = reload_action(&shown[0]);
    assert_eq!(keys, [("laptop".to_owned(), false), ("plain".to_owned(), true)]);
    assert_eq!(settings, Vec::<String>::new());
    assert_eq!(passphrase_of.as_deref(), Some("laptop"));

    let audit = policy_audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "(audit): expected one record per reload | received: {audit:?}");
    for part in [
        r#""outcome":"allowed""#,
        r#""subject":"laptop, plain""#,
        r#""approval":"passphrase""#,
        "reload: laptop: gate confirm → none",
        "plain (new): gate confirm → none",
    ] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {}", audit[0]);
    }
}

#[test]
fn a_denied_reload_keeps_the_configuration_in_force_and_pauses_the_same_client() {
    let sandbox = Sandbox::new("reload-deny", &format!("{HEADER}{}", work_key("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog, None);
    let written = format!("{HEADER}{}", work_key("work", "none"));
    sandbox.write_config(&written);
    let client = client_process();

    let error = refusal(reload_as(&daemon, &client));

    assert_eq!(
        (error.code, error.reason.as_deref()),
        (chaveiro_proto::ErrorCode::NotApproved, Some("user-denied")),
        "(denied reload): expected not-approved, user-denied | received: {error:?}"
    );
    assert!(
        error.message.contains("The agent keeps the configuration in force"),
        "received: {}",
        error.message
    );
    assert_eq!(gate_of(&daemon, "work"), "confirm", "(served policy): expected the one in force");
    // The file is the user's: a refusal leaves the edit in it.
    let on_disk = fs::read_to_string(&sandbox.options.config_file).unwrap();
    assert!(
        on_disk.ends_with(&work_key("work", "none")),
        "(file): expected the edit | received: {on_disk}"
    );
    let audit = policy_audit_lines(&sandbox);
    assert!(audit[0].contains(r#""outcome":"denied""#), "received: {audit:?}");
    assert!(audit[0].contains(r#""reason":"user-denied""#), "received: {audit:?}");

    // At once again from the same process: refused without a dialog.
    let again = refusal(reload_as(&daemon, &client));
    assert_eq!(again.reason.as_deref(), Some("recently-denied"), "received: {again:?}");
    assert_eq!(dialog.shown().len(), 1, "(retry in the pause): expected no second dialog");
    assert_eq!(gate_of(&daemon, "work"), "confirm");
}

#[test]
fn a_reload_with_no_dialog_to_ask_in_keeps_the_configuration_in_force() {
    let sandbox =
        Sandbox::new("reload-headless", &format!("{HEADER}{}", work_key("work", "confirm")));
    let daemon = Daemon::start_with(&sandbox.options, crate::daemon::tests::headless()).unwrap();
    sandbox.write_config(&format!("{HEADER}{}", work_key("work", "none")));

    let error = refusal(reload(&daemon));

    assert_eq!(error.reason.as_deref(), Some("no-prompter"), "received: {error:?}");
    assert_eq!(gate_of(&daemon, "work"), "confirm");
}

#[test]
fn an_approved_reload_loads_what_was_shown_not_the_file_read_again() {
    let sandbox = Sandbox::new("reload-swap", &format!("{HEADER}{}", work_key("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let daemon = start(&sandbox, &dialog, None);
    sandbox.write_config(&format!("{HEADER}{}", work_key("work", "none")));
    // While the dialog is open the file changes again, to something that was not shown.
    let path = sandbox.options.config_file.clone();
    let swapped = format!(
        "{}\n[keys.extra]\npath = \"~/id_ed25519\"\ngate = \"none\"\n",
        fs::read_to_string(&path).unwrap()
    );
    dialog.while_open(move || fs::write(path, swapped).unwrap());

    let response = reload(&daemon);

    assert!(matches!(response, Response::Reloaded { keys: 1, .. }), "received: {response:?}");
    assert_eq!(gate_of(&daemon, "work"), "none");
    assert_eq!(gate_of(&daemon, "extra"), "(not served)");
}

#[test]
fn a_loosened_vault_setting_asks_for_the_master_password() {
    let config = format!("{HEADER}{VAULT_SECTION}cli_gate = \"master\"\n");
    let sandbox = Sandbox::new("reload-vault-setting", &config);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let account =
        FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let daemon = start(&sandbox, &dialog, Some(account));
    sandbox.write_config(&format!("{HEADER}{VAULT_SECTION}cli_gate = \"confirm\"\n"));

    let response = reload(&daemon);

    assert!(matches!(response, Response::Reloaded { .. }), "received: {response:?}");
    let shown = dialog.shown();
    assert_eq!(shown[0].ask, prompt::Ask::MasterPassword);
    let (keys, settings, passphrase_of) = reload_action(&shown[0]);
    assert_eq!(
        (keys, settings, passphrase_of),
        (Vec::new(), vec!["vault.cli_gate".to_owned()], None)
    );
    assert_eq!(daemon.state().vault_cli_gate("default"), chaveiro_core::policy::Gate::Confirm);
}

#[test]
fn loosening_an_unencrypted_key_with_no_vault_takes_one_click() {
    let sandbox = Sandbox::new("reload-click", HEADER);
    let with_plain = |gate| format!("{HEADER}{}", plain_key(&sandbox, gate));
    sandbox.write_config(&with_plain("confirm"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, None);
    sandbox.write_config(&with_plain("none"));

    let response = reload(&daemon);

    assert!(matches!(response, Response::Reloaded { .. }), "received: {response:?}");
    assert_eq!(dialog.shown()[0].ask, prompt::Ask::Confirm);
    assert!(policy_audit_lines(&sandbox)[0].contains(r#""approval":"confirm""#));
}

/// The reload compares the keys it can load, then loads them again. A key file put back
/// while the dialog about another key is open was never shown: it gets the gate of a key
/// that nobody approved, in force and in the baseline, until a reload asks about it. With a
/// key that has a passphrase there is a baseline to hold it to, and without one there is not.
#[test]
fn a_key_file_put_back_while_the_dialog_is_open_is_not_served_as_the_file_says() {
    let cases = [
        ("reload-back-baseline", "id_ed25519", DialogAnswer::Secret(PASSPHRASE)),
        ("reload-back-none", "id_ed25519_plain_second", DialogAnswer::Approve),
    ];
    for (label, shown, answer) in cases {
        let sandbox = Sandbox::new(label, HEADER);
        let home = sandbox.options.home.clone();
        if !home.join(shown).exists() {
            copy_key_fixture(shown, &home);
        }
        let config = |shown_gate: &str, back: &str| {
            format!(
                "{HEADER}\n[keys.shown]\npath = \"~/{shown}\"\nallow_unencrypted = true\n\
                 gate = \"{shown_gate}\"\n{back}"
            )
        };
        sandbox.write_config(&config("confirm", ""));
        let dialog = ScriptedDialog::answering(&[answer, DialogAnswer::Approve]);
        let daemon = start(&sandbox, &dialog, None);
        let back = "\n[keys.back]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n\
                    gate = \"none\"\n";
        sandbox.write_config(&config("none", back));
        dialog.while_open(move || drop(copy_key_fixture("id_ed25519_plain", &home)));

        let response = reload(&daemon);

        assert!(matches!(response, Response::Reloaded { keys: 2, .. }), "received: {response:?}");
        assert_eq!(gate_of(&daemon, "shown"), "none", "({label}, key shown)");
        assert_eq!(
            gate_of(&daemon, "back"),
            "confirm",
            "({label}, key not shown): expected the default gate"
        );

        let again = reload(&daemon);
        assert!(matches!(again, Response::Reloaded { .. }), "received: {again:?}");
        let (keys, _, _) = reload_action(&dialog.shown()[1]);
        assert_eq!(keys, [("back".to_owned(), false)], "({label}): expected it asked about");
        assert_eq!(gate_of(&daemon, "back"), "none", "({label}, after the second dialog)");
    }
}

/// A reload while a key file is away writes a baseline without that key being there to look
/// at. What was approved for it stays, so the file that loosens it meanwhile is asked about.
#[test]
fn a_reload_while_a_key_file_is_away_does_not_forget_what_was_approved_for_it() {
    const STRICT: &str = "gate = \"passphrase\"\nretain = \"never\"\nmax_retain = \"never\"\n";
    let config = |other: &str| {
        format!(
            "{HEADER}{}\n[keys.other]\npath = \"~/id_ecdsa_p256\"\n{other}",
            work_key("work", "confirm")
        )
    };
    let sandbox = Sandbox::new("reload-away", &config(STRICT));
    let key_file = copy_key_fixture("id_ecdsa_p256", &sandbox.options.home);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog, None);
    assert_eq!(gate_of(&daemon, "other"), "passphrase", "(setup)");

    fs::remove_file(&key_file).unwrap();
    let without = reload(&daemon);
    assert!(matches!(without, Response::Reloaded { keys: 1, .. }), "received: {without:?}");
    copy_key_fixture("id_ecdsa_p256", &sandbox.options.home);
    sandbox.write_config(&config("gate = \"confirm\"\n"));
    let loosened = reload(&daemon);

    assert_eq!(refusal(loosened).reason.as_deref(), Some("user-denied"));
    let (keys, _, _) = reload_action(&dialog.shown()[0]);
    assert_eq!(keys, [("other".to_owned(), false)], "(dialog): expected the key that was away");
}
