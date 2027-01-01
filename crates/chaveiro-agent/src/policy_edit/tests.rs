// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

use chaveiro_core::config::KeySource;
use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Request, Response, SshKeyPolicy};
use chaveiro_ssh::agent::{Approver, Requester};

use crate::control::{Caller, respond};
use crate::daemon::tests::{Sandbox, VAULT_SECTION};
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{
    ApprovingTerminal, DialogAnswer, PASSPHRASE, ScriptedDialog, client_caller, config_text,
    copy_key_fixture, expect_error, policy_audit_lines,
};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD};

use super::*;

const COMMENTED_CONFIG: &str = "# my agent\n[agent]\nprompter = \"{prompter}\"\n\n\
    # the work laptop key\n[keys.work]\npath = \"~/id_ed25519\" # encrypted\ngate = \"none\" # for now\n";

fn start(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    start_with_account(sandbox, dialog, None)
}

fn start_with_account(
    sandbox: &Sandbox,
    dialog: &ScriptedDialog,
    account: Option<FakeVaultAccount>,
) -> Daemon {
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: account.map(|account| Box::new(account) as _),
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

/// Asks `daemon` to give key `name` the policy `policy`, as a client that is `window` and
/// offers `terminal`.
fn set(
    daemon: &Daemon,
    name: &str,
    policy: SshKeyPolicy,
    window: bool,
    terminal: Option<&dyn Approver>,
) -> Response {
    let requester = Requester::default();
    let caller = Caller { terminal, window, ..client_caller(&requester) };
    respond(daemon.state(), &Request::SshSetPolicy { key: name.into(), policy }, &caller)
}

/// Sends `reload` to `daemon`, as a client that is not the window.
fn reload(daemon: &Daemon) -> Response {
    let requester = Requester::default();
    respond(daemon.state(), &Request::Reload, &client_caller(&requester))
}

fn policy_of(daemon: &Daemon, name: &str) -> SshKeyPolicy {
    let served = daemon.state().agent.statuses();
    let key = served.iter().find(|key| key.name == name).expect("(key): expected it served");
    wire_policy(&key.policy)
}

/// The key's policy with another gate; a gate that asks for the secret on every use keeps
/// nothing, as the configuration requires.
fn with_gate(daemon: &Daemon, name: &str, gate: &str) -> SshKeyPolicy {
    let policy = SshKeyPolicy { gate: gate.into(), ..policy_of(daemon, name) };
    if matches!(gate, "master" | "passphrase") {
        SshKeyPolicy { retain: "never".into(), max_retain: "never".into(), ..policy }
    } else {
        policy
    }
}

#[test]
fn a_tightening_edit_is_one_click_and_keeps_the_comments() {
    let sandbox = Sandbox::new("policy-tighten", COMMENTED_CONFIG);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);

    let response = set(&daemon, "work", with_gate(&daemon, "work", "confirm"), false, None);

    let Response::SshPolicySet { key, changes } = response else {
        panic!("(response): expected SshPolicySet | received: {response:?}");
    };
    assert_eq!(key.policy.gate, "confirm");
    assert_eq!(changes, ["gate none → confirm"]);
    assert_eq!(policy_of(&daemon, "work").gate, "confirm", "(served key): expected reloaded");
    let text = config_text(&sandbox);
    assert!(text.starts_with("# my agent\n"), "received: {text}");
    assert!(text.contains("# the work laptop key\n[keys.work]\n"), "received: {text}");
    assert!(text.contains("path = \"~/id_ed25519\" # encrypted\n"), "received: {text}");
    assert!(text.contains("gate = \"confirm\" # for now\n"), "received: {text}");

    let shown = dialog.shown();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].ask, prompt::Ask::Confirm);
    assert_eq!(
        shown[0].action,
        prompt::Action::ChangePolicy {
            changes: vec![prompt::PolicyChange {
                setting: "gate".into(),
                from: "none".into(),
                to: "confirm".into(),
                loosens: false,
            }]
        }
    );
    let audit = policy_audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    for part in [
        r#""outcome":"allowed""#,
        r#""subject":"work""#,
        r#""purpose":"gate none → confirm""#,
        r#""approval":"confirm""#,
    ] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {}", audit[0]);
    }
}

#[test]
fn a_loosening_edit_asks_for_the_passphrase_and_refuses_a_wrong_one() {
    let config = COMMENTED_CONFIG.replace("gate = \"none\"", "gate = \"confirm\"");
    let sandbox = Sandbox::new("policy-loosen", &config);
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret("wrong"),
        DialogAnswer::Secret(PASSPHRASE),
    ]);
    let daemon = start(&sandbox, &dialog);

    let response = set(&daemon, "work", with_gate(&daemon, "work", "none"), false, None);

    assert!(matches!(response, Response::SshPolicySet { .. }), "received: {response:?}");
    let shown = dialog.shown();
    assert_eq!(shown[0].ask, prompt::Ask::Passphrase);
    let prompt::Action::ChangePolicy { changes } = &shown[0].action else {
        panic!("(dialog): expected a change-policy action | received: {:?}", shown[0].action);
    };
    assert!(changes.iter().any(|change| change.setting == "gate" && change.loosens));
    assert!(config_text(&sandbox).contains("gate = \"none\""));
    assert!(policy_audit_lines(&sandbox)[0].contains(r#""approval":"passphrase""#));
}

#[test]
fn a_denied_or_unanswered_edit_leaves_the_file_byte_identical() {
    for (label, answer, reason) in [
        ("policy-deny", DialogAnswer::Deny, "user-denied"),
        ("policy-timeout", DialogAnswer::Silence, "timeout"),
    ] {
        let sandbox = Sandbox::new(label, COMMENTED_CONFIG);
        let dialog = ScriptedDialog::answering(&[answer]);
        let daemon = start(&sandbox, &dialog);
        let before = fs::read(&sandbox.options.config_file).unwrap();

        let response = set(&daemon, "work", with_gate(&daemon, "work", "confirm"), false, None);

        expect_error(&response, ErrorCode::NotApproved, reason);
        assert_eq!(fs::read(&sandbox.options.config_file).unwrap(), before, "({label}) file");
        assert_eq!(policy_of(&daemon, "work").gate, "none", "({label}) served policy");
        let audit = policy_audit_lines(&sandbox);
        assert!(audit[0].contains(r#""outcome":"denied""#), "({label}) received: {audit:?}");
        assert!(audit[0].contains(&format!(r#""reason":"{reason}""#)), "received: {audit:?}");
    }
}

#[test]
fn neither_the_window_nor_a_terminal_approves_an_edit() {
    let sandbox = Sandbox::new("policy-trust", COMMENTED_CONFIG);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog);
    let before = config_text(&sandbox);

    // The daemon's own window, offering a terminal that would approve anything.
    let terminal = ApprovingTerminal;
    let response =
        set(&daemon, "work", with_gate(&daemon, "work", "confirm"), true, Some(&terminal));

    expect_error(&response, ErrorCode::NotApproved, "user-denied");
    assert_eq!(dialog.shown().len(), 1, "(dialog): expected the edit put to the dialog");
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn with_no_dialog_an_edit_is_refused_even_when_a_terminal_is_offered() {
    let sandbox = Sandbox::new("policy-headless", COMMENTED_CONFIG);
    let daemon = Daemon::start_with(&sandbox.options, crate::daemon::tests::headless()).unwrap();
    let before = config_text(&sandbox);

    let terminal = ApprovingTerminal;
    let response =
        set(&daemon, "work", with_gate(&daemon, "work", "confirm"), true, Some(&terminal));

    expect_error(&response, ErrorCode::NotApproved, "no-prompter");
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn an_edit_made_elsewhere_is_never_overwritten() {
    let sandbox = Sandbox::new("policy-conflict", COMMENTED_CONFIG);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);

    // Edited and not reloaded: the daemon refuses before it asks.
    let external = format!("{}# added by hand\n", config_text(&sandbox));
    fs::write(&sandbox.options.config_file, &external).unwrap();
    let response = set(&daemon, "work", with_gate(&daemon, "work", "confirm"), false, None);
    expect_error(&response, ErrorCode::Failed, "config-changed");
    assert_eq!(dialog.shown().len(), 0, "(dialog): expected none for a stale file");
    assert_eq!(config_text(&sandbox), external);

    // Edited while the dialog is open: refused after the approval, before the write.
    // A comment loosens nothing, so the reload loads it without a dialog.
    let reloaded = reload(&daemon);
    assert!(matches!(reloaded, Response::Reloaded { .. }), "received: {reloaded:?}");
    assert_eq!(dialog.shown().len(), 0, "(reload of a comment): expected no dialog");
    let path = sandbox.options.config_file.clone();
    let during = format!("{external}# and again\n");
    let written = during.clone();
    dialog.while_open(move || fs::write(path, written).unwrap());
    let response = set(&daemon, "work", with_gate(&daemon, "work", "confirm"), false, None);
    expect_error(&response, ErrorCode::Failed, "config-changed");
    assert_eq!(config_text(&sandbox), during);
    assert_eq!(policy_of(&daemon, "work").gate, "none");
}

#[test]
fn an_invalid_policy_is_refused_without_a_dialog_and_recorded() {
    let sandbox = Sandbox::new("policy-invalid", COMMENTED_CONFIG);
    let dialog = ScriptedDialog::default();
    let daemon = start(&sandbox, &dialog);
    let before = config_text(&sandbox);

    let policy = SshKeyPolicy { retain: "for ever".into(), ..policy_of(&daemon, "work") };
    let response = set(&daemon, "work", policy, false, None);

    expect_error(&response, ErrorCode::InvalidConfiguration, "invalid-policy");
    let Response::Error(error) = &response else { unreachable!() };
    assert!(error.message.contains("keys.work.retain"), "received: {}", error.message);
    assert!(error.message.contains("\"for ever\""), "received: {}", error.message);
    assert_eq!(dialog.shown().len(), 0);
    assert_eq!(config_text(&sandbox), before);
    assert!(policy_audit_lines(&sandbox)[0].contains(r#""outcome":"refused""#));
}

#[test]
fn an_edit_that_changes_nothing_asks_and_records_nothing() {
    let sandbox = Sandbox::new("policy-same", COMMENTED_CONFIG);
    let dialog = ScriptedDialog::default();
    let daemon = start(&sandbox, &dialog);

    let response = set(&daemon, "work", policy_of(&daemon, "work"), false, None);

    let Response::SshPolicySet { changes, .. } = response else {
        panic!("(response): expected SshPolicySet | received: {response:?}");
    };
    assert_eq!(changes, Vec::<String>::new());
    assert_eq!(dialog.shown().len(), 0);
    assert_eq!(policy_audit_lines(&sandbox), Vec::<String>::new());
}

#[test]
fn an_unknown_key_is_refused_and_named() {
    let sandbox = Sandbox::new("policy-unknown", COMMENTED_CONFIG);
    let daemon = start(&sandbox, &ScriptedDialog::default());

    let response = set(&daemon, "nope", policy_of(&daemon, "work"), false, None);

    expect_error(&response, ErrorCode::UnknownKey, "unknown-key");
}

fn vault_config() -> String {
    format!("[agent]\nprompter = \"{{prompter}}\"\n{VAULT_SECTION}")
}

fn unlocked_vault(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    let account = FakeVaultAccount::locked()
        .with_key("item-1", "deploy", KeyPolicy::vault_default())
        .already_unlocked();
    let daemon = start_with_account(sandbox, dialog, Some(account));
    // The item's policy is known once the key list is built from the open vault.
    let vault = daemon.state().default_vault().unwrap();
    vault.service.prove_password(MASTER_PASSWORD).unwrap();
    daemon.state().rebuild_keys();
    daemon
}

#[test]
fn a_vault_key_may_only_be_tightened_and_its_entry_names_the_item_id() {
    let sandbox = Sandbox::new("policy-vault", &vault_config());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = unlocked_vault(&sandbox, &dialog);
    let carried = KeyPolicy::vault_default();
    assert_eq!(carried.gate, Gate::Confirm);

    // The window learns how far it may go.
    let served = daemon.state().agent.statuses();
    let limits = EditLimits::of(daemon.state()).for_key(&served[0]);
    assert_eq!(limits.ceiling, Some(wire_policy(&carried)));
    assert_eq!(limits.blocked, None);

    let before = config_text(&sandbox);
    let response = set(&daemon, "deploy", with_gate(&daemon, "deploy", "none"), false, None);
    expect_error(&response, ErrorCode::NotAllowed, "beyond-item");
    let Response::Error(error) = &response else { unreachable!() };
    assert!(
        error.message.contains("(keys.deploy.gate): expected at most what the vault item allows"),
        "received: {}",
        error.message
    );
    assert_eq!(config_text(&sandbox), before);
    assert_eq!(dialog.shown().len(), 0);

    let response = set(&daemon, "deploy", with_gate(&daemon, "deploy", "master"), false, None);
    assert!(matches!(response, Response::SshPolicySet { .. }), "received: {response:?}");
    let text = config_text(&sandbox);
    assert!(text.contains("item_id = \"item-1\""), "received: {text}");
    assert!(!text.contains("item = "), "(entry): expected no selector by name | received: {text}");
    assert_eq!(policy_of(&daemon, "deploy").gate, "master");
}

/// Regression: an edit looked at one of the items that hold the key, so it was approved
/// with the master password, recorded as allowed, and changed nothing.
#[test]
fn an_edit_goes_no_further_than_every_item_with_the_key_allows() {
    let strict = KeyPolicy {
        gate: Gate::Master,
        retain: chaveiro_core::policy::Retention::Never,
        max_retain: chaveiro_core::policy::Retention::Never,
        ..KeyPolicy::vault_default()
    };
    for strict_item in ["a", "b"] {
        let sandbox = Sandbox::new(&format!("policy-two-items-{strict_item}"), &vault_config());
        let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
        let policy_of_item = |name: &str| {
            if name == strict_item { strict.clone() } else { KeyPolicy::vault_default() }
        };
        // Listed by the server in the other order than the key list's, which is by name.
        let account = FakeVaultAccount::locked()
            .with_key("item-b", "b", policy_of_item("b"))
            .with_key("item-a", "a", policy_of_item("a"));
        let daemon = start_with_account(&sandbox, &dialog, Some(account));
        let vault = daemon.state().default_vault().unwrap();
        vault.service.prove_password(MASTER_PASSWORD).unwrap();
        daemon.state().rebuild_keys();
        let before = config_text(&sandbox);

        let served = daemon.state().agent.statuses();
        let limits = EditLimits::of(daemon.state()).for_key(&served[0]);
        assert_eq!(
            limits.ceiling,
            Some(wire_policy(&strict)),
            "(strict item {strict_item}): expected the ceiling of both items"
        );
        let response = set(&daemon, "a", with_gate(&daemon, "a", "confirm"), false, None);
        expect_error(&response, ErrorCode::NotAllowed, "beyond-item");
        assert_eq!(config_text(&sandbox), before, "(strict item {strict_item})");
        assert_eq!(dialog.shown().len(), 0, "(strict item {strict_item}): expected no dialog");

        // What an edit may do goes to the item the key is served from.
        let gui_only = SshKeyPolicy { gui_only: true, ..policy_of(&daemon, "a") };
        let response = set(&daemon, "a", gui_only, false, None);
        assert!(matches!(response, Response::SshPolicySet { .. }), "received: {response:?}");
        let text = config_text(&sandbox);
        assert!(
            text.contains("item_id = \"item-a\""),
            "(strict item {strict_item}): expected the entry of item-a | received: {text}"
        );
    }
}

/// Regression: the ceiling was that of the first vault holding the key, not of the one
/// serving it, whose entry claims it.
#[test]
fn the_ceiling_of_a_key_two_vaults_hold_is_that_of_the_one_serving_it() {
    let sandbox = Sandbox::new(
        "policy-two-vaults",
        "[agent]\nprompter = \"{prompter}\"\n\n\
         [vaults.home]\nserver = \"https://home.example.com\"\n\n\
         [vaults.work]\nserver = \"https://work.example.com\"\n\n\
         [keys.build]\nsource = \"vault\"\nvault = \"work\"\nitem_id = \"item-work\"\n",
    );
    let gui_only = KeyPolicy {
        prompt: chaveiro_core::policy::PromptMode::GuiOnly,
        ..KeyPolicy::vault_default()
    };
    let mut accounts: BTreeMap<String, Box<dyn crate::vault::VaultAccount>> = BTreeMap::new();
    for (vault, policy) in [("home", KeyPolicy::vault_default()), ("work", gui_only.clone())] {
        let account = FakeVaultAccount::locked().with_key(&format!("item-{vault}"), vault, policy);
        accounts.insert(vault.to_owned(), Box::new(account));
    }
    let replacements = Replacements {
        approver: Some(Box::new(ScriptedDialog::default())),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    for vault in daemon.state().vaults().iter() {
        vault.service.prove_password(MASTER_PASSWORD).unwrap();
    }
    daemon.state().rebuild_keys();

    let served = daemon.state().agent.statuses();

    assert_eq!(served[0].name, "build", "(served key): expected work's");
    let limits = EditLimits::of(daemon.state()).for_key(&served[0]);
    assert_eq!(limits.ceiling, Some(wire_policy(&gui_only)), "(ceiling): expected work's item");
}

/// Regression: the edit changed the first entry, and the second one kept the key as it was.
#[test]
fn an_edit_that_another_entry_of_the_key_holds_back_is_refused_before_the_dialog() {
    let sandbox = Sandbox::new(
        "policy-two-entries",
        &format!(
            "{}\n[keys.deploy]\nsource = \"vault\"\nitem_id = \"item-1\"\ngate = \"master\"\n\n\
             [keys.strict]\nsource = \"vault\"\nitem = \"deploy\"\ngate = \"master\"\n",
            vault_config()
        ),
    );
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = unlocked_vault(&sandbox, &dialog);
    let before = config_text(&sandbox);

    let response = set(&daemon, "deploy", with_gate(&daemon, "deploy", "confirm"), false, None);

    expect_error(&response, ErrorCode::NotAllowed, "beyond-item");
    let Response::Error(error) = &response else { unreachable!() };
    assert!(
        error.message.contains(
            "(keys.deploy.gate): expected at most what every item and entry with this key allows, \
             master | received: confirm"
        ),
        "received: {}",
        error.message
    );
    assert_eq!(dialog.shown().len(), 0, "(dialog): expected none for a refused edit");
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn loosening_a_vault_entry_back_asks_for_the_master_password() {
    let sandbox = Sandbox::new("policy-vault-loosen", &vault_config());
    let dialog =
        ScriptedDialog::answering(&[DialogAnswer::Approve, DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = unlocked_vault(&sandbox, &dialog);

    let tightened = set(&daemon, "deploy", with_gate(&daemon, "deploy", "master"), false, None);
    assert!(matches!(tightened, Response::SshPolicySet { .. }), "received: {tightened:?}");
    let loosened = set(&daemon, "deploy", with_gate(&daemon, "deploy", "confirm"), false, None);

    assert!(matches!(loosened, Response::SshPolicySet { .. }), "received: {loosened:?}");
    assert_eq!(dialog.shown()[1].ask, prompt::Ask::MasterPassword);
    assert_eq!(policy_of(&daemon, "deploy").gate, "confirm");
}

#[test]
fn a_locked_vault_blocks_the_edit_of_its_keys() {
    let sandbox = Sandbox::new("policy-vault-locked", &vault_config());
    let dialog = ScriptedDialog::default();
    let account =
        FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let daemon = start_with_account(&sandbox, &dialog, Some(account));

    let served = daemon.state().agent.statuses();
    let limits = EditLimits::of(daemon.state()).for_key(&served[0]);
    assert_eq!(limits.blocked.as_deref(), Some(VAULT_LOCKED));

    let response = set(&daemon, "deploy", with_gate(&daemon, "deploy", "master"), false, None);
    expect_error(&response, ErrorCode::VaultLocked, "vault-locked");
}

#[test]
fn a_key_file_has_no_ceiling() {
    let sandbox = Sandbox::new("policy-limits", COMMENTED_CONFIG);
    let daemon = start(&sandbox, &ScriptedDialog::default());
    let served = daemon.state().agent.statuses();

    assert_eq!(EditLimits::of(daemon.state()).for_key(&served[0]), SshKeyPolicyEdit::default());
}

fn refusal<T>(result: Result<T, Refused>) -> ControlError {
    match result {
        Ok(_) => panic!("(edit): expected it refused | received: it went through"),
        Err(refused) => refused.error,
    }
}

#[test]
fn a_loaded_file_is_replaced_only_while_it_reads_as_the_agent_loaded_it() {
    let sandbox = Sandbox::new("loaded-file", "[agent]\nprompter = \"{prompter}\"\n");
    let daemon = start(&sandbox, &ScriptedDialog::default());
    let loaded = LoadedFile::of(daemon.state()).unwrap();
    assert_eq!(loaded.text(), config_text(&sandbox));
    assert!(loaded.config().unwrap().keys.is_empty());

    fs::write(&sandbox.options.config_file, "# edited\n").unwrap();

    assert!(!loaded.is_unchanged().unwrap());
    for refused in [
        refusal(loaded.replace("# ours\n", "the configuration written")),
        refusal(LoadedFile::of(daemon.state())),
    ] {
        assert_eq!(refused.reason.as_deref(), Some("config-changed"), "{refused:?}");
    }
    assert_eq!(config_text(&sandbox), "# edited\n");
    let gone = refusal(served_after(daemon.state(), "SHA256:none", "the edit"));
    assert_eq!(
        gone.message,
        "(SHA256:none): expected the key served after the edit | received: not served; see \
         `chaveiro status`"
    );
}

#[test]
fn a_file_changed_since_it_was_loaded_is_refused_in_the_words_of_the_edit() {
    let sandbox = Sandbox::new("loaded-file-words", "[agent]\nprompter = \"{prompter}\"\n");
    let daemon = start(&sandbox, &ScriptedDialog::default());
    let checked = |redo| {
        let file = ConfigFile::new(&sandbox.options.config_file);
        LoadedFile::checked(daemon.state(), file, redo)
    };
    let loaded = checked("do that again").unwrap();

    fs::write(&sandbox.options.config_file, "# edited\n").unwrap();

    for refused in [
        refusal(loaded.replace("# ours\n", "the configuration written")),
        refusal(checked("do that again")),
    ] {
        assert!(
            refused.message.ends_with("then do that again"),
            "(refusal): expected the words of the edit | received: {}",
            refused.message
        );
    }
}

#[test]
fn the_refusals_of_a_device_key_entry_name_what_was_given() {
    let unknown = no_device_key("TPM", "work").error;
    assert_eq!(unknown.reason.as_deref(), Some("unknown-key"));
    assert_eq!(
        unknown.message,
        "(key): expected the name of a TPM key | received: \"work\"; `chaveiro ssh keys` lists \
         the keys and where each lives"
    );
    let unreadable = refusal(listed_public_key("work", "not a key"));
    assert_eq!(unreadable.reason.as_deref(), Some("invalid-public-key"));
    assert!(
        unreadable
            .message
            .starts_with("(keys.work.public_key): expected a public key line | received: "),
        "{unreadable:?}"
    );
}

/// A key held stricter than the file, because its key file was away when the file was
/// compared, can be given what the file says: the dialog showed that very change.
#[test]
fn an_approved_edit_to_what_the_file_already_says_takes_effect() {
    let sandbox = Sandbox::new(
        "policy-edit-held",
        &format!(
            "{COMMENTED_CONFIG}\n[keys.loosened]\npath = \"~/id_ed25519_plain\"\n\
             allow_unencrypted = true\ngate = \"none\"\n"
        ),
    );
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    copy_key_fixture("id_ed25519_plain", &sandbox.options.home);
    let removed = crate::file_keys::remove(
        daemon.state(),
        &client_caller(&Requester::default()),
        "work",
        "~/id_ed25519",
    );
    assert!(matches!(removed, Response::SshEntryRemoved { .. }), "(setup): received: {removed:?}");
    assert_eq!(policy_of(&daemon, "loosened").gate, "confirm", "(setup): expected it held");

    // Exactly what the entry says, so the edit leaves the file's words as they were.
    let config = daemon.state().config_in_effect();
    let KeySource::File { policy: written, .. } = &config.keys[0].source else {
        panic!("(setup): expected a key file | received: {:?}", config.keys[0]);
    };
    let response = set(&daemon, "loosened", wire_policy(written), false, None);

    assert!(matches!(response, Response::SshPolicySet { .. }), "received: {response:?}");
    assert_eq!(
        policy_of(&daemon, "loosened").gate,
        "none",
        "(approved gate): expected it served | received: the one before"
    );
}

/// The dialog approves a policy for one key. Another key put at the entry's path while it is
/// open does not get it.
#[test]
fn a_key_file_swapped_while_the_dialog_is_open_does_not_get_the_approved_policy() {
    let sandbox = Sandbox::new(
        "policy-edit-swapped",
        &format!(
            "{COMMENTED_CONFIG}\n[keys.edited]\npath = \"~/id_ed25519_plain\"\n\
             allow_unencrypted = true\n"
        ),
    );
    let home = sandbox.options.home.clone();
    copy_key_fixture("id_ed25519_plain", &home);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    dialog.while_open(move || {
        let another = copy_key_fixture("id_ed25519_plain_second", &home);
        fs::rename(another, home.join("id_ed25519_plain")).unwrap();
    });

    let response = set(&daemon, "edited", with_gate(&daemon, "edited", "none"), false, None);

    assert!(matches!(response, Response::Error(_)), "(edit): received: {response:?}");
    assert_eq!(
        policy_of(&daemon, "edited").gate,
        "confirm",
        "(key nobody was asked about): expected the default gate"
    );
}
