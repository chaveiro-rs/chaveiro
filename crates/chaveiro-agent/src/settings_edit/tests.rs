// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ConfigSettings, ControlError, Request, Response, SettingEdit, SettingValue};
use chaveiro_ssh::agent::Requester;

use crate::control::{Caller, respond};
use crate::daemon::tests::{Sandbox, VAULT_SECTION};
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{DialogAnswer, PASSPHRASE, ScriptedDialog};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD};

/// A file with comments the page must keep, a gate and a timer to change.
const HEADER: &str = "# my agent\n[agent]\nprompter = \"{prompter}\"   # the test's dialog\n";

fn config_with(vault_settings: &str) -> String {
    format!("{HEADER}{VAULT_SECTION}lock_after = \"15m\"   # a coffee break\n{vault_settings}")
}

fn start(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    let account =
        FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: Some(Box::new(account)),
        named_vault_accounts: Default::default(),
        unopenable_vaults: Default::default(),
        window_launcher: None,
        quick_unlock_system: None,
        system_log: None,
        display_finder: None,
        executable: None,
        idle_clock: None,
        tpm: None,
        authenticator: None,
        enclave: None,
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

fn call(daemon: &Daemon, request: &Request) -> Response {
    let requester = Requester::default();
    let caller = Caller {
        requester: &requester,
        hung_up: &|| false,
        terminal: None,
        window: true,
        vault: None,
        audit_vault: None,
    };
    respond(daemon.state(), request, &caller)
}

fn text(setting: &str, value: &str) -> SettingEdit {
    SettingEdit { setting: setting.to_owned(), value: Some(SettingValue::Text(value.to_owned())) }
}

fn set(daemon: &Daemon, edits: Vec<SettingEdit>) -> Response {
    call(daemon, &Request::SettingsSet { settings: edits })
}

fn applied(response: Response) -> (ConfigSettings, Vec<String>) {
    match response {
        Response::SettingsSet { settings, changes } => (*settings, changes),
        other => panic!("(settings-set): expected the settings written | received: {other:?}"),
    }
}

fn refusal(response: Response) -> ControlError {
    match response {
        Response::Error(error) => error,
        other => panic!("(settings-set): expected a refusal | received: {other:?}"),
    }
}

fn policy_audit_lines(sandbox: &Sandbox) -> Vec<String> {
    fs::read_to_string(sandbox.options.paths.audit_log())
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains(r#""action":"policy""#))
        .map(str::to_owned)
        .collect()
}

fn file_of(sandbox: &Sandbox) -> String {
    fs::read_to_string(&sandbox.options.config_file).unwrap()
}

#[test]
fn the_settings_are_those_in_force() {
    let sandbox = Sandbox::new("settings-read", &config_with("cli_gate = \"master\"\n"));
    let daemon = start(&sandbox, &ScriptedDialog::default());

    let Response::Settings(settings) = call(&daemon, &Request::Settings) else {
        panic!("(settings): expected the settings")
    };

    assert_eq!(settings.agent.prompt_timeout, "1m30s");
    assert!(settings.agent.prompter.is_some(), "(prompter): expected the one the file names");
    assert!(settings.window.tray, "(window.tray): expected the default");
    let vault = &settings.vaults[0];
    assert_eq!(
        (vault.name.as_str(), vault.table.as_str(), vault.lock_after.as_str()),
        ("default", "vault", "15m")
    );
    assert_eq!(
        (vault.cli_gate.as_str(), vault.source.as_str()),
        ("master", "https://vault.example.com")
    );
}

#[test]
fn a_tightening_edit_is_written_at_once_keeping_the_comments_and_recorded() {
    let original = config_with("");
    let sandbox = Sandbox::new("settings-tighten", &original);
    let dialog = ScriptedDialog::default();
    let daemon = start(&sandbox, &dialog);
    let before = file_of(&sandbox);

    let (settings, changes) = applied(set(
        &daemon,
        vec![text("vault.lock_after", "5m"), text("vault.cli_gate", "master")],
    ));

    assert_eq!(dialog.shown().len(), 0, "(tightening edit): expected no dialog");
    assert_eq!(
        file_of(&sandbox),
        before.replace(
            "lock_after = \"15m\"   # a coffee break\n",
            "lock_after = \"5m\"   # a coffee break\ncli_gate = \"master\"\n"
        ),
        "(file): expected only the edited values changed, comments kept"
    );
    assert_eq!(settings.vaults[0].lock_after, "5m", "(read back): expected the new timer");
    assert_eq!(daemon.state().vault_cli_gate("default"), Gate::Master);
    assert_eq!(changes, ["vault.cli_gate confirm → master", "vault.lock_after 15m → 5m"]);
    let records = policy_audit_lines(&sandbox);
    assert_eq!(records.len(), 1, "(audit): expected one policy record | received: {records:?}");
    assert!(
        records[0].contains(r#""outcome":"allowed""#) && records[0].contains("settings: "),
        "(audit): expected the edit recorded as allowed | received: {}",
        records[0]
    );
}

#[test]
fn a_loosening_edit_asks_in_the_reload_dialog_before_it_writes() {
    let sandbox = Sandbox::new("settings-loosen", &config_with(""));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start(&sandbox, &dialog);

    let off_suspend = SettingEdit {
        setting: "vault.relock_on".to_owned(),
        value: Some(SettingValue::List(vec!["screen-lock".to_owned()])),
    };
    let (settings, _) = applied(set(&daemon, vec![text("vault.lock_after", "1h"), off_suspend]));

    let shown = dialog.shown();
    assert_eq!(shown.len(), 1, "(loosening edit): expected one dialog | received: {shown:?}");
    assert_eq!(shown[0].ask, prompt::Ask::MasterPassword);
    let prompt::Action::ReloadConfiguration { settings: listed, .. } = &shown[0].action else {
        panic!("(dialog): expected the reload's dialog | received: {:?}", shown[0].action)
    };
    let listed: Vec<&str> = listed.iter().map(|change| change.setting.as_str()).collect();
    assert_eq!(listed, ["vault.lock_after", "vault.relock_on"]);
    assert_eq!(settings.vaults[0].lock_after, "1h");
    assert!(file_of(&sandbox).contains("lock_after = \"1h\"   # a coffee break"));
    let records = policy_audit_lines(&sandbox);
    assert!(
        records.len() == 1 && records[0].contains(r#""approval":"master-password""#),
        "(audit): expected the approval recorded | received: {records:?}"
    );
}

#[test]
fn a_denied_loosening_edit_writes_nothing() {
    let sandbox = Sandbox::new("settings-deny", &config_with(""));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog);
    let before = file_of(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.cli_gate", "none")]));

    assert_eq!(error.code, chaveiro_proto::ErrorCode::NotApproved, "received: {error:?}");
    assert_eq!(file_of(&sandbox), before, "(denied edit): expected the file untouched");
    assert_eq!(daemon.state().vault_cli_gate("default"), Gate::Confirm);
}

#[test]
fn a_file_edited_by_hand_since_it_was_loaded_is_left_alone() {
    let sandbox = Sandbox::new("settings-changed", &config_with(""));
    let dialog = ScriptedDialog::default();
    let daemon = start(&sandbox, &dialog);
    sandbox.write_config(&config_with("# a hand edit\n"));
    let edited = file_of(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "5m")]));

    assert_eq!(error.reason.as_deref(), Some("config-changed"), "received: {error:?}");
    assert_eq!(file_of(&sandbox), edited, "(hand-edited file): expected it untouched");
    assert_eq!(dialog.shown().len(), 0);
}

#[test]
fn a_setting_the_page_may_not_change_is_refused() {
    let sandbox = Sandbox::new("settings-not-editable", &config_with(""));
    let daemon = start(&sandbox, &ScriptedDialog::default());
    let before = file_of(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.server", "https://evil.example.com")]));

    assert_eq!(error.reason.as_deref(), Some("not-editable"), "received: {error:?}");
    assert_eq!(file_of(&sandbox), before);
}

#[test]
fn an_invalid_value_is_refused_with_the_configuration_s_message() {
    let sandbox = Sandbox::new("settings-invalid", &config_with(""));
    let daemon = start(&sandbox, &ScriptedDialog::default());

    let error = refusal(set(&daemon, vec![text("agent.prompt_timeout", "10m")]));

    assert_eq!(error.reason.as_deref(), Some("invalid-setting"), "received: {error:?}");
    assert!(error.message.contains("prompt_timeout"), "received: {}", error.message);
}

fn stop(daemon: Daemon) {
    daemon.stopper().stop(crate::daemon::StopReason::Requested);
    drop(daemon.wait());
}

fn only_record(sandbox: &Sandbox) -> String {
    let records = policy_audit_lines(sandbox);
    assert_eq!(records.len(), 1, "(audit): expected one policy record | received: {records:?}");
    records.into_iter().next().unwrap_or_default()
}

#[test]
fn a_file_changed_while_the_dialog_is_open_is_not_written_nor_recorded_as_allowed() {
    let sandbox = Sandbox::new("settings-changed-during", &config_with(""));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start(&sandbox, &dialog);
    let during = format!("{}# edited while the dialog was open\n", file_of(&sandbox));
    let path = sandbox.options.config_file.clone();
    let written = during.clone();
    dialog.while_open(move || fs::write(path, written).unwrap());

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "1h")]));

    assert_eq!(error.reason.as_deref(), Some("config-changed"), "received: {error:?}");
    assert_eq!(file_of(&sandbox), during, "(file): expected the hand edit kept");
    let record = only_record(&sandbox);
    assert!(
        record.contains(r#""outcome":"refused""#)
            && record.contains(r#""reason":"config-changed""#),
        "(audit): expected the change recorded as refused, config-changed | received: {record}"
    );
}

fn failing_rename(_from: &std::path::Path, _to: &std::path::Path) -> std::io::Result<()> {
    Err(std::io::Error::other("(rename): expected success | received: injected failure"))
}

#[test]
fn a_write_that_fails_is_recorded_as_failed() {
    let sandbox = Sandbox::new("settings-unwritable", &config_with(""));
    let daemon = start(&sandbox, &ScriptedDialog::default());
    let before = file_of(&sandbox);

    super::TEST_RENAME.set(Some(failing_rename));
    let response = set(&daemon, vec![text("vault.lock_after", "5m")]);
    super::TEST_RENAME.set(None);

    let error = refusal(response);
    assert_eq!(error.reason.as_deref(), Some("config-unwritable"), "received: {error:?}");
    assert_eq!(file_of(&sandbox), before);
    let record = only_record(&sandbox);
    assert!(
        record.contains(r#""outcome":"failed""#)
            && record.contains(r#""reason":"config-unwritable""#),
        "(audit): expected the change recorded as failed | received: {record}"
    );
}

#[test]
fn an_approved_mixed_save_records_every_change_with_the_approval() {
    let sandbox = Sandbox::new("settings-mixed", &config_with(""));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start(&sandbox, &dialog);

    applied(set(&daemon, vec![text("vault.lock_after", "1h"), text("vault.cli_gate", "master")]));

    let record = only_record(&sandbox);
    assert!(
        record.contains("vault.lock_after 15m → 1h")
            && record.contains("vault.cli_gate confirm → master")
            && record.contains(r#""approval":"master-password""#),
        "(audit): expected both changes and the approval in one record | received: {record}"
    );
}

/// Two vaults on servers, each with its own account.
const TWO_VAULTS: &str = "\n[vaults.home]\nserver = \"https://home.example.com\"\n\
                          \n[vaults.work]\nserver = \"https://work.example.com\"\n";

fn start_with_accounts(sandbox: &Sandbox, dialog: &ScriptedDialog, names: &[&str]) -> Daemon {
    if names.is_empty() {
        return start(sandbox, dialog);
    }
    let mut accounts: std::collections::BTreeMap<String, Box<dyn crate::vault::VaultAccount>> =
        std::collections::BTreeMap::new();
    for name in names {
        let account =
            FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
        accounts.insert((*name).to_owned(), Box::new(account));
    }
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

/// A sandbox of `config` after a first session that unlocked `unlock` (the default vault
/// when `None`) and so wrote the baseline, then stopped: at the next start the baseline is
/// stored and waits for the first unlock to be checked.
fn after_a_first_session(
    label: &str,
    config: &str,
    vaults: &[&str],
    unlock: Option<&str>,
) -> Sandbox {
    let sandbox = Sandbox::new(label, config);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let first = start_with_accounts(&sandbox, &dialog, vaults);
    let requester = Requester::default();
    let caller = Caller {
        requester: &requester,
        hung_up: &|| false,
        terminal: None,
        window: true,
        vault: unlock,
        audit_vault: None,
    };
    let unlocked = respond(first.state(), &Request::VaultUnlock, &caller);
    assert!(matches!(unlocked, Response::Vault(_)), "(first unlock): received: {unlocked:?}");
    let baseline = sandbox.options.paths.config_baseline();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !baseline.exists() {
        assert!(std::time::Instant::now() < deadline, "(baseline): expected it written in 20 s");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    stop(first);
    sandbox
}

/// The settings a reload dialog listed.
fn listed_settings(dialog: &ScriptedDialog) -> Vec<String> {
    let shown = dialog.shown();
    assert_eq!(shown.len(), 1, "(save): expected one dialog | received: {shown:?}");
    assert_eq!(shown[0].ask, prompt::Ask::MasterPassword, "(save): expected the master password");
    let prompt::Action::ReloadConfiguration { settings, .. } = &shown[0].action else {
        panic!("(dialog): expected the reload's dialog | received: {:?}", shown[0].action)
    };
    settings.iter().map(|change| change.setting.clone()).collect()
}

#[test]
fn a_save_before_the_first_unlock_lists_each_untrusted_vault_and_asks_for_the_master_password() {
    let config = format!("{HEADER}{TWO_VAULTS}");
    let sandbox =
        after_a_first_session("settings-untrusted", &config, &["home", "work"], Some("home"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_with_accounts(&sandbox, &dialog, &["home", "work"]);

    // A tightening alone: what asks is the sources the stored baseline cannot vouch for yet.
    applied(set(&daemon, vec![text("vaults.home.lock_after", "5m")]));

    let listed = listed_settings(&dialog);
    assert!(
        listed.contains(&"vaults.home".to_owned()) && listed.contains(&"vaults.work".to_owned()),
        "(dialog): expected each untrusted vault listed | received: {listed:?}"
    );
    // Approved in that dialog, the sources are the user's: the next save asks nothing.
    applied(set(&daemon, vec![text("vaults.work.lock_after", "5m")]));
    assert_eq!(dialog.shown().len(), 1, "(second save): expected no second dialog");
}

#[test]
fn a_denied_save_before_the_first_unlock_trusts_no_source() {
    let config = format!("{HEADER}{TWO_VAULTS}");
    let sandbox =
        after_a_first_session("settings-untrusted-deny", &config, &["home", "work"], Some("home"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny, DialogAnswer::Deny]);
    let daemon = start_with_accounts(&sandbox, &dialog, &["home", "work"]);

    refusal(set(&daemon, vec![text("vaults.home.lock_after", "5m")]));
    refusal(set(&daemon, vec![text("vaults.home.lock_after", "5m")]));

    assert_eq!(dialog.shown().len(), 2, "(denied, then again): expected the dialog each time");
}

#[test]
fn a_prompter_the_baseline_has_not_verified_yet_is_not_a_loosening_of_a_save() {
    let sandbox = after_a_first_session("settings-prompter", &config_with(""), &[], None);
    // Restarted, the stored baseline waits for the first unlock: no prompter approved yet.
    // The save asks about the vault the baseline cannot vouch for yet, and about it alone.
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start(&sandbox, &dialog);
    let (_, changes) = applied(set(&daemon, vec![text("vault.lock_after", "5m")]));

    assert_eq!(changes, ["vault.lock_after 15m → 5m"]);
    let listed = listed_settings(&dialog);
    assert!(
        !listed.iter().any(|setting| setting == "agent.prompter"),
        "(dialog): expected the prompter left out of a settings save | received: {listed:?}"
    );
}

/// Whether the baseline trusts the source of the vault called `name` in the file in force.
fn trusted(daemon: &Daemon, name: &str) -> bool {
    let config = daemon.state().config_in_effect();
    let Some(vault) = config.vaults.iter().find(|vault| vault.name == name) else {
        panic!("(vault {name}): expected it in the configuration in force")
    };
    daemon.state().baseline.trusts(&vault.name, &vault.source)
}

/// Two vaults after a first session, restarted: neither source trusted until an unlock.
fn two_untrusted_vaults(label: &str) -> Sandbox {
    after_a_first_session(label, &format!("{HEADER}{TWO_VAULTS}"), &["home", "work"], Some("home"))
}

/// A first session that unlocked only the key file `work`, which seals the baseline, then
/// a restart. The baseline waits for that key, so the vault's source is not trusted; the
/// master password a save's dialog takes unlocks the vault, which does not check a
/// baseline sealed by a key file. Nothing but the save's approval can trust the source.
fn sealed_by_a_key_file(label: &str) -> Sandbox {
    let config =
        format!("{}\n[keys.work]\npath = \"~/id_ed25519\"\ngate = \"confirm\"\n", config_with(""));
    let sandbox = Sandbox::new(label, &config);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let first = start(&sandbox, &dialog);
    let unlocked = call(&first, &Request::SshUnlock { key: "work".into(), keep_for: None });
    assert!(
        matches!(unlocked, Response::SshUnlocked { .. }),
        "(first session): expected the key unlocked | received: {unlocked:?}"
    );
    let baseline = sandbox.options.paths.config_baseline();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !baseline.exists() {
        assert!(std::time::Instant::now() < deadline, "(baseline): expected it written in 20 s");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    stop(first);
    sandbox
}

#[test]
fn an_approved_save_that_trusts_sources_names_them_in_its_record() {
    let sandbox = two_untrusted_vaults("settings-untrusted-record");
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_with_accounts(&sandbox, &dialog, &["home", "work"]);
    let before = policy_audit_lines(&sandbox).len();

    applied(set(&daemon, vec![text("vaults.home.lock_after", "5m")]));

    let records = policy_audit_lines(&sandbox);
    let record = &records[before..];
    assert_eq!(record.len(), 1, "(audit): expected one record for the save | received: {record:?}");
    for (table, source) in
        [("vaults.home", "home.example.com"), ("vaults.work", "work.example.com")]
    {
        assert!(
            record[0].contains(table) && record[0].contains(source),
            "(audit): expected {table} and its source {source} named | received: {}",
            record[0]
        );
    }
}

#[test]
fn a_file_changed_under_an_approved_dialog_trusts_no_source() {
    let sandbox = sealed_by_a_key_file("settings-untrusted-changed");
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let daemon = start(&sandbox, &dialog);
    assert!(!trusted(&daemon, "default"), "(restarted): expected the source not trusted yet");
    let original = file_of(&sandbox);
    let path = sandbox.options.config_file.clone();
    let during = format!("{original}# edited while the dialog was open\n");
    dialog.while_open(move || fs::write(path, during).unwrap());

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "5m")]));

    assert_eq!(error.reason.as_deref(), Some("config-changed"), "received: {error:?}");
    assert!(!trusted(&daemon, "default"), "(nothing written): expected the source untrusted");
    sandbox.write_config(&original);
    applied(set(&daemon, vec![text("vault.lock_after", "5m")]));
    assert_eq!(dialog.shown().len(), 2, "(next save): expected the dialog again");
}

#[test]
fn a_failed_write_under_an_approved_dialog_trusts_no_source() {
    let sandbox = sealed_by_a_key_file("settings-untrusted-unwritable");
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let daemon = start(&sandbox, &dialog);
    assert!(!trusted(&daemon, "default"), "(restarted): expected the source not trusted yet");

    super::TEST_RENAME.set(Some(failing_rename));
    let response = set(&daemon, vec![text("vault.lock_after", "5m")]);
    super::TEST_RENAME.set(None);

    let error = refusal(response);
    assert_eq!(error.reason.as_deref(), Some("config-unwritable"), "received: {error:?}");
    assert!(!trusted(&daemon, "default"), "(nothing written): expected the source untrusted");
    applied(set(&daemon, vec![text("vault.lock_after", "5m")]));
    assert_eq!(dialog.shown().len(), 2, "(next save): expected the dialog again");
}

#[test]
fn a_save_that_would_trust_a_source_with_a_click_is_refused_before_any_dialog() {
    let sandbox = after_a_first_session("settings-untrusted-click", &config_with(""), &[], None);
    // Restarted logged out: no master password to prove with, and no key file.
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: Some(Box::new(FakeVaultAccount::logged_out())),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let before = file_of(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "5m")]));

    assert_eq!(
        error.reason.as_deref(),
        Some(chaveiro_proto::SOURCES_UNAPPROVED_REASON),
        "received: {error:?}"
    );
    assert!(error.message.contains("chaveiro reload"), "received: {}", error.message);
    assert_eq!(dialog.shown().len(), 0, "(click proof): expected no dialog");
    assert_eq!(file_of(&sandbox), before, "(refused): expected nothing written");
    assert!(!trusted(&daemon, "default"), "(refused): expected the source still untrusted");
}
