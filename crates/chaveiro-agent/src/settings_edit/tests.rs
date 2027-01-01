// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

use chaveiro_core::config::UpdateChannel;
use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ConfigSettings, ControlError, Request, Response, SettingEdit, SettingValue};
use chaveiro_ssh::agent::Requester;

use crate::control::{Caller, respond};
use crate::daemon::tests::{Sandbox, VAULT_SECTION};
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{
    DialogAnswer, PASSPHRASE, ScriptedDialog, client_caller, config_text, policy_audit_lines,
};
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
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

fn call(daemon: &Daemon, request: &Request) -> Response {
    let requester = Requester::default();
    let caller = Caller { window: true, ..client_caller(&requester) };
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
    let before = config_text(&sandbox);

    let (settings, changes) = applied(set(
        &daemon,
        vec![text("vault.lock_after", "5m"), text("vault.cli_gate", "master")],
    ));

    assert_eq!(dialog.shown().len(), 0, "(tightening edit): expected no dialog");
    assert_eq!(
        config_text(&sandbox),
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
    assert!(config_text(&sandbox).contains("lock_after = \"1h\"   # a coffee break"));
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
    let before = config_text(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.cli_gate", "none")]));

    assert_eq!(error.code, chaveiro_proto::ErrorCode::NotApproved, "received: {error:?}");
    assert_eq!(config_text(&sandbox), before, "(denied edit): expected the file untouched");
    assert_eq!(daemon.state().vault_cli_gate("default"), Gate::Confirm);
}

#[test]
fn a_file_edited_by_hand_since_it_was_loaded_is_left_alone() {
    let sandbox = Sandbox::new("settings-changed", &config_with(""));
    let dialog = ScriptedDialog::default();
    let daemon = start(&sandbox, &dialog);
    sandbox.write_config(&config_with("# a hand edit\n"));
    let edited = config_text(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "5m")]));

    assert_eq!(error.reason.as_deref(), Some("config-changed"), "received: {error:?}");
    assert_eq!(
        error.message,
        format!(
            "({}): expected the configuration the agent loaded | received: a file edited since; \
             nothing was written. Run `chaveiro reload` to load it, then change the settings again",
            sandbox.options.config_file.display()
        )
    );
    assert_eq!(config_text(&sandbox), edited, "(hand-edited file): expected it untouched");
    assert_eq!(dialog.shown().len(), 0);
}

#[test]
fn a_setting_the_page_may_not_change_is_refused() {
    let sandbox = Sandbox::new("settings-not-editable", &config_with(""));
    let daemon = start(&sandbox, &ScriptedDialog::default());
    let before = config_text(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.server", "https://evil.example.com")]));

    assert_eq!(error.reason.as_deref(), Some("not-editable"), "received: {error:?}");
    assert_eq!(config_text(&sandbox), before);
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
    let during = format!("{}# edited while the dialog was open\n", config_text(&sandbox));
    let path = sandbox.options.config_file.clone();
    let written = during.clone();
    dialog.while_open(move || fs::write(path, written).unwrap());

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "1h")]));

    assert_eq!(error.reason.as_deref(), Some("config-changed"), "received: {error:?}");
    assert_eq!(config_text(&sandbox), during, "(file): expected the hand edit kept");
    let record = only_record(&sandbox);
    assert!(
        record.contains(r#""outcome":"refused""#)
            && record.contains(r#""reason":"config-changed""#),
        "(audit): expected the change recorded as refused, config-changed | received: {record}"
    );
}

#[test]
fn a_file_that_cannot_be_read_again_after_the_dialog_is_not_called_edited() {
    let sandbox = Sandbox::new("settings-unreadable-during", &config_with(""));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start(&sandbox, &dialog);
    let path = sandbox.options.config_file.clone();
    // A directory in the file's place: there, and no file to read.
    dialog.while_open(move || {
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
    });

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "1h")]));

    assert_eq!(error.reason.as_deref(), Some("config-unreadable"), "received: {error:?}");
    let record = only_record(&sandbox);
    assert!(
        record.contains(r#""outcome":"refused""#)
            && record.contains(r#""reason":"config-unreadable""#),
        "(audit): expected the change recorded as refused, config-unreadable | received: {record}"
    );
}

fn failing_rename(_from: &std::path::Path, _to: &std::path::Path) -> std::io::Result<()> {
    Err(std::io::Error::other("(rename): expected success | received: injected failure"))
}

#[test]
fn a_write_that_fails_is_recorded_as_failed() {
    let sandbox = Sandbox::new("settings-unwritable", &config_with(""));
    let daemon = start(&sandbox, &ScriptedDialog::default());
    let before = config_text(&sandbox);

    super::TEST_RENAME.set(Some(failing_rename));
    let response = set(&daemon, vec![text("vault.lock_after", "5m")]);
    super::TEST_RENAME.set(None);

    let error = refusal(response);
    assert_eq!(error.reason.as_deref(), Some("config-unwritable"), "received: {error:?}");
    assert_eq!(config_text(&sandbox), before);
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
    let caller = Caller { window: true, vault: unlock, ..client_caller(&requester) };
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
/// a restart. The baseline waits for that key, so neither vault's source is trusted; the
/// master password of `home` a save's dialog takes unlocks it, which does not check a
/// baseline sealed by a key file. The warning of that dialog, once approved, trusts the
/// source of `home`, and nothing but the save's approval can trust the one of `work`.
fn sealed_by_a_key_file(label: &str) -> Sandbox {
    let config =
        format!("{HEADER}{TWO_VAULTS}\n[keys.work]\npath = \"~/id_ed25519\"\ngate = \"confirm\"\n");
    let sandbox = Sandbox::new(label, &config);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let first = start_with_accounts(&sandbox, &dialog, &["home", "work"]);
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

/// What an approved save that wrote nothing leaves: `home`, whose password the dialog took
/// past a warning about its source, approved as by any warned dialog, and `work` not.
fn assert_only_the_warned_source_is_trusted(daemon: &Daemon, dialog: &ScriptedDialog) {
    let warned: Vec<_> =
        dialog.shown().into_iter().map(|shown| (shown.vault, shown.unapproved_source)).collect();
    let [(Some(vault), Some(source))] = warned.as_slice() else {
        panic!("(save dialog): expected one, naming home and its source | received: {warned:?}");
    };
    assert_eq!((vault.as_str(), source.source.as_str()), ("home", "home.example.com"));
    assert!(trusted(daemon, "home"), "(nothing written): expected the warned source trusted");
    assert!(!trusted(daemon, "work"), "(nothing written): expected work's source untrusted");
}

#[test]
fn a_file_changed_under_an_approved_dialog_trusts_no_source_it_only_listed() {
    let sandbox = sealed_by_a_key_file("settings-untrusted-changed");
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let daemon = start_with_accounts(&sandbox, &dialog, &["home", "work"]);
    assert!(!trusted(&daemon, "home"), "(restarted): expected the source not trusted yet");
    let original = config_text(&sandbox);
    let path = sandbox.options.config_file.clone();
    let during = format!("{original}# edited while the dialog was open\n");
    dialog.while_open(move || fs::write(path, during).unwrap());

    let error = refusal(set(&daemon, vec![text("vaults.home.lock_after", "5m")]));

    assert_eq!(error.reason.as_deref(), Some("config-changed"), "received: {error:?}");
    assert_only_the_warned_source_is_trusted(&daemon, &dialog);
    sandbox.write_config(&original);
    applied(set(&daemon, vec![text("vaults.home.lock_after", "5m")]));
    assert_eq!(dialog.shown().len(), 2, "(next save): expected the dialog again");
}

#[test]
fn a_failed_write_under_an_approved_dialog_trusts_no_source_it_only_listed() {
    let sandbox = sealed_by_a_key_file("settings-untrusted-unwritable");
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let daemon = start_with_accounts(&sandbox, &dialog, &["home", "work"]);
    assert!(!trusted(&daemon, "home"), "(restarted): expected the source not trusted yet");

    super::TEST_RENAME.set(Some(failing_rename));
    let response = set(&daemon, vec![text("vaults.home.lock_after", "5m")]);
    super::TEST_RENAME.set(None);

    let error = refusal(response);
    assert_eq!(error.reason.as_deref(), Some("config-unwritable"), "received: {error:?}");
    assert_only_the_warned_source_is_trusted(&daemon, &dialog);
    applied(set(&daemon, vec![text("vaults.home.lock_after", "5m")]));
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
    let before = config_text(&sandbox);

    let error = refusal(set(&daemon, vec![text("vault.lock_after", "5m")]));

    assert_eq!(
        error.reason.as_deref(),
        Some(chaveiro_proto::SOURCES_UNAPPROVED_REASON),
        "received: {error:?}"
    );
    assert!(error.message.contains("chaveiro reload"), "received: {}", error.message);
    assert_eq!(dialog.shown().len(), 0, "(click proof): expected no dialog");
    assert_eq!(config_text(&sandbox), before, "(refused): expected nothing written");
    assert!(!trusted(&daemon, "default"), "(refused): expected the source still untrusted");
}

/// A Mac whose Touch ID is `provider`, and a vault of `account` on it.
struct TouchIdMac {
    sandbox: Sandbox,
    dialog: ScriptedDialog,
    provider: std::sync::Arc<chaveiro_vault::account::FakeQuickUnlockProvider>,
    system: std::sync::Arc<crate::vault::quick_unlock::fake::FakeQuickUnlockSystem>,
    daemon: Daemon,
}

impl TouchIdMac {
    /// A vault whose quick unlock is on, with a key made `with_login_password` or not, and
    /// `answers` for the dialogs the settings change opens.
    fn start(
        label: &str,
        file: &str,
        account: FakeVaultAccount,
        with_login_password: Option<bool>,
        answers: &[DialogAnswer],
    ) -> Self {
        use chaveiro_vault::account::{
            FakeQuickUnlockProvider, ProviderContext, QuickUnlockKeyProvider,
        };
        let sandbox = Sandbox::new(label, file);
        let dialog = ScriptedDialog::answering(answers);
        let provider = std::sync::Arc::new(FakeQuickUnlockProvider::new());
        if let Some(login_password) = with_login_password {
            let context = if login_password {
                ProviderContext::default().accepting_device_password()
            } else {
                ProviderContext::default()
            };
            provider.enrol(&crate::vault::tests::FAKE_CHALLENGE, &context).unwrap();
        }
        let system = std::sync::Arc::new(
            crate::vault::quick_unlock::fake::FakeQuickUnlockSystem::in_the_daemon(
                std::sync::Arc::clone(&provider),
            ),
        );
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            vault_account: Some(Box::new(account)),
            quick_unlock_system: Some(std::sync::Arc::clone(&system)
                as std::sync::Arc<dyn crate::vault::QuickUnlockSystem>),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        Self { sandbox, dialog, provider, system, daemon }
    }

    fn flag(&self, on: bool) -> Response {
        set(
            &self.daemon,
            vec![SettingEdit {
                setting: "vault.quick_unlock_login_password".to_owned(),
                value: Some(SettingValue::Flag(on)),
            }],
        )
    }

    fn quick_unlock(&self) -> chaveiro_proto::VaultQuickUnlock {
        match call(&self.daemon, &Request::VaultQuickUnlockStatus) {
            Response::VaultQuickUnlock(held) => held,
            other => {
                panic!("(quick unlock status): expected vault-quick-unlock | received: {other:?}")
            }
        }
    }

    fn credential(&self) -> String {
        chaveiro_core::quick_unlock::credential_name(
            &self.sandbox.options.paths.credential_namespace,
            crate::vault::tests::FAKE_CREDENTIAL_ID,
        )
    }
}

const LOGIN_PASSWORD_ON: &str = "quick_unlock_login_password = true\n";

#[test]
fn the_login_password_setting_round_trips_through_the_file_and_the_settings() {
    let mac = TouchIdMac::start(
        "settings-login-password-round-trip",
        &config_with(""),
        FakeVaultAccount::locked(),
        None,
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    let Response::Settings(before) = call(&mac.daemon, &Request::Settings) else {
        panic!("(settings): expected the settings")
    };
    assert!(
        !before.vaults[0].quick_unlock_login_password,
        "(default): expected the login password off"
    );

    let (settings, changes) = applied(mac.flag(true));

    assert!(settings.vaults[0].quick_unlock_login_password, "(read back): expected on");
    assert_eq!(changes, ["vault.quick_unlock_login_password false → true"]);
    assert!(config_text(&mac.sandbox).contains("quick_unlock_login_password = true"));
    // Back to the default: the line leaves the file.
    let (settings, _) = applied(mac.flag(false));
    assert!(!settings.vaults[0].quick_unlock_login_password, "(read back): expected off");
}

#[test]
fn turning_the_login_password_on_asks_first_and_then_makes_a_new_key_that_takes_it() {
    let mac = TouchIdMac::start(
        "settings-login-password-on",
        &config_with(""),
        FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
        Some(false),
        // The loosening, then the master password of the new key.
        &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    assert_eq!(mac.quick_unlock().key_login_password, Some(false));

    applied(mac.flag(true));

    let shown = mac.dialog.shown();
    assert_eq!(shown.len(), 2, "(dialogs): expected the approval and the enrolment | {shown:?}");
    assert!(
        matches!(shown[0].action, prompt::Action::ReloadConfiguration { .. }),
        "(first dialog): expected the loosening | received: {:?}",
        shown[0].action
    );
    assert!(
        matches!(shown[1].action, prompt::Action::EnableQuickUnlock { login_password: true, .. }),
        "(second dialog): expected the enrolment that names the login password | received: {:?}",
        shown[1].action
    );
    assert_eq!(
        mac.provider.enrolled_with_device_password(),
        [false, true],
        "(keys made): expected the first as it was, then a new one that takes the login password"
    );
    let held = mac.quick_unlock();
    assert!(
        held.enabled && held.login_password && held.key_login_password == Some(true),
        "(status after): expected on, with the setting and the key agreeing | received: {held:?}"
    );
}

#[test]
fn a_new_key_that_was_not_made_leaves_the_old_one_when_the_setting_was_turned_on() {
    let mac = TouchIdMac::start(
        "settings-login-password-on-cancelled",
        &config_with(""),
        FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
        Some(false),
        &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Deny],
    );

    let (settings, _) = applied(mac.flag(true));

    assert!(settings.vaults[0].quick_unlock_login_password, "(setting): expected it written");
    assert_eq!(mac.provider.enrolled_with_device_password(), [false], "(keys made)");
    let held = mac.quick_unlock();
    assert!(
        held.enabled && held.login_password && held.key_login_password == Some(false),
        "(status): expected quick unlock still on with the old, stricter key | received: {held:?}"
    );
    assert!(mac.system.forgotten().is_empty(), "(old key): expected it kept");
}

#[test]
fn turning_the_login_password_off_makes_a_new_key_without_asking_for_approval() {
    let mac = TouchIdMac::start(
        "settings-login-password-off",
        &config_with(LOGIN_PASSWORD_ON),
        FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
        Some(true),
        // A tightening: only the master password of the new key.
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );

    applied(mac.flag(false));

    let shown = mac.dialog.shown();
    assert_eq!(shown.len(), 1, "(dialogs): expected the enrolment alone | received: {shown:?}");
    assert!(
        matches!(shown[0].action, prompt::Action::EnableQuickUnlock { login_password: false, .. }),
        "(dialog): expected the enrolment without the login password | received: {:?}",
        shown[0].action
    );
    assert_eq!(mac.provider.enrolled_with_device_password(), [true, false]);
    assert_eq!(mac.quick_unlock().key_login_password, Some(false));
}

#[test]
fn a_new_key_that_was_not_made_turns_quick_unlock_off_when_the_setting_was_turned_off() {
    let mac = TouchIdMac::start(
        "settings-login-password-off-cancelled",
        &config_with(LOGIN_PASSWORD_ON),
        FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
        Some(true),
        &[DialogAnswer::Deny],
    );

    applied(mac.flag(false));

    // The old key opens with the login password the user just refused: it is not kept.
    assert!(!mac.quick_unlock().enabled, "(status): expected quick unlock off");
    assert_eq!(mac.system.forgotten(), [mac.credential()], "(old key): expected it deleted");
}

#[test]
fn a_locked_vault_cannot_make_the_new_key_and_loses_a_key_that_took_the_login_password() {
    let mac = TouchIdMac::start(
        "settings-login-password-off-locked",
        &config_with(LOGIN_PASSWORD_ON),
        FakeVaultAccount::locked().with_quick_unlock(),
        Some(true),
        &[],
    );

    applied(mac.flag(false));

    assert!(mac.dialog.shown().is_empty(), "(locked): expected no dialog to make a key in");
    assert!(!mac.quick_unlock().enabled, "(status): expected quick unlock off");
}

#[test]
fn a_new_key_whose_envelope_was_not_written_turns_quick_unlock_off_when_the_setting_was_turned_off()
{
    // The new key is made, so the newest key refuses the login password, but the old
    // envelope and its key that takes it are what is in use.
    let mac = TouchIdMac::start(
        "settings-login-password-off-envelope-unwritten",
        &config_with(LOGIN_PASSWORD_ON),
        FakeVaultAccount::locked()
            .already_unlocked()
            .with_quick_unlock()
            .with_envelope_writes_failing(),
        Some(true),
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );

    applied(mac.flag(false));

    assert_eq!(
        mac.provider.enrolled_with_device_password().get(1),
        Some(&false),
        "(keys made): expected a new key without the login password"
    );
    assert!(!mac.quick_unlock().enabled, "(status): expected quick unlock off");
    assert_eq!(mac.system.forgotten(), [mac.credential()], "(old key): expected it deleted");
}

#[test]
fn turning_the_login_password_off_by_hand_and_reloading_turns_quick_unlock_off() {
    let mac = TouchIdMac::start(
        "settings-login-password-off-reload",
        &config_with(LOGIN_PASSWORD_ON),
        FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
        Some(true),
        &[],
    );
    let edited = config_text(&mac.sandbox).replace(LOGIN_PASSWORD_ON, "");
    fs::write(&mac.sandbox.options.config_file, edited).unwrap();

    let reloaded = call(&mac.daemon, &Request::Reload);

    assert!(
        matches!(reloaded, Response::Reloaded { .. }),
        "(reload): expected reloaded | received: {reloaded:?}"
    );
    assert!(mac.dialog.shown().is_empty(), "(dialogs): expected none to take a way in away");
    assert!(!mac.quick_unlock().enabled, "(status): expected quick unlock off");
    assert_eq!(mac.system.forgotten(), [mac.credential()], "(key): expected it deleted");
}

#[test]
fn a_reload_keeps_a_key_that_refuses_the_login_password() {
    let mac = TouchIdMac::start(
        "settings-login-password-reload-strict",
        &config_with(""),
        FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
        Some(false),
        &[],
    );

    let reloaded = call(&mac.daemon, &Request::Reload);

    assert!(matches!(reloaded, Response::Reloaded { .. }), "(reload): received {reloaded:?}");
    assert!(mac.quick_unlock().enabled, "(status): expected quick unlock still on");
    assert!(mac.system.forgotten().is_empty(), "(key): expected it kept");
}

#[test]
fn a_reload_turns_off_a_key_that_takes_the_login_password_the_file_does_not_allow() {
    // The file never asked for it here, as after a hand edit while the agent was stopped.
    let mac = TouchIdMac::start(
        "settings-login-password-reload-loose",
        &config_with(""),
        FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
        Some(true),
        &[],
    );

    let reloaded = call(&mac.daemon, &Request::Reload);

    assert!(matches!(reloaded, Response::Reloaded { .. }), "(reload): received {reloaded:?}");
    assert!(!mac.quick_unlock().enabled, "(status): expected quick unlock off");
}

#[test]
fn a_touch_id_unlock_tells_the_key_whether_the_login_password_is_allowed() {
    for (label, setting, allowed) in [
        ("settings-login-password-unlock-on", LOGIN_PASSWORD_ON, true),
        ("settings-login-password-unlock-off", "", false),
    ] {
        let mac = TouchIdMac::start(
            label,
            &config_with(&format!("quick_unlock_after_restart = true\n{setting}")),
            FakeVaultAccount::locked().with_quick_unlock(),
            Some(true),
            &[],
        );

        let unlocked = call(&mac.daemon, &Request::VaultUnlock);

        assert!(
            matches!(unlocked, Response::Vault(_)),
            "(unlock with {setting:?}): expected the vault status | received: {unlocked:?}"
        );
        assert_eq!(
            mac.provider.derived_with_device_password(),
            [allowed],
            "(unlock with {setting:?}): expected the key told whether the login password may \
             open it"
        );
    }
}

#[test]
fn a_vault_with_quick_unlock_off_makes_no_key_when_the_setting_changes() {
    let mac = TouchIdMac::start(
        "settings-login-password-no-quick-unlock",
        &config_with(""),
        FakeVaultAccount::locked().already_unlocked(),
        None,
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );

    applied(mac.flag(true));

    assert_eq!(mac.dialog.shown().len(), 1, "(dialogs): expected the approval alone");
    assert_eq!(mac.provider.enrols(), 0, "(keys made): expected none");
}

#[test]
fn the_login_password_is_refused_off_a_mac_with_the_reason_and_writes_nothing() {
    let sandbox = Sandbox::new("settings-login-password-windows", &config_with(""));
    let dialog = ScriptedDialog::default();
    let system =
        std::sync::Arc::new(crate::vault::quick_unlock::fake::FakeQuickUnlockSystem::default());
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: Some(Box::new(FakeVaultAccount::locked())),
        quick_unlock_system: Some(system as std::sync::Arc<dyn crate::vault::QuickUnlockSystem>),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let before = config_text(&sandbox);

    let error = refusal(set(
        &daemon,
        vec![SettingEdit {
            setting: "vault.quick_unlock_login_password".to_owned(),
            value: Some(SettingValue::Flag(true)),
        }],
    ));

    assert_eq!(error.reason.as_deref(), Some("login-password-unsupported"), "received: {error:?}");
    assert!(
        error.message.contains("expected Touch ID on a Mac | received: Windows Hello"),
        "(refusal): expected the reason | received: {}",
        error.message
    );
    assert_eq!(config_text(&sandbox), before, "(refused): expected nothing written");
    assert!(dialog.shown().is_empty(), "(refused): expected no dialog");
}

#[test]
fn the_channel_of_this_build_written_out_is_saved_and_removed_again() {
    let channel = UpdateChannel::OF_THIS_BUILD.as_str();
    let sandbox = Sandbox::new("settings-channel-pin", &config_with(""));
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);
    let file_text = || config_text(&sandbox);

    let (read, changes) = applied(set(&daemon, vec![text("update.channel", channel)]));
    assert_eq!(changes, [format!("update.channel default → {channel}")]);
    let update = read.update.expect("(settings): expected [update]");
    assert_eq!(update.channel.as_deref(), Some(channel), "(written channel)");
    assert!(file_text().contains(&format!("channel = \"{channel}\"")), "(file): {}", file_text());

    let remove = SettingEdit { setting: "update.channel".to_owned(), value: None };
    let (read, changes) = applied(set(&daemon, vec![remove]));
    assert_eq!(changes, [format!("update.channel {channel} → default")]);
    assert_eq!(read.update.and_then(|update| update.channel), None, "(removed channel)");
    assert!(dialog.shown().is_empty(), "(same channel in force): expected no dialog");
    stop(daemon);
}

#[test]
fn moving_updates_to_when_locked_asks_and_a_denial_writes_nothing() {
    let sandbox = Sandbox::new("settings-update-install", &config_with(""));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog);
    let original = config_text(&sandbox);
    let refused = refusal(set(&daemon, vec![text("update.install", "when-locked")]));
    assert_eq!(
        refused.code,
        chaveiro_proto::ErrorCode::NotApproved,
        "(denied): {}",
        refused.message
    );
    assert_eq!(config_text(&sandbox), original);
    stop(daemon);
}

#[test]
fn a_shortcut_is_set_without_a_dialog_and_reported_to_the_window() {
    let sandbox = Sandbox::new("settings-shortcut", &config_with(""));
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);

    let (settings, _) = applied(set(&daemon, vec![text("window.shortcut", "ctrl+alt+k")]));
    assert_eq!(settings.window.shortcut.as_deref(), Some("Ctrl+Alt+K"));
    let Response::Status(status) = call(&daemon, &Request::Status) else {
        panic!("(status): expected it");
    };
    assert_eq!(status.window_shortcut.as_deref(), Some("Ctrl+Alt+K"));
    assert!(dialog.shown().is_empty(), "(shortcut): expected no dialog");

    let refused = set(&daemon, vec![text("window.shortcut", "K")]);
    let Response::Error(error) = refused else { panic!("(\"K\"): received: {refused:?}") };
    assert!(error.message.contains("expected Ctrl"), "(\"K\"): received: {}", error.message);
}

#[test]
fn turning_auto_type_on_asks_first_and_a_denial_writes_nothing() {
    let on = SettingEdit {
        setting: "window.auto_type".to_owned(),
        value: Some(SettingValue::Flag(true)),
    };
    for (name, answer, expected) in [
        ("settings-auto-type-deny", DialogAnswer::Deny, false),
        ("settings-auto-type-allow", DialogAnswer::Secret(MASTER_PASSWORD), true),
    ] {
        let sandbox = Sandbox::new(name, &config_with(""));
        let dialog = ScriptedDialog::answering(&[answer]);
        let daemon = start(&sandbox, &dialog);
        let original = config_text(&sandbox);

        let response = set(&daemon, vec![on.clone()]);

        let shown = dialog.shown();
        assert_eq!(shown.len(), 1, "({name}): expected one dialog | received: {shown:?}");
        let prompt::Action::ReloadConfiguration { settings, .. } = &shown[0].action else {
            panic!("({name}): expected the reload's dialog | received: {:?}", shown[0].action)
        };
        assert!(
            settings.iter().any(|change| change.setting == "window.auto_type" && change.loosens),
            "({name}): expected auto-type listed as loosening | received: {settings:?}"
        );
        if expected {
            let (settings, _) = applied(response);
            assert_eq!(settings.window.auto_type, Some(true), "({name}): expected it on");
        } else {
            let refused = refusal(response);
            assert_eq!(refused.code, chaveiro_proto::ErrorCode::NotApproved, "({name})");
            assert_eq!(config_text(&sandbox), original, "({name}): expected nothing written");
        }
        let Response::Status(status) = call(&daemon, &Request::Status) else {
            panic!("({name}): expected the status");
        };
        assert_eq!(status.window_auto_type, expected, "({name}): the status");
        stop(daemon);
    }
}
