// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeSet;
use std::time::Duration;

use super::*;
use crate::config::UpdateChannel;
use crate::policy::{Gate, RelockEvent};

const COMMENTED: &str = r#"# chaveiro configuration
# Hand-written; keep the comments.

[agent]
prompt_timeout = "60s"   # long enough for a hardware key

[vaults.work]   # the company's server
server = "https://vault.example.com"
lock_after = "15m"      # a coffee break

# Mine.
[vaults.home]
kind = "keepass"
path = "~/home.kdbx"
"#;

fn text(setting: &str, value: &str) -> SettingEdit {
    SettingEdit { setting: setting.to_owned(), value: SettingValue::Text(value.to_owned()) }
}

fn rewrite(original: &str, edits: &[SettingEdit]) -> SettingsRewrite {
    rewrite_settings(original, edits)
        .unwrap_or_else(|error| panic!("(rewrite): expected the new file | received: {error}"))
}

fn assert_text(label: &str, received: &str, expected: &str) {
    assert!(
        received == expected,
        "({label}): expected the file with only the edited values changed\n--- expected\n\
         {expected}\n--- received\n{received}"
    );
}

#[test]
fn a_changed_value_is_replaced_in_place_and_keeps_its_comment() {
    let received = rewrite(COMMENTED, &[text("vaults.work.lock_after", "5m")]);
    let expected = COMMENTED.replace(
        "lock_after = \"15m\"      # a coffee break",
        "lock_after = \"5m\"      # a coffee break",
    );
    assert_text("lock_after in place", &received.text, &expected);
    assert_eq!(received.config.vault("work").unwrap().lock_after, Some(Duration::from_secs(300)));
}

#[test]
fn a_setting_the_table_did_not_write_is_added_at_its_end() {
    let received = rewrite(
        COMMENTED,
        &[
            SettingEdit {
                setting: "vaults.home.relock_on".to_owned(),
                value: SettingValue::Events(vec!["suspend".to_owned()]),
            },
            SettingEdit {
                setting: "vaults.home.quick_unlock_after_restart".to_owned(),
                value: SettingValue::Flag(false),
            },
        ],
    );
    let expected = COMMENTED.replace(
        "path = \"~/home.kdbx\"\n",
        "path = \"~/home.kdbx\"\nrelock_on = [\"suspend\"]\nquick_unlock_after_restart = false\n",
    );
    assert_text("added settings", &received.text, &expected);
    let home = received.config.vault("home").unwrap();
    assert_eq!(home.relock_on, BTreeSet::from([RelockEvent::Suspend]));
    assert!(!home.quick_unlock_after_restart);
}

#[test]
fn the_login_password_of_touch_id_is_written_and_read_back_and_default_leaves_the_file() {
    let on = rewrite(
        COMMENTED,
        &[SettingEdit {
            setting: "vaults.home.quick_unlock_login_password".to_owned(),
            value: SettingValue::Flag(true),
        }],
    );
    let expected = COMMENTED.replace(
        "path = \"~/home.kdbx\"\n",
        "path = \"~/home.kdbx\"\nquick_unlock_login_password = true\n",
    );
    assert_text("login password on", &on.text, &expected);
    assert!(on.config.vault("home").unwrap().quick_unlock_login_password);
    assert!(
        !on.config.vault("work").unwrap().quick_unlock_login_password,
        "(vaults.work.quick_unlock_login_password): expected off | received: on"
    );

    let back = rewrite(
        &on.text,
        &[SettingEdit {
            setting: "vaults.home.quick_unlock_login_password".to_owned(),
            value: SettingValue::Default,
        }],
    );
    assert_text("login password back to its default", &back.text, COMMENTED);
    assert!(!back.config.vault("home").unwrap().quick_unlock_login_password);
}

#[test]
fn a_setting_set_back_to_its_default_leaves_the_file() {
    let received = rewrite(
        COMMENTED,
        &[SettingEdit { setting: "agent.prompt_timeout".to_owned(), value: SettingValue::Default }],
    );
    let expected =
        COMMENTED.replace("prompt_timeout = \"60s\"   # long enough for a hardware key\n", "");
    assert_text("default", &received.text, &expected);
    assert_eq!(received.config.agent.prompt_timeout, Duration::from_secs(90));
}

#[test]
fn a_missing_window_table_is_added_at_the_end() {
    let received = rewrite(
        COMMENTED,
        &[SettingEdit { setting: "window.tray".to_owned(), value: SettingValue::Flag(false) }],
    );
    assert!(
        received.text.starts_with(COMMENTED) && received.text.ends_with("[window]\ntray = false\n"),
        "(new [window]): expected the table appended | received:\n{}",
        received.text
    );
    assert!(!received.config.window.tray);
}

#[test]
fn the_single_vault_table_takes_its_settings_too() {
    let original = "[vault]\nserver = \"https://vault.example.com\"\ncli_gate = \"none\"\n";
    let received = rewrite(original, &[text("vault.cli_gate", "master")]);
    assert_eq!(
        received.text,
        "[vault]\nserver = \"https://vault.example.com\"\ncli_gate = \"master\"\n"
    );
    assert_eq!(received.config.vaults[0].cli_gate, Gate::Master);
}

#[test]
fn crlf_files_keep_crlf_on_added_lines() {
    let original = "[vault]\r\nserver = \"https://vault.example.com\"\r\n";
    let received = rewrite(original, &[text("vault.lock_after", "never")]);
    assert_eq!(
        received.text,
        "[vault]\r\nserver = \"https://vault.example.com\"\r\nlock_after = \"never\"\r\n"
    );
    assert_eq!(received.config.vaults[0].lock_after, None);
}

#[test]
fn a_setting_outside_the_list_is_refused() {
    for setting in ["vaults.work.server", "agent.prompter", "keys.git.gate", "vaults..lock_after"] {
        let refused = rewrite_settings(COMMENTED, &[text(setting, "x")]);
        assert_eq!(
            refused,
            Err(SettingsEditError::NotEditable(setting.to_owned())),
            "({setting}): expected it refused as not editable"
        );
    }
}

#[test]
fn a_value_of_the_wrong_kind_is_refused() {
    let refused = rewrite_settings(COMMENTED, &[text("window.tray", "no")]);
    assert_eq!(
        refused,
        Err(SettingsEditError::WrongKind {
            setting: "window.tray".to_owned(),
            expected: SettingKind::Flag
        })
    );
}

#[test]
fn a_vault_the_file_does_not_have_is_refused() {
    let refused = rewrite_settings(COMMENTED, &[text("vaults.office.lock_after", "5m")]);
    assert_eq!(refused, Err(SettingsEditError::NoSuchVault("vaults.office".to_owned())));
    let refused = rewrite_settings(COMMENTED, &[text("vault.lock_after", "5m")]);
    assert_eq!(refused, Err(SettingsEditError::NoSuchVault("vault".to_owned())));
}

#[test]
fn a_value_the_configuration_refuses_is_refused_with_its_message() {
    let refused = rewrite_settings(COMMENTED, &[text("agent.prompt_timeout", "10m")]);
    let Err(SettingsEditError::InvalidAfter(errors)) = refused else {
        panic!("(prompt_timeout 10m): expected the configuration's refusal | received: {refused:?}")
    };
    assert!(
        errors.to_string().contains("prompt_timeout"),
        "(prompt_timeout 10m): expected the message to name the setting | received: {errors}"
    );
}

#[test]
fn update_settings_add_their_table_and_keep_a_value_that_is_the_default() {
    let channel = UpdateChannel::OF_THIS_BUILD.as_str();
    let original = "[agent]\nburst = \"5s\"\n";
    let rewritten = rewrite(original, &[text("update.channel", channel)]);
    assert_text(
        "a channel equal to the default",
        &rewritten.text,
        &format!("{original}\n[update]\nchannel = \"{channel}\"\n"),
    );
    assert!(file_names_setting(&rewritten.text, "update.channel"), "(written channel)");
    assert!(!file_names_setting(original, "update.channel"), "(no [update])");
    assert!(!file_names_setting("[update]\ncheck = true\n", "update.channel"), "(no channel)");
}

#[test]
fn a_file_names_a_setting_of_a_named_vault_and_nothing_that_does_not_parse() {
    let text = "[vaults.work]\nlock_after = \"1h\"\n";
    assert!(file_names_setting(text, "vaults.work.lock_after"), "(named vault)");
    assert!(!file_names_setting("[update\nchannel = 1", "update.channel"), "(broken file)");
    assert!(!file_names_setting(text, "nodot"), "(no table in the name)");
}

#[test]
fn a_first_vault_is_added_at_the_end_and_the_rest_of_the_file_stays() {
    let original = "# mine\n[agent]\nburst = \"5s\"\n";
    let database = FirstVault::Keepass { path: "~/vault.kdbx".to_owned(), key_file: None };
    let added = add_first_vault(original, &database).unwrap();
    assert_text(
        "a KeePass database",
        &added.text,
        &format!("{original}\n[vault]\nkind = \"keepass\"\npath = \"~/vault.kdbx\"\n"),
    );
    let account = FirstVault::Bitwarden {
        server: "https://vault.example.com".to_owned(),
        email: Some("ana@example.com".to_owned()),
    };
    assert_text(
        "an account into an empty file",
        &add_first_vault("", &account).unwrap().text,
        "[vault]\nserver = \"https://vault.example.com\"\nemail = \"ana@example.com\"\n",
    );
}

#[test]
fn a_first_vault_is_refused_beside_a_vault_and_with_a_value_the_file_would_refuse() {
    let database = FirstVault::Keepass { path: "relative.kdbx".to_owned(), key_file: None };
    let refused = add_first_vault("[vaults.work]\nserver = \"https://v.example\"\n", &database);
    assert_eq!(refused.unwrap_err(), SettingsEditError::VaultAlreadyNamed, "(named vault)");
    let refused = add_first_vault("", &database).unwrap_err().to_string();
    assert!(refused.contains("relative.kdbx"), "(relative path): received: {refused}");
}

#[test]
fn a_first_vault_goes_after_the_comments_of_a_file_that_holds_nothing_else() {
    let database = FirstVault::Keepass { path: "~/vault.kdbx".to_owned(), key_file: None };
    assert_text(
        "a file of comments, no newline at its end",
        &add_first_vault("# [vault]\n# mine", &database).unwrap().text,
        "# [vault]\n# mine\n\n[vault]\nkind = \"keepass\"\npath = \"~/vault.kdbx\"\n",
    );
    let crlf = add_first_vault("# mine\r\n", &database).unwrap().text;
    assert_eq!(crlf.matches('\n').count(), crlf.matches("\r\n").count(), "(CRLF): {crlf:?}");
}
