// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{ControlError, SettingsAgent, SettingsUpdate, SettingsVault, SettingsWindow};

use super::*;

fn work_vault() -> SettingsVault {
    SettingsVault {
        name: "work".to_owned(),
        table: "vaults.work".to_owned(),
        kind: VaultKind::Bitwarden,
        source: "https://vault.example.com".to_owned(),
        email: Some("ana@example.com".to_owned()),
        lock_after: "15m".to_owned(),
        relock_on: vec!["logout".to_owned(), "screen-lock".to_owned(), "suspend".to_owned()],
        cli_gate: "confirm".to_owned(),
        clipboard_clear: "30s".to_owned(),
        sync_interval: "30m".to_owned(),
        quick_unlock_max_age: "14d".to_owned(),
        quick_unlock_after_restart: true,
        quick_unlock_login_password: false,
    }
}

/// The page of a Mac, whose vaults may take the login password for quick unlock, over
/// the settings of [`settings`].
fn loaded_page_on(mechanism: Mechanism) -> SettingsPage {
    let mut page = loaded_page();
    page.mechanism = mechanism;
    page
}

fn settings() -> ConfigSettings {
    ConfigSettings {
        config_file: "/home/ana/.config/chaveiro/config.toml".to_owned(),
        agent: SettingsAgent {
            prompt_timeout: "1m30s".to_owned(),
            burst: "30s".to_owned(),
            language: None,
            allow_screen_capture: false,
            prompter: None,
        },
        window: SettingsWindow {
            tray: true,
            start_in_tray: false,
            shortcut: None,
            auto_type: Some(false),
        },
        update: Some(SettingsUpdate {
            check: true,
            channel: None,
            default_channel: "stable".to_owned(),
            install: "ask".to_owned(),
        }),
        vaults: vec![
            work_vault(),
            SettingsVault {
                name: "home".to_owned(),
                table: "vaults.home".to_owned(),
                kind: VaultKind::Keepass,
                source: "~/home.kdbx".to_owned(),
                email: None,
                ..work_vault()
            },
        ],
    }
}

fn loaded_page() -> SettingsPage {
    let mut page = SettingsPage::default();
    assert!(page.needs_fetch(), "(new page): expected a read due");
    page.fetching();
    page.fetched(Ok(Response::Settings(Box::new(settings()))));
    assert!(!page.needs_fetch(), "(read page): expected no read due");
    page
}

/// The index of the row labelled `label` after the heading `under`.
fn row(page: &SettingsPage, under: &str, label: &str) -> usize {
    let rows = page.view(None).rows;
    let start = rows
        .iter()
        .position(|row| row.kind == SettingRowKind::Heading && row.label == under)
        .unwrap_or_else(|| panic!("(heading {under}): expected it on the page"));
    rows.iter()
        .enumerate()
        .skip(start)
        .find(|(_, row)| row.label == label)
        .map(|(index, _)| index)
        .unwrap_or_else(|| panic!("({under} / {label}): expected the row on the page"))
}

fn text(page: &mut SettingsPage, under: &str, label: &str, typed: &str) {
    let index = row(page, under, label);
    page.edit(index, SettingsInput::Text(typed.to_owned()));
}

#[test]
fn the_page_shows_each_vault_with_its_settings_and_source() {
    let page = loaded_page();
    let view = page.view(None);

    assert_eq!(view.screen, SettingsScreen::Ready);
    let headings: Vec<&str> = view
        .rows
        .iter()
        .filter(|row| row.kind == SettingRowKind::Heading)
        .map(|row| row.label.as_str())
        .collect();
    assert_eq!(headings, ["General", "Vault work", "Vault home", "Updates", "Security"]);
    let lock = &view.rows[row(&page, "Vault work", "Lock after")];
    assert_eq!((lock.kind, lock.value.as_str()), (SettingRowKind::Text, "15m"));
    let server = &view.rows[row(&page, "Vault work", "Server")];
    assert_eq!(server.value, "https://vault.example.com (ana@example.com)");
    // A database has no server to sync with.
    let home_start = row(&page, "Vault home", "Database");
    assert!(
        view.rows[home_start..]
            .iter()
            .take_while(|row| row.label != "Security")
            .all(|row| row.label != "Sync every"),
        "(keepass vault): expected no sync interval"
    );
    assert!(!view.can_save, "(nothing changed): expected Save off");
}

#[test]
fn a_longer_timer_and_an_event_turned_off_are_marked_as_asked_first() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "1h");
    let suspend = row(&page, "Vault work", "Lock on suspend");
    page.edit(suspend, SettingsInput::Flag(false));

    let view = page.view(None);
    assert!(view.rows[suspend].changed && view.rows[suspend].loosens);
    assert_eq!(
        view.changes,
        [("Lock after: 15m → 1h".to_owned(), true), ("Lock on suspend: on → off".to_owned(), true)]
    );
    assert!(view.can_save);

    let edits = page.save().expect("(save): expected edits to send");
    assert_eq!(
        edits,
        [
            SettingEdit {
                setting: "vaults.work.lock_after".to_owned(),
                value: Some(SettingValue::Text("1h".to_owned()))
            },
            SettingEdit {
                setting: "vaults.work.relock_on".to_owned(),
                value: Some(SettingValue::List(vec![
                    "screen-lock".to_owned(),
                    "logout".to_owned()
                ]))
            },
        ]
    );
    assert!(
        page.view(None).saving && page.save().is_none(),
        "(saving): expected one save at a time"
    );
}

/// What the page marks as asked first, for every change between two valid values of each
/// setting it compares. A setting's values are ranked from the strictest on, and equal ranks
/// are one value written two ways.
#[test]
fn every_change_between_valid_values_is_marked_by_whether_it_loosens() {
    let texts = |ranked: &[(&str, u8)]| -> Vec<(Value, u8)> {
        ranked.iter().map(|&(text, rank)| (Value::Text(text.to_owned()), rank)).collect()
    };
    let typed =
        |setting: &str, ranked: &[(&str, u8)]| (Binding::Text(setting.to_owned()), texts(ranked));
    let flags = |off: u8, on: u8| vec![(Value::Flag(false), off), (Value::Flag(true), on)];
    let toggle = |setting: &str, off, on| (Binding::Flag(setting.to_owned()), flags(off, on));
    let mut table = vec![
        typed(
            "agent.burst",
            &[("1s", 0), ("30s", 1), ("60s", 2), ("1m", 2), (" 2m ", 3), ("5m", 4)],
        ),
        typed(
            "vault.lock_after",
            &[("0s", 0), ("1s", 1), ("15m", 2), ("900s", 2), (" 1h ", 3), ("never", 4)],
        ),
        typed("vaults.work.clipboard_clear", &[("0s", 0), ("30s", 1), ("5m", 2)]),
        typed("vault.quick_unlock_max_age", &[("1h", 0), ("1d", 1), ("24h", 1), ("90d", 2)]),
        (
            Binding::Choice {
                setting: "vaults.work.cli_gate".to_owned(),
                values: &CLI_GATES,
                labels: Vec::new(),
            },
            texts(&[("master", 0), ("confirm", 1), ("none", 2)]),
        ),
        toggle("agent.allow_screen_capture", 0, 1),
        toggle("window.auto_type", 0, 1),
        toggle("vault.quick_unlock_after_restart", 0, 1),
        toggle("vaults.work.quick_unlock_login_password", 0, 1),
        // None of these asks first, whichever way it changes.
        typed("agent.language", &[("", 0), ("en", 0), ("pt-BR", 0)]),
        typed("agent.prompt_timeout", &[("5s", 0), ("1m50s", 0)]),
        typed("vault.sync_interval", &[("1m", 0), ("1h", 0)]),
        toggle("window.tray", 0, 0),
        toggle("window.start_in_tray", 0, 0),
        typed("window.shortcut", &[("", 0), ("Ctrl+Alt+K", 0)]),
    ];
    // An event locks the vault: taking it off is what loosens.
    for event in VAULT_EVENTS {
        let binding = Binding::Event { setting: "vault.relock_on".to_owned(), event };
        table.push((binding, flags(1, 0)));
    }
    for (binding, values) in &table {
        let setting = binding.setting().unwrap();
        for (from, was) in values {
            for (to, is) in values {
                assert_eq!(
                    loosens(setting, binding, Some(from), Some(to), "stable"),
                    is > was,
                    "({setting}: {from:?} → {to:?}): expected loosens = {}",
                    is > was
                );
            }
        }
    }
}

#[test]
fn a_tightening_change_is_not_marked() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "5m");
    let gate = row(&page, "Vault work", "Fields read from the command line");
    page.edit(gate, SettingsInput::Choose(2));

    let view = page.view(None);
    assert_eq!(
        view.changes,
        [
            ("Lock after: 15m → 5m".to_owned(), false),
            ("Fields read from the command line: A click → The master password".to_owned(), false)
        ]
    );
}

#[test]
fn only_touch_id_offers_the_login_password_row() {
    for (mechanism, offered) in [(Mechanism::TouchId, true), (Mechanism::WindowsHello, false)] {
        let page = loaded_page_on(mechanism);
        let labels: Vec<String> =
            page.view(None).rows.iter().map(|row| row.label.clone()).collect();
        let shown = labels.iter().filter(|label| *label == "Quick unlock with the login password");
        assert_eq!(
            shown.count(),
            if offered { 2 } else { 0 },
            "({mechanism:?}): expected one row per vault when offered, none otherwise | \
             received: {labels:?}"
        );
    }
}

#[test]
fn the_login_password_row_says_what_it_gives_up() {
    let page = loaded_page_on(Mechanism::TouchId);
    let view = page.view(None);
    let shown = &view.rows[row(&page, "Vault work", "Quick unlock with the login password")];
    assert_eq!((shown.kind, shown.on), (SettingRowKind::Toggle, false), "(default): off");
    for consequence in [
        "anyone who knows this Mac's login password can unlock the vault without the master \
         password",
        "a new fingerprint no longer turns quick unlock off",
    ] {
        assert!(
            shown.note.contains(consequence),
            "(note of the row): expected {consequence:?} | received: {:?}",
            shown.note
        );
    }
}

#[test]
fn turning_the_login_password_on_is_marked_as_asked_first_and_off_is_not() {
    let mut page = loaded_page_on(Mechanism::TouchId);
    let toggle = row(&page, "Vault work", "Quick unlock with the login password");
    page.edit(toggle, SettingsInput::Flag(true));
    let view = page.view(None);
    assert!(view.rows[toggle].changed && view.rows[toggle].loosens);
    assert_eq!(view.changes, [("Quick unlock with the login password: off → on".to_owned(), true)]);
    assert_eq!(
        page.save(),
        Some(vec![SettingEdit {
            setting: "vaults.work.quick_unlock_login_password".to_owned(),
            value: Some(SettingValue::Flag(true)),
        }])
    );

    // The agent read it back on; turning it off again loosens nothing.
    let mut written = settings();
    written.vaults[0].quick_unlock_login_password = true;
    page.saved(Ok(Response::SettingsSet {
        settings: Box::new(written),
        changes: vec!["vaults.work.quick_unlock_login_password false → true".to_owned()],
    }));
    let toggle = row(&page, "Vault work", "Quick unlock with the login password");
    assert!(page.view(None).rows[toggle].on, "(after the read back): expected on");
    page.edit(toggle, SettingsInput::Flag(false));
    let view = page.view(None);
    assert!(view.rows[toggle].changed && !view.rows[toggle].loosens);
}

#[test]
fn going_back_to_the_agent_s_value_drops_the_change() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "1h");
    text(&mut page, "Vault work", "Lock after", "15m");

    let changes = page.view(None).changes;
    assert!(changes.is_empty(), "(typed back): expected no change left | received: {changes:?}");
    assert!(page.save().is_none());
}

#[test]
fn the_system_s_language_leaves_the_setting_out() {
    let mut loaded = settings();
    loaded.agent.language = Some("pt-BR".to_owned());
    let mut page = SettingsPage::default();
    page.fetched(Ok(Response::Settings(Box::new(loaded))));
    let language = row(&page, "General", "Language");
    assert_eq!(page.view(None).rows[language].chosen, 2);

    page.edit(language, SettingsInput::Choose(0));

    assert_eq!(
        page.save(),
        Some(vec![SettingEdit { setting: "agent.language".to_owned(), value: None }])
    );
}

#[test]
fn a_save_shows_what_the_agent_read_back() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "5m");
    page.save().unwrap();
    let mut written = settings();
    written.vaults[0].lock_after = "5m".to_owned();

    page.saved(Ok(Response::SettingsSet {
        settings: Box::new(written),
        changes: vec!["vaults.work.lock_after 15m → 5m".to_owned()],
    }));

    let view = page.view(None);
    assert_eq!(view.rows[row(&page, "Vault work", "Lock after")].value, "5m");
    assert_eq!(view.notice.0, Tone::Good);
    assert!(view.changes.is_empty(), "(saved): expected none left | received: {:?}", view.changes);
}

#[test]
fn a_save_refused_for_an_unapproved_source_says_how_to_approve_it() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "5m");
    page.save().unwrap();

    let mut error = ControlError::new(ErrorCode::NotAllowed, "(vault work): ...");
    error.reason = Some(SOURCES_UNAPPROVED_REASON.to_owned());
    page.saved(Err(DaemonError::Refused(error)));

    let view = page.view(None);
    assert_eq!(view.notice.0, Tone::Caution, "(unapproved source): received {:?}", view.notice);
    assert!(
        view.notice.1.contains("chaveiro reload") && view.notice.1.contains("Unlock"),
        "(unapproved source): expected how to approve it | received: {}",
        view.notice.1
    );
    assert!(view.can_save, "(refused): expected the change kept to save again");
}

#[test]
fn a_denied_save_keeps_the_draft_and_says_so() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "1h");
    page.save().unwrap();

    page.saved(Err(DaemonError::Refused(ControlError::new(ErrorCode::NotApproved, "denied"))));

    let view = page.view(None);
    assert_eq!(
        view.notice,
        (Tone::Caution, "Not saved: the agent's dialog was not approved.".to_owned())
    );
    assert!(view.can_save, "(after a denial): expected the change still there to save again");
}

#[test]
fn an_agent_older_than_the_page_says_so() {
    let mut page = SettingsPage::default();
    page.fetching();
    let unknown = ControlError::new(ErrorCode::UnknownRequest, "settings");
    page.fetched(Err(DaemonError::Refused(unknown)));

    let view = page.view(None);
    assert_eq!(view.screen, SettingsScreen::Problem);
    assert!(view.problem.contains("older"), "received: {}", view.problem);
    assert!(!page.needs_fetch(), "(old agent): expected no read again until a reload");
}

#[test]
fn a_reload_reads_the_settings_again_and_keeps_the_draft() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "5m");
    page.mark_stale();
    assert!(page.needs_fetch());
    let mut by_hand = settings();
    by_hand.vaults[1].cli_gate = "master".to_owned();

    page.fetching();
    page.fetched(Ok(Response::Settings(Box::new(by_hand))));

    let view = page.view(None);
    let home_gate = &view.rows[row(&page, "Vault home", "Fields read from the command line")];
    assert_eq!(home_gate.chosen, 2, "(hand edit): expected the file's new gate");
    assert_eq!(view.changes, [("Lock after: 15m → 5m".to_owned(), false)]);
}

#[test]
fn a_reload_heard_while_a_read_is_on_its_way_reads_again() {
    let mut page = loaded_page();
    page.mark_stale();
    page.fetching();
    // The agent loaded another file after it answered the read below.
    page.mark_stale();
    page.fetched(Ok(Response::Settings(Box::new(settings()))));

    assert!(
        page.needs_fetch(),
        "(reload during the read): expected another read, the answer may predate the reload"
    );
}

#[test]
fn a_reload_heard_while_a_save_is_on_its_way_reads_again() {
    let mut page = loaded_page();
    text(&mut page, "Vault work", "Lock after", "5m");
    let Some(_) = page.save() else { panic!("(save): expected edits to send") };
    page.mark_stale();
    page.saved(Ok(Response::SettingsSet { settings: Box::new(settings()), changes: Vec::new() }));

    assert!(page.needs_fetch(), "(reload during the save): expected another read");
}

#[test]
fn the_security_rows_come_from_the_status() {
    let page = loaded_page();
    let status: DaemonStatus = serde_json::from_value(serde_json::json!({
        "version": "0.1.0", "pid": 1, "started": "2026-12-14T10:00:00Z", "uptime_seconds": 5,
        "config_file": "c", "agent_endpoint": "a", "identity_agent": "a", "prompter": "p",
        "prompter_available": true, "keys": 0, "unlocked_keys": 0,
        "hardening": ["not_dumpable", "memory_locked"], "sealing": "CryptProtectMemory",
        "problems": [{ "subject": "hardening", "message": "swap is not encrypted" }]
    }))
    .unwrap();

    let view = page.view(Some(&status));
    let facts: Vec<(&str, &str, bool)> = view
        .rows
        .iter()
        .skip_while(|row| row.label != "Security")
        .skip(1)
        .map(|row| (row.label.as_str(), row.value.as_str(), row.caution))
        .collect();
    assert_eq!(
        facts,
        [
            ("Process protections", "not_dumpable, memory_locked", false),
            ("Sealing of unlocked secrets", "CryptProtectMemory", false),
            ("hardening", "swap is not encrypted", true),
            ("Configuration file", "/home/ana/.config/chaveiro/config.toml", false),
        ]
    );
}

/// What the daemon reports, with `update_available` as given.
fn status_with_update(update_available: Option<&str>) -> DaemonStatus {
    let mut status: DaemonStatus = serde_json::from_value(serde_json::json!({
        "version": "0.1.0", "pid": 1, "started": "2026-12-14T10:00:00Z", "uptime_seconds": 5,
        "config_file": "c", "agent_endpoint": "a", "identity_agent": "a", "prompter": "p",
        "prompter_available": true, "keys": 0, "unlocked_keys": 0, "problems": []
    }))
    .unwrap();
    status.update_available = update_available.map(str::to_owned);
    status
}

#[test]
fn a_waiting_update_gets_its_own_group_with_the_version_and_the_commands_in_order() {
    let page = loaded_page();
    let view = page.view(Some(&status_with_update(Some("0.2.0"))));
    let group: Vec<(&str, &str)> = view
        .rows
        .iter()
        .skip_while(|row| row.label != "Updates")
        .skip(1)
        .take_while(|row| row.kind != SettingRowKind::Heading)
        .map(|row| (row.label.as_str(), row.value.as_str()))
        .collect();
    assert_eq!(
        group,
        [
            ("Update available", "0.2.0"),
            ("How to install it", "chaveiro update check"),
            ("Look for updates", ""),
            ("Release channel", ""),
            ("Install updates", ""),
        ],
        "(Updates group): expected the version, the command, then the settings"
    );
    assert!(
        view.rows.iter().all(|row| !row.caution && !row.changed),
        "(Updates group): expected no caution and no edit: an update is neither a problem nor a \
         setting"
    );
    assert!(!view.can_save, "(Updates group): expected nothing to save");
}

#[test]
fn an_agent_without_update_settings_has_an_updates_group_only_while_one_waits() {
    let mut page = SettingsPage::default();
    page.fetching();
    page.fetched(Ok(Response::Settings(Box::new(ConfigSettings { update: None, ..settings() }))));
    let has_group = |status: Option<&DaemonStatus>| {
        page.view(status).rows.iter().any(|row| row.label == "Updates")
    };
    assert!(!has_group(None), "(older agent, nothing waiting): expected no Updates group");
    assert!(
        has_group(Some(&status_with_update(Some("0.2.0")))),
        "(older agent, 0.2.0 waiting): expected the Updates group"
    );
}

/// The page over a build on `default_channel` whose file writes `channel`.
fn page_on_channel(default_channel: &str, channel: Option<&str>) -> SettingsPage {
    let mut read = settings();
    read.update = Some(SettingsUpdate {
        check: true,
        channel: channel.map(str::to_owned),
        default_channel: default_channel.to_owned(),
        install: "ask".to_owned(),
    });
    let mut page = SettingsPage::default();
    page.fetching();
    page.fetched(Ok(Response::Settings(Box::new(read))));
    page
}

#[test]
fn a_chosen_channel_is_sent_even_when_it_is_today_s_default() {
    for (default_channel, written, chosen, sent, loosens) in [
        // A pre-release: keeping beta is written, stable is written, neither removed.
        ("beta", None, 2, Some(Some("beta")), false),
        ("beta", None, 1, Some(Some("stable")), false),
        ("stable", None, 1, Some(Some("stable")), false),
        ("stable", None, 2, Some(Some("beta")), true),
        // Back to this version's: the key leaves the file, and on a pre-release that loosens.
        ("beta", Some("stable"), 0, Some(None), true),
        ("stable", Some("beta"), 0, Some(None), false),
    ] {
        let case = format!("(default {default_channel}, written {written:?}, choice {chosen})");
        let mut page = page_on_channel(default_channel, written);
        let index = row(&page, "Updates", "Release channel");
        page.edit(index, SettingsInput::Choose(chosen));
        assert_eq!(page.view(None).rows[index].loosens, loosens, "{case}: asks first");
        let edits = page.save();
        let value = edits.as_ref().map(|edits| {
            assert_eq!(edits[0].setting, "update.channel", "{case}");
            edits[0].value.clone()
        });
        let expected = sent.map(|value| value.map(|name| SettingValue::Text(name.to_owned())));
        assert_eq!(value, expected, "{case}: sent");
    }
}

#[test]
fn turning_the_check_on_and_installing_on_its_own_are_asked_first() {
    let mut page = loaded_page();
    let install = row(&page, "Updates", "Install updates");
    page.edit(install, SettingsInput::Choose(1));
    let check = row(&page, "Updates", "Look for updates");
    page.edit(check, SettingsInput::Flag(false));
    let view = page.view(None);
    assert!(view.rows[install].loosens, "(install = when-locked): expected it asked first");
    assert!(
        view.rows[check].changed && !view.rows[check].loosens,
        "(check off): expected a change that asks nothing"
    );
}

#[test]
fn auto_type_has_a_switch_that_says_why_this_system_has_none() {
    let auto_type_rows = |page: &SettingsPage| -> Vec<(SettingRowKind, String, bool)> {
        let rows = page.view(None).rows;
        let at = rows.iter().position(|row| row.label == "Type into programs");
        rows.iter()
            .skip(at.unwrap_or(rows.len()))
            .take_while(|row| ["Type into programs", "Auto-type"].contains(&row.label.as_str()))
            .map(|row| (row.kind, row.value.clone(), row.caution))
            .collect()
    };
    let mut page = loaded_page();
    assert_eq!(auto_type_rows(&page), [(SettingRowKind::Toggle, String::new(), false)]);

    page.set_auto_type_problem(Some("There is no display to type on"));
    assert_eq!(
        auto_type_rows(&page)[1..],
        [(SettingRowKind::Fact, "There is no display to type on".to_owned(), true)],
        "(a system without typing): expected why, as a caution"
    );

    // An agent older than the setting would refuse a change of it: no row.
    let mut older = settings();
    older.window.auto_type = None;
    let mut page = SettingsPage::default();
    page.fetched(Ok(Response::Settings(Box::new(older))));
    assert_eq!(auto_type_rows(&page), [], "(older agent): expected no row");
}

#[test]
fn why_there_is_no_shortcut_stands_right_under_its_field() {
    let mut page = loaded_page();
    page.set_shortcut_problem(Some("Another program holds Ctrl+Alt+K".to_owned()));
    page.set_auto_type_problem(Some("There is no display to type on"));

    let rows = page.view(None).rows;
    let field = rows.iter().position(|row| row.label == "Global shortcut").expect("the field");
    let labels: Vec<&str> = rows[field..].iter().take(4).map(|row| row.label.as_str()).collect();
    assert_eq!(
        labels,
        ["Global shortcut", "The shortcut", "Type into programs", "Auto-type"],
        "(shortcut and auto-type refused): expected each reason under its own setting"
    );
}
