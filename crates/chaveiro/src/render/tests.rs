// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::Language;
use chaveiro_proto::{
    AuditChainBreak, AuditRecord, BrowserProfile, DaemonStatus, KeepassSettings, Problem,
    ProblemKind, SignSessionStatus, SshKeyState, TransferCounts, VaultExportReport, VaultFolder,
    VaultFolderWritten, VaultHistory, VaultHistoryWritten, VaultImportReport, VaultItem,
    VaultMoved, VaultQuickUnlock, VaultSourceApproved, VaultSshKeyCreated, VaultState, VaultStatus,
    VaultWritten,
};

use super::*;
use crate::render::test_support::{
    UnknownOffsets, assert_translated_around, key, records, rendered_in, sample_keepass_settings,
};
use crate::test_support::{sample_status, sample_vault};

/// What each renderer says of an answer whose every name is `name`.
fn rendered_with_the_name(name: &str) -> Vec<(&'static str, String)> {
    use serde_json::json;
    fn answer<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
        serde_json::from_value(value).unwrap()
    }
    let item: VaultItem = answer(json!({
        "id": name, "name": name, "type": "login", "subtitle": name, "favorite": false,
    }));
    let folder: VaultFolder = answer(json!({"id": "1", "path": name, "items": 1}));
    let written: VaultWritten =
        answer(json!({"item": name, "item_id": name, "sync_problem": name}));
    let folder_written: VaultFolderWritten =
        answer(json!({"folder": name, "now_at": name, "items": 1}));
    let history: VaultHistory = answer(json!({
        "id": "1", "item": name,
        "versions": [{"number": 1, "differs": [{"field": "custom", "name": name}]}],
    }));
    let no_history = VaultHistory { versions: Vec::new(), ..history.clone() };
    let history_written: VaultHistoryWritten =
        answer(json!({"item": name, "number": 1, "removed": 1, "versions": 1}));
    let moved: VaultMoved = answer(json!({
        "item": name, "from": name, "from_id": name, "to": name, "to_id": name,
    }));
    let import = VaultImportReport {
        counts: TransferCounts { logins: 1, duplicates: 1, ..TransferCounts::default() },
        ..answer(json!({
            "vault": name, "folders": [name], "duplicates": [name],
            "left_out": [{"what": "passkeys", "count": 1, "names": [name]}],
        }))
    };
    let imported = VaultImportReport { imported: true, ..import.clone() };
    let export = VaultExportReport {
        vault: name.into(),
        file: name.into(),
        counts: import.counts,
        left_out: import.left_out.clone(),
    };
    let created: VaultSshKeyCreated = answer(json!({
        "item": name, "item_id": name, "public_key": format!("ssh-ed25519 AAAA {name}"),
        "fingerprint": "SHA256:abc", "algorithm": "ssh-ed25519", "served": false,
        "not_served": name,
    }));
    let profile = BrowserProfile { name: name.into(), fingerprint: "a".into(), paired_at: 0 };
    let settings = KeepassSettings {
        name: name.into(),
        description: name.into(),
        recycle_bin_group: Some(name.into()),
        ..sample_keepass_settings()
    };
    let record: AuditRecord = answer(json!({
        "time": "2026-12-07T09:12:00.000Z", "action": "sign", "outcome": "allowed",
        "subject": name, "purpose": name, "program": name, "host": name, "origin": name,
        "process": {"pid": 7, "name": name},
    }));
    let vault = VaultStatus {
        server: name.into(),
        account: Some(name.into()),
        reason: Some(name.into()),
        sync_problem: Some(name.into()),
        ..sample_vault(VaultState::Unlocked)
    };
    let status_with_names = DaemonStatus {
        vault: Some(vault.clone()),
        problems: vec![answer(json!({"subject": name, "message": "m"}))],
        sign_sessions: vec![SignSessionStatus {
            key: name.into(),
            origin: name.into(),
            namespace: name.into(),
            program: name.into(),
            pid: 7,
            remaining_seconds: 60,
        }],
        ..sample_status()
    };
    let sources: VaultSourceApproved = answer(json!({
        "approved": [{"vault": name, "source": name}], "recorded": true,
    }));
    let served = key(name, "ssh-ed25519", SshKeyState::Locked, &[name]);
    let quick_unlock: VaultQuickUnlock = answer(json!({
        "enabled": true, "unusable": name, "unavailable": name, "max_age_seconds": 60,
        "warning": [],
    }));
    let chain_break: AuditChainBreak = answer(json!({
        "file": "audit.jsonl", "problem": "mismatch", "expected": "a", "found": name,
    }));
    let style = Style::PLAIN;
    let mut rendered = vec![
        ("vault quick-unlock status", quick_unlock_status(style, &quick_unlock)),
        ("log, chain broken", audit_chain_report(style, &[chain_break])),
        ("status", status(style, &status_with_names)),
        ("vault status", vault_status(style, &vault)),
        ("vault unlock", vault_unlocked(&vault, true)),
        ("vault login", vault_logged_in(&vault, true, None)),
        ("vault approve", vault_sources_approved(&sources)),
        ("vault list", vault_items(style, std::slice::from_ref(&item), None)),
        ("vault folder list", vault_folders(style, &[folder], false)),
        ("vault history", vault_history(style, &history, &UnknownOffsets)),
        ("vault history, none", vault_history(style, &no_history, &UnknownOffsets)),
        ("vault move", vault_moved(&moved)),
        ("vault import --dry-run", vault_import(&import, None)),
        ("vault import", vault_import(&imported, None)),
        ("vault export", vault_exported(&export, false)),
        ("ssh new", ssh_key_created(&created, None)),
        ("ssh keys", keys_table(style, std::slice::from_ref(&served))),
        ("ssh keys --public", public_keys(&[served])),
        ("ssh unlock", ssh_unlocked(name, false, None)),
        (
            "browser list",
            browser_profiles(style, std::slice::from_ref(&profile), true, &UnknownOffsets),
        ),
        ("browser revoke", browser_revoked(&profile)),
        ("vault keepass settings", keepass_settings(&settings)),
        ("log", audit_table(style, &[record], &UnknownOffsets)),
        ("status, refused from WSL", wsl_refusals_section(&[name.to_owned()])),
    ];
    for change in [Written::Created("login"), Written::Edited, Written::Trashed] {
        rendered.push(("a vault write", vault_written(change, &written, true, None)));
    }
    for change in [FolderChange::Created, FolderChange::Moved, FolderChange::Removed] {
        rendered.push(("a folder write", vault_folder_written(change, &folder_written, None)));
    }
    for change in [HistoryChange::Restored, HistoryChange::Removed] {
        rendered.push(("a history write", vault_history_written(change, &history_written, None)));
    }
    rendered
}

/// Whoever shares an item names it: with an escape sequence, a line break or a direction
/// mark in the name, the line around it read as something else.
#[test]
fn a_name_cannot_steer_the_terminal_in_any_answer() {
    let hostile = "\u{1b}[2K\rMail\u{202e}\n\u{9b}1A";
    for ((what, hostile), (_, plain)) in
        rendered_with_the_name(hostile).into_iter().zip(rendered_with_the_name("[2KMail1A"))
    {
        assert!(plain.contains("[2KMail"), "({what}): expected the name | received: {plain}");
        assert_eq!(hostile, plain, "({what}): expected the name without what steers");
    }
}

#[test]
fn durations_use_at_most_two_units() {
    let cases = [
        (0, "0s"),
        (45, "45s"),
        (60, "1m"),
        (725, "12m"),
        (3600, "1h"),
        (11_520, "3h 12m"),
        (86_400, "1d"),
        (187_200, "2d 4h"),
        (86_400 + 59 * 60, "1d"),
    ];
    for (seconds, expected) in cases {
        assert_eq!(human_duration(seconds), expected, "seconds {seconds}");
    }
}

#[test]
fn lock_and_reload_say_what_changed() {
    assert_eq!(locked(Some("work"), 1), "Locked work.\n");
    assert_eq!(locked(Some("work"), 0), "work was already locked.\n");
    assert_eq!(locked(None, 0), "No key was unlocked.\n");
    assert_eq!(locked(None, 1), "Locked 1 key.\n");
    assert_eq!(locked(None, 3), "Locked 3 keys.\n");

    assert_eq!(reloaded(Style::PLAIN, 2, &[]), "Configuration reloaded: 2 keys served.\n");
    assert_eq!(reloaded(Style::PLAIN, 1, &[]), "Configuration reloaded: 1 key served.\n");
    let problem = Problem {
        explanation: None,
        kind: Some(ProblemKind::Key),
        subject: "old".into(),
        message: "not found".into(),
    };
    assert_eq!(
        reloaded(Style::PLAIN, 0, &[problem]),
        "Configuration reloaded: no keys served.\n\nproblems\n  old  not found\n"
    );
}

#[test]
fn a_short_item_id_is_cut_to_its_length_and_a_shorter_one_is_kept() {
    let long = "x".repeat(SHORT_ITEM_ID_LENGTH + 1);
    assert_eq!(short_item_id(&long), "x".repeat(SHORT_ITEM_ID_LENGTH));
    assert_eq!(short_item_id("ab"), "ab");
}

#[test]
fn a_header_row_dims_every_title_and_keeps_their_order() {
    let row = header_row(&["NAME", "ID"]);
    let titles: Vec<&str> = row.iter().map(|(title, _)| title.as_str()).collect();
    assert_eq!(titles, ["NAME", "ID"]);
    assert!(
        row.iter().all(|(_, tone)| matches!(tone, Some(Tone::Dim))),
        "(header row {titles:?}): expected every title dimmed"
    );
}

#[test]
fn a_hint_names_the_chosen_vault_after_its_arguments() {
    assert_eq!(in_vault("chaveiro vault sync", None), "chaveiro vault sync");
    assert_eq!(in_vault("chaveiro vault sync", Some("a b")), "chaveiro vault sync --vault \"a b\"");
    let item_id = "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60";
    let login = |problem: Option<&str>| {
        let answer = VaultWritten {
            item: "Mail".into(),
            item_id: item_id.into(),
            sync_problem: problem.map(str::to_owned),
            deleted_for_good: false,
        };
        vault_written(Written::Created("login"), &answer, true, Some("work"))
    };
    let removed = VaultFolderWritten {
        folder: "Old Servers".into(),
        now_at: None,
        items: 1,
        deleted_for_good: false,
        items_kept: false,
        sync_problem: None,
    };
    for (text, command) in [
        (login(None), "get 3f1c2a9e --vault work"),
        (login(Some("offline")), "get 3f1c2a9e --vault work"),
        (login(Some("offline")), "sync --vault work"),
        (
            vault_folder_written(FolderChange::Removed, &removed, Some("work")),
            "folder restore \"Old Servers\" --vault work",
        ),
    ] {
        let expected = format!("`chaveiro vault {command}`");
        assert!(text.contains(&expected), "expected {expected} | received: {text}");
    }
}

#[test]
fn a_sync_problem_is_appended_only_when_there_is_one() {
    let mut text = "Saved.\n".to_owned();
    push_sync_problem(&mut text, None, None);
    assert_eq!(text, "Saved.\n", "(no sync problem): expected the text as it was");
    push_sync_problem(&mut text, Some("offline"), None);
    assert_eq!(
        text,
        "Saved.\nThe server has it, but this device does not show it yet: offline. \
         `chaveiro vault sync` brings it.\n"
    );
}

#[test]
fn a_word_of_a_command_is_quoted_when_a_shell_would_split_or_expand_it() {
    for (text, word) in [
        ("Work/Servers", "Work/Servers"),
        ("Old Servers", "\"Old Servers\""),
        ("a$b", "\"a\\$b\""),
        ("say \"hi\"", "\"say \\\"hi\\\"\""),
        ("", "\"\""),
    ] {
        assert_eq!(command_word(text), word, "(command_word {text:?})");
    }
}

#[test]
fn durations_in_portuguese_spell_minutes_the_brazilian_way() {
    let cases = [(45, "45s"), (60, "1min"), (11_520, "3h 12min"), (3600, "1h"), (187_200, "2d 4h")];
    for (seconds, expected) in cases {
        assert_eq!(
            rendered_in(Language::BrazilianPortuguese, || human_duration(seconds)),
            expected,
            "seconds {seconds}"
        );
    }
}

#[test]
fn rows_stay_aligned_when_a_label_is_wider_than_the_default() {
    let mut out = String::new();
    write_rows(
        &mut out,
        Style::PLAIN,
        &[("estado", "bloqueado".to_owned()), ("sincronização", "agora".to_owned())],
    );
    assert_eq!(out, "  estado         bloqueado\n  sincronização  agora\n");
}

#[test]
fn plural_messages_follow_the_count_in_each_language() {
    let portuguese = |work: &dyn Fn() -> String| rendered_in(Language::BrazilianPortuguese, work);
    assert_eq!(portuguese(&|| locked(None, 0)), "Nenhuma chave estava desbloqueada.\n");
    assert_eq!(portuguese(&|| locked(None, 1)), "1 chave bloqueada.\n");
    assert_eq!(portuguese(&|| locked(None, 3)), "3 chaves bloqueadas.\n");
    assert_eq!(portuguese(&|| locked(Some("work"), 1)), "Chave bloqueada: work.\n");
    assert_eq!(portuguese(&|| locked(Some("work"), 0)), "work já estava bloqueada.\n");
    assert_eq!(
        portuguese(&|| reloaded(Style::PLAIN, 1, &[])),
        "Configuração recarregada: 1 chave servida.\n"
    );
    assert_eq!(
        portuguese(&|| reloaded(Style::PLAIN, 2, &[])),
        "Configuração recarregada: 2 chaves servidas.\n"
    );
    assert_eq!(
        portuguese(&|| reloaded(Style::PLAIN, 0, &[])),
        "Configuração recarregada: nenhuma chave servida.\n"
    );
    assert_eq!(
        portuguese(&|| ssh_unlocked("work", true, Some(5400))),
        "work já estava desbloqueada, por mais 1h 30min.\n"
    );
    assert_eq!(
        portuguese(&|| ssh_unlocked("work", false, None)),
        "work desbloqueada até ser bloqueada.\n"
    );
}

#[test]
fn the_tables_in_each_language_keep_their_columns() {
    let keys = [
        key(
            "work",
            "ED25519",
            SshKeyState::Unlocked { remaining_seconds: Some(28_320) },
            &["local"],
        ),
        key("deploy-prod", "RSA 3072", SshKeyState::Locked, &["local"]),
    ];
    assert_translated_around("keys table", &["work", "deploy-prod", "ED25519", "7h 52"], || {
        keys_table(Style::PLAIN, &keys)
    });
    let table = rendered_in(Language::BrazilianPortuguese, || keys_table(Style::PLAIN, &keys));
    assert_eq!(
        table,
        "NOME         TIPO      ESTADO                 CONTROLE  MANTER  ORIGENS\n\
         work         ED25519   desbloqueada 7h 52min  confirm   8h      local\n\
         deploy-prod  RSA 3072  bloqueada              confirm   8h      local\n"
    );
}

#[test]
fn json_output_is_the_same_in_each_language() {
    let with_vault =
        DaemonStatus { vault: Some(sample_vault(VaultState::Unlocked)), ..sample_status() };
    let rendered = |language| {
        rendered_in(language, || {
            let status = serde_json::to_string_pretty(&with_vault).unwrap_or_default();
            let log = audit_json_lines(&records());
            format!("{status}\n{log}")
        })
    };
    let english = rendered(Language::English);
    assert!(english.contains("\"version\": \"0.1.0\""), "received:\n{english}");
    for language in Language::ALL {
        assert_eq!(
            rendered(language),
            english,
            "(json, {tag}): expected the English bytes | received different",
            tag = language.tag()
        );
    }
}
