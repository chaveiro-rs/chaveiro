// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::request::Request;
use crate::response::Response;
use crate::test_support::{request_line, sample_quick_unlock, sample_status, sample_vault};
use crate::wire::write_response;

#[test]
fn a_settings_edit_writes_each_value_as_the_file_does() {
    let request = Request::SettingsSet {
        settings: vec![
            SettingEdit {
                setting: "vault.relock_on".into(),
                value: Some(SettingValue::List(vec!["suspend".into()])),
            },
            SettingEdit { setting: "window.tray".into(), value: Some(SettingValue::Flag(true)) },
            SettingEdit {
                setting: "vault.lock_after".into(),
                value: Some(SettingValue::Text("never".into())),
            },
            SettingEdit { setting: "agent.language".into(), value: None },
        ],
    };
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "request": "settings-set",
            "settings": [
                { "setting": "vault.relock_on", "value": ["suspend"] },
                { "setting": "window.tray", "value": true },
                { "setting": "vault.lock_after", "value": "never" },
                { "setting": "agent.language" }
            ]
        }),
        "(settings-set): expected each value in the file's own form"
    );
    assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
}

#[test]
fn the_login_method_is_optional_and_a_newer_one_reads_as_other() {
    let mut status = serde_json::json!({
        "server": "https://vault.example.com", "state": "locked", "ssh_keys": 0,
    });
    let older: VaultStatus = serde_json::from_value(status.clone()).unwrap();
    assert_eq!(older.login_method, None, "(older daemon): expected no method");
    status["login_method"] = "api-key".into();
    let by_key: VaultStatus = serde_json::from_value(status.clone()).unwrap();
    assert_eq!(by_key.login_method, Some(VaultLoginMethod::ApiKey));
    status["login_method"] = "passkey".into();
    let newer: VaultStatus = serde_json::from_value(status).unwrap();
    assert_eq!(newer.login_method, Some(VaultLoginMethod::Other));
}

#[test]
fn a_vault_status_says_a_trash_deletes_for_good_only_when_it_does() {
    let no_bin =
        VaultStatus { kind: VaultKind::Keepass, trash_deletes_for_good: true, ..sample_vault() };
    let line = serde_json::to_string(&no_bin).unwrap();
    assert!(
        line.ends_with("\"ssh_keys\":2,\"trash_deletes_for_good\":true}"),
        "(trash_deletes_for_good on the wire): expected it last, as true | received: {line}"
    );
    assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), no_bin);
    assert!(
        !serde_json::to_string(&sample_vault()).unwrap().contains("trash_deletes_for_good"),
        "(vault with a trash): expected the field left out"
    );

    // A daemon older than the field says nothing, and its trash moves to the trash.
    let old = "{\"server\":\"~/work.kdbx\",\"kind\":\"keepass\",\"state\":\"unlocked\",\
               \"ssh_keys\":2}";
    assert!(
        !serde_json::from_str::<VaultStatus>(old).unwrap().trash_deletes_for_good,
        "(status of an older daemon): expected a move to the trash"
    );
}

#[test]
fn a_vault_status_carries_warnings_only_when_there_are_some() {
    let warned = VaultStatus {
        warnings: vec![
            VaultWarning::KdfBelowRecommended { iterations: 5000 },
            VaultWarning::KdfChanged,
        ],
        ..sample_vault()
    };
    let line = serde_json::to_string(&warned).unwrap();
    assert!(
        line.ends_with(
            "\"ssh_keys\":2,\"warnings\":[{\"warning\":\"kdf-below-recommended\",\
             \"iterations\":5000},{\"warning\":\"kdf-changed\"}]}"
        ),
        "received: {line}"
    );
    assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), warned);
    assert!(!serde_json::to_string(&sample_vault()).unwrap().contains("warnings"));

    // An older daemon says none; a newer one may say one this client does not know.
    let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
    assert_eq!(serde_json::from_str::<VaultStatus>(old).unwrap().warnings, []);
    let newer = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2,\
                 \"warnings\":[{\"warning\":\"something-new\",\"detail\":1}]}";
    assert_eq!(serde_json::from_str::<VaultStatus>(newer).unwrap().warnings, [VaultWarning::Other]);
}

#[test]
fn a_vault_status_carries_a_keyring_problem_only_when_there_is_one() {
    let blamed = VaultStatus {
        login_required: true,
        keyring_problem: Some("(secret service collection \"Login\"): expected it unlocked".into()),
        ..sample_vault()
    };
    let line = serde_json::to_string(&blamed).unwrap();
    assert!(
        line.ends_with(
            "\"ssh_keys\":2,\"keyring_problem\":\"(secret service collection \\\"Login\\\"): \
             expected it unlocked\"}"
        ),
        "(keyring problem on the wire): expected it last, as a string | received: {line}"
    );
    assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), blamed);
    assert!(!serde_json::to_string(&sample_vault()).unwrap().contains("keyring_problem"));

    // A daemon older than the field says nothing, and the client keeps its old words.
    let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\
               \"login_required\":true,\"ssh_keys\":2}";
    assert_eq!(serde_json::from_str::<VaultStatus>(old).unwrap().keyring_problem, None);
}

#[test]
fn a_vault_status_says_what_kind_of_source_it_is_and_what_it_can_do() {
    let file = VaultStatus {
        server: "~/work.kdbx".into(),
        kind: VaultKind::Keepass,
        supports: VaultSupport { login: false, sync: false, write: false, quick_unlock: true },
        account: None,
        ..sample_vault()
    };
    let line = serde_json::to_string(&file).unwrap();
    assert_eq!(
        line,
        "{\"server\":\"~/work.kdbx\",\"kind\":\"keepass\",\"supports\":{\"login\":false,\
         \"sync\":false,\"write\":false,\"quick_unlock\":true},\"state\":\"locked\",\
         \"login_required\":false,\"ssh_keys\":2}"
    );
    assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), file);

    // A daemon older than the fields has one kind of vault, which does everything.
    let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
    let old: VaultStatus = serde_json::from_str(old).unwrap();
    assert_eq!(old.kind, VaultKind::Bitwarden);
    assert_eq!(
        old.supports,
        VaultSupport { login: true, sync: true, write: true, quick_unlock: true }
    );

    // A newer daemon may have a kind and a capability this client does not know, and
    // may leave one out: what it leaves out, it has.
    let newer = "{\"server\":\"x\",\"kind\":\"something-new\",\"supports\":{\"sync\":false,\
                 \"share\":true},\"state\":\"locked\",\"ssh_keys\":0}";
    let newer: VaultStatus = serde_json::from_str(newer).unwrap();
    assert_eq!(newer.kind, VaultKind::Other);
    assert_eq!(
        newer.supports,
        VaultSupport { login: true, sync: false, write: true, quick_unlock: true }
    );
}

#[test]
fn a_vault_kind_finishes_the_sentence_the_vault_is() {
    assert_eq!(VaultKind::Bitwarden.to_string(), "an account on a Bitwarden server");
    assert_eq!(VaultKind::Keepass.to_string(), "a KeePass database file");
    assert_eq!(VaultKind::Other.to_string(), "of a kind this version of chaveiro does not know");
}

#[test]
fn the_warnings_of_a_database_file_name_its_settings() {
    let weak = VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() };
    assert_eq!(
        serde_json::to_string(&weak).unwrap(),
        "{\"warning\":\"kdf-weak\",\"settings\":\"AES-KDF with 60000 rounds\"}"
    );
    assert_eq!(
        weak.to_string(),
        "the database's key is derived with AES-KDF with 60000 rounds, weaker than \
         recommended; raise it in the database's security settings with your KeePass client"
    );
    let weakened = VaultWarning::KdfWeakened {
        before: "Argon2d with 20 iterations, 64 MiB and parallelism 2".into(),
        now: "AES-KDF with 60000 rounds".into(),
    };
    let line = serde_json::to_string(&weakened).unwrap();
    assert_eq!(serde_json::from_str::<VaultWarning>(&line).unwrap(), weakened);
    assert_eq!(
        weakened.to_string(),
        "the database's key derivation went from Argon2d with 20 iterations, 64 MiB and \
         parallelism 2 to AES-KDF with 60000 rounds, which is weaker; if you did not change \
         it, someone else wrote the file"
    );
}

#[test]
fn a_vault_warning_reads_as_plain_words() {
    assert_eq!(
        VaultWarning::KdfBelowRecommended { iterations: 5000 }.to_string(),
        "the master password is stretched with PBKDF2 at 5000 iterations, fewer than \
         recommended; raise them in the web vault's security settings"
    );
    assert_eq!(
        VaultWarning::KdfChanged.to_string(),
        "the server's key derivation settings changed, and this device now uses them"
    );
    assert_eq!(VaultWarning::Other.to_string(), "a warning this version of chaveiro does not know");
}

#[test]
fn a_vault_status_carries_the_settings_a_client_follows_only_when_it_has_them() {
    let configured = VaultStatus {
        configured_email: Some("ana@example.com".into()),
        cli_gate: Some("confirm".into()),
        clipboard_clear_seconds: Some(45),
        ..sample_vault()
    };
    let line = serde_json::to_string(&configured).unwrap();
    assert!(
        line.ends_with(
            "\"ssh_keys\":2,\"configured_email\":\"ana@example.com\",\
             \"cli_gate\":\"confirm\",\"clipboard_clear_seconds\":45}"
        ),
        "received: {line}"
    );
    assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), configured);

    // An older daemon says none of them.
    let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
    let read: VaultStatus = serde_json::from_str(old).unwrap();
    assert_eq!(
        (read.configured_email, read.cli_gate, read.clipboard_clear_seconds),
        (None, None, None)
    );
}

#[test]
fn the_refusal_of_what_a_source_cannot_do_has_one_wording_and_a_reason_for_programs() {
    let refusal = |operation: SourceOperation| {
        let refusal = operation.refusal("~/work.kdbx", VaultKind::Keepass);
        assert_eq!(refusal.code, ErrorCode::NotAllowed);
        assert_eq!(refusal.message, operation.refusal_message("~/work.kdbx", VaultKind::Keepass));
        (refusal.reason.unwrap(), refusal.message)
    };
    let kind = "received: a KeePass database file";
    let on_a_server = "(vault ~/work.kdbx): expected a vault with an account on a server";
    assert_eq!(
        refusal(SourceOperation::LogIn),
        ("unsupported-by-vault".to_owned(), format!("{on_a_server} to log in | {kind}"))
    );
    assert_eq!(
        refusal(SourceOperation::LogOut),
        ("unsupported-by-vault".to_owned(), format!("{on_a_server} to log out | {kind}"))
    );
    assert_eq!(
        refusal(SourceOperation::Sync),
        (
            "unsupported-by-vault".to_owned(),
            format!(
                "(vault ~/work.kdbx): expected a vault with a newer copy elsewhere to sync \
                 | {kind}"
            )
        )
    );
    assert_eq!(
        refusal(SourceOperation::Write),
        (
            "read-only-vault".to_owned(),
            format!(
                "(vault ~/work.kdbx): expected a vault chaveiro changes to write to it | \
                 {kind}"
            )
        )
    );
    assert_eq!(
        refusal(SourceOperation::TurnQuickUnlockOn),
        (
            "unsupported-by-vault".to_owned(),
            format!(
                "(vault ~/work.kdbx): expected a vault that seals its key under a system \
                 credential to turn quick unlock on | {kind}"
            )
        )
    );
    assert_eq!(
        refusal(SourceOperation::ChangeKey),
        (
            "unsupported-by-vault".to_owned(),
            format!(
                "(vault ~/work.kdbx): expected a KeePass database to change its master key \
                 | {kind}"
            )
        )
    );
}

#[test]
fn a_vault_status_says_how_fresh_the_copy_is_only_when_it_knows() {
    let fresh = VaultStatus {
        synced_seconds_ago: Some(90),
        sync_problem: Some("offline".into()),
        ..sample_vault()
    };
    let line = serde_json::to_string(&fresh).unwrap();
    assert!(
        line.ends_with("\"ssh_keys\":2,\"synced_seconds_ago\":90,\"sync_problem\":\"offline\"}"),
        "received: {line}"
    );
    assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), fresh);

    // An older daemon says neither.
    let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
    let read: VaultStatus = serde_json::from_str(old).unwrap();
    assert_eq!((read.synced_seconds_ago, read.sync_problem), (None, None));
}

#[test]
fn the_sealing_backend_is_read_back_and_an_old_daemon_says_nothing() {
    let line = serde_json::to_string(&sample_status()).unwrap();
    assert!(
        line.contains(r#""sealing":"CryptProtectMemory""#),
        "(status json): expected the sealing backend | received: {line}"
    );
    let without =
        serde_json::to_string(&DaemonStatus { sealing: None, ..sample_status() }).unwrap();
    assert!(
        !without.contains("sealing"),
        "(status json): expected no sealing field for None | received: {without}"
    );
    let read: DaemonStatus = serde_json::from_str(&without).unwrap();
    assert_eq!(read.sealing, None);
}

#[test]
fn wsl_listeners_are_read_back_and_an_old_daemon_sends_none() {
    let with = DaemonStatus {
        wsl_listeners: vec![
            WslListener {
                distribution: Some("Ubuntu".into()),
                version: Some("0.5.0".into()),
                compatibility: WslCompatibility::Compatible,
            },
            WslListener {
                distribution: None,
                version: None,
                compatibility: WslCompatibility::Unknown,
            },
        ],
        ..sample_status()
    };
    let line = serde_json::to_string(&with).unwrap();
    assert!(
        line.contains(
            r#""wsl_listeners":[{"distribution":"Ubuntu","version":"0.5.0","compatibility":"compatible"},{"compatibility":"unknown"}]"#
        ),
        "(status json): expected the listeners | received: {line}"
    );
    assert_eq!(serde_json::from_str::<DaemonStatus>(&line).unwrap(), with);
    let none = serde_json::to_string(&sample_status()).unwrap();
    assert!(!none.contains("wsl_listeners"), "(no listener): received: {none}");
    assert!(serde_json::from_str::<DaemonStatus>(&none).unwrap().wsl_listeners.is_empty());
}

#[test]
fn a_compatibility_from_a_newer_daemon_reads_as_other() {
    let read: WslListener =
        serde_json::from_str(r#"{"compatibility":"a-state-from-later"}"#).unwrap();
    assert_eq!(read.compatibility, WslCompatibility::Other);
}

#[test]
fn machine_notes_are_read_back_and_an_old_daemon_sends_none() {
    let line = serde_json::to_string(&sample_status()).unwrap();
    assert!(
        line.contains(
            r#""machine":[{"setting":"ptrace-restriction","state":"off","exposes":true,"detail":"ptrace_scope 0"}]"#
        ),
        "(status json): expected the machine notes | received: {line}"
    );
    let mut older = serde_json::to_value(sample_status()).unwrap();
    older.as_object_mut().unwrap().remove("machine");
    let read: DaemonStatus = serde_json::from_value(older).unwrap();
    assert!(read.machine.is_empty(), "(older daemon): expected no notes | received: {read:?}");
    let none = DaemonStatus { machine: Vec::new(), ..sample_status() };
    assert!(!serde_json::to_string(&none).unwrap().contains("machine"));
}

#[test]
fn the_configuration_standing_is_read_back_and_an_old_daemon_says_nothing() {
    let line = serde_json::to_string(&sample_status()).unwrap();
    assert!(
        line.contains(r#""configuration":{"verified":true,"detail":"verified against"#),
        "(status json): expected the configuration standing | received: {line}"
    );
    let without =
        serde_json::to_string(&DaemonStatus { configuration: None, ..sample_status() }).unwrap();
    assert!(
        !without.contains("configuration"),
        "(status json): expected no configuration field for None | received: {without}"
    );
    let read: DaemonStatus = serde_json::from_str(&without).unwrap();
    assert_eq!(read.configuration, None);
}

#[test]
fn a_problem_round_trips_with_its_kind_in_words() {
    let kinds = [
        (ProblemKind::Key, "key"),
        (ProblemKind::Vault, "vault"),
        (ProblemKind::Agent, "agent"),
        (ProblemKind::Certificate, "certificate"),
        (ProblemKind::Hardening, "hardening"),
        (ProblemKind::Helper, "helper"),
        (ProblemKind::Configuration, "configuration"),
    ];
    for (kind, word) in kinds {
        let problem = Problem {
            explanation: None,
            kind: Some(kind),
            subject: "s".into(),
            message: "m".into(),
        };
        let json = serde_json::to_string(&problem).unwrap();
        assert_eq!(
            json,
            format!(r#"{{"kind":"{word}","subject":"s","message":"m"}}"#),
            "(problem of kind {kind:?})"
        );
        assert_eq!(serde_json::from_str::<Problem>(&json).unwrap(), problem);
    }
    // Whatever name a key has, the kind is what tells it from a notice.
    let notice = Problem {
        explanation: None,
        kind: Some(ProblemKind::Hardening),
        subject: "hardening".into(),
        message: "m".into(),
    };
    let key = Problem { kind: Some(ProblemKind::Key), ..notice.clone() };
    assert_ne!(notice, key, "(subject \"hardening\"): expected the kind to tell them apart");
}

#[test]
fn a_problem_from_an_older_daemon_has_no_kind_and_none_is_written_back() {
    let older = r#"{"subject":"work","message":"gone"}"#;
    let read: Problem = serde_json::from_str(older).unwrap();
    assert_eq!(
        read,
        Problem { explanation: None, kind: None, subject: "work".into(), message: "gone".into() }
    );
    assert_eq!(serde_json::to_string(&read).unwrap(), older);
}

#[test]
fn a_kind_from_a_newer_daemon_reads_as_other_and_is_no_key() {
    let newer = r#"{"kind":"network","subject":"proxy","message":"m"}"#;
    let read: Problem = serde_json::from_str(newer).unwrap();
    assert_eq!(read.kind, Some(ProblemKind::Other), "received: {read:?}");
}

/// A problem as a reader from before [`Problem::kind`] declares it: two fields, and
/// the unknown ones ignored like every struct of this crate does.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct ProblemBeforeKind {
    subject: String,
    message: String,
}

#[test]
fn a_reader_from_before_the_kind_parses_a_status_that_carries_it() {
    let json = serde_json::to_string(&Response::Status(Box::new(sample_status()))).unwrap();
    assert!(json.contains(r#""kind":"key""#), "(new status): expected a kind in {json}");

    let mut status: serde_json::Value = serde_json::from_str(&json).unwrap();
    let problems = status["problems"].take();
    let read: Vec<ProblemBeforeKind> = serde_json::from_value(problems).unwrap();
    assert_eq!(read, [ProblemBeforeKind { subject: "old".into(), message: "no such file".into() }]);
    // The same line read as a whole by the daemon's own types: nothing else is touched.
    assert!(serde_json::from_str::<Response>(&json).is_ok());
}

#[test]
fn the_status_lists_every_request_and_capability_and_an_older_one_lists_none() {
    let listed = capabilities();
    for name in KNOWN_REQUESTS.iter().chain(&capability::ALL) {
        assert!(
            listed.iter().any(|held| held == name),
            "(capabilities): expected {name:?} | received: {listed:?}"
        );
    }
    let json = serde_json::to_string(&sample_status()).unwrap();
    assert!(
        json.ends_with(
            r#""vault-field-kind","vault-import-key-file","vault-field-order","vault-folder","vault-database-cards","vault-names","vault-new-key-folder"]}"#
        ) && json.contains(r#""capabilities":["status","#),
        "received: {json}"
    );
    // A status from a daemon older than the list: nothing is known, nothing is denied.
    let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
    older.as_object_mut().unwrap().remove("capabilities");
    let read: DaemonStatus = serde_json::from_value(older).unwrap();
    assert_eq!(read.capabilities, None);
    let none = DaemonStatus { capabilities: None, ..sample_status() };
    assert!(!serde_json::to_string(&none).unwrap().contains("capabilities"));
}

#[test]
fn whether_the_helpers_are_readable_is_left_out_when_not_measured() {
    let json = serde_json::to_string(&sample_status()).unwrap();
    assert!(
        json.contains(r#""helpers_readable":true"#),
        "(measured): expected the field | received: {json}"
    );
    let unmeasured = DaemonStatus { helpers_readable: None, ..sample_status() };
    assert!(
        !serde_json::to_string(&unmeasured).unwrap().contains("helpers_readable"),
        "(not measured): expected no field"
    );
    // A status from a daemon older than the field reads as not measured.
    let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
    older.as_object_mut().unwrap().remove("helpers_readable");
    let read: DaemonStatus = serde_json::from_value(older).unwrap();
    assert_eq!(read.helpers_readable, None);
}

#[test]
fn an_installed_update_is_left_out_unless_there_is_one() {
    let json = serde_json::to_string(&sample_status()).unwrap();
    assert!(
        !json.contains("update_installed"),
        "(no update): expected no field | received: {json}"
    );
    let installed = DaemonStatus { update_installed: true, ..sample_status() };
    let json = serde_json::to_string(&installed).unwrap();
    assert!(
        json.contains(r#""update_installed":true"#),
        "(update installed): expected the field | received: {json}"
    );
    let read: DaemonStatus = serde_json::from_str(&json).unwrap();
    assert!(read.update_installed, "(round trip): expected update_installed = true");
    // A status from a daemon older than the field reads as no update.
    let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
    older.as_object_mut().unwrap().remove("update_installed");
    let read: DaemonStatus = serde_json::from_value(older).unwrap();
    assert!(!read.update_installed, "(older daemon): expected update_installed = false");
}

#[test]
fn an_available_update_is_left_out_unless_there_is_one() {
    let json = serde_json::to_string(&sample_status()).unwrap();
    assert!(
        !json.contains("update_available"),
        "(no update): expected no field | received: {json}"
    );
    let found = DaemonStatus { update_available: Some("0.2.0".into()), ..sample_status() };
    let json = serde_json::to_string(&found).unwrap();
    assert!(
        json.contains(r#""update_available":"0.2.0""#),
        "(update found): expected the field | received: {json}"
    );
    let read: DaemonStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(read.update_available.as_deref(), Some("0.2.0"), "(round trip)");
    // A status from a daemon older than the field reads as no update.
    let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
    older.as_object_mut().unwrap().remove("update_available");
    let read: DaemonStatus = serde_json::from_value(older).unwrap();
    assert_eq!(read.update_available, None, "(older daemon)");
}

#[test]
fn the_approved_update_install_is_left_out_of_an_older_daemons_status() {
    let json = serde_json::to_string(&sample_status()).unwrap();
    assert!(!json.contains("update_install"), "(no setting): expected no field | {json}");
    let said = DaemonStatus { update_install: Some("when-locked".into()), ..sample_status() };
    let json = serde_json::to_string(&said).unwrap();
    assert!(
        json.contains(r#""update_install":"when-locked""#),
        "(setting given): expected the field | received: {json}"
    );
    let read: DaemonStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(read.update_install.as_deref(), Some("when-locked"), "(round trip)");
    let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
    older.as_object_mut().unwrap().remove("update_install");
    let read: DaemonStatus = serde_json::from_value(older).unwrap();
    assert_eq!(read.update_install, None, "(older daemon): expected none, not a default");
}

#[test]
fn the_login_password_of_quick_unlock_is_left_out_while_off_and_read_back() {
    let mut line = Vec::new();
    let on = VaultQuickUnlock {
        login_password: true,
        key_login_password: Some(false),
        ..sample_quick_unlock()
    };
    write_response(&mut line, &Response::VaultQuickUnlock(on.clone())).unwrap();
    let written = String::from_utf8(line).unwrap();
    assert!(
        written.contains("\"login_password\":true,\"key_login_password\":false,"),
        "(wire form): expected both fields | received: {written}"
    );
    assert_eq!(serde_json::from_str::<Response>(&written).unwrap(), Response::VaultQuickUnlock(on));
    // A daemon older than the setting sends neither field: off, no key variant.
    let older = "{\"response\":\"vault-quick-unlock\",\"enabled\":true,\
                 \"max_age_seconds\":60,\"warning\":[]}";
    let Response::VaultQuickUnlock(held) = serde_json::from_str::<Response>(older).unwrap() else {
        panic!("(older daemon's answer): expected a quick unlock answer");
    };
    assert!(!held.login_password && held.key_login_password.is_none(), "received: {held:?}");
}

#[test]
fn the_quick_unlock_answer_has_a_stable_wire_form() {
    let mut line = Vec::new();
    write_response(&mut line, &Response::VaultQuickUnlock(sample_quick_unlock())).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault-quick-unlock\",\"enabled\":true,\"expires_in_seconds\":3600,\
         \"max_age_seconds\":1209600,\"warning\":[\"Your Windows PIN also unlocks the \
         vault.\"]}\n"
    );
    assert_eq!(
        request_line(&Request::VaultQuickUnlockEnable),
        "{\"version\":1,\"request\":\"vault-quick-unlock-enable\"}\n"
    );
}

#[test]
fn a_vault_status_has_a_stable_wire_form() {
    let mut line = Vec::new();
    write_response(&mut line, &Response::Vault(sample_vault())).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault\",\"server\":\"https://vault.example.com\",\
         \"kind\":\"bitwarden\",\"supports\":{\"login\":true,\"sync\":true,\"write\":true,\
         \"quick_unlock\":true},\"state\":\"locked\",\"account\":\"ana@example.com\",\
         \"login_required\":false,\"ssh_keys\":2}\n"
    );
}

#[test]
fn a_status_from_a_daemon_without_a_vault_reads_as_none() {
    let mut status = serde_json::to_value(sample_status()).unwrap();
    status.as_object_mut().unwrap().remove("vault");
    let read: DaemonStatus = serde_json::from_value(status).unwrap();
    assert_eq!(read.vault, None);
}

#[test]
fn a_status_from_a_daemon_older_than_the_credential_store_reads_as_none() {
    let mut status = serde_json::to_value(sample_status()).unwrap();
    assert_eq!(status["credential_store"], "Secret Service, collection \"Login\"");
    status.as_object_mut().unwrap().remove("credential_store");
    let read: DaemonStatus = serde_json::from_value(status).unwrap();
    assert_eq!(read.credential_store, None);
    // And a status without one does not write the key.
    let without = DaemonStatus { credential_store: None, ..sample_status() };
    assert!(!serde_json::to_string(&without).unwrap().contains("credential_store"));
}

/// #208: the status lists every vault with its name beside the vault it always had,
/// and a status without the list, from an older daemon, still reads.
#[test]
fn the_status_lists_every_vault_and_one_without_the_list_still_reads() {
    let row = |name: &str| VaultRow {
        name: name.to_owned(),
        status: sample_vault(),
        lock_after: "15m".to_owned(),
        relock_on: vec!["screen-lock".to_owned(), "suspend".to_owned()],
        quick_unlock: Some(false),
    };
    let status = DaemonStatus { vaults: vec![row("default"), row("work")], ..sample_status() };
    let line = serde_json::to_string(&status).unwrap();
    for wanted in [
        r#""vault":{"server""#,
        r#""vaults":[{"name":"default","server""#,
        r#""lock_after":"15m","relock_on":["screen-lock","suspend"],"quick_unlock":false"#,
        r#"{"name":"work""#,
    ] {
        assert!(line.contains(wanted), "(status json): expected {wanted} | received: {line}");
    }
    assert_eq!(serde_json::from_str::<DaemonStatus>(&line).unwrap(), status);

    let older = serde_json::to_string(&sample_status()).unwrap();
    assert!(!older.contains("\"vaults\""), "(no rows): expected no vaults | received: {older}");
    assert_eq!(serde_json::from_str::<DaemonStatus>(&older).unwrap().vaults, Vec::new());
}
