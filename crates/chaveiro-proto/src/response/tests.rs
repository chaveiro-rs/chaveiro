// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Cursor;

use super::*;
use crate::items::{VaultHistoryField, VaultHistoryVersion};
use crate::keepass::ApprovedVaultSource;
use crate::request::Request;
use crate::status::VaultState;
use crate::test_support::{
    request_line, sample_field, sample_item, sample_keepass_settings, sample_key,
    sample_quick_unlock, sample_status, sample_vault,
};
use crate::wire::{read_response, write_event, write_response};
use crate::{AuditAction, AuditChainProblem, AuditEvent, AuditOutcome};

#[test]
fn a_single_sign_on_reason_names_the_command_to_run() {
    for (argument, command) in [
        (None, "chaveiro vault login --sso"),
        (Some("acme"), "chaveiro vault login --sso acme"),
        (Some("<identifier>"), "chaveiro vault login --sso <identifier>"),
    ] {
        let reason = sso_required_reason(argument);
        assert_eq!(sso_login_command(Some(&reason)).as_deref(), Some(command));
    }
    for reason in [None, Some("cancelled"), Some("sso-requirement")] {
        assert_eq!(sso_login_command(reason), None, "(reason): received: {reason:?}");
    }
}

#[test]
fn window_answers_have_a_stable_wire_form() {
    let line = |response: &Response| {
        let mut line = Vec::new();
        write_response(&mut line, response).unwrap();
        String::from_utf8(line).unwrap()
    };
    assert_eq!(request_line(&Request::OpenWindow), "{\"version\":1,\"request\":\"open-window\"}\n");
    assert_eq!(
        line(&Response::WindowOpened { already: false }),
        "{\"response\":\"window-opened\"}\n"
    );
    assert_eq!(
        line(&Response::WindowOpened { already: true }),
        "{\"response\":\"window-opened\",\"already\":true}\n"
    );
    assert_eq!(
        request_line(&Request::ReplaceWindow),
        "{\"version\":1,\"request\":\"replace-window\"}\n"
    );
    assert_eq!(line(&Response::WindowReplaced), "{\"response\":\"window-replaced\"}\n");
    assert_eq!(line(&Response::Watching { window: false }), "{\"response\":\"watching\"}\n");
    assert_eq!(
        line(&Response::Watching { window: true }),
        "{\"response\":\"watching\",\"window\":true}\n"
    );
}

#[test]
fn events_have_a_stable_wire_form_and_unknown_ones_read_as_other() {
    let line = |event: &Event| {
        let mut line = Vec::new();
        write_event(&mut line, event).unwrap();
        String::from_utf8(line).unwrap()
    };
    assert_eq!(
        line(&Event::Vault { change: VaultChange::SyncFailed, vault: None }),
        "{\"event\":\"vault\",\"change\":\"sync-failed\"}\n"
    );
    assert_eq!(
        line(&Event::Vault { change: VaultChange::Locked, vault: Some("work".into()) }),
        "{\"event\":\"vault\",\"change\":\"locked\",\"vault\":\"work\"}\n",
        "(event of a named vault): expected the name beside the change"
    );
    assert_eq!(line(&Event::SshKeys), "{\"event\":\"ssh-keys\"}\n");
    assert_eq!(line(&Event::Reloaded), "{\"event\":\"reloaded\"}\n");
    assert_eq!(line(&Event::Stopping), "{\"event\":\"stopping\"}\n");
    assert_eq!(line(&Event::Raise), "{\"event\":\"raise\"}\n");
    assert_eq!(line(&Event::Audit), "{\"event\":\"audit\"}\n");
    let newer: Event = serde_json::from_str("{\"event\":\"window-moved\",\"x\":3}").unwrap();
    assert_eq!(newer, Event::Other);
    let newer_change: Event =
        serde_json::from_str("{\"event\":\"vault\",\"change\":\"renamed\"}").unwrap();
    assert_eq!(newer_change, Event::Vault { change: VaultChange::Other, vault: None });
}

#[test]
fn an_audit_event_reads_back_and_a_newer_one_with_fields_still_reads_as_audit() {
    let plain: Event = serde_json::from_str("{\"event\":\"audit\"}").unwrap();
    assert_eq!(plain, Event::Audit);
    // A daemon that one day says how many records is still understood.
    let with_count: Event = serde_json::from_str("{\"event\":\"audit\",\"records\":3}").unwrap();
    assert_eq!(with_count, Event::Audit, "(audit event with an unknown field): expected audit");
}

fn sample_browser_profile() -> BrowserProfile {
    BrowserProfile {
        name: "Firefox (Personal)".into(),
        fingerprint: "SHA256:abc".into(),
        paired_at: 1_790_000_000,
    }
}

fn every_response() -> Vec<Response> {
    vec![
        Response::Status(Box::new(sample_status())),
        Response::SshKeys { keys: vec![sample_key()] },
        Response::SshLocked { locked: 2 },
        Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: Some(3600) },
        Response::SshUnlocked { key: "work".into(), already: true, remaining_seconds: None },
        Response::SshTpmCreated { key: Box::new(sample_key()), pin: true },
        Response::SshTpmCreated { key: Box::new(sample_key()), pin: false },
        Response::BrowserChallenge { challenge: "AAAA".into() },
        Response::BrowserPaired(sample_browser_profile()),
        Response::BrowserLogins {
            logins: vec![
                BrowserLogin {
                    id: "item-2".into(),
                    name: "Mail".into(),
                    username: Some("ana".into()),
                },
                BrowserLogin { id: "item-3".into(), name: "Wiki".into(), username: None },
            ],
        },
        Response::BrowserProfiles { profiles: vec![sample_browser_profile()], verified: true },
        Response::BrowserRevoked(sample_browser_profile()),
        Response::SshTpmDeleted {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            kept_key_name: None,
        },
        Response::SshTpmDeleted {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            kept_key_name: Some("chaveiro-ssh-ana-work".into()),
        },
        Response::SshEnclaveCreated {
            key: Box::new(sample_key()),
            access: SshEnclaveAccess::Biometry,
        },
        Response::SshEnclaveDeleted { name: "work".into(), fingerprint: "SHA256:abc".into() },
        Response::SshKeyAdded {
            key: Box::new(sample_key()),
            config_file: "/home/ana/.config/chaveiro/config.toml".into(),
        },
        Response::SshEntryRemoved { name: "work".into(), path: "~/.ssh/id_ed25519".into() },
        Response::Reloaded { keys: 3, problems: Vec::new() },
        Response::AuditTail {
            records: vec![AuditRecord {
                time: "2026-12-07T17:09:14.123Z".into(),
                event: AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed),
            }],
        },
        Response::AuditChain { breaks: Vec::new() },
        Response::AuditChain {
            breaks: vec![AuditChainBreak {
                file: "audit.jsonl".into(),
                line: Some(3),
                problem: AuditChainProblem::Mismatch,
                expected: "ab".into(),
                found: Some("cd".into()),
            }],
        },
        Response::Vault(sample_vault()),
        Response::Vault(VaultStatus {
            state: VaultState::LoggedOut,
            account: None,
            reason: Some("the server ended the session".into()),
            ssh_keys: 0,
            ..sample_vault()
        }),
        Response::VaultItems { items: vec![sample_item()] },
        Response::VaultItems { items: Vec::new() },
        Response::VaultFolders { folders: Vec::new() },
        Response::VaultFolders {
            folders: vec![
                VaultFolder { path: "Work".into(), items: 3, trashed: false },
                VaultFolder { path: "Old".into(), items: 0, trashed: true },
            ],
        },
        Response::VaultFolderWritten(VaultFolderWritten {
            folder: "Work/Bank".into(),
            now_at: Some("Money".into()),
            items: 2,
            deleted_for_good: false,
            items_kept: false,
            sync_problem: None,
        }),
        Response::VaultFolderWritten(VaultFolderWritten {
            folder: "Work/Bank".into(),
            now_at: None,
            items: 2,
            deleted_for_good: true,
            items_kept: false,
            sync_problem: Some("the file changed on disk".into()),
        }),
        Response::VaultTrashEmptied(VaultTrashEmptied {
            items: 4,
            folders: 1,
            sync_problem: None,
            left: 0,
        }),
        Response::VaultTrashEmptied(VaultTrashEmptied {
            items: 0,
            folders: 2,
            sync_problem: Some("the file changed on disk".into()),
            left: 0,
        }),
        Response::VaultHistory(VaultHistory {
            id: "0a0a".into(),
            item: "GitHub".into(),
            versions: vec![
                VaultHistoryVersion {
                    number: 1,
                    saved: Some("2026-12-01T10:00:00.000Z".into()),
                    differs: vec![
                        VaultHistoryField::Password,
                        VaultHistoryField::Custom { name: "Pin".into() },
                    ],
                },
                VaultHistoryVersion { number: 2, saved: None, differs: Vec::new() },
            ],
        }),
        Response::VaultHistoryWritten(VaultHistoryWritten {
            item: "GitHub".into(),
            number: Some(2),
            removed: 0,
            versions: 3,
            sync_problem: None,
        }),
        Response::VaultHistoryWritten(VaultHistoryWritten {
            item: "GitHub".into(),
            number: None,
            removed: 2,
            versions: 0,
            sync_problem: Some("the file changed on disk".into()),
        }),
        Response::VaultKeepassSettings(sample_keepass_settings()),
        Response::VaultKeepassSettingsChanged(KeepassSettingsChanged {
            changed: vec!["key-derivation".into(), "history-max-items".into()],
            settings: sample_keepass_settings(),
            prunes_history: true,
            sync_problem: None,
        }),
        Response::KeepassCreated(KeepassCreated {
            path: "/home/ana/vault.kdbx".into(),
            key_file: Some("/home/ana/vault.keyx".into()),
            key_file_created: true,
            key_derivation: "Argon2id".into(),
        }),
        Response::KeepassKeyChanged(KeepassKeyChanged {
            path: "/home/ana/vault.kdbx".into(),
            password_changed: false,
            key_file: Some("/home/ana/new.keyx".into()),
            key_file_changed: true,
            key_file_created: true,
            quick_unlock_turned_off: false,
            vault_locked: true,
            old_copies: Some("/home/ana/.local/state/chaveiro/keepass-backups/vault".into()),
        }),
        Response::VaultSourceApproved(VaultSourceApproved {
            approved: vec![ApprovedVaultSource {
                vault: "work".into(),
                source: "https://vault.example.com as ana@example.com".into(),
            }],
            recorded: true,
        }),
        Response::VaultField(sample_field()),
        Response::VaultQuickUnlock(sample_quick_unlock()),
        Response::VaultQuickUnlock(VaultQuickUnlock {
            enabled: false,
            unavailable: Some("not supported on this system yet".into()),
            expires_in_seconds: None,
            ..sample_quick_unlock()
        }),
        Response::VaultQuickUnlock(VaultQuickUnlock {
            login_password: true,
            key_login_password: Some(true),
            ..sample_quick_unlock()
        }),
        Response::Stopping,
        Response::Watching { window: false },
        Response::Watching { window: true },
        Response::WindowOpened { already: false },
        Response::WindowOpened { already: true },
        Response::WindowReplaced,
        Response::Error(ControlError::new(ErrorCode::UnknownKey, "no key named x")),
        Response::Error(
            ControlError::new(ErrorCode::NotApproved, "denied").with_reason("user-denied"),
        ),
    ]
}

#[test]
fn a_refusal_carries_its_reason_only_when_it_has_one() {
    let mut line = Vec::new();
    let denied = ControlError::new(ErrorCode::NotApproved, "denied").with_reason("user-denied");
    write_response(&mut line, &Response::Error(denied)).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"error\",\"code\":\"not-approved\",\"message\":\"denied\",\
         \"reason\":\"user-denied\"}\n"
    );
    let mut line = Vec::new();
    let plain = ControlError::new(ErrorCode::Failed, "broken");
    write_response(&mut line, &Response::Error(plain)).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"error\",\"code\":\"failed\",\"message\":\"broken\"}\n"
    );
    // From a daemon older than the field.
    let older: Response =
        serde_json::from_str(r#"{"response":"error","code":"not-approved","message":"no"}"#)
            .unwrap();
    assert_eq!(older, Response::Error(ControlError::new(ErrorCode::NotApproved, "no")));
}

#[test]
fn every_response_survives_the_wire() {
    for response in every_response() {
        let mut wire = Vec::new();
        write_response(&mut wire, &response).unwrap();
        let read: Response = read_response(&mut Cursor::new(wire)).unwrap().unwrap();
        assert_eq!(read, response);
    }
}

#[test]
fn error_code_from_a_newer_daemon_reads_as_other() {
    let error: ControlError =
        serde_json::from_str(r#"{"code":"not-invented-yet","message":"m"}"#).unwrap();
    assert_eq!(error.code, ErrorCode::Other);
    assert_eq!(error.to_string(), "m");
    let known: ControlError =
        serde_json::from_str(r#"{"code":"vault-locked","message":"m"}"#).unwrap();
    assert_eq!(known.code, ErrorCode::VaultLocked);
}
