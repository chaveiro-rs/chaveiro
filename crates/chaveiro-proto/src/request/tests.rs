// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Cursor;

use super::*;
use crate::request::KNOWN_REQUESTS;
use crate::response::{ErrorCode, Response};
use crate::status::SettingValue;
use crate::test_support::{
    generated_ssh_key, imported_ssh_key, request_line, sample_card, sample_card_changes,
    sample_changes, sample_identity, sample_identity_changes, sample_key, sample_login,
    sample_note, sample_ssh_key_changes, write_request,
};
use crate::transfer::VaultMergeKeep;
use crate::wire::{IncomingRequest, decode_request, read_request, write_response};

fn every_request() -> Vec<Request> {
    vec![
        Request::VaultLoginSso { organization: None, accept_kdf_change: false },
        Request::Status,
        Request::SshKeys,
        Request::SshLock { key: None },
        Request::SshLock { key: Some("work".into()) },
        Request::SshUnlock { key: "work".into(), keep_for: None },
        Request::SshUnlock { key: "work".into(), keep_for: Some("1h".into()) },
        Request::SshSetPolicy { key: "work".into(), policy: sample_key().policy },
        Request::SshTpmCreate { name: "work".into(), pin: false },
        Request::SshTpmCreate { name: "work".into(), pin: true },
        Request::SshTpmDelete { name: "work".into() },
        Request::BrowserChallenge,
        Request::BrowserPair { proof: sample_browser_proof(), profile: "Firefox".into() },
        Request::BrowserLogins {
            proof: sample_browser_proof(),
            page: "https://example.com/login".into(),
        },
        Request::BrowserFill {
            proof: sample_browser_proof(),
            page: "https://example.com/login".into(),
            item: "item-2".into(),
        },
        Request::BrowserProfiles,
        Request::BrowserRevoke { profile: "Firefox".into() },
        Request::SshAdd {
            name: "work".into(),
            path: "~/.ssh/id_ed25519".into(),
            gate: None,
            retain: None,
            origins: Vec::new(),
            allow_unencrypted: false,
        },
        Request::SshAdd {
            name: "ci".into(),
            path: "/srv/ci".into(),
            gate: Some("none".into()),
            retain: Some("session".into()),
            origins: vec!["local".into()],
            allow_unencrypted: true,
        },
        Request::SshEnclaveCreate { name: "work".into(), access: SshEnclaveAccess::Presence },
        Request::SshEnclaveCreate { name: "work".into(), access: SshEnclaveAccess::Biometry },
        Request::Reload,
        Request::Settings,
        Request::SettingsSet {
            settings: vec![
                SettingEdit {
                    setting: "vaults.work.lock_after".into(),
                    value: Some(SettingValue::Text("5m".into())),
                },
                SettingEdit {
                    setting: "window.tray".into(),
                    value: Some(SettingValue::Flag(false)),
                },
                SettingEdit { setting: "agent.language".into(), value: None },
            ],
        },
        Request::AuditTail { limit: 20 },
        Request::AuditVerify,
        Request::VaultStatus,
        Request::VaultUnlock,
        Request::VaultLock,
        Request::VaultLogin { email: None, accept_kdf_change: false },
        Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: true },
        api_key_login(false),
        api_key_login(true),
        Request::VaultLogout,
        Request::VaultSync,
        Request::VaultQuickUnlockStatus,
        Request::VaultQuickUnlockEnable,
        Request::VaultQuickUnlockDisable,
        Request::VaultItems { search: None, prompt: true },
        Request::VaultItems { search: Some("git".into()), prompt: true },
        Request::VaultItems { search: None, prompt: false },
        Request::VaultGet { item: "GitHub".into(), field: "totp".into(), prompt: true },
        Request::VaultGet { item: "GitHub".into(), field: "totp".into(), prompt: false },
        Request::VaultCredential {
            query: VaultCredentialQuery {
                protocol: "https".into(),
                host: "github.com".into(),
                path: None,
                username: Some("ana".into()),
            },
        },
        Request::VaultRun {
            program: "/usr/bin/gh".into(),
            fields: vec![VaultRunField {
                item: "GitHub".into(),
                field: "password".into(),
                variable: "GH_TOKEN".into(),
            }],
        },
        Request::VaultCreateLogin { login: sample_login() },
        Request::VaultCreateLogin {
            login: VaultLogin { name: "Bare".into(), ..VaultLogin::default() },
        },
        Request::VaultEditLogin { item: "GitHub".into(), changes: sample_changes() },
        Request::VaultEditLogin { item: "GitHub".into(), changes: VaultLoginChanges::default() },
        Request::VaultTrash { item: "GitHub".into() },
        Request::VaultCreateSshKey { key: generated_ssh_key() },
        Request::VaultCreateSshKey { key: imported_ssh_key() },
        Request::VaultEditSshKey { item: "laptop".into(), changes: sample_ssh_key_changes() },
        Request::VaultCreateNote { note: sample_note() },
        Request::VaultEditNote { item: "Wifi".into(), changes: VaultNoteChanges::default() },
        Request::VaultCreateCard { card: sample_card() },
        Request::VaultEditCard { item: "Visa".into(), changes: sample_card_changes() },
        Request::VaultCreateIdentity { identity: sample_identity() },
        Request::VaultEditIdentity { item: "Ana".into(), changes: sample_identity_changes() },
        Request::VaultRestore { item: "GitHub".into() },
        Request::VaultTrashed { search: None, prompt: true },
        Request::VaultTrashed { search: Some("git".into()), prompt: false },
        Request::VaultSearch { search: "git".into(), prompt: true },
        Request::VaultGeneratePassword { rules: PasswordRules::default() },
        Request::VaultKeepassCreate { path: "/home/ana/vault.kdbx".into(), key_file: None },
        Request::VaultSetup {
            source: NewVaultSource::Bitwarden {
                server: "https://vault.example.com".into(),
                email: None,
            },
        },
        Request::VaultSetup {
            source: NewVaultSource::Keepass { path: "~/vault.kdbx".into(), key_file: None },
        },
        Request::VaultKeepassCreate {
            path: "/home/ana/vault.kdbx".into(),
            key_file: Some("/home/ana/vault.keyx".into()),
        },
        Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: false,
            keep_password: false,
        },
        Request::VaultKeepassChangeKey {
            key_file: Some("/home/ana/vault.keyx".into()),
            remove_key_file: false,
            keep_password: true,
        },
        Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: true,
            keep_password: false,
        },
        Request::VaultExport {
            file: "/home/ana/export.json".into(),
            format: VaultExportFormat::BitwardenJson,
            unencrypted: true,
        },
        Request::VaultImport {
            file: "/home/ana/logins.csv".into(),
            format: VaultImportFormat::Csv,
            columns: vec![VaultImportColumn { field: "name".into(), header: "Title".into() }],
            duplicates: false,
            dry_run: true,
            prompt: false,
        },
        Request::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: None,
            picks: Vec::new(),
        },
        Request::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: Some("GitHub".into()),
            picks: vec![VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Both }],
        },
        Request::VaultMergePreview {
            item: "GitHub".into(),
            to: "work".into(),
            into: "GitHub".into(),
        },
        Request::VaultFolders { prompt: true },
        Request::VaultFolders { prompt: false },
        Request::VaultCollections { prompt: true },
        Request::VaultCollections { prompt: false },
        Request::VaultCreateInCollections {
            organization: "Acme".into(),
            collections: vec!["Shared".into()],
            item: VaultNewItem::Login(sample_login()),
        },
        Request::VaultFolderCreate { name: "Bank".into(), parent: None },
        Request::VaultFolderCreate { name: "Bank".into(), parent: Some("Work".into()) },
        Request::VaultFolderRename { folder: "Work/Bank".into(), name: "Money".into() },
        Request::VaultFolderMove { folder: "Work/Bank".into(), parent: None },
        Request::VaultFolderMove { folder: "Bank".into(), parent: Some("Work".into()) },
        Request::VaultFolderRemove { folder: "Work/Bank".into() },
        Request::VaultFolderRestore { folder: "Bank".into() },
        Request::VaultApproveSource,
        Request::VaultTrashEmpty,
        Request::VaultDelete { item: "GitHub".into() },
        Request::VaultHistory { item: "GitHub".into(), prompt: true },
        Request::VaultHistory { item: "GitHub".into(), prompt: false },
        Request::VaultHistoryPassword { item: "GitHub".into(), number: 2, prompt: true },
        Request::VaultHistoryPassword { item: "GitHub".into(), number: 1, prompt: false },
        Request::VaultAttachmentGet {
            item: "GitHub".into(),
            attachment: "codes.txt".into(),
            prompt: true,
        },
        Request::VaultAttachmentGet {
            item: "GitHub".into(),
            attachment: "codes.txt".into(),
            prompt: false,
        },
        Request::VaultHistoryRestore { item: "GitHub".into(), number: 2 },
        Request::VaultHistoryRemove { item: "GitHub".into(), number: Some(1) },
        Request::VaultHistoryRemove { item: "GitHub".into(), number: None },
        Request::VaultKeepassSettings { prompt: true },
        Request::VaultKeepassSettings { prompt: false },
        Request::VaultKeepassSettingsSet { changes: KeepassSettingsChanges::default() },
        Request::VaultKeepassSettingsSet { changes: sample_settings_changes() },
        Request::Stop,
        Request::Watch,
        Request::OpenWindow,
        Request::ReplaceWindow,
    ]
}

fn api_key_login(accept_kdf_change: bool) -> Request {
    Request::VaultLoginApiKey {
        client_id: SecretText::new("user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f".into()),
        client_secret: SecretText::new("s3cretKey".into()),
        accept_kdf_change,
    }
}

#[test]
fn a_single_sign_on_has_a_stable_wire_form_and_leaves_out_what_is_not_given() {
    for (organization, accept_kdf_change, wire) in [
        (None, false, "{\"version\":1,\"request\":\"vault-login-sso\"}\n"),
        (
            Some("acme".to_owned()),
            true,
            "{\"version\":1,\"request\":\"vault-login-sso\",\"organization\":\"acme\",\
             \"accept_kdf_change\":true}\n",
        ),
    ] {
        let request = Request::VaultLoginSso { organization, accept_kdf_change };
        let mut line = Vec::new();
        write_request(&mut line, &request).unwrap();
        assert_eq!(String::from_utf8_lossy(&line), wire);
        let read = read_request(&mut line.as_slice()).unwrap().unwrap().unwrap();
        assert_eq!(read.request, request);
    }
}

#[test]
fn an_api_key_login_has_a_stable_wire_form_and_hides_the_key_from_debug() {
    assert_eq!(
        request_line(&api_key_login(false)),
        "{\"version\":1,\"request\":\"vault-login-api-key\",\
         \"client_id\":\"user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f\",\
         \"client_secret\":\"s3cretKey\"}\n"
    );
    assert!(request_line(&api_key_login(true)).ends_with(",\"accept_kdf_change\":true}\n"));
    let printed = format!("{:?}", api_key_login(false));
    assert!(
        !printed.contains("s3cretKey") && !printed.contains("6f2b1c0e"),
        "(Debug): expected neither half of the key | received: {printed}"
    );
    // A line without the secret is malformed, not taken for another request.
    let error = decode_request(
        b"{\"version\":1,\"request\":\"vault-login-api-key\",\"client_id\":\"user.1\"}",
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Malformed, "{error}");
}

#[test]
fn a_login_request_leaves_out_what_it_does_not_set() {
    assert_eq!(
        request_line(&Request::VaultLogin { email: None, accept_kdf_change: false }),
        "{\"version\":1,\"request\":\"vault-login\"}\n"
    );
    assert_eq!(
        request_line(&Request::VaultLogin {
            email: Some("ana@example.com".into()),
            accept_kdf_change: true
        }),
        "{\"version\":1,\"request\":\"vault-login\",\"email\":\"ana@example.com\",\"accept_kdf_change\":true}\n"
    );
}

fn sample_browser_proof() -> BrowserProof {
    BrowserProof { public_key: "BAAA".into(), signature: "AAAA".into() }
}

fn sample_settings_changes() -> KeepassSettingsChanges {
    KeepassSettingsChanges {
        name: Some("Home".into()),
        cipher: Some("chacha20".into()),
        kdf: Some("argon2id".into()),
        kdf_memory_kib: Some(128 * 1024),
        kdf_iterations: Some(12),
        kdf_parallelism: Some(4),
        recycle_bin: Some(false),
        history_max_items: Some(-1),
        ..KeepassSettingsChanges::default()
    }
}

#[test]
fn requests_have_a_stable_wire_form() {
    assert_eq!(request_line(&Request::Status), "{\"version\":1,\"request\":\"status\"}\n");
    assert_eq!(
        request_line(&Request::SshLock { key: Some("work".into()) }),
        "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n"
    );
    assert_eq!(
        request_line(&Request::SshLock { key: None }),
        "{\"version\":1,\"request\":\"ssh-lock\"}\n"
    );
    assert_eq!(
        request_line(&Request::AuditTail { limit: 5 }),
        "{\"version\":1,\"request\":\"audit-tail\",\"limit\":5}\n"
    );
    assert_eq!(
        request_line(&Request::AuditVerify),
        "{\"version\":1,\"request\":\"audit-verify\"}\n"
    );
    assert_eq!(
        request_line(&Request::SshUnlock { key: "work".into(), keep_for: Some("1h".into()) }),
        "{\"version\":1,\"request\":\"ssh-unlock\",\"key\":\"work\",\"for\":\"1h\"}\n"
    );
    let mut line = Vec::new();
    let unlocked =
        Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: None };
    write_response(&mut line, &unlocked).unwrap();
    assert_eq!(line, b"{\"response\":\"ssh-unlocked\",\"key\":\"work\"}\n");
}

/// Clients and daemons of other versions read these names, and a record names the
/// vault only for a request about one.
#[test]
fn every_request_keeps_its_wire_name_and_scope() {
    use RequestScope::{Agent, Vault};
    let pinned = [
        ("status", Agent),
        ("ssh-keys", Agent),
        ("ssh-lock", Agent),
        ("ssh-unlock", Agent),
        ("ssh-set-policy", Agent),
        ("ssh-tpm-create", Agent),
        ("ssh-tpm-delete", Agent),
        ("ssh-enclave-create", Agent),
        ("ssh-add", Agent),
        ("reload", Agent),
        ("settings", Agent),
        ("settings-set", Agent),
        ("audit-tail", Agent),
        ("audit-verify", Agent),
        ("vault-status", Vault),
        ("vault-unlock", Vault),
        ("vault-lock", Vault),
        ("vault-login", Vault),
        ("vault-login-api-key", Vault),
        ("vault-login-sso", Vault),
        ("vault-logout", Vault),
        ("vault-sync", Vault),
        ("vault-quick-unlock-status", Vault),
        ("vault-quick-unlock-enable", Vault),
        ("vault-quick-unlock-disable", Vault),
        ("vault-items", Vault),
        ("vault-search", Vault),
        ("vault-get", Vault),
        ("vault-run", Vault),
        ("vault-credential", Vault),
        ("vault-create-login", Vault),
        ("vault-edit-login", Vault),
        ("vault-trash", Vault),
        ("vault-create-ssh-key", Vault),
        ("vault-edit-ssh-key", Vault),
        ("vault-create-note", Vault),
        ("vault-edit-note", Vault),
        ("vault-create-card", Vault),
        ("vault-edit-card", Vault),
        ("vault-create-identity", Vault),
        ("vault-edit-identity", Vault),
        ("vault-restore", Vault),
        ("vault-trashed", Vault),
        ("vault-generate-password", Agent),
        ("vault-keepass-create", Agent),
        ("vault-setup", Agent),
        ("vault-keepass-change-key", Vault),
        ("vault-import", Vault),
        ("vault-export", Vault),
        ("vault-move", Vault),
        ("vault-merge-preview", Vault),
        ("vault-folders", Vault),
        ("vault-folder-create", Vault),
        ("vault-folder-rename", Vault),
        ("vault-folder-move", Vault),
        ("vault-folder-remove", Vault),
        ("vault-folder-restore", Vault),
        ("vault-approve-source", Vault),
        ("vault-trash-empty", Vault),
        ("vault-history", Vault),
        ("vault-history-password", Vault),
        ("vault-attachment-get", Vault),
        ("vault-history-restore", Vault),
        ("vault-history-remove", Vault),
        ("vault-keepass-settings", Vault),
        ("vault-keepass-settings-set", Vault),
        ("vault-delete", Vault),
        ("vault-collections", Vault),
        ("vault-create-in-collections", Vault),
        ("browser-challenge", Agent),
        ("browser-pair", Vault),
        ("browser-logins", Vault),
        ("browser-fill", Vault),
        ("browser-profiles", Vault),
        ("browser-revoke", Vault),
        ("stop", Agent),
        ("watch", Agent),
        ("open-window", Agent),
        ("replace-window", Agent),
    ];
    assert_eq!(KNOWN_REQUESTS, pinned.map(|(name, _)| name), "(known requests)");
    let requests = every_request();
    for (name, scope) in pinned {
        let mut checked = requests.iter().filter(|request| request.name() == name).peekable();
        assert!(checked.peek().is_some(), "({name}): expected a request of this name to check");
        for request in checked {
            let line: serde_json::Value = serde_json::from_str(&request_line(request)).unwrap();
            assert_eq!(line["request"], name, "(wire name): expected {name:?} | received: {line}");
            assert_eq!(request.scope(), scope, "({name}): expected the scope {scope:?}");
        }
    }
}

#[test]
fn every_request_survives_the_wire_and_is_listed_as_known() {
    let requests = every_request();
    let mut wire = Vec::new();
    for request in &requests {
        write_request(&mut wire, request).unwrap();
        assert!(KNOWN_REQUESTS.contains(&request.name()), "request {}", request.name());
    }
    let mut source = Cursor::new(wire);
    for request in requests {
        let read = read_request(&mut source).unwrap();
        assert_eq!(
            read,
            Some(Ok(IncomingRequest {
                request,
                terminal: false,
                terminal_confirm: false,
                vault: None
            }))
        );
    }
    assert_eq!(read_request(&mut source).unwrap(), None);
}

#[test]
fn only_requests_that_may_open_a_dialog_wait_on_a_person() {
    for request in every_request() {
        let expected = match request.name() {
            "ssh-unlock"
            | "ssh-set-policy"
            | "ssh-tpm-create"
            | "ssh-tpm-delete"
            | "ssh-enclave-create"
            | "ssh-add"
            | "reload"
            | "settings-set"
            | "vault-unlock"
            | "vault-quick-unlock-enable"
            | "vault-login"
            | "vault-run"
            | "vault-credential"
            | "vault-login-api-key"
            | "vault-login-sso"
            | "vault-create-login"
            | "vault-edit-login"
            | "vault-trash"
            | "vault-create-ssh-key"
            | "vault-edit-ssh-key"
            | "vault-create-note"
            | "vault-edit-note"
            | "vault-create-card"
            | "vault-edit-card"
            | "vault-create-identity"
            | "vault-edit-identity"
            | "vault-restore"
            | "vault-move"
            | "vault-folder-create"
            | "vault-folder-rename"
            | "vault-folder-move"
            | "vault-folder-remove"
            | "vault-folder-restore"
            | "vault-approve-source"
            | "vault-trash-empty"
            | "vault-history-restore"
            | "vault-history-remove"
            | "vault-keepass-create"
            | "vault-setup"
            | "vault-keepass-change-key"
            | "vault-keepass-settings-set"
            | "vault-delete"
            | "vault-create-in-collections"
            | "browser-pair"
            | "browser-fill"
            | "browser-revoke" => AnswerWait::OnPerson,
            "vault-export" => AnswerWait::OnPerson,
            "vault-import" => match request {
                Request::VaultImport { dry_run: true, prompt: false, .. } => {
                    AnswerWait::Within(QUICK_ANSWER_WAIT)
                }
                _ => AnswerWait::OnPerson,
            },
            // Read-only, no dialog: the default arm below.
            "vault-items"
            | "vault-search"
            | "vault-trashed"
            | "vault-get"
            | "vault-folders"
            | "vault-collections"
            | "vault-history"
            | "vault-history-password"
            | "vault-attachment-get"
            | "vault-keepass-settings" => {
                let asks = matches!(
                    request,
                    Request::VaultItems { prompt: true, .. }
                        | Request::VaultFolders { prompt: true }
                        | Request::VaultCollections { prompt: true }
                        | Request::VaultHistory { prompt: true, .. }
                        | Request::VaultHistoryPassword { prompt: true, .. }
                        | Request::VaultAttachmentGet { prompt: true, .. }
                        | Request::VaultKeepassSettings { prompt: true }
                        | Request::VaultTrashed { prompt: true, .. }
                        | Request::VaultSearch { prompt: true, .. }
                        | Request::VaultGet { prompt: true, .. }
                );
                if asks { AnswerWait::OnPerson } else { AnswerWait::Within(QUICK_ANSWER_WAIT) }
            }
            "vault-sync" => AnswerWait::Within(SERVER_ANSWER_WAIT),
            _ => AnswerWait::Within(QUICK_ANSWER_WAIT),
        };
        assert_eq!(request.answer_wait(), expected, "(answer wait of {request:?})");
    }
}
