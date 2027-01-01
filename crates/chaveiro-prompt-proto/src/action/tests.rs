// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{self, Cursor};

use super::*;
use crate::request::{Ask, Origin, PromptRequest};
use crate::test_support::login_request;
use crate::wire::read_message;

#[test]
fn a_security_key_is_named_on_the_wire_and_has_its_policy_in_the_file() {
    assert_eq!(serde_json::to_string(&KeySource::SecurityKey).unwrap(), r#""security-key""#);
    assert_eq!(
        serde_json::from_str::<KeySource>(r#""security-key""#).unwrap(),
        KeySource::SecurityKey
    );
    let in_file: Vec<KeySource> = [
        KeySource::File,
        KeySource::Vault,
        KeySource::SecurityKey,
        KeySource::Tpm,
        KeySource::SecureEnclave,
    ]
    .into_iter()
    .filter(|source| source.policy_is_in_file())
    .collect();
    assert_eq!(
        in_file,
        [KeySource::File, KeySource::SecurityKey, KeySource::Tpm, KeySource::SecureEnclave],
        "(sources whose policy is in the file): expected a file, a security key, a TPM key and a Secure Enclave key, not a vault"
    );
}

#[test]
fn a_tpm_key_is_named_on_the_wire_and_is_a_device_key() {
    assert_eq!(serde_json::to_string(&KeySource::Tpm).unwrap(), r#""tpm""#);
    assert_eq!(serde_json::from_str::<KeySource>(r#""tpm""#).unwrap(), KeySource::Tpm);
    let devices: Vec<KeySource> = [
        KeySource::File,
        KeySource::Vault,
        KeySource::SecurityKey,
        KeySource::Tpm,
        KeySource::SecureEnclave,
    ]
    .into_iter()
    .filter(|source| source.is_device())
    .collect();
    assert_eq!(
        devices,
        [KeySource::SecurityKey, KeySource::Tpm, KeySource::SecureEnclave],
        "(sources a device signs for): expected a security key, a TPM key and a Secure Enclave key"
    );
}

#[test]
fn a_secure_enclave_key_is_named_on_the_wire() {
    assert_eq!(serde_json::to_string(&KeySource::SecureEnclave).unwrap(), r#""secure-enclave""#);
    assert_eq!(
        serde_json::from_str::<KeySource>(r#""secure-enclave""#).unwrap(),
        KeySource::SecureEnclave
    );
}

#[test]
fn secure_enclave_key_writes_have_a_stable_wire_form() {
    for (action, json) in [
        (
            Action::CreateEnclaveKey { access: EnclaveAccess::Presence },
            serde_json::json!({ "type": "create-enclave-key", "access": "presence" }),
        ),
        (
            Action::CreateEnclaveKey { access: EnclaveAccess::Biometry },
            serde_json::json!({ "type": "create-enclave-key", "access": "biometry" }),
        ),
        (Action::DeleteEnclaveKey, serde_json::json!({ "type": "delete-enclave-key" })),
    ] {
        assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
    }
}

#[test]
fn a_new_database_and_a_key_change_have_a_stable_wire_form() {
    let create = PromptRequest {
        ask: Ask::NewPassword,
        subject: Subject::Database { path: "/home/ana/vault.kdbx".into() },
        action: Action::CreateDatabase {
            key_file: Some("/home/ana/vault.keyx".into()),
            key_file_new: true,
            key_derivation: "Argon2id, 10 passes, 64 MiB, 2 lanes".into(),
        },
        quick_unlock: None,
        ..login_request()
    };
    let json = serde_json::to_value(&create).unwrap();
    assert_eq!(json["ask"], "new-password");
    assert_eq!(
        json["subject"],
        serde_json::json!({ "type": "database", "path": "/home/ana/vault.kdbx" })
    );
    assert_eq!(
        json["action"],
        serde_json::json!({
            "type": "create-database",
            "key-file": "/home/ana/vault.keyx",
            "key-file-new": true,
            "key-derivation": "Argon2id, 10 passes, 64 MiB, 2 lanes"
        })
    );
    let line = serde_json::to_string(&create).unwrap();
    assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), create);
    assert!(Ask::NewPassword.needs_secret(), "(new password): expected a secret in the answer");

    let change = Action::ChangeMasterKey {
        new_password: true,
        key_file: None,
        key_file_new: false,
        remove_key_file: true,
    };
    assert_eq!(
        serde_json::to_value(&change).unwrap(),
        serde_json::json!({
            "type": "change-master-key",
            "new-password": true,
            "remove-key-file": true
        })
    );
    let only_type = serde_json::json!({ "type": "change-master-key" });
    assert_eq!(
        serde_json::from_value::<Action>(only_type).unwrap(),
        Action::ChangeMasterKey {
            new_password: false,
            key_file: None,
            key_file_new: false,
            remove_key_file: false
        }
    );
}

#[test]
fn a_login_certificate_round_trips_and_a_login_without_one_does_not_write_it() {
    let with_certificate = PromptRequest {
        action: Action::SshLogin {
            user: "deploy".into(),
            host: None,
            host_key_fingerprint: None,
            certificate: Some(LoginCertificate {
                key_id: "alice@example.com".into(),
                principals: vec!["alice".into(), "deploy".into()],
                valid_before: Some(1_796_652_000),
                client_presented: false,
            }),
        },
        ..login_request()
    };
    let json = serde_json::to_string(&with_certificate).unwrap();
    assert!(
        json.contains(
            r#""certificate":{"key-id":"alice@example.com","principals":["alice","deploy"],"valid-before":1796652000}"#
        ),
        "(request with a certificate): expected the kebab-case certificate object | received: {json}"
    );
    assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), with_certificate);

    let without = serde_json::to_string(&login_request()).unwrap();
    assert!(
        !without.contains("certificate"),
        "(request without a certificate): expected no certificate field | received: {without}"
    );
    // A certificate for any user that never ends writes neither list nor date.
    let open = LoginCertificate {
        key_id: "ci".into(),
        principals: Vec::new(),
        valid_before: None,
        client_presented: false,
    };
    assert_eq!(serde_json::to_string(&open).unwrap(), r#"{"key-id":"ci"}"#);
    assert_eq!(serde_json::from_str::<LoginCertificate>(r#"{"key-id":"ci"}"#).unwrap(), open);
    // One the client brought says so, and only then.
    let presented = LoginCertificate { client_presented: true, ..open };
    assert_eq!(
        serde_json::to_string(&presented).unwrap(),
        r#"{"key-id":"ci","client-presented":true}"#
    );
    assert_eq!(
        serde_json::from_str::<LoginCertificate>(r#"{"key-id":"ci","client-presented":true}"#)
            .unwrap(),
        presented
    );
}

#[test]
fn a_login_certificate_with_a_field_nobody_defined_is_refused() {
    let error = serde_json::from_str::<LoginCertificate>(r#"{"key-id":"ci","ca":"SHA256:x"}"#)
        .unwrap_err()
        .to_string();

    assert!(
        error.contains("unknown field `ca`"),
        "(certificate with an extra field): expected it refused naming the field | received: {error}"
    );
}

#[test]
fn an_enclave_access_is_named_as_it_is_written_on_the_wire() {
    for access in [EnclaveAccess::Presence, EnclaveAccess::Biometry] {
        assert_eq!(
            serde_json::to_value(access).unwrap(),
            access.as_str(),
            "({access:?}): expected the name the wire has"
        );
    }
}

#[test]
fn a_policy_change_lists_each_setting_and_marks_the_loosening_ones() {
    let action = Action::ChangePolicy {
        changes: vec![
            PolicyChange {
                setting: "gate".into(),
                from: "confirm".into(),
                to: "none".into(),
                loosens: true,
            },
            PolicyChange {
                setting: "relock_on".into(),
                from: "[]".into(),
                to: "[screen-lock]".into(),
                loosens: false,
            },
        ],
    };
    let json = serde_json::to_value(&action).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "change-policy",
            "changes": [
                { "setting": "gate", "from": "confirm", "to": "none", "loosens": true },
                { "setting": "relock_on", "from": "[]", "to": "[screen-lock]" }
            ]
        })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
}

#[test]
fn a_reload_lists_each_loosened_key_and_setting_with_a_stable_wire_form() {
    let request = PromptRequest {
        ask: Ask::Passphrase,
        subject: Subject::Configuration { path: "/home/ana/.config/chaveiro/config.toml".into() },
        action: Action::ReloadConfiguration {
            keys: vec![KeyPolicyChanges {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                source: KeySource::File,
                added: false,
                changes: vec![PolicyChange {
                    setting: "gate".into(),
                    from: "confirm".into(),
                    to: "none".into(),
                    loosens: true,
                }],
            }],
            settings: vec![PolicyChange {
                setting: "vault.cli_gate".into(),
                from: "confirm".into(),
                to: "none".into(),
                loosens: true,
            }],
            passphrase_of: Some("work".into()),
            first_vault: false,
        },
        origin: Origin::Local,
        process: None,
        retention: None,
        burst_seconds: None,
        ..login_request()
    };
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(
        json["subject"],
        serde_json::json!({
            "type": "configuration", "path": "/home/ana/.config/chaveiro/config.toml"
        })
    );
    assert_eq!(
        json["action"],
        serde_json::json!({
            "type": "reload-configuration",
            "keys": [{
                "name": "work", "fingerprint": "SHA256:abc", "source": "file",
                "changes": [
                    { "setting": "gate", "from": "confirm", "to": "none", "loosens": true }
                ]
            }],
            "settings": [
                { "setting": "vault.cli_gate", "from": "confirm", "to": "none", "loosens": true }
            ],
            "passphrase-of": "work"
        })
    );
    assert_eq!(serde_json::from_value::<PromptRequest>(json).unwrap(), request);
}

#[test]
fn vault_writes_have_a_stable_wire_form() {
    let save = PromptRequest {
        ask: Ask::Confirm,
        subject: Subject::VaultItem { item: "GitHub".into() },
        action: Action::SaveLogin {
            new: false,
            changes: vec![
                LoginChange::Rename { name: "GitHub work".into() },
                LoginChange::Username { username: None },
                LoginChange::UriAdded { uri: "https://github.com".into() },
                LoginChange::UriRemoved { uri: "https://gist.github.com".into() },
                LoginChange::Named { what: "password".into(), part: None },
            ],
        },
        retention: None,
        burst_seconds: None,
        ..login_request()
    };
    let json = serde_json::to_value(&save).unwrap();
    assert_eq!(json["subject"], serde_json::json!({ "type": "vault-item", "item": "GitHub" }));
    assert_eq!(
        json["action"],
        serde_json::json!({ "type": "save-login", "changes": [
            { "change": "rename", "name": "GitHub work" },
            { "change": "username" },
            { "change": "uri-added", "uri": "https://github.com" },
            { "change": "uri-removed", "uri": "https://gist.github.com" },
            { "change": "named", "what": "password" },
        ] })
    );
    assert_eq!(serde_json::from_value::<PromptRequest>(json).unwrap(), save);

    let created = Action::SaveLogin { new: true, changes: Vec::new() };
    assert_eq!(
        serde_json::to_value(&created).unwrap(),
        serde_json::json!({ "type": "save-login", "new": true })
    );
    assert_eq!(
        serde_json::to_value(Action::TrashItem).unwrap(),
        serde_json::json!({ "type": "trash-item" })
    );
    let deleted = serde_json::to_value(Action::DeleteItem).unwrap();
    assert_eq!(
        deleted,
        serde_json::json!({ "type": "delete-item" }),
        "(delete action): expected the kebab-case wire name"
    );
    assert_eq!(serde_json::from_value::<Action>(deleted).unwrap(), Action::DeleteItem);
}

#[test]
fn folder_writes_have_a_stable_wire_form() {
    let subject = Subject::VaultFolder { folder: "Work/Bank".into() };
    assert_eq!(
        serde_json::to_value(&subject).unwrap(),
        serde_json::json!({ "type": "vault-folder", "folder": "Work/Bank" })
    );
    for (action, json) in [
        (
            Action::RenameFolder { to: "Money".into() },
            serde_json::json!({ "type": "rename-folder", "to": "Money" }),
        ),
        (
            Action::MoveFolder { into: Some("Home".into()) },
            serde_json::json!({ "type": "move-folder", "into": "Home" }),
        ),
        (Action::MoveFolder { into: None }, serde_json::json!({ "type": "move-folder" })),
        (
            Action::DeleteFolderKeepingItems { items: 2 },
            serde_json::json!({ "type": "delete-folder-keeping-items", "items": 2 }),
        ),
        (Action::CreateFolder, serde_json::json!({ "type": "create-folder" })),
        (
            Action::TrashFolder { items: 3 },
            serde_json::json!({ "type": "trash-folder", "items": 3 }),
        ),
        (
            Action::DeleteFolder { items: 0 },
            serde_json::json!({ "type": "delete-folder", "items": 0 }),
        ),
        (
            Action::RestoreFolder { items: 2 },
            serde_json::json!({ "type": "restore-folder", "items": 2 }),
        ),
        (
            Action::SearchSecrets { words: "recovery".into() },
            serde_json::json!({ "type": "search-secrets", "words": "recovery" }),
        ),
        (
            Action::EmptyTrash { items: 4, folders: 1 },
            serde_json::json!({ "type": "empty-trash", "items": 4, "folders": 1 }),
        ),
        (
            Action::RestoreHistory {
                number: 2,
                saved: Some("2026-12-01 10:00:00 UTC".into()),
                fields: vec!["password".into()],
            },
            serde_json::json!({
                "type": "restore-history",
                "number": 2,
                "saved": "2026-12-01 10:00:00 UTC",
                "fields": ["password"]
            }),
        ),
        (
            Action::RemoveHistory { number: Some(1), versions: 1, saved: None },
            serde_json::json!({ "type": "remove-history", "number": 1, "versions": 1 }),
        ),
        (
            Action::RemoveHistory { number: None, versions: 3, saved: None },
            serde_json::json!({ "type": "remove-history", "versions": 3 }),
        ),
        (
            Action::ChangeDatabaseSettings {
                changes: vec![PolicyChange {
                    setting: "key-derivation".into(),
                    from: "Argon2id, 64 MiB, 10 iterations, parallelism 2".into(),
                    to: "Argon2id, 32 MiB, 10 iterations, parallelism 2".into(),
                    loosens: true,
                }],
            },
            serde_json::json!({
                "type": "change-database-settings",
                "changes": [{
                    "setting": "key-derivation",
                    "from": "Argon2id, 64 MiB, 10 iterations, parallelism 2",
                    "to": "Argon2id, 32 MiB, 10 iterations, parallelism 2",
                    "loosens": true
                }]
            }),
        ),
    ] {
        assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
    }
}

#[test]
fn browser_actions_have_a_stable_wire_form() {
    for (action, json) in [
        (
            Action::FillInBrowser {
                site: "https://example.com".into(),
                profile: "Firefox".into(),
                until_locked: true,
            },
            serde_json::json!({
                "type": "fill-in-browser",
                "site": "https://example.com",
                "profile": "Firefox",
                "until-locked": true,
            }),
        ),
        (
            Action::PairBrowser { profile: "Firefox".into(), fingerprint: "SHA256:abc".into() },
            serde_json::json!({
                "type": "pair-browser",
                "profile": "Firefox",
                "fingerprint": "SHA256:abc",
            }),
        ),
    ] {
        assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
    }
}

#[test]
fn tpm_key_writes_have_a_stable_wire_form() {
    for (action, json) in [
        (
            Action::CreateTpmKey { pin: false, confirming_pin: false },
            serde_json::json!({ "type": "create-tpm-key" }),
        ),
        (
            Action::CreateTpmKey { pin: true, confirming_pin: false },
            serde_json::json!({ "type": "create-tpm-key", "pin": true }),
        ),
        (
            Action::CreateTpmKey { pin: true, confirming_pin: true },
            serde_json::json!({ "type": "create-tpm-key", "pin": true, "confirming-pin": true }),
        ),
        (
            Action::DeleteTpmKey { key_stays: false },
            serde_json::json!({ "type": "delete-tpm-key" }),
        ),
        (
            Action::DeleteTpmKey { key_stays: true },
            serde_json::json!({ "type": "delete-tpm-key", "key-stays": true }),
        ),
    ] {
        assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
    }
}

#[test]
fn item_type_saves_and_restore_have_a_stable_wire_form() {
    let card = Action::SaveItem {
        kind: ItemKind::Card,
        new: true,
        changes: vec![
            LoginChange::Brand { brand: Some("Visa".into()) },
            LoginChange::CardNumber { last_four: Some("1111".into()) },
            LoginChange::Expiry { expiry: Some("03/2031".into()) },
            LoginChange::Named { what: "security code".into(), part: None },
        ],
    };
    let json = serde_json::to_value(&card).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "type": "save-item", "kind": "card", "new": true, "changes": [
            { "change": "brand", "brand": "Visa" },
            { "change": "card-number", "last-four": "1111" },
            { "change": "expiry", "expiry": "03/2031" },
            { "change": "named", "what": "security code" },
        ] })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), card);
    let identity = Action::SaveItem {
        kind: ItemKind::Identity,
        new: false,
        changes: vec![
            LoginChange::PersonName { name: Some("Dr Ana Silva".into()) },
            LoginChange::Email { email: None },
        ],
    };
    let json = serde_json::to_value(&identity).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "type": "save-item", "kind": "identity", "changes": [
            { "change": "person-name", "name": "Dr Ana Silva" },
            { "change": "email" },
        ] })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), identity);
    assert_eq!(
        serde_json::to_value(Action::RestoreItem).unwrap(),
        serde_json::json!({ "type": "restore-item" })
    );
}

#[test]
fn an_ssh_key_item_edit_carries_its_policy_changes_on_a_stable_wire_form() {
    let edit = Action::SaveItem {
        kind: ItemKind::SshKey,
        new: false,
        changes: vec![
            LoginChange::Rename { name: "laptop".into() },
            LoginChange::Policy {
                setting: "gate".into(),
                from: "confirm".into(),
                to: "none".into(),
                loosens: true,
            },
            LoginChange::Policy {
                setting: "retain".into(),
                from: "8h".into(),
                to: "never".into(),
                loosens: false,
            },
        ],
    };
    let json = serde_json::to_value(&edit).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "type": "save-item", "kind": "ssh-key", "changes": [
            { "change": "rename", "name": "laptop" },
            { "change": "policy", "setting": "gate", "from": "confirm", "to": "none",
                "loosens": true },
            { "change": "policy", "setting": "retain", "from": "8h", "to": "never" },
        ] })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), edit);
}

#[test]
fn a_new_ssh_key_has_a_stable_wire_form() {
    let imported = Action::SaveSshKey {
        algorithm: "ED25519".into(),
        fingerprint: Some("SHA256:abc".into()),
        policy: vec![
            PolicySetting { setting: "gate".into(), value: "none".into(), caution: true },
            PolicySetting { setting: "retain".into(), value: "never".into(), caution: false },
        ],
        folder: None,
    };
    let json = serde_json::to_value(&imported).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "type": "save-ssh-key", "algorithm": "ED25519",
            "fingerprint": "SHA256:abc",
            "policy": [{ "setting": "gate", "value": "none", "caution": true },
                { "setting": "retain", "value": "never" }] })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), imported);
    let generated = Action::SaveSshKey {
        algorithm: "ED25519".into(),
        fingerprint: None,
        policy: Vec::new(),
        folder: None,
    };
    assert_eq!(
        serde_json::to_value(generated).unwrap(),
        serde_json::json!({ "type": "save-ssh-key", "algorithm": "ED25519" })
    );
}

#[test]
fn a_new_ssh_key_in_a_folder_carries_the_folder_on_the_wire() {
    let filed = Action::SaveSshKey {
        algorithm: "ED25519".into(),
        fingerprint: None,
        policy: Vec::new(),
        folder: Some("Work/Servers".into()),
    };
    let json = serde_json::to_value(&filed).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "type": "save-ssh-key", "algorithm": "ED25519",
            "folder": "Work/Servers" })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), filed);
}

#[test]
fn a_restored_ssh_key_has_a_stable_wire_form() {
    let restored = Action::RestoreSshKey {
        algorithm: "ED25519".into(),
        fingerprint: "SHA256:abc".into(),
        policy: vec![PolicySetting { setting: "gate".into(), value: "none".into(), caution: true }],
    };
    let json = serde_json::to_value(&restored).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "type": "restore-ssh-key", "algorithm": "ED25519",
            "fingerprint": "SHA256:abc",
            "policy": [{ "setting": "gate", "value": "none", "caution": true }] })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), restored);
}

/// What lets a new action fail closed in an older prompter: a request whose action or
/// subject it does not know is not a request, and the daemon counts that as a denial.
#[test]
fn a_request_with_an_action_or_subject_this_prompter_does_not_know_is_refused() {
    let mut json = serde_json::to_value(login_request()).unwrap();
    json["action"] = serde_json::json!({ "type": "from-a-newer-daemon" });
    let line = format!("{json}\n");
    let error = read_message::<PromptRequest>(&mut Cursor::new(line.into_bytes())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
    assert!(
        error.to_string().contains("unknown variant `from-a-newer-daemon`"),
        "(action from-a-newer-daemon): expected an unknown variant error | received: {error}"
    );

    let mut json = serde_json::to_value(login_request()).unwrap();
    json["subject"] = serde_json::json!({ "type": "from-a-newer-daemon", "path": "x" });
    let line = format!("{json}\n");
    let error = read_message::<PromptRequest>(&mut Cursor::new(line.into_bytes())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
}
