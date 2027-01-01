// SPDX-License-Identifier: GPL-3.0-or-later

//! Sample messages and stream fakes the tests of several modules share.

use std::io::{self, Cursor};

use serde::Serialize;

use crate::SecretText;
use crate::client::Client;
use crate::item_writes::{
    VaultCard, VaultCardChanges, VaultCustomField, VaultIdentity, VaultIdentityChanges,
    VaultIdentityFields, VaultLogin, VaultLoginChanges, VaultNote,
};
use crate::items::{VaultFieldValue, VaultItem, VaultItemType};
use crate::keepass::KeepassSettings;
use crate::request::Request;
use crate::response::ControlError;
use crate::ssh::{
    SshKey, SshKeyMaterial, SshKeyPolicy, SshKeySource, SshKeyState, VaultNewSshKey,
    VaultSshKeyChanges, VaultSshKeyPolicy,
};
use crate::status::{
    ConfigurationStatus, DaemonStatus, MachineNote, Problem, ProblemKind, VaultKind,
    VaultQuickUnlock, VaultState, VaultStatus, VaultSupport, capabilities,
};
use crate::terminal::{TerminalAction, TerminalAsk, TerminalSecret, TerminalSubject};
use crate::wire::{read_request, write_line};

/// Writes `request` as a client with no terminal and no vault picked does.
pub(super) fn write_request(sink: &mut Vec<u8>, request: &Request) -> io::Result<()> {
    let mut client = Client::new(Cursor::new(Vec::new()));
    client.send(request, false)?;
    sink.extend(client.into_inner().into_inner());
    Ok(())
}

pub(super) fn sample_item() -> VaultItem {
    VaultItem {
        id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
        name: "GitHub".into(),
        item_type: VaultItemType::Login,
        subtitle: Some("ana".into()),
        uris: vec!["https://github.com".into()],
        favorite: false,
        folder: None,
        filled_fields: None,
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    }
}

pub(super) fn sample_field() -> VaultFieldValue {
    VaultFieldValue {
        item: "GitHub".into(),
        item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
        field: "totp".into(),
        value: SecretText::new("492039".into()),
        seconds_remaining: Some(17),
    }
}

pub(super) fn sample_login() -> VaultLogin {
    VaultLogin {
        name: "GitHub".into(),
        username: Some("ana".into()),
        password: Some(SecretText::new("hunter2".into())),
        totp: Some(SecretText::new("JBSWY3DPEHPK3PXP".into())),
        uris: vec!["https://github.com".into()],
        notes: Some(SecretText::new("recovery codes in the safe".into())),
        fields: vec![VaultCustomField {
            name: "PIN".into(),
            value: SecretText::new("4321".into()),
            hidden: Some(true),
            kind: None,
        }],
        favorite: true,
        folder: Some("Work/Servers".into()),
    }
}

pub(super) fn sample_changes() -> VaultLoginChanges {
    VaultLoginChanges {
        username: Some("ana@work.example".into()),
        password: Some(SecretText::new("n3w-secret".into())),
        uris: Some(Vec::new()),
        fields: vec![VaultCustomField {
            name: "Region".into(),
            value: SecretText::new("eu".into()),
            hidden: None,
            kind: None,
        }],
        remove_fields: vec!["PIN".into()],
        favorite: Some(false),
        folder: Some(String::new()),
        ..VaultLoginChanges::default()
    }
}

pub(super) fn sample_note() -> VaultNote {
    VaultNote {
        name: "Wifi".into(),
        notes: Some(SecretText::new("passphrase: correct horse".into())),
        fields: Vec::new(),
        favorite: false,
        folder: None,
    }
}

pub(super) fn sample_card() -> VaultCard {
    VaultCard {
        name: "Visa".into(),
        cardholder_name: Some("Ana Silva".into()),
        brand: Some("Visa".into()),
        number: Some(SecretText::new("4111111111111111".into())),
        exp_month: Some("3".into()),
        exp_year: Some("2031".into()),
        code: Some(SecretText::new("737".into())),
        ..VaultCard::default()
    }
}

pub(super) fn sample_card_changes() -> VaultCardChanges {
    VaultCardChanges {
        exp_year: Some("2035".into()),
        code: Some(SecretText::new("912".into())),
        remove_fields: vec!["bank".into()],
        ..VaultCardChanges::default()
    }
}

pub(super) fn sample_identity() -> VaultIdentity {
    VaultIdentity {
        name: "Ana".into(),
        identity: VaultIdentityFields {
            first_name: Some("Ana".into()),
            email: Some("ana@example.com".into()),
            ssn: Some(SecretText::new("123-45-6789".into())),
            passport_number: Some(SecretText::new("P9876543".into())),
            ..VaultIdentityFields::default()
        },
        ..VaultIdentity::default()
    }
}

pub(super) fn sample_identity_changes() -> VaultIdentityChanges {
    VaultIdentityChanges {
        identity: VaultIdentityFields {
            city: Some("Porto".into()),
            license_number: Some(SecretText::new("D1234-5678".into())),
            ..VaultIdentityFields::default()
        },
        favorite: Some(true),
        ..VaultIdentityChanges::default()
    }
}

pub(super) fn sample_ssh_key_changes() -> VaultSshKeyChanges {
    VaultSshKeyChanges {
        name: Some("laptop work".into()),
        folder: Some("Work/Servers".into()),
        policy: VaultSshKeyPolicy {
            gate: Some("confirm".into()),
            origins: Some(vec!["local".into(), "wsl".into()]),
            ..VaultSshKeyPolicy::default()
        },
        reset_policy: vec!["retain".into(), "gate".into()],
        ..VaultSshKeyChanges::default()
    }
}

/// Stands in for an imported private key.
pub(super) const IMPORTED_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n";

pub(super) fn generated_ssh_key() -> VaultNewSshKey {
    VaultNewSshKey {
        name: "deploy".into(),
        material: SshKeyMaterial::Generate { algorithm: "ed25519".into() },
        notes: None,
        favorite: false,
        policy: VaultSshKeyPolicy {
            gate: Some("none".into()),
            origins: Some(vec!["local".into(), "wsl".into()]),
            ..VaultSshKeyPolicy::default()
        },
        folder: None,
    }
}

pub(super) fn imported_ssh_key() -> VaultNewSshKey {
    VaultNewSshKey {
        name: "laptop".into(),
        material: SshKeyMaterial::Import { private_key: SecretText::new(IMPORTED_PEM.into()) },
        notes: Some(SecretText::new("old laptop".into())),
        favorite: true,
        policy: VaultSshKeyPolicy::default(),
        folder: None,
    }
}

pub(super) fn sample_vault() -> VaultStatus {
    VaultStatus {
        server: "https://vault.example.com".into(),
        kind: VaultKind::Bitwarden,
        supports: VaultSupport::default(),
        state: VaultState::Locked,
        account: Some("ana@example.com".into()),
        login_required: false,
        reason: None,
        ssh_keys: 2,
        synced_seconds_ago: None,
        sync_problem: None,
        configured_email: None,
        cli_gate: None,
        clipboard_clear_seconds: None,
        login_method: None,
        warnings: Vec::new(),
        keyring_problem: None,
        trash_deletes_for_good: false,
    }
}

pub(super) fn sample_key() -> SshKey {
    SshKey {
        name: "work".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ED25519".into(),
        public_key: "ssh-ed25519 AAAA work".into(),
        source: SshKeySource::File,
        state: SshKeyState::Unlocked { remaining_seconds: Some(120) },
        passphrase: Some(true),
        policy: SshKeyPolicy {
            gate: "confirm".into(),
            retain: "8h".into(),
            max_retain: "session".into(),
            relock_on: vec!["screen-lock".into()],
            origins: vec!["local".into(), "forwarded:[bastion]:2222".into()],
            gui_only: false,
            burst: true,
            sign_session: "off".to_owned(),
        },
        policy_edit: None,
        certificate: None,
    }
}

pub(super) fn sample_status() -> DaemonStatus {
    DaemonStatus {
        version: "0.1.0".into(),
        pid: 4242,
        started: "2026-12-07T09:12:00.000Z".into(),
        uptime_seconds: 3600,
        config_file: "/home/ana/.config/chaveiro/config.toml".into(),
        agent_endpoint: "/run/user/1000/chaveiro/agent.sock".into(),
        identity_agent: "/run/user/1000/chaveiro/agent.sock".into(),
        wsl_endpoint: None,
        wsl_listeners: Vec::new(),
        prompter: "/usr/bin/chaveiro-prompt".into(),
        prompter_available: true,
        keys: 2,
        unlocked_keys: 1,
        hardening: vec!["not_dumpable".into()],
        sealing: Some("CryptProtectMemory".into()),
        helpers_readable: Some(true),
        update_installed: false,
        update_available: None,
        update_install: None,
        window_shortcut: None,
        window_auto_type: false,
        vault: Some(sample_vault()),
        vaults: Vec::new(),
        credential_store: Some("Secret Service, collection \"Login\"".into()),
        configuration: Some(ConfigurationStatus {
            explanation: None,
            verified: true,
            detail: "verified against the baseline at the first unlock".into(),
        }),
        machine: vec![MachineNote {
            explanation: None,
            setting: "ptrace-restriction".into(),
            state: "off".into(),
            exposes: true,
            detail: "ptrace_scope 0".into(),
        }],
        problems: vec![Problem {
            explanation: None,
            kind: Some(ProblemKind::Key),
            subject: "old".into(),
            message: "no such file".into(),
        }],
        capabilities: Some(capabilities()),
        sign_sessions: Vec::new(),
    }
}

pub(super) fn sample_keepass_settings() -> KeepassSettings {
    KeepassSettings {
        path: "/home/ana/vault.kdbx".into(),
        format: "KDBX 4.0".into(),
        name: "Home".into(),
        description: String::new(),
        cipher: "aes256".into(),
        compression: "gzip".into(),
        key_derivation: "Argon2id, 64 MiB, 10 iterations, parallelism 2".into(),
        kdf: "argon2id".into(),
        kdf_memory_kib: Some(64 * 1024),
        kdf_iterations: Some(10),
        kdf_parallelism: Some(2),
        kdf_rounds: None,
        recycle_bin: true,
        recycle_bin_group: Some("Recycle Bin".into()),
        history_max_items: 10,
        history_max_size: 6_291_456,
    }
}

pub(super) fn sample_quick_unlock() -> VaultQuickUnlock {
    VaultQuickUnlock {
        enabled: true,
        unusable: None,
        unavailable: None,
        expires_in_seconds: Some(3600),
        needs_password_first: false,
        max_age_seconds: 1_209_600,
        login_password: false,
        key_login_password: None,
        warning: vec!["Your Windows PIN also unlocks the vault.".into()],
    }
}

pub(super) fn request_line(request: &Request) -> String {
    let mut line = Vec::new();
    write_request(&mut line, request).unwrap();
    String::from_utf8(line).unwrap()
}

pub(super) fn refusal(line: &str) -> ControlError {
    read_request(&mut Cursor::new(format!("{line}\n"))).unwrap().unwrap().unwrap_err()
}

pub(super) fn assert_all_zero(bytes: &[u8], what: &str) {
    let left = bytes.iter().filter(|byte| **byte != 0).count();
    assert_eq!(
        left,
        0,
        "({what}): expected every byte wiped | received: {left} of {} bytes not zero",
        bytes.len()
    );
}

pub(super) fn key_ask(rejected: Option<&str>) -> TerminalAsk {
    TerminalAsk {
        ask: TerminalSecret::Passphrase,
        action: TerminalAction::Unlock,
        subject: TerminalSubject::SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
        },
        code_source: None,
        rejected: rejected.map(str::to_owned),
        rejection: None,
        details: Vec::new(),
        detail_messages: Vec::new(),
        vault: None,
        confirm_word: None,
    }
}

pub(super) fn line_of<T: Serialize>(message: &T) -> String {
    let mut line = Vec::new();
    write_line(&mut line, message).unwrap();
    String::from_utf8(line).unwrap()
}
