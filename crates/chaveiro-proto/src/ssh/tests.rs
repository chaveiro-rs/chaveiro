// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::SshEnclaveAccess;
use crate::request::{AnswerWait, Request};
use crate::response::{ErrorCode, Response};
use crate::status::{VaultState, capabilities};
use crate::test_support::{
    IMPORTED_PEM, generated_ssh_key, imported_ssh_key, request_line, sample_key,
    sample_ssh_key_changes, write_request,
};
use crate::wire::{decode_request, read_response, write_response};

#[test]
fn an_ssh_key_edit_touches_each_policy_field_once_and_travels_without_what_it_leaves() {
    assert_eq!(
        sample_ssh_key_changes().touched(),
        ["name", FOLDER_FIELD, "chaveiro.gate", "chaveiro.origins", "chaveiro.retain"],
        "(touched): expected the name, the folder, then each chaveiro.* field once"
    );
    assert!(VaultSshKeyChanges::default().touched().is_empty());
    let notes = VaultSshKeyChanges {
        notes: Some(SecretText::new(String::new())),
        ..VaultSshKeyChanges::default()
    };
    assert_eq!(notes.touched(), ["notes"], "(empty notes): expected them touched");
    let line = request_line(&Request::VaultEditSshKey { item: "k".into(), changes: notes.clone() });
    assert_eq!(
        line,
        "{\"version\":1,\"request\":\"vault-edit-ssh-key\",\"item\":\"k\",\"changes\":{\"notes\":\
         \"\"}}\n"
    );
    // The names a reset takes are the ones a policy writes.
    use chaveiro_core::policy_change::PolicySetting;
    let every = VaultSshKeyPolicy {
        gate: Some("none".into()),
        retain: Some("8h".into()),
        max_retain: Some("1d".into()),
        relock_on: Some(Vec::new()),
        origins: Some(vec!["local".into()]),
        prompt: Some("any".into()),
        burst: Some(true),
        sign_session: Some("1h".to_owned()),
    };
    let written: Vec<&str> = every.settings().into_iter().map(|(name, _)| name).collect();
    assert_eq!(written, PolicySetting::ALL.map(PolicySetting::as_str));
    assert!(capabilities().iter().any(|name| name == "vault-edit-ssh-key"));
    assert_eq!(
        Request::VaultEditSshKey { item: "k".into(), changes: notes }.answer_wait(),
        AnswerWait::OnPerson
    );
}

#[test]
fn a_new_ssh_key_folder_is_on_the_wire_only_when_given() {
    let filed = VaultNewSshKey { folder: Some("Work/Servers".into()), ..generated_ssh_key() };
    let line = request_line(&Request::VaultCreateSshKey { key: filed.clone() });
    assert!(
        line.contains(",\"folder\":\"Work/Servers\"}"),
        "(new key with a folder): expected a folder member | received: {line}"
    );
    let back = decode_request(line.trim_end().as_bytes()).unwrap();
    assert_eq!(back.request, Request::VaultCreateSshKey { key: filed });
    let bare = request_line(&Request::VaultCreateSshKey { key: generated_ssh_key() });
    assert!(
        !bare.contains("folder"),
        "(new key without a folder): expected no folder member | received: {bare}"
    );
}

#[test]
fn a_key_file_to_decrypt_has_a_stable_wire_form_and_hides_both_secrets() {
    let key = VaultNewSshKey {
        name: String::new(),
        material: SshKeyMaterial::ImportFile {
            contents: SecretText::new(IMPORTED_PEM.into()),
            passphrase: Some(SecretText::new("hunter2".into())),
            file_name: Some("id_ed25519".into()),
        },
        notes: None,
        favorite: false,
        policy: VaultSshKeyPolicy::default(),
        folder: None,
    };
    let line = request_line(&Request::VaultCreateSshKey { key: key.clone() });
    assert_eq!(
        line,
        "{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"\",\
         \"material\":{\"import-file\":{\"contents\":\"-----BEGIN OPENSSH PRIVATE KEY-----\
         \\nb3Blbn\\n\",\"passphrase\":\"hunter2\",\"file_name\":\"id_ed25519\"}}}}\n"
    );
    let back = decode_request(line.trim_end().as_bytes()).unwrap();
    assert_eq!(back.request, Request::VaultCreateSshKey { key: key.clone() });
    let printed = format!("{key:?}");
    assert!(
        !printed.contains("b3Blbn") && !printed.contains("hunter2"),
        "(Debug of an import-file): expected no secret | received: {printed}"
    );
    let code: ErrorCode = serde_json::from_str("\"wrong-passphrase\"").unwrap();
    assert_eq!(code, ErrorCode::WrongPassphrase);
}

#[test]
fn ssh_key_requests_have_a_stable_wire_form_and_hide_the_key_from_debug() {
    assert_eq!(
        request_line(&Request::VaultCreateSshKey { key: generated_ssh_key() }),
        "{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"deploy\",\
         \"material\":{\"generate\":{\"algorithm\":\"ed25519\"}},\"policy\":{\"gate\":\
         \"none\",\"origins\":[\"local\",\"wsl\"]}}}\n"
    );
    let imported = request_line(&Request::VaultCreateSshKey { key: imported_ssh_key() });
    assert_eq!(
        imported,
        "{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"laptop\",\
         \"material\":{\"import\":{\"private_key\":\"-----BEGIN OPENSSH PRIVATE KEY-----\\n\
         b3Blbn\\n\"}},\"notes\":\"old laptop\",\"favorite\":true}}\n"
    );
    let back = decode_request(imported.trim_end().as_bytes()).unwrap();
    assert_eq!(back.request, Request::VaultCreateSshKey { key: imported_ssh_key() });
    let printed = format!("{:?}", Request::VaultCreateSshKey { key: imported_ssh_key() });
    assert!(
        !printed.contains("b3Blbn") && !printed.contains("old laptop"),
        "(Debug of an import): expected no secret | received: {printed}"
    );
    for line in [
        &b"{\"version\":1,\"request\":\"vault-create-ssh-key\"}"[..],
        b"{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"x\"}}",
        b"{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"x\",\
          \"material\":{\"steal\":{}}}}",
    ] {
        let error = decode_request(line).unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::Malformed,
            "(line {}): expected malformed | received: {error}",
            String::from_utf8_lossy(line)
        );
    }
}

#[test]
fn policy_settings_come_in_configuration_order_with_lists_joined() {
    let policy = VaultSshKeyPolicy {
        burst: Some(false),
        origins: Some(vec!["local".into(), "forwarded:*.example.com".into()]),
        relock_on: Some(Vec::new()),
        gate: Some("confirm".into()),
        ..VaultSshKeyPolicy::default()
    };
    assert_eq!(
        policy.settings(),
        [
            ("gate", "confirm".to_owned()),
            ("relock_on", String::new()),
            ("origins", "local,forwarded:*.example.com".to_owned()),
            ("burst", "false".to_owned()),
        ]
    );
    assert!(!policy.is_empty());
    assert!(
        VaultSshKeyPolicy::default().is_empty()
            && VaultSshKeyPolicy::default().settings().is_empty()
    );
}

#[test]
fn a_created_ssh_key_answer_carries_the_authorized_keys_line() {
    let created = VaultSshKeyCreated {
        item: "deploy".into(),
        item_id: "0b9c1a6e".into(),
        public_key: "ssh-ed25519 AAAAC3Nza".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ED25519".into(),
        sync_problem: None,
        served: true,
        not_served: None,
    };
    let mut line = Vec::new();
    write_response(&mut line, &Response::VaultSshKeyCreated(created.clone())).unwrap();
    let line = String::from_utf8(line).unwrap();
    assert_eq!(
        line,
        "{\"response\":\"vault-ssh-key-created\",\"item\":\"deploy\",\"item_id\":\"0b9c1a6e\",\
         \"public_key\":\"ssh-ed25519 AAAAC3Nza\",\"fingerprint\":\"SHA256:abc\",\
         \"algorithm\":\"ED25519\",\"served\":true}\n"
    );
    let back: Response = serde_json::from_str(&line).unwrap();
    assert_eq!(back, Response::VaultSshKeyCreated(created));

    let shadowed = VaultSshKeyCreated {
        served: false,
        not_served: Some("the same key as file key \"work\", which is served".into()),
        ..created_like("deploy")
    };
    let json = serde_json::to_value(&shadowed).unwrap();
    assert_eq!(
        (json["served"].clone(), json["not_served"].clone()),
        (
            serde_json::json!(false),
            serde_json::json!("the same key as file key \"work\", which is served")
        )
    );
}

fn created_like(item: &str) -> VaultSshKeyCreated {
    VaultSshKeyCreated {
        item: item.into(),
        item_id: "0b9c1a6e".into(),
        public_key: "ssh-ed25519 AAAAC3Nza".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ED25519".into(),
        sync_problem: None,
        served: true,
        not_served: None,
    }
}

#[test]
fn a_key_says_whether_its_policy_can_be_edited_and_an_old_daemon_says_nothing() {
    let editable = SshKey {
        policy_edit: Some(SshKeyPolicyEdit {
            ceiling: Some(sample_key().policy),
            blocked: Some("unlock the vault first".into()),
        }),
        ..sample_key()
    };
    let line = serde_json::to_string(&editable).unwrap();
    assert!(line.contains(r#""policy_edit":{"ceiling":{"gate":"confirm""#), "received: {line}");
    assert_eq!(serde_json::from_str::<SshKey>(&line).unwrap(), editable);

    let older = serde_json::to_string(&sample_key()).unwrap();
    assert!(!older.contains("policy_edit"), "(no editing): expected no field | received: {older}");
    assert_eq!(serde_json::from_str::<SshKey>(&older).unwrap().policy_edit, None);
}

fn sample_certificate(
    state: SshKeyCertificateState,
    valid_before: Option<u64>,
) -> SshKeyCertificate {
    SshKeyCertificate {
        state,
        problem: None,
        details: Some(SshKeyCertificateDetails {
            key_id: "alice@example.com".into(),
            serial: 7,
            principals: vec!["alice".into(), "deploy".into()],
            valid_after: 1_000,
            valid_before,
            authority: "SHA256:authority".into(),
        }),
    }
}

#[test]
fn a_key_with_a_certificate_round_trips_and_one_without_writes_no_field() {
    let certified = SshKey {
        certificate: Some(sample_certificate(SshKeyCertificateState::Offered, Some(5_000))),
        ..sample_key()
    };
    let line = serde_json::to_string(&certified).unwrap();
    assert!(
        line.contains(r#""certificate":{"state":"offered","details":{"key_id":"alice@example.com","serial":7,"principals":["alice","deploy"],"valid_after":1000,"valid_before":5000,"authority":"SHA256:authority"}}"#),
        "(wire form of a key with a certificate) | received: {line}"
    );
    assert_eq!(serde_json::from_str::<SshKey>(&line).unwrap(), certified);

    let plain = serde_json::to_string(&sample_key()).unwrap();
    assert!(
        !plain.contains("certificate"),
        "(key with none): expected no field | received: {plain}"
    );
    assert_eq!(serde_json::from_str::<SshKey>(&plain).unwrap().certificate, None);
}

#[test]
fn a_certificate_state_from_a_newer_daemon_reads_as_other() {
    let read: SshKeyCertificate =
        serde_json::from_str(r#"{"state":"revoked","problem":"p"}"#).unwrap();
    assert_eq!(read.state, SshKeyCertificateState::Other, "received: {read:?}");
    for (state, word) in [
        (SshKeyCertificateState::NotYetValid, "not-yet-valid"),
        (SshKeyCertificateState::Unusable, "unusable"),
        (SshKeyCertificateState::Expired, "expired"),
    ] {
        assert_eq!(serde_json::to_string(&state).unwrap(), format!("\"{word}\""));
    }
}

#[test]
fn a_certificate_warns_a_day_before_its_end_and_never_without_one() {
    let day = CERTIFICATE_EXPIRY_WARNING_SECONDS;
    let at = |valid_before| sample_certificate(SshKeyCertificateState::Offered, valid_before);
    assert!(at(Some(10_000 + day)).ends_within(10_000, day), "(exactly a day left)");
    assert!(!at(Some(10_001 + day)).ends_within(10_000, day), "(a day and a second left)");
    assert!(!at(None).ends_within(10_000, day), "(no end)");
    let expired = sample_certificate(SshKeyCertificateState::Expired, Some(5_000));
    assert!(!expired.ends_within(10_000, day), "(expired: the state says it, not the warning)");
}

#[test]
fn a_policy_edit_and_its_answer_have_a_stable_wire_form() {
    let request = Request::SshSetPolicy { key: "work".into(), policy: sample_key().policy };
    let mut line = Vec::new();
    write_request(&mut line, &request).unwrap();
    let line = String::from_utf8(line).unwrap();
    assert!(
        line.starts_with(
            r#"{"version":1,"request":"ssh-set-policy","key":"work","policy":{"gate":"confirm","#
        ),
        "received: {line}"
    );
    let answer = Response::SshPolicySet {
        key: Box::new(sample_key()),
        changes: vec!["gate confirm → none".into()],
    };
    let mut written = Vec::new();
    write_response(&mut written, &answer).unwrap();
    let read: Option<Response> = read_response(&mut written.as_slice()).unwrap();
    assert_eq!(read, Some(answer));
}

#[test]
fn a_key_says_whether_a_passphrase_protects_it_and_an_old_daemon_says_nothing() {
    let line = serde_json::to_string(&sample_key()).unwrap();
    assert!(line.contains(r#""passphrase":true"#), "received: {line}");
    let older = line.replace(r#""passphrase":true,"#, "");
    assert_ne!(older, line, "(older line): expected the field removed from {line}");
    let read: SshKey = serde_json::from_str(&older).unwrap();
    assert_eq!(read.passphrase, None);
}

#[test]
fn key_state_sits_beside_the_other_fields_of_a_key() {
    let json = serde_json::to_string(&sample_key()).unwrap();
    assert!(json.contains(r#""state":"unlocked","remaining_seconds":120"#), "received: {json}");
    let locked = SshKey { state: SshKeyState::Locked, ..sample_key() };
    let json = serde_json::to_string(&locked).unwrap();
    assert!(json.contains(r#""state":"locked","passphrase""#), "received: {json}");
    let on_device = SshKey { state: SshKeyState::OnDevice, ..sample_key() };
    let json = serde_json::to_string(&on_device).unwrap();
    assert!(json.contains(r#""state":"on-device""#), "received: {json}");
    let security_key = SshKey { source: SshKeySource::SecurityKey, ..sample_key() };
    let json = serde_json::to_string(&security_key).unwrap();
    assert!(json.contains(r#""source":"security-key""#), "received: {json}");
    assert_eq!(serde_json::from_str::<SshKey>(&json).unwrap(), security_key);
}

/// One key of a source or a state made after this build took every key, or the whole
/// status, away from an older client.
#[test]
fn a_source_or_a_state_of_a_newer_daemon_leaves_the_rest_of_the_answer_readable() {
    let known = sample_key();
    let newer = SshKey { source: SshKeySource::Other, state: SshKeyState::Other, ..sample_key() };
    let line = serde_json::to_string(&Response::SshKeys { keys: vec![known.clone()] });
    let line = line.unwrap().replace(
        "[{",
        &format!(
            "[{},{{",
            serde_json::to_string(&newer)
                .unwrap()
                .replace(r#""source":"other""#, r#""source":"smart-card""#)
                .replace(r#""state":"other""#, r#""state":"removed","reader":"usb""#)
        ),
    );
    assert!(line.contains("smart-card") && line.contains("removed"), "received: {line}");
    let read: Response = serde_json::from_str(&line).unwrap();
    assert_eq!(read, Response::SshKeys { keys: vec![newer, known] });

    assert_eq!(
        serde_json::from_str::<VaultState>(r#""paused""#).unwrap(),
        VaultState::Locked,
        "(state of a newer daemon): expected it not to read as unlocked"
    );
}

#[test]
fn a_secure_enclave_key_is_a_device_key_with_its_own_source_word_and_access_words() {
    let enclave = SshKey { source: SshKeySource::SecureEnclave, ..sample_key() };
    let json = serde_json::to_string(&enclave).unwrap();
    assert!(json.contains(r#""source":"secure-enclave""#), "received: {json}");
    assert_eq!(serde_json::from_str::<SshKey>(&json).unwrap(), enclave);
    assert!(SshKeySource::SecureEnclave.is_device(), "(secure-enclave): expected a device key");
    for (access, word) in
        [(SshEnclaveAccess::Presence, "presence"), (SshEnclaveAccess::Biometry, "biometry")]
    {
        assert_eq!(access.as_str(), word);
        assert_eq!(serde_json::to_string(&access).unwrap(), format!("\"{word}\""));
        assert_eq!(
            serde_json::from_str::<SshEnclaveAccess>(&format!("\"{word}\"")).unwrap(),
            access
        );
    }
    assert!(
        serde_json::from_str::<SshEnclaveAccess>("\"unprompted\"").is_err(),
        "(unprompted): expected the wire to refuse the test-only access"
    );
}
