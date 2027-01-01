// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{self, Cursor};

use super::*;
use crate::response::PromptResponse;
use crate::test_support::login_request;
use crate::wire::read_message;

/// A check may hold a dialog two minutes past its time, except where `sshd` waits on
/// the answer: a login, or a use the daemon could not name, stays within 110 s.
#[test]
fn a_check_holds_a_dialog_longer_except_past_a_logins_limit() {
    let check = QuickUnlock {
        mode: QuickUnlockMode::Unlock,
        credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
        challenge: "AAEC".into(),
    };
    let with = |action: Action, timeout_ms: u64, quick_unlock: Option<QuickUnlock>| PromptRequest {
        action,
        timeout_ms,
        quick_unlock,
        ..login_request()
    };
    let login = login_request().action;
    let signature = Action::SshSignature { namespace: "git".into() };
    let cases = [
        ("login, no check", with(login.clone(), 90_000, None), 0),
        ("login, 90 s", with(login.clone(), 90_000, Some(check.clone())), 20_000),
        ("login, 110 s", with(login.clone(), 110_000, Some(check.clone())), 0),
        ("login, 5 s", with(login, 5_000, Some(check.clone())), 105_000),
        ("unrecognized, 90 s", with(Action::SshUnrecognized, 90_000, Some(check.clone())), 20_000),
        ("git signature, 110 s", with(signature, 110_000, Some(check.clone())), 120_000),
        ("unlock, 90 s", with(Action::Unlock, 90_000, Some(check)), QUICK_UNLOCK_EXTRA_MS),
    ];
    for (place, request, expected) in cases {
        assert_eq!(
            request.quick_unlock_extra_ms(),
            expected,
            "({place}): expected this many ms of hold past the timeout"
        );
    }
}

#[test]
fn a_container_origin_has_a_stable_wire_form_and_its_parts_are_optional() {
    let named = Origin::Container {
        container: Some("docker 3f2a9c1d4e5b".into()),
        namespace: Some("user:[4026532456]".into()),
    };
    let unreadable = Origin::Container { container: None, namespace: None };
    for (origin, wire) in [
        (
            named,
            r#"{"type":"container","container":"docker 3f2a9c1d4e5b","namespace":"user:[4026532456]"}"#,
        ),
        (unreadable, r#"{"type":"container"}"#),
    ] {
        assert_eq!(serde_json::to_string(&origin).unwrap(), wire, "(origin {origin:?})");
        assert_eq!(serde_json::from_str::<Origin>(wire).unwrap(), origin, "(wire {wire})");
    }
}

#[test]
fn request_wire_format_is_stable() {
    let json = serde_json::to_value(login_request()).unwrap();
    let expected = serde_json::json!({
        "version": 1,
        "id": "42",
        "ask": "passphrase",
        "subject": {
            "type": "ssh-key", "name": "infra", "fingerprint": "SHA256:abc",
            "algorithm": "ED25519", "source": "file"
        },
        "action": {
            "type": "ssh-login", "user": "root", "host": "web1.example.com",
            "host-key-fingerprint": "SHA256:host"
        },
        "origin": { "type": "forwarded", "host-key-fingerprint": "SHA256:hop" },
        "process": {
            "pid": 7, "name": "ssh", "executable": "/usr/bin/ssh",
            "ancestors": ["git", "bash"]
        },
        "retention": { "choices": ["never", "8h"], "default": "8h" },
        "burst-seconds": 30,
        "timeout-ms": 90000
    });
    assert_eq!(json, expected);
}

/// `Process` as the contract had it before `working-directory`, which a prompter built
/// then still reads requests with.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct ProcessBeforeWorkingDirectory {
    pid: u32,
    name: String,
    #[serde(default)]
    executable: Option<String>,
    #[serde(default)]
    ancestors: Vec<String>,
}

fn process_in_a_folder() -> Process {
    Process {
        pid: 7,
        name: "ssh-keygen".into(),
        executable: None,
        ancestors: vec!["git".into()],
        working_directory: Some("/home/ana/chaveiro".into()),
    }
}

#[test]
fn a_working_directory_has_a_stable_wire_form_and_is_omitted_when_absent() {
    let json = serde_json::to_value(process_in_a_folder()).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "pid": 7, "name": "ssh-keygen", "ancestors": ["git"],
            "working-directory": "/home/ana/chaveiro"
        })
    );
    let without = Process { working_directory: None, ..process_in_a_folder() };
    let json = serde_json::to_string(&without).unwrap();
    assert!(!json.contains("working"), "(process without a folder): received: {json}");
}

#[test]
fn a_request_from_before_the_working_directory_still_reads() {
    // What a daemon built before the field sends: no `working-directory` at all.
    let old = br#"{"pid":7,"name":"ssh","executable":"/usr/bin/ssh","ancestors":["git"]}"#;
    let process: Process = serde_json::from_slice(old).unwrap();
    assert_eq!(process.working_directory, None);
    assert_eq!(process.name, "ssh");
}

#[test]
fn a_prompter_from_before_the_working_directory_refuses_the_field() {
    // Why a daemon withholds the field from a prompter it cannot vouch for: the old
    // `Process` rejects what it does not know, so sending it would deny the request.
    let json = serde_json::to_string(&process_in_a_folder()).unwrap();
    let error = serde_json::from_str::<ProcessBeforeWorkingDirectory>(&json).unwrap_err();
    assert!(
        error.to_string().contains("unknown field `working-directory`"),
        "(old prompter): expected it to refuse the field | received: {error}"
    );

    let without = Process { working_directory: None, ..process_in_a_folder() };
    let json = serde_json::to_string(&without).unwrap();
    let read: ProcessBeforeWorkingDirectory = serde_json::from_str(&json).unwrap();
    assert_eq!((read.pid, read.name.as_str()), (7, "ssh-keygen"));
}

fn vault_unlock_with_hello() -> PromptRequest {
    PromptRequest {
        ask: Ask::MasterPassword,
        subject: Subject::Vault {
            account: "ana@example.com".into(),
            server: "https://vault.example.com".into(),
        },
        action: Action::Unlock,
        origin: Origin::Local,
        process: None,
        retention: None,
        burst_seconds: None,
        quick_unlock: Some(QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAECAw==".into(),
        }),
        ..login_request()
    }
}

#[test]
fn a_quick_unlock_has_a_stable_wire_form() {
    let json = serde_json::to_value(vault_unlock_with_hello()).unwrap();
    assert_eq!(
        json["quick-unlock"],
        serde_json::json!({
            "mode": "unlock",
            "credential": "chaveiro-quick-unlock-0123456789abcdef",
            "challenge": "AAECAw=="
        })
    );
    let enable = PromptRequest {
        action: Action::EnableQuickUnlock {
            max_age_seconds: 1_209_600,
            password_after_restart: false,
            login_password: false,
        },
        quick_unlock: Some(QuickUnlock {
            mode: QuickUnlockMode::Enrol,
            ..vault_unlock_with_hello().quick_unlock.unwrap()
        }),
        ..vault_unlock_with_hello()
    };
    let json = serde_json::to_value(&enable).unwrap();
    assert_eq!(
        json["action"],
        serde_json::json!({ "type": "enable-quick-unlock", "max-age-seconds": 1_209_600 })
    );
    assert_eq!(json["quick-unlock"]["mode"], "enrol");
    let line = serde_json::to_string(&enable).unwrap();
    assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), enable);

    let without = serde_json::to_string(&login_request()).unwrap();
    assert!(!without.contains("quick"), "(request without one): received: {without}");
}

#[test]
fn a_check_the_daemon_runs_has_a_stable_wire_form() {
    let touch_id = PromptRequest {
        quick_unlock: Some(QuickUnlock {
            mode: QuickUnlockMode::UnlockInDaemon,
            ..vault_unlock_with_hello().quick_unlock.unwrap()
        }),
        ..vault_unlock_with_hello()
    };
    let json = serde_json::to_value(&touch_id).unwrap();
    assert_eq!(json["quick-unlock"]["mode"], "unlock-in-daemon");
    let line = serde_json::to_string(&touch_id).unwrap();
    assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), touch_id);
}

#[test]
fn a_quick_unlock_notice_and_the_restart_rule_have_a_stable_wire_form() {
    let expired = PromptRequest {
        quick_unlock: None,
        quick_unlock_notice: Some("Quick unlock turned off after 14 days.".into()),
        ..vault_unlock_with_hello()
    };
    let json = serde_json::to_value(&expired).unwrap();
    assert_eq!(json["quick-unlock-notice"], "Quick unlock turned off after 14 days.");
    let line = serde_json::to_string(&expired).unwrap();
    assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), expired);

    let restart = Action::EnableQuickUnlock {
        max_age_seconds: 3600,
        password_after_restart: true,
        login_password: false,
    };
    assert_eq!(
        serde_json::to_value(&restart).unwrap(),
        serde_json::json!({
            "type": "enable-quick-unlock",
            "max-age-seconds": 3600,
            "password-after-restart": true
        })
    );
    let login_password = Action::EnableQuickUnlock {
        max_age_seconds: 3600,
        password_after_restart: false,
        login_password: true,
    };
    let json = serde_json::to_value(&login_password).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "enable-quick-unlock",
            "max-age-seconds": 3600,
            "login-password": true
        })
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), login_password);
    let error = serde_json::from_str::<RequestBeforeQuickUnlock>(&line).unwrap_err();
    assert!(
        error.to_string().contains("unknown field `quick-unlock-notice`"),
        "(old prompter): expected it to refuse the notice | received: {error}"
    );
}

#[test]
fn an_unapproved_vault_source_has_a_stable_wire_form_that_old_prompters_refuse() {
    let changed = PromptRequest {
        quick_unlock: None,
        unapproved_source: Some(UnapprovedVaultSource {
            source: "evil.example (ana@example.com)".into(),
            approved: Some("vault.example.com (ana@example.com)".into()),
            identity: String::new(),
            audit_words: None,
            unverified: false,
        }),
        ..vault_unlock_with_hello()
    };
    let json = serde_json::to_value(&changed).unwrap();
    assert_eq!(
        json["unapproved-source"],
        serde_json::json!({
            "source": "evil.example (ana@example.com)",
            "approved": "vault.example.com (ana@example.com)"
        })
    );
    let line = serde_json::to_string(&changed).unwrap();
    assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), changed);

    let new = UnapprovedVaultSource {
        source: "~/work.kdbx".into(),
        approved: None,
        identity: String::new(),
        audit_words: None,
        unverified: false,
    };
    assert_eq!(serde_json::to_value(&new).unwrap(), serde_json::json!({ "source": "~/work.kdbx" }));

    let error = serde_json::from_str::<RequestBeforeQuickUnlock>(&line).unwrap_err();
    assert!(
        error.to_string().contains("unknown field `unapproved-source`"),
        "(old prompter): expected it to refuse the unapproved source | received: {error}"
    );
}

/// `PromptRequest` as the contract had it before `quick-unlock`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[expect(dead_code, reason = "only whether it reads matters")]
struct RequestBeforeQuickUnlock {
    version: u32,
    id: String,
    ask: Ask,
    subject: Subject,
    action: Action,
    origin: Origin,
    #[serde(default)]
    process: Option<Process>,
    #[serde(default)]
    retention: Option<RetentionChoices>,
    #[serde(default)]
    burst_seconds: Option<u32>,
    #[serde(default)]
    code_source: Option<CodeSource>,
    timeout_ms: u64,
}

#[test]
fn a_prompter_from_before_quick_unlock_refuses_the_field_and_reads_the_rest() {
    let json = serde_json::to_string(&vault_unlock_with_hello()).unwrap();
    let error = serde_json::from_str::<RequestBeforeQuickUnlock>(&json).unwrap_err();
    assert!(
        error.to_string().contains("unknown field `quick-unlock`"),
        "(old prompter): expected it to refuse the field | received: {error}"
    );
    let without = PromptRequest { quick_unlock: None, ..vault_unlock_with_hello() };
    let json = serde_json::to_string(&without).unwrap();
    serde_json::from_str::<RequestBeforeQuickUnlock>(&json).unwrap();
}

#[test]
fn minimal_request_omits_optional_fields() {
    let request = PromptRequest {
        ask: Ask::Confirm,
        action: Action::SshUnrecognized,
        origin: Origin::Local,
        process: None,
        retention: None,
        burst_seconds: None,
        ..login_request()
    };
    let json = serde_json::to_string(&request).unwrap();
    assert!(!json.contains("process"), "received: {json}");
    assert!(!json.contains("retention"), "received: {json}");
    assert!(!json.contains("burst"), "received: {json}");
    assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), request);
}

#[test]
fn unknown_fields_and_variants_are_rejected() {
    let error = read_message::<PromptResponse>(&mut Cursor::new(
        b"{\"id\":\"1\",\"decision\":\"approve\",\"extra\":true}\n".to_vec(),
    ))
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error.to_string().starts_with(
            "(prompt message): expected PromptResponse | received: unknown field `extra`"
        ),
        "received: {error}"
    );

    let error = read_message::<PromptResponse>(&mut Cursor::new(
        b"{\"id\":\"1\",\"decision\":\"maybe\"}\n".to_vec(),
    ))
    .unwrap_err();
    assert!(error.to_string().contains("unknown variant `maybe`"), "received: {error}");
}

#[test]
fn only_confirm_needs_no_secret() {
    assert!(!Ask::Confirm.needs_secret());
    assert!(Ask::Passphrase.needs_secret());
    assert!(Ask::MasterPassword.needs_secret());
    assert!(Ask::Code.needs_secret());
    assert!(Ask::Pin.needs_secret(), "(pin): expected a secret in the answer");
}

#[test]
fn a_pin_request_is_named_pin_on_the_wire() {
    let request = PromptRequest { ask: Ask::Pin, ..login_request() };

    let json = serde_json::to_string(&request).unwrap();

    assert!(json.contains(r#""ask":"pin""#), "(wire form): expected ask pin | received: {json}");
    assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), request);
}

#[test]
fn a_login_code_request_says_where_the_code_comes_from() {
    let request = PromptRequest {
        ask: Ask::Code,
        subject: Subject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        },
        action: Action::Login,
        code_source: Some(CodeSource::Email { address: Some("a***@example.com".into()) }),
        retention: None,
        burst_seconds: None,
        ..login_request()
    };

    let json = serde_json::to_string(&request).unwrap();

    assert!(json.contains(r#""ask":"code""#), "received: {json}");
    assert!(json.contains(r#""action":{"type":"login"}"#), "received: {json}");
    assert!(
        json.contains(r#""code-source":{"type":"email","address":"a***@example.com"}"#),
        "received: {json}"
    );
    assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), request);
}

#[test]
fn code_sources_have_stable_names() {
    let cases = [
        (CodeSource::Authenticator, r#"{"type":"authenticator"}"#),
        (CodeSource::Email { address: None }, r#"{"type":"email"}"#),
        (CodeSource::NewDevice, r#"{"type":"new-device"}"#),
        (CodeSource::YubiKey, r#"{"type":"yubikey"}"#),
        (
            CodeSource::SecurityKey { relying_party: "a.example".into() },
            r#"{"type":"security-key","relying-party":"a.example"}"#,
        ),
    ];
    for (source, json) in cases {
        assert_eq!(serde_json::to_string(&source).unwrap(), json);
        assert_eq!(serde_json::from_str::<CodeSource>(json).unwrap(), source);
    }
}
