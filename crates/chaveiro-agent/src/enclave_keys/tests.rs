// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::sync::Arc;

use chaveiro_platform::enclave_key::{EnclaveAccess, EnclaveKeys};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Request, Response, SshEnclaveAccess, SshKeySource};
use chaveiro_ssh::agent::Requester;
use chaveiro_ssh::enclave::testing::FakeEnclaveKeys;

use crate::control::{Caller, respond};
use crate::daemon::tests::Sandbox;
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{DialogAnswer, ScriptedDialog};

const PLAIN_CONFIG: &str = "# my agent\n[agent]\nprompter = \"{prompter}\"\n";

fn start(sandbox: &Sandbox, dialog: &ScriptedDialog, enclave: &Arc<FakeEnclaveKeys>) -> Daemon {
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        enclave: Some(Arc::clone(enclave) as Arc<dyn EnclaveKeys>),
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

fn ask(daemon: &Daemon, request: &Request) -> Response {
    let requester = Requester::default();
    let caller = Caller {
        requester: &requester,
        hung_up: &|| false,
        terminal: None,
        window: false,
        vault: None,
        audit_vault: None,
    };
    respond(daemon.state(), request, &caller)
}

fn create_request(name: &str, access: SshEnclaveAccess) -> Request {
    Request::SshEnclaveCreate { name: name.into(), access }
}

fn config_text(sandbox: &Sandbox) -> String {
    fs::read_to_string(&sandbox.options.config_file).unwrap()
}

fn audit_lines(sandbox: &Sandbox) -> Vec<String> {
    fs::read_to_string(sandbox.options.paths.audit_log())
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains(r#""action":"policy""#))
        .map(str::to_owned)
        .collect()
}

fn expect_error(response: &Response, code: ErrorCode, reason: &str) {
    match response {
        Response::Error(error) => assert_eq!(
            (error.code, error.reason.as_deref()),
            (code, Some(reason)),
            "(error): expected {code:?} with reason {reason} | received: {error:?}"
        ),
        other => panic!("(response): expected an error {code:?} | received: {other:?}"),
    }
}

#[test]
fn creating_a_key_asks_once_writes_the_entry_and_serves_the_key() {
    let sandbox = Sandbox::new("enclave-create", PLAIN_CONFIG);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &enclave);

    let response = ask(&daemon, &create_request("mac", SshEnclaveAccess::Presence));

    let Response::SshEnclaveCreated { key, access } = response else {
        panic!("(response): expected SshEnclaveCreated | received: {response:?}");
    };
    assert_eq!(access, SshEnclaveAccess::Presence);
    assert_eq!((key.name.as_str(), key.source), ("mac", SshKeySource::SecureEnclave));
    assert_eq!(key.algorithm, "ECDSA P-256");
    assert!(key.public_key.starts_with("ecdsa-sha2-nistp256 "), "received: {}", key.public_key);
    assert_eq!(enclave.accesses(), [EnclaveAccess::UserPresence]);
    let text = config_text(&sandbox);
    assert!(text.starts_with("# my agent\n"), "(file): expected comments kept | received: {text}");
    assert!(
        text.contains("[keys.mac]\nsource = \"secure-enclave\"\nblob = \""),
        "received: {text}"
    );
    assert!(
        !text.contains("access") && !text.contains("presence"),
        "(file): expected the access control left to the blob | received: {text}"
    );
    assert_eq!(daemon.state().agent.statuses().len(), 1, "(served keys): expected the new key");

    let shown = dialog.shown();
    assert_eq!(shown.len(), 1, "received: {shown:?}");
    assert_eq!(shown[0].ask, prompt::Ask::Confirm);
    assert_eq!(
        shown[0].action,
        prompt::Action::CreateEnclaveKey { access: prompt::EnclaveAccess::Presence }
    );
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    for part in [r#""outcome":"allowed""#, r#""subject":"mac""#, "created the Secure Enclave key"] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {}", audit[0]);
    }
}

#[test]
fn a_key_made_for_biometry_is_made_with_it_and_the_dialog_says_so() {
    let sandbox = Sandbox::new("enclave-create-biometry", PLAIN_CONFIG);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &enclave);

    let response = ask(&daemon, &create_request("mac", SshEnclaveAccess::Biometry));

    assert!(
        matches!(response, Response::SshEnclaveCreated { access: SshEnclaveAccess::Biometry, .. }),
        "(response): expected a key made for biometry | received: {response:?}"
    );
    assert_eq!(enclave.accesses(), [EnclaveAccess::BiometryCurrentSet]);
    assert_eq!(
        dialog.shown()[0].action,
        prompt::Action::CreateEnclaveKey { access: prompt::EnclaveAccess::Biometry }
    );
}

#[test]
fn a_created_key_is_served_again_after_a_reload_from_its_blob_alone() {
    let sandbox = Sandbox::new("enclave-create-reload", PLAIN_CONFIG);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &enclave);
    let made = ask(&daemon, &create_request("mac", SshEnclaveAccess::Presence));
    let Response::SshEnclaveCreated { key, .. } = made else {
        panic!("(setup): expected SshEnclaveCreated | received: {made:?}");
    };

    let reloaded = ask(&daemon, &Request::Reload);

    assert!(matches!(reloaded, Response::Reloaded { .. }), "received: {reloaded:?}");
    let served = daemon.state().agent.statuses();
    assert_eq!(served.len(), 1, "(served keys): expected the key after a reload");
    assert_eq!(served[0].public.fingerprint, key.fingerprint);
    assert!(enclave.signed().is_empty(), "(signatures): expected none, loading asks no prompt");
}

#[test]
fn a_denied_creation_makes_no_key_and_writes_no_entry() {
    let sandbox = Sandbox::new("enclave-create-deny", PLAIN_CONFIG);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog, &enclave);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &create_request("mac", SshEnclaveAccess::Presence));

    expect_error(&response, ErrorCode::NotApproved, "user-denied");
    assert_eq!(enclave.key_count(), 0, "(enclave keys): expected none made");
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn a_mac_without_a_secure_enclave_is_refused_with_its_reason_and_nothing_is_written() {
    let sandbox = Sandbox::new("enclave-create-none", PLAIN_CONFIG);
    let enclave = Arc::new(FakeEnclaveKeys::without_enclave(
        "(Secure Enclave key): expected a Mac with a Secure Enclave | received: none on test",
    ));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &enclave);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &create_request("mac", SshEnclaveAccess::Presence));

    expect_error(&response, ErrorCode::Failed, "no-enclave");
    let Response::Error(error) = &response else { unreachable!() };
    assert!(
        error.message.contains("expected a Mac with a Secure Enclave"),
        "(message): expected the enclave's reason | received: {}",
        error.message
    );
    // Only making the key can tell that this Mac has no enclave, so the person was asked.
    assert_eq!(dialog.shown().len(), 1, "(dialog): expected the one question");
    assert_eq!(config_text(&sandbox), before);
    assert!(daemon.state().agent.statuses().is_empty(), "(served keys): expected none");
}

#[test]
fn a_key_the_enclave_cannot_give_back_is_refused_and_not_listed() {
    let sandbox = Sandbox::new("enclave-create-unreadable", PLAIN_CONFIG);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    enclave.make_blobs_that_give_back_another_key();
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &enclave);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &create_request("mac", SshEnclaveAccess::Presence));

    expect_error(&response, ErrorCode::Failed, "enclave-failed");
    assert_eq!(config_text(&sandbox), before);
    assert!(daemon.state().agent.statuses().is_empty(), "(served keys): expected none");
}

#[test]
fn a_taken_or_unsafe_name_is_refused_without_a_dialog() {
    let config = format!("{PLAIN_CONFIG}\n[keys.work]\npath = \"~/id_ed25519\"\n");
    let sandbox = Sandbox::new("enclave-create-name", &config);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &enclave);

    for name in ["work", "a b", ""] {
        let response = ask(&daemon, &create_request(name, SshEnclaveAccess::Presence));
        assert!(
            matches!(response, Response::Error(_)),
            "({name:?}): expected a refusal | received: {response:?}"
        );
    }
    assert!(dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(enclave.key_count(), 0, "(enclave keys): expected none made");
}

/// A daemon that serves one Secure Enclave key, `mac`, made through the request.
fn daemon_with_a_key(
    label: &str,
    answers: &[DialogAnswer],
) -> (Sandbox, Arc<FakeEnclaveKeys>, ScriptedDialog, Daemon) {
    let sandbox = Sandbox::new(label, PLAIN_CONFIG);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let dialog = ScriptedDialog::answering(answers);
    let daemon = start(&sandbox, &dialog, &enclave);
    let made = ask(&daemon, &create_request("mac", SshEnclaveAccess::Presence));
    assert!(matches!(made, Response::SshEnclaveCreated { .. }), "(setup): received: {made:?}");
    (sandbox, enclave, dialog, daemon)
}

#[test]
fn deleting_a_key_asks_and_removes_its_entry_with_the_tpm_request() {
    let (sandbox, enclave, dialog, daemon) =
        daemon_with_a_key("enclave-delete", &[DialogAnswer::Approve, DialogAnswer::Approve]);
    let fingerprint = daemon.state().agent.statuses()[0].public.fingerprint.clone();

    let response = ask(&daemon, &Request::SshTpmDelete { name: "mac".into() });

    assert_eq!(
        response,
        Response::SshEnclaveDeleted { name: "mac".into(), fingerprint: fingerprint.clone() }
    );
    let text = config_text(&sandbox);
    // The entry's own table and fields, not the word: the file may name a path with "mac".
    assert!(
        !text.contains("[keys.mac]") && !text.contains("secure-enclave"),
        "(file): expected the entry gone | received: {text}"
    );
    assert!(text.starts_with("# my agent\n"), "(file): expected comments kept | received: {text}");
    assert!(daemon.state().agent.statuses().is_empty(), "(served keys): expected none");
    assert_eq!(enclave.key_count(), 1, "(enclave): expected it untouched, it keeps no key");
    let shown = dialog.shown();
    let asked = shown.last().unwrap();
    assert_eq!(
        (asked.ask, &asked.action),
        (prompt::Ask::Confirm, &prompt::Action::DeleteEnclaveKey)
    );
    assert!(matches!(
        &asked.subject,
        prompt::Subject::SshKey { fingerprint: shown, source: prompt::KeySource::SecureEnclave, .. }
            if *shown == fingerprint
    ));
    let audit = audit_lines(&sandbox);
    assert!(
        audit.last().unwrap().contains("removed the entry of the Secure Enclave key"),
        "received: {audit:?}"
    );
}

#[test]
fn a_denied_deletion_keeps_the_entry() {
    let (sandbox, _enclave, _dialog, daemon) =
        daemon_with_a_key("enclave-delete-deny", &[DialogAnswer::Approve, DialogAnswer::Deny]);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &Request::SshTpmDelete { name: "mac".into() });

    expect_error(&response, ErrorCode::NotApproved, "user-denied");
    assert_eq!(config_text(&sandbox), before);
    assert_eq!(daemon.state().agent.statuses().len(), 1);
}

#[test]
fn an_entry_this_mac_cannot_load_can_still_be_removed() {
    let (sandbox, enclave, _dialog, daemon) = daemon_with_a_key(
        "enclave-delete-foreign",
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    // As the entry would be on another Mac: the enclave takes no blob of it.
    enclave.reject_every_blob();

    let response = ask(&daemon, &Request::SshTpmDelete { name: "mac".into() });

    assert!(matches!(response, Response::SshEnclaveDeleted { .. }), "received: {response:?}");
    let text = config_text(&sandbox);
    assert!(
        !text.contains("[keys.mac]") && !text.contains("secure-enclave"),
        "(file): expected the entry gone | received: {text}"
    );
}

#[test]
fn an_unknown_name_is_refused_as_one_without_a_dialog() {
    let config = format!("{PLAIN_CONFIG}\n[keys.work]\npath = \"~/id_ed25519\"\n");
    let sandbox = Sandbox::new("enclave-delete-unknown", &config);
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &enclave);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &Request::SshTpmDelete { name: "nobody".into() });

    expect_error(&response, ErrorCode::UnknownKey, "unknown-key");
    assert!(dialog.shown().is_empty());
    assert_eq!(config_text(&sandbox), before);
}
