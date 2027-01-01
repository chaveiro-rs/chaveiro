// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::sync::Arc;

use chaveiro_platform::tpm::{TpmFailure, TpmKeyDescription, TpmKeyStore};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Request, Response, SshKeySource};
use chaveiro_ssh::agent::Requester;
use chaveiro_ssh::tpm::testing::FakeTpmKeyStore;
use chaveiro_ssh::tpm::tpm_key_name;

use crate::control::respond;
use crate::daemon::tests::Sandbox;
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{
    DialogAnswer, ScriptedDialog, client_caller, config_text, expect_error, policy_audit_lines,
};

use super::*;

const PLAIN_CONFIG: &str = "# my agent\n[agent]\nprompter = \"{prompter}\"\n";

fn start(sandbox: &Sandbox, dialog: &ScriptedDialog, tpm: &Arc<FakeTpmKeyStore>) -> Daemon {
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        tpm: Some(Arc::clone(tpm) as Arc<dyn TpmKeyStore>),
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

fn ask(daemon: &Daemon, request: &Request) -> Response {
    let requester = Requester::default();
    respond(daemon.state(), request, &client_caller(&requester))
}

fn create_request(name: &str, pin: bool) -> Request {
    Request::SshTpmCreate { name: name.into(), pin }
}

fn provider_name(entry: &str) -> String {
    tpm_key_name(&account_name(), entry)
}

#[test]
fn creating_a_key_without_a_pin_asks_once_writes_the_entry_and_serves_the_key() {
    let sandbox = Sandbox::new("tpm-create", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &tpm);

    let response = ask(&daemon, &create_request("laptop", false));

    let Response::SshTpmCreated { key, pin } = response else {
        panic!("(response): expected SshTpmCreated | received: {response:?}");
    };
    assert!(!pin);
    assert_eq!((key.name.as_str(), key.source), ("laptop", SshKeySource::Tpm));
    assert_eq!(key.algorithm, "ECDSA P-256");
    assert!(key.public_key.starts_with("ecdsa-sha2-nistp256 "), "received: {}", key.public_key);
    assert_eq!(tpm.key_names(), [provider_name("laptop")]);
    let text = config_text(&sandbox);
    assert!(text.starts_with("# my agent\n"), "(file): expected comments kept | received: {text}");
    assert!(text.contains("[keys.laptop]\nsource = \"tpm\"\n"), "received: {text}");
    assert!(text.contains(&format!("key_name = \"{}\"", provider_name("laptop"))));
    assert!(!text.contains("pin"), "(file): expected no PIN in the entry | received: {text}");
    assert_eq!(daemon.state().agent.statuses().len(), 1, "(served keys): expected the new key");

    let shown = dialog.shown();
    assert_eq!(shown.len(), 1, "received: {shown:?}");
    assert_eq!(shown[0].ask, prompt::Ask::Confirm);
    assert_eq!(shown[0].action, prompt::Action::CreateTpmKey { pin: false, confirming_pin: false });
    let audit = policy_audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    for part in [r#""outcome":"allowed""#, r#""subject":"laptop""#, "created the TPM key"] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {}", audit[0]);
    }
}

#[test]
fn creating_a_key_with_a_pin_asks_for_it_twice_and_gives_it_to_the_tpm() {
    let sandbox = Sandbox::new("tpm-create-pin", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret("246813"),
        DialogAnswer::Secret("246813"),
    ]);
    let daemon = start(&sandbox, &dialog, &tpm);

    let response = ask(&daemon, &create_request("laptop", true));

    assert!(
        matches!(response, Response::SshTpmCreated { pin: true, .. }),
        "(response): expected a key with a PIN | received: {response:?}"
    );
    let shown = dialog.shown();
    assert_eq!(
        shown.iter().map(|request| (request.ask, request.action.clone())).collect::<Vec<_>>(),
        [
            (prompt::Ask::Pin, prompt::Action::CreateTpmKey { pin: true, confirming_pin: false }),
            (prompt::Ask::Pin, prompt::Action::CreateTpmKey { pin: true, confirming_pin: true }),
        ]
    );
    assert_eq!(
        tpm.pin_of(&provider_name("laptop")).as_deref(),
        Some("246813"),
        "(PIN the key was made with): expected the typed one"
    );
    let text = config_text(&sandbox);
    assert!(!text.contains("246813"), "(file): expected the PIN nowhere in it | received: {text}");
    let audit = policy_audit_lines(&sandbox).join("\n");
    assert!(
        !audit.contains("246813"),
        "(audit): expected the PIN nowhere in it | received: {audit}"
    );
}

#[test]
fn a_pin_typed_differently_the_second_time_is_asked_again_and_never_used() {
    let sandbox = Sandbox::new("tpm-create-pin-mismatch", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret("246813"),
        DialogAnswer::Secret("246814"),
        DialogAnswer::Secret("246813"),
    ]);
    let daemon = start(&sandbox, &dialog, &tpm);

    let response = ask(&daemon, &create_request("laptop", true));

    assert!(matches!(response, Response::SshTpmCreated { .. }), "received: {response:?}");
    assert_eq!(dialog.shown().len(), 2, "(dialogs): the repeat is one dialog with a retry");
    assert_eq!(tpm.pin_of(&provider_name("laptop")).as_deref(), Some("246813"));
}

#[test]
fn a_pin_that_never_matches_creates_nothing() {
    let sandbox = Sandbox::new("tpm-create-pin-never", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret("246813"),
        DialogAnswer::Secret("1"),
        DialogAnswer::Secret("2"),
        DialogAnswer::Secret("3"),
        DialogAnswer::Secret("4"),
    ]);
    let daemon = start(&sandbox, &dialog, &tpm);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &create_request("laptop", true));

    expect_error(&response, ErrorCode::NotApproved, "too-many-attempts");
    assert!(
        tpm.key_names().is_empty(),
        "(TPM keys): expected none | received: {:?}",
        tpm.key_names()
    );
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn a_new_pin_shorter_than_six_characters_is_asked_again_and_an_empty_one_never_makes_a_key() {
    let sandbox = Sandbox::new("tpm-create-pin-short", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    // Five characters of two bytes each are five characters.
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(""),
        DialogAnswer::Secret("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"),
        DialogAnswer::Secret("246813"),
        DialogAnswer::Secret("246813"),
    ]);
    let daemon = start(&sandbox, &dialog, &tpm);

    let response = ask(&daemon, &create_request("laptop", true));

    assert!(
        matches!(response, Response::SshTpmCreated { pin: true, .. }),
        "(response): expected a key with a PIN | received: {response:?}"
    );
    assert_eq!(
        dialog.refusals(),
        [prompt::Rejection::TypePin.english(), prompt::Rejection::PinTooShort.english()],
        "(lines of the first PIN dialog)"
    );
    assert_eq!(tpm.pin_of(&provider_name("laptop")).as_deref(), Some("246813"));
}

#[test]
fn a_denied_or_unanswered_creation_makes_nothing_and_writes_nothing() {
    for (label, answer, reason) in [
        ("tpm-create-deny", DialogAnswer::Deny, "user-denied"),
        ("tpm-create-timeout", DialogAnswer::Silence, "timeout"),
    ] {
        let sandbox = Sandbox::new(label, PLAIN_CONFIG);
        let tpm = Arc::new(FakeTpmKeyStore::new());
        let dialog = ScriptedDialog::answering(&[answer]);
        let daemon = start(&sandbox, &dialog, &tpm);
        let before = config_text(&sandbox);

        let response = ask(&daemon, &create_request("laptop", false));

        expect_error(&response, ErrorCode::NotApproved, reason);
        assert!(tpm.key_names().is_empty(), "({label}): expected no key in the TPM");
        assert_eq!(config_text(&sandbox), before, "({label}): expected the file untouched");
        let audit = policy_audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "({label}): expected one record | received: {audit:?}");
        assert!(audit[0].contains(&format!(r#""reason":"{reason}""#)), "received: {}", audit[0]);
    }
}

#[test]
fn without_a_tpm_the_request_is_refused_with_the_reason_before_any_dialog() {
    let sandbox = Sandbox::new("tpm-create-no-tpm", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::without_tpm(
        "(Microsoft Platform Crypto Provider): expected a TPM 2.0 | received: the provider does \
         not open (HRESULT 0x80090030)",
    ));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &tpm);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &create_request("laptop", false));

    expect_error(&response, ErrorCode::Failed, "no-tpm");
    let Response::Error(error) = response else { unreachable!() };
    assert!(
        error.message.contains("expected a TPM 2.0") && error.message.contains("0x80090030"),
        "(message): expected the reason the TPM is missing | received: {}",
        error.message
    );
    assert!(dialog.shown().is_empty(), "(dialogs): expected none | received: {:?}", dialog.shown());
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn a_name_that_is_taken_or_not_a_plain_name_is_refused_before_any_dialog() {
    let config = format!(
        "{PLAIN_CONFIG}\n[keys.laptop]\nsource = \"tpm\"\nkey_name = \"chaveiro-ssh-x-laptop\"\npublic_key = \"ecdsa-sha2-nistp256 AAAA\"\n"
    );
    for (index, (name, reason)) in
        [("laptop", "entry-exists"), ("my key", "invalid-name"), ("a.b", "invalid-name")]
            .into_iter()
            .enumerate()
    {
        let sandbox = Sandbox::new(&format!("tpm-create-name-{index}"), &config);
        let tpm = Arc::new(FakeTpmKeyStore::new());
        let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
        let daemon = start(&sandbox, &dialog, &tpm);

        let response = ask(&daemon, &create_request(name, false));

        match &response {
            Response::Error(error) => assert_eq!(
                error.reason.as_deref(),
                Some(reason),
                "({name:?}): expected {reason} | received: {error:?}"
            ),
            other => panic!("({name:?}): expected an error | received: {other:?}"),
        }
        assert!(dialog.shown().is_empty(), "({name:?}): expected no dialog");
        assert!(tpm.key_names().is_empty(), "({name:?}): expected no key made");
    }
}

#[test]
fn a_key_the_provider_already_holds_under_the_name_is_left_alone() {
    let sandbox = Sandbox::new("tpm-create-leftover", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    tpm.create_key(&provider_name("laptop"), None).unwrap();
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &tpm);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &create_request("laptop", false));

    expect_error(&response, ErrorCode::Failed, "tpm-key-exists");
    assert!(dialog.shown().is_empty(), "(dialogs): expected none | received: {:?}", dialog.shown());
    assert_eq!(tpm.key_names(), [provider_name("laptop")], "(TPM keys): expected the old key kept");
    assert!(tpm.deleted_key_names().is_empty(), "(deleted): expected none");
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn a_provider_that_makes_an_exportable_key_is_refused_and_the_key_deleted() {
    let sandbox = Sandbox::new("tpm-create-exportable", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    tpm.make_keys_with_export_policy(chaveiro_ssh::tpm::testing::EXPORTABLE);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &tpm);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &create_request("laptop", false));

    expect_error(&response, ErrorCode::Failed, "tpm-key-refused");
    assert!(tpm.key_names().is_empty(), "(TPM keys): expected the exportable key deleted");
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn a_file_edited_while_the_dialog_was_open_is_not_overwritten_and_the_key_goes_again() {
    let sandbox = Sandbox::new("tpm-create-raced", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let path = sandbox.options.config_file.clone();
    let edited = format!("{PLAIN_CONFIG}# edited by hand\n");
    let daemon = start(&sandbox, &dialog, &tpm);
    {
        let edited = edited.clone();
        dialog.while_open(move || fs::write(&path, edited).unwrap());
    }

    let response = ask(&daemon, &create_request("laptop", false));

    expect_error(&response, ErrorCode::Failed, "config-changed");
    assert_eq!(config_text(&sandbox), edited, "(file): expected the hand edit kept");
    assert!(tpm.key_names().is_empty(), "(TPM keys): expected the new key deleted again");
    assert_eq!(tpm.deleted_key_names(), [provider_name("laptop")]);
}

/// A TPM that makes keys and then deletes none.
struct TpmThatDeletesNothing(FakeTpmKeyStore);

impl TpmKeyStore for TpmThatDeletesNothing {
    fn create_key(
        &self,
        key_name: &str,
        pin: Option<&str>,
    ) -> Result<TpmKeyDescription, TpmFailure> {
        self.0.create_key(key_name, pin)
    }

    fn open_key(&self, key_name: &str) -> Result<TpmKeyDescription, TpmFailure> {
        self.0.open_key(key_name)
    }

    fn sign_digest(
        &self,
        key_name: &str,
        digest: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, TpmFailure> {
        self.0.sign_digest(key_name, digest, pin)
    }

    fn delete_key(&self, _key_name: &str) -> Result<(), TpmFailure> {
        Err(TpmFailure::LockedOut)
    }
}

/// A key left behind takes its name: the next try is refused because the key exists, so the
/// first refusal has to say where it came from.
#[test]
fn a_new_key_that_could_not_be_deleted_again_is_named_in_the_refusal() {
    let sandbox = Sandbox::new("tpm-create-stranded", PLAIN_CONFIG);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        tpm: Some(Arc::new(TpmThatDeletesNothing(FakeTpmKeyStore::new()))),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let path = sandbox.options.config_file.clone();
    dialog.while_open(move || fs::write(&path, format!("{PLAIN_CONFIG}# edited\n")).unwrap());

    let response = ask(&daemon, &create_request("laptop", false));

    expect_error(&response, ErrorCode::Failed, "config-changed");
    let Response::Error(error) = response else { unreachable!("checked above") };
    let expected = format!("The key {}, made for this entry, could not", provider_name("laptop"));
    assert!(
        error.message.contains(&expected),
        "(refusal): expected {expected:?} | received: {}",
        error.message
    );
}

#[test]
fn a_file_edited_since_the_agent_loaded_it_refuses_before_any_dialog() {
    let sandbox = Sandbox::new("tpm-create-stale", PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &tpm);
    fs::write(&sandbox.options.config_file, format!("{PLAIN_CONFIG}# later\n")).unwrap();

    let response = ask(&daemon, &create_request("laptop", false));

    expect_error(&response, ErrorCode::Failed, "config-changed");
    assert!(dialog.shown().is_empty());
}

/// A daemon that serves one TPM key, `laptop`, made through the request.
fn daemon_with_a_key(
    label: &str,
    answers: &[DialogAnswer],
) -> (Sandbox, Arc<FakeTpmKeyStore>, ScriptedDialog, Daemon) {
    let sandbox = Sandbox::new(label, PLAIN_CONFIG);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(answers);
    let daemon = start(&sandbox, &dialog, &tpm);
    let made = ask(&daemon, &create_request("laptop", false));
    assert!(matches!(made, Response::SshTpmCreated { .. }), "(setup): received: {made:?}");
    (sandbox, tpm, dialog, daemon)
}

#[test]
fn deleting_a_key_asks_deletes_it_from_the_tpm_and_removes_its_entry() {
    let (sandbox, tpm, dialog, daemon) =
        daemon_with_a_key("tpm-delete", &[DialogAnswer::Approve, DialogAnswer::Approve]);
    let fingerprint = daemon.state().agent.statuses()[0].public.fingerprint.clone();

    let response = ask(&daemon, &Request::SshTpmDelete { name: "laptop".into() });

    assert_eq!(
        response,
        Response::SshTpmDeleted {
            name: "laptop".into(),
            fingerprint: fingerprint.clone(),
            kept_key_name: None
        }
    );
    assert!(tpm.key_names().is_empty(), "(TPM keys): expected none");
    assert_eq!(tpm.deleted_key_names(), [provider_name("laptop")]);
    let text = config_text(&sandbox);
    assert!(!text.contains("laptop"), "(file): expected the entry gone | received: {text}");
    assert!(text.starts_with("# my agent\n"), "(file): expected comments kept | received: {text}");
    assert!(daemon.state().agent.statuses().is_empty(), "(served keys): expected none");
    let shown = dialog.shown();
    let asked = shown.last().unwrap();
    assert_eq!(
        (asked.ask, &asked.action),
        (prompt::Ask::Confirm, &prompt::Action::DeleteTpmKey { key_stays: false })
    );
    assert!(matches!(
        &asked.subject,
        prompt::Subject::SshKey { fingerprint: shown, source: prompt::KeySource::Tpm, .. } if *shown == fingerprint
    ));
    let audit = policy_audit_lines(&sandbox);
    assert!(audit.last().unwrap().contains("deleted the TPM key"), "received: {audit:?}");
}

#[test]
fn a_denied_deletion_keeps_the_key_and_the_entry() {
    let (sandbox, tpm, _dialog, daemon) =
        daemon_with_a_key("tpm-delete-deny", &[DialogAnswer::Approve, DialogAnswer::Deny]);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &Request::SshTpmDelete { name: "laptop".into() });

    expect_error(&response, ErrorCode::NotApproved, "user-denied");
    assert_eq!(tpm.key_names(), [provider_name("laptop")]);
    assert_eq!(config_text(&sandbox), before);
    assert_eq!(daemon.state().agent.statuses().len(), 1);
}

#[test]
fn only_a_tpm_entry_can_be_deleted() {
    let config = format!("{PLAIN_CONFIG}\n[keys.work]\npath = \"~/id_ed25519\"\n");
    let sandbox = Sandbox::new("tpm-delete-not-tpm", &config);
    let tpm = Arc::new(FakeTpmKeyStore::new());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &tpm);
    let before = config_text(&sandbox);

    // A key file's entry is removed without the TPM; see `file_keys`.
    let response = ask(&daemon, &Request::SshTpmDelete { name: "nobody".into() });
    expect_error(&response, ErrorCode::UnknownKey, "unknown-key");
    assert!(dialog.shown().is_empty());
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn an_entry_whose_key_is_gone_from_the_tpm_can_still_be_removed() {
    let (sandbox, tpm, _dialog, daemon) =
        daemon_with_a_key("tpm-delete-gone", &[DialogAnswer::Approve, DialogAnswer::Approve]);
    tpm.delete_key(&provider_name("laptop")).unwrap();

    let response = ask(&daemon, &Request::SshTpmDelete { name: "laptop".into() });

    assert!(matches!(response, Response::SshTpmDeleted { .. }), "received: {response:?}");
    assert!(!config_text(&sandbox).contains("laptop"));
}

#[test]
fn an_entry_whose_name_the_tpm_gave_to_another_key_is_removed_and_the_other_key_stays() {
    // The key was deleted and made again under the same name: what the TPM holds is not the
    // key the entry lists, and nothing could bring it back once deleted.
    let (sandbox, tpm, dialog, daemon) =
        daemon_with_a_key("tpm-delete-replaced", &[DialogAnswer::Approve, DialogAnswer::Approve]);
    let fingerprint = daemon.state().agent.statuses()[0].public.fingerprint.clone();
    tpm.replace_the_key_named(&provider_name("laptop"));

    let response = ask(&daemon, &Request::SshTpmDelete { name: "laptop".into() });

    assert_eq!(
        response,
        Response::SshTpmDeleted {
            name: "laptop".into(),
            fingerprint,
            kept_key_name: Some(provider_name("laptop")),
        },
        "(delete of an entry whose key was replaced)"
    );
    assert_eq!(
        tpm.key_names(),
        [provider_name("laptop")],
        "(TPM keys): expected the other key kept"
    );
    assert!(
        tpm.deleted_key_names().is_empty(),
        "(TPM deletions): expected none | received: {:?}",
        tpm.deleted_key_names()
    );
    assert!(!config_text(&sandbox).contains("laptop"), "(file): expected the entry gone");
    let shown = dialog.shown();
    assert_eq!(
        shown.last().unwrap().action,
        prompt::Action::DeleteTpmKey { key_stays: true },
        "(dialog): expected it to say the key stays"
    );
    let audit = policy_audit_lines(&sandbox);
    assert!(audit.last().unwrap().contains("stays"), "(audit): received: {audit:?}");
}

#[test]
fn a_key_replaced_while_the_dialog_is_open_is_not_deleted() {
    let (sandbox, tpm, dialog, daemon) =
        daemon_with_a_key("tpm-delete-swapped", &[DialogAnswer::Approve, DialogAnswer::Approve]);
    let before = config_text(&sandbox);
    let in_the_dialog = Arc::clone(&tpm);
    let key_name = provider_name("laptop");
    dialog.while_open(move || in_the_dialog.replace_the_key_named(&key_name));

    let response = ask(&daemon, &Request::SshTpmDelete { name: "laptop".into() });

    expect_error(&response, ErrorCode::Failed, "tpm-key-changed");
    assert_eq!(tpm.key_names(), [provider_name("laptop")]);
    assert!(
        tpm.deleted_key_names().is_empty(),
        "(TPM deletions): expected none | received: {:?}",
        tpm.deleted_key_names()
    );
    assert_eq!(config_text(&sandbox), before, "(file): expected the entry kept");
}

#[test]
fn a_copied_entry_cannot_delete_the_key_of_the_original() {
    let (sandbox, tpm, dialog, daemon) =
        daemon_with_a_key("tpm-delete-copied", &[DialogAnswer::Approve, DialogAnswer::Approve]);
    // [keys.laptop] copied to [keys.copy], as someone moving a configuration might.
    let original = config_text(&sandbox);
    let entry = &original[original.find("[keys.laptop]").unwrap()..];
    let copied = format!("{original}\n{}", entry.replace("[keys.laptop]", "[keys.copy]"));

    // The file does not load: two entries may not name one provider key.
    assert!(
        copied.parse::<Config>().is_err(),
        "(configuration): expected the copy refused | received it loading"
    );
    // And an agent that finds the file so refuses to remove either entry from it.
    fs::write(&sandbox.options.config_file, &copied).unwrap();
    let response = ask(&daemon, &Request::SshTpmDelete { name: "copy".into() });

    expect_error(&response, ErrorCode::Failed, "config-changed");
    assert_eq!(tpm.key_names(), [provider_name("laptop")]);
    assert!(
        tpm.deleted_key_names().is_empty(),
        "(TPM deletions): expected none | received: {:?}",
        tpm.deleted_key_names()
    );
    assert_eq!(dialog.shown().len(), 1, "(dialogs): expected only the one that made the key");
}

#[test]
fn deleting_without_a_tpm_is_refused_and_keeps_the_entry() {
    // The entry was written on a machine that had a TPM; this one has none.
    let elsewhere = FakeTpmKeyStore::new();
    let made = create_tpm_key(&elsewhere, &provider_name("laptop"), None).unwrap();
    let line = made.public.authorized_keys_line("laptop").unwrap();
    let config = format!(
        "{PLAIN_CONFIG}\n[keys.laptop]\nsource = \"tpm\"\nkey_name = \"{}\"\npublic_key = \"{line}\"\n",
        provider_name("laptop")
    );
    let sandbox = Sandbox::new("tpm-delete-no-tpm", &config);
    let before = config_text(&sandbox);
    let tpm = Arc::new(FakeTpmKeyStore::without_tpm(
        "(Microsoft Platform Crypto Provider): expected a TPM 2.0 | received: the provider does not open",
    ));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog, &tpm);

    let response = ask(&daemon, &Request::SshTpmDelete { name: "laptop".into() });

    expect_error(&response, ErrorCode::Failed, "no-tpm");
    assert!(dialog.shown().is_empty());
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn a_tpm_failure_is_named_in_the_log_by_its_kind() {
    for (failure, reason) in [
        (TpmFailure::NoTpm("none".into()), "no-tpm"),
        (TpmFailure::KeyExists, "tpm-key-exists"),
        (TpmFailure::KeyMissing, "tpm-key-missing"),
        (TpmFailure::Malformed("exportable".into()), "tpm-key-refused"),
        (TpmFailure::LockedOut, "tpm-failed"),
    ] {
        let refused = refused_by_tpm(&failure);
        assert_eq!(
            refused.error.reason.as_deref(),
            Some(reason),
            "({failure:?}): expected {reason} | received: {:?}",
            refused.error
        );
    }
}
