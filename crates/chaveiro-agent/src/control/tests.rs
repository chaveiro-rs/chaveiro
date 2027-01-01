// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_proto::{
    CallError, Event, ProblemKind, SecretText, TerminalAnswer, TerminalAsk, VaultFieldValue,
    VaultStatus,
};
use chaveiro_ssh::agent::KeyState;
use chaveiro_vault::model::{FieldKind, FieldSummary, SecretField};

use super::*;
use crate::daemon::Daemon;
use crate::daemon::tests::{
    PASSPHRASE_SCRIPT, Sandbox, VAULT_SECTION, config_with_key, scripted, start_with_vault,
};
use crate::test_support::audit_lines;
use crate::vault::tests::{FakeVaultAccount, login_item};

mod vault_fields;
mod vault_session;
mod watchers;
mod window;

pub(super) fn refusal(result: Result<Response, CallError>) -> ControlError {
    match result {
        Err(CallError::Refused(error)) => error,
        other => panic!("expected a refusal | received: {other:?}"),
    }
}

/// Someone at the client's terminal, who types `typed` in turn and then refuses. Keeps
/// every ask shown.
pub(super) struct TypingUser {
    typed: VecDeque<String>,
    pub(super) asked: Vec<TerminalAsk>,
}

impl TypingUser {
    pub(super) fn typing(typed: &[&str]) -> Self {
        Self { typed: typed.iter().map(|&text| text.to_owned()).collect(), asked: Vec::new() }
    }

    pub(super) fn call(
        &mut self,
        control: &mut chaveiro_proto::Client<Stream>,
        request: &Request,
    ) -> Result<Response, CallError> {
        // This user answers at once, so whether the daemon gave up never matters.
        control.call_answering(request, &|_| false, &mut |ask, _| {
            self.asked.push(ask.clone());
            self.typed.pop_front().map_or(TerminalAnswer::Refused, |typed| TerminalAnswer::Secret {
                secret: SecretText::new(typed),
            })
        })
    }

    pub(super) fn rejections(&self) -> Vec<Option<&str>> {
        self.asked.iter().map(|ask| ask.rejected.as_deref()).collect()
    }
}

#[test]
fn reload_applies_a_new_configuration_and_refuses_a_broken_one() {
    let sandbox = Sandbox::new("control-reload", &config_with_key("work"));
    let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let mut control = sandbox.control();
    assert_eq!(sandbox.sign_a_file()[0], 14);

    // A second name for the same file, a key that does not load, and new settings. The
    // longer burst loosens, so the scripted dialog approves it.
    sandbox.write_config(&format!(
        "{}\n[keys.gone]\npath = \"~/no-such-file\"\n",
        config_with_key("work").replace("[agent]", "[agent]\nburst = \"45s\"")
    ));
    let Response::Reloaded { keys, problems } = control.call(&Request::Reload).unwrap() else {
        panic!("expected a reload");
    };
    assert_eq!(keys, 1);
    assert_eq!(problems.len(), 1, "received: {problems:?}");
    assert_eq!(problems[0].subject, "gone");
    assert_eq!(daemon.agent().settings().burst.as_secs(), 45);
    // The key that is in both configurations stayed unlocked.
    assert_eq!(daemon.agent().statuses().len(), 1);
    assert!(matches!(daemon.agent().statuses()[0].state, KeyState::Unlocked { .. }));

    // A broken file changes nothing and says what is wrong with it.
    sandbox.write_config("[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\n");
    let error = refusal(control.call(&Request::Reload));
    assert_eq!(error.code, ErrorCode::InvalidConfiguration);
    assert!(error.message.contains("keys.work.gate"), "received: {error}");
    assert!(error.message.ends_with("keeps the configuration it had."), "received: {error}");
    assert_eq!(daemon.agent().settings().burst.as_secs(), 45);
    assert_eq!(daemon.agent().statuses().len(), 1);
}

#[test]
fn reload_reports_a_prompter_change_that_needs_a_restart() {
    let sandbox = Sandbox::new("control-prompter", &config_with_key("work"));
    // A prompter nobody approved is asked about first, in the dialog that is running.
    let _daemon = Daemon::start_with(&sandbox.options, scripted("approve")).unwrap();
    sandbox.write_config("[agent]\nprompter = \"~/another-prompter\"\n");
    let Response::Reloaded { keys, problems } = sandbox.control().call(&Request::Reload).unwrap()
    else {
        panic!("expected a reload");
    };
    assert_eq!(keys, 0);
    assert_eq!(problems.len(), 1, "received: {problems:?}");
    assert_eq!(problems[0].subject, "agent.prompter");
    assert_eq!(problems[0].kind, Some(ProblemKind::Agent));
    assert!(problems[0].message.contains("until it is restarted"), "{}", problems[0].message);
}

#[test]
fn audit_tail_returns_the_newest_records_oldest_first() {
    let sandbox = Sandbox::new("control-audit", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let mut control = sandbox.control();
    for _ in 0..3 {
        assert_eq!(sandbox.sign_a_file()[0], 14);
    }
    let Response::AuditTail { records } = control.call(&Request::AuditTail { limit: 2 }).unwrap()
    else {
        panic!("expected audit records");
    };
    assert_eq!(records.len(), 2);
    assert!(records[0].time <= records[1].time);
    // The first of the three, the one approved with the passphrase, is not among them.
    for record in &records {
        assert_eq!(record.event.approval.as_deref(), Some("none"));
        assert_eq!(record.event.subject.as_deref(), Some("work"));
    }
}

#[test]
fn audit_verify_reports_the_line_after_an_edited_one() {
    let sandbox = Sandbox::new("control-audit-verify", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let mut control = sandbox.control();
    for _ in 0..3 {
        assert_eq!(sandbox.sign_a_file()[0], 14);
    }
    let Response::AuditChain { breaks } = control.call(&Request::AuditVerify).unwrap() else {
        panic!("expected the state of the chain");
    };
    assert_eq!(breaks, [], "(chain of an untouched log)");

    // Someone with the user's access rewrites the subject of the first record.
    let audit_path = sandbox.options.paths.audit_log();
    let text = fs::read_to_string(&audit_path).unwrap();
    assert!(text.lines().count() >= 3, "(records written): expected at least 3 | received: {text}");
    fs::write(&audit_path, text.replacen("\"work\"", "\"play\"", 1)).unwrap();

    let Response::AuditChain { breaks } = control.call(&Request::AuditVerify).unwrap() else {
        panic!("expected the state of the chain");
    };
    assert_eq!(breaks.len(), 1, "received: {breaks:?}");
    assert_eq!(
        (breaks[0].file.as_str(), breaks[0].line, breaks[0].problem),
        ("audit.jsonl", Some(2), chaveiro_proto::AuditChainProblem::Mismatch)
    );
}

pub(super) fn vault_config() -> String {
    format!("{}{VAULT_SECTION}", config_with_key("work"))
}

pub(super) fn account_with_a_key() -> FakeVaultAccount {
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    FakeVaultAccount::locked().with_key("item-1", "deploy", free)
}

fn vault_of(response: Result<Response, CallError>) -> VaultStatus {
    match response {
        Ok(Response::Vault(vault)) => vault,
        other => panic!("expected the vault | received: {other:?}"),
    }
}

#[test]
fn the_scripted_prompter_denies_a_kind_of_question_its_script_does_not_cover() {
    // Lists for a passphrase and a code only: the master password dialog of the
    // unlock has none, and no general list to fall back on.
    let sandbox = Sandbox::new("control-script-kinds", &vault_config());
    let script = "passphrase=secret:x;code=secret:y";
    let _daemon = start_with_vault(&sandbox, script, account_with_a_key());
    let error = refusal(sandbox.control().call(&Request::VaultUnlock));
    assert!(error.message.ends_with("the dialog was denied"), "received: {error}");
}

#[test]
fn an_answer_is_what_the_request_brought_or_its_error() {
    let found = answer(Ok(true), |already| Response::WindowOpened { already });
    assert_eq!(found, Response::WindowOpened { already: true });

    let error = ControlError::new(ErrorCode::Failed, "(x): expected y | received: z");
    let refused = answer(Err(error.clone()), |()| Response::WindowReplaced);
    assert_eq!(refused, Response::Error(error));
}

/// The SSH key `deploy` (`item-1`), the login `GitHub` (`item-2`) with a password, a
/// TOTP seed and a custom field, and a second login named `github` (`item-3`).
fn account_with_items() -> FakeVaultAccount {
    let mut github = login_item("item-2", "GitHub");
    github.custom_fields = vec![FieldSummary { name: "Recovery".into(), kind: FieldKind::Hidden }];
    let mut work = login_item("item-3", "github");
    work.subtitle = Some("ana@work.example".into());
    account_with_a_key()
        .with_item_of(
            github,
            &[
                (SecretField::Password, "hunter2"),
                (SecretField::Totp, "JBSWY3DPEHPK3PXP"),
                (SecretField::CustomField(0), "4729-1180"),
            ],
        )
        .with_item_of(work, &[(SecretField::Password, "work password")])
        .with_item_of(login_item("item-4", "Mail"), &[])
}

fn field_of(response: Result<Response, CallError>) -> VaultFieldValue {
    match response {
        Ok(Response::VaultField(value)) => value,
        other => panic!("expected a field | received: {other:?}"),
    }
}

fn get(item: &str, field: &str) -> Request {
    Request::VaultGet { item: item.into(), field: field.into(), prompt: true }
}

#[test]
fn stop_is_answered_before_the_daemon_ends() {
    let sandbox = Sandbox::new("control-stop", &config_with_key("work"));
    let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    assert_eq!(sandbox.control().call(&Request::Stop).unwrap(), Response::Stopping);
    let reason = daemon.wait();
    assert!(matches!(reason, StopReason::Requested), "received: {reason}");
}

#[test]
fn request_this_daemon_cannot_serve_is_refused_and_the_connection_goes_on() {
    let sandbox = Sandbox::new("control-refuse", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let mut stream = BufReader::new(Stream::connect(&sandbox.options.paths.control).unwrap());
    let mut exchange = |line: &str| {
        stream.get_mut().write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_line(&mut answer).unwrap();
        answer
    };
    let newer = exchange(r#"{"version":2,"request":"status"}"#);
    assert!(newer.contains(r#""code":"unsupported-version""#), "received: {newer}");
    let unknown = exchange(r#"{"version":1,"request":"teleport"}"#);
    assert!(unknown.contains(r#""code":"unknown-request""#), "received: {unknown}");
    let served = exchange(r#"{"version":1,"request":"ssh-lock"}"#);
    assert_eq!(served, "{\"response\":\"ssh-locked\",\"locked\":0}\n");
}

/// The events of a watching connection, read on a thread of their own so that a test
/// waits for them with a deadline.
struct EventListener {
    events: std::sync::mpsc::Receiver<Event>,
}

impl EventListener {
    const PATIENCE: Duration = Duration::from_secs(5);

    fn start(mut watch: chaveiro_proto::Watch<Stream>) -> Self {
        let (heard, events) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(Some(event)) = watch.next_event() {
                if heard.send(event).is_err() {
                    return;
                }
            }
        });
        Self { events }
    }

    /// The events up to `wanted`, which is last.
    fn until(&self, wanted: &Event) -> Vec<Event> {
        let mut heard = Vec::new();
        while heard.last() != Some(wanted) {
            match self.events.recv_timeout(Self::PATIENCE) {
                Ok(event) => heard.push(event),
                Err(error) => panic!(
                    "(watch): expected {wanted:?} within {:?} | received: {heard:?}, then {error}",
                    Self::PATIENCE
                ),
            }
        }
        heard
    }
}

fn last_audit_line(sandbox: &Sandbox) -> String {
    audit_lines(sandbox).pop().unwrap_or_default()
}
