// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::burst::{Ancestor, Lineage, ProcessIdentity, ProcessSystem, TerminalSession};
use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::{Gate, KeyPolicy, OriginRule, PromptMode, RelockEvent, Retention};
use chaveiro_prompt_proto as proto;
use chaveiro_ssh_parse::wire::{Reader, Writer};
use signature::Verifier;
use ssh_key::{PublicKey, Signature};

use super::*;
use crate::certificate::OPENING_SKEW_SECONDS;
use crate::certificate::testing::{CertificateSpec, certificate_for, certificate_line};
use crate::hosts::HostResolver;
use crate::key::tests::{FixtureKey, PASSPHRASE, fixture_public_blob};
use crate::key::{FileKeySource, KeySource, StartedQuickUnlock};
use crate::origin::tests::{bind_contents, host_private_key, login_data, sshsig_data};
use crate::security_key::pin::{PinAsked, PinAsker, PinCheck, PinQuestion};

mod locks;

const EIGHT_HOURS: Duration = Duration::from_secs(8 * 3600);

thread_local! {
    /// How often the thread wiped its stack before a wait.
    static SCRUBS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Called by [`scrub_before_waiting`].
pub(super) fn count_scrub() {
    SCRUBS.set(SCRUBS.get() + 1);
}

/// One scripted answer of the fake prompter.
#[derive(Debug, Clone, Default)]
struct Answer {
    deny: bool,
    secret: Option<&'static str>,
    retention: Option<&'static str>,
    burst: bool,
    /// Takes the signing session, offered or not.
    session: bool,
    /// Answers with an id other than the request's, as a confused prompter would.
    wrong_id: bool,
    /// How the system check of a quick unlock ended, for a request that carried one.
    quick_unlock: Option<proto::QuickUnlockAnswer>,
}

impl Answer {
    fn approve() -> Self {
        Self::default()
    }

    fn deny() -> Self {
        Self { deny: true, ..Self::default() }
    }

    fn secret(secret: &'static str) -> Self {
        Self { secret: Some(secret), ..Self::default() }
    }
}

/// What the fake prompter does with one dialog.
#[derive(Debug, Clone)]
enum Dialog {
    /// Gives these answers in turn while the agent rejects them.
    Answers(Vec<Answer>),
    TimedOut,
    Failed,
}

/// Something that happens elsewhere while a dialog is on screen.
struct WhileOpen(Box<dyn FnOnce() + Send>);

impl fmt::Debug for WhileOpen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WhileOpen")
    }
}

#[derive(Debug)]
struct ScriptedApproverState {
    available: Prompter,
    dialogs: VecDeque<Dialog>,
    requests: Vec<proto::PromptRequest>,
    verdicts: Vec<proto::Verdict>,
    while_next_is_open: Option<WhileOpen>,
    after_next_is_accepted: Option<WhileOpen>,
    /// The user refuses while the next answer is judged, as in the daemon's Touch ID sheet:
    /// the refusal reaches the agent after its approval, as the pipe delivers it.
    refuses_after_next_acceptance: bool,
    runs_quick_unlock: bool,
    offers_daemon_quick_unlock: bool,
    names_vaults: bool,
    /// The next answer is given before the prompter looks whether its request was withdrawn,
    /// as one already in the pipe is.
    answers_before_the_next_withdrawal: bool,
    /// A prompter built before signing sessions.
    reads_no_sessions: bool,
    /// How often the agent asked who can answer, which it does once it judged a request.
    availability_checks: usize,
}

/// A prompter that follows a script and records what it was asked.
#[derive(Debug, Clone)]
struct ScriptedApprover(Arc<Mutex<ScriptedApproverState>>);

impl ScriptedApprover {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(ScriptedApproverState {
            available: Prompter::Graphical,
            dialogs: VecDeque::new(),
            requests: Vec::new(),
            verdicts: Vec::new(),
            while_next_is_open: None,
            after_next_is_accepted: None,
            refuses_after_next_acceptance: false,
            runs_quick_unlock: false,
            offers_daemon_quick_unlock: false,
            names_vaults: false,
            answers_before_the_next_withdrawal: false,
            reads_no_sessions: false,
            availability_checks: 0,
        })))
    }

    fn availability_checks(&self) -> usize {
        self.0.lock().unwrap().availability_checks
    }

    /// Runs `event` after the next dialog opened and before the user answers it.
    fn while_next_dialog_is_open(&self, event: impl FnOnce() + Send + 'static) {
        self.0.lock().unwrap().while_next_is_open = Some(WhileOpen(Box::new(event)));
    }

    /// Runs `event` once the agent accepted an answer, before the dialog closes: between
    /// the agent's judgement of the answer and the signature.
    fn after_next_answer_is_accepted(&self, event: impl FnOnce() + Send + 'static) {
        self.0.lock().unwrap().after_next_is_accepted = Some(WhileOpen(Box::new(event)));
    }

    /// The user refuses while the agent judges the next answer, and the refusal is read
    /// after the agent accepted that answer.
    fn refuse_while_the_next_answer_is_judged(&self) {
        self.0.lock().unwrap().refuses_after_next_acceptance = true;
    }

    /// The next answer reaches the agent although its request was withdrawn a moment before.
    fn answer_before_the_next_withdrawal(&self) {
        self.0.lock().unwrap().answers_before_the_next_withdrawal = true;
    }

    fn script(&self, dialog: Dialog) {
        self.0.lock().unwrap().dialogs.push_back(dialog);
    }

    fn answer(&self, answer: Answer) {
        self.script(Dialog::Answers(vec![answer]));
    }

    fn set_available(&self, available: Prompter) {
        self.0.lock().unwrap().available = available;
    }

    fn set_runs_quick_unlock(&self, runs: bool) {
        self.0.lock().unwrap().runs_quick_unlock = runs;
    }

    fn set_offers_daemon_quick_unlock(&self, offers: bool) {
        self.0.lock().unwrap().offers_daemon_quick_unlock = offers;
    }

    fn set_names_vaults(&self, names: bool) {
        self.0.lock().unwrap().names_vaults = names;
    }

    /// A client's terminal, as the daemon offers it to a question.
    fn terminal() -> Self {
        let terminal = Self::new();
        terminal.set_available(Prompter::Terminal);
        terminal
    }

    fn requests(&self) -> Vec<proto::PromptRequest> {
        self.0.lock().unwrap().requests.clone()
    }

    fn verdicts(&self) -> Vec<proto::Verdict> {
        self.0.lock().unwrap().verdicts.clone()
    }
}

impl Approver for ScriptedApprover {
    fn available(&self) -> Prompter {
        let mut state = self.0.lock().unwrap();
        state.availability_checks += 1;
        state.available
    }

    fn supports(&self) -> PrompterSupports {
        let state = self.0.lock().unwrap();
        PrompterSupports {
            quick_unlock_check: state.runs_quick_unlock,
            quick_unlock_notice: state.runs_quick_unlock || state.offers_daemon_quick_unlock,
            daemon_quick_unlock: state.offers_daemon_quick_unlock,
            vault_names: state.names_vaults,
            sign_session: !state.reads_no_sessions,
        }
    }

    fn ask(
        &self,
        request: &proto::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
    ) -> AskOutcome {
        let (dialog, while_open) = {
            let mut state = self.0.lock().unwrap();
            state.requests.push(request.clone());
            (state.dialogs.pop_front(), state.while_next_is_open.take())
        };
        if let Some(WhileOpen(event)) = while_open {
            event();
        }
        let answers_first =
            std::mem::take(&mut self.0.lock().unwrap().answers_before_the_next_withdrawal);
        if !answers_first && cancelled() {
            return AskOutcome::Cancelled;
        }
        let answers = match dialog {
            Some(Dialog::Answers(answers)) => answers,
            Some(Dialog::TimedOut) => return AskOutcome::TimedOut,
            Some(Dialog::Failed) => {
                return AskOutcome::Failed("the scripted prompter failed".into());
            }
            None => {
                return AskOutcome::Failed("the test scripted no dialog for this request".into());
            }
        };
        for answer in answers {
            let verdict = respond(proto::PromptResponse {
                id: if answer.wrong_id { "not-the-request-id".into() } else { request.id.clone() },
                decision: if answer.deny {
                    proto::Decision::Deny
                } else {
                    proto::Decision::Approve
                },
                secret: answer.secret.map(|secret| proto::Secret::new(secret.to_owned())),
                retention: answer.retention.map(str::to_owned),
                burst: answer.burst,
                quick_unlock: answer.quick_unlock,
                sign_session: answer.session,
            });
            let after_accepted = {
                let mut state = self.0.lock().unwrap();
                state.verdicts.push(verdict.clone());
                if verdict == proto::Verdict::Accepted {
                    state.after_next_is_accepted.take()
                } else {
                    None
                }
            };
            if let Some(WhileOpen(event)) = after_accepted {
                event();
            }
            let refuses_late = verdict == proto::Verdict::Accepted
                && std::mem::take(&mut self.0.lock().unwrap().refuses_after_next_acceptance);
            if refuses_late {
                respond(proto::PromptResponse {
                    id: request.id.clone(),
                    decision: proto::Decision::Deny,
                    secret: None,
                    retention: None,
                    burst: false,
                    quick_unlock: None,
                    sign_session: false,
                });
            }
            match verdict {
                proto::Verdict::Accepted => return AskOutcome::Answered,
                proto::Verdict::Cancelled => return AskOutcome::Cancelled,
                proto::Verdict::Rejected { .. } => {}
            }
        }
        // The script ran out while the agent kept rejecting: the user walked away.
        AskOutcome::TimedOut
    }
}

/// An audit sink that keeps the records in memory.
#[derive(Debug, Clone, Default)]
struct RecordingAudit(Arc<Mutex<Vec<AuditEvent>>>);

impl RecordingAudit {
    fn events(&self) -> Vec<AuditEvent> {
        self.0.lock().unwrap().clone()
    }

    fn last(&self) -> AuditEvent {
        self.events().pop().expect("expected at least one audit record | received: none")
    }
}

impl AuditSink for RecordingAudit {
    fn record(&self, event: AuditEvent) {
        assert_eq!(event.unlisted_reason(), None, "(audit reason): expected a listed one");
        self.0.lock().unwrap().push(event);
    }
}

/// The Unix time every test clock starts at: 2026-12-07 14:00:00 UTC.
const START_OF_TESTS: u64 = 1_796_652_000;

/// A clock the test moves by hand. It moves the wall clock a certificate is judged by with
/// the monotonic one.
#[derive(Debug, Clone)]
struct ManualClock(Arc<Mutex<(Instant, u64)>>);

impl ManualClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new((Instant::now(), START_OF_TESTS))))
    }

    fn advance(&self, duration: Duration) {
        let mut moment = self.0.lock().unwrap();
        moment.0 += duration;
        moment.1 += duration.as_secs();
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.0.lock().unwrap().0
    }

    fn unix_now(&self) -> u64 {
        self.0.lock().unwrap().1
    }
}

/// A resolver with a fixed table from host key fixture to names.
#[derive(Debug, Clone, Default)]
struct StaticHosts(Vec<(Vec<u8>, Vec<String>)>);

impl StaticHosts {
    fn with(mut self, host_fixture: &str, names: &[&str]) -> Self {
        let blob = host_private_key(host_fixture).public_key().to_bytes().unwrap();
        self.0.push((blob, names.iter().map(|&name| name.to_owned()).collect()));
        self
    }
}

impl HostResolver for StaticHosts {
    fn names(&self, host: &HostKey) -> Vec<String> {
        self.0
            .iter()
            .find(|(blob, _)| *blob == host.blob)
            .map(|(_, names)| names.clone())
            .unwrap_or_default()
    }
}

struct Harness {
    // Shared so that a test can reach the agent from inside a scripted dialog.
    agent: Arc<Agent>,
    approver: ScriptedApprover,
    audit: RecordingAudit,
    clock: ManualClock,
    // Keeps the temporary key files alive for the test.
    fixtures: Vec<FixtureKey>,
}

impl Harness {
    fn new() -> Self {
        Self::with_hosts(StaticHosts::default())
    }

    fn with_hosts(hosts: StaticHosts) -> Self {
        let approver = ScriptedApprover::new();
        let audit = RecordingAudit::default();
        let clock = ManualClock::new();
        let agent = Arc::new(Agent::new(
            AgentSettings {
                prompt_timeout: Duration::from_secs(90),
                burst: Duration::from_secs(30),
            },
            Box::new(approver.clone()),
            Box::new(audit.clone()),
            Box::new(hosts),
            Box::new(clock.clone()),
        ));
        Self { agent, approver, audit, clock, fixtures: Vec::new() }
    }

    fn entry(&mut self, name: &str, fixture_name: &str, policy: KeyPolicy) -> KeyEntry {
        let fixture = FixtureKey::new(fixture_name);
        let (source, public) = FileKeySource::open(&fixture.path, true).unwrap();
        self.fixtures.push(fixture);
        KeyEntry {
            name: name.to_owned(),
            public,
            policy,
            kind: proto::KeySource::File,
            source: KeyBacking::PrivateKey(Box::new(source)),
            certificate: None,
        }
    }

    /// Serves one fixture key under the name `work`.
    fn with_key(fixture_name: &str, policy: KeyPolicy) -> Self {
        let mut harness = Self::new();
        let entry = harness.entry("work", fixture_name, policy);
        harness.agent.replace_keys(vec![entry]);
        harness
    }

    fn local(&self) -> Connection<'_> {
        self.agent.connect(Transport::Local, requester(100, "ssh-keygen", false))
    }
}

fn requester(pid: u32, name: &str, is_ssh_client: bool) -> Requester {
    Requester {
        process: Some(proto::Process {
            pid,
            name: name.to_owned(),
            executable: Some(format!("/usr/bin/{name}")),
            ancestors: vec!["git".to_owned(), "bash".to_owned()],
            working_directory: None,
        }),
        lineage: Some(Lineage {
            system: ProcessSystem::Host,
            process: ProcessIdentity { pid, start_time: Some(u64::from(pid)) },
            process_group: None,
            session: TerminalSession::NotOnThisSystem,
            ancestors: Vec::new(),
        }),
        is_ssh_client,
        distribution: None,
        working_directory: None,
        container: None,
    }
}

/// A requester like [`requester`] that runs in the container `name` (a Docker container
/// whose user namespace is 4026532456), which the agent could read the namespaces of.
fn requester_in_container(pid: u32, name: &str, is_ssh_client: bool) -> Requester {
    Requester {
        container: Some(ContainerPeer {
            name: Some("docker 3f2a9c1d4e5b".to_owned()),
            namespace: Some("user:[4026532456]".to_owned()),
        }),
        ..requester(pid, name, is_ssh_client)
    }
}

/// A directory source that returns a fixed text and counts how often it was read.
#[derive(Debug, Clone)]
struct CountedDirectory {
    text: &'static str,
    reads: Arc<AtomicU64>,
}

impl CountedDirectory {
    fn new(text: &'static str) -> Self {
        Self { text, reads: Arc::new(AtomicU64::new(0)) }
    }

    fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }
}

impl DirectorySource for CountedDirectory {
    fn read(&self) -> Option<String> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Some(self.text.to_owned())
    }
}

/// A requester like [`requester`] that works in the directory `source` reads.
fn requester_in(pid: u32, name: &str, is_ssh_client: bool, source: &CountedDirectory) -> Requester {
    Requester {
        working_directory: Some(WorkingDirectory::from_source(source.clone())),
        ..requester(pid, name, is_ssh_client)
    }
}

fn policy(gate: Gate, retain: Retention) -> KeyPolicy {
    KeyPolicy {
        gate,
        retain,
        max_retain: if retain == Retention::Never { Retention::Never } else { Retention::Session },
        relock_on: BTreeSet::new(),
        origins: vec![OriginRule::Local],
        prompt: PromptMode::Any,
        burst: true,
        sign_session: Duration::ZERO,
    }
}

fn sign_request(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut body = Vec::new();
    Writer::new(&mut body).u8(13).string(key_blob).string(data).u32(flags);
    body
}

fn extension_request(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    Writer::new(&mut body).u8(27).string(name.as_bytes()).raw(contents);
    body
}

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION_FAILURE: u8 = 28;

/// Sends one request and returns the reply body, checking the frame length on the way.
fn call(connection: &mut Connection<'_>, mut body: Vec<u8>) -> Vec<u8> {
    call_with(connection, &mut body, &|| false)
}

fn call_with(
    connection: &mut Connection<'_>,
    body: &mut Vec<u8>,
    cancelled: &dyn Fn() -> bool,
) -> Vec<u8> {
    let mut reply = Vec::new();
    connection.handle(body, &mut reply, cancelled);
    let length = u32::from_be_bytes(reply[..4].try_into().unwrap()) as usize;
    assert_eq!(reply.len() - 4, length, "(reply frame): expected length prefix to match the body");
    reply[4..].to_vec()
}

/// Asserts `reply` is a signature by `key_blob` over `data`.
fn assert_signed(reply: &[u8], key_blob: &[u8], data: &[u8]) {
    assert_eq!(
        reply[0], SIGN_RESPONSE,
        "(reply): expected SIGN_RESPONSE 14 | received: {}",
        reply[0]
    );
    let mut reader = Reader::new(&reply[1..]);
    let signature = Signature::try_from(reader.string("signature").unwrap()).unwrap();
    PublicKey::from_bytes(key_blob).unwrap().key_data().verify(data, &signature).unwrap();
}

fn assert_failure(reply: &[u8]) {
    assert_eq!(reply, [FAILURE], "(reply): expected FAILURE 5 | received: {reply:?}");
}

fn ed25519() -> Vec<u8> {
    fixture_public_blob("id_ed25519")
}

fn host_blob(name: &str) -> Vec<u8> {
    host_private_key(name).public_key().to_bytes().unwrap()
}

#[test]
fn a_key_secret_is_checked_without_unlocking_the_key_or_asking() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));

    let fingerprint = harness.agent.statuses()[0].public.fingerprint.clone();

    let right = harness.agent.check_key_secret(&fingerprint, PASSPHRASE);
    assert!(right.is_ok(), "(right passphrase): expected Ok | received: {right:?}");
    let wrong = harness.agent.check_key_secret(&fingerprint, "wrong");
    assert!(
        matches!(wrong, Err(UnlockError::WrongSecret)),
        "(wrong passphrase): expected WrongSecret | received: {wrong:?}"
    );
    // The key's name is not a way to it: a reload can hand a name to another key.
    for stranger in ["work", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        let unknown = harness.agent.check_key_secret(stranger, PASSPHRASE);
        assert!(
            matches!(unknown, Err(UnlockError::Unavailable(_))),
            "(check of {stranger}): expected Unavailable | received: {unknown:?}"
        );
    }
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
    assert_eq!(harness.approver.requests(), [], "(check): expected no dialog");
    assert_eq!(harness.audit.events(), [], "(check): expected no audit record");
}

#[test]
fn lists_identities_under_their_configured_names_in_order() {
    let mut harness = Harness::new();
    let entries = vec![
        harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session)),
        harness.entry("legacy", "id_rsa", policy(Gate::Confirm, Retention::Session)),
    ];
    harness.agent.replace_keys(entries);

    let reply = call(&mut harness.local(), vec![11]);
    let mut reader = Reader::new(&reply);
    assert_eq!(reader.u8("type").unwrap(), IDENTITIES_ANSWER);
    assert_eq!(reader.u32("count").unwrap(), 2);
    assert_eq!(reader.string("blob").unwrap(), ed25519());
    assert_eq!(reader.utf8("comment").unwrap(), "work");
    assert_eq!(reader.string("blob").unwrap(), fixture_public_blob("id_rsa"));
    assert_eq!(reader.utf8("comment").unwrap(), "legacy");
    reader.finish("identities").unwrap();
    // Listing keys never asks anything.
    assert!(harness.approver.requests().is_empty());
}

#[test]
fn locked_key_asks_for_the_passphrase_once_then_for_a_click() {
    let harness =
        Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::For(EIGHT_HOURS)));
    let data = sshsig_data("git");
    let mut connection = harness.local();

    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    let requests = harness.approver.requests();
    assert_eq!(requests.len(), 2);
    let first = &requests[0];
    assert_eq!(first.ask, proto::Ask::Passphrase);
    assert_eq!(
        first.subject,
        proto::Subject::SshKey {
            name: "work".into(),
            fingerprint: harness.agent.statuses()[0].public.fingerprint.clone(),
            algorithm: "ED25519".into(),
            source: proto::KeySource::File,
        }
    );
    assert_eq!(first.action, proto::Action::SshSignature { namespace: "git".into() });
    assert_eq!(first.origin, proto::Origin::Local);
    assert_eq!(first.process.as_ref().unwrap().ancestors, ["git", "bash"]);
    assert_eq!(first.timeout_ms, 90_000);
    assert_eq!(first.burst_seconds, Some(30));
    let retention = first.retention.as_ref().unwrap();
    assert_eq!(retention.default, "8h");
    assert!(retention.choices.contains(&"never".to_owned()), "received: {:?}", retention.choices);

    // The key is retained, so the second dialog is a click that unlocks nothing.
    assert_eq!(requests[1].ask, proto::Ask::Confirm);
    assert_eq!(requests[1].retention, None);
    assert_ne!(requests[0].id, requests[1].id);

    let events = harness.audit.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].action, AuditAction::Sign);
    assert_eq!(events[0].outcome, AuditOutcome::Allowed);
    assert_eq!(events[0].approval.as_deref(), Some("passphrase"));
    assert_eq!(events[0].subject.as_deref(), Some("work"));
    assert_eq!(events[0].purpose.as_deref(), Some("signature git"));
    assert_eq!(events[0].origin.as_deref(), Some("local"));
    assert_eq!(events[0].process.as_ref().unwrap().name, "ssh-keygen");
    assert_eq!(events[1].approval.as_deref(), Some("confirm"));
}

#[test]
fn every_supported_algorithm_signs_through_the_agent() {
    for (name, flags) in [
        ("id_ed25519_gcm", 0),
        ("id_ecdsa_p256", 0),
        ("id_ecdsa_p384", 0),
        ("id_ecdsa_p521", 0),
        ("id_rsa", 2),
        ("id_rsa", 4),
    ] {
        let harness = Harness::with_key(name, policy(Gate::None, Retention::Never));
        let key_blob = fixture_public_blob(name);
        let data = sshsig_data("file");
        harness.approver.answer(Answer::secret(PASSPHRASE));
        let reply = call(&mut harness.local(), sign_request(&key_blob, &data, flags));
        assert_signed(&reply, &key_blob, &data);
    }
}

#[test]
fn retention_never_asks_for_the_passphrase_every_time() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Never));
    let data = sshsig_data("git");
    let mut connection = harness.local();
    for _ in 0..2 {
        harness.approver.answer(Answer::secret(PASSPHRASE));
        assert_signed(
            &call(&mut connection, sign_request(&ed25519(), &data, 0)),
            &ed25519(),
            &data,
        );
    }
    let requests = harness.approver.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|request| request.ask == proto::Ask::Passphrase && request.retention.is_none())
    );
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
}

#[test]
fn retained_key_signs_silently_until_its_time_runs_out() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    let data = sshsig_data("git");
    let mut connection = harness.local();

    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(
        harness.agent.statuses()[0].state,
        KeyState::Unlocked { remaining: Some(EIGHT_HOURS) }
    );

    harness.clock.advance(EIGHT_HOURS - Duration::from_secs(1));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests().len(), 1);
    assert_eq!(harness.audit.last().approval.as_deref(), Some("none"));

    harness.clock.advance(Duration::from_secs(1));
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests().len(), 2);
}

/// A value sealed under the session the retained key of slot 0 is sealed under: it opens
/// exactly as long as that key does.
fn retained_session_probe(harness: &Harness) -> SealedValue {
    let state = harness.agent.state();
    let retained = state.slots[0].retained.as_ref().expect("(slot 0): expected a retained key");
    retained._session.seal(b"probe").unwrap()
}

#[test]
fn a_retained_file_key_is_kept_sealed_and_signs_with_no_vault_behind_it() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    let data = sshsig_data("git");
    let mut connection = harness.local();
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    let (source, _) = FileKeySource::open(&harness.fixtures[0].path, true).unwrap();
    let expected = source.unlock(Some(PASSPHRASE)).unwrap();
    {
        let state = harness.agent.state();
        let retained = state.slots[0].retained.as_ref().unwrap();
        assert_eq!(
            retained.sealed.unseal().unwrap().expose(),
            expected.expose(),
            "(retained file key): expected the sealed copy to open to the private key"
        );
    }
    // The second signature opens the sealed key: no dialog.
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests().len(), 1);
}

#[test]
fn the_timing_watcher_hears_each_signature_and_each_open_of_a_retained_key() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    let heard = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&heard);
    harness.agent.watch_timings(Arc::new(move |timing| {
        let step = match timing {
            SignTiming::OpenedRetained { key, .. } => format!("opened {key}"),
            SignTiming::Signed { key, .. } => format!("signed {key}"),
        };
        sink.lock().unwrap().push(step);
    }));
    let data = sshsig_data("git");
    let mut connection = harness.local();
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut connection, sign_request(&ed25519(), &data, 0));
    call(&mut connection, sign_request(&ed25519(), &data, 0));

    // The first signature unlocked the key from its file; the second opened the sealed copy.
    assert_eq!(*heard.lock().unwrap(), ["signed work", "opened work", "signed work"]);
}

#[test]
fn a_retained_file_key_stops_opening_when_its_retention_ends() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    let data = sshsig_data("git");
    let mut connection = harness.local();
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    let probe = retained_session_probe(&harness);
    assert!(probe.unseal().is_ok());

    harness.clock.advance(EIGHT_HOURS);
    harness.agent.sweep();
    let error = probe.unseal().unwrap_err();
    assert!(
        matches!(error, SealError::SessionEnded { .. }),
        "(sealed value after the retention ended): expected SessionEnded | received: {error}"
    );
}

#[test]
fn user_picks_a_shorter_retention_but_never_one_that_was_not_offered() {
    let mut key_policy = policy(Gate::None, Retention::For(EIGHT_HOURS));
    key_policy.max_retain = Retention::For(EIGHT_HOURS);

    let harness = Harness::with_key("id_ed25519", key_policy.clone());
    harness.approver.answer(Answer { retention: Some("never"), ..Answer::secret(PASSPHRASE) });
    call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);

    // "session" is above the ceiling: the default applies instead.
    let harness = Harness::with_key("id_ed25519", key_policy);
    harness.approver.answer(Answer { retention: Some("session"), ..Answer::secret(PASSPHRASE) });
    call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));
    assert_eq!(
        harness.agent.statuses()[0].state,
        KeyState::Unlocked { remaining: Some(EIGHT_HOURS) }
    );
}

#[test]
fn session_retention_has_no_expiry() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));
    harness.clock.advance(Duration::from_secs(30 * 24 * 3600));
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Unlocked { remaining: None });
    assert_eq!(harness.agent.sweep(), None);
}

/// Regression: a key unlocked for the session stayed for the session after a reload
/// lowered `max_retain`, and one unlocked for eight hours kept its old deadline.
#[test]
fn a_replaced_policy_bounds_the_keys_that_are_already_unlocked() {
    let hour = Duration::from_secs(3600);
    let within_an_hour = |retain: Retention| KeyPolicy {
        max_retain: Retention::For(hour),
        retain,
        ..policy(Gate::None, Retention::Session)
    };
    for (unlocked_under, remaining_before) in [
        (Retention::Session, None),
        (Retention::For(EIGHT_HOURS), Some(EIGHT_HOURS)),
        // Already closer than the new ceiling: the deadline stays.
        (Retention::For(Duration::from_secs(600)), Some(Duration::from_secs(600))),
    ] {
        let mut harness = Harness::with_key("id_ed25519", policy(Gate::None, unlocked_under));
        harness.approver.answer(Answer::secret(PASSPHRASE));
        call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));
        assert_eq!(
            harness.agent.statuses()[0].state,
            KeyState::Unlocked { remaining: remaining_before }
        );

        let entry = harness.entry("work", "id_ed25519", within_an_hour(Retention::For(hour)));
        harness.agent.replace_keys(vec![entry]);

        let expected = remaining_before.map_or(hour, |before| before.min(hour));
        assert_eq!(
            harness.agent.statuses()[0].state,
            KeyState::Unlocked { remaining: Some(expected) },
            "(key unlocked under {unlocked_under}): expected {expected:?} left after the reload"
        );
        harness.clock.advance(expected + Duration::from_secs(1));
        harness.agent.sweep();
        assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
    }
}

#[test]
fn a_retained_key_ends_within_a_new_ceiling_counted_from_now() {
    let now = Instant::now();
    let hour = Duration::from_secs(3600);
    let retained = |expires_at| Retained::seal(&SecretBytes::new(vec![0; 4]), expires_at).unwrap();

    let for_the_session = retained(None).ending_within(Retention::For(hour), now);
    assert_eq!(for_the_session.expires_at, Some(now + hour));
    let sooner = retained(Some(now + hour / 2)).ending_within(Retention::For(hour), now);
    assert_eq!(sooner.expires_at, Some(now + hour / 2));
    let later = retained(Some(now + hour * 8)).ending_within(Retention::For(hour), now);
    assert_eq!(later.expires_at, Some(now + hour));

    // A session ceiling, or one past the end of the clock, changes nothing.
    assert_eq!(retained(None).ending_within(Retention::Session, now).expires_at, None);
    let endless = Retention::For(Duration::from_secs(u64::MAX));
    assert_eq!(retained(None).ending_within(endless, now).expires_at, None);
}

#[test]
fn a_retained_key_is_live_until_the_instant_it_ends() {
    let now = Instant::now();
    let second = Duration::from_secs(1);
    let retained = |expires_at| Retained::seal(&SecretBytes::new(vec![0; 4]), expires_at).unwrap();

    for (ends, live, remaining) in [
        (None, true, None),
        (Some(now + second), true, Some(second)),
        (Some(now), false, Some(Duration::ZERO)),
    ] {
        let key = retained(ends);
        assert_eq!(key.is_live(now), live, "(ends {ends:?} at {now:?}): expected live: {live}");
        assert_eq!(key.remaining(now), remaining, "(ends {ends:?} at {now:?})");
    }
}

#[test]
fn an_entry_is_found_and_a_burst_grant_covers_only_the_lineage_that_holds_it() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Never));
    assert!(harness.agent.entry_where(|entry| entry.public.blob == ed25519()).is_some());
    assert!(harness.agent.entry_where(|entry| entry.name == "no-such-key").is_none());
    let entry = harness.agent.entry_where(|_| true).unwrap();

    let lineage = Lineage {
        system: ProcessSystem::Host,
        process: ProcessIdentity { pid: 7, start_time: Some(7) },
        process_group: None,
        session: TerminalSession::NotOnThisSystem,
        ancestors: Vec::new(),
    };
    let now = Instant::now();
    harness.agent.state().grants.grant(
        BurstKey::of(&entry, &entry.policy),
        Origin::Local,
        lineage.clone(),
        now,
        Duration::from_secs(60),
    );
    let covers =
        |lineage| harness.agent.burst_covers(&entry, &Origin::Local, lineage, &entry.policy, now);
    assert!(covers(Some(&lineage)), "(lineage {lineage:?}): expected the grant to cover it");
    assert!(!covers(None), "(no lineage): expected no grant");
    // A vault key's policy changes with a sync, without a new key set.
    let changed = KeyPolicy { burst: !entry.policy.burst, ..entry.policy.clone() };
    assert!(
        !harness.agent.burst_covers(&entry, &Origin::Local, Some(&lineage), &changed, now),
        "(policy changed): expected no grant"
    );
}

/// Regression: a retention too large to add to the clock, such as a synced
/// `18446744073709551615s`, panicked inside the agent's state lock.
#[test]
fn a_retention_past_the_end_of_the_clock_lasts_the_session() {
    let huge = Retention::For(Duration::from_secs(u64::MAX));
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, huge));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let data = sshsig_data("git");
    let mut connection = harness.local();
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Unlocked { remaining: None });
    assert_eq!(harness.agent.sweep(), None);
}

#[test]
fn sweep_wipes_expired_keys_and_reports_the_next_expiry() {
    let mut harness = Harness::new();
    let entries = vec![
        harness.entry(
            "short",
            "id_ed25519",
            policy(Gate::None, Retention::For(Duration::from_secs(60))),
        ),
        harness.entry("long", "id_ecdsa_p256", policy(Gate::None, Retention::For(EIGHT_HOURS))),
    ];
    harness.agent.replace_keys(entries);
    assert_eq!(harness.agent.sweep(), None);

    let start = harness.clock.now();
    let data = sshsig_data("git");
    for name in ["id_ed25519", "id_ecdsa_p256"] {
        harness.approver.answer(Answer::secret(PASSPHRASE));
        let key_blob = fixture_public_blob(name);
        assert_signed(
            &call(&mut harness.local(), sign_request(&key_blob, &data, 0)),
            &key_blob,
            &data,
        );
    }
    assert_eq!(harness.agent.sweep(), Some(start + Duration::from_secs(60)));

    harness.clock.advance(Duration::from_secs(60));
    assert_eq!(harness.agent.sweep(), Some(start + EIGHT_HOURS));
    let states: Vec<KeyState> =
        harness.agent.statuses().into_iter().map(|status| status.state).collect();
    assert_eq!(
        states,
        [
            KeyState::Locked,
            KeyState::Unlocked { remaining: Some(EIGHT_HOURS - Duration::from_secs(60)) }
        ]
    );
}

#[test]
fn sweeper_sleeps_no_longer_than_asked_and_wipes_what_expired() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));

    harness.clock.advance(EIGHT_HOURS);
    let started = Instant::now();
    harness.agent.sweep_and_wait(Duration::from_millis(20));
    assert!(started.elapsed() < Duration::from_secs(5), "received: {:?}", started.elapsed());
    // Nothing is left to expire: the key was wiped by the call above.
    assert_eq!(harness.agent.sweep(), None);
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
}

#[test]
fn sweeper_wakes_when_a_key_is_retained() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let started = Instant::now();
    std::thread::scope(|scope| {
        // With nothing retained the sweeper would sleep the full minute.
        let sweeper = scope.spawn(|| harness.agent.sweep_and_wait(Duration::from_secs(60)));
        while !sweeper.is_finished() {
            // Each signature retains the key again and signals the sweeper, so the loop
            // ends whether the sweeper started waiting before or after the first one.
            call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));
            harness.agent.lock(None);
            harness.approver.answer(Answer::secret(PASSPHRASE));
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "(sweeper): expected a wake-up | received: none in 30s"
            );
        }
    });
}

#[test]
fn new_settings_apply_to_the_next_dialog_and_not_to_the_open_one() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = sshsig_data("git");
    let mut connection = harness.local();
    let reloaded =
        AgentSettings { prompt_timeout: Duration::from_secs(20), burst: Duration::from_secs(600) };

    // The settings change while the first dialog, which offered 30 seconds, is open.
    let agent = Arc::clone(&harness.agent);
    harness.approver.while_next_dialog_is_open(move || agent.set_settings(reloaded));
    harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.agent.settings(), reloaded);

    // The user was shown 30 seconds, so that is what was granted, not ten minutes.
    harness.clock.advance(Duration::from_secs(31));
    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    let requests = harness.approver.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!((requests[0].burst_seconds, requests[0].timeout_ms), (Some(30), 90_000));
    assert_eq!((requests[1].burst_seconds, requests[1].timeout_ms), (Some(600), 20_000));
}

#[test]
fn burst_grant_covers_the_same_process_and_nobody_else() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = sshsig_data("git");
    let mut connection = harness.local();

    harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    // The same process, on a new connection, inside the burst window.
    harness.clock.advance(Duration::from_secs(29));
    assert_signed(
        &call(&mut harness.local(), sign_request(&ed25519(), &data, 0)),
        &ed25519(),
        &data,
    );
    assert_eq!(harness.approver.requests().len(), 1);
    assert_eq!(harness.audit.last().approval.as_deref(), Some("burst"));

    // Another process is asked.
    let mut other = harness.agent.connect(Transport::Local, requester(200, "ssh-keygen", false));
    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut other, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests().len(), 2);

    // After the window the first process is asked again.
    harness.clock.advance(Duration::from_secs(2));
    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests().len(), 3);
}

/// Regression: a key reloaded with `burst = false` went on signing without a dialog until
/// the burst approved before ended.
#[test]
fn a_burst_ends_when_the_keys_policy_changes_and_not_when_it_stays() {
    let confirm = policy(Gate::Confirm, Retention::Session);
    let cases = [
        ("the same policy", confirm.clone(), 1),
        ("burst = false", KeyPolicy { burst: false, ..confirm.clone() }, 2),
    ];
    for (case, reloaded, dialogs) in cases {
        let mut harness = Harness::with_key("id_ed25519", confirm.clone());
        let data = sshsig_data("git");
        harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
        call(&mut harness.local(), sign_request(&ed25519(), &data, 0));

        let entry = harness.entry("work", "id_ed25519", reloaded);
        harness.agent.replace_keys(vec![entry]);
        harness.approver.answer(Answer::approve());
        let reply = call(&mut harness.local(), sign_request(&ed25519(), &data, 0));
        assert_signed(&reply, &ed25519(), &data);
        let received = harness.approver.requests().len();
        assert_eq!(
            received, dialogs,
            "({case}): expected {dialogs} dialogs | received: {received}"
        );
    }
}

/// A reload revokes the grants of the policy it replaces, so going back to that policy asks.
#[test]
fn a_burst_does_not_come_back_with_the_policy_it_was_approved_under() {
    let confirm = policy(Gate::Confirm, Retention::Session);
    let mut harness = Harness::with_key("id_ed25519", confirm.clone());
    let data = sshsig_data("git");
    harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
    call(&mut harness.local(), sign_request(&ed25519(), &data, 0));

    for reloaded in [KeyPolicy { burst: false, ..confirm.clone() }, confirm] {
        let entry = harness.entry("work", "id_ed25519", reloaded);
        harness.agent.replace_keys(vec![entry]);
    }
    harness.approver.answer(Answer::approve());
    let reply = call(&mut harness.local(), sign_request(&ed25519(), &data, 0));
    assert_signed(&reply, &ed25519(), &data);
    let received = harness.approver.requests().len();
    assert_eq!(received, 2, "(dialogs): expected one after the reloads | received: {received}");
}

/// Regression: a request kept the key it was looked up with, so a reload while its dialog was
/// open did not count: a key that was removed or no longer allowed the origin still signed.
#[test]
fn a_reload_while_a_dialog_is_open_decides_the_signature() {
    let confirm = policy(Gate::Confirm, Retention::Session);
    let wsl_only = KeyPolicy { origins: vec![OriginRule::Wsl], ..confirm.clone() };
    let typed = KeyPolicy { gate: Gate::Passphrase, ..confirm.clone() };
    for (case, reloaded, reason) in [
        ("removed", None, "unknown-key"),
        ("another origin", Some(wsl_only), "origin-not-allowed"),
        ("the passphrase each time", Some(typed), GATE_TIGHTENED),
    ] {
        let mut harness = Harness::with_key("id_ed25519", confirm.clone());
        let data = sshsig_data("git");
        // The key is unlocked, so the dialog below asks for a click.
        harness.approver.answer(Answer::secret(PASSPHRASE));
        call(&mut harness.local(), sign_request(&ed25519(), &data, 0));

        let entries: Vec<KeyEntry> = reloaded
            .into_iter()
            .map(|policy| harness.entry("work", "id_ed25519", policy))
            .collect();
        let agent = Arc::clone(&harness.agent);
        harness.approver.while_next_dialog_is_open(move || agent.replace_keys(entries));
        harness.approver.answer(Answer { burst: true, ..Answer::approve() });
        assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &data, 0)));
        let refused = harness.audit.last();
        assert_eq!(
            (refused.outcome, refused.reason.as_deref()),
            (AuditOutcome::Refused, Some(reason)),
            "({case}): expected the reloaded configuration to refuse it"
        );
    }
}

/// Regression: the burst chosen in a dialog was granted under the policy the dialog opened
/// with, and came into force when a later reload brought that policy back.
#[test]
fn a_burst_forbidden_while_its_dialog_is_open_is_never_granted() {
    let confirm = policy(Gate::Confirm, Retention::Session);
    let mut harness = Harness::with_key("id_ed25519", confirm.clone());
    let data = sshsig_data("git");
    let without =
        harness.entry("work", "id_ed25519", KeyPolicy { burst: false, ..confirm.clone() });
    let agent = Arc::clone(&harness.agent);
    harness.approver.while_next_dialog_is_open(move || agent.replace_keys(vec![without]));
    harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
    let reply = call(&mut harness.local(), sign_request(&ed25519(), &data, 0));
    assert_signed(&reply, &ed25519(), &data);

    let back = harness.entry("work", "id_ed25519", confirm);
    harness.agent.replace_keys(vec![back]);
    harness.approver.answer(Answer::approve());
    call(&mut harness.local(), sign_request(&ed25519(), &data, 0));
    let received = harness.approver.requests().len();
    assert_eq!(received, 2, "(dialogs): expected the second to be asked | received: {received}");
}

/// Regression: a request in line for its dialog opened it under the policy from before a
/// reload.
#[test]
fn a_reload_while_a_request_waits_in_line_decides_its_dialog() {
    let confirm = policy(Gate::Confirm, Retention::Session);
    let mut harness = Harness::with_key("id_ed25519", confirm.clone());
    let wsl_only = KeyPolicy { origins: vec![OriginRule::Wsl], ..confirm };
    let reloaded = harness.entry("work", "id_ed25519", wsl_only);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    std::thread::scope(|scope| {
        let dialog_in_front = harness.agent.prompt_turn.lock().unwrap();
        let waiting = scope
            .spawn(|| call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0)));
        // The request found its key and was judged before the reload.
        let started = Instant::now();
        while harness.approver.availability_checks() == 0 {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "(request): expected it judged | received: nothing in 30s"
            );
            std::thread::yield_now();
        }
        harness.agent.replace_keys(vec![reloaded]);
        drop(dialog_in_front);
        assert_failure(&waiting.join().unwrap());
    });
    assert_eq!(harness.audit.last().reason.as_deref(), Some("origin-not-allowed"));
    assert!(harness.approver.requests().is_empty(), "(dialogs): expected none");
}

/// A reload can also land between the judgement of an answer and what is kept of it.
#[test]
fn nothing_is_kept_for_a_key_whose_policy_changed_since_it_was_judged() {
    let confirm = policy(Gate::Confirm, Retention::Session);
    let changed = KeyPolicy { burst: false, ..confirm.clone() };
    for (case, reloaded, expected) in [
        ("the same policy", vec![confirm.clone()], true),
        ("another policy", vec![changed], false),
        ("removed", Vec::new(), false),
    ] {
        let mut harness = Harness::with_key("id_ed25519", confirm.clone());
        let judged = harness.agent.entry_where(|_| true).unwrap();
        let locks_seen = harness.agent.state().locks_of(&judged);
        let entries: Vec<KeyEntry> = reloaded
            .into_iter()
            .map(|policy| harness.entry("work", "id_ed25519", policy))
            .collect();
        harness.agent.replace_keys(entries);

        let lineage = requester(100, "ssh-keygen", false).lineage.unwrap();
        let key = KeyAtHand::unlock(&judged, Some(PASSPHRASE)).unwrap();
        let approved = Approved {
            key: None,
            locks_seen,
            retain: Some(Retention::Session),
            burst: Some(Duration::from_secs(30)),
            session: None,
            by_quick_unlock: false,
        };
        let now = harness.clock.now();
        let kept = harness.agent.apply(
            &judged,
            &key,
            &Origin::Local,
            None,
            Some(&lineage),
            &approved,
            &confirm,
            now,
        );
        assert_eq!(kept, Ok(expected), "({case}): expected the key kept: {expected}");
        let granted =
            harness.agent.burst_covers(&judged, &Origin::Local, Some(&lineage), &confirm, now);
        assert_eq!(granted, expected, "({case}): expected a grant: {expected}");
        let unlocked = harness
            .agent
            .statuses()
            .iter()
            .any(|status| matches!(status.state, KeyState::Unlocked { .. }));
        assert_eq!(unlocked, expected, "({case}): expected the key kept unlocked: {expected}");
    }
}

/// Regression: shortening `[agent] burst` left the grants in force with their old time.
#[test]
fn a_shorter_burst_setting_cuts_the_grants_in_force_and_the_one_being_chosen() {
    let shorter =
        AgentSettings { prompt_timeout: Duration::from_secs(90), burst: Duration::from_secs(10) };
    for while_open in [false, true] {
        let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
        let data = sshsig_data("git");
        let sign = || call(&mut harness.local(), sign_request(&ed25519(), &data, 0));
        if while_open {
            let agent = Arc::clone(&harness.agent);
            harness.approver.while_next_dialog_is_open(move || agent.set_settings(shorter));
        }
        harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
        assert_signed(&sign(), &ed25519(), &data);
        if !while_open {
            harness.agent.set_settings(shorter);
        }

        harness.clock.advance(Duration::from_secs(9));
        assert_signed(&sign(), &ed25519(), &data);
        assert_eq!(harness.approver.requests().len(), 1, "(while open: {while_open}, at 9 s)");
        harness.clock.advance(Duration::from_secs(1));
        harness.approver.answer(Answer::approve());
        assert_signed(&sign(), &ed25519(), &data);
        assert_eq!(harness.approver.requests().len(), 2, "(while open: {while_open}, at 10 s)");
    }
}

/// Regression: the key list is built again once a vault is unlocked, now with the policy the
/// item carries, and the burst chosen in the dialog that unlocked it ended there.
#[test]
fn a_burst_chosen_while_unlocking_a_vault_outlives_the_rebuilt_key_list() {
    let carried = KeyPolicy {
        origins: vec![OriginRule::Local, OriginRule::Wsl],
        ..KeyPolicy::vault_default()
    };
    let tightened = KeyPolicy { burst: false, ..carried.clone() };
    for (case, rebuilt, dialogs) in
        [("the policy it was chosen under", carried.clone(), 1), ("another policy", tightened, 2)]
    {
        let vault = FakeVaultQuickUnlock::default();
        let (harness, unlocked) = serve_sealed_vault_key(
            Harness::new(),
            KeyPolicy::vault_default(),
            carried.clone(),
            Vec::new(),
            &vault,
        );
        harness.approver.answer(Answer { burst: true, ..Answer::secret(MASTER_PASSWORD) });
        sign_locally_with_sealed_key(&harness);

        let entry = sealed_vault_entry(rebuilt.clone(), rebuilt, Vec::new(), &unlocked, &vault);
        harness.agent.replace_keys(vec![entry]);
        harness.approver.answer(Answer::approve());
        sign_locally_with_sealed_key(&harness);
        let received = harness.approver.requests().len();
        assert_eq!(
            received, dialogs,
            "({case}): expected {dialogs} dialogs | received: {received}"
        );
    }
}

#[test]
fn burst_is_not_offered_when_the_policy_or_the_transport_cannot_support_it() {
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.burst = false;
    let harness = Harness::with_key("id_ed25519", key_policy);
    harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
    let mut connection = harness.local();
    call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0));
    assert_eq!(harness.approver.requests()[0].burst_seconds, None);
    // The prompter asked for a burst that was not offered; it is ignored.
    harness.approver.answer(Answer::approve());
    call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0));
    assert_eq!(harness.approver.requests().len(), 2);

    // A requester the transport could not identify cannot be recognised again.
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let anonymous = Requester::default();
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(
        &mut harness.agent.connect(Transport::Local, anonymous),
        sign_request(&ed25519(), &sshsig_data("git"), 0),
    );
    assert_eq!(harness.approver.requests()[0].burst_seconds, None);
    assert_eq!(harness.approver.requests()[0].process, None);
}

#[test]
fn passphrase_gate_retypes_the_passphrase_and_retains_nothing() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Passphrase, Retention::Never));
    let data = sshsig_data("git");
    for _ in 0..2 {
        harness.approver.answer(Answer::secret(PASSPHRASE));
        assert_signed(
            &call(&mut harness.local(), sign_request(&ed25519(), &data, 0)),
            &ed25519(),
            &data,
        );
    }
    let requests = harness.approver.requests();
    assert!(
        requests
            .iter()
            .all(|request| request.ask == proto::Ask::Passphrase && request.retention.is_none())
    );
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
}

#[test]
fn wrong_passphrase_is_rejected_then_the_right_one_signs() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Never));
    let data = sshsig_data("git");
    harness.approver.script(Dialog::Answers(vec![
        Answer::secret("not the passphrase"),
        // An empty field is not an attempt.
        Answer::approve(),
        Answer::secret(PASSPHRASE),
    ]));
    assert_signed(
        &call(&mut harness.local(), sign_request(&ed25519(), &data, 0)),
        &ed25519(),
        &data,
    );
    assert_eq!(
        harness.approver.verdicts(),
        [
            proto::Verdict::Rejected {
                message: "Wrong passphrase. Try again.".into(),
                reason: Some(proto::Rejection::WrongPassphrase)
            },
            proto::Verdict::Rejected {
                message: "Type the passphrase.".into(),
                reason: Some(proto::Rejection::TypePassphrase)
            },
            proto::Verdict::Accepted,
        ]
    );
    assert_eq!(harness.approver.requests().len(), 1);
}

#[test]
fn third_wrong_passphrase_closes_the_dialog_and_denies() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
    harness.approver.script(Dialog::Answers(vec![
        Answer::secret("one"),
        Answer::secret("two"),
        Answer::secret("three"),
        Answer::secret(PASSPHRASE),
    ]));
    assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0)));
    let verdicts = harness.approver.verdicts();
    assert_eq!(verdicts.len(), 3);
    assert_eq!(verdicts[2], proto::Verdict::Cancelled);
    let event = harness.audit.last();
    assert_eq!(
        (event.outcome, event.reason.as_deref()),
        (AuditOutcome::Denied, Some("too-many-attempts"))
    );
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
}

#[test]
fn denial_timeout_and_prompter_failure_each_fail_with_their_own_reason() {
    let cases = [
        (Dialog::Answers(vec![Answer::deny()]), AuditOutcome::Denied, "user-denied"),
        (Dialog::TimedOut, AuditOutcome::Denied, "timeout"),
        (Dialog::Failed, AuditOutcome::Failed, "prompter-failed"),
        (
            Dialog::Answers(vec![Answer { wrong_id: true, ..Answer::secret(PASSPHRASE) }]),
            AuditOutcome::Failed,
            "prompter-protocol",
        ),
    ];
    for (dialog, outcome, reason) in cases {
        let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
        harness.approver.script(dialog);
        assert_failure(&call(
            &mut harness.local(),
            sign_request(&ed25519(), &sshsig_data("git"), 0),
        ));
        let event = harness.audit.last();
        assert_eq!((event.outcome, event.reason.as_deref()), (outcome, Some(reason)));
        assert_eq!(event.approval, None);
        assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked, "reason {reason}");
    }
}

#[test]
fn client_that_left_gets_no_dialog() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let mut body = sign_request(&ed25519(), &sshsig_data("git"), 0);
    let reply = call_with(&mut harness.local(), &mut body, &|| true);
    assert_failure(&reply);
    assert!(harness.approver.requests().is_empty());
    let event = harness.audit.last();
    assert_eq!((event.outcome, event.reason.as_deref()), (AuditOutcome::Denied, Some("cancelled")));
}

#[test]
fn no_prompter_denies_a_key_that_needs_one() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    harness.approver.set_available(Prompter::Unavailable);
    assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0)));
    assert!(harness.approver.requests().is_empty());
    assert_eq!(harness.audit.last().reason.as_deref(), Some("no-prompter"));
}

#[test]
fn unencrypted_key_signs_without_asking_under_gate_none_and_after_a_click_under_confirm() {
    let key_blob = fixture_public_blob("id_ed25519_plain");
    let data = sshsig_data("git");

    let harness = Harness::with_key("id_ed25519_plain", policy(Gate::None, Retention::Never));
    assert_signed(&call(&mut harness.local(), sign_request(&key_blob, &data, 0)), &key_blob, &data);
    assert!(harness.approver.requests().is_empty());

    let harness = Harness::with_key("id_ed25519_plain", policy(Gate::Confirm, Retention::Never));
    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut harness.local(), sign_request(&key_blob, &data, 0)), &key_blob, &data);
    assert_eq!(harness.approver.requests()[0].ask, proto::Ask::Confirm);
    assert_eq!(harness.audit.last().approval.as_deref(), Some("confirm"));
}

#[test]
fn requests_that_can_never_be_signed_fail_without_a_dialog() {
    let harness = Harness::with_key("id_rsa", policy(Gate::None, Retention::Session));
    let data = sshsig_data("git");
    let mut connection = harness.local();

    // A key the agent does not serve.
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &data, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("unknown-key"));

    // RSA with neither SHA-2 flag asks for SHA-1.
    assert_failure(&call(&mut connection, sign_request(&fixture_public_blob("id_rsa"), &data, 0)));
    let event = harness.audit.last();
    assert_eq!(event.reason.as_deref(), Some("sha1-refused"));
    assert_eq!(event.subject.as_deref(), Some("work"));

    // FIDO keys, and the certificates of FIDO keys, that no entry serves.
    for algorithm in ["sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com"] {
        let mut key_blob = Vec::new();
        Writer::new(&mut key_blob).string(algorithm.as_bytes()).string(&[0; 32]);
        assert_failure(&call(&mut connection, sign_request(&key_blob, &data, 0)));
        assert_eq!(
            harness.audit.last().reason.as_deref(),
            Some("unknown-key"),
            "({algorithm} blob nothing serves): expected unknown-key"
        );
    }

    // A certificate that is not one: nothing is listed under it.
    let mut not_a_certificate = Vec::new();
    Writer::new(&mut not_a_certificate)
        .string(b"ssh-ed25519-cert-v01@openssh.com")
        .string(&[0; 32]);
    assert_failure(&call(&mut connection, sign_request(&not_a_certificate, &data, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("unknown-key"));

    // Bytes that are no request at all.
    assert_failure(&call(&mut connection, vec![13, 0, 0]));
    assert_failure(&call(&mut connection, vec![200]));
    assert!(harness.approver.requests().is_empty());
}

#[test]
fn local_login_shows_the_user_and_the_resolved_host() {
    let hosts = StaticHosts::default().with("host_ed25519", &["web1.example.com"]);
    let mut harness = Harness::with_hosts(hosts);
    let entry = harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session));
    harness.agent.replace_keys(vec![entry]);

    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"session-1", false),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);

    let data = login_data(b"session-1", "deploy", &ed25519(), Some(&host_blob("host_ed25519")));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    let request = &harness.approver.requests()[0];
    assert_eq!(request.origin, proto::Origin::Local);
    let proto::Action::SshLogin { user, host, host_key_fingerprint, .. } = &request.action else {
        panic!("expected Action::SshLogin | received: {:?}", request.action);
    };
    assert_eq!((user.as_str(), host.as_deref()), ("deploy", Some("web1.example.com")));
    assert!(host_key_fingerprint.as_deref().unwrap().starts_with("SHA256:"));

    let event = harness.audit.last();
    assert_eq!(event.purpose.as_deref(), Some("login deploy"));
    assert_eq!(event.host.as_deref(), Some("web1.example.com"));
    assert_eq!(event.origin.as_deref(), Some("local"));
}

#[test]
fn a_git_signature_dialog_names_the_folder_the_signing_process_works_in() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let folder = CountedDirectory::new("/home/ana/projects/chaveiro");
    let mut connection =
        harness.agent.connect(Transport::Local, requester_in(100, "ssh-keygen", false, &folder));
    let data = sshsig_data("git");
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    let request = &harness.approver.requests()[0];
    assert_eq!(request.action, proto::Action::SshSignature { namespace: "git".into() });
    assert_eq!(
        request.process.as_ref().and_then(|process| process.working_directory.as_deref()),
        Some("/home/ana/projects/chaveiro")
    );
    assert_eq!(folder.reads(), 1, "(reads): expected one read for one dialog");
}

#[test]
fn a_login_dialog_never_reads_the_working_directory() {
    let hosts = StaticHosts::default().with("host_ed25519", &["web1.example.com"]);
    let mut harness = Harness::with_hosts(hosts);
    let entry = harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session));
    harness.agent.replace_keys(vec![entry]);
    let folder = CountedDirectory::new("/home/ana/projects/chaveiro");

    let mut connection =
        harness.agent.connect(Transport::Local, requester_in(7, "ssh", true, &folder));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"session-1", false),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);
    let data = login_data(b"session-1", "deploy", &ed25519(), Some(&host_blob("host_ed25519")));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    let request = &harness.approver.requests()[0];
    assert!(matches!(request.action, proto::Action::SshLogin { .. }), "received: {request:?}");
    assert_eq!(request.process.as_ref().unwrap().working_directory, None);
    assert_eq!(folder.reads(), 0, "(reads): expected a login to cost no read");
}

#[test]
fn only_a_signature_on_this_computer_or_from_wsl_carries_a_folder() {
    let folder = CountedDirectory::new("/srv/app");
    let requester = requester_in(7, "ssh", true, &folder);
    let signature = proto::Action::SshSignature { namespace: "file".into() };
    let wsl = proto::Origin::Wsl { distribution: Some("Ubuntu".into()) };
    let forwarded = proto::Origin::Forwarded {
        host: None,
        host_key_fingerprint: "SHA256:hop".into(),
        through: Vec::new(),
    };
    let shown = |action: &proto::Action, origin: &proto::Origin| {
        process_for_prompt(&requester, action, origin).unwrap().working_directory
    };

    assert_eq!(shown(&signature, &proto::Origin::Local).as_deref(), Some("/srv/app"));
    assert_eq!(shown(&signature, &wsl).as_deref(), Some("/srv/app"));
    assert_eq!(folder.reads(), 2);
    for (action, origin) in [
        (&signature, &forwarded),
        (&signature, &proto::Origin::Unknown),
        (&proto::Action::SshUnrecognized, &proto::Origin::Local),
        (&proto::Action::Unlock, &proto::Origin::Local),
        (&proto::Action::Reveal, &proto::Origin::Local),
    ] {
        assert_eq!(shown(action, origin), None, "(action {action:?}, origin {origin:?})");
    }
    assert_eq!(folder.reads(), 2, "(reads): expected no read outside a local or WSL signature");
}

#[test]
fn a_requester_without_a_folder_or_a_process_shows_none() {
    let signature = proto::Action::SshSignature { namespace: "git".into() };
    let without_folder = requester(7, "ssh-keygen", false);
    assert_eq!(
        process_for_prompt(&without_folder, &signature, &proto::Origin::Local)
            .unwrap()
            .working_directory,
        None
    );
    assert_eq!(
        process_for_prompt(&Requester::default(), &signature, &proto::Origin::Local),
        None,
        "(anonymous requester): expected no process line"
    );
}

#[test]
fn a_folder_is_cleaned_for_display_before_it_reaches_the_dialog() {
    let claimed = WorkingDirectory::claimed("/home/ana/\u{202E}gpj\nrepo".to_owned());
    assert_eq!(claimed.read().as_deref(), Some("/home/ana/gpjrepo"));
    assert_eq!(WorkingDirectory::claimed("\n".to_owned()).read(), None);
    let long = format!("/{}chaveiro", "deep/".repeat(300));
    let kept = WorkingDirectory::claimed(long).read().unwrap();
    assert!(kept.ends_with("/deep/chaveiro"), "(kept path): expected its end | received: {kept}");
    assert!(kept.chars().count() <= 512, "(kept path): expected at most 512 characters");
}

#[test]
fn working_directories_are_equal_only_when_they_are_the_same_source() {
    let first = WorkingDirectory::claimed("/srv/a".to_owned());
    assert_eq!(first, first.clone());
    assert_ne!(first, WorkingDirectory::claimed("/srv/a".to_owned()));
}

#[test]
fn login_without_a_bind_is_refused_by_a_local_only_key() {
    // What an ssh older than 8.9 sends: no session bind at all.
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let data = login_data(b"session-1", "deploy", &ed25519(), None);
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &data, 0)));
    assert!(harness.approver.requests().is_empty());
    let event = harness.audit.last();
    assert_eq!(
        (event.outcome, event.reason.as_deref()),
        (AuditOutcome::Refused, Some("origin-not-allowed"))
    );
    assert_eq!(event.origin.as_deref(), Some("unknown"));
}

#[test]
fn login_without_a_bind_is_asked_when_the_key_allows_unknown_origins() {
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.origins.push(OriginRule::Unknown);
    let harness = Harness::with_key("id_ed25519", key_policy);
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let data = login_data(b"session-1", "deploy", &ed25519(), None);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests()[0].origin, proto::Origin::Unknown);
}

#[test]
fn forwarded_request_is_refused_by_a_local_only_key_without_a_dialog() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"to-hop", true),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);

    assert_failure(&call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0)));
    assert!(harness.approver.requests().is_empty());
    let event = harness.audit.last();
    assert_eq!(event.reason.as_deref(), Some("origin-not-allowed"));
    assert!(
        event.origin.as_deref().unwrap().starts_with("forwarded:SHA256:"),
        "received: {:?}",
        event.origin
    );
}

#[test]
fn forwarded_request_is_asked_when_the_hop_is_allowed_by_name() {
    let hosts = StaticHosts::default()
        .with("host_ed25519", &["hop.example.com"])
        .with("host_rsa", &["target.example.com"]);
    let mut harness = Harness::with_hosts(hosts);
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.origins.push(OriginRule::ForwardedHost("hop.example.com".into()));
    let entry = harness.entry("work", "id_ed25519", key_policy);
    harness.agent.replace_keys(vec![entry]);

    // ssh -A hop, then ssh target on hop.
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    for (host, session, forwarding) in
        [("host_ed25519", b"to-hop".as_slice(), true), ("host_rsa", b"to-target", false)]
    {
        let bind = extension_request(
            "session-bind@openssh.com",
            &bind_contents(host, session, forwarding),
        );
        assert_eq!(call(&mut connection, bind), [SUCCESS]);
    }
    let data = login_data(b"to-target", "root", &ed25519(), Some(&host_blob("host_rsa")));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    let request = &harness.approver.requests()[0];
    let proto::Origin::Forwarded { host, host_key_fingerprint, through } = &request.origin else {
        panic!("expected Origin::Forwarded | received: {:?}", request.origin);
    };
    assert_eq!(host.as_deref(), Some("hop.example.com"));
    assert!(host_key_fingerprint.starts_with("SHA256:"));
    assert!(through.is_empty());
    assert!(matches!(
        &request.action,
        proto::Action::SshLogin { user, host: Some(host), .. } if user == "root" && host == "target.example.com"
    ));
    let event = harness.audit.last();
    assert_eq!(event.origin.as_deref(), Some("forwarded:hop.example.com"));
    assert_eq!(event.host.as_deref(), Some("target.example.com"));
}

#[test]
fn every_hop_of_a_forwarded_path_has_to_be_allowed() {
    let hosts = StaticHosts::default()
        .with("host_ed25519", &["hop.example.com"])
        .with("host_rsa", &["inner.example.com"]);
    let chain = |harness: &Harness| {
        // ssh -A hop, ssh -A inner on hop, then a signature requested on inner.
        let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
        for (host, session) in [("host_ed25519", b"to-hop".as_slice()), ("host_rsa", b"to-inner")] {
            let bind =
                extension_request("session-bind@openssh.com", &bind_contents(host, session, true));
            assert_eq!(call(&mut connection, bind), [SUCCESS]);
        }
        call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0))
    };

    // Trusting the inner host alone is not enough: the request also passed through hop.
    let mut harness = Harness::with_hosts(hosts.clone());
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.origins.push(OriginRule::ForwardedHost("inner.example.com".into()));
    let entry = harness.entry("work", "id_ed25519", key_policy.clone());
    harness.agent.replace_keys(vec![entry]);
    assert_failure(&chain(&harness));
    assert!(harness.approver.requests().is_empty());
    assert_eq!(harness.audit.last().reason.as_deref(), Some("origin-not-allowed"));

    let mut harness = Harness::with_hosts(hosts);
    key_policy.origins.push(OriginRule::ForwardedHost("hop.*".into()));
    let entry = harness.entry("work", "id_ed25519", key_policy);
    harness.agent.replace_keys(vec![entry]);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_eq!(chain(&harness)[0], SIGN_RESPONSE);
    assert_eq!(
        harness.approver.requests()[0].origin,
        proto::Origin::Forwarded {
            host: Some("inner.example.com".into()),
            host_key_fingerprint: HostKey::parse(&host_blob("host_rsa"), 0).unwrap().fingerprint,
            through: vec!["hop.example.com".into()],
        }
    );
}

#[test]
fn forwarding_from_wsl_needs_the_wsl_origin_too() {
    let hosts = StaticHosts::default().with("host_ed25519", &["hop.example.com"]);
    let mut harness = Harness::with_hosts(hosts);
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.origins.push(OriginRule::ForwardedHost("hop.example.com".into()));
    let entry = harness.entry("work", "id_ed25519", key_policy);
    harness.agent.replace_keys(vec![entry]);

    let mut connection = harness.agent.connect(Transport::Wsl, requester(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"to-hop", true),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("origin-not-allowed"));
}

#[test]
fn wsl_requests_are_their_own_origin() {
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    let harness = Harness::with_key("id_ed25519", key_policy.clone());
    let mut connection = harness.agent.connect(Transport::Wsl, requester(100, "ssh-keygen", false));
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0)));
    assert_eq!(harness.audit.last().origin.as_deref(), Some("wsl"));

    key_policy.origins = vec![OriginRule::Wsl];
    let harness = Harness::with_key("id_ed25519", key_policy);
    let mut connection = harness.agent.connect(Transport::Wsl, requester(100, "ssh-keygen", false));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let data = sshsig_data("git");
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests()[0].origin, proto::Origin::Wsl { distribution: None });
}

#[test]
fn a_named_wsl_distribution_reaches_the_dialog_and_the_audit_log() {
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.origins = vec![OriginRule::Wsl];
    let harness = Harness::with_key("id_ed25519", key_policy);
    let from_ubuntu =
        Requester { distribution: Some("Ubuntu".into()), ..requester(100, "ssh-keygen", false) };
    let mut connection = harness.agent.connect(Transport::Wsl, from_ubuntu);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let data = sshsig_data("git");
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(
        harness.approver.requests()[0].origin,
        proto::Origin::Wsl { distribution: Some("Ubuntu".into()) }
    );
    assert_eq!(harness.audit.last().origin.as_deref(), Some("wsl:Ubuntu"));
}

#[test]
fn a_request_from_a_container_is_not_local_and_is_refused_unless_the_key_names_it() {
    // The same unbound file signature `ssh-keygen -Y sign` makes, from a container.
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let from_container = requester_in_container(100, "ssh-keygen", false);
    let mut connection = harness.agent.connect(Transport::Local, from_container);
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0)));

    assert!(harness.approver.requests().is_empty(), "(dialog): expected none before the refusal");
    let record = harness.audit.last();
    assert_eq!(record.reason.as_deref(), Some("origin-not-allowed"));
    assert_eq!(record.origin.as_deref(), Some("container:docker-3f2a9c1d4e5b"));
}

#[test]
fn a_key_that_names_the_container_origin_signs_for_it_and_the_dialog_and_log_say_where() {
    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.origins = vec![OriginRule::Container];
    let harness = Harness::with_key("id_ed25519", key_policy);
    let mut connection =
        harness.agent.connect(Transport::Local, requester_in_container(100, "ssh-keygen", false));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let data = sshsig_data("git");
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    assert_eq!(
        harness.approver.requests()[0].origin,
        proto::Origin::Container {
            container: Some("docker 3f2a9c1d4e5b".into()),
            namespace: Some("user:[4026532456]".into()),
        }
    );
    assert_eq!(harness.audit.last().origin.as_deref(), Some("container:docker-3f2a9c1d4e5b"));

    // The same key does not answer a program on the host: `container` does not mean `local`.
    let mut on_host = harness.local();
    assert_failure(&call(&mut on_host, sign_request(&ed25519(), &data, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("origin-not-allowed"));
}

#[test]
fn a_container_login_with_a_bind_is_a_container_request_not_a_local_one() {
    // `ssh` in the container binds the session it logs in to, so its route is direct; where
    // the process runs is what makes it a container request.
    let mut harness = Harness::with_hosts(StaticHosts::default());
    let entry = harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session));
    harness.agent.replace_keys(vec![entry]);
    let mut connection =
        harness.agent.connect(Transport::Local, requester_in_container(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"session-1", false),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);
    let login = login_data(b"session-1", "deploy", &ed25519(), None);
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &login, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("origin-not-allowed"));
    assert_eq!(harness.audit.last().origin.as_deref(), Some("container:docker-3f2a9c1d4e5b"));
}

#[test]
fn an_unbound_ssh_client_in_a_container_needs_unknown_as_well() {
    // An `ssh` that sent no bind may be relaying a remote host's request: `container` alone
    // does not cover that.
    let signed_with = |origins: Vec<OriginRule>| {
        let mut key_policy = policy(Gate::Confirm, Retention::Session);
        key_policy.origins = origins;
        let harness = Harness::with_key("id_ed25519", key_policy);
        let mut connection =
            harness.agent.connect(Transport::Local, requester_in_container(7, "ssh", true));
        harness.approver.answer(Answer::secret(PASSPHRASE));
        let reply = call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0));
        (reply, harness.audit.last())
    };
    let (reply, record) = signed_with(vec![OriginRule::Container]);
    assert_failure(&reply);
    assert_eq!(record.reason.as_deref(), Some("origin-not-allowed"));

    let (reply, record) = signed_with(vec![OriginRule::Container, OriginRule::Unknown]);
    assert_eq!(reply[0], SIGN_RESPONSE);
    assert_eq!(record.origin.as_deref(), Some("container:docker-3f2a9c1d4e5b"));
}

#[test]
fn a_forwarded_request_carried_by_a_container_needs_the_container_origin_too() {
    let hosts = StaticHosts::default().with("host_ed25519", &["hop.example.com"]);
    let request = |origins: Vec<OriginRule>| {
        let mut harness = Harness::with_hosts(hosts.clone());
        let mut key_policy = policy(Gate::Confirm, Retention::Session);
        key_policy.origins = origins;
        let entry = harness.entry("work", "id_ed25519", key_policy);
        harness.agent.replace_keys(vec![entry]);
        let mut connection =
            harness.agent.connect(Transport::Local, requester_in_container(7, "ssh", true));
        let bind = extension_request(
            "session-bind@openssh.com",
            &bind_contents("host_ed25519", b"to-hop", true),
        );
        assert_eq!(call(&mut connection, bind), [SUCCESS]);
        harness.approver.answer(Answer::secret(PASSPHRASE));
        let reply = call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0));
        (reply, harness.audit.last(), harness.approver.requests())
    };
    let hop = OriginRule::ForwardedHost("hop.example.com".into());

    let (reply, record, shown) = request(vec![hop.clone()]);
    assert_failure(&reply);
    assert_eq!(record.reason.as_deref(), Some("origin-not-allowed"));
    assert!(shown.is_empty());

    let (reply, record, shown) = request(vec![hop, OriginRule::Container]);
    assert_eq!(reply[0], SIGN_RESPONSE);
    // The host that asked is what the dialog and the log show; the container only had to
    // be allowed.
    assert_eq!(record.origin.as_deref(), Some("forwarded:hop.example.com"));
    assert!(matches!(shown[0].origin, proto::Origin::Forwarded { .. }), "received: {shown:?}");
}

#[test]
fn a_requester_whose_namespaces_could_not_be_read_is_a_container_request() {
    // Nothing shows it to be on the host, so `local` does not cover it.
    let unreadable = || Requester {
        container: Some(ContainerPeer::default()),
        ..requester(100, "ssh-keygen", false)
    };
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let mut connection = harness.agent.connect(Transport::Local, unreadable());
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &sshsig_data("git"), 0)));
    assert_eq!(harness.audit.last().origin.as_deref(), Some("container:unreadable"));

    let mut key_policy = policy(Gate::Confirm, Retention::Session);
    key_policy.origins = vec![OriginRule::Container];
    let harness = Harness::with_key("id_ed25519", key_policy);
    let mut connection = harness.agent.connect(Transport::Local, unreadable());
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let data = sshsig_data("git");
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(
        harness.approver.requests()[0].origin,
        proto::Origin::Container { container: None, namespace: None }
    );
}

#[test]
fn the_audit_label_of_a_container_prefers_its_name_then_the_namespace() {
    let label = |name: Option<&str>, namespace: Option<&str>| {
        ContainerPeer { name: name.map(Into::into), namespace: namespace.map(Into::into) }
            .audit_detail()
    };
    assert_eq!(label(Some("podman 0a1b2c3d4e5f"), Some("user:[1]")), "podman-0a1b2c3d4e5f");
    assert_eq!(label(None, Some("user:[4026532456]")), "user:[4026532456]");
    assert_eq!(label(None, None), "unreadable");
}

#[test]
fn login_that_contradicts_its_bind_is_refused_as_a_violation() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"session-1", false),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);

    let data = login_data(b"another-session", "deploy", &ed25519(), None);
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &data, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("session-mismatch"));
    assert!(harness.approver.requests().is_empty());
}

#[test]
fn extensions_answer_success_extension_failure_or_failure() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let mut connection = harness.local();
    let good = bind_contents("host_ed25519", b"session-1", true);
    assert_eq!(
        call(&mut connection, extension_request("session-bind@openssh.com", &good)),
        [SUCCESS]
    );
    // The same session twice.
    assert_eq!(
        call(&mut connection, extension_request("session-bind@openssh.com", &good)),
        [EXTENSION_FAILURE]
    );
    assert_eq!(
        call(&mut connection, extension_request("session-bind@openssh.com", b"junk")),
        [EXTENSION_FAILURE]
    );
    assert_failure(&call(&mut connection, extension_request("query", b"")));
}

#[test]
fn ssh_add_cannot_change_the_agent_and_its_request_is_wiped() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let mut connection = harness.local();
    for message_type in [17_u8, 18, 19, 22, 23, 25] {
        let mut body = vec![message_type];
        body.extend_from_slice(b"private key bytes");
        let reply = call_with(&mut connection, &mut body, &|| false);
        assert_failure(&reply);
        assert!(
            body.iter().all(|&byte| byte == 0),
            "(request body): expected all zero | received: {body:?}"
        );
        let event = harness.audit.last();
        assert_eq!(event.action, AuditAction::Mutate);
        assert_eq!(
            (event.outcome, event.reason.as_deref()),
            (AuditOutcome::Refused, Some("agent-is-read-only"))
        );
    }
    assert_eq!(harness.agent.identities().len(), 1);
}

#[test]
fn lock_wipes_the_key_and_its_burst_grants() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = sshsig_data("git");
    let mut connection = harness.local();
    harness.approver.answer(Answer { burst: true, ..Answer::secret(PASSPHRASE) });
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);

    assert_eq!(harness.agent.lock(Some("no-such-key")), 0);
    assert_eq!(harness.agent.lock(Some("work")), 1);
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
    let event = harness.audit.last();
    assert_eq!(
        (event.action, event.reason.as_deref(), event.subject.as_deref()),
        (AuditAction::Lock, Some("user"), Some("work"))
    );
    assert_eq!(
        event.subject_id.as_deref(),
        harness.agent.statuses().first().map(|status| status.public.fingerprint.as_str()),
        "(lock record): expected the locked key's fingerprint"
    );
    // Locking twice changes nothing and records nothing.
    assert_eq!(harness.agent.lock(None), 0);
    assert_eq!(harness.audit.events().len(), 2);

    // The burst went with the key: the next use asks for the passphrase again.
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests()[1].ask, proto::Ask::Passphrase);
}

#[test]
fn session_events_lock_only_the_keys_that_list_them() {
    let mut harness = Harness::new();
    let mut strict = policy(Gate::None, Retention::Session);
    strict.relock_on = BTreeSet::from([RelockEvent::ScreenLock]);
    let entries = vec![
        harness.entry("strict", "id_ed25519", strict),
        harness.entry("relaxed", "id_ecdsa_p256", policy(Gate::None, Retention::Session)),
    ];
    harness.agent.replace_keys(entries);
    for name in ["id_ed25519", "id_ecdsa_p256"] {
        harness.approver.answer(Answer::secret(PASSPHRASE));
        call(
            &mut harness.local(),
            sign_request(&fixture_public_blob(name), &sshsig_data("git"), 0),
        );
    }

    assert_eq!(harness.agent.relock(RelockEvent::Suspend), 0);
    assert_eq!(harness.agent.relock(RelockEvent::ScreenLock), 1);
    let states: Vec<KeyState> =
        harness.agent.statuses().into_iter().map(|status| status.state).collect();
    assert_eq!(states, [KeyState::Locked, KeyState::Unlocked { remaining: None }]);
    let event = harness.audit.last();
    assert_eq!(
        (event.reason.as_deref(), event.subject.as_deref()),
        (Some("screen-lock"), Some("strict")),
        "(screen-lock record): expected the one key it locked named"
    );
}

/// Two keys from files, both unlocked with no time limit.
fn two_unlocked_keys(retention: Retention) -> Harness {
    let mut harness = Harness::new();
    let entries = vec![
        harness.entry("work", "id_ed25519", policy(Gate::None, retention)),
        harness.entry("deploy", "id_ecdsa_p256", policy(Gate::None, retention)),
    ];
    harness.agent.replace_keys(entries);
    for name in ["id_ed25519", "id_ecdsa_p256"] {
        harness.approver.answer(Answer::secret(PASSPHRASE));
        call(
            &mut harness.local(),
            sign_request(&fixture_public_blob(name), &sshsig_data("git"), 0),
        );
    }
    harness
}

#[test]
fn locking_every_key_is_one_record_that_names_none_of_them() {
    let harness = two_unlocked_keys(Retention::Session);
    let before = harness.audit.events().len();

    assert_eq!(harness.agent.lock(None), 2);

    let records = harness.audit.events();
    assert_eq!(
        records.len(),
        before + 1,
        "(lock of two keys): expected one record | received: {:?}",
        records.get(before..)
    );
    let event = harness.audit.last();
    assert_eq!(
        (event.action, event.reason.as_deref(), event.subject.as_deref(), event.subject_id),
        (AuditAction::Lock, Some(LOCKED_BY_USER), None, None)
    );
}

#[test]
fn a_lock_with_a_record_keeps_what_the_caller_said_and_names_the_key() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));
    let record = AuditEvent { origin: Some("local".to_owned()), ..lock_event("user") };

    assert_eq!(harness.agent.lock_recording(Some("work"), record), 1);

    let event = harness.audit.last();
    assert_eq!(
        (event.origin.as_deref(), event.subject.as_deref()),
        (Some("local"), Some("work")),
        "(user lock): expected the caller's origin and the key's name"
    );
    assert!(
        event.subject_id.as_deref().is_some_and(|id| id.starts_with("SHA256:")),
        "(user lock): expected the key's fingerprint | received: {:?}",
        event.subject_id
    );
}

#[test]
fn a_key_whose_time_runs_out_is_recorded_as_expired_once() {
    let harness = two_unlocked_keys(Retention::For(Duration::from_secs(60)));
    let before = harness.audit.events().len();
    harness.agent.sweep();
    assert_eq!(harness.audit.events().len(), before, "(sweep before expiry): expected no record");

    harness.clock.advance(Duration::from_secs(60));
    harness.agent.sweep();
    harness.agent.sweep();

    let records = harness.audit.events();
    assert_eq!(
        records.len(),
        before + 1,
        "(two keys expiring together): expected one record | received: {:?}",
        records.get(before..)
    );
    let event = harness.audit.last();
    assert_eq!(
        (event.action, event.reason.as_deref(), event.subject.as_deref()),
        (AuditAction::Lock, Some(LOCKED_BY_EXPIRY), None)
    );
}

#[test]
fn replacing_the_key_set_keeps_unlocked_keys_unless_the_policy_got_stricter() {
    let mut harness = Harness::new();
    let entry = harness.entry("work", "id_ed25519", policy(Gate::None, Retention::Session));
    harness.agent.replace_keys(vec![entry]);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));

    // Renamed and joined by another key: still unlocked.
    let entries = vec![
        harness.entry("other", "id_ecdsa_p256", policy(Gate::None, Retention::Session)),
        harness.entry("renamed", "id_ed25519", policy(Gate::Confirm, Retention::Session)),
    ];
    harness.agent.replace_keys(entries);
    let statuses = harness.agent.statuses();
    assert_eq!(statuses[1].name, "renamed");
    assert_eq!(statuses[1].state, KeyState::Unlocked { remaining: None });
    assert_eq!(statuses[0].state, KeyState::Locked);

    // A policy that forbids retention drops what was retained.
    let entry = harness.entry("work", "id_ed25519", policy(Gate::None, Retention::Never));
    harness.agent.replace_keys(vec![entry]);
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);

    // A removed key is no longer served.
    harness.agent.replace_keys(Vec::new());
    assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0)));
}

#[test]
fn requests_waiting_for_the_same_key_share_one_dialog() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
    let data = sshsig_data("git");
    harness.approver.answer(Answer::secret(PASSPHRASE));

    // Whichever request gets the dialog unlocks the key; the others find it unlocked when
    // their turn comes and never open a second dialog.
    std::thread::scope(|scope| {
        for pid in 1..=4 {
            let (harness, data) = (&harness, &data);
            scope.spawn(move || {
                let mut connection =
                    harness.agent.connect(Transport::Local, requester(pid, "ssh-keygen", false));
                assert_signed(
                    &call(&mut connection, sign_request(&ed25519(), data, 0)),
                    &ed25519(),
                    data,
                );
            });
        }
    });
    assert_eq!(harness.approver.requests().len(), 1);
    assert_eq!(harness.audit.events().len(), 4);
}

/// The master password of [`SealedVaultKey`].
const MASTER_PASSWORD: &str = "open sesame";

/// A key in a vault of its own: the master password unlocks it, and only an unlocked
/// vault says which policy the key really carries.
struct SealedVaultKey {
    private_key: Vec<u8>,
    carried_policy: KeyPolicy,
    /// The `origins` of the key's local entry.
    named_locally: Vec<OriginRule>,
    unlocked: Arc<std::sync::atomic::AtomicBool>,
    /// The vault's Windows Hello.
    quick_unlock: FakeVaultQuickUnlock,
}

impl SealedVaultKey {
    fn is_unlocked(&self) -> bool {
        self.unlocked.load(Ordering::SeqCst)
    }
}

/// The Windows Hello of a [`SealedVaultKey`]'s vault. It offers a check while the vault is
/// locked, keeps the unlock records the key completes, and unlocks on a signed answer
/// unless the vault was locked while the check was open. It also stands for the vault's
/// syncs, which can bring the key another policy.
#[derive(Debug, Clone, Default)]
struct FakeVaultQuickUnlock(Arc<Mutex<FakeVaultQuickUnlockState>>);

#[derive(Debug, Default)]
struct FakeVaultQuickUnlockState {
    offers: u32,
    /// How often the key was opened with no secret, each of which the vault counts as a use.
    opened: u32,
    /// Offered with no check, as after the age limit ran out.
    expired_notice: Option<String>,
    /// A lock came while the check was open: a signed answer is thrown away.
    locked_while_open: bool,
    /// The item changed since the key was listed: a signed answer unlocks the vault, and
    /// the key it was listed with is gone. The unlocked vault does not give it either.
    key_changed: bool,
    /// The policy a sync brought for the key, in place of the one it carried.
    synced_policy: Option<KeyPolicy>,
    records: Vec<AuditEvent>,
    /// What the vault's source says while the user has not approved it.
    unapproved_source: Option<proto::UnapprovedVaultSource>,
    /// The check is one the daemon runs behind a button, as Touch ID is.
    daemon_runs_the_check: bool,
    /// The vault the source names for a dialog, as one of several does.
    vault_name: Option<String>,
}

impl FakeVaultQuickUnlock {
    /// The line of an unlock the fake threw away.
    const SUPERSEDED: &str = "The vault changed while Windows Hello was open.";

    /// A vault whose check is run by the daemon behind a button, answered with a press.
    fn in_the_daemon() -> Self {
        let fake = Self::default();
        fake.0.lock().unwrap().daemon_runs_the_check = true;
        fake
    }

    fn offers(&self) -> u32 {
        self.0.lock().unwrap().offers
    }

    fn opened(&self) -> u32 {
        self.0.lock().unwrap().opened
    }

    fn name_vault(&self, name: &str) {
        self.0.lock().unwrap().vault_name = Some(name.to_owned());
    }

    fn records(&self) -> Vec<AuditEvent> {
        self.0.lock().unwrap().records.clone()
    }

    fn expire(&self, notice: &str) {
        self.0.lock().unwrap().expired_notice = Some(notice.to_owned());
    }

    fn lock_while_open(&self) {
        self.0.lock().unwrap().locked_while_open = true;
    }

    fn change_the_key(&self) {
        self.0.lock().unwrap().key_changed = true;
    }

    /// A sync of the vault brings `policy` for the key.
    fn sync_policy(&self, policy: KeyPolicy) {
        self.0.lock().unwrap().synced_policy = Some(policy);
    }
}

/// The check of a [`FakeVaultQuickUnlock`], in a dialog.
struct FakeStartedVaultUnlock<'key> {
    key: &'key SealedVaultKey,
}

impl StartedQuickUnlock for FakeStartedVaultUnlock<'_> {
    fn finish(
        self: Box<Self>,
        answer: &proto::QuickUnlockAnswer,
        record: AuditEvent,
    ) -> Result<SecretBytes, QuickUnlockRefusal> {
        let mut state = self.key.quick_unlock.0.lock().unwrap();
        let answered = match answer {
            // A press is to a check the daemon runs what a signature is to one the dialog
            // runs: the proof the user was there.
            proto::QuickUnlockAnswer::Pressed if state.daemon_runs_the_check => {
                proto::QuickUnlockAnswer::Signed { signature: proto::Secret::new(String::new()) }
            }
            other => other.clone(),
        };
        let (result, outcome) = match &answered {
            proto::QuickUnlockAnswer::Signed { .. } if state.locked_while_open => (
                Err(QuickUnlockRefusal::Fallback(FakeVaultQuickUnlock::SUPERSEDED.to_owned())),
                AuditOutcome::Failed,
            ),
            proto::QuickUnlockAnswer::Signed { .. } if state.key_changed => {
                self.key.unlocked.store(true, Ordering::SeqCst);
                (Err(QuickUnlockRefusal::Key(UnlockError::KeyChanged)), AuditOutcome::Allowed)
            }
            proto::QuickUnlockAnswer::Signed { .. } => {
                self.key.unlocked.store(true, Ordering::SeqCst);
                (Ok(SecretBytes::new(self.key.private_key.clone())), AuditOutcome::Allowed)
            }
            _ => (
                Err(QuickUnlockRefusal::Fallback("Windows Hello was cancelled.".to_owned())),
                AuditOutcome::Denied,
            ),
        };
        state.records.push(AuditEvent {
            subject: Some("ana@example.com".to_owned()),
            outcome,
            approval: (outcome == AuditOutcome::Allowed).then(|| "quick-unlock".to_owned()),
            ..record
        });
        result
    }
}

impl KeySource for SealedVaultKey {
    fn protection(&self) -> Protection {
        Protection::MasterPassword
    }

    fn vault_name(&self) -> Option<String> {
        self.quick_unlock.0.lock().unwrap().vault_name.clone()
    }

    fn ready(&self) -> Option<SecretBytes> {
        let mut state = self.quick_unlock.0.lock().unwrap();
        (self.is_unlocked() && !state.key_changed).then(|| {
            state.opened += 1;
            SecretBytes::new(self.private_key.clone())
        })
    }

    fn is_ready(&self) -> bool {
        self.is_unlocked()
    }

    fn unlock(&self, secret: Option<&str>) -> Result<SecretBytes, UnlockError> {
        match secret {
            None => Err(UnlockError::SecretRequired),
            Some(MASTER_PASSWORD) => {
                self.unlocked.store(true, Ordering::SeqCst);
                if self.quick_unlock.0.lock().unwrap().key_changed {
                    return Err(UnlockError::KeyChanged);
                }
                Ok(SecretBytes::new(self.private_key.clone()))
            }
            Some(_) => Err(UnlockError::WrongSecret),
        }
    }

    fn policy_now(&self) -> Option<KeyPolicy> {
        let synced = self.quick_unlock.0.lock().unwrap().synced_policy.clone();
        self.is_unlocked().then(|| synced.unwrap_or_else(|| self.carried_policy.clone()))
    }

    fn origins_named_locally(&self) -> Vec<OriginRule> {
        self.named_locally.clone()
    }

    fn unapproved_source(&self) -> Option<proto::UnapprovedVaultSource> {
        self.quick_unlock.0.lock().unwrap().unapproved_source.clone()
    }

    fn quick_unlock(&self, _give_up: &dyn Fn() -> bool) -> QuickUnlockOffer<'_> {
        let mut state = self.quick_unlock.0.lock().unwrap();
        state.offers += 1;
        if let Some(notice) = state.expired_notice.take() {
            return QuickUnlockOffer { check: None, notice: Some(notice) };
        }
        if self.is_unlocked() {
            return QuickUnlockOffer::default();
        }
        let check = proto::QuickUnlock {
            mode: if state.daemon_runs_the_check {
                proto::QuickUnlockMode::UnlockInDaemon
            } else {
                proto::QuickUnlockMode::Unlock
            },
            credential: "chaveiro-quick-unlock-test".to_owned(),
            challenge: "AAEC".to_owned(),
        };
        QuickUnlockOffer {
            check: Some((check, Box::new(FakeStartedVaultUnlock { key: self }))),
            notice: None,
        }
    }
}

/// Serves the unencrypted fixture key as a vault key listed with the default policy of a
/// locked vault, which carries `carried_policy`. The flag is the vault's lock.
fn harness_with_sealed_vault_key(
    carried_policy: KeyPolicy,
) -> (Harness, Arc<std::sync::atomic::AtomicBool>) {
    sealed_vault_key_behind(Harness::new(), carried_policy, Vec::new())
}

/// As [`harness_with_sealed_vault_key`], served by `harness`, with a local entry whose
/// `origins` are `named_locally`.
fn sealed_vault_key_behind(
    harness: Harness,
    carried_policy: KeyPolicy,
    named_locally: Vec<OriginRule>,
) -> (Harness, Arc<std::sync::atomic::AtomicBool>) {
    serve_sealed_vault_key(
        harness,
        KeyPolicy::vault_default(),
        carried_policy,
        named_locally,
        &FakeVaultQuickUnlock::default(),
    )
}

/// As [`sealed_vault_key_behind`], with `hello` as the vault's Windows Hello, and a
/// prompter that runs it.
fn sealed_vault_key_with_hello(
    harness: Harness,
    carried_policy: KeyPolicy,
    named_locally: Vec<OriginRule>,
    hello: &FakeVaultQuickUnlock,
) -> (Harness, Arc<std::sync::atomic::AtomicBool>) {
    sealed_vault_key_listed_with_hello(
        harness,
        KeyPolicy::vault_default(),
        carried_policy,
        named_locally,
        hello,
    )
}

/// As [`sealed_vault_key_with_hello`], listed while locked with `listed`, the default
/// policy as the key's local entries tighten it.
fn sealed_vault_key_listed_with_hello(
    harness: Harness,
    listed: KeyPolicy,
    carried_policy: KeyPolicy,
    named_locally: Vec<OriginRule>,
    hello: &FakeVaultQuickUnlock,
) -> (Harness, Arc<std::sync::atomic::AtomicBool>) {
    let served = serve_sealed_vault_key(harness, listed, carried_policy, named_locally, hello);
    served.0.approver.set_runs_quick_unlock(true);
    served
}

fn serve_sealed_vault_key(
    harness: Harness,
    listed: KeyPolicy,
    carried_policy: KeyPolicy,
    named_locally: Vec<OriginRule>,
    hello: &FakeVaultQuickUnlock,
) -> (Harness, Arc<std::sync::atomic::AtomicBool>) {
    let unlocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let entry = sealed_vault_entry(listed, carried_policy, named_locally, &unlocked, hello);
    harness.agent.replace_keys(vec![entry]);
    (harness, unlocked)
}

/// The entry of the unencrypted fixture key as a vault lists it under `listed`, while
/// `unlocked` says whether the vault is open.
fn sealed_vault_entry(
    listed: KeyPolicy,
    carried_policy: KeyPolicy,
    named_locally: Vec<OriginRule>,
    unlocked: &Arc<std::sync::atomic::AtomicBool>,
    hello: &FakeVaultQuickUnlock,
) -> KeyEntry {
    let fixture = FixtureKey::new("id_ed25519_plain");
    let (file, public) = FileKeySource::open(&fixture.path, true).unwrap();
    KeyEntry {
        name: "deploy".to_owned(),
        public,
        policy: listed,
        kind: proto::KeySource::Vault,
        source: KeyBacking::PrivateKey(Box::new(SealedVaultKey {
            private_key: file.unlock(None).unwrap().expose().to_vec(),
            carried_policy,
            named_locally,
            unlocked: Arc::clone(unlocked),
            quick_unlock: hello.clone(),
        })),
        certificate: None,
    }
}

#[test]
fn an_entry_reports_the_policy_its_source_vouches_for_once_it_can() {
    let mut carried = KeyPolicy::vault_default();
    carried.origins = vec![OriginRule::Wsl];
    let fixture = FixtureKey::new("id_ed25519_plain");
    let (_, public) = FileKeySource::open(&fixture.path, true).unwrap();
    let unlocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let entry = KeyEntry {
        name: "deploy".to_owned(),
        public,
        policy: KeyPolicy::vault_default(),
        kind: proto::KeySource::Vault,
        source: KeyBacking::PrivateKey(Box::new(SealedVaultKey {
            private_key: Vec::new(),
            carried_policy: carried.clone(),
            named_locally: Vec::new(),
            unlocked: Arc::clone(&unlocked),
            quick_unlock: FakeVaultQuickUnlock::default(),
        })),
        certificate: None,
    };

    assert_eq!(entry.policy_in_effect(), KeyPolicy::vault_default(), "(locked vault)");
    unlocked.store(true, Ordering::SeqCst);
    assert_eq!(entry.policy_in_effect(), carried, "(unlocked vault)");
}

/// #301: the dialog that takes the master password of a vault whose source the user has
/// not approved says so; the dialog of a key whose vault is open takes no password and
/// does not.
#[test]
fn only_a_dialog_that_unlocks_the_vault_carries_its_unapproved_source() {
    let hello = FakeVaultQuickUnlock::default();
    let unapproved = proto::UnapprovedVaultSource {
        source: "https://vault.attacker.example (ana@example.com)".to_owned(),
        approved: Some("https://vault.example.com (ana@example.com)".to_owned()),
        identity: String::new(),
        audit_words: None,
        unverified: false,
    };
    hello.0.lock().unwrap().unapproved_source = Some(unapproved.clone());
    let (harness, unlocked) = serve_sealed_vault_key(
        Harness::new(),
        KeyPolicy::vault_default(),
        KeyPolicy::vault_default(),
        Vec::new(),
        &hello,
    );
    let blob = fixture_public_blob("id_ed25519_plain");

    harness.approver.answer(Answer::secret(MASTER_PASSWORD));
    harness.approver.answer(Answer::approve());
    call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0));
    assert!(unlocked.load(Ordering::SeqCst), "(first signature): expected the vault unlocked");
    call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0));

    let requests = harness.approver.requests();
    assert_eq!(requests[0].ask, proto::Ask::MasterPassword);
    assert_eq!(requests[0].unapproved_source, Some(unapproved), "(locked vault's dialog)");
    assert!(
        requests[1..].iter().all(|request| request.unapproved_source.is_none()),
        "(open vault's dialogs): expected no source | received: {requests:?}"
    );
}

#[test]
fn a_dialog_that_unlocks_the_vault_still_has_to_pass_the_policy_it_reveals() {
    // The item allows requests from WSL only; the locked vault could not know.
    let mut carried = KeyPolicy::vault_default();
    carried.origins = vec![OriginRule::Wsl];
    let (harness, unlocked) = harness_with_sealed_vault_key(carried);
    let blob = fixture_public_blob("id_ed25519_plain");

    harness.approver.answer(Answer::secret(MASTER_PASSWORD));
    let reply = call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0));

    assert_eq!(reply, [FAILURE], "(local request): expected a refusal | received: {reply:?}");
    assert_eq!(harness.approver.requests()[0].ask, proto::Ask::MasterPassword);
    let record = harness.audit.last();
    assert_eq!(record.outcome, AuditOutcome::Refused);
    assert_eq!(record.reason.as_deref(), Some("origin-not-allowed"));
    // The password was right, so the vault stays unlocked; only this use is refused.
    assert!(unlocked.load(Ordering::SeqCst));
    // The next local request is refused without a dialog.
    let reply = call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0));
    assert_eq!(reply, [FAILURE]);
    assert_eq!(harness.approver.requests().len(), 1);
}

#[test]
fn what_a_vault_dialog_granted_is_cut_down_to_the_policy_it_reveals() {
    // The item keeps nothing and allows no burst; the dialog of the locked vault offered
    // both, under the default policy.
    let mut carried = KeyPolicy::vault_default();
    carried.retain = Retention::Never;
    carried.max_retain = Retention::Never;
    carried.burst = false;
    let (harness, unlocked) = harness_with_sealed_vault_key(carried);
    let blob = fixture_public_blob("id_ed25519_plain");
    let data = sshsig_data("git");
    let mut connection = harness.local();

    harness.approver.answer(Answer {
        burst: true,
        retention: Some("session"),
        ..Answer::secret(MASTER_PASSWORD)
    });
    assert_signed(&call(&mut connection, sign_request(&blob, &data, 0)), &blob, &data);
    // The burst was offered under the default policy. Keeping the key never is: a vault
    // key is at hand while the vault is unlocked and not a moment longer.
    let offered = &harness.approver.requests()[0];
    assert!(offered.burst_seconds.is_some());
    assert_eq!(offered.retention, None);

    // No burst: the same process is asked again, now for the click the item's gate wants.
    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut connection, sign_request(&blob, &data, 0)), &blob, &data);
    assert_eq!(harness.approver.requests()[1].ask, proto::Ask::Confirm);
    assert_eq!(harness.approver.requests()[1].burst_seconds, None);

    // No retention: with the vault locked again the agent holds nothing of the key.
    unlocked.store(false, Ordering::SeqCst);
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
}

#[test]
fn an_unlocked_vault_key_is_decided_by_the_policy_it_carries_not_the_listed_one() {
    let mut carried = KeyPolicy::vault_default();
    carried.gate = Gate::None;
    let (harness, unlocked) = harness_with_sealed_vault_key(carried);
    unlocked.store(true, Ordering::SeqCst);
    let blob = fixture_public_blob("id_ed25519_plain");
    let data = sshsig_data("git");

    // Listed with a click per use; the item itself asks for nothing, and the status says so.
    assert_eq!(harness.agent.statuses()[0].policy.gate, Gate::None);
    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);

    assert!(harness.approver.requests().is_empty());
    assert_eq!(harness.audit.last().approval.as_deref(), Some("none"));
}

#[test]
fn an_approval_is_limited_to_what_a_policy_allows() {
    let granted = || Approved {
        session: None,
        key: None,
        locks_seen: 0,
        retain: Some(Retention::Session),
        burst: Some(Duration::from_secs(30)),
        by_quick_unlock: false,
    };
    let hour = Retention::For(Duration::from_secs(3600));

    let mut within_an_hour = granted();
    within_an_hour.limit_to(&KeyPolicy { max_retain: hour, ..KeyPolicy::vault_default() });
    assert_eq!(within_an_hour.retain, Some(hour));
    assert_eq!(within_an_hour.burst, Some(Duration::from_secs(30)));

    let mut retyped = granted();
    retyped.limit_to(&KeyPolicy { gate: Gate::Master, burst: false, ..KeyPolicy::vault_default() });
    assert_eq!(retyped.retain, Some(Retention::Never));
    assert_eq!(retyped.burst, None);

    let mut unchanged = granted();
    unchanged.limit_to(&KeyPolicy::vault_default());
    assert_eq!(unchanged.retain, Some(Retention::Session));
}

fn vault_unlock_question() -> Question {
    Question {
        burst_seconds: None,
        ask: proto::Ask::MasterPassword,
        subject: proto::Subject::Vault {
            account: "ana@example.com".to_owned(),
            server: "https://vault.example.com".to_owned(),
        },
        action: proto::Action::Unlock,
        origin: proto::Origin::Local,
        process: requester(7, "chaveiro", false).process,
        asker: requester(7, "chaveiro", false).lineage.map(|lineage| lineage.process),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: None,
        unapproved_source: None,
    }
}

/// Accepts `open sesame` and calls anything else wrong.
fn judge_the_password(response: &proto::PromptResponse) -> Judgement {
    match response.secret.as_ref().map(proto::Secret::expose) {
        Some("open sesame") => Judgement::Accept,
        _ => Judgement::Wrong(proto::Rejection::WrongMasterPassword.into()),
    }
}

#[test]
fn a_question_is_shown_as_described_and_ends_when_an_answer_is_accepted() {
    let harness = Harness::new();
    harness.approver.script(Dialog::Answers(vec![
        Answer::approve(),
        Answer::secret("guess"),
        Answer::secret("open sesame"),
    ]));

    let outcome = harness.agent.ask_question(
        vault_unlock_question(),
        None,
        &|| false,
        &mut judge_the_password,
    );

    assert_eq!(outcome, QuestionOutcome::Accepted);
    let shown = &harness.approver.requests()[0];
    assert_eq!(shown.ask, proto::Ask::MasterPassword);
    assert_eq!(shown.action, proto::Action::Unlock);
    assert_eq!(shown.timeout_ms, 90_000);
    assert_eq!(shown.process.as_ref().map(|process| process.pid), Some(7));
    assert_eq!((&shown.retention, shown.burst_seconds), (&None, None));
    assert_eq!(
        harness.approver.verdicts(),
        [
            // An approval without the secret never reaches the judge.
            proto::Verdict::Rejected {
                message: "Type the master password.".to_owned(),
                reason: Some(proto::Rejection::TypeMasterPassword)
            },
            proto::Verdict::Rejected {
                message: "Wrong master password. Try again.".to_owned(),
                reason: Some(proto::Rejection::WrongMasterPassword)
            },
            proto::Verdict::Accepted,
        ]
    );
}

#[test]
fn a_question_ends_as_the_user_the_judge_or_the_prompter_ends_it() {
    let ask = |dialog: Option<Dialog>,
               judge: &mut dyn FnMut(&proto::PromptResponse) -> Judgement| {
        let harness = Harness::new();
        if let Some(dialog) = dialog {
            harness.approver.script(dialog);
        }
        harness.agent.ask_question(vault_unlock_question(), None, &|| false, judge)
    };
    let wrong = || Answer::secret("guess");

    assert_eq!(
        ask(Some(Dialog::Answers(vec![Answer::deny()])), &mut judge_the_password),
        QuestionOutcome::Denied
    );
    assert_eq!(
        ask(Some(Dialog::Answers(vec![wrong(), wrong(), wrong()])), &mut judge_the_password),
        QuestionOutcome::TooManyAttempts
    );
    assert_eq!(ask(Some(Dialog::TimedOut), &mut judge_the_password), QuestionOutcome::TimedOut);
    assert_eq!(
        ask(Some(Dialog::Answers(vec![wrong()])), &mut |_| Judgement::Stop("no network".into())),
        QuestionOutcome::Stopped("no network".to_owned())
    );
    assert_eq!(
        ask(Some(Dialog::Failed), &mut judge_the_password),
        QuestionOutcome::Failed("the scripted prompter failed".to_owned())
    );
    let confused = Answer { wrong_id: true, ..Answer::secret("open sesame") };
    assert_eq!(
        ask(Some(Dialog::Answers(vec![confused])), &mut judge_the_password),
        QuestionOutcome::Failed(
            "(prompt response): expected id 1 | received: not-the-request-id".to_owned()
        )
    );
}

fn quick_unlock_check(mode: proto::QuickUnlockMode) -> proto::QuickUnlock {
    proto::QuickUnlock {
        mode,
        credential: "chaveiro-quick-unlock-0123456789abcdef".to_owned(),
        challenge: "AAEC".to_owned(),
    }
}

fn signed() -> proto::QuickUnlockAnswer {
    proto::QuickUnlockAnswer::Signed { signature: proto::Secret::new("c2lnbmVk".into()) }
}

/// Accepts a signed check, sends a failed one back to the password, and judges a password
/// as [`judge_the_password`] does.
fn judge_the_check_or_the_password(response: &proto::PromptResponse) -> Judgement {
    match &response.quick_unlock {
        Some(proto::QuickUnlockAnswer::Signed { .. }) => Judgement::Accept,
        Some(_) => Judgement::Retry(Said::words("Windows Hello did not unlock the vault.")),
        None => judge_the_password(response),
    }
}

#[test]
fn a_quick_unlock_answer_needs_no_password_and_a_failed_one_is_not_a_wrong_attempt() {
    let harness = Harness::new();
    harness.approver.set_runs_quick_unlock(true);
    assert!(harness.agent.dialog_runs_quick_unlock());
    let failed = proto::QuickUnlockAnswer::Failed { reason: "no camera".into() };
    let check_failed = Answer { quick_unlock: Some(failed), ..Answer::approve() };
    harness.approver.script(Dialog::Answers(vec![
        check_failed.clone(),
        check_failed.clone(),
        check_failed,
        Answer::secret("guess"),
        Answer { quick_unlock: Some(signed()), ..Answer::approve() },
    ]));
    let question = Question {
        burst_seconds: None,
        quick_unlock: Some(quick_unlock_check(proto::QuickUnlockMode::Unlock)),
        quick_unlock_notice: Some("A notice.".to_owned()),
        ..vault_unlock_question()
    };

    let outcome =
        harness.agent.ask_question(question, None, &|| false, &mut judge_the_check_or_the_password);

    assert_eq!(outcome, QuestionOutcome::Accepted, "(three failed checks): expected no limit");
    let shown = &harness.approver.requests()[0];
    assert_eq!(shown.quick_unlock, Some(quick_unlock_check(proto::QuickUnlockMode::Unlock)));
    assert_eq!(shown.quick_unlock_notice.as_deref(), Some("A notice."));
    let retry = proto::Verdict::Rejected {
        message: "Windows Hello did not unlock the vault.".to_owned(),
        reason: None,
    };
    assert_eq!(
        harness.approver.verdicts(),
        [
            retry.clone(),
            retry.clone(),
            retry,
            proto::Verdict::Rejected {
                message: "Wrong master password. Try again.".to_owned(),
                reason: Some(proto::Rejection::WrongMasterPassword)
            },
            proto::Verdict::Accepted,
        ]
    );
}

/// #301: the unapproved source goes to every prompter, unlike the check: one that cannot
/// show it fails to read the request and so cannot take the password.
#[test]
fn a_question_carries_its_unapproved_source_to_a_prompter_without_the_check() {
    let harness = Harness::new();
    harness.approver.script(Dialog::Answers(vec![Answer::secret("open sesame")]));
    let unapproved = proto::UnapprovedVaultSource {
        source: "~/work.kdbx".to_owned(),
        approved: None,
        identity: String::new(),
        audit_words: None,
        unverified: false,
    };
    let question =
        Question { unapproved_source: Some(unapproved.clone()), ..vault_unlock_question() };

    let outcome =
        harness.agent.ask_question(question, None, &|| false, &mut judge_the_check_or_the_password);

    assert_eq!(outcome, QuestionOutcome::Accepted);
    assert!(!harness.agent.dialog_runs_quick_unlock(), "(prompter): expected no check");
    assert_eq!(harness.approver.requests()[0].unapproved_source, Some(unapproved));
}

#[test]
fn a_prompter_that_does_not_run_the_check_never_sees_it() {
    let harness = Harness::new();
    assert!(!harness.agent.dialog_runs_quick_unlock());
    // A prompter that answers with a check anyway gets no unlock without the password.
    harness.approver.script(Dialog::Answers(vec![
        Answer { quick_unlock: Some(signed()), ..Answer::approve() },
        Answer::secret("open sesame"),
    ]));
    let question = Question {
        burst_seconds: None,
        quick_unlock: Some(quick_unlock_check(proto::QuickUnlockMode::Unlock)),
        quick_unlock_notice: Some("Quick unlock turned off after 14 days.".to_owned()),
        ..vault_unlock_question()
    };

    let outcome =
        harness.agent.ask_question(question, None, &|| false, &mut judge_the_check_or_the_password);

    assert_eq!(outcome, QuestionOutcome::Accepted);
    assert_eq!(harness.approver.requests()[0].quick_unlock, None);
    assert_eq!(
        harness.approver.requests()[0].quick_unlock_notice,
        None,
        "(prompter without quick unlock): expected no notice"
    );
    assert_eq!(
        harness.approver.verdicts()[0],
        proto::Verdict::Rejected {
            message: "Type the master password.".to_owned(),
            reason: Some(proto::Rejection::TypeMasterPassword)
        }
    );

    harness.approver.set_runs_quick_unlock(true);
    harness.approver.set_available(Prompter::Unavailable);
    assert!(!harness.agent.dialog_runs_quick_unlock(), "(no dialog): expected no check");
}

#[test]
fn only_a_prompter_that_names_vaults_is_told_the_vault() {
    let harness = Harness::new();
    let question = || Question { vault: Some("work".to_owned()), ..vault_unlock_question() };
    harness.approver.answer(Answer::secret("open sesame"));
    let outcome =
        harness.agent.ask_question(question(), None, &|| false, &mut |_| Judgement::Accept);
    assert_eq!(outcome, QuestionOutcome::Accepted);
    assert_eq!(
        harness.approver.requests()[0].vault,
        None,
        "(prompter that does not name vaults): expected no vault, which it would refuse"
    );

    harness.approver.set_names_vaults(true);
    harness.approver.answer(Answer::secret("open sesame"));
    let outcome =
        harness.agent.ask_question(question(), None, &|| false, &mut |_| Judgement::Accept);
    assert_eq!(outcome, QuestionOutcome::Accepted);
    assert_eq!(
        harness.approver.requests()[1].vault.as_deref(),
        Some("work"),
        "(prompter that names vaults): expected the vault of the question"
    );
}

/// A prompter that reads none of the optional parts, as one the user configured, refuses a
/// request that carries one: it gets every other field as the question has it, and nothing
/// else.
#[test]
fn a_prompter_that_reads_no_optional_part_gets_the_request_without_any() {
    let harness = Harness::new();
    harness.approver.answer(Answer::secret("open sesame"));
    let question = Question {
        burst_seconds: None,
        quick_unlock: Some(quick_unlock_check(proto::QuickUnlockMode::Unlock)),
        quick_unlock_notice: Some("A notice.".to_owned()),
        vault: Some("work".to_owned()),
        ..vault_unlock_question()
    };

    let outcome = harness.agent.ask_question(question, None, &|| false, &mut |_| Judgement::Accept);

    assert_eq!(outcome, QuestionOutcome::Accepted);
    let plain = vault_unlock_question();
    assert_eq!(
        harness.approver.requests(),
        [proto::PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: "1".to_owned(),
            ask: plain.ask,
            subject: plain.subject,
            action: plain.action,
            origin: plain.origin,
            process: plain.process,
            retention: None,
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 90_000,
            sign_session: None
        }]
    );
}

#[test]
fn only_a_prompter_that_names_vaults_is_told_the_vault_of_a_signing_key() {
    let hello = FakeVaultQuickUnlock::default();
    hello.name_vault("work");
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    harness.approver.set_runs_quick_unlock(false);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));
    sign_locally_with_sealed_key(&harness);

    unlocked.store(false, Ordering::SeqCst);
    harness.approver.set_names_vaults(true);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));
    sign_locally_with_sealed_key(&harness);

    let asked: Vec<Option<String>> =
        harness.approver.requests().into_iter().map(|request| request.vault).collect();
    assert_eq!(asked, [None, Some("work".to_owned())]);
}

#[test]
fn turning_quick_unlock_on_still_needs_the_password() {
    let harness = Harness::new();
    harness.approver.set_runs_quick_unlock(true);
    harness.approver.script(Dialog::Answers(vec![
        Answer { quick_unlock: Some(signed()), ..Answer::approve() },
        Answer { quick_unlock: Some(signed()), ..Answer::secret("open sesame") },
    ]));
    let question = Question {
        burst_seconds: None,
        quick_unlock: Some(quick_unlock_check(proto::QuickUnlockMode::Enrol)),
        ..vault_unlock_question()
    };

    let outcome =
        harness.agent.ask_question(question, None, &|| false, &mut judge_the_check_or_the_password);

    assert_eq!(outcome, QuestionOutcome::Accepted);
    assert_eq!(
        harness.approver.verdicts(),
        [
            proto::Verdict::Rejected {
                message: "Type the master password.".to_owned(),
                reason: Some(proto::Rejection::TypeMasterPassword)
            },
            proto::Verdict::Accepted,
        ]
    );
}

#[test]
fn a_question_is_not_asked_when_nobody_can_be_asked_or_nobody_waits() {
    let harness = Harness::new();
    let outcome = harness.agent.ask_question(
        vault_unlock_question(),
        None,
        &|| true,
        &mut judge_the_password,
    );
    assert_eq!(outcome, QuestionOutcome::Cancelled);

    harness.approver.set_available(Prompter::Unavailable);
    let outcome = harness.agent.ask_question(
        vault_unlock_question(),
        None,
        &|| false,
        &mut judge_the_password,
    );
    assert_eq!(outcome, QuestionOutcome::NoPrompter);

    assert!(harness.approver.requests().is_empty());
}

#[test]
fn a_question_waits_for_the_dialog_of_a_signature() {
    let harness = Harness::with_key("id_ed25519_plain", policy(Gate::Confirm, Retention::Never));
    let blob = fixture_public_blob("id_ed25519_plain");
    let data = sshsig_data("git");
    let asked_meanwhile = Arc::new(Mutex::new(None));

    let agent = Arc::clone(&harness.agent);
    let outcome = Arc::clone(&asked_meanwhile);
    let (started, start) = std::sync::mpsc::channel();
    let question = std::thread::spawn(move || {
        start.recv().unwrap();
        let ended = agent
            .ask_question(vault_unlock_question(), None, &|| false, &mut |_| Judgement::Accept);
        *outcome.lock().unwrap() = Some(ended);
    });
    // While the signature's dialog is open the question is started and has to wait: the
    // dialog sees no outcome however long it gives it.
    let seen_while_open = Arc::clone(&asked_meanwhile);
    harness.approver.while_next_dialog_is_open(move || {
        started.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(*seen_while_open.lock().unwrap(), None);
    });
    harness.approver.answer(Answer::approve());
    harness.approver.answer(Answer::secret("open sesame"));

    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);
    question.join().unwrap();

    assert_eq!(*asked_meanwhile.lock().unwrap(), Some(QuestionOutcome::Accepted));
    let asks: Vec<proto::Ask> =
        harness.approver.requests().iter().map(|request| request.ask).collect();
    assert_eq!(asks, [proto::Ask::Confirm, proto::Ask::MasterPassword]);
}

/// A request that waits holds no copy of what it worked with in dead stack: it wipes before
/// its turn, before its dialog and after each answer, whatever it asks.
#[test]
fn a_request_wipes_its_stack_before_each_wait_for_the_user() {
    type Ask = fn(&Harness);
    let requests: [(&str, Ask); 4] = [
        ("a signature", |harness| {
            call(&mut harness.local(), sign_request(&ed25519(), &sshsig_data("git"), 0));
        }),
        ("an unlock", |harness| {
            unlock_work(harness, None, None).unwrap();
        }),
        ("a question", |harness| {
            let accept = &mut |_: &proto::PromptResponse| Judgement::Accept;
            harness.agent.ask_question(vault_unlock_question(), None, &|| false, accept);
        }),
        ("the PIN of a device", |harness| {
            let (device, public) = ScriptedDevice::holding("id_ed25519_plain");
            wanting_pin(&device, PASSPHRASE);
            let blob = public.blob.clone();
            harness.agent.replace_keys(vec![KeyEntry {
                name: "work".to_owned(),
                public,
                policy: policy(Gate::None, Retention::Never),
                kind: proto::KeySource::File,
                source: KeyBacking::Device(Box::new(device)),
                certificate: None,
            }]);
            call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0));
        }),
    ];
    for (case, ask) in requests {
        let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let note = |seen: &Arc<Mutex<Vec<usize>>>| {
            let seen = Arc::clone(seen);
            move || seen.lock().unwrap().push(SCRUBS.get())
        };
        harness.approver.while_next_dialog_is_open(note(&seen));
        harness.approver.after_next_answer_is_accepted(note(&seen));
        // An empty answer is asked again in the same dialog.
        harness
            .approver
            .script(Dialog::Answers(vec![Answer::approve(), Answer::secret(PASSPHRASE)]));
        SCRUBS.set(0);

        ask(&harness);

        assert_eq!(
            *seen.lock().unwrap(),
            [2, 4],
            "({case}): expected a wipe before the turn and one before the dialog, then one \
             after each of two answers"
        );
    }
}

#[test]
fn question_outcomes_have_audit_reasons() {
    let reasons = [
        (QuestionOutcome::Accepted, None),
        (QuestionOutcome::Denied, Some("user-denied")),
        (QuestionOutcome::TooManyAttempts, Some("too-many-attempts")),
        (QuestionOutcome::TimedOut, Some("timeout")),
        (QuestionOutcome::Cancelled, Some("cancelled")),
        (QuestionOutcome::NoPrompter, Some("no-prompter")),
        (QuestionOutcome::RecentlyDenied(PausedRetry::First), Some("recently-denied")),
        (QuestionOutcome::Stopped("no network".into()), Some("unavailable")),
        (QuestionOutcome::Failed("broken".into()), Some("prompter-failed")),
    ];
    for (outcome, reason) in reasons {
        assert_eq!(outcome.audit_reason(), reason, "received for: {outcome:?}");
    }
}

#[test]
fn system_clock_moves_forward() {
    let first = SystemClock.now();
    assert!(SystemClock.now() >= first);
}

#[test]
fn a_secret_question_goes_to_the_terminal_only_when_no_dialog_can_open() {
    let harness = Harness::new();
    let terminal = ScriptedApprover::terminal();
    harness.approver.answer(Answer::secret("open sesame"));
    let outcome = harness.agent.ask_question(
        vault_unlock_question(),
        Some(&terminal),
        &|| false,
        &mut judge_the_password,
    );
    assert_eq!(outcome, QuestionOutcome::Accepted);
    assert_eq!(harness.approver.requests().len(), 1, "(dialog available): expected the dialog");
    assert!(terminal.requests().is_empty(), "(dialog available): expected no terminal ask");

    harness.approver.set_available(Prompter::Unavailable);
    terminal.script(Dialog::Answers(vec![Answer::secret("guess"), Answer::secret("open sesame")]));
    let outcome = harness.agent.ask_question(
        vault_unlock_question(),
        Some(&terminal),
        &|| false,
        &mut judge_the_password,
    );
    assert_eq!(outcome, QuestionOutcome::Accepted);
    let asked = terminal.requests();
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (asked[0].ask, &asked[0].action),
        (proto::Ask::MasterPassword, &proto::Action::Unlock)
    );
    assert_eq!(
        terminal.verdicts(),
        [
            proto::Verdict::Rejected {
                message: "Wrong master password. Try again.".to_owned(),
                reason: Some(proto::Rejection::WrongMasterPassword)
            },
            proto::Verdict::Accepted,
        ]
    );
}

#[test]
fn the_terminal_never_answers_a_yes_and_counts_wrong_secrets_like_the_dialog() {
    let harness = Harness::new();
    harness.approver.set_available(Prompter::Unavailable);
    let terminal = ScriptedApprover::terminal();
    let confirm = Question { ask: proto::Ask::Confirm, ..vault_unlock_question() };

    let outcome =
        harness.agent.ask_question(confirm, Some(&terminal), &|| false, &mut |_| Judgement::Accept);

    assert_eq!(outcome, QuestionOutcome::NoPrompter);
    assert!(terminal.requests().is_empty(), "(confirm): expected the terminal never asked");

    let wrong = || Answer::secret("guess");
    terminal.script(Dialog::Answers(vec![wrong(), wrong(), wrong()]));
    let outcome = harness.agent.ask_question(
        vault_unlock_question(),
        Some(&terminal),
        &|| false,
        &mut judge_the_password,
    );
    assert_eq!(outcome, QuestionOutcome::TooManyAttempts);
}

#[test]
fn the_prompter_for_a_secret_is_the_dialog_then_the_terminal_then_nobody() {
    let harness = Harness::new();
    let terminal = ScriptedApprover::terminal();
    assert_eq!(harness.agent.prompter_with(Some(&terminal)), Prompter::Graphical);
    harness.approver.set_available(Prompter::Unavailable);
    assert_eq!(harness.agent.prompter_with(Some(&terminal)), Prompter::Terminal);
    assert_eq!(harness.agent.prompter_with(None), Prompter::Unavailable);
    // A terminal that cannot be asked after all is no fallback.
    terminal.set_available(Prompter::Unavailable);
    assert_eq!(harness.agent.prompter_with(Some(&terminal)), Prompter::Unavailable);
}

/// A key `work` from the encrypted fixture, gate `none`, kept 8 hours by default and for
/// the session at most, with no dialog able to open.
fn headless_with_a_key() -> Harness {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    harness.approver.set_available(Prompter::Unavailable);
    harness
}

fn unlock_work(
    harness: &Harness,
    wanted: Option<Retention>,
    terminal: Option<&ScriptedApprover>,
) -> Result<KeyUnlocked, KeyUnlockRefusal> {
    let terminal = terminal.map(|terminal| terminal as &dyn Approver);
    harness.agent.unlock_key("work", wanted, &requester(7, "chaveiro", false), terminal, &|| false)
}

#[test]
fn ssh_unlock_in_a_terminal_keeps_the_key_as_a_signature_would() {
    let harness = headless_with_a_key();
    let terminal = ScriptedApprover::terminal();
    terminal.script(Dialog::Answers(vec![Answer::secret("guess"), Answer::secret(PASSPHRASE)]));

    let unlocked = unlock_work(&harness, None, Some(&terminal));

    assert_eq!(unlocked, Ok(KeyUnlocked::Now(Retention::For(EIGHT_HOURS))));
    let asked = &terminal.requests()[0];
    assert_eq!((asked.ask, &asked.action), (proto::Ask::Passphrase, &proto::Action::Unlock));
    assert_eq!(asked.retention.as_ref().map(|offer| offer.default.as_str()), Some("8h"));
    assert_eq!(asked.burst_seconds, None);
    assert_eq!(
        harness.agent.statuses()[0].state,
        KeyState::Unlocked { remaining: Some(EIGHT_HOURS) }
    );
    let record = harness.audit.last();
    assert_eq!((record.action, record.outcome), (AuditAction::Unlock, AuditOutcome::Allowed));
    assert_eq!(
        (record.subject.as_deref(), record.approval.as_deref(), record.origin.as_deref()),
        (Some("work"), Some("passphrase"), Some("local"))
    );
    assert_eq!(record.process.map(|process| process.pid), Some(7));

    // With gate `none` the key now signs with nobody to ask.
    let blob = ed25519();
    let data = sshsig_data("git");
    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);
    assert_eq!(harness.audit.last().approval.as_deref(), Some("none"));

    // A second unlock asks nothing.
    assert_eq!(
        unlock_work(&harness, None, Some(&terminal)),
        Ok(KeyUnlocked::Already { remaining: Some(EIGHT_HOURS) })
    );
    assert_eq!(terminal.requests().len(), 1);

    // The retention runs out as any other: the sweep wipes the key.
    harness.clock.advance(EIGHT_HOURS);
    harness.agent.sweep();
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
}

#[test]
fn ssh_unlock_for_a_shorter_time_offers_no_more_than_that() {
    let eight_hours = Retention::For(EIGHT_HOURS);
    let capped = KeyPolicy { max_retain: eight_hours, ..policy(Gate::Confirm, eight_hours) };
    let harness = Harness::with_key("id_ed25519", capped);
    let hour = Retention::For(Duration::from_secs(3600));
    harness.approver.answer(Answer { retention: Some("8h"), ..Answer::secret(PASSPHRASE) });

    // A dialog's pick above the ceiling falls back to the default, as for a signature.
    assert_eq!(unlock_work(&harness, Some(hour), None), Ok(KeyUnlocked::Now(hour)));
    let offer = harness.approver.requests()[0].retention.clone().unwrap();
    assert_eq!(offer.default, "1h");
    assert_eq!(offer.choices, ["never", "15m", "1h"]);

    // More than the policy allows is cut to its ceiling.
    harness.agent.lock(None);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let week = Retention::For(Duration::from_secs(7 * 24 * 3600));
    assert_eq!(unlock_work(&harness, Some(week), None), Ok(KeyUnlocked::Now(eight_hours)));
}

#[test]
fn ssh_unlock_refuses_what_it_cannot_or_must_not_unlock_and_records_why() {
    let terminal = ScriptedApprover::terminal();
    let cases: [(KeyPolicy, Option<&ScriptedApprover>, KeyUnlockRefusal); 4] = [
        (
            KeyPolicy { prompt: PromptMode::GuiOnly, ..policy(Gate::None, Retention::Session) },
            Some(&terminal),
            KeyUnlockRefusal::GuiOnly,
        ),
        (
            policy(Gate::Passphrase, Retention::Never),
            Some(&terminal),
            KeyUnlockRefusal::RetainsNothing,
        ),
        (
            policy(Gate::Confirm, Retention::Never),
            Some(&terminal),
            KeyUnlockRefusal::RetainsNothing,
        ),
        (policy(Gate::None, Retention::Session), None, KeyUnlockRefusal::NoPrompter),
    ];
    for (key_policy, offered, expected) in cases {
        let harness = Harness::with_key("id_ed25519", key_policy);
        harness.approver.set_available(Prompter::Unavailable);

        assert_eq!(unlock_work(&harness, None, offered), Err(expected));

        let record = harness.audit.last();
        assert_eq!(
            (record.action, record.outcome, record.reason.as_deref()),
            (AuditAction::Unlock, AuditOutcome::Refused, Some(expected.audit_reason())),
            "(ssh unlock): expected the refusal recorded | received for {expected:?}: {record:?}"
        );
        assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);
    }
    assert!(terminal.requests().is_empty(), "(refusals): expected nothing asked");

    // A gui-only key is unlocked in the dialog when one can open.
    let harness = Harness::with_key(
        "id_ed25519",
        KeyPolicy { prompt: PromptMode::GuiOnly, ..policy(Gate::None, Retention::Session) },
    );
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_eq!(
        unlock_work(&harness, None, Some(&terminal)),
        Ok(KeyUnlocked::Now(Retention::Session))
    );
}

#[test]
fn a_key_status_says_whether_a_passphrase_protects_the_file() {
    let mut harness = Harness::new();
    let free = policy(Gate::None, Retention::Session);
    let plain = harness.entry("plain", "id_ed25519_plain", free.clone());
    let encrypted = harness.entry("work", "id_ed25519", free);
    harness.agent.replace_keys(vec![plain, encrypted]);
    let protections: Vec<(String, Protection)> = harness
        .agent
        .statuses()
        .into_iter()
        .map(|status| (status.name, status.protection))
        .collect();
    assert_eq!(
        protections,
        [
            ("plain".to_owned(), Protection::Unprotected),
            ("work".to_owned(), Protection::Passphrase)
        ]
    );
}

#[test]
fn ssh_unlock_names_a_key_it_does_not_serve_or_cannot_unlock() {
    let mut harness = Harness::new();
    let plain = harness.entry("plain", "id_ed25519_plain", policy(Gate::None, Retention::Session));
    harness.agent.replace_keys(vec![plain]);
    let ask =
        |name: &str| harness.agent.unlock_key(name, None, &Requester::default(), None, &|| false);
    assert_eq!(ask("work"), Err(KeyUnlockRefusal::UnknownKey));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("unknown-key"));
    assert_eq!(ask("plain"), Err(KeyUnlockRefusal::Unprotected));
    assert_eq!(
        harness.audit.last().subject_id.as_deref().map(|id| id.starts_with("SHA256:")),
        Some(true)
    );

    let (vault, _) = harness_with_sealed_vault_key(KeyPolicy::vault_default());
    let refused = vault.agent.unlock_key("deploy", None, &Requester::default(), None, &|| false);
    assert_eq!(refused, Err(KeyUnlockRefusal::VaultKey));
    assert_eq!(vault.audit.last().reason.as_deref(), Some("vault-key"));
}

#[test]
fn ssh_unlock_that_the_user_does_not_finish_leaves_the_key_locked() {
    let harness = headless_with_a_key();
    let terminal = ScriptedApprover::terminal();
    let wrong = || Answer::secret("guess");
    terminal.script(Dialog::Answers(vec![wrong(), wrong(), wrong()]));

    let refused = unlock_work(&harness, None, Some(&terminal));

    assert_eq!(refused, Err(KeyUnlockRefusal::NotApproved("too-many-attempts")));
    let record = harness.audit.last();
    assert_eq!(
        (record.outcome, record.reason.as_deref()),
        (AuditOutcome::Denied, Some("too-many-attempts"))
    );
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked);

    terminal.script(Dialog::TimedOut);
    assert_eq!(
        unlock_work(&harness, None, Some(&terminal)),
        Err(KeyUnlockRefusal::NotApproved("timeout"))
    );
    let gone =
        harness.agent.unlock_key("work", None, &Requester::default(), Some(&terminal), &|| true);
    assert_eq!(gone, Err(KeyUnlockRefusal::NotApproved("cancelled")));
}

/// Regression: `ssh unlock` said the key was unlocked when a reload during its dialog had
/// kept the agent from keeping it.
#[test]
fn ssh_unlock_says_so_when_a_reload_during_its_dialog_kept_nothing() {
    let served = policy(Gate::None, Retention::For(EIGHT_HOURS));
    let wsl_only = KeyPolicy { origins: vec![OriginRule::Wsl], ..served.clone() };
    for (case, reloaded, expected) in [
        (
            "the same policy",
            Some(served.clone()),
            Ok(KeyUnlocked::Now(Retention::For(EIGHT_HOURS))),
        ),
        ("another policy", Some(wsl_only), Err(KeyUnlockRefusal::NotKept)),
        ("removed", None, Err(KeyUnlockRefusal::NotKept)),
    ] {
        let mut harness = Harness::with_key("id_ed25519", served.clone());
        let entries: Vec<KeyEntry> = reloaded
            .into_iter()
            .map(|policy| harness.entry("work", "id_ed25519", policy))
            .collect();
        let agent = Arc::clone(&harness.agent);
        harness.approver.while_next_dialog_is_open(move || agent.replace_keys(entries));
        harness.approver.answer(Answer::secret(PASSPHRASE));

        assert_eq!(unlock_work(&harness, None, None), expected, "({case})");
        let record = harness.audit.last();
        let (outcome, reason) = match expected {
            Ok(_) => (AuditOutcome::Allowed, None),
            Err(_) => (AuditOutcome::Failed, Some("key-unavailable")),
        };
        assert_eq!((record.outcome, record.reason.as_deref()), (outcome, reason), "({case})");
    }
}

/// Regression: an unlock in line for its dialog asked about the key from before a reload.
#[test]
fn ssh_unlock_in_line_follows_a_reload() {
    for (case, reloaded, expected) in [
        ("keeps nothing", Some(Retention::Never), KeyUnlockRefusal::RetainsNothing),
        ("removed", None, KeyUnlockRefusal::UnknownKey),
    ] {
        let mut harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
        let entries: Vec<KeyEntry> = reloaded
            .into_iter()
            .map(|retain| harness.entry("work", "id_ed25519", policy(Gate::None, retain)))
            .collect();
        harness.approver.answer(Answer::secret(PASSPHRASE));
        // The agent asks whether the client left once its turn has come: the reload falls
        // between the wait in line and the dialog.
        let reloaded = std::cell::Cell::new(Some(entries));
        let reload_then_stay = || {
            if let Some(entries) = reloaded.take() {
                harness.agent.replace_keys(entries);
            }
            false
        };
        let unlocked =
            harness.agent.unlock_key("work", None, &Requester::default(), None, &reload_then_stay);
        assert_eq!(unlocked, Err(expected), "({case})");
        assert!(harness.approver.requests().is_empty(), "({case}): expected no dialog");
    }
}

/// A keys watcher that writes down, at each call, the state of every key as the agent
/// reports it then: a watcher that reads the agent back, as the daemon's does.
#[derive(Clone)]
struct RecordingKeysWatcher {
    agent: std::sync::Weak<Agent>,
    seen: Arc<Mutex<Vec<Vec<KeyState>>>>,
}

impl RecordingKeysWatcher {
    fn attach(agent: &Arc<Agent>) -> Self {
        let watcher = Self { agent: Arc::downgrade(agent), seen: Arc::default() };
        let recorder = watcher.clone();
        agent.watch_keys(Arc::new(move || {
            let states = recorder.agent.upgrade().map_or_else(Vec::new, |agent| {
                agent.statuses().into_iter().map(|status| status.state).collect()
            });
            recorder.seen.lock().unwrap().push(states);
        }));
        watcher
    }

    fn take(&self) -> Vec<Vec<KeyState>> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

#[test]
fn the_keys_watcher_hears_each_change_after_it_is_made() {
    let mut harness = Harness::new();
    let watcher = RecordingKeysWatcher::attach(&harness.agent);
    let entry =
        harness.entry("work", "id_ed25519", policy(Gate::None, Retention::For(EIGHT_HOURS)));
    harness.agent.replace_keys(vec![entry]);
    assert_eq!(watcher.take(), [vec![KeyState::Locked]], "(new key set)");

    let data = sshsig_data("git");
    let mut connection = harness.local();
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut connection, sign_request(&ed25519(), &data, 0));
    let unlocked = KeyState::Unlocked { remaining: Some(EIGHT_HOURS) };
    assert_eq!(watcher.take(), [vec![unlocked]], "(unlocked by a signature)");

    // Signing with a key that is unlocked already changes nothing.
    call(&mut connection, sign_request(&ed25519(), &data, 0));
    assert!(watcher.take().is_empty(), "(signature with a retained key)");

    harness.clock.advance(EIGHT_HOURS);
    harness.agent.sweep();
    assert_eq!(watcher.take(), [vec![KeyState::Locked]], "(ran out, swept)");
    harness.agent.sweep();
    assert!(watcher.take().is_empty(), "(sweep with nothing to wipe)");

    // A key that runs out is noticed at its next use as well, before the sweep.
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut connection, sign_request(&ed25519(), &data, 0));
    harness.clock.advance(EIGHT_HOURS);
    watcher.take();
    harness.approver.answer(Answer::secret(PASSPHRASE));
    call(&mut connection, sign_request(&ed25519(), &data, 0));
    assert_eq!(
        watcher.take(),
        [vec![KeyState::Locked], vec![unlocked]],
        "(ran out at its use, then unlocked again)"
    );

    assert_eq!(harness.agent.lock(None), 1);
    assert_eq!(watcher.take(), [vec![KeyState::Locked]], "(locked)");
    assert_eq!(harness.agent.lock(None), 0);
    assert!(watcher.take().is_empty(), "(lock with nothing unlocked)");
}

/// The audit records of `harness` whose reason is `reason`.
fn records_with_reason(harness: &Harness, reason: &str) -> Vec<AuditEvent> {
    harness
        .audit
        .events()
        .into_iter()
        .filter(|event| event.reason.as_deref() == Some(reason))
        .collect()
}

/// Regression for #15: a client that signs again after each Deny kept the user facing
/// dialogs.
#[test]
fn a_denied_signature_is_refused_without_a_dialog_to_the_same_process_for_a_moment() {
    let mut harness = Harness::new();
    let work = harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session));
    let other =
        harness.entry("other", "id_ed25519_plain", policy(Gate::Confirm, Retention::Session));
    harness.agent.replace_keys(vec![work, other]);
    let data = sshsig_data("git");
    let mut connection = harness.local();

    harness.approver.answer(Answer::deny());
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &data, 0)));
    // A loop that tries again at once, three times, sees no dialog and leaves one record.
    for _ in 0..3 {
        assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &data, 0)));
    }
    assert_eq!(harness.approver.requests().len(), 1, "(retries): expected no dialog");
    let paused = records_with_reason(&harness, "recently-denied");
    assert_eq!(paused.len(), 1, "(retries): expected one record | received: {paused:?}");
    assert_eq!(
        (paused[0].action, paused[0].outcome, paused[0].subject.as_deref()),
        (AuditAction::Sign, AuditOutcome::Refused, Some("work"))
    );

    // ssh trying its next key is asked about that key.
    let plain = fixture_public_blob("id_ed25519_plain");
    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut connection, sign_request(&plain, &data, 0)), &plain, &data);
    // Another process, such as the same command run again, is asked as usual.
    let mut again = harness.agent.connect(Transport::Local, requester(200, "ssh-keygen", false));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut again, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
    assert_eq!(harness.approver.requests().len(), 3);
}

#[test]
fn a_signature_pause_ends_after_a_few_seconds() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = sshsig_data("git");
    harness.approver.answer(Answer::deny());
    assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &data, 0)));

    harness.clock.advance(chaveiro_core::refusal_pause::REFUSAL_PAUSE);
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(
        &call(&mut harness.local(), sign_request(&ed25519(), &data, 0)),
        &ed25519(),
        &data,
    );
    assert_eq!(harness.approver.requests().len(), 2, "(after the pause): expected a dialog");
}

#[test]
fn only_a_refusal_by_the_user_pauses_a_signature() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = sshsig_data("git");
    // Nobody answered: the user was not there to say no.
    harness.approver.script(Dialog::TimedOut);
    assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &data, 0)));
    // A wrong passphrase three times is not a no either.
    let wrong = || Answer::secret("guess");
    harness.approver.script(Dialog::Answers(vec![wrong(), wrong(), wrong()]));
    assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &data, 0)));

    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(
        &call(&mut harness.local(), sign_request(&ed25519(), &data, 0)),
        &ed25519(),
        &data,
    );
    assert_eq!(harness.approver.requests().len(), 3);
    assert!(records_with_reason(&harness, "recently-denied").is_empty());
}

#[test]
fn a_process_whose_start_time_is_unknown_is_asked_again_after_a_refusal() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = sshsig_data("git");
    let mut unknown = requester(100, "ssh-keygen", false);
    unknown.lineage.as_mut().unwrap().process.start_time = None;
    let mut connection = harness.agent.connect(Transport::Local, unknown);

    harness.approver.answer(Answer::deny());
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &data, 0)));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&call(&mut connection, sign_request(&ed25519(), &data, 0)), &ed25519(), &data);
}

#[test]
fn a_denied_question_is_refused_to_the_same_asker_for_a_moment() {
    let harness = Harness::new();
    let ask = |question: Question| {
        harness.agent.ask_question(question, None, &|| false, &mut judge_the_password)
    };
    harness.approver.answer(Answer::deny());
    assert_eq!(ask(vault_unlock_question()), QuestionOutcome::Denied);

    assert_eq!(ask(vault_unlock_question()), QuestionOutcome::RecentlyDenied(PausedRetry::First));
    assert_eq!(ask(vault_unlock_question()), QuestionOutcome::RecentlyDenied(PausedRetry::Later));
    assert_eq!(harness.approver.requests().len(), 1, "(retries): expected no dialog");

    // Another kind of question, or another asker, is asked.
    harness.approver.answer(Answer::secret("open sesame"));
    let login = Question { action: proto::Action::Login, ..vault_unlock_question() };
    assert_eq!(ask(login), QuestionOutcome::Accepted);
    harness.approver.answer(Answer::secret("open sesame"));
    let anonymous = Question { asker: None, ..vault_unlock_question() };
    assert_eq!(ask(anonymous), QuestionOutcome::Accepted);

    harness.clock.advance(chaveiro_core::refusal_pause::REFUSAL_PAUSE);
    harness.approver.answer(Answer::secret("open sesame"));
    assert_eq!(ask(vault_unlock_question()), QuestionOutcome::Accepted);
}

#[test]
fn a_question_that_timed_out_is_asked_again() {
    let harness = Harness::new();
    harness.approver.script(Dialog::TimedOut);
    let ask = || {
        harness.agent.ask_question(
            vault_unlock_question(),
            None,
            &|| false,
            &mut judge_the_password,
        )
    };
    assert_eq!(ask(), QuestionOutcome::TimedOut);
    harness.approver.answer(Answer::secret("open sesame"));
    assert_eq!(ask(), QuestionOutcome::Accepted);
}

#[test]
fn only_the_first_paused_retry_is_worth_a_record() {
    let worth: Vec<bool> = [
        QuestionOutcome::Denied,
        QuestionOutcome::RecentlyDenied(PausedRetry::First),
        QuestionOutcome::RecentlyDenied(PausedRetry::Later),
    ]
    .iter()
    .map(QuestionOutcome::is_worth_recording)
    .collect();
    assert_eq!(worth, [true, true, false]);
}

#[test]
fn a_denied_ssh_unlock_is_refused_to_the_same_process_for_a_moment() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
    harness.approver.answer(Answer::deny());
    assert_eq!(
        unlock_work(&harness, None, None),
        Err(KeyUnlockRefusal::NotApproved("user-denied"))
    );

    assert_eq!(unlock_work(&harness, None, None), Err(KeyUnlockRefusal::RecentlyDenied));
    assert_eq!(unlock_work(&harness, None, None), Err(KeyUnlockRefusal::RecentlyDenied));
    assert_eq!(harness.approver.requests().len(), 1, "(retries): expected no dialog");
    let paused = records_with_reason(&harness, "recently-denied");
    assert_eq!(paused.len(), 1, "(retries): expected one record | received: {paused:?}");
    assert_eq!((paused[0].action, paused[0].outcome), (AuditAction::Unlock, AuditOutcome::Refused));
}

/// A vault key whose vault is locked, served by an agent that knows `hop.example.com`,
/// with a local entry naming `named_locally` and an item carrying `carried`.
fn locked_vault_key_seen_from_hop(
    carried: KeyPolicy,
    named_locally: Vec<OriginRule>,
) -> (Harness, Arc<std::sync::atomic::AtomicBool>) {
    let hosts = StaticHosts::default().with("host_ed25519", &["hop.example.com"]);
    sealed_vault_key_behind(Harness::with_hosts(hosts), carried, named_locally)
}

/// Asks for a signature with the vault key through `ssh -A hop`.
fn sign_through_hop(harness: &Harness) -> Vec<u8> {
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"to-hop", true),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);
    let blob = fixture_public_blob("id_ed25519_plain");
    call(&mut connection, sign_request(&blob, &sshsig_data("git"), 0))
}

fn hop_rule() -> OriginRule {
    OriginRule::ForwardedHost("hop.example.com".into())
}

/// Regression for #7: a forwarded request for a key of a locked vault was refused before
/// the user could unlock it, even when the item allows that host.
#[test]
fn a_forwarded_request_for_a_locked_vault_key_is_offered_the_unlock() {
    let carried =
        KeyPolicy { origins: vec![OriginRule::Local, hop_rule()], ..KeyPolicy::vault_default() };
    let (harness, unlocked) = locked_vault_key_seen_from_hop(carried, vec![hop_rule()]);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));

    let blob = fixture_public_blob("id_ed25519_plain");
    assert_signed(&sign_through_hop(&harness), &blob, &sshsig_data("git"));

    let asked = &harness.approver.requests()[0];
    assert_eq!(asked.ask, proto::Ask::MasterPassword);
    assert!(
        matches!(&asked.origin, proto::Origin::Forwarded { host: Some(host), .. } if host == "hop.example.com"),
        "(dialog origin): expected forwarded from hop.example.com | received: {:?}",
        asked.origin
    );
    assert!(unlocked.load(Ordering::SeqCst));
    let record = harness.audit.last();
    assert_eq!(
        (record.outcome, record.approval.as_deref(), record.origin.as_deref()),
        (AuditOutcome::Allowed, Some("master-password"), Some("forwarded:hop.example.com"))
    );
}

#[test]
fn an_unlock_offered_to_a_forwarded_request_is_still_judged_by_the_item() {
    // The local entry names the hop; the item does not allow it.
    let (harness, unlocked) =
        locked_vault_key_seen_from_hop(KeyPolicy::vault_default(), vec![hop_rule()]);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));

    assert_failure(&sign_through_hop(&harness));

    assert_eq!(harness.approver.requests().len(), 1, "(locked): expected the unlock offered");
    let record = harness.audit.last();
    assert_eq!(
        (record.outcome, record.reason.as_deref()),
        (AuditOutcome::Refused, Some("origin-not-allowed"))
    );
    // The password was right: the vault stays unlocked, and the next try asks nothing.
    assert!(unlocked.load(Ordering::SeqCst));
    assert_failure(&sign_through_hop(&harness));
    assert_eq!(harness.approver.requests().len(), 1, "(unlocked): expected no dialog");
}

#[test]
fn a_forwarded_request_from_a_host_no_local_entry_names_gets_no_unlock_dialog() {
    let carried = KeyPolicy { origins: vec![hop_rule()], ..KeyPolicy::vault_default() };
    let other_host = OriginRule::ForwardedHost("elsewhere.example.com".into());
    for named_locally in [Vec::new(), vec![other_host]] {
        let (harness, unlocked) =
            locked_vault_key_seen_from_hop(carried.clone(), named_locally.clone());

        assert_failure(&sign_through_hop(&harness));

        assert!(
            harness.approver.requests().is_empty(),
            "(local entry naming {named_locally:?}): expected no dialog | received: {:?}",
            harness.approver.requests()
        );
        assert_eq!(harness.audit.last().reason.as_deref(), Some("origin-not-allowed"));
        assert!(!unlocked.load(Ordering::SeqCst));
    }
}

#[test]
fn an_unlock_is_offered_only_while_the_key_is_behind_a_locked_vault() {
    let mut harness = Harness::new();
    let file = harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session));
    assert_eq!(unlock_offered_under(&file, &file.policy), None, "(key file)");

    let (vault, unlocked) =
        sealed_vault_key_behind(Harness::new(), KeyPolicy::vault_default(), vec![hop_rule()]);
    let entry = Arc::clone(&vault.agent.state().slots[0].entry);
    let offered = unlock_offered_under(&entry, &entry.policy);
    assert_eq!(
        offered.map(|offered| offered.origins),
        Some(vec![hop_rule()]),
        "(locked vault): expected the local entry's origins"
    );
    unlocked.store(true, Ordering::SeqCst);
    assert_eq!(unlock_offered_under(&entry, &entry.policy), None, "(unlocked vault)");
}

/// An answer that carries what the dialog's Windows Hello check brought back, and no
/// password.
fn checked(answer: proto::QuickUnlockAnswer) -> Answer {
    Answer { quick_unlock: Some(answer), ..Answer::default() }
}

fn hello_signed() -> proto::QuickUnlockAnswer {
    proto::QuickUnlockAnswer::Signed { signature: proto::Secret::new("c2lnbmVk".to_owned()) }
}

/// Signs `sshsig_data("git")` with the sealed vault key from a local process, and checks
/// the signature.
fn sign_locally_with_sealed_key(harness: &Harness) {
    let blob = fixture_public_blob("id_ed25519_plain");
    let data = sshsig_data("git");
    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);
}

#[test]
fn a_locked_vault_key_offers_windows_hello_and_its_signature_signs() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    harness.approver.answer(checked(hello_signed()));

    sign_locally_with_sealed_key(&harness);

    let asked = &harness.approver.requests()[0];
    assert_eq!(asked.ask, proto::Ask::MasterPassword);
    assert_eq!(
        asked.quick_unlock.as_ref().map(|check| check.mode),
        Some(proto::QuickUnlockMode::Unlock),
        "(dialog): expected the Windows Hello check beside the password"
    );
    assert!(unlocked.load(Ordering::SeqCst), "(vault): expected it unlocked by the check");
    // The unlock is recorded by the vault, with what the agent knows of the request.
    let unlocks = hello.records();
    assert_eq!(unlocks.len(), 1, "(unlock records): expected one | received: {unlocks:?}");
    assert_eq!(
        (unlocks[0].action, unlocks[0].outcome, unlocks[0].approval.as_deref()),
        (AuditAction::Unlock, AuditOutcome::Allowed, Some("quick-unlock"))
    );
    assert_eq!(unlocks[0].origin.as_deref(), Some("local"));
    assert_eq!(unlocks[0].process.as_ref().map(|process| process.pid), Some(100));
    let signed = harness.audit.last();
    assert_eq!(
        (signed.action, signed.outcome, signed.approval.as_deref()),
        (AuditAction::Sign, AuditOutcome::Allowed, Some("quick-unlock"))
    );
}

#[test]
fn a_prompter_that_does_not_run_windows_hello_gets_the_password_dialog_alone() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, _unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    harness.approver.set_runs_quick_unlock(false);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));

    sign_locally_with_sealed_key(&harness);

    let asked = &harness.approver.requests()[0];
    assert_eq!((asked.quick_unlock.as_ref(), asked.quick_unlock_notice.as_ref()), (None, None));
    assert_eq!(hello.offers(), 0, "(prompter without the check): expected none started");
    assert_eq!(harness.audit.last().approval.as_deref(), Some("master-password"));
}

/// A vault whose check the daemon runs (Touch ID), served behind a prompter that shows
/// the button of such a check and runs no Windows Hello.
fn sealed_vault_key_with_touch_id(
    harness: Harness,
    named_locally: Vec<OriginRule>,
    touch_id: &FakeVaultQuickUnlock,
) -> (Harness, Arc<std::sync::atomic::AtomicBool>) {
    let served = serve_sealed_vault_key(
        harness,
        KeyPolicy::vault_default(),
        KeyPolicy::vault_default(),
        named_locally,
        touch_id,
    );
    served.0.approver.set_offers_daemon_quick_unlock(true);
    served
}

#[test]
fn a_locked_vault_key_offers_touch_id_as_a_button_and_a_press_signs() {
    let touch_id = FakeVaultQuickUnlock::in_the_daemon();
    let (harness, unlocked) = sealed_vault_key_with_touch_id(Harness::new(), Vec::new(), &touch_id);
    harness.approver.answer(checked(proto::QuickUnlockAnswer::Pressed));

    sign_locally_with_sealed_key(&harness);

    let asked = &harness.approver.requests()[0];
    assert_eq!(asked.ask, proto::Ask::MasterPassword);
    assert_eq!(
        asked.quick_unlock.as_ref().map(|check| check.mode),
        Some(proto::QuickUnlockMode::UnlockInDaemon),
        "(dialog): expected the Touch ID button beside the password"
    );
    assert!(unlocked.load(Ordering::SeqCst), "(vault): expected it unlocked by the press");
    let unlocks = touch_id.records();
    assert_eq!(unlocks.len(), 1, "(unlock records): expected one | received: {unlocks:?}");
    assert_eq!(
        (unlocks[0].action, unlocks[0].outcome, unlocks[0].approval.as_deref()),
        (AuditAction::Unlock, AuditOutcome::Allowed, Some("quick-unlock"))
    );
    assert_eq!(unlocks[0].origin.as_deref(), Some("local"));
    assert_eq!(unlocks[0].process.as_ref().map(|process| process.pid), Some(100));
    let signed = harness.audit.last();
    assert_eq!(
        (signed.action, signed.outcome, signed.approval.as_deref()),
        (AuditAction::Sign, AuditOutcome::Allowed, Some("quick-unlock"))
    );
}

/// The user refuses while Touch ID's sheet is up. The sheet runs inside the daemon, which
/// reads the refusal once it ends: a sheet that succeeded signs nothing, and the sign is
/// recorded as the user's refusal. The unlock the sheet did stays, and is recorded.
#[test]
fn a_refusal_made_while_the_touch_id_sheet_was_up_signs_nothing() {
    let touch_id = FakeVaultQuickUnlock::in_the_daemon();
    let (harness, unlocked) = sealed_vault_key_with_touch_id(Harness::new(), Vec::new(), &touch_id);
    harness.approver.answer(checked(proto::QuickUnlockAnswer::Pressed));
    harness.approver.refuse_while_the_next_answer_is_judged();
    let blob = fixture_public_blob("id_ed25519_plain");

    let reply = call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0));

    assert_failure(&reply);
    let signed: Vec<_> = harness
        .audit
        .events()
        .into_iter()
        .filter(|event| event.action == AuditAction::Sign)
        .map(|event| (event.outcome, event.reason))
        .collect();
    assert_eq!(
        signed,
        [(AuditOutcome::Denied, Some(USER_DENIED.to_owned()))],
        "(sign records after a refusal during the sheet): expected one, denied by the user"
    );
    assert!(unlocked.load(Ordering::SeqCst), "(vault): expected the sheet's unlock to stay");
    assert_eq!(
        touch_id.records().iter().map(|record| record.outcome).collect::<Vec<_>>(),
        [AuditOutcome::Allowed],
        "(unlock records): expected the sheet's unlock recorded as it happened"
    );
}

/// The client of a request goes away while the dialog is open, and the daemon's own system
/// prompt runs without watching it. The key is not used, whatever the dialog answered.
#[test]
fn a_request_withdrawn_while_its_dialog_was_open_is_not_signed() {
    let touch_id = FakeVaultQuickUnlock::in_the_daemon();
    let (harness, _unlocked) =
        sealed_vault_key_with_touch_id(Harness::new(), Vec::new(), &touch_id);
    harness.approver.answer(checked(proto::QuickUnlockAnswer::Pressed));
    let client_left = Arc::new(std::sync::atomic::AtomicBool::new(false));
    harness.approver.after_next_answer_is_accepted({
        let client_left = Arc::clone(&client_left);
        move || client_left.store(true, Ordering::SeqCst)
    });
    let blob = fixture_public_blob("id_ed25519_plain");
    let mut body = sign_request(&blob, &sshsig_data("git"), 0);

    let reply = call_with(&mut harness.local(), &mut body, &|| client_left.load(Ordering::SeqCst));

    assert_failure(&reply);
    let signed: Vec<_> = harness
        .audit
        .events()
        .into_iter()
        .filter(|event| event.action == AuditAction::Sign)
        .map(|event| (event.outcome, event.reason))
        .collect();
    assert_eq!(
        signed,
        [(AuditOutcome::Denied, Some("cancelled".to_owned()))],
        "(sign records after the client left): expected one, cancelled, none allowed"
    );
}

/// A prompter that knows only the check it runs itself would refuse a request that carries
/// the other kind, so it gets the password dialog, and the check's turn goes back.
#[test]
fn each_kind_of_check_reaches_only_a_prompter_that_shows_it() {
    let cases = [
        ("Touch ID to a Windows prompter", true, FakeVaultQuickUnlock::in_the_daemon(), false),
        ("Windows Hello to a Mac prompter", false, FakeVaultQuickUnlock::default(), true),
    ];
    for (case, runs_hello, vault, offers_button) in cases {
        let (harness, _unlocked) = serve_sealed_vault_key(
            Harness::new(),
            KeyPolicy::vault_default(),
            KeyPolicy::vault_default(),
            Vec::new(),
            &vault,
        );
        harness.approver.set_runs_quick_unlock(runs_hello);
        harness.approver.set_offers_daemon_quick_unlock(offers_button);
        harness.approver.answer(Answer::secret(MASTER_PASSWORD));

        sign_locally_with_sealed_key(&harness);

        let asked = &harness.approver.requests()[0];
        assert!(
            asked.quick_unlock.is_none() && asked.quick_unlock_notice.is_none(),
            "({case}): expected the password dialog alone | received: {asked:?}"
        );
        assert_eq!(harness.audit.last().approval.as_deref(), Some("master-password"), "({case})");
    }
}

/// The forwarded host and the unknown path rules hold for the button as for Windows Hello.
#[test]
fn touch_id_is_not_offered_to_a_forwarded_host_the_entry_does_not_name() {
    let carried =
        KeyPolicy { origins: vec![OriginRule::Local, hop_rule()], ..KeyPolicy::vault_default() };
    let touch_id = FakeVaultQuickUnlock::in_the_daemon();
    let (harness, unlocked) = serve_sealed_vault_key(
        Harness::with_hosts(StaticHosts::default().with("host_ed25519", &["hop.example.com"])),
        KeyPolicy::vault_default(),
        carried,
        Vec::new(),
        &touch_id,
    );
    harness.approver.set_offers_daemon_quick_unlock(true);

    assert_failure(&sign_through_hop(&harness));

    assert!(harness.approver.requests().is_empty(), "(host not named): expected no dialog");
    assert_eq!(touch_id.offers(), 0, "(host not named): expected no check started");
    assert!(!unlocked.load(Ordering::SeqCst));
}

#[test]
fn a_request_from_an_unknown_path_gets_no_touch_id_button() {
    let touch_id = FakeVaultQuickUnlock::in_the_daemon();
    let carried = KeyPolicy {
        origins: vec![OriginRule::Local, OriginRule::Unknown],
        ..KeyPolicy::vault_default()
    };
    let (harness, unlocked) = serve_sealed_vault_key(
        Harness::new(),
        KeyPolicy::vault_default(),
        carried,
        vec![OriginRule::Unknown],
        &touch_id,
    );
    harness.approver.set_offers_daemon_quick_unlock(true);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));
    let blob = fixture_public_blob("id_ed25519_plain");
    let data = login_data(b"session-1", "deploy", &blob, None);
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));

    assert_signed(&call(&mut connection, sign_request(&blob, &data, 0)), &blob, &data);

    let asked = &harness.approver.requests()[0];
    assert_eq!(asked.quick_unlock, None, "(unknown path): expected the password alone");
    assert_eq!(touch_id.offers(), 0, "(unknown path): expected no check started");
    assert!(unlocked.load(Ordering::SeqCst), "(password): expected it to unlock");
}

/// Unlocking is not approving: a key whose own policy wants the master password typed
/// for each use still wants it after Windows Hello opened the vault.
#[test]
fn windows_hello_cannot_stand_in_for_a_gate_that_wants_the_master_password() {
    let hello = FakeVaultQuickUnlock::default();
    let carried = KeyPolicy { gate: Gate::Master, burst: false, ..KeyPolicy::vault_default() };
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), carried, Vec::new(), &hello);
    harness.approver.script(Dialog::Answers(vec![
        checked(hello_signed()),
        Answer::secret("wrong"),
        Answer::secret(MASTER_PASSWORD),
    ]));

    sign_locally_with_sealed_key(&harness);

    assert!(
        unlocked.load(Ordering::SeqCst),
        "(vault after the check): expected unlocked | received: locked"
    );
    assert_eq!(
        harness.approver.verdicts(),
        [
            proto::Verdict::Rejected {
                message: "The vault is unlocked. This key also asks for the master password."
                    .to_owned(),
                reason: Some(proto::Rejection::SecretOwedAfterQuickUnlock)
            },
            proto::Verdict::Rejected {
                message: "Wrong master password. Try again.".to_owned(),
                reason: Some(proto::Rejection::WrongMasterPassword)
            },
            proto::Verdict::Accepted,
        ],
        "(one dialog): expected the password asked for after the check, and checked"
    );
    assert_eq!(harness.approver.requests().len(), 1, "(dialogs): expected one");
    assert_eq!(harness.audit.last().approval.as_deref(), Some("master-password"));
}

#[test]
fn a_check_that_does_not_unlock_leaves_the_password_without_a_wrong_try() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, _unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    // Two wrong passwords after the cancelled check still leave the third try, and a
    // second answer of the check gets the password line.
    harness.approver.script(Dialog::Answers(vec![
        checked(proto::QuickUnlockAnswer::Cancelled),
        checked(hello_signed()),
        Answer::secret("wrong"),
        Answer::secret("wrong"),
        Answer::secret(MASTER_PASSWORD),
    ]));

    sign_locally_with_sealed_key(&harness);

    let verdicts = harness.approver.verdicts();
    assert_eq!(
        verdicts[..2],
        [
            proto::Verdict::Rejected {
                message: "Windows Hello was cancelled.".to_owned(),
                reason: Some(proto::Rejection::HelloCancelled)
            },
            proto::Verdict::Rejected {
                message: QUICK_UNLOCK_SPENT.to_owned(),
                reason: Some(proto::Rejection::QuickUnlockSpent)
            },
        ],
        "(after the check): expected the check's line, then the spent line | received: {verdicts:?}"
    );
    assert_eq!(
        hello.records()[0].outcome,
        AuditOutcome::Denied,
        "(unlock record of the cancelled check): expected outcome denied"
    );
    assert_eq!(harness.audit.last().approval.as_deref(), Some("master-password"));
}

#[test]
fn a_check_answered_after_a_lock_is_thrown_away_and_the_password_still_unlocks() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    hello.lock_while_open();
    harness
        .approver
        .script(Dialog::Answers(vec![checked(hello_signed()), Answer::secret(MASTER_PASSWORD)]));

    sign_locally_with_sealed_key(&harness);

    assert_eq!(
        harness.approver.verdicts()[0],
        proto::Verdict::Rejected {
            message: FakeVaultQuickUnlock::SUPERSEDED.to_owned(),
            // The fake says the sentence of the real one, which is a reason.
            reason: Some(proto::Rejection::VaultChangedDuringHello)
        }
    );
    assert_eq!(
        hello.records()[0].outcome,
        AuditOutcome::Failed,
        "(unlock record of the superseded check): expected outcome failed"
    );
    assert!(unlocked.load(Ordering::SeqCst), "(password): expected it to unlock");
    assert_eq!(harness.audit.last().approval.as_deref(), Some("master-password"));
}

#[test]
fn the_notice_of_an_expired_quick_unlock_goes_to_the_password_dialog() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, _unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    let notice = "Quick unlock turned off after 14 days. Turn it on again once unlocked.";
    hello.expire(notice);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));

    sign_locally_with_sealed_key(&harness);

    let asked = &harness.approver.requests()[0];
    assert_eq!(asked.quick_unlock, None, "(expired): expected no check");
    assert_eq!(asked.quick_unlock_notice.as_deref(), Some(notice));
}

#[test]
fn a_key_of_an_unlocked_vault_whose_gate_retypes_gets_no_check() {
    let hello = FakeVaultQuickUnlock::default();
    let carried = KeyPolicy { gate: Gate::Master, burst: false, ..KeyPolicy::vault_default() };
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), carried, Vec::new(), &hello);
    unlocked.store(true, Ordering::SeqCst);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));

    sign_locally_with_sealed_key(&harness);

    let asked = &harness.approver.requests()[0];
    assert_eq!(asked.ask, proto::Ask::MasterPassword);
    assert_eq!(asked.quick_unlock, None, "(retyped gate): expected the password alone");
    assert_eq!(hello.offers(), 0, "(nothing to unlock): expected no check started");
}

/// A forwarded request gets Windows Hello exactly where it gets the master password
/// dialog: from a host the key's local entry names.
#[test]
fn a_forwarded_request_gets_windows_hello_only_from_a_host_the_entry_names() {
    let hosts = || StaticHosts::default().with("host_ed25519", &["hop.example.com"]);
    let carried =
        KeyPolicy { origins: vec![OriginRule::Local, hop_rule()], ..KeyPolicy::vault_default() };

    let hello = FakeVaultQuickUnlock::default();
    let (harness, unlocked) = sealed_vault_key_with_hello(
        Harness::with_hosts(hosts()),
        carried.clone(),
        Vec::new(),
        &hello,
    );
    assert_failure(&sign_through_hop(&harness));
    assert!(harness.approver.requests().is_empty(), "(host not named): expected no dialog");
    assert_eq!(hello.offers(), 0, "(host not named): expected no check started");
    assert!(!unlocked.load(Ordering::SeqCst));

    let hello = FakeVaultQuickUnlock::default();
    let (harness, unlocked) = sealed_vault_key_with_hello(
        Harness::with_hosts(hosts()),
        carried,
        vec![hop_rule()],
        &hello,
    );
    harness.approver.answer(checked(hello_signed()));
    let blob = fixture_public_blob("id_ed25519_plain");
    assert_signed(&sign_through_hop(&harness), &blob, &sshsig_data("git"));
    assert!(
        harness.approver.requests()[0].quick_unlock.is_some(),
        "(host named): expected the check"
    );
    assert!(
        unlocked.load(Ordering::SeqCst),
        "(vault after the check from a named host): expected unlocked | received: locked"
    );
    assert_eq!(hello.records()[0].origin.as_deref(), Some("forwarded:hop.example.com"));
    assert_eq!(harness.audit.last().approval.as_deref(), Some("quick-unlock"));
}

/// A refusal in a dialog that offered Windows Hello is a refusal: the prompter sends it in
/// place of whatever Windows Hello answered, and the agent signs nothing and unlocks
/// nothing.
#[test]
fn a_refusal_in_a_dialog_that_offered_windows_hello_signs_nothing() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    harness.approver.answer(Answer::deny());
    let blob = fixture_public_blob("id_ed25519_plain");

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)));

    assert!(
        harness.approver.requests()[0].quick_unlock.is_some(),
        "(dialog): expected the check offered"
    );
    assert!(
        !unlocked.load(Ordering::SeqCst),
        "(vault after the refusal): expected locked | received: unlocked"
    );
    assert!(
        hello.records().is_empty(),
        "(unlock records): expected none | received: {:?}",
        hello.records()
    );
    let refused = harness.audit.last();
    assert_eq!(
        (refused.action, refused.outcome, refused.reason.as_deref()),
        (AuditAction::Sign, AuditOutcome::Denied, Some(USER_DENIED)),
        "(sign record): expected the user's refusal"
    );
}

/// A request whose path the agent could not tell gets no check, even from a key that
/// allows unknown origins: the dialog cannot show where it comes from.
#[test]
fn a_request_from_an_unknown_path_gets_the_password_dialog_without_windows_hello() {
    let hello = FakeVaultQuickUnlock::default();
    let carried = KeyPolicy {
        origins: vec![OriginRule::Local, OriginRule::Unknown],
        ..KeyPolicy::vault_default()
    };
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), carried, vec![OriginRule::Unknown], &hello);
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));
    let blob = fixture_public_blob("id_ed25519_plain");
    // What an ssh older than 8.9 sends: no session bind, so no path.
    let data = login_data(b"session-1", "deploy", &blob, None);
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));

    assert_signed(&call(&mut connection, sign_request(&blob, &data, 0)), &blob, &data);

    let asked = &harness.approver.requests()[0];
    assert!(
        matches!(asked.origin, proto::Origin::Unknown),
        "(dialog origin): expected unknown | received: {:?}",
        asked.origin
    );
    assert_eq!(asked.quick_unlock, None, "(unknown path): expected the password alone");
    assert_eq!(hello.offers(), 0, "(unknown path): expected no check started");
    assert!(unlocked.load(Ordering::SeqCst), "(password): expected it to unlock");
}

/// A gate the local entry already sets to `master` is known while the vault is locked:
/// the check could unlock the vault but never approve, so it is not offered.
#[test]
fn a_key_whose_local_entry_wants_the_master_password_gets_no_check() {
    let hello = FakeVaultQuickUnlock::default();
    let master = KeyPolicy { gate: Gate::Master, burst: false, ..KeyPolicy::vault_default() };
    let (harness, _unlocked) = sealed_vault_key_listed_with_hello(
        Harness::new(),
        master.clone(),
        master,
        Vec::new(),
        &hello,
    );
    harness.approver.answer(Answer::secret(MASTER_PASSWORD));

    sign_locally_with_sealed_key(&harness);

    let asked = &harness.approver.requests()[0];
    assert_eq!(asked.ask, proto::Ask::MasterPassword);
    assert_eq!(asked.quick_unlock, None, "(listed gate master): expected the password alone");
    assert_eq!(hello.offers(), 0, "(listed gate master): expected no check started");
    assert_eq!(harness.audit.last().approval.as_deref(), Some("master-password"));
}

/// The burst chosen with Windows Hello counts as it does with the password, when the gate
/// is a click: the next signature of the same process needs no dialog.
#[test]
fn windows_hello_with_the_burst_chosen_lets_the_next_signature_through() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, _unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    harness.approver.answer(Answer { burst: true, ..checked(hello_signed()) });

    sign_locally_with_sealed_key(&harness);
    sign_locally_with_sealed_key(&harness);

    let requests = harness.approver.requests();
    assert!(
        requests[0].burst_seconds.is_some(),
        "(dialog): expected the burst offered | received: {:?}",
        requests[0].burst_seconds
    );
    assert_eq!(requests.len(), 1, "(second signature): expected no dialog");
    let signed: Vec<_> = harness
        .audit
        .events()
        .into_iter()
        .filter(|event| event.action == AuditAction::Sign)
        .map(|event| event.approval)
        .collect();
    assert_eq!(
        signed,
        [Some("quick-unlock".to_owned()), Some("burst".to_owned())],
        "(sign records): expected the check, then the burst"
    );
}

/// The dialog judged the check by the policy it read then. A sync that tightens the gate
/// before the signature leaves the check short of what the gate wants now.
#[test]
fn a_sync_that_tightens_the_gate_after_windows_hello_answered_refuses_the_signature() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, _unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    harness.approver.answer(checked(hello_signed()));
    let syncing = hello.clone();
    harness.approver.after_next_answer_is_accepted(move || {
        syncing.sync_policy(KeyPolicy {
            gate: Gate::Master,
            burst: false,
            ..KeyPolicy::vault_default()
        });
    });
    let blob = fixture_public_blob("id_ed25519_plain");

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)));

    let refused = harness.audit.last();
    assert_eq!(
        (refused.action, refused.outcome, refused.reason.as_deref()),
        (AuditAction::Sign, AuditOutcome::Refused, Some(GATE_TIGHTENED)),
        "(sign record): expected a refusal for the tightened gate"
    );
}

/// Regression: a click was not held to a gate that a sync tightened while the dialog was open,
/// and the burst chosen with it was granted under the new policy, which nobody approved.
#[test]
fn a_sync_that_tightens_the_gate_during_a_click_refuses_it_and_grants_no_burst() {
    let vault = FakeVaultQuickUnlock::default();
    let (harness, unlocked) = serve_sealed_vault_key(
        Harness::new(),
        KeyPolicy::vault_default(),
        KeyPolicy::vault_default(),
        Vec::new(),
        &vault,
    );
    unlocked.store(true, Ordering::SeqCst);
    harness.approver.answer(Answer { burst: true, ..Answer::approve() });
    harness.approver.while_next_dialog_is_open(move || {
        vault.sync_policy(KeyPolicy { gate: Gate::Master, ..KeyPolicy::vault_default() });
    });
    let request = || sign_request(&fixture_public_blob("id_ed25519_plain"), &sshsig_data("git"), 0);

    assert_failure(&call(&mut harness.local(), request()));
    let refused = harness.audit.last();
    assert_eq!(
        (refused.outcome, refused.reason.as_deref()),
        (AuditOutcome::Refused, Some(GATE_TIGHTENED)),
        "(sign record): expected a refusal for the tightened gate"
    );

    harness.approver.answer(Answer::deny());
    assert_failure(&call(&mut harness.local(), request()));
    let asked: Vec<_> = harness.approver.requests().iter().map(|request| request.ask).collect();
    assert_eq!(
        asked,
        [proto::Ask::Confirm, proto::Ask::MasterPassword],
        "(dialogs): expected the next signature to ask for the password"
    );
}

/// A check that unlocks the vault but finds the key gone stops the dialog, as the password
/// would: there is nothing left to sign with.
#[test]
fn a_check_that_finds_the_key_changed_ends_the_dialog_with_the_reason() {
    let hello = FakeVaultQuickUnlock::default();
    let (harness, _unlocked) =
        sealed_vault_key_with_hello(Harness::new(), KeyPolicy::vault_default(), Vec::new(), &hello);
    hello.change_the_key();
    harness
        .approver
        .script(Dialog::Answers(vec![checked(hello_signed()), Answer::secret(MASTER_PASSWORD)]));
    let blob = fixture_public_blob("id_ed25519_plain");

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)));

    assert_eq!(
        harness.approver.verdicts(),
        [proto::Verdict::Cancelled],
        "(dialog): expected it closed after the check"
    );
    let failed = harness.audit.last();
    assert_eq!(
        (failed.outcome, failed.reason.as_deref()),
        (AuditOutcome::Failed, Some("key-changed")),
        "(sign record): expected the key's change as the reason"
    );
}

/// Windows Hello opens the vault, and the policy it reveals still decides: a path the key
/// does not allow is refused after the unlock.
#[test]
fn windows_hello_unlocks_but_the_policy_it_reveals_still_refuses_the_path() {
    let hello = FakeVaultQuickUnlock::default();
    let carried = KeyPolicy { origins: vec![OriginRule::Wsl], ..KeyPolicy::vault_default() };
    let (harness, unlocked) =
        sealed_vault_key_with_hello(Harness::new(), carried, Vec::new(), &hello);
    harness.approver.answer(checked(hello_signed()));
    let blob = fixture_public_blob("id_ed25519_plain");

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)));

    assert!(
        unlocked.load(Ordering::SeqCst),
        "(vault after the check): expected unlocked | received: locked"
    );
    let refused = harness.audit.last();
    assert_eq!(
        (refused.outcome, refused.reason.as_deref()),
        (AuditOutcome::Refused, Some("origin-not-allowed")),
        "(sign record): expected the revealed policy to refuse the local path"
    );
}

// --- SSH user certificates ---

/// A certificate source the test replaces by hand, as a renewed file would be.
#[derive(Debug, Clone)]
struct ScriptedCertificate(Arc<Mutex<CertificateReading>>);

impl ScriptedCertificate {
    fn holding(certificate: &Arc<UserCertificate>) -> Self {
        Self(Arc::new(Mutex::new(CertificateReading::Found(Arc::clone(certificate)))))
    }

    fn holding_reading(reading: CertificateReading) -> Self {
        Self(Arc::new(Mutex::new(reading)))
    }

    fn replace(&self, reading: CertificateReading) {
        *self.0.lock().unwrap() = reading;
    }
}

impl CertificateSource for ScriptedCertificate {
    fn current(&self) -> CertificateReading {
        self.0.lock().unwrap().clone()
    }
}

/// The certificate `spec` describes for the public half of the fixture key `fixture`. The
/// default window opens a thousand seconds before the tests start and closes an hour after.
fn user_certificate(fixture: &str, spec: &CertificateSpec) -> Arc<UserCertificate> {
    let subject = PublicKey::from_bytes(&fixture_public_blob(fixture)).unwrap();
    let certificate = certificate_for(&subject, spec);
    Arc::new(UserCertificate::from_blob(&certificate.to_bytes().unwrap()).unwrap())
}

fn an_hour_around_the_start() -> CertificateSpec {
    CertificateSpec {
        valid_after: START_OF_TESTS - 1_000,
        valid_before: START_OF_TESTS + 3_600,
        ..CertificateSpec::default()
    }
}

impl Harness {
    /// Serves the fixture key as `work`, with `certificate` as its certificate source.
    fn with_certificate(
        fixture_name: &str,
        policy: KeyPolicy,
        certificate: &ScriptedCertificate,
    ) -> Self {
        let mut harness = Self::new();
        let entry = KeyEntry {
            certificate: Some(Box::new(certificate.clone())),
            ..harness.entry("work", fixture_name, policy)
        };
        harness.agent.replace_keys(vec![entry]);
        harness
    }
}

/// The identities a client asking now would be given, as (blob, comment).
fn listed(harness: &Harness) -> Vec<(Vec<u8>, String)> {
    let reply = call(&mut harness.local(), vec![11]);
    let mut reader = Reader::new(&reply);
    assert_eq!(reader.u8("type").unwrap(), IDENTITIES_ANSWER);
    let count = reader.u32("count").unwrap();
    let identities = (0..count)
        .map(|_| {
            let blob = reader.string("blob").unwrap().to_vec();
            (blob, reader.utf8("comment").unwrap().to_owned())
        })
        .collect();
    reader.finish("identities").unwrap();
    identities
}

/// A connection from a local `ssh` that told the agent which server it is connected to, so
/// its logins are classified as local ones.
fn ssh_connection(harness: &Harness) -> Connection<'_> {
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"session-1", false),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS], "(session bind of the test connection)");
    connection
}

/// The data a client signs to log in as `user` with the public key `key_blob`, named by
/// `algorithm`: for a certificate, the certificate's own algorithm and blob.
fn login_data_with(session_id: &[u8], user: &str, algorithm: &str, key_blob: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    Writer::new(&mut data)
        .string(session_id)
        .u8(50)
        .string(user.as_bytes())
        .string(b"ssh-connection")
        .string(b"publickey")
        .boolean(true)
        .string(algorithm.as_bytes())
        .string(key_blob);
    data
}

#[test]
fn a_key_is_listed_with_its_valid_certificate_right_after_it() {
    let certificate = user_certificate("id_ed25519", &an_hour_around_the_start());
    let mut harness = Harness::new();
    let with_certificate = KeyEntry {
        certificate: Some(Box::new(ScriptedCertificate::holding(&certificate))),
        ..harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session))
    };
    let plain = harness.entry("legacy", "id_rsa", policy(Gate::Confirm, Retention::Session));
    harness.agent.replace_keys(vec![with_certificate, plain]);

    let identities = listed(&harness);

    assert_eq!(
        identities,
        [
            (ed25519(), "work".to_owned()),
            (certificate.blob.clone(), "work [cert]".to_owned()),
            (fixture_public_blob("id_rsa"), "legacy".to_owned()),
        ],
        "(identities): expected each key, a certificate right after its key, in configuration order"
    );
    assert_eq!(
        harness.agent.identities(),
        identities,
        "(Agent::identities): expected what the protocol lists"
    );
    assert!(harness.approver.requests().is_empty(), "(listing): expected no dialog");
}

#[test]
fn a_certificate_that_cannot_be_offered_leaves_the_key_listed_and_is_reported() {
    let host = CertificateSpec {
        cert_type: ssh_key::certificate::CertType::Host,
        ..an_hour_around_the_start()
    };
    let cases: Vec<(&str, CertificateReading, &str)> = vec![
        (
            "expired",
            CertificateReading::Found(user_certificate(
                "id_ed25519",
                &CertificateSpec {
                    valid_after: START_OF_TESTS - 7_200,
                    valid_before: START_OF_TESTS - 3_600,
                    ..CertificateSpec::default()
                },
            )),
            "expired",
        ),
        (
            "not yet valid",
            CertificateReading::Found(user_certificate(
                "id_ed25519",
                &CertificateSpec {
                    valid_after: START_OF_TESTS + 2 * OPENING_SKEW_SECONDS,
                    valid_before: START_OF_TESTS + 3_600,
                    ..CertificateSpec::default()
                },
            )),
            "not yet valid",
        ),
        (
            "of another key",
            CertificateReading::from_openssh_line(
                &certificate_line(
                    &PublicKey::from_bytes(&fixture_public_blob("id_rsa")).unwrap(),
                    &an_hour_around_the_start(),
                ),
                &ed25519(),
            ),
            "unusable",
        ),
        (
            "for a host",
            CertificateReading::from_openssh_line(
                &certificate_line(&PublicKey::from_bytes(&ed25519()).unwrap(), &host),
                &ed25519(),
            ),
            "unusable",
        ),
        ("unreadable", CertificateReading::Unusable("(certificate): garbage".into()), "unusable"),
    ];
    for (label, reading, expected_status) in cases {
        let source = ScriptedCertificate::holding_reading(reading);
        let harness = Harness::with_certificate(
            "id_ed25519",
            policy(Gate::Confirm, Retention::Session),
            &source,
        );

        let identities = listed(&harness);

        assert_eq!(
            identities,
            [(ed25519(), "work".to_owned())],
            "(certificate {label}): expected only the plain key listed"
        );
        let status = match harness.agent.statuses()[0].certificate.clone() {
            Some(CertificateStatus::Found { validity: Validity::Expired { .. }, .. }) => "expired",
            Some(CertificateStatus::Found { validity: Validity::NotYetValid { .. }, .. }) => {
                "not yet valid"
            }
            Some(CertificateStatus::Found { .. }) => "valid",
            Some(CertificateStatus::Unusable { .. }) => "unusable",
            None => "none",
        };
        assert_eq!(status, expected_status, "(status of a certificate {label})");
    }
}

#[test]
fn a_certificate_that_is_absent_is_no_status_and_no_identity() {
    let source = ScriptedCertificate::holding_reading(CertificateReading::Absent);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);

    assert_eq!(listed(&harness), [(ed25519(), "work".to_owned())]);
    assert_eq!(harness.agent.statuses()[0].certificate, None);
}

#[test]
fn a_renewed_certificate_is_listed_on_the_next_request_with_no_reload() {
    let first = user_certificate(
        "id_ed25519",
        &CertificateSpec { serial: 1, ..an_hour_around_the_start() },
    );
    let renewed = user_certificate(
        "id_ed25519",
        &CertificateSpec { serial: 2, ..an_hour_around_the_start() },
    );
    let source = ScriptedCertificate::holding(&first);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    assert_eq!(listed(&harness)[1].0, first.blob, "(before the renewal)");

    source.replace(CertificateReading::Found(Arc::clone(&renewed)));

    assert_eq!(listed(&harness)[1].0, renewed.blob, "(after the renewal)");

    // And a file that is removed takes the certificate away with it.
    source.replace(CertificateReading::Absent);
    assert_eq!(listed(&harness).len(), 1, "(after the removal)");
}

#[test]
fn a_certificate_stops_being_listed_when_its_time_runs_out() {
    let certificate = user_certificate("id_ed25519", &an_hour_around_the_start());
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    assert_eq!(listed(&harness).len(), 2, "(inside the window)");

    harness.clock.advance(Duration::from_secs(3_599));
    assert_eq!(listed(&harness).len(), 2, "(one second before the end)");

    harness.clock.advance(Duration::from_secs(1));
    assert_eq!(listed(&harness).len(), 1, "(at the end)");
    assert!(
        matches!(
            harness.agent.statuses()[0].certificate,
            Some(CertificateStatus::Found { validity: Validity::Expired { .. }, .. })
        ),
        "(status at the end): expected an expired certificate | received: {:?}",
        harness.agent.statuses()[0].certificate
    );
}

#[test]
fn signing_with_a_certificate_signs_with_its_key_and_the_dialog_and_audit_name_it() {
    let certificate = user_certificate(
        "id_ed25519",
        &CertificateSpec {
            key_id: "alice laptop".into(),
            serial: 42,
            principals: vec!["alice".into(), "deploy".into()],
            ..an_hour_around_the_start()
        },
    );
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    let data = login_data_with(
        b"session-1",
        "deploy",
        "ssh-ed25519-cert-v01@openssh.com",
        &certificate.blob,
    );
    harness.approver.answer(Answer::secret(PASSPHRASE));

    let reply = call(&mut ssh_connection(&harness), sign_request(&certificate.blob, &data, 0));

    // The signature is the key's own: the server checks it against the key in the
    // certificate.
    assert_signed(&reply, &ed25519(), &data);
    let request = &harness.approver.requests()[0];
    let proto::Action::SshLogin { user, certificate: shown, .. } = &request.action else {
        panic!("(dialog action): expected SshLogin | received: {:?}", request.action);
    };
    assert_eq!(user, "deploy");
    assert_eq!(
        shown,
        &Some(proto::LoginCertificate {
            key_id: "alice laptop".into(),
            principals: vec!["alice".into(), "deploy".into()],
            valid_before: Some(START_OF_TESTS + 3_600),
            client_presented: false,
        }),
        "(certificate in the dialog)"
    );
    let event = harness.audit.last();
    assert_eq!(event.outcome, AuditOutcome::Allowed);
    assert_eq!(event.subject.as_deref(), Some("work"));
    assert_eq!(
        event.subject_id.as_deref(),
        Some(harness.agent.statuses()[0].public.fingerprint.as_str())
    );
    assert_eq!(
        event.certificate,
        Some(AuditCertificate {
            key_id: "alice laptop".into(),
            serial: 42,
            authority: certificate.authority.clone(),
            configured: true,
        }),
        "(audit certificate)"
    );
    assert!(
        certificate.authority.starts_with("SHA256:"),
        "(authority): expected a SHA256 fingerprint | received: {}",
        certificate.authority
    );
}

#[test]
fn a_request_for_the_plain_key_whose_data_names_its_certificate_is_a_certificate_login() {
    // OpenSSH asks the agent to sign with the plain key, whatever identity it chose, and
    // puts the certificate in the signed data.
    let certificate = user_certificate(
        "id_ed25519",
        &CertificateSpec {
            key_id: "alice laptop".into(),
            serial: 42,
            ..an_hour_around_the_start()
        },
    );
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    let data = login_data_with(
        b"session-1",
        "deploy",
        "ssh-ed25519-cert-v01@openssh.com",
        &certificate.blob,
    );
    harness.approver.answer(Answer::secret(PASSPHRASE));

    let reply = call(&mut ssh_connection(&harness), sign_request(&ed25519(), &data, 0));

    assert_signed(&reply, &ed25519(), &data);
    let request = &harness.approver.requests()[0];
    assert!(
        matches!(&request.action, proto::Action::SshLogin { certificate: Some(shown), .. } if shown.key_id == "alice laptop"),
        "(dialog action): expected a login naming the certificate | received: {:?}",
        request.action
    );
    assert_eq!(
        harness.audit.last().certificate.as_ref().map(|certificate| certificate.serial),
        Some(42),
        "(audit certificate serial)"
    );
}

#[test]
fn a_request_for_one_key_whose_data_names_the_certificate_of_another_is_a_key_mismatch() {
    let stranger = user_certificate("id_rsa", &an_hour_around_the_start());
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = login_data_with(
        b"session-1",
        "deploy",
        "rsa-sha2-512-cert-v01@openssh.com",
        &stranger.blob,
    );

    assert_failure(&call(&mut harness.local(), sign_request(&ed25519(), &data, 0)));

    assert_eq!(harness.audit.last().reason.as_deref(), Some("key-mismatch"));
    assert!(harness.approver.requests().is_empty(), "(dialogs): expected none");
}

#[test]
fn a_certificate_the_client_brings_is_signed_for_and_shown_as_the_clients_own() {
    // `CertificateFile` of `ssh`: the agent serves another certificate, or none, and the
    // client presents one of its own for the same key. The signature is the key's either
    // way, so it is not refused, but nothing calls it chaveiro's.
    let brought = user_certificate(
        "id_ed25519",
        &CertificateSpec { key_id: "brought".into(), serial: 9, ..an_hour_around_the_start() },
    );
    let served = user_certificate(
        "id_ed25519",
        &CertificateSpec { key_id: "served".into(), serial: 8, ..an_hour_around_the_start() },
    );
    let data =
        login_data_with(b"session-1", "deploy", "ssh-ed25519-cert-v01@openssh.com", &brought.blob);
    for (what, source) in [
        ("another certificate served", ScriptedCertificate::holding(&served)),
        ("no certificate served", ScriptedCertificate::holding_reading(CertificateReading::Absent)),
    ] {
        let harness = Harness::with_certificate(
            "id_ed25519",
            policy(Gate::Confirm, Retention::Session),
            &source,
        );
        harness.approver.answer(Answer::secret(PASSPHRASE));

        let reply = call(&mut ssh_connection(&harness), sign_request(&ed25519(), &data, 0));

        assert_signed(&reply, &ed25519(), &data);
        let request = &harness.approver.requests()[0];
        assert!(
            matches!(&request.action, proto::Action::SshLogin { certificate: Some(shown), .. } if shown.client_presented && shown.key_id == "brought"),
            "({what}, dialog): expected the certificate marked as client-presented | received: {:?}",
            request.action
        );
        let recorded = harness.audit.last().certificate;
        assert_eq!(
            recorded.map(|certificate| (certificate.serial, certificate.configured)),
            Some((9, false)),
            "({what}, audit): expected serial 9 and not configured"
        );
    }
}

#[test]
fn a_certificate_the_agent_serves_is_not_marked_as_client_presented() {
    let certificate = user_certificate("id_ed25519", &an_hour_around_the_start());
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    let data = login_data_with(
        b"session-1",
        "deploy",
        "ssh-ed25519-cert-v01@openssh.com",
        &certificate.blob,
    );
    harness.approver.answer(Answer::secret(PASSPHRASE));

    assert_signed(
        &call(&mut ssh_connection(&harness), sign_request(&ed25519(), &data, 0)),
        &ed25519(),
        &data,
    );

    let request = &harness.approver.requests()[0];
    assert!(
        matches!(&request.action, proto::Action::SshLogin { certificate: Some(shown), .. } if !shown.client_presented),
        "(dialog): expected a served certificate | received: {:?}",
        request.action
    );
    assert_eq!(
        harness.audit.last().certificate.map(|certificate| certificate.configured),
        Some(true),
        "(audit configured)"
    );
}

#[test]
fn a_certificate_that_opens_within_the_clock_skew_is_listed_and_signed_for() {
    // The authority's clock is a little ahead of ours: its fresh certificate is already
    // valid for the server.
    let certificate = user_certificate(
        "id_ed25519",
        &CertificateSpec {
            valid_after: START_OF_TESTS + OPENING_SKEW_SECONDS,
            ..an_hour_around_the_start()
        },
    );
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    let data = login_data_with(
        b"session-1",
        "deploy",
        "ssh-ed25519-cert-v01@openssh.com",
        &certificate.blob,
    );
    harness.approver.answer(Answer::secret(PASSPHRASE));

    let blobs: Vec<Vec<u8>> = listed(&harness).into_iter().map(|(blob, _)| blob).collect();
    let reply = call(&mut ssh_connection(&harness), sign_request(&certificate.blob, &data, 0));

    assert_eq!(blobs.len(), 2, "(identities): expected the key and the certificate");
    assert_signed(&reply, &ed25519(), &data);
}

#[test]
fn a_signature_with_the_plain_key_records_no_certificate() {
    let certificate = user_certificate("id_ed25519", &an_hour_around_the_start());
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    let data = login_data_with(b"session-1", "deploy", "ssh-ed25519", &ed25519());
    harness.approver.answer(Answer::secret(PASSPHRASE));

    assert_signed(
        &call(&mut ssh_connection(&harness), sign_request(&ed25519(), &data, 0)),
        &ed25519(),
        &data,
    );

    assert_eq!(harness.audit.last().certificate, None);
    let request = &harness.approver.requests()[0];
    assert!(
        matches!(&request.action, proto::Action::SshLogin { certificate: None, .. }),
        "(dialog action): expected a login with no certificate | received: {:?}",
        request.action
    );
}

#[test]
fn the_gate_asks_for_a_certificate_login_as_it_does_for_the_key() {
    let certificate = user_certificate("id_ed25519", &an_hour_around_the_start());
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_ed25519", policy(Gate::Confirm, Retention::Session), &source);
    let data = login_data_with(
        b"session-1",
        "deploy",
        "ssh-ed25519-cert-v01@openssh.com",
        &certificate.blob,
    );
    harness.approver.answer(Answer::deny());

    assert_failure(&call(&mut ssh_connection(&harness), sign_request(&certificate.blob, &data, 0)));

    let event = harness.audit.last();
    assert_eq!(
        (event.outcome, event.reason.as_deref()),
        (AuditOutcome::Denied, Some("user-denied")),
        "(denied dialog for a certificate login)"
    );
    assert_eq!(harness.approver.requests().len(), 1, "(dialogs): expected the gate to ask once");
    assert!(event.certificate.is_some(), "(audit of a refusal): expected the certificate named");
}

#[test]
fn a_certificate_of_a_key_that_is_not_served_is_an_unknown_key() {
    let stranger = user_certificate("id_rsa", &an_hour_around_the_start());
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    let data = login_data_with(
        b"session-1",
        "deploy",
        "rsa-sha2-512-cert-v01@openssh.com",
        &stranger.blob,
    );

    assert_failure(&call(&mut harness.local(), sign_request(&stranger.blob, &data, 4)));

    assert_eq!(harness.audit.last().reason.as_deref(), Some("unknown-key"));
    assert!(harness.approver.requests().is_empty(), "(dialogs): expected none");
}

#[test]
fn a_certificate_outside_its_window_is_refused_without_a_dialog_and_audited() {
    for (label, window, reason) in [
        (
            "expired",
            CertificateSpec {
                valid_after: START_OF_TESTS - 7_200,
                valid_before: START_OF_TESTS - 1,
                ..CertificateSpec::default()
            },
            "certificate-expired",
        ),
        (
            "not yet valid",
            CertificateSpec {
                valid_after: START_OF_TESTS + 2 * OPENING_SKEW_SECONDS,
                valid_before: START_OF_TESTS + 7_200,
                ..CertificateSpec::default()
            },
            "certificate-not-yet-valid",
        ),
    ] {
        let certificate = user_certificate("id_ed25519", &window);
        // The agent does not list it, but a client may hold the file and ask anyway.
        let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
        let data = login_data_with(
            b"session-1",
            "deploy",
            "ssh-ed25519-cert-v01@openssh.com",
            &certificate.blob,
        );

        assert_failure(&call(&mut harness.local(), sign_request(&certificate.blob, &data, 0)));

        let event = harness.audit.last();
        assert_eq!(event.reason.as_deref(), Some(reason), "(certificate {label}): audit reason");
        assert_eq!(event.subject.as_deref(), Some("work"), "(certificate {label}): subject");
        assert_eq!(
            event.certificate.as_ref().map(|certificate| certificate.serial),
            Some(7),
            "(certificate {label}): serial in the audit"
        );
        assert!(
            harness.approver.requests().is_empty(),
            "(certificate {label}): expected no dialog"
        );
    }
}

#[test]
fn a_host_certificate_is_not_signed_for() {
    let host = CertificateSpec {
        cert_type: ssh_key::certificate::CertType::Host,
        ..an_hour_around_the_start()
    };
    let subject = PublicKey::from_bytes(&ed25519()).unwrap();
    let blob = certificate_for(&subject, &host).to_bytes().unwrap();
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));

    assert_failure(&call(&mut harness.local(), sign_request(&blob, b"anything", 0)));

    assert_eq!(harness.audit.last().reason.as_deref(), Some("unsupported-key-type"));
}

#[test]
fn an_rsa_certificate_keeps_the_sha2_rule_of_its_key() {
    let certificate = user_certificate("id_rsa", &an_hour_around_the_start());
    let source = ScriptedCertificate::holding(&certificate);
    let harness =
        Harness::with_certificate("id_rsa", policy(Gate::Confirm, Retention::Session), &source);
    let data = login_data_with(
        b"session-1",
        "deploy",
        "rsa-sha2-256-cert-v01@openssh.com",
        &certificate.blob,
    );

    // Neither SHA-2 flag asks for SHA-1, certificate or not.
    assert_failure(&call(&mut ssh_connection(&harness), sign_request(&certificate.blob, &data, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("sha1-refused"));

    // With rsa-sha2-256 the key's plain SHA-256 signature is returned, which is what a
    // server verifies against the key in the certificate.
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let reply = call(&mut ssh_connection(&harness), sign_request(&certificate.blob, &data, 2));
    assert_signed(&reply, &fixture_public_blob("id_rsa"), &data);
    assert_eq!(harness.audit.last().outcome, AuditOutcome::Allowed);
}

#[test]
fn a_certificate_login_bound_to_a_session_keeps_the_check_of_the_key_in_the_data() {
    // The key in the signed data has to be the one the request names, or the certificate that
    // holds it: a request for the certificate with the plain key in the data is a mismatch.
    let certificate = user_certificate("id_ed25519", &an_hour_around_the_start());
    let source = ScriptedCertificate::holding(&certificate);
    let hosts = StaticHosts::default().with("host_ed25519", &["web1.example.com"]);
    let mut harness = Harness::with_hosts(hosts);
    let entry = KeyEntry {
        certificate: Some(Box::new(source)),
        ..harness.entry("work", "id_ed25519", policy(Gate::Confirm, Retention::Session))
    };
    harness.agent.replace_keys(vec![entry]);
    let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"session-1", false),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);

    // Signed data names the key inside; the request names the certificate.
    let mismatched =
        login_data(b"session-1", "deploy", &ed25519(), Some(&host_blob("host_ed25519")));
    assert_failure(&call(&mut connection, sign_request(&certificate.blob, &mismatched, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("key-mismatch"));

    let matching =
        login_data(b"session-1", "deploy", &certificate.blob, Some(&host_blob("host_ed25519")));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(
        &call(&mut connection, sign_request(&certificate.blob, &matching, 0)),
        &ed25519(),
        &matching,
    );
    assert_eq!(harness.audit.last().host.as_deref(), Some("web1.example.com"));
}

#[test]
fn identities_stay_fast_with_many_keys_and_certificates() {
    let certificate = user_certificate("id_ed25519", &an_hour_around_the_start());
    let source = ScriptedCertificate::holding(&certificate);
    let mut harness = Harness::new();
    let entries: Vec<KeyEntry> = (0..50)
        .map(|index| KeyEntry {
            certificate: Some(Box::new(source.clone())),
            ..harness.entry(
                &format!("key{index}"),
                "id_ed25519_plain",
                policy(Gate::Confirm, Retention::Session),
            )
        })
        .collect();
    harness.agent.replace_keys(entries);

    let started = Instant::now();
    for _ in 0..100 {
        let _ = harness.agent.identities();
    }
    let elapsed = started.elapsed();

    // Generous: it only has to catch a listing that parses or reads each time.
    assert!(
        elapsed < Duration::from_secs(2),
        "(100 listings of 50 keys with certificates): expected under 2 s | received: {elapsed:?}"
    );
}

/// A device that keeps a real key and signs with it, after the outcomes the test scripts:
/// a signature, or one of the errors a device gives. It records each request it gets.
#[derive(Clone)]
struct ScriptedDevice {
    material: Arc<SecretBytes>,
    outcomes: Arc<Mutex<VecDeque<Option<DeviceError>>>>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The next request's client goes away while the device waits for its touch.
    client_leaves_next: Arc<std::sync::atomic::AtomicBool>,
    /// Whether the client of a request has gone: what the test's `cancelled` returns.
    client_gone: Arc<std::sync::atomic::AtomicBool>,
    /// Happens while the device waits for the next touch.
    during_next_touch: Arc<Mutex<Option<WhileOpen>>>,
    /// The PIN the device wants before it signs, when it is a key that verifies the user.
    pin: Arc<Mutex<Option<&'static str>>>,
    /// How many signatures went as far as asking for the PIN.
    pin_questions: Arc<std::sync::atomic::AtomicUsize>,
}

impl ScriptedDevice {
    /// A device that holds the key of the unencrypted fixture `fixture_name`.
    fn holding(fixture_name: &str) -> (Self, PublicKeyInfo) {
        let fixture = FixtureKey::new(fixture_name);
        let (file, public) = FileKeySource::open(&fixture.path, true).unwrap();
        let device = Self {
            material: Arc::new(file.unlock(None).unwrap()),
            outcomes: Arc::default(),
            requests: Arc::default(),
            client_leaves_next: Arc::default(),
            client_gone: Arc::default(),
            during_next_touch: Arc::default(),
            pin: Arc::default(),
            pin_questions: Arc::default(),
        };
        (device, public)
    }

    /// The next request fails with `error`. A request with nothing scripted signs.
    fn fail_next(&self, error: DeviceError) {
        self.outcomes.lock().unwrap().push_back(Some(error));
    }

    /// The client of the next request goes away while the device waits, and the device
    /// signs all the same: a touch that came late.
    fn client_leaves_during_next(&self) {
        self.client_leaves_next.store(true, Ordering::SeqCst);
    }

    fn client_gone(&self) -> bool {
        self.client_gone.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }
}

impl SigningSource for ScriptedDevice {
    fn sign(
        &self,
        data: &[u8],
        flags: SignFlags,
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, DeviceError> {
        self.requests.lock().unwrap().push(data.to_vec());
        if self.client_leaves_next.swap(false, Ordering::SeqCst) {
            self.client_gone.store(true, Ordering::SeqCst);
        }
        let during_touch = self.during_next_touch.lock().unwrap().take();
        if let Some(WhileOpen(event)) = during_touch {
            event();
        }
        if let Some(Some(error)) = self.outcomes.lock().unwrap().pop_front() {
            return Err(error);
        }
        sign(&self.material, data, flags).map_err(|error| DeviceError::Failed(error.to_string()))
    }

    fn sign_asking(
        &self,
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
    ) -> Result<Vec<u8>, DeviceError> {
        let Some(pin) = *self.pin.lock().unwrap() else {
            return self.sign(data, flags, cancelled);
        };
        if !pins.can_ask() {
            return Err(DeviceError::Failed(
                "the key wants its PIN and there is no dialog to ask it in".into(),
            ));
        }
        self.pin_questions.fetch_add(1, Ordering::SeqCst);
        let question = PinQuestion { retries: Some(8), may_lack_key: true };
        let asked = pins.ask(&question, cancelled, &mut |typed| {
            if typed == pin.as_bytes() {
                PinCheck::Accepted
            } else {
                PinCheck::Rejected("Wrong PIN. Tries left: 7.".into())
            }
        });
        match asked {
            PinAsked::Done => self.sign(data, flags, cancelled),
            PinAsked::Declined | PinAsked::Cancelled => {
                Err(DeviceError::Refused("the PIN was not given".into()))
            }
            PinAsked::TimedOut => Err(DeviceError::TimedOut("the PIN was not typed".into())),
            PinAsked::Failed(reason) => Err(DeviceError::Failed(reason)),
        }
    }
}

/// Serves the key of `ScriptedDevice::holding("id_ed25519_plain")` as `work`.
fn device_harness(policy: KeyPolicy) -> (Harness, ScriptedDevice, Vec<u8>) {
    let harness = Harness::new();
    let (device, public) = ScriptedDevice::holding("id_ed25519_plain");
    let blob = public.blob.clone();
    harness.agent.replace_keys(vec![KeyEntry {
        name: "work".to_owned(),
        public,
        policy,
        kind: proto::KeySource::File,
        source: KeyBacking::Device(Box::new(device.clone())),
        certificate: None,
    }]);
    (harness, device, blob)
}

#[test]
fn a_device_key_signs_after_a_click_and_is_never_unlocked_or_retained() {
    let (harness, device, blob) = device_harness(policy(Gate::Confirm, Retention::Session));
    let data = sshsig_data("git");

    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);

    let requests = harness.approver.requests();
    assert_eq!(requests.len(), 1, "(dialogs): expected one click");
    assert_eq!(requests[0].ask, proto::Ask::Confirm);
    assert_eq!(requests[0].retention, None, "(retention): a device key keeps nothing");
    assert_eq!(device.requests(), [data.as_slice()], "(device): expected the request's data");
    let status = &harness.agent.statuses()[0];
    assert_eq!(status.state, KeyState::OnDevice);
    assert_eq!(status.protection, Protection::Device);
    let event = harness.audit.last();
    assert_eq!(
        (event.outcome, event.approval.as_deref()),
        (AuditOutcome::Allowed, Some("confirm"))
    );

    // Nothing was retained: the next signature asks again.
    harness.approver.answer(Answer::approve());
    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);
    assert_eq!(harness.approver.requests().len(), 2, "(dialogs): expected a second click");
}

#[test]
fn a_device_key_without_a_gate_signs_with_no_dialog_even_headless() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    harness.approver.set_available(Prompter::Unavailable);
    let data = sshsig_data("git");

    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);

    assert_eq!(harness.approver.requests(), [], "(dialogs): expected none");
    assert_eq!(device.requests().len(), 1);
    assert_eq!(harness.audit.last().approval.as_deref(), Some("none"));
}

#[test]
fn a_refused_or_missing_device_fails_the_request_with_its_reason_and_the_agent_goes_on() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    let data = sshsig_data("git");
    for (error, outcome, reason) in [
        (DeviceError::Missing("unplugged".into()), AuditOutcome::Failed, "device-missing"),
        (DeviceError::Refused("no".into()), AuditOutcome::Failed, "device-refused"),
        (DeviceError::TimedOut("late".into()), AuditOutcome::Failed, "device-timeout"),
        (DeviceError::KeyChanged("swapped".into()), AuditOutcome::Failed, "key-changed"),
        (DeviceError::KeyUnavailable("deleted".into()), AuditOutcome::Failed, "key-unavailable"),
        (DeviceError::NotSshData("web".into()), AuditOutcome::Refused, "not-ssh-data"),
        (DeviceError::Failed("broken".into()), AuditOutcome::Failed, "device-failed"),
    ] {
        let detail = error.to_string();
        device.fail_next(error);
        assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));
        let event = harness.audit.last();
        assert_eq!(
            (event.outcome, event.reason.as_deref(), event.detail.as_deref()),
            (outcome, Some(reason), Some(detail.as_str())),
            "(audit of a device failure): expected {outcome:?} {reason} with the device's message"
        );
        // A refusal holds the same request back for a while.
        harness.clock.advance(chaveiro_core::refusal_pause::REFUSAL_PAUSE);
    }
    // The next request finds the device again, and its record has no detail.
    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);
    assert_eq!(harness.audit.last().detail, None);
}

/// Regression: closing the prompt Windows shows for a security key started no pause, so a
/// program could open one after another.
#[test]
fn a_prompt_refused_at_the_device_holds_back_the_same_process() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    let data = sshsig_data("git");
    device.fail_next(DeviceError::Refused("the prompt was closed".into()));
    for _ in 0..3 {
        assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));
    }
    let received = device.requests().len();
    assert_eq!(received, 1, "(device requests): expected only the refused one");
    let events = harness.audit.events();
    let reasons: Vec<&str> = events.iter().filter_map(|event| event.reason.as_deref()).collect();
    assert_eq!(reasons, ["device-refused", RECENTLY_DENIED]);

    // Another process gets its prompt.
    let mut other = harness.agent.connect(Transport::Local, requester(200, "ssh-keygen", false));
    assert_signed(&call(&mut other, sign_request(&blob, &data, 0)), &blob, &data);
}

#[test]
fn a_signature_the_device_gives_after_the_client_left_is_discarded_and_recorded_as_cancelled() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    let data = sshsig_data("git");
    device.client_leaves_during_next();

    let reply = call_with(&mut harness.local(), &mut sign_request(&blob, &data, 0), &|| {
        device.client_gone()
    });

    assert_failure(&reply);
    assert_eq!(device.requests().len(), 1, "(device): expected the request to reach it");
    let event = harness.audit.last();
    assert_eq!(
        (event.outcome, event.reason.as_deref()),
        (AuditOutcome::Denied, Some("cancelled")),
        "(late touch): expected the withdrawn request recorded as cancelled, not allowed"
    );
}

#[test]
fn a_device_key_the_user_refuses_never_reaches_the_device() {
    let (harness, device, blob) = device_harness(policy(Gate::Confirm, Retention::Never));
    let data = sshsig_data("git");
    harness.approver.answer(Answer::deny());

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));

    assert_eq!(device.requests(), Vec::<Vec<u8>>::new(), "(device): expected no request");
    assert_eq!(harness.audit.last().reason.as_deref(), Some("user-denied"));
}

#[test]
fn a_device_key_is_held_to_its_origin_rules_before_the_device_is_asked() {
    // A local-only key, with no gate: only the origin rules stand between the request
    // and the device.
    let mut local_only = policy(Gate::None, Retention::Never);
    local_only.origins = vec![OriginRule::Local];
    let (harness, device, blob) = device_harness(local_only);

    // Through a forwarded agent.
    let mut forwarded = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
    let bind =
        extension_request("session-bind@openssh.com", &bind_contents("host_ed25519", b"hop", true));
    assert_eq!(call(&mut forwarded, bind), [SUCCESS]);
    assert_failure(&call(&mut forwarded, sign_request(&blob, &sshsig_data("git"), 0)));
    let event = harness.audit.last();
    assert_eq!(
        (
            event.reason.as_deref(),
            event.origin.as_deref().map(|origin| origin.starts_with("forwarded:"))
        ),
        (Some("origin-not-allowed"), Some(true)),
        "(forwarded request to a local-only device key)"
    );

    // A login from an ssh that sends no session bind: its origin is unknown.
    let mut unbound = harness.agent.connect(Transport::Local, requester(8, "ssh", true));
    let data = login_data(b"session-1", "deploy", &blob, None);
    assert_failure(&call(&mut unbound, sign_request(&blob, &data, 0)));
    let event = harness.audit.last();
    assert_eq!(
        (event.reason.as_deref(), event.origin.as_deref()),
        (Some("origin-not-allowed"), Some("unknown")),
        "(unbound login to a local-only device key)"
    );

    assert_eq!(device.requests(), Vec::<Vec<u8>>::new(), "(device): expected no request");
    assert_eq!(harness.approver.requests(), [], "(dialogs): expected none");
}

#[test]
fn a_device_key_has_no_secret_to_check_or_unlock() {
    let (harness, _device, _blob) = device_harness(policy(Gate::Confirm, Retention::Session));
    let fingerprint = harness.agent.statuses()[0].public.fingerprint.clone();

    let checked = harness.agent.check_key_secret(&fingerprint, PASSPHRASE);
    assert!(
        matches!(&checked, Err(UnlockError::Unavailable(reason)) if reason.contains("a key its device keeps")),
        "(secret check of a device key): expected Unavailable | received: {checked:?}"
    );
    let unlocked =
        harness.agent.unlock_key("work", None, &requester(7, "chaveiro", false), None, &|| false);
    assert!(
        matches!(unlocked, Err(KeyUnlockRefusal::OnDevice)),
        "(unlock of a device key): expected OnDevice | received: {unlocked:?}"
    );
    assert_eq!(harness.audit.last().reason.as_deref(), Some("on-device"));
    assert_eq!(harness.approver.requests(), [], "(dialogs): expected none");
}

#[test]
fn a_security_key_signs_a_login_through_the_agent_that_sshd_would_accept() {
    use crate::security_key::tests::{ScriptedAuthenticator, SecurityKeyFixture, verify_as_sshd};
    use crate::security_key::{Authenticator, FLAG_USER_PRESENCE_REQUIRED, SecurityKeySource};

    for (label, device) in [
        ("ed25519-sk", ScriptedAuthenticator::ed25519()),
        ("ecdsa-sk", ScriptedAuthenticator::ecdsa_p256()),
    ] {
        let harness = Harness::new();
        let fixture =
            SecurityKeyFixture::write(label, &device.key_file_text(FLAG_USER_PRESENCE_REQUIRED));
        let device: Arc<dyn Authenticator> = Arc::new(device);
        let (source, public) = SecurityKeySource::open(&fixture.path, device).unwrap();
        let blob = public.blob.clone();
        harness.agent.replace_keys(vec![KeyEntry {
            name: "fido".to_owned(),
            public,
            policy: policy(Gate::Confirm, Retention::Never),
            kind: proto::KeySource::File,
            source: KeyBacking::Device(Box::new(source)),
            certificate: None,
        }]);
        let mut connection = harness.agent.connect(Transport::Local, requester(7, "ssh", true));
        let bind = extension_request(
            "session-bind@openssh.com",
            &bind_contents("host_ed25519", b"session-1", false),
        );
        assert_eq!(call(&mut connection, bind), [SUCCESS]);
        let data = login_data(b"session-1", "deploy", &blob, Some(&host_blob("host_ed25519")));

        harness.approver.answer(Answer::approve());
        let reply = call(&mut connection, sign_request(&blob, &data, 0));

        assert_eq!(
            reply[0], SIGN_RESPONSE,
            "({label}): expected a signature | received: {reply:?}"
        );
        let signature = Reader::new(&reply[1..]).string("signature").unwrap().to_vec();
        verify_as_sshd(&blob, &data, &signature, true)
            .unwrap_or_else(|error| panic!("({label} login signature): {error}"));
        let event = harness.audit.last();
        assert_eq!(
            (event.outcome, event.purpose.as_deref()),
            (AuditOutcome::Allowed, Some("login deploy")),
            "({label})"
        );
    }
}

// A device key that wants its PIN.

/// Turns `device` into one that wants `pin` before it signs, as a verify-required security
/// key does: it asks the dialog it is given and signs only for the PIN it holds.
fn wanting_pin(device: &ScriptedDevice, pin: &'static str) {
    *device.pin.lock().unwrap() = Some(pin);
}

#[test]
fn a_device_key_that_wants_a_pin_asks_in_the_dialog_again_after_a_wrong_one_and_signs() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    wanting_pin(&device, "482913");
    let data = sshsig_data("git");
    harness.approver.script(Dialog::Answers(vec![
        Answer::secret("111111"),
        Answer::approve(),
        Answer::secret("482913"),
    ]));

    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);

    let requests = harness.approver.requests();
    assert_eq!(requests.len(), 1, "(dialogs): expected one dialog for all the tries");
    assert_eq!(requests[0].ask, proto::Ask::Pin);
    assert!(
        matches!(&requests[0].subject, proto::Subject::SshKey { name, .. } if name == "work"),
        "(subject): expected the key the PIN is for | received: {:?}",
        requests[0].subject
    );
    assert_eq!(requests[0].retention, None, "(retention): a PIN is never kept");
    assert_eq!(
        harness.approver.verdicts(),
        [
            proto::Verdict::Rejected { message: "Wrong PIN. Tries left: 7.".into(), reason: None },
            proto::Verdict::Rejected {
                message: "Type the PIN.".into(),
                reason: Some(proto::Rejection::TypePin)
            },
            proto::Verdict::Accepted,
        ],
        "(verdicts): expected a wrong PIN and an empty one sent back to the field"
    );
    let events = harness.audit.events();
    assert_eq!(harness.audit.last().outcome, AuditOutcome::Allowed);
    for pin in ["482913", "111111"] {
        assert!(
            !format!("{events:?}{requests:?}").contains(pin),
            "(PIN {pin}): expected no trace in the audit or the dialog request"
        );
    }
}

/// Regression: only the approval dialog started the pause, so a program could open one PIN
/// dialog after another.
#[test]
fn a_denied_pin_dialog_holds_back_the_same_process_as_a_denied_approval_does() {
    let data = sshsig_data("git");
    for gate in [Gate::None, Gate::Confirm] {
        let (harness, device, blob) = device_harness(policy(gate, Retention::Never));
        wanting_pin(&device, "482913");
        if gate == Gate::Confirm {
            harness.approver.answer(Answer::approve());
        }
        harness.approver.answer(Answer::deny());
        assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));
        let denied = harness.audit.last();
        assert_eq!(
            (denied.outcome, denied.reason.as_deref()),
            (AuditOutcome::Denied, Some(USER_DENIED)),
            "({gate:?}): expected the record of a denied approval"
        );
        let (dialogs, records) = (harness.approver.requests().len(), harness.audit.events().len());

        for _ in 0..3 {
            assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));
        }
        let received = harness.approver.requests().len();
        assert_eq!(received, dialogs, "({gate:?}, retries): expected no dialog more");
        assert_eq!(harness.audit.events().len(), records + 1, "({gate:?}): expected one record");
        assert_eq!(harness.audit.last().reason.as_deref(), Some(RECENTLY_DENIED), "({gate:?})");

        harness.clock.advance(chaveiro_core::refusal_pause::REFUSAL_PAUSE);
        if gate == Gate::Confirm {
            harness.approver.answer(Answer::approve());
        }
        harness.approver.answer(Answer::secret("482913"));
        let reply = call(&mut harness.local(), sign_request(&blob, &data, 0));
        assert_signed(&reply, &blob, &data);
    }
}

/// Two requests of one process: the second waits for the dialog turn when the first is denied.
#[test]
fn a_pin_question_that_waited_behind_a_denied_one_opens_no_dialog() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    wanting_pin(&device, "482913");
    let data = sshsig_data("git");
    let second = Arc::new(Mutex::new(None));
    let (agent, asked, request) =
        (Arc::clone(&harness.agent), Arc::clone(&second), sign_request(&blob, &data, 0));
    let started = device.clone();
    harness.approver.while_next_dialog_is_open(move || {
        let waiting = Arc::clone(&agent);
        *asked.lock().unwrap() = Some(std::thread::spawn(move || {
            let mut connection =
                waiting.connect(Transport::Local, requester(100, "ssh-keygen", false));
            call(&mut connection, request)
        }));
        // The pause is not in force yet: the second request gets as far as its PIN question.
        let deadline = Instant::now() + Duration::from_secs(30);
        while started.pin_questions.load(Ordering::SeqCst) < 2 {
            assert!(Instant::now() < deadline, "(second request): expected its PIN question");
            std::thread::yield_now();
        }
    });
    harness.approver.answer(Answer::deny());

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));
    let second = second.lock().unwrap().take().expect("expected a second request");
    assert_failure(&second.join().unwrap());

    let received = harness.approver.requests().len();
    assert_eq!(received, 1, "(dialogs): expected only the denied one | received: {received}");
    // The two records can come in either order: the turn is free before the first is written.
    let events = harness.audit.events();
    let mut reasons: Vec<&str> =
        events.iter().filter_map(|event| event.reason.as_deref()).collect();
    reasons.sort_unstable();
    assert_eq!(reasons, [RECENTLY_DENIED, USER_DENIED]);
}

#[test]
fn a_device_key_with_a_gate_and_a_pin_is_clicked_first_and_the_pin_asked_after() {
    let (harness, device, blob) = device_harness(policy(Gate::Confirm, Retention::Never));
    wanting_pin(&device, "482913");
    let data = sshsig_data("git");
    harness.approver.answer(Answer::approve());
    harness.approver.answer(Answer::secret("482913"));

    assert_signed(&call(&mut harness.local(), sign_request(&blob, &data, 0)), &blob, &data);

    let asks: Vec<_> = harness.approver.requests().iter().map(|request| request.ask).collect();
    assert_eq!(asks, [proto::Ask::Confirm, proto::Ask::Pin]);
    assert_eq!(harness.audit.last().approval.as_deref(), Some("confirm"));
}

#[test]
fn a_device_key_that_wants_a_pin_is_refused_with_the_reason_when_no_dialog_can_open() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    wanting_pin(&device, "482913");
    harness.approver.set_available(Prompter::Unavailable);

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)));

    assert_eq!(harness.approver.requests(), [], "(dialogs): expected none");
    let event = harness.audit.last();
    assert_eq!(event.reason.as_deref(), Some("device-failed"));
    assert!(
        event.detail.as_deref().is_some_and(|detail| detail.contains("no dialog")),
        "(detail): expected the reason | received: {:?}",
        event.detail
    );
}

/// What a reload may leave of the key `work` of `device`, and the reason a signature that
/// was under way is refused with: `None` when it still signs.
fn reloads_of(device: &ScriptedDevice) -> [(&'static str, Vec<KeyEntry>, Option<&'static str>); 3] {
    let public = ScriptedDevice::holding("id_ed25519_plain").1;
    let allowed = policy(Gate::None, Retention::Never);
    let entry = |policy| KeyEntry {
        name: "work".to_owned(),
        public: public.clone(),
        policy,
        kind: proto::KeySource::File,
        source: KeyBacking::Device(Box::new(device.clone())),
        certificate: None,
    };
    let wsl_only = KeyPolicy { origins: vec![OriginRule::Wsl], ..allowed.clone() };
    [
        ("the same key", vec![entry(allowed)], None),
        ("another origin", vec![entry(wsl_only)], Some("origin-not-allowed")),
        ("removed", Vec::new(), Some("unknown-key")),
    ]
}

#[track_caller]
fn expect_signed_unless(
    case: &str,
    harness: &Harness,
    reply: &[u8],
    blob: &[u8],
    refused: Option<&str>,
) {
    let signed = reply.first() != Some(&FAILURE);
    assert_eq!(signed, refused.is_none(), "({case}): expected a signature: {}", refused.is_none());
    if signed {
        assert_signed(reply, blob, &sshsig_data("git"));
    }
    let outcome = if refused.is_some() { AuditOutcome::Refused } else { AuditOutcome::Allowed };
    let event = harness.audit.last();
    assert_eq!((event.outcome, event.reason.as_deref()), (outcome, refused), "({case}): audit");
}

/// Regression: a reload while the device waited for a touch or the PIN was typed did not
/// count, and the signature of a key that was gone or lost the origin left the agent.
#[test]
fn a_reload_while_the_device_waits_or_its_pin_is_typed_decides_the_signature() {
    for during_pin in [false, true] {
        for index in 0..3 {
            let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
            let (case, entries, refused) = reloads_of(&device).into_iter().nth(index).unwrap();
            let agent = Arc::clone(&harness.agent);
            let reload = move || agent.replace_keys(entries);
            if during_pin {
                wanting_pin(&device, "482913");
                harness.approver.answer(Answer::secret("482913"));
                harness.approver.while_next_dialog_is_open(reload);
            } else {
                *device.during_next_touch.lock().unwrap() = Some(WhileOpen(Box::new(reload)));
            }
            let request = sign_request(&blob, &sshsig_data("git"), 0);
            let reply = call(&mut harness.local(), request);
            let case = format!("{case}, while the PIN is typed: {during_pin}");
            expect_signed_unless(&case, &harness, &reply, &blob, refused);
        }
    }
}

/// Regression: a PIN dialog in line behind another opened for a key a reload had taken away.
#[test]
fn a_reload_while_a_pin_question_waits_in_line_opens_no_dialog_for_a_lost_key() {
    for index in 0..3 {
        let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
        wanting_pin(&device, "482913");
        let (case, entries, refused) = reloads_of(&device).into_iter().nth(index).unwrap();
        harness.approver.answer(Answer::secret("482913"));
        let reply = std::thread::scope(|scope| {
            let dialog_in_front = harness.agent.prompt_turn.lock().unwrap();
            let waiting = scope
                .spawn(|| call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)));
            let started = Instant::now();
            while device.pin_questions.load(Ordering::SeqCst) == 0 {
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "({case}): expected a PIN question | received: none in 30s"
                );
                std::thread::yield_now();
            }
            harness.agent.replace_keys(entries);
            drop(dialog_in_front);
            waiting.join().unwrap()
        });
        expect_signed_unless(case, &harness, &reply, &blob, refused);
        let dialogs = harness.approver.requests().len();
        assert_eq!(dialogs, usize::from(refused.is_none()), "({case}): PIN dialogs");
    }
}

#[test]
fn declining_the_pin_dialog_refuses_the_signature_and_the_client_leaving_withdraws_it() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    wanting_pin(&device, "482913");
    let data = sshsig_data("git");

    harness.approver.answer(Answer::deny());
    assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));
    assert_eq!(device.requests(), Vec::<Vec<u8>>::new(), "(device): expected no signature");
    assert_eq!(harness.audit.last().outcome, AuditOutcome::Denied);

    harness.clock.advance(chaveiro_core::refusal_pause::REFUSAL_PAUSE);
    harness.approver.script(Dialog::TimedOut);
    assert_failure(&call(&mut harness.local(), sign_request(&blob, &data, 0)));
    assert_eq!(harness.audit.last().reason.as_deref(), Some("device-timeout"));

    // A client that is gone before the dialog opens gets no dialog.
    let before = harness.approver.requests().len();
    let reply = call_with(&mut harness.local(), &mut sign_request(&blob, &data, 0), &|| true);
    assert_failure(&reply);
    assert_eq!(
        harness.approver.requests().len(),
        before,
        "(dialogs): expected none for a gone client"
    );
}

#[test]
fn a_pin_answer_to_another_request_ends_the_question_as_a_failure() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    wanting_pin(&device, "482913");
    harness.approver.answer(Answer { wrong_id: true, ..Answer::secret("482913") });

    assert_failure(&call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)));

    assert_eq!(device.requests(), Vec::<Vec<u8>>::new());
    assert_eq!(harness.audit.last().reason.as_deref(), Some("device-failed"));
}

#[test]
fn the_pin_dialog_carries_the_tries_the_key_has_left() {
    let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
    wanting_pin(&device, "482913");
    harness.approver.answer(Answer::secret("482913"));

    assert_signed(
        &call(&mut harness.local(), sign_request(&blob, &sshsig_data("git"), 0)),
        &blob,
        &sshsig_data("git"),
    );

    let requests = harness.approver.requests();
    assert_eq!(
        (requests[0].pin_tries_left, requests[0].pin_device_may_lack_key),
        (Some(8), true),
        "(request): expected the tries the device reported and the doubt about it, in the PIN request"
    );
}

/// A `ssh-keygen` started by a `git` of its own under the shell `shell`.
fn committing(keygen: u32, shell: u32) -> Requester {
    let identity = |pid: u32| ProcessIdentity { pid, start_time: Some(u64::from(pid)) };
    let ancestor = |pid: u32, name: &str| Ancestor {
        identity: identity(pid),
        process_group: Some(pid),
        session: TerminalSession::NotOnThisSystem,
        name: name.to_owned(),
    };
    let mut requester = requester(keygen, "ssh-keygen", false);
    requester.lineage = Some(Lineage {
        system: ProcessSystem::Host,
        process: identity(keygen),
        process_group: Some(keygen),
        session: TerminalSession::NotOnThisSystem,
        ancestors: vec![ancestor(keygen - 1, "git"), ancestor(shell, "bash")],
    });
    requester
}

fn session_harness() -> Harness {
    let key_policy = KeyPolicy {
        sign_session: Duration::from_secs(3600),
        ..policy(Gate::Confirm, Retention::Session)
    };
    Harness::with_key("id_ed25519", key_policy)
}

fn sign_from(harness: &Harness, requester: Requester, data: &[u8]) -> Vec<u8> {
    let mut connection = harness.agent.connect(Transport::Local, requester);
    call(&mut connection, sign_request(&ed25519(), data, 0))
}

#[test]
fn a_signing_session_covers_later_commits_of_the_shell_and_nothing_else() {
    let harness = session_harness();
    let commit = sshsig_data("git");
    harness.approver.answer(Answer { session: true, ..Answer::secret(PASSPHRASE) });
    assert_signed(&sign_from(&harness, committing(201, 50), &commit), &ed25519(), &commit);
    let offer = harness.approver.requests()[0].sign_session.clone();
    assert_eq!(offer, Some(proto::SignSessionOffer { seconds: 3600, program: "bash".into() }));

    // The next commit, past any burst: another git, the same shell.
    harness.clock.advance(Duration::from_secs(1800));
    assert_signed(&sign_from(&harness, committing(301, 50), &commit), &ed25519(), &commit);
    assert_eq!(harness.approver.requests().len(), 1);
    assert_eq!(harness.audit.last().approval.as_deref(), Some("sign-session"));
    let listed = harness.agent.sign_sessions();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].scope.key.as_str(), listed[0].remaining.as_secs()), ("work", 1800));

    let fingerprint = harness.agent.statuses()[0].public.blob.clone();
    let login = login_data_with(b"session-1", "deploy", "ssh-ed25519", &fingerprint);
    let asked = [
        ("another shell", committing(401, 60), commit.clone()),
        ("another namespace", committing(501, 50), sshsig_data("file")),
    ];
    for (case, requester, data) in asked {
        let before = harness.approver.requests().len();
        harness.approver.answer(Answer::deny());
        assert_failure(&sign_from(&harness, requester, &data));
        assert_eq!(harness.approver.requests().len(), before + 1, "({case}): expected a dialog");
    }

    // A login over a session bound from the same shell, which the agent knows is one.
    let mut connection = harness.agent.connect(Transport::Local, committing(701, 50));
    let bind = extension_request(
        "session-bind@openssh.com",
        &bind_contents("host_ed25519", b"session-1", false),
    );
    assert_eq!(call(&mut connection, bind), [SUCCESS]);
    let before = harness.approver.requests().len();
    harness.clock.advance(Duration::from_secs(600));
    harness.approver.answer(Answer::deny());
    assert_failure(&call(&mut connection, sign_request(&ed25519(), &login, 0)));
    assert_eq!(harness.approver.requests().len(), before + 1, "(a login): expected a dialog");
    let request = &harness.approver.requests()[before];
    assert!(matches!(request.action, proto::Action::SshLogin { .. }), "{:?}", request.action);
    assert_eq!(request.sign_session, None, "(a login): expected no session offered");
}

#[test]
fn a_signing_session_ends_on_lock_policy_change_and_time() {
    let commit = sshsig_data("git");
    type End = (&'static str, fn(&mut Harness));
    let ends: [End; 3] = [
        ("ssh lock", |harness| {
            harness.agent.lock(None);
        }),
        ("policy change", |harness| {
            let changed = KeyPolicy {
                sign_session: Duration::from_secs(7200),
                ..policy(Gate::Confirm, Retention::Session)
            };
            let entry = harness.entry("work", "id_ed25519", changed);
            harness.agent.replace_keys(vec![entry]);
        }),
        ("time", |harness| harness.clock.advance(Duration::from_secs(3600))),
    ];
    for (case, end) in ends {
        let mut harness = session_harness();
        harness.approver.answer(Answer { session: true, ..Answer::secret(PASSPHRASE) });
        assert_signed(&sign_from(&harness, committing(201, 50), &commit), &ed25519(), &commit);
        end(&mut harness);
        assert!(harness.agent.sign_sessions().is_empty(), "({case}): expected no session");
        harness.approver.answer(Answer::deny());
        assert_failure(&sign_from(&harness, committing(301, 50), &commit));
        assert_eq!(harness.approver.requests().len(), 2, "({case}): expected a dialog");
    }
}

#[test]
fn a_prompter_that_reads_no_sessions_is_offered_none_and_grants_none() {
    let harness = session_harness();
    harness.approver.0.lock().unwrap().reads_no_sessions = true;
    let commit = sshsig_data("git");
    harness.approver.answer(Answer { session: true, ..Answer::secret(PASSPHRASE) });
    assert_signed(&sign_from(&harness, committing(201, 50), &commit), &ed25519(), &commit);
    assert_eq!(harness.approver.requests()[0].sign_session, None);
    assert!(harness.agent.sign_sessions().is_empty());
}
