// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Cursor;

use super::*;
use crate::SecretText;
use crate::items::VaultFieldValue;
use crate::response::{ErrorCode, VaultChange};
use crate::terminal::{TerminalAction, TerminalCodeSource, TerminalSecret, TerminalSubject};
use crate::test_support::{
    assert_all_zero, key_ask, line_of, refusal, request_line, write_request,
};
use crate::wire::{IncomingRequest, read_request, write_event, write_response};

#[test]
fn a_watch_reads_events_until_the_daemon_hangs_up() {
    let mut daemon_side = Vec::new();
    write_response(&mut daemon_side, &Response::Watching { window: false }).unwrap();
    let locked = Event::Vault { change: VaultChange::Locked, vault: None };
    write_event(&mut daemon_side, &locked).unwrap();
    write_event(&mut daemon_side, &Event::SshKeys).unwrap();
    let mut watch = Client::new(ScriptedDaemon::sending(daemon_side)).watch().unwrap();
    assert!(!watch.is_window());
    assert_eq!(watch.next_event().unwrap(), Some(locked));
    assert_eq!(watch.next_event().unwrap(), Some(Event::SshKeys));
    assert_eq!(watch.next_event().unwrap(), None, "(end of the connection)");
    assert_eq!(watch.stream.into_inner().received, request_line(&Request::Watch).into_bytes());
}

#[test]
fn a_watch_refused_by_an_older_daemon_is_its_error() {
    let mut daemon_side = Vec::new();
    let unknown = ControlError::new(ErrorCode::UnknownRequest, "no watch here");
    write_response(&mut daemon_side, &Response::Error(unknown.clone())).unwrap();
    let refused = Client::new(ScriptedDaemon::sending(daemon_side)).watch().map(|_| ());
    assert!(
        matches!(&refused, Err(CallError::Refused(error)) if *error == unknown),
        "received: {refused:?}"
    );

    let mut daemon_side = Vec::new();
    write_response(&mut daemon_side, &Response::Stopping).unwrap();
    let Err(CallError::Io(odd)) = Client::new(ScriptedDaemon::sending(daemon_side)).watch() else {
        panic!("(watch answered stopping): expected an io error");
    };
    assert!(odd.to_string().contains("expected the answer \"watching\""), "received: {odd}");
}

/// A stream that answers every request with prepared bytes.
struct ScriptedDaemon {
    answers: Cursor<Vec<u8>>,
    received: Vec<u8>,
}

impl ScriptedDaemon {
    fn answering(responses: &[Response]) -> Self {
        let mut answers = Vec::new();
        for response in responses {
            write_response(&mut answers, response).unwrap();
        }
        Self::sending(answers)
    }

    /// Sends `lines` as they are, whatever is asked.
    fn sending(lines: Vec<u8>) -> Self {
        Self { answers: Cursor::new(lines), received: Vec::new() }
    }
}

impl Read for ScriptedDaemon {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.answers.read(buffer)
    }
}

impl ScriptedDaemon {
    /// Input is pending while prepared bytes are left to send.
    fn input_pending(&self) -> bool {
        self.answers.position() < self.answers.get_ref().len() as u64
    }
}

impl Write for ScriptedDaemon {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.received.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A daemon that answers each request `delay` after it was sent, and whose reads fail
/// once `interrupted` is set, as a stream's do after its interrupter ran.
struct SlowDaemon {
    answers: Cursor<Vec<u8>>,
    delay: Duration,
    sent_at: Option<std::time::Instant>,
    interrupted: Arc<std::sync::atomic::AtomicBool>,
}

impl SlowDaemon {
    fn answering(response: &Response, delay: Duration) -> Self {
        let mut answers = Vec::new();
        write_response(&mut answers, response).unwrap();
        Self { answers: Cursor::new(answers), delay, sent_at: None, interrupted: Arc::default() }
    }

    /// A deadline that interrupts this daemon's stream, every bounded wait capped at
    /// `cap`.
    fn deadline_capped_at(&self, cap: Duration) -> AnswerDeadline {
        let interrupted = Arc::clone(&self.interrupted);
        AnswerDeadline {
            cap: Some(cap),
            ..AnswerDeadline::new(r"\\.\pipe\slow-control", move || {
                interrupted.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        }
    }
}

impl Read for SlowDaemon {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.interrupted.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "interrupted"));
            }
            if self.sent_at.is_some_and(|sent_at| sent_at.elapsed() >= self.delay) {
                return self.answers.read(buffer);
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Write for SlowDaemon {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.sent_at.get_or_insert_with(std::time::Instant::now);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_late_answer_is_given_up_on_within_the_wait_and_names_the_daemon() {
    let daemon = SlowDaemon::answering(&Response::Stopping, Duration::from_secs(30));
    let deadline = daemon.deadline_capped_at(Duration::from_millis(100));
    let mut client = Client::with_answer_deadline(daemon, deadline);

    let started = std::time::Instant::now();
    let late = client.call(&Request::Status);
    let waited = started.elapsed();

    assert!(
        waited >= Duration::from_millis(100) && waited < Duration::from_secs(5),
        "(late answer): expected to give up after 0.1s | received: after {waited:?}"
    );
    let Err(error) = late else { panic!("(late answer): expected NoAnswer | received: {late:?}") };
    assert_eq!(
        error.to_string(),
        r"(agent at \\.\pipe\slow-control): expected an answer within 0.1s | received: none; if it hangs, `chaveiro stop --force` ends it"
    );
}

#[test]
fn an_answer_in_time_comes_back_and_leaves_the_stream_usable() {
    let daemon = SlowDaemon::answering(&Response::Stopping, Duration::from_millis(20));
    let deadline = daemon.deadline_capped_at(Duration::from_secs(5));
    let mut client = Client::with_answer_deadline(daemon, deadline);

    assert_eq!(client.call(&Request::Stop).unwrap(), Response::Stopping);
    // The clock of that call is stopped: it never interrupts the stream later.
    thread::sleep(Duration::from_millis(50));
    let daemon = client.into_inner();
    assert!(
        !daemon.interrupted.load(std::sync::atomic::Ordering::SeqCst),
        "(stream after an answer in time): expected it never interrupted"
    );
}

#[test]
fn a_request_that_waits_on_a_person_is_never_cut_short() {
    let unlocked =
        Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: None };
    let daemon = SlowDaemon::answering(&unlocked, Duration::from_millis(300));
    let deadline = daemon.deadline_capped_at(Duration::from_millis(50));
    let mut client = Client::with_answer_deadline(daemon, deadline);

    let unlock = Request::SshUnlock { key: "work".into(), keep_for: None };
    assert_eq!(client.call(&unlock).unwrap(), unlocked, "(answer after 0.3s, cap 0.05s)");
}

#[test]
fn a_client_without_a_deadline_waits_as_long_as_it_takes() {
    let daemon = SlowDaemon::answering(&Response::Stopping, Duration::from_millis(150));
    let mut client = Client::new(daemon);
    assert_eq!(client.call(&Request::Status).unwrap(), Response::Stopping);
}

/// No sleeps: a loaded machine runs the clock's thread when it can, so the test waits
/// for what that thread does.
#[test]
fn a_clock_stopped_in_time_never_interrupts_and_one_run_out_says_so() {
    // Far longer than the thread needs; reached only when it never comes.
    let patience = Duration::from_secs(60);
    let interrupt_and_interrupted = || {
        let (sent, interrupted) = mpsc::channel();
        let interrupt: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = sent.send(());
        });
        (interrupt, interrupted)
    };

    // A wait that cannot pass, so the clock is stopped in time whatever the load. The
    // thread then ends, and dropping the interrupt unused closes the channel.
    let (interrupt, interrupted) = interrupt_and_interrupted();
    let stopped = AnswerClock::start(Duration::from_secs(3600), interrupt).unwrap();
    assert!(!stopped.stop(), "(clock stopped at once): expected it not run out");
    assert_eq!(interrupted.recv_timeout(patience), Err(RecvTimeoutError::Disconnected));

    let (interrupt, interrupted) = interrupt_and_interrupted();
    let late = AnswerClock::start(Duration::from_millis(1), interrupt).unwrap();
    assert_eq!(interrupted.recv_timeout(patience), Ok(()), "(1 ms clock): an interrupt");
    assert!(late.stop(), "(clock stopped after its wait): expected it run out");
    assert_eq!(interrupted.recv_timeout(patience), Err(RecvTimeoutError::Disconnected));
}

#[test]
fn client_read_buffer_holds_no_revealed_secret_after_the_call() {
    let field = VaultFieldValue {
        item: "Mail".into(),
        item_id: "0f3c".into(),
        field: "password".into(),
        value: SecretText::new("hunter2".into()),
        seconds_remaining: None,
    };
    let mut client = Client::new(ScriptedDaemon::answering(&[Response::VaultField(field)]));
    let request =
        Request::VaultGet { item: "Mail".into(), field: "password".into(), prompt: false };
    let Response::VaultField(released) = client.call(&request).unwrap() else {
        panic!("(vault-get): expected a vault-field answer");
    };
    assert_eq!(released.value.expose(), "hunter2");
    assert_all_zero(client.stream.whole_buffer(), "client read buffer after vault-get");
}

#[test]
fn client_sends_the_request_and_returns_the_answer() {
    let daemon =
        ScriptedDaemon::answering(&[Response::SshLocked { locked: 1 }, Response::Stopping]);
    let mut client = Client::new(daemon);
    let first = client.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
    assert_eq!(first, Response::SshLocked { locked: 1 });
    assert_eq!(client.call(&Request::Stop).unwrap(), Response::Stopping);
    let sent = String::from_utf8(client.into_inner().received).unwrap();
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n{\"version\":1,\"request\":\"stop\"}\n"
    );
}

#[test]
fn client_turns_an_error_answer_and_a_closed_connection_into_errors() {
    let refused =
        ControlError::new(ErrorCode::UnknownKey, "(key): expected a served key | received: \"x\"");
    let mut client = Client::new(ScriptedDaemon::answering(&[Response::Error(refused.clone())]));
    match client.call(&Request::SshLock { key: Some("x".into()) }) {
        Err(CallError::Refused(error)) => assert_eq!(error, refused),
        other => panic!("expected Refused | received: {other:?}"),
    }
    match client.call(&Request::Status) {
        Err(error @ CallError::Closed) => {
            assert!(error.to_string().contains("the daemon closed the connection"));
        }
        other => panic!("expected Closed | received: {other:?}"),
    }
}

#[test]
fn client_reports_an_answer_it_cannot_read() {
    let daemon = ScriptedDaemon {
        answers: Cursor::new(b"{\"response\":\"hologram\"}\n".to_vec()),
        received: Vec::new(),
    };
    match Client::new(daemon).call(&Request::Status) {
        Err(CallError::Io(error)) => {
            assert!(error.to_string().starts_with("(control response): expected"), "{error}");
        }
        other => panic!("expected Io | received: {other:?}"),
    }
}

#[test]
fn a_request_offering_the_terminal_says_so_beside_the_version() {
    let mut client = Client::new(ScriptedDaemon::answering(&[Response::Stopping]));
    client
        .call_answering(&Request::VaultUnlock, &ScriptedDaemon::input_pending, &mut |_, _| {
            TerminalAnswer::Refused
        })
        .unwrap();
    // This client types the word of an ask that has one, so it says so.
    assert_eq!(
        String::from_utf8(client.into_inner().received).unwrap(),
        "{\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"request\":\"vault-unlock\"}\n"
    );

    let offered = "{\"version\":1,\"terminal\":true,\"request\":\"ssh-lock\",\"key\":\"work\"}\n";
    assert_eq!(
        read_request(&mut Cursor::new(offered)).unwrap(),
        Some(Ok(IncomingRequest {
            request: Request::SshLock { key: Some("work".into()) },
            terminal: true,
            terminal_confirm: false,
            vault: None,
        }))
    );
    // A flag of the wrong shape is a malformed request, not a silent no.
    let error = refusal(r#"{"version":1,"terminal":"yes","request":"status"}"#);
    assert_eq!(error.code, ErrorCode::Malformed, "{error}");
}

/// #313: the step before a secret is a capability the client offers. The daemon reads
/// it only beside a terminal, so a client that does not say so (every client older than
/// the step) is read as not confirming.
#[test]
fn a_client_offers_to_confirm_beside_its_terminal_or_not_at_all() {
    let read =
        |line: &str| read_request(&mut Cursor::new(format!("{line}\n"))).unwrap().unwrap().unwrap();
    let confirms =
        read(r#"{"version":1,"terminal":true,"terminal_confirm":true,"request":"vault-unlock"}"#);
    assert!(confirms.terminal && confirms.terminal_confirm, "(offered both): {confirms:?}");

    let older = read(r#"{"version":1,"terminal":true,"request":"vault-unlock"}"#);
    assert!(older.terminal, "(older client): expected its terminal offered | {older:?}");
    assert!(!older.terminal_confirm, "(older client): expected no step offered | {older:?}");

    let no_terminal = read(r#"{"version":1,"terminal_confirm":true,"request":"vault-unlock"}"#);
    assert!(
        !no_terminal.terminal && !no_terminal.terminal_confirm,
        "(step without a terminal): expected nothing offered | received: {no_terminal:?}"
    );
    let error = refusal(r#"{"version":1,"terminal":true,"terminal_confirm":1,"request":"status"}"#);
    assert_eq!(
        error.code,
        ErrorCode::Malformed,
        "(terminal_confirm 1): expected a refusal | {error}"
    );

    // Neither a plain call nor a bare request offers it: only a client that answers.
    let mut plain = Client::new(ScriptedDaemon::answering(&[Response::Stopping]));
    plain.call(&Request::VaultUnlock).unwrap();
    let mut sent = Vec::new();
    write_request(&mut sent, &Request::VaultUnlock).unwrap();
    for line in
        [String::from_utf8(plain.into_inner().received).unwrap(), String::from_utf8(sent).unwrap()]
    {
        assert!(!line.contains("terminal"), "(request without a terminal): received: {line}");
    }
}

/// #208: a client told a vault's name sends it with every request, plain and
/// answering, and the daemon reads it back; told none, it sends none.
#[test]
fn a_client_names_its_vault_in_every_request_once_told() {
    let mut client =
        Client::new(ScriptedDaemon::answering(&[Response::Stopping, Response::Stopping]));
    client.name_vault(Some("work".to_owned()));
    client.call(&Request::VaultLock).unwrap();
    client
        .call_answering(&Request::VaultUnlock, &ScriptedDaemon::input_pending, &mut |_, _| {
            TerminalAnswer::Refused
        })
        .unwrap();
    let sent = String::from_utf8(client.into_inner().received).unwrap();
    assert_eq!(
        sent,
        "{\"version\":1,\"vault\":\"work\",\"request\":\"vault-lock\"}\n\
         {\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"vault\":\"work\",\"request\":\"vault-unlock\"}\n"
    );
    let read = read_request(&mut Cursor::new(sent.lines().next().unwrap().to_owned() + "\n"))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(read.vault.as_deref(), Some("work"), "(read back): {read:?}");

    let mut unnamed = Client::new(ScriptedDaemon::answering(&[Response::Stopping]));
    unnamed.name_vault(None);
    unnamed.call(&Request::VaultLock).unwrap();
    assert_eq!(
        String::from_utf8(unnamed.into_inner().received).unwrap(),
        "{\"version\":1,\"request\":\"vault-lock\"}\n"
    );
}

#[test]
fn an_ask_from_a_newer_daemon_reads_as_other() {
    let line = br#"{"ask":"fingerprint-scan","action":"teleport","subject":{"type":"hologram","x":1},"code_source":{"type":"pigeon"}}"#;
    let DaemonLine::Ask(ask) = decode_daemon_line(line).unwrap() else {
        panic!("expected an ask");
    };
    assert_eq!(
        (ask.ask, ask.action, ask.subject, ask.code_source),
        (
            TerminalSecret::Other,
            TerminalAction::Other,
            TerminalSubject::Other,
            Some(TerminalCodeSource::Other)
        )
    );
}

#[test]
fn a_client_answers_each_ask_until_the_response_comes() {
    let mut answers = String::new();
    answers.push_str(&line_of(&key_ask(None)));
    answers.push_str(&line_of(&key_ask(Some("Wrong passphrase. Try again."))));
    answers.push_str(&line_of(&Response::SshLocked { locked: 0 }));
    let daemon =
        ScriptedDaemon { answers: Cursor::new(answers.into_bytes()), received: Vec::new() };
    let mut client = Client::new(daemon);
    let mut seen = Vec::new();

    let response = client
        .call_answering(&Request::VaultUnlock, &ScriptedDaemon::input_pending, &mut |ask, _| {
            seen.push(ask.rejected.clone());
            let typed = if ask.rejected.is_none() { "wrong" } else { "right" };
            TerminalAnswer::Secret { secret: SecretText::new(typed.into()) }
        })
        .unwrap();

    assert_eq!(response, Response::SshLocked { locked: 0 });
    assert_eq!(seen, [None, Some("Wrong passphrase. Try again.".to_owned())]);
    let sent = String::from_utf8(client.into_inner().received).unwrap();
    assert_eq!(
        sent,
        "{\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"request\":\"vault-unlock\"}\n\
         {\"answer\":\"secret\",\"secret\":\"wrong\"}\n\
         {\"answer\":\"secret\",\"secret\":\"right\"}\n"
    );
}

#[test]
fn an_answer_sees_whether_the_daemon_gave_up_on_the_question() {
    // Waiting for the answer: only the ask has come.
    let waiting = ScriptedDaemon::sending(line_of(&key_ask(None)).into_bytes());
    let mut gave_up_while_waiting = None;
    let _ = Client::new(waiting).call_answering(
        &Request::VaultUnlock,
        &ScriptedDaemon::input_pending,
        &mut |_, gave_up| {
            gave_up_while_waiting = Some(gave_up());
            TerminalAnswer::Refused
        },
    );
    assert_eq!(
        gave_up_while_waiting,
        Some(false),
        "(daemon still waiting): expected gave_up false | received: {gave_up_while_waiting:?}"
    );

    // Timed out: the response follows the ask before anything was typed.
    let mut lines = line_of(&key_ask(None));
    lines.push_str(&line_of(&Response::Error(
        ControlError::new(ErrorCode::NotApproved, "nobody answered").with_reason("timeout"),
    )));
    let mut gave_up_after_timeout = None;
    let outcome = Client::new(ScriptedDaemon::sending(lines.into_bytes())).call_answering(
        &Request::VaultUnlock,
        &ScriptedDaemon::input_pending,
        &mut |_, gave_up| {
            gave_up_after_timeout = Some(gave_up());
            TerminalAnswer::Refused
        },
    );
    assert_eq!(
        gave_up_after_timeout,
        Some(true),
        "(daemon timed out): expected gave_up true | received: {gave_up_after_timeout:?}"
    );
    assert!(matches!(outcome, Err(CallError::Refused(_))), "received: {outcome:?}");
}

#[test]
fn a_client_offering_the_terminal_reads_a_refusal_or_a_closed_connection() {
    let refused = ControlError::new(ErrorCode::NotApproved, "no answer in time");
    let mut answers = line_of(&key_ask(None));
    answers.push_str(&line_of(&Response::Error(refused.clone())));
    let daemon =
        ScriptedDaemon { answers: Cursor::new(answers.into_bytes()), received: Vec::new() };
    match Client::new(daemon).call_answering(
        &Request::VaultUnlock,
        &ScriptedDaemon::input_pending,
        &mut |_, _| TerminalAnswer::Refused,
    ) {
        Err(CallError::Refused(error)) => assert_eq!(error, refused),
        other => panic!("expected Refused | received: {other:?}"),
    }

    let daemon = ScriptedDaemon {
        answers: Cursor::new(line_of(&key_ask(None)).into_bytes()),
        received: Vec::new(),
    };
    let closed = Client::new(daemon).call_answering(
        &Request::VaultUnlock,
        &ScriptedDaemon::input_pending,
        &mut |_, _| TerminalAnswer::Refused,
    );
    assert!(matches!(closed, Err(CallError::Closed)), "received: {closed:?}");
}
