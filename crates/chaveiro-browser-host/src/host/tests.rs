// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{BufReader, PipeReader, PipeWriter};
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;
use std::time::Duration;

use chaveiro_platform::ipc::Listener;
use chaveiro_platform::paths::Paths;
use chaveiro_platform::scratch_directory::ScratchDirectory;
use chaveiro_proto::{
    BrowserLogin, IncomingRequest, SecretText, VaultCredential, read_request, write_response,
};
use serde_json::{Value, json};

use super::*;

/// How long a test waits for something that should happen at once.
const SOON: Duration = Duration::from_secs(20);

/// An agent that answers each request with what `script` returns; `None` hangs up.
struct FakeAgent {
    /// What it was sent, in order.
    received: Receiver<IncomingRequest>,
    /// One for each connection that ended.
    ended: Receiver<()>,
}

type Script = fn(&AgentRequest) -> Option<AgentResponse>;

impl FakeAgent {
    fn listening(control: &Endpoint, script: Script) -> Self {
        let listener = Listener::bind(control).unwrap();
        let (sent, received) = mpsc::channel();
        let (end, ended) = mpsc::channel();
        thread::spawn(move || {
            while let Ok(stream) = listener.accept() {
                Self::serve(stream, script, &sent);
                if end.send(()).is_err() {
                    return;
                }
            }
        });
        Self { received, ended }
    }

    fn serve(stream: Stream, script: Script, sent: &Sender<IncomingRequest>) {
        let mut stream = BufReader::new(stream);
        while let Ok(Some(Ok(incoming))) = read_request(&mut stream) {
            let answer = script(&incoming.request);
            let waits = matches!(incoming.request, AgentRequest::BrowserPair { .. });
            sent.send(incoming).unwrap();
            if waits {
                // A dialog is open until the client goes away.
                while !stream.get_ref().peer_has_hung_up() {
                    thread::sleep(Duration::from_millis(5));
                }
                return;
            }
            let Some(answer) = answer else { return };
            write_response(stream.get_mut(), &answer).unwrap();
        }
    }

    fn next_request(&self) -> IncomingRequest {
        self.received.recv_timeout(SOON).expect("(fake agent): expected a request")
    }
}

/// The browser's end of a port.
struct FakeBrowser {
    to_host: Option<PipeWriter>,
    from_host: PipeReader,
    host: JoinHandle<Result<(), FrameError>>,
}

impl FakeBrowser {
    fn opened(control: &Endpoint) -> Self {
        let (input, to_host) = io::pipe().unwrap();
        let (from_host, output) = io::pipe().unwrap();
        let control = control.clone();
        let host = thread::spawn(move || serve(input, output, &control));
        Self { to_host: Some(to_host), from_host, host }
    }

    /// A port on which both sides agreed on the protocol.
    fn greeted(control: &Endpoint) -> Self {
        let mut browser = Self::opened(control);
        let answer = browser.ask(&json!({"id": 1, "request": "hello", "oldest": 1, "newest": 1}));
        assert_eq!(answer["protocol"], 1, "(hello): received: {answer}");
        browser
    }

    fn send(&mut self, bytes: &[u8]) {
        self.to_host.as_mut().unwrap().write_all(bytes).unwrap();
    }

    fn post(&mut self, message: &Value) {
        let frame = frame::encode(message).unwrap().unwrap();
        self.send(&frame);
    }

    fn receive(&mut self) -> Value {
        let body = frame::read(&mut self.from_host).unwrap().expect("(host): expected an answer");
        serde_json::from_slice(&body).unwrap()
    }

    fn ask(&mut self, message: &Value) -> Value {
        self.post(message);
        self.receive()
    }

    /// Waits for the host to end by itself, with the port still open on this side.
    fn ended_by_the_host(self) {
        let (told, ended) = mpsc::channel();
        thread::spawn(move || told.send(self.host.join().unwrap()));
        ended.recv_timeout(SOON).expect("(host): expected it to end").unwrap();
    }

    /// Closes the port and returns how the host ended.
    fn close(mut self) -> Result<(), FrameError> {
        self.to_host = None;
        self.host.join().unwrap()
    }
}

/// A control endpoint of the test's own.
fn control(label: &str) -> (ScratchDirectory, Endpoint) {
    let scratch = ScratchDirectory::under(&Paths::sandbox_base_directory(), label);
    std::fs::create_dir_all(scratch.path()).unwrap();
    let unique = scratch.path().file_name().unwrap().to_string_lossy().into_owned();
    let control = Paths::sandboxed(scratch.path(), &unique).unwrap().control;
    (scratch, control)
}

fn proof() -> Value {
    json!({"public_key": "key", "signature": "signature"})
}

fn fill(id: u32) -> Value {
    json!({"id": id, "request": "fill", "proof": proof(), "page": "https://example.com/", "item": "item-1"})
}

/// Answers every browser request but `browser-pair`, whose dialog nobody answers.
fn willing(request: &AgentRequest) -> Option<AgentResponse> {
    Some(match request {
        AgentRequest::BrowserChallenge => {
            AgentResponse::BrowserChallenge { challenge: "bytes".into() }
        }
        AgentRequest::BrowserLogins { .. } => AgentResponse::BrowserLogins {
            logins: vec![BrowserLogin {
                id: "item-1".into(),
                name: "Example".into(),
                username: Some("ana".into()),
            }],
        },
        AgentRequest::BrowserFill { .. } => AgentResponse::VaultCredential(VaultCredential {
            item: "Example".into(),
            item_id: "item-1".into(),
            username: Some("ana".into()),
            password: SecretText::new("hunter\"2\n".into()),
        }),
        _ => return None,
    })
}

#[test]
fn a_port_carries_the_browser_requests_to_the_agent_and_back() {
    let (_scratch, control) = control("host-carries");
    let agent = FakeAgent::listening(&control, willing);
    let mut browser = FakeBrowser::greeted(&control);

    let answer = browser.ask(&json!({"id": 2, "request": "challenge"}));
    assert_eq!(answer, json!({"id": 2, "response": "challenge", "challenge": "bytes"}));
    let answer = browser.ask(&json!({
        "id": 3, "request": "logins", "proof": proof(), "page": "https://example.com/", "vault": "work",
    }));
    assert_eq!(
        answer,
        json!({"id": 3, "response": "logins", "logins": [{"id": "item-1", "name": "Example", "username": "ana"}]})
    );
    let answer = browser.ask(&fill(4));
    assert_eq!(
        answer,
        json!({"id": 4, "response": "credential", "item": "item-1", "username": "ana", "password": "hunter\"2\n"})
    );

    agent.next_request();
    let logins = agent.next_request();
    assert_eq!(logins.vault.as_deref(), Some("work"));
    assert!(!logins.terminal, "a browser has no terminal to answer in");
    assert_eq!(agent.next_request().vault, None, "expected the name to go with its request only");
    browser.close().unwrap();
}

#[test]
fn a_message_that_is_no_browser_request_does_not_reach_the_agent() {
    let (_scratch, control) = control("host-unknown");
    let agent = FakeAgent::listening(&control, willing);
    let mut browser = FakeBrowser::greeted(&control);
    for (message, id) in [
        (
            r#"{"id":7,"request":"vault-get","item":"Example","field":"password","prompt":true}"#,
            json!(7),
        ),
        (r#"{"id":8,"request":"fill","page":"https://example.com/"}"#, json!(8)),
        (r#"{"request":"challenge"}"#, Value::Null),
        ("[]", Value::Null),
        ("", Value::Null),
        ("not json", Value::Null),
    ] {
        let length = u32::try_from(message.len()).unwrap().to_ne_bytes();
        browser.send(&[&length, message.as_bytes()].concat());
        let answer = browser.receive();
        assert_eq!(answer["code"], "malformed", "({message}): received: {answer}");
        assert_eq!(answer["id"], id, "({message}): received: {answer}");
    }
    // The port is still good.
    assert_eq!(browser.ask(&json!({"id": 9, "request": "challenge"}))["response"], "challenge");
    assert_eq!(agent.next_request().request, AgentRequest::BrowserChallenge);
    browser.close().unwrap();
}

#[test]
fn both_sides_agree_on_a_protocol_before_anything_else() {
    let (_scratch, control) = control("host-hello");
    let mut browser = FakeBrowser::opened(&control);
    assert_eq!(browser.ask(&json!({"id": 1, "request": "challenge"}))["code"], "hello-first");
    for (oldest, newest, code) in
        [(0, 0, "extension-too-old"), (2, 3, "host-too-old"), (2, 1, "malformed")]
    {
        let answer =
            browser.ask(&json!({"id": 2, "request": "hello", "oldest": oldest, "newest": newest}));
        assert_eq!(answer["code"], code, "({oldest} to {newest}): received: {answer}");
    }
    assert_eq!(browser.ask(&json!({"id": 3, "request": "unlock"}))["code"], "hello-first");
    let answer = browser.ask(&json!({"id": 4, "request": "hello", "oldest": 0, "newest": 9}));
    assert_eq!(
        answer,
        json!({"id": 4, "response": "hello", "protocol": 1, "version": env!("CARGO_PKG_VERSION")})
    );
    browser.close().unwrap();
}

#[test]
fn a_refusal_of_the_agent_keeps_its_kind_and_reason() {
    fn refusing(request: &AgentRequest) -> Option<AgentResponse> {
        let error = |code| ControlError::new(code, "(test): refused");
        Some(AgentResponse::Error(match request {
            AgentRequest::BrowserChallenge => error(AgentCode::UnknownRequest),
            AgentRequest::BrowserLogins { .. } => error(AgentCode::VaultLocked),
            _ => error(AgentCode::NotAllowed).with_reason("browser-not-paired"),
        }))
    }
    let (_scratch, control) = control("host-refusal");
    let _agent = FakeAgent::listening(&control, refusing);
    let mut browser = FakeBrowser::greeted(&control);
    assert_eq!(browser.ask(&json!({"id": 2, "request": "challenge"}))["code"], "agent-too-old");
    let logins =
        json!({"id": 3, "request": "logins", "proof": proof(), "page": "https://a.example/"});
    assert_eq!(browser.ask(&logins)["code"], "vault-locked");
    assert_eq!(
        browser.ask(&fill(4)),
        json!({"id": 4, "response": "error", "code": "not-allowed", "message": "(test): refused", "reason": "browser-not-paired"})
    );
    browser.close().unwrap();
}

#[test]
fn a_missing_agent_is_named_and_ends_the_port() {
    let (_scratch, control) = control("host-late");
    let mut browser = FakeBrowser::greeted(&control);
    let challenge = json!({"id": 2, "request": "challenge"});
    assert_eq!(browser.ask(&challenge)["code"], "agent-not-running");
    browser.ended_by_the_host();

    let _agent = FakeAgent::listening(&control, willing);
    let mut browser = FakeBrowser::greeted(&control);
    assert_eq!(browser.ask(&challenge)["response"], "challenge");
    browser.close().unwrap();
}

#[test]
fn an_agent_that_goes_away_during_a_request_ends_the_port_after_its_answer() {
    let (_scratch, control) = control("host-lost");
    // It hangs up on what `willing` does not answer.
    let agent = FakeAgent::listening(&control, willing);
    let mut browser = FakeBrowser::greeted(&control);
    assert_eq!(browser.ask(&json!({"id": 2, "request": "challenge"}))["response"], "challenge");
    assert_eq!(browser.ask(&json!({"id": 3, "request": "unlock"}))["code"], "agent-disconnected");
    browser.ended_by_the_host();
    agent.ended.recv_timeout(SOON).unwrap();
}

#[test]
fn an_agent_that_goes_away_between_requests_ends_the_port() {
    let (_scratch, control) = control("host-idle");
    let listener = Listener::bind(&control).unwrap();
    let agent = thread::spawn(move || {
        let mut stream = BufReader::new(listener.accept().unwrap());
        let _ = read_request(&mut stream).unwrap();
        write_response(
            stream.get_mut(),
            &AgentResponse::BrowserChallenge { challenge: "bytes".into() },
        )
        .unwrap();
    });
    let mut browser = FakeBrowser::greeted(&control);
    assert_eq!(browser.ask(&json!({"id": 2, "request": "challenge"}))["response"], "challenge");
    agent.join().unwrap();
    browser.ended_by_the_host();
}

#[test]
fn a_browser_that_goes_away_during_a_dialog_ends_the_request() {
    let (_scratch, control) = control("host-gone");
    let agent = FakeAgent::listening(&control, willing);
    let mut browser = FakeBrowser::greeted(&control);
    browser.post(&json!({"id": 2, "request": "pair", "proof": proof(), "profile": "Firefox"}));
    browser.post(&fill(3));
    assert!(matches!(agent.next_request().request, AgentRequest::BrowserPair { .. }));

    browser.close().unwrap();

    agent.ended.recv_timeout(SOON).expect("(fake agent): expected the connection to end");
    assert!(agent.received.try_recv().is_err(), "expected the waiting fill to be dropped");
}

#[test]
fn requests_beyond_the_ones_that_may_wait_are_refused_at_once() {
    let (_scratch, control) = control("host-busy");
    let agent = FakeAgent::listening(&control, willing);
    let mut browser = FakeBrowser::greeted(&control);
    browser.post(&json!({"id": 2, "request": "pair", "proof": proof(), "profile": "Firefox"}));
    agent.next_request();
    let first = 10;
    let one_too_many = first + u32::try_from(MAX_WAITING).unwrap();
    for id in first..=one_too_many {
        browser.post(&fill(id));
    }
    let answer = browser.receive();
    assert_eq!((&answer["id"], &answer["code"]), (&json!(one_too_many), &json!("busy")));
    browser.close().unwrap();
}

#[test]
fn an_oversized_or_cut_message_ends_the_port_with_its_reason() {
    let (_scratch, control) = control("host-oversized");
    let mut browser = FakeBrowser::greeted(&control);
    browser.send(&u32::MAX.to_ne_bytes());
    let answer = browser.receive();
    assert_eq!((&answer["id"], &answer["code"]), (&Value::Null, &json!("malformed")));
    assert!(matches!(browser.close(), Err(FrameError::TooLong { length: u32::MAX })));

    let mut browser = FakeBrowser::greeted(&control);
    browser.send(&[9, 0]);
    assert!(matches!(browser.close(), Err(FrameError::Truncated { missing: 2 })));
}

#[test]
fn an_answer_longer_than_a_browser_takes_becomes_an_error() {
    let output = Mutex::new(Vec::new());
    let challenge = "a".repeat(frame::MAX_OUTGOING_LENGTH);
    send(&output, Some(5), Response::Challenge { challenge }).unwrap();
    let body = frame::read(&mut locked(&output).as_slice()).unwrap().unwrap();
    let answer: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!((&answer["id"], &answer["code"]), (&json!(5), &json!("failed")));
}
