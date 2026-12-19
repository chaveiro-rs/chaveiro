// SPDX-License-Identifier: GPL-3.0-or-later

//! Fakes shared by the tests of this crate.

use std::io::Write;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_core::version_skew::{
    Compatibility, ListenerVersion, judge_listener, too_far_message,
};
use chaveiro_core::wsl_hello::{Hello, Refusal};
use chaveiro_platform::ipc::{Listener, Stream};
use chaveiro_platform::paths::{Endpoint, Paths};
use chaveiro_ssh_parse::read_frame;

use crate::relay::Connector;

/// An endpoint no other test or process uses.
pub(crate) fn unique_endpoint(label: &str) -> Endpoint {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "chaveiro-wsl-test-{label}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    if cfg!(windows) {
        Endpoint::NamedPipe(name)
    } else {
        Endpoint::UnixSocket(Paths::sandbox_base_directory().join(name).join("test.sock"))
    }
}

/// Removes the directory of a socket endpoint.
pub(crate) fn remove_endpoint(endpoint: &Endpoint) {
    if let Endpoint::UnixSocket(path) = endpoint
        && let Some(directory) = path.parent()
    {
        let _ = std::fs::remove_dir_all(directory);
    }
}

/// Waits up to five seconds for `condition`.
pub(crate) fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "({what}): expected it within 5s | received: timeout");
        thread::sleep(Duration::from_millis(5));
    }
}

/// How a [`FakeAgent`] treats its connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FakeAgentMode {
    /// Answers every request with its body, the first byte plus 100.
    Answer,
    /// Takes the first request and never answers it, as an agent showing a dialog; counts
    /// the clients that hang up meanwhile.
    Silent,
    /// Closes the connection after its first frame, as the agent does with a hello it
    /// refuses.
    CloseAfterFirstFrame,
    /// An agent of this version, as the daemon is: it answers like [`Answer`](Self::Answer),
    /// but a hello of a listener two releases apart gets the refusal in place of the answer
    /// to the first request.
    Versioned(&'static str),
}

#[derive(Default)]
struct Seen {
    hellos: Mutex<Vec<Vec<u8>>>,
    requests: Mutex<Vec<Vec<u8>>>,
    hang_ups: AtomicUsize,
}

/// The agent's WSL pipe, played by a real listener of the platform crate.
pub(crate) struct FakeAgent {
    endpoint: Endpoint,
    seen: Arc<Seen>,
}

impl FakeAgent {
    pub(crate) fn start(label: &str, mode: FakeAgentMode) -> Self {
        let endpoint = unique_endpoint(label);
        let listener = Listener::bind(&endpoint).unwrap();
        let seen = Arc::new(Seen::default());
        let accepting = Arc::clone(&seen);
        thread::spawn(move || {
            while let Ok(stream) = listener.accept() {
                let seen = Arc::clone(&accepting);
                thread::spawn(move || serve_fake_connection(stream, mode, &seen));
            }
        });
        Self { endpoint, seen }
    }

    /// Opens connections to this agent, as the relay does.
    pub(crate) fn connector(&self) -> Arc<Connector> {
        let endpoint = self.endpoint.clone();
        Arc::new(move || Stream::connect(&endpoint))
    }

    /// The hellos received, in order.
    pub(crate) fn hellos(&self) -> Vec<Vec<u8>> {
        self.seen.hellos.lock().unwrap().clone()
    }

    /// The hellos received, decoded.
    pub(crate) fn decoded_hellos(&self) -> Vec<Hello> {
        self.hellos().iter().map(|body| Hello::decode(body).unwrap()).collect()
    }

    /// The requests received, in order.
    pub(crate) fn requests(&self) -> Vec<Vec<u8>> {
        self.seen.requests.lock().unwrap().clone()
    }

    /// How many clients hung up while their request was pending.
    pub(crate) fn hang_ups(&self) -> usize {
        self.seen.hang_ups.load(Ordering::SeqCst)
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        remove_endpoint(&self.endpoint);
    }
}

fn serve_fake_connection(mut stream: Stream, mode: FakeAgentMode, seen: &Seen) {
    let mut body = Vec::new();
    // The reason the hello of this connection was refused for, by a versioned agent.
    let mut refused_for = None;
    while matches!(read_frame(&mut stream, &mut body), Ok(true)) {
        if Hello::starts(&body) {
            seen.hellos.lock().unwrap().push(body.clone());
            if let FakeAgentMode::Versioned(agent_version) = mode {
                refused_for = refusal_of(agent_version, &body);
            }
        } else {
            seen.requests.lock().unwrap().push(body.clone());
        }
        match mode {
            FakeAgentMode::CloseAfterFirstFrame => return,
            _ if Hello::starts(&body) => {}
            FakeAgentMode::Versioned(_) if refused_for.is_some() => {
                let refusal = Refusal::frame_body(&refused_for.unwrap_or_default());
                let mut frame = u32::try_from(refusal.len()).unwrap().to_be_bytes().to_vec();
                frame.extend_from_slice(&refusal);
                let _ = stream.write_all(&frame);
                return;
            }
            FakeAgentMode::Answer | FakeAgentMode::Versioned(_) => {
                let mut reply = body.clone();
                if let Some(first) = reply.first_mut() {
                    *first += 100;
                }
                let mut frame = u32::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                frame.extend_from_slice(&reply);
                if stream.write_all(&frame).is_err() {
                    return;
                }
            }
            FakeAgentMode::Silent => {
                // As the agent does while a dialog is open: poll for the client leaving.
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    if stream.peer_has_hung_up() {
                        seen.hang_ups.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                return;
            }
        }
    }
}

/// What a daemon of `agent_version` refuses the listener of `hello` for, when it does.
fn refusal_of(agent_version: &str, hello: &[u8]) -> Option<String> {
    let hello = Hello::decode(hello).unwrap();
    match judge_listener(agent_version, hello.listener_version.as_deref()) {
        ListenerVersion::Reported(Compatibility::TooFar) => Some(too_far_message(
            agent_version,
            hello.listener_version.as_deref().unwrap_or_default(),
        )),
        _ => None,
    }
}

/// Collects the lines a component reports, in place of standard error.
#[derive(Clone, Default)]
pub(crate) struct RecordingReport {
    lines: Arc<Mutex<Vec<String>>>,
}

impl RecordingReport {
    pub(crate) fn sink(&self) -> Box<dyn Fn(&str) + Send + Sync> {
        let lines = Arc::clone(&self.lines);
        Box::new(move |line| lines.lock().unwrap().push(line.to_owned()))
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}
