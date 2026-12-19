// SPDX-License-Identifier: GPL-3.0-or-later

//! The relay: the Windows side of the bridge, started by the listener inside WSL.
//!
//! It reads the link from its standard input and writes it to its standard output. For
//! every connection the listener opens it opens one of its own to the agent's WSL pipe,
//! and a thread carries that connection: the hello first, then each request and exactly
//! one reply, in turn. The ssh-agent protocol never has more than one request in flight,
//! so one thread per connection never reads and writes its pipe at the same time.
//!
//! When the listener closes a connection whose request is still pending (the dialog is
//! open), the thread is blocked reading the agent's reply. Its pipe is interrupted and
//! dropped at once, so the agent sees the client gone and closes the dialog.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use chaveiro_core::wsl_hello::Refusal;
use chaveiro_platform::ipc::{Interrupter, Stream};
use chaveiro_ssh_parse::read_frame;

use crate::link::{self, Kind};

/// Connections carried at once, as many as the agent itself serves.
pub const MAX_CONNECTIONS: usize = 128;

/// Opens a connection to the agent.
pub type Connector = dyn Fn() -> io::Result<Stream> + Send + Sync;

/// The link's output, shared by every connection thread.
struct Outgoing<W> {
    output: Mutex<W>,
}

impl<W: Write> Outgoing<W> {
    fn send(&self, connection: u32, kind: Kind, payload: &[u8]) -> io::Result<()> {
        let mut output = self.output.lock().unwrap_or_else(PoisonError::into_inner);
        link::write_message(&mut *output, connection, kind, payload)
    }
}

/// How the listener's close reaches a connection thread: before its pipe exists, or while
/// it is blocked on it.
#[derive(Default)]
struct Cancellation {
    state: Mutex<CancellationState>,
}

#[derive(Default)]
struct CancellationState {
    cancelled: bool,
    pipe: Option<Interrupter>,
}

impl Cancellation {
    /// Ends the connection: its pipe now, or as soon as it is attached.
    fn cancel(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.cancelled = true;
        if let Some(pipe) = state.pipe.take() {
            pipe.interrupt();
        }
    }

    /// Hands over the pipe's interrupter. False when the connection is already cancelled.
    fn attach(&self, pipe: Interrupter) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.cancelled {
            return false;
        }
        state.pipe = Some(pipe);
        true
    }

    fn is_cancelled(&self) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).cancelled
    }
}

/// A connection the relay carries.
struct Carried {
    requests: Sender<Vec<u8>>,
    cancellation: Arc<Cancellation>,
}

type Table = Arc<Mutex<HashMap<u32, Carried>>>;

/// Carries the link on `input` and `output` until the listener closes it, opening every
/// connection with `connect`.
///
/// # Errors
///
/// A message that breaks the link's rules, or a link that fails. Either way every carried
/// connection is closed first.
pub fn run_relay<W: Write + Send + 'static>(
    mut input: impl Read,
    output: W,
    connect: Arc<Connector>,
) -> io::Result<()> {
    let outgoing = Arc::new(Outgoing { output: Mutex::new(output) });
    let table: Table = Arc::default();
    let result = carry_link(&mut input, &outgoing, &table, &connect);
    let carried: Vec<Carried> = {
        let mut table = table.lock().unwrap_or_else(PoisonError::into_inner);
        table.drain().map(|(_, carried)| carried).collect()
    };
    for carried in carried {
        carried.cancellation.cancel();
    }
    result
}

fn carry_link<W: Write + Send + 'static>(
    input: &mut impl Read,
    outgoing: &Arc<Outgoing<W>>,
    table: &Table,
    connect: &Arc<Connector>,
) -> io::Result<()> {
    while let Some(message) = link::read_message(input)? {
        let id = message.connection;
        match message.kind {
            Kind::Open => {
                let mut connections = table.lock().unwrap_or_else(PoisonError::into_inner);
                if connections.contains_key(&id) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "(relay link open {id}): expected a new connection id | received: one already open"
                        ),
                    ));
                }
                if connections.len() >= MAX_CONNECTIONS {
                    drop(connections);
                    let reason = format!(
                        "(relay): expected fewer than {MAX_CONNECTIONS} connections | received: one more"
                    );
                    outgoing.send(id, Kind::Close, reason.as_bytes())?;
                    continue;
                }
                let (requests, waiting) = mpsc::channel();
                let cancellation = Arc::new(Cancellation::default());
                let spawned = spawn_connection(
                    id,
                    message.payload,
                    waiting,
                    Arc::clone(&cancellation),
                    Arc::clone(connect),
                    Arc::clone(outgoing),
                    Arc::clone(table),
                );
                match spawned {
                    Ok(()) => {
                        connections.insert(id, Carried { requests, cancellation });
                    }
                    Err(error) => {
                        drop(connections);
                        let reason = format!(
                            "(relay thread): expected one for the connection | received: {error}"
                        );
                        outgoing.send(id, Kind::Close, reason.as_bytes())?;
                    }
                }
            }
            Kind::Data => {
                let connections = table.lock().unwrap_or_else(PoisonError::into_inner);
                // A connection the agent already closed: its close is on the way to the
                // listener, crossing this request.
                if let Some(carried) = connections.get(&id) {
                    let _ = carried.requests.send(message.payload);
                }
            }
            Kind::Close => {
                let carried = table.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                if let Some(carried) = carried {
                    carried.cancellation.cancel();
                }
            }
        }
    }
    Ok(())
}

fn spawn_connection<W: Write + Send + 'static>(
    id: u32,
    hello: Vec<u8>,
    requests: Receiver<Vec<u8>>,
    cancellation: Arc<Cancellation>,
    connect: Arc<Connector>,
    outgoing: Arc<Outgoing<W>>,
    table: Table,
) -> io::Result<()> {
    thread::Builder::new().name(format!("relay-{id}")).spawn(move || {
        let ended = carry_connection(&hello, &requests, &cancellation, &*connect, &outgoing, id);
        // The table may already hold nothing for this id, or, never, a newer connection:
        // the listener does not reuse ids.
        table.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        // A close the listener asked for needs no answer.
        if let Err(reason) = ended
            && !cancellation.is_cancelled()
        {
            let _ = outgoing.send(id, Kind::Close, reason.as_bytes());
        }
    })?;
    Ok(())
}

/// Carries one connection until the listener closes it (`Ok`) or the agent's side ends
/// (`Err` with the reason, for the listener's log).
fn carry_connection<W: Write>(
    hello: &[u8],
    requests: &Receiver<Vec<u8>>,
    cancellation: &Cancellation,
    connect: &Connector,
    outgoing: &Outgoing<W>,
    id: u32,
) -> Result<(), String> {
    let mut pipe = connect().map_err(|error| {
        format!("(agent's WSL pipe): expected a chaveiro agent listening | received: {error}")
    })?;
    let interrupter = pipe.interrupter().map_err(|error| {
        format!("(agent's WSL pipe): expected a handle to interrupt it | received: {error}")
    })?;
    if !cancellation.attach(interrupter) {
        return Ok(());
    }
    if !hello.is_empty() {
        write_frame(&mut pipe, hello).map_err(pipe_failure)?;
    }
    let mut reply = Vec::new();
    // Ends when the listener closes the connection: the sender is dropped.
    for request in requests {
        write_frame(&mut pipe, &request).map_err(pipe_failure)?;
        match read_frame(&mut pipe, &mut reply) {
            Ok(true) => {}
            Ok(false) => return Err(AGENT_CLOSED.to_owned()),
            Err(error) => return Err(pipe_failure(error)),
        }
        // An agent that turned the hello away says why in place of the answer. It is the
        // reason of the close, so the listener logs it, instead of a failure `ssh` shows
        // without the words.
        if let Some(message) = Refusal::message_of(&reply) {
            return Err(message);
        }
        outgoing
            .send(id, Kind::Data, &reply)
            .map_err(|error| format!("(relay link): expected to write | received: {error}"))?;
    }
    Ok(())
}

/// The reason given when the agent ends a connection, as it does after a hello it refuses.
const AGENT_CLOSED: &str = "the agent closed the connection";

/// The reason for a failed read or write on the agent's pipe. An agent that closes while a
/// request is still unread resets a socket rather than ending it cleanly; that is a close
/// too.
fn pipe_failure(error: io::Error) -> String {
    match error.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => AGENT_CLOSED.to_owned(),
        _ => format!("(agent's WSL pipe): expected it to stay open | received: {error}"),
    }
}

/// Writes `body` as one ssh-agent frame.
fn write_frame(pipe: &mut Stream, body: &[u8]) -> io::Result<()> {
    let length = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame over 4 GiB"))?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(body);
    pipe.write_all(&frame)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::PipeReader;
    use std::time::{Duration, Instant};

    use chaveiro_core::wsl_hello::Hello;

    use super::*;
    use crate::link::Message;
    use crate::test_support::{FakeAgent, FakeAgentMode, wait_until};

    /// A relay running on a thread of this process, with the test in the listener's seat.
    struct RelayUnderTest {
        to_relay: io::PipeWriter,
        from_relay: PipeReader,
        finished: thread::JoinHandle<io::Result<()>>,
    }

    impl RelayUnderTest {
        fn start(connect: Arc<Connector>) -> Self {
            let (relay_input, to_relay) = io::pipe().unwrap();
            let (from_relay, relay_output) = io::pipe().unwrap();
            let finished = thread::spawn(move || run_relay(relay_input, relay_output, connect));
            Self { to_relay, from_relay, finished }
        }

        fn send(&mut self, connection: u32, kind: Kind, payload: &[u8]) {
            link::write_message(&mut self.to_relay, connection, kind, payload).unwrap();
        }

        fn receive(&mut self) -> Message {
            link::read_message(&mut self.from_relay)
                .unwrap()
                .expect("(relay output): expected a message | received: end of stream")
        }
    }

    #[test]
    fn requests_and_replies_take_turns_on_each_connection() {
        let agent = FakeAgent::start("relay-ping-pong", FakeAgentMode::Answer);
        let mut relay = RelayUnderTest::start(agent.connector());

        relay.send(1, Kind::Open, br#"{"version":1,"distribution":"One"}"#);
        relay.send(2, Kind::Open, b"");
        relay.send(1, Kind::Data, &[11]);
        assert_eq!(
            relay.receive(),
            Message { connection: 1, kind: Kind::Data, payload: vec![111] }
        );
        relay.send(2, Kind::Data, &[13, 1]);
        assert_eq!(
            relay.receive(),
            Message { connection: 2, kind: Kind::Data, payload: vec![113, 1] }
        );
        relay.send(1, Kind::Data, &[12]);
        assert_eq!(relay.receive().payload, [112]);

        // The hello went ahead of the first request; a connection without one sent none.
        assert_eq!(agent.hellos(), [br#"{"version":1,"distribution":"One"}"#.to_vec()]);
        assert_eq!(agent.requests().len(), 3);

        drop(relay.to_relay);
        relay.finished.join().unwrap().unwrap();
    }

    #[test]
    fn closing_a_pending_connection_hangs_up_on_the_agent_at_once() {
        let agent = FakeAgent::start("relay-hang-up", FakeAgentMode::Silent);
        let mut relay = RelayUnderTest::start(agent.connector());
        relay.send(7, Kind::Open, b"");
        relay.send(7, Kind::Data, &[13]);
        wait_until("the request to reach the agent", || agent.requests().len() == 1);

        let closed_at = Instant::now();
        relay.send(7, Kind::Close, b"");
        wait_until("the agent to see the hang-up", || agent.hang_ups() == 1);
        assert!(
            closed_at.elapsed() < Duration::from_secs(2),
            "(hang-up): expected within 2s | received: {:?}",
            closed_at.elapsed()
        );
    }

    #[test]
    fn an_agent_that_is_not_running_closes_the_connection_with_a_reason() {
        let connect: Arc<Connector> =
            Arc::new(|| Err(io::Error::new(io::ErrorKind::NotFound, "no pipe with that name")));
        let mut relay = RelayUnderTest::start(connect);
        relay.send(3, Kind::Open, b"");
        let closed = relay.receive();
        assert_eq!((closed.connection, closed.kind), (3, Kind::Close));
        assert_eq!(
            String::from_utf8(closed.payload).unwrap(),
            "(agent's WSL pipe): expected a chaveiro agent listening | received: no pipe with that name"
        );
        // A request crossing that close is dropped, and the link carries on.
        relay.send(3, Kind::Data, &[11]);
        relay.send(4, Kind::Open, b"");
        assert_eq!(relay.receive().connection, 4);
    }

    #[test]
    fn an_agent_that_closes_the_connection_is_reported() {
        let agent = FakeAgent::start("relay-agent-closes", FakeAgentMode::CloseAfterFirstFrame);
        let mut relay = RelayUnderTest::start(agent.connector());
        relay.send(5, Kind::Open, br#"{"version":2}"#);
        relay.send(5, Kind::Data, &[11]);
        let closed = relay.receive();
        assert_eq!((closed.connection, closed.kind), (5, Kind::Close));
        assert_eq!(closed.payload, b"the agent closed the connection");
    }

    #[test]
    fn a_reset_or_broken_pipe_reads_as_the_agent_closing() {
        for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::BrokenPipe] {
            assert_eq!(pipe_failure(io::Error::from(kind)), AGENT_CLOSED, "(kind {kind:?})");
        }
        assert_eq!(
            pipe_failure(io::Error::other("disk on fire")),
            "(agent's WSL pipe): expected it to stay open | received: disk on fire"
        );
    }

    #[test]
    fn a_broken_link_ends_the_relay_with_an_error_not_a_panic() {
        let agent = FakeAgent::start("relay-broken-link", FakeAgentMode::Silent);
        let mut relay = RelayUnderTest::start(agent.connector());
        relay.send(1, Kind::Open, b"");
        relay.send(1, Kind::Data, &[13]);
        wait_until("the request to reach the agent", || agent.requests().len() == 1);
        relay.to_relay.write_all(&[0, 0, 0, 1, 9, 0, 0, 0, 0]).unwrap();
        let error = relay.finished.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
        // The pending connection went with it.
        wait_until("the agent to see the hang-up", || agent.hang_ups() == 1);
    }

    /// The agent the version tests play.
    const AGENT_VERSION: &str = "0.4.2";

    fn hello_of_listener(version: &str) -> Vec<u8> {
        Hello {
            version: chaveiro_core::wsl_hello::HELLO_VERSION,
            distribution: Some("Ubuntu".to_owned()),
            listener_version: Some(version.to_owned()),
            ..Hello::default()
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn a_listener_of_the_same_version_or_one_release_apart_is_carried() {
        let agent =
            FakeAgent::start("relay-version-works", FakeAgentMode::Versioned(AGENT_VERSION));
        let mut relay = RelayUnderTest::start(agent.connector());
        // Same, a patch apart, one minor older, one minor newer.
        for (id, version) in [(1, "0.4.2"), (2, "0.4.0"), (3, "0.3.9"), (4, "0.5.1")] {
            relay.send(id, Kind::Open, &hello_of_listener(version));
            relay.send(id, Kind::Data, &[11]);
            assert_eq!(
                relay.receive(),
                Message { connection: id, kind: Kind::Data, payload: vec![111] },
                "(listener {version} against agent {AGENT_VERSION}): expected the answer to the request"
            );
        }
    }

    #[test]
    fn a_listener_two_releases_apart_is_closed_with_both_versions_in_the_reason() {
        let agent =
            FakeAgent::start("relay-version-refused", FakeAgentMode::Versioned(AGENT_VERSION));
        let mut relay = RelayUnderTest::start(agent.connector());
        for (id, version) in [(1, "0.2.0"), (2, "0.6.0")] {
            relay.send(id, Kind::Open, &hello_of_listener(version));
            relay.send(id, Kind::Data, &[11]);
            let closed = relay.receive();
            assert_eq!((closed.connection, closed.kind), (id, Kind::Close));
            let reason = String::from_utf8(closed.payload).unwrap();
            assert!(
                reason.contains(AGENT_VERSION) && reason.contains(version),
                "(close reason): expected both versions | received: {reason}"
            );
        }
        // The refusal is not an answer: no client is shown the frame as a reply, and the link
        // carries on for the next one.
        relay.send(3, Kind::Open, &hello_of_listener("0.4.2"));
        relay.send(3, Kind::Data, &[11]);
        assert_eq!(relay.receive().payload, [111]);
    }

    #[test]
    fn a_second_open_of_the_same_id_is_a_broken_link() {
        let agent = FakeAgent::start("relay-reopen", FakeAgentMode::Answer);
        let mut relay = RelayUnderTest::start(agent.connector());
        relay.send(1, Kind::Open, b"");
        relay.send(1, Kind::Open, b"");
        let error = relay.finished.join().unwrap().unwrap_err();
        assert!(error.to_string().contains("expected a new connection id"), "received: {error}");
    }
}
