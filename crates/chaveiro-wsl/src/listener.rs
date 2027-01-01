// SPDX-License-Identifier: GPL-3.0-or-later

//! The listener: the WSL side of the bridge.
//!
//! It owns a private Unix socket for `ssh` and one long-lived relay, a Windows program
//! started through WSL interop. Starting one costs tens of milliseconds, so every client
//! shares it: the listener gives each connection an id and carries it over the relay's
//! standard input and output.
//!
//! The relay starts with the listener, so the first `ssh` does not wait for it. A relay
//! that ends (the agent's session logged off, the process killed) fails the connections it
//! carried, and the next client starts a new one.
//!
//! The agent sees the relay, not the client, on its pipe. So the listener reads the client
//! from its socket and sends it ahead of the first request, as a hello.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use chaveiro_core::wsl_hello::{HELLO_VERSION, Hello, HelloProcess, MAX_HELLO_ANCESTORS};
use chaveiro_peercred::{Peer, ProcessInfo};
use chaveiro_platform::ipc::{Interrupter, Listener, Stream};
use chaveiro_ssh_parse::read_frame;

use crate::link::{self, Kind};
use crate::write_frame;

/// Clients served at once, as many as the agent itself serves.
pub const MAX_CLIENTS: usize = 128;

/// How often a client waiting for its reply is checked for having hung up.
const HANG_UP_POLL: Duration = Duration::from_millis(50);

/// The two ends of a relay's link, and the process behind them.
pub struct RelayLink {
    /// The relay's standard output.
    pub reader: Box<dyn Read + Send>,
    /// The relay's standard input.
    pub writer: Box<dyn Write + Send>,
    /// The relay itself.
    pub process: Box<dyn RelayProcess>,
}

/// A started relay.
pub trait RelayProcess: Send {
    /// Ends the relay if it still runs, and waits for it.
    fn end(&mut self);
}

/// Starts a relay.
pub type Spawner = dyn Fn() -> io::Result<RelayLink> + Send + Sync;

/// Where a component's warnings go: standard error, or a test's record.
pub type Report = dyn Fn(&str) + Send + Sync;

/// What a client thread gets back for its connection.
enum Reply {
    /// The reply to its request.
    Data(Vec<u8>),
    /// The relay closed the connection, with the reason.
    Close(String),
}

/// A client connection carried over a relay.
struct Client {
    replies: Sender<Reply>,
    /// Ends the client's socket when the relay dies while the client is idle.
    socket: Interrupter,
}

/// One running relay.
struct ActiveRelay {
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    /// `None` once the relay has ended: nothing can join it any more.
    clients: Mutex<Option<HashMap<u32, Client>>>,
    process: Mutex<Box<dyn RelayProcess>>,
    /// Set by [`Bridge::stop`]: the relay ends because it was asked to, not worth a report.
    stopped: AtomicBool,
}

impl ActiveRelay {
    fn is_alive(&self) -> bool {
        self.clients.lock().unwrap_or_else(PoisonError::into_inner).is_some()
    }

    /// Adds a client. False when the relay ended in the meantime.
    fn join(&self, id: u32, client: Client) -> bool {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        clients.as_mut().map(|clients| clients.insert(id, client)).is_some()
    }

    fn leave(&self, id: u32) {
        if let Some(clients) = self.clients.lock().unwrap_or_else(PoisonError::into_inner).as_mut()
        {
            clients.remove(&id);
        }
    }

    fn send(&self, id: u32, kind: Kind, payload: &[u8]) -> io::Result<()> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let writer = writer.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "the relay has been stopped")
        })?;
        link::write_message(writer, id, kind, payload)
    }

    /// Hands a message from the relay to its client. A connection the client already left
    /// is not an error: its close crossed this message.
    fn deliver(&self, id: u32, reply: Reply) {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(clients) = clients.as_mut() else { return };
        if matches!(reply, Reply::Close(_)) {
            if let Some(client) = clients.remove(&id) {
                let _ = client.replies.send(reply);
            }
        } else if let Some(client) = clients.get(&id) {
            let _ = client.replies.send(reply);
        }
    }

    /// Marks the relay ended and fails every client on it: a waiting client sees its
    /// channel close, an idle one its socket.
    fn end(&self) {
        let clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner).take();
        for client in clients.into_iter().flat_map(HashMap::into_values) {
            client.socket.interrupt();
        }
        // The process before its input: a relay that hangs with a full pipe keeps the client
        // that writes to it in `send`, holding the writer, until the process is gone.
        self.process.lock().unwrap_or_else(PoisonError::into_inner).end();
        self.writer.lock().unwrap_or_else(PoisonError::into_inner).take();
    }
}

/// The listener's state: the relay in use and the clients it carries.
pub struct Bridge {
    spawn_relay: Box<Spawner>,
    distribution: Option<String>,
    report: Box<Report>,
    current: Mutex<Option<Arc<ActiveRelay>>>,
    next_id: AtomicU32,
    /// The last line reported, so a failure that every client meets is told once.
    last_report: Mutex<Option<String>>,
}

/// How a client's wait for its reply ended.
enum Waited {
    Reply(Vec<u8>),
    Closed(String),
    ClientLeft,
    RelayEnded,
}

impl Bridge {
    /// A bridge that starts relays with `spawn_relay`, names `distribution` in every
    /// hello, and sends its warnings to `report`.
    #[must_use]
    pub fn new(
        spawn_relay: Box<Spawner>,
        distribution: Option<String>,
        report: Box<Report>,
    ) -> Arc<Self> {
        Arc::new(Self {
            spawn_relay,
            distribution,
            report,
            current: Mutex::new(None),
            next_id: AtomicU32::new(1),
            last_report: Mutex::new(None),
        })
    }

    /// Starts the first relay, so the first client does not wait for it.
    ///
    /// # Errors
    ///
    /// The relay could not be started.
    pub fn start(self: &Arc<Self>) -> io::Result<()> {
        self.relay().map(drop)
    }

    /// Ends the relay in use. Its clients fail.
    pub fn stop(&self) {
        let relay = self.current.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(relay) = relay {
            relay.stopped.store(true, Ordering::SeqCst);
            relay.end();
        }
    }

    /// The relay in use, started if there is none or the last one ended.
    fn relay(self: &Arc<Self>) -> io::Result<Arc<ActiveRelay>> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(relay) = current.as_ref().filter(|relay| relay.is_alive()) {
            return Ok(Arc::clone(relay));
        }
        let RelayLink { reader, writer, process } = (self.spawn_relay)()?;
        let relay = Arc::new(ActiveRelay {
            writer: Mutex::new(Some(writer)),
            clients: Mutex::new(Some(HashMap::new())),
            process: Mutex::new(process),
            stopped: AtomicBool::new(false),
        });
        let (bridge, reading) = (Arc::clone(self), Arc::clone(&relay));
        let spawned = thread::Builder::new()
            .name("relay-replies".to_owned())
            .spawn(move || bridge.read_replies(&reading, reader));
        if let Err(error) = spawned {
            relay.end();
            return Err(error);
        }
        *current = Some(Arc::clone(&relay));
        Ok(relay)
    }

    /// Hands the relay's messages to their clients until the relay ends.
    fn read_replies(&self, relay: &ActiveRelay, mut reader: Box<dyn Read + Send>) {
        let why = loop {
            match link::read_message(&mut reader) {
                Ok(Some(message)) => match message.kind {
                    Kind::Data => relay.deliver(message.connection, Reply::Data(message.payload)),
                    Kind::Close => {
                        let reason = String::from_utf8_lossy(&message.payload).into_owned();
                        relay.deliver(message.connection, Reply::Close(reason));
                    }
                    Kind::Open => {
                        break "(relay link): expected data | close from the relay | received: open"
                            .to_owned();
                    }
                },
                Ok(None) => break "the relay exited".to_owned(),
                Err(error) => break error.to_string(),
            }
        };
        relay.end();
        if !relay.stopped.load(Ordering::SeqCst) {
            self.report_once(&format!("{why}; the next client starts a new relay"));
        }
    }

    /// Reports `line`, unless it is the line reported last.
    fn report_once(&self, line: &str) {
        let mut last = self.last_report.lock().unwrap_or_else(PoisonError::into_inner);
        if last.as_deref() != Some(line) {
            (self.report)(line);
            *last = Some(line.to_owned());
        }
    }

    /// Forgets the last report: things work again, and the same failure is worth telling
    /// when it comes back.
    fn clear_report(&self) {
        self.last_report.lock().unwrap_or_else(PoisonError::into_inner).take();
    }

    /// Serves one client of the socket until it leaves or its connection fails.
    pub fn serve_client(self: &Arc<Self>, mut stream: Stream) {
        let hello = hello_of(stream.peer(), self.distribution.clone()).encode().unwrap_or_default();
        let socket = match stream.interrupter() {
            Ok(socket) => socket,
            Err(error) => {
                self.report_once(&format!(
                    "(client socket): expected a handle to interrupt it | received: {error}"
                ));
                return;
            }
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (replies, waiting) = mpsc::channel();
        let relay = match self.relay() {
            Ok(relay) if relay.join(id, Client { replies, socket }) => relay,
            Ok(_) => return,
            Err(error) => {
                self.report_once(&format!(
                    "(relay): expected it to start | received: {error}; the client was turned away"
                ));
                return;
            }
        };
        if relay.send(id, Kind::Open, &hello).is_err() {
            relay.leave(id);
            return;
        }

        let mut body = Vec::new();
        let client_left = loop {
            if !matches!(read_frame(&mut stream, &mut body), Ok(true)) {
                break true;
            }
            if relay.send(id, Kind::Data, &body).is_err() {
                break false;
            }
            match wait_for_reply(&waiting, &stream) {
                Waited::Reply(reply) => {
                    self.clear_report();
                    if write_frame(&mut stream, &reply).is_err() {
                        break true;
                    }
                }
                Waited::Closed(reason) => {
                    self.report_once(&reason);
                    break false;
                }
                Waited::ClientLeft => break true,
                Waited::RelayEnded => break false,
            }
        };
        relay.leave(id);
        if client_left {
            // The relay drops its pipe to the agent, which closes a dialog still open.
            let _ = relay.send(id, Kind::Close, &[]);
        }
    }
}

/// Waits for the reply to the request in flight, watching the client while it waits.
fn wait_for_reply(waiting: &Receiver<Reply>, stream: &Stream) -> Waited {
    loop {
        match waiting.recv_timeout(HANG_UP_POLL) {
            Ok(Reply::Data(reply)) => return Waited::Reply(reply),
            Ok(Reply::Close(reason)) => return Waited::Closed(reason),
            Err(RecvTimeoutError::Timeout) => {
                if stream.peer_has_hung_up() {
                    return Waited::ClientLeft;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return Waited::RelayEnded,
        }
    }
}

/// The hello for a client: its process and ancestors as the kernel reports them, the
/// directory the client works in, and the distribution. A client that cannot be read gets a
/// hello with the distribution only.
///
/// The directory is read for every client: the listener sees a connection before it sees
/// what the connection asks for, and the hello goes ahead of the first request. It costs one
/// `readlink` of `/proc/<pid>/cwd`; the daemon shows it only when the request is a signature.
#[must_use]
pub fn hello_of(peer: io::Result<Peer>, distribution: Option<String>) -> Hello {
    let process = peer.and_then(|peer| peer.process());
    let (process, ancestors) = match process {
        Ok(process) => {
            let ancestors = process.ancestors(MAX_HELLO_ANCESTORS);
            let programs = programs_of_the_user(&ancestors);
            let client = HelloProcess {
                working_directory: process
                    .working_directory()
                    .ok()
                    .map(|directory| directory.to_string_lossy().into_owned()),
                ..claim(&process)
            };
            (Some(client), programs.iter().map(claim).collect())
        }
        Err(_) => (None, Vec::new()),
    };
    Hello {
        version: HELLO_VERSION,
        distribution,
        // The agent holds this against its own: two releases apart, it refuses.
        listener_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        process,
        ancestors,
    }
    .sanitized()
}

/// Whether a process name is one of WSL's own: the processes that start a session
/// (`init`, `init-systemd(Ubuntu)`, `SessionLeader`, `Relay(123)`), not a program.
fn is_wsl_plumbing(name: &str) -> bool {
    name == "init"
        || name == "SessionLeader"
        || name.starts_with("init-systemd(")
        || name.starts_with("Relay(")
}

/// The ancestors, nearest first, up to where WSL's own processes begin. Those say
/// nothing in a dialog, and every shell of a session shares them, so a burst grant must
/// not reach a requester through one.
fn programs_of_the_user(ancestors: &[ProcessInfo]) -> &[ProcessInfo] {
    let end = ancestors
        .iter()
        .position(|ancestor| is_wsl_plumbing(&ancestor.name))
        .unwrap_or(ancestors.len());
    ancestors.get(..end).unwrap_or(ancestors)
}

fn claim(process: &ProcessInfo) -> HelloProcess {
    HelloProcess {
        pid: process.process_id,
        name: process.name.clone(),
        executable: process.executable.as_ref().map(|path| path.display().to_string()),
        start_time: process.start_time,
        process_group: process.process_group_id,
        session: process.session_id,
        has_terminal: process.has_controlling_terminal,
        working_directory: None,
    }
}

/// Counts a client for as long as it is served.
struct ClientSlot(Arc<AtomicUsize>);

impl ClientSlot {
    fn take(active: &Arc<AtomicUsize>) -> Option<Self> {
        let taken = active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_CLIENTS).then_some(count + 1)
            })
            .is_ok();
        taken.then(|| Self(Arc::clone(active)))
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Accepts clients on `listener` until it fails for good, each on a thread of its own.
pub fn serve_clients(listener: &Listener, bridge: &Arc<Bridge>) -> io::Error {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return error,
            Err(error) => {
                bridge.report_once(&format!("(socket): a client was not accepted: {error}"));
                continue;
            }
        };
        let Some(slot) = ClientSlot::take(&active) else {
            // Dropping the stream turns the client away; ssh says the agent failed.
            bridge.report_once(&format!(
                "(socket): expected fewer than {MAX_CLIENTS} clients | received: one more"
            ));
            continue;
        };
        let serving = Arc::clone(bridge);
        let spawned = thread::Builder::new().name("wsl-client".to_owned()).spawn(move || {
            let _slot = slot;
            serving.serve_client(stream);
        });
        if let Err(error) = spawned {
            bridge.report_once(&format!("(socket): no thread for a client: {error}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{PipeReader, PipeWriter};

    use super::*;
    use crate::relay::{Connector, run_relay};
    use crate::test_support::{
        FakeAgent, FakeAgentMode, RecordingReport, remove_endpoint, unique_endpoint, wait_until,
    };

    /// A relay that runs on a thread of the test process instead of through WSL interop.
    struct InProcessRelay;

    impl RelayProcess for InProcessRelay {
        // The end of its input, which the bridge drops next, is what ends it.
        fn end(&mut self) {}
    }

    fn in_process_relay(connect: Arc<Connector>) -> io::Result<RelayLink> {
        let (relay_input, writer) = io::pipe()?;
        let (reader, relay_output) = io::pipe()?;
        thread::spawn(move || run_relay(relay_input, relay_output, connect));
        Ok(RelayLink {
            reader: Box::new(reader),
            writer: Box::new(writer),
            process: Box::new(InProcessRelay),
        })
    }

    /// A relay that dies without answering, as one killed by a Windows logoff, once it
    /// carries two clients and one of them has sent a request.
    struct DyingRelay;

    impl RelayProcess for DyingRelay {
        fn end(&mut self) {}
    }

    fn dying_relay() -> io::Result<RelayLink> {
        let (mut relay_input, writer): (PipeReader, PipeWriter) = io::pipe()?;
        let (reader, relay_output) = io::pipe()?;
        thread::spawn(move || {
            let _output = relay_output;
            let (mut opened, mut asked) = (0, false);
            while let Ok(Some(message)) = link::read_message(&mut relay_input) {
                match message.kind {
                    Kind::Open => opened += 1,
                    Kind::Data => asked = true,
                    Kind::Close => {}
                }
                if opened >= 2 && asked {
                    return;
                }
            }
        });
        Ok(RelayLink {
            reader: Box::new(reader),
            writer: Box::new(writer),
            process: Box::new(DyingRelay),
        })
    }

    /// A relay that reads nothing, as a suspended one, until it is killed.
    struct HungRelay {
        unread_input: Option<PipeReader>,
        _output: PipeWriter,
    }

    impl RelayProcess for HungRelay {
        fn end(&mut self) {
            self.unread_input.take();
        }
    }

    /// Regression: stopping the bridge waited for the writer, which a client blocked on the
    /// full pipe of a hung relay held for ever.
    #[test]
    fn stopping_ends_a_relay_that_hangs_with_a_client_writing_to_it() {
        let bridge = Bridge::new(
            Box::new(|| {
                let (unread_input, writer) = io::pipe()?;
                let (reader, output) = io::pipe()?;
                Ok(RelayLink {
                    reader: Box::new(reader),
                    writer: Box::new(writer),
                    process: Box::new(HungRelay {
                        unread_input: Some(unread_input),
                        _output: output,
                    }),
                })
            }),
            None,
            RecordingReport::default().sink(),
        );
        let relay = bridge.relay().unwrap();
        let writing = Arc::clone(&relay);
        let client = thread::spawn(move || {
            // No pipe holds this much, so the write blocks.
            let frame = vec![0; chaveiro_ssh_parse::MAX_FRAME_LENGTH];
            loop {
                if let Err(error) = writing.send(1, Kind::Data, &frame) {
                    return error;
                }
            }
        });
        wait_until("the client to hold the writer", || relay.writer.try_lock().is_err());
        let (stopped, stop_returned) = mpsc::channel();
        let stopping = Arc::clone(&bridge);
        thread::spawn(move || {
            stopping.stop();
            let _ = stopped.send(());
        });
        assert!(
            stop_returned.recv_timeout(Duration::from_secs(10)).is_ok(),
            "(Bridge::stop): expected it to return with the relay hung | received: still waiting"
        );
        let error = client.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "(client): received: {error}");
    }

    /// A listener socket served by `bridge`, as the binary sets it up.
    struct ServedSocket {
        endpoint: chaveiro_platform::paths::Endpoint,
    }

    impl ServedSocket {
        fn start(label: &str, bridge: &Arc<Bridge>) -> Self {
            let endpoint = unique_endpoint(label);
            let listener = Listener::bind(&endpoint).unwrap();
            let bridge = Arc::clone(bridge);
            thread::spawn(move || serve_clients(&listener, &bridge));
            Self { endpoint }
        }

        fn connect(&self) -> Stream {
            Stream::connect(&self.endpoint).unwrap()
        }
    }

    impl Drop for ServedSocket {
        fn drop(&mut self) {
            remove_endpoint(&self.endpoint);
        }
    }

    fn request(stream: &mut Stream, body: &[u8]) -> io::Result<Vec<u8>> {
        write_frame(stream, body)?;
        let mut reply = Vec::new();
        if read_frame(stream, &mut reply)? {
            Ok(reply)
        } else {
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed without a reply"))
        }
    }

    #[test]
    fn a_client_is_answered_through_the_relay_and_introduced_by_its_hello() {
        let agent = FakeAgent::start("listener-agent", FakeAgentMode::Answer);
        let connect = agent.connector();
        let report = RecordingReport::default();
        let bridge = Bridge::new(
            Box::new(move || in_process_relay(Arc::clone(&connect))),
            Some("TestDistro".to_owned()),
            report.sink(),
        );
        bridge.start().unwrap();
        let socket = ServedSocket::start("listener-socket", &bridge);

        let mut client = socket.connect();
        assert_eq!(request(&mut client, &[11]).unwrap(), [111]);
        assert_eq!(request(&mut client, &[13, 9]).unwrap(), [113, 9]);
        let mut second = socket.connect();
        assert_eq!(request(&mut second, &[11]).unwrap(), [111]);

        let hellos = agent.decoded_hellos();
        assert_eq!(hellos.len(), 2, "(hellos): expected one per client | received: {hellos:?}");
        assert_eq!(hellos[0].distribution.as_deref(), Some("TestDistro"));
        let client_process = hellos[0].process.clone().unwrap();
        assert_eq!(client_process.pid, std::process::id(), "(hello): expected this process");
        assert!(report.lines().is_empty(), "received: {:?}", report.lines());
    }

    #[test]
    fn a_client_that_hangs_up_on_a_pending_request_reaches_the_agent() {
        let agent = FakeAgent::start("listener-hang-up-agent", FakeAgentMode::Silent);
        let connect = agent.connector();
        let bridge = Bridge::new(
            Box::new(move || in_process_relay(Arc::clone(&connect))),
            None,
            RecordingReport::default().sink(),
        );
        let socket = ServedSocket::start("listener-hang-up", &bridge);

        let mut client = socket.connect();
        write_frame(&mut client, &[13]).unwrap();
        wait_until("the request to reach the agent", || agent.requests().len() == 1);
        drop(client);
        wait_until("the agent to see the client gone", || agent.hang_ups() == 1);
    }

    #[test]
    fn a_relay_that_dies_fails_its_clients_and_the_next_client_gets_a_new_one() {
        let agent = FakeAgent::start("listener-respawn-agent", FakeAgentMode::Answer);
        let connect = agent.connector();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counting = Arc::clone(&spawned);
        let report = RecordingReport::default();
        let bridge = Bridge::new(
            Box::new(move || {
                if counting.fetch_add(1, Ordering::SeqCst) == 0 {
                    dying_relay()
                } else {
                    in_process_relay(Arc::clone(&connect))
                }
            }),
            None,
            report.sink(),
        );
        bridge.start().unwrap();
        let socket = ServedSocket::start("listener-respawn", &bridge);

        let mut idle = socket.connect();
        let mut asking = socket.connect();
        let error = request(&mut asking, &[11]).unwrap_err();
        assert!(
            matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset),
            "(client of the dead relay): expected its connection closed | received: {error:?}"
        );
        // The idle client is closed too, not left waiting on a relay that is gone.
        let mut rest = Vec::new();
        assert_eq!(idle.read_to_end(&mut rest).unwrap_or(0), 0);

        let mut next = socket.connect();
        assert_eq!(request(&mut next, &[11]).unwrap(), [111]);
        assert_eq!(spawned.load(Ordering::SeqCst), 2);
        assert_eq!(report.lines(), ["the relay exited; the next client starts a new relay"]);
    }

    #[test]
    fn stopping_closes_the_clients_and_reports_nothing() {
        let agent = FakeAgent::start("listener-stop-agent", FakeAgentMode::Answer);
        let connect = agent.connector();
        let report = RecordingReport::default();
        let bridge = Bridge::new(
            Box::new(move || in_process_relay(Arc::clone(&connect))),
            None,
            report.sink(),
        );
        let socket = ServedSocket::start("listener-stop", &bridge);
        let mut client = socket.connect();
        assert_eq!(request(&mut client, &[11]).unwrap(), [111]);

        bridge.stop();
        let mut rest = Vec::new();
        assert_eq!(client.read_to_end(&mut rest).unwrap_or(0), 0);
        // The relay's reader notices the end on its own thread; give it the time to.
        thread::sleep(Duration::from_millis(200));
        assert!(report.lines().is_empty(), "received: {:?}", report.lines());
    }

    #[test]
    fn an_agent_that_is_not_running_is_reported_once_for_many_clients() {
        let connect: Arc<Connector> =
            Arc::new(|| Err(io::Error::new(io::ErrorKind::NotFound, "no pipe")));
        let report = RecordingReport::default();
        let bridge = Bridge::new(
            Box::new(move || in_process_relay(Arc::clone(&connect))),
            None,
            report.sink(),
        );
        let socket = ServedSocket::start("listener-no-agent", &bridge);
        for _ in 0..3 {
            let mut client = socket.connect();
            assert!(request(&mut client, &[11]).is_err(), "(client): expected no reply");
        }
        assert_eq!(
            report.lines(),
            ["(agent's WSL pipe): expected a chaveiro agent listening | received: no pipe"]
        );
    }

    #[test]
    fn a_relay_that_cannot_start_turns_clients_away_with_one_report() {
        let report = RecordingReport::default();
        let bridge = Bridge::new(
            Box::new(|| Err(io::Error::new(io::ErrorKind::NotFound, "no such program"))),
            None,
            report.sink(),
        );
        assert!(bridge.start().is_err());
        let socket = ServedSocket::start("listener-no-relay", &bridge);
        for _ in 0..2 {
            let mut client = socket.connect();
            let mut rest = Vec::new();
            assert_eq!(client.read_to_end(&mut rest).unwrap_or(0), 0);
        }
        assert_eq!(
            report.lines(),
            [
                "(relay): expected it to start | received: no such program; the client was turned away"
            ]
        );
    }

    #[test]
    fn the_hello_names_a_readable_client_and_the_distribution_only_otherwise() {
        let endpoint = unique_endpoint("listener-hello");
        let listener = Listener::bind(&endpoint).unwrap();
        let _client = Stream::connect(&endpoint).unwrap();
        let accepted = listener.accept().unwrap();

        let hello = hello_of(accepted.peer(), Some("Ubuntu".to_owned()));
        assert_eq!(hello.version, HELLO_VERSION);
        assert_eq!(hello.distribution.as_deref(), Some("Ubuntu"));
        // Every hello says which release of the listener wrote it, readable or not.
        assert_eq!(hello.listener_version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        let process = hello.process.unwrap();
        assert_eq!(process.pid, std::process::id());
        assert!(!process.name.is_empty());
        assert!(process.session.is_some(), "(client's session): expected one | received: none");
        assert_eq!(process.has_terminal.is_some(), cfg!(unix), "(client's terminal)");
        assert!(hello.ancestors.len() <= MAX_HELLO_ANCESTORS);
        // Only the client carries its directory, not the programs that started it.
        let folder =
            process.working_directory.expect("expected the client's directory | received: none");
        assert_eq!(
            std::path::Path::new(&folder).canonicalize().unwrap(),
            std::env::current_dir().unwrap().canonicalize().unwrap(),
            "(hello directory): expected this process's current directory"
        );
        assert!(hello.ancestors.iter().all(|ancestor| ancestor.working_directory.is_none()));

        let unreadable = hello_of(Err(io::Error::other("gone")), None);
        assert_eq!(
            unreadable,
            Hello {
                version: HELLO_VERSION,
                listener_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                ..Hello::default()
            }
        );
        remove_endpoint(&endpoint);
    }

    fn process_named(process_id: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            process_id,
            parent_process_id: None,
            name: name.to_owned(),
            executable: None,
            command_line: None,
            start_time: None,
            process_group_id: None,
            session_id: None,
            has_controlling_terminal: None,
        }
    }

    /// Regression: a request from a shell was shown as asked by `Relay(8)` and
    /// `SessionLeader`, and every shell of the session shared those as ancestors.
    #[test]
    fn ancestors_end_where_the_processes_of_wsl_itself_begin() {
        let ancestors = [
            process_named(40, "git"),
            process_named(30, "bash"),
            process_named(9, "Relay(8)"),
            process_named(8, "SessionLeader"),
            process_named(2, "init-systemd(Ub"),
        ];
        let names: Vec<&str> =
            programs_of_the_user(&ancestors).iter().map(|process| process.name.as_str()).collect();
        assert_eq!(names, ["git", "bash"]);

        let from_systemd = [process_named(30, "tmux"), process_named(1, "systemd")];
        assert_eq!(programs_of_the_user(&from_systemd).len(), 2);
        assert!(programs_of_the_user(&[process_named(1, "init")]).is_empty());
        for name in ["init", "SessionLeader", "init-systemd(Ubuntu)", "Relay(123)"] {
            assert!(is_wsl_plumbing(name), "({name}): expected a process of WSL itself");
        }
        for name in ["initramfs-tool", "relay", "bash"] {
            assert!(!is_wsl_plumbing(name), "({name}): expected a program of the user");
        }
    }

    #[test]
    fn client_slots_are_limited_and_returned() {
        let active = Arc::new(AtomicUsize::new(MAX_CLIENTS - 1));
        let last = ClientSlot::take(&active).unwrap();
        assert!(ClientSlot::take(&active).is_none());
        drop(last);
        assert_eq!(active.load(Ordering::Acquire), MAX_CLIENTS - 1);
    }
}
