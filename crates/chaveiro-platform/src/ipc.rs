// SPDX-License-Identifier: GPL-3.0-or-later

//! The local transport: a byte stream between two processes of the same user.
//!
//! On Unix it is a socket in a directory only the user can enter. On Windows it is a named
//! pipe whose access list names the user alone and which refuses remote clients. In both
//! cases the connecting side checks that the listener belongs to the same user before it
//! sends anything, because a pipe name or a `/tmp` path can be taken by someone else first.

use std::fmt;
use std::io::{self, Read, Write};
use std::time::Duration;

use chaveiro_peercred::Peer;

use crate::paths::Endpoint;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
use windows as sys;

#[cfg(unix)]
pub(crate) use unix::{effective_user_id, prepare_private_directory};

/// Whether a client the system reported as running as `peer_user_id` is the user this
/// process runs as. Pass [`Peer::user_id`] of an accepted connection.
///
/// The directory of a Unix socket already keeps other users out, except root, which the
/// permissions do not stop. This is the second check: a connection from another user,
/// including root, is not served. A user the system did not report is no match.
///
/// On Windows the pipe's access list names the current user alone, so no other account
/// can open it, and [`Peer::user_id`] has no user id to compare: this is always true.
#[must_use]
pub fn is_this_user(peer_user_id: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        peer_user_id == Some(effective_user_id())
    }
    #[cfg(windows)]
    {
        let _ = peer_user_id;
        true
    }
}

/// How long a listener pauses after it could not accept a client, as with no file descriptor
/// or handle left. The client still waits, so the next attempt would fail at once, and a loop
/// of them would keep a processor busy for as long as the shortage lasts.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(200);

/// Accepts connections on an [`Endpoint`].
#[derive(Debug)]
pub struct Listener {
    inner: sys::Listener,
}

impl Listener {
    /// Starts listening.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::AddrInUse`] when something already listens there, and
    /// [`io::ErrorKind::Unsupported`] for an endpoint of another system's kind.
    pub fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        sys::Listener::bind(endpoint).map(|inner| Self { inner })
    }

    /// Waits for the next client. After an error that is neither
    /// [`io::ErrorKind::BrokenPipe`] nor [`io::ErrorKind::Interrupted`] the listener pauses, so
    /// a caller may go on to the next client at once.
    pub fn accept(&self) -> io::Result<Stream> {
        self.inner.accept().map(|inner| Stream { inner })
    }

    /// Stops listening while the listener is still shared: frees the endpoint for the
    /// next [`Listener::bind`] and makes [`Listener::accept`], pending or later, fail with
    /// [`io::ErrorKind::BrokenPipe`]. Connections already accepted stay open; on Windows
    /// the name is only free once they are closed too.
    pub fn close(&self) {
        self.inner.close();
    }
}

/// The process that holds a pipe name, as far as it can be told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeHolder {
    /// Its process id, as the kernel recorded it for the pipe.
    pub process_id: u32,
    /// The file name of its program, when the system tells it.
    pub program: Option<String>,
}

impl fmt::Display for PipeHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.program {
            Some(program) => write!(f, "{program} (PID {})", self.process_id),
            None => write!(f, "the program with PID {}", self.process_id),
        }
    }
}

/// Who holds the pipe `endpoint` names, told without sending the holder anything. `None`
/// where nobody does, where the pipe cannot be opened (another user's, or every instance
/// taken) and on systems without named pipes.
#[must_use]
pub fn pipe_holder(endpoint: &Endpoint) -> Option<PipeHolder> {
    #[cfg(windows)]
    {
        let process_id = sys::server_process_id(endpoint)?;
        let program = crate::agent_process::program_name_of(process_id);
        Some(PipeHolder { process_id, program })
    }
    #[cfg(unix)]
    {
        let _ = endpoint;
        None
    }
}

/// How long [`Stream::connect`] waits for a listener that takes no connection: one that
/// hangs with every pipe instance taken (Windows) or its queue full (Unix).
pub const CONNECT_WAIT: Duration = Duration::from_secs(10);

/// A listener that takes no connection, as a hung one leaves its endpoint: every later
/// connect waits (Windows, Linux) or is refused at once (macOS). Test support, for the
/// tests of a caller's limit.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct HungListener {
    _inner: sys::HungListener,
}

#[cfg(any(test, feature = "test-support"))]
impl HungListener {
    /// Listens on `endpoint` and takes all the room there is for a connection.
    ///
    /// # Errors
    ///
    /// Those of [`Listener::bind`], and of the connection that fills a named pipe.
    pub fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        sys::HungListener::bind(endpoint).map(|inner| Self { _inner: inner })
    }
}

/// One connection.
#[derive(Debug)]
pub struct Stream {
    inner: sys::Stream,
}

impl Stream {
    /// Connects to a listener owned by the current user, waiting at most [`CONNECT_WAIT`]
    /// for it to take the connection.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::NotFound`] or [`io::ErrorKind::ConnectionRefused`] when nothing
    /// listens, [`io::ErrorKind::PermissionDenied`] when the listener belongs to another
    /// user, and [`io::ErrorKind::TimedOut`] when it took no connection in time.
    pub fn connect(endpoint: &Endpoint) -> io::Result<Self> {
        Self::connect_within(endpoint, CONNECT_WAIT)
    }

    /// [`Stream::connect`], waiting at most `wait`: for a caller with a deadline of its
    /// own. A zero `wait` gives a busy listener no time.
    ///
    /// # Errors
    ///
    /// Those of [`Stream::connect`].
    pub fn connect_within(endpoint: &Endpoint, wait: Duration) -> io::Result<Self> {
        sys::Stream::connect(endpoint, wait).map(|inner| Self { inner })
    }

    /// Identifies the process on the other end. Call it on an accepted connection, right
    /// after accepting.
    pub fn peer(&self) -> io::Result<Peer> {
        self.inner.peer()
    }

    /// The process id of the listener, on a connected client end, as the kernel recorded
    /// it: the creator of the pipe instance on Windows, the process that called `listen`
    /// on Linux (`SO_PEERCRED`). Nothing the listener says is involved.
    ///
    /// # Errors
    ///
    /// The error of the system call, and [`io::ErrorKind::Unsupported`] on Unixes other
    /// than Linux.
    pub(crate) fn listener_process_id(&self) -> io::Result<u32> {
        self.inner.listener_process_id()
    }

    /// Whether the other end has closed the connection, checked without reading.
    ///
    /// A request that waits on the user polls this, so a dialog does not outlive the
    /// client that asked for it.
    #[must_use]
    pub fn peer_has_hung_up(&self) -> bool {
        self.inner.peer_has_hung_up()
    }

    /// Whether a read would return at once: bytes are waiting, or the other end closed
    /// the connection or broke it. A conversation that also watches a clock polls this
    /// instead of blocking in a read.
    #[must_use]
    pub fn input_waiting(&self) -> bool {
        self.inner.input_waiting()
    }

    /// A handle that ends this stream's I/O from another thread. See [`Interrupter`].
    ///
    /// # Errors
    ///
    /// The system could not duplicate the socket or pipe handle.
    pub fn interrupter(&self) -> io::Result<Interrupter> {
        self.inner.interrupter().map(|inner| Interrupter { inner })
    }
}

/// Ends the I/O of one [`Stream`] from another thread.
///
/// A thread blocked reading a connection whose peer stays silent cannot be woken by
/// dropping the stream: the thread owns it. [`Interrupter::interrupt`] makes the read or
/// write in progress fail, and every later one, with [`io::ErrorKind::ConnectionAborted`].
///
/// The interrupter holds a duplicate of the connection, so the peer sees it closed only
/// once both the stream and its interrupters are dropped.
#[derive(Debug)]
pub struct Interrupter {
    inner: sys::Interrupter,
}

impl Interrupter {
    /// Makes the stream's pending and later I/O fail. Calling it again changes nothing.
    pub fn interrupt(&self) {
        self.inner.interrupt();
    }
}

/// The error of any I/O on a stream after [`Interrupter::interrupt`].
fn interrupted_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "(stream): expected an open connection | received: interrupted by this process",
    )
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Connects to the Unix socket at `path`, waiting at most `wait` for a listener whose queue
/// of connections is full, as one that hangs leaves it. Unlike [`Stream::connect`] it does
/// not check who listens: for a program that probes a socket it made itself.
///
/// # Errors
///
/// [`io::ErrorKind::TimedOut`] when the listener took no connection within `wait`, naming
/// the path; otherwise the error of `connect`, such as [`io::ErrorKind::NotFound`] or
/// [`io::ErrorKind::ConnectionRefused`] when nothing listens.
#[cfg(unix)]
pub fn connect_unix_socket(
    path: &std::path::Path,
    wait: Duration,
) -> io::Result<std::os::unix::net::UnixStream> {
    unix::connect_socket(path, wait)
}

/// The error of a connection the listener at `endpoint` did not take within `wait`;
/// `received` says what stood in the way.
fn connect_timed_out(endpoint: &Endpoint, wait: Duration, received: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "(endpoint {endpoint}): expected the listener to take a connection within {}s | \
             received: {received}",
            wait.as_secs_f32()
        ),
    )
}

/// The error for an endpoint this system cannot serve.
fn unsupported_endpoint(endpoint: &Endpoint, expected: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("(endpoint): expected {expected} | received: {endpoint}"),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;

    /// An endpoint no other test or process uses.
    pub(crate) fn unique_endpoint(label: &str) -> Endpoint {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "chaveiro-test-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        if cfg!(windows) {
            Endpoint::NamedPipe(name)
        } else {
            Endpoint::UnixSocket(
                crate::paths::Paths::sandbox_base_directory().join(name).join("test.sock"),
            )
        }
    }

    pub(crate) fn remove(endpoint: &Endpoint) {
        if let Endpoint::UnixSocket(path) = endpoint
            && let Some(directory) = path.parent()
        {
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    pub(crate) fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "(wait): expected {what} within 5s | received: timeout"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn bytes_travel_both_ways_and_the_peer_is_this_process() {
        let endpoint = unique_endpoint("echo");
        let listener = Listener::bind(&endpoint).unwrap();

        let client = thread::spawn({
            let endpoint = endpoint.clone();
            move || {
                let mut stream = Stream::connect(&endpoint).unwrap();
                stream.write_all(b"ping").unwrap();
                let mut reply = [0_u8; 4];
                stream.read_exact(&mut reply).unwrap();
                reply
            }
        });

        let mut server = listener.accept().unwrap();
        assert_eq!(server.peer().unwrap().process_id(), std::process::id());
        let mut request = [0_u8; 4];
        server.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        server.write_all(b"pong").unwrap();
        assert_eq!(&client.join().unwrap(), b"pong");
        remove(&endpoint);
    }

    #[test]
    fn the_peer_of_a_connection_to_this_process_is_this_user() {
        let endpoint = unique_endpoint("same-user");
        let listener = Listener::bind(&endpoint).unwrap();
        let _client = Stream::connect(&endpoint).unwrap();
        let server = listener.accept().unwrap();
        let peer = server.peer().unwrap();
        assert!(
            is_this_user(peer.user_id()),
            "(peer user): expected this user to match itself | received: {:?}",
            peer.user_id()
        );
        remove(&endpoint);
    }

    #[test]
    #[cfg(unix)]
    fn another_user_or_none_reported_is_not_this_user() {
        let own = effective_user_id();
        assert!(is_this_user(Some(own)));
        // Root is refused too, unless this process is root.
        for other in [own.wrapping_add(1), if own == 0 { 1 } else { 0 }] {
            assert!(!is_this_user(Some(other)), "(user {other}): expected a refusal");
        }
        assert!(!is_this_user(None), "(no user reported): expected a refusal");
    }

    #[test]
    #[cfg(windows)]
    fn on_windows_the_pipes_access_list_decides_so_every_peer_it_admits_is_this_user() {
        assert!(is_this_user(None));
    }

    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn client_names_the_listener_process_before_any_accept() {
        let endpoint = unique_endpoint("listener-pid");
        let listener = Listener::bind(&endpoint).unwrap();
        // Nobody accepts: a listener that hangs looks like this to its clients.
        let client = Stream::connect(&endpoint).unwrap();
        assert_eq!(
            client.listener_process_id().unwrap(),
            std::process::id(),
            "(listener process id): expected this process, which listens"
        );
        drop(listener);
        remove(&endpoint);
    }

    #[test]
    fn several_clients_are_served_one_after_another() {
        let endpoint = unique_endpoint("many");
        let listener = Listener::bind(&endpoint).unwrap();
        let clients: Vec<_> = (0..8_u8)
            .map(|index| {
                let endpoint = endpoint.clone();
                thread::spawn(move || {
                    let mut stream = Stream::connect(&endpoint).unwrap();
                    stream.write_all(&[index]).unwrap();
                    let mut reply = [0_u8; 1];
                    stream.read_exact(&mut reply).unwrap();
                    assert_eq!(reply[0], index + 100);
                })
            })
            .collect();
        for _ in 0..8 {
            let mut server = listener.accept().unwrap();
            let mut request = [0_u8; 1];
            server.read_exact(&mut request).unwrap();
            server.write_all(&[request[0] + 100]).unwrap();
        }
        for client in clients {
            client.join().unwrap();
        }
        remove(&endpoint);
    }

    #[test]
    fn hang_up_is_seen_without_reading() {
        let endpoint = unique_endpoint("hangup");
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint).unwrap();
        let server = listener.accept().unwrap();

        assert!(!server.peer_has_hung_up());
        drop(client);
        wait_until("the server to see the client gone", || server.peer_has_hung_up());
        remove(&endpoint);
    }

    #[test]
    fn input_waiting_is_seen_without_reading_and_so_is_a_hang_up() {
        let endpoint = unique_endpoint("waiting");
        let listener = Listener::bind(&endpoint).unwrap();
        let mut client = Stream::connect(&endpoint).unwrap();
        let mut server = listener.accept().unwrap();

        assert!(!server.input_waiting(), "(silent client): expected nothing waiting");
        client.write_all(b"x").unwrap();
        wait_until("the byte to be waiting", || server.input_waiting());
        let mut byte = [0_u8; 1];
        server.read_exact(&mut byte).unwrap();
        assert!(!server.input_waiting(), "(after the read): expected nothing waiting");

        drop(client);
        wait_until("the hang-up to read at once", || server.input_waiting());
        assert_eq!(server.read(&mut byte).unwrap(), 0, "(closed client): expected end of stream");
        remove(&endpoint);
    }

    #[test]
    fn data_sent_before_closing_is_still_readable() {
        let endpoint = unique_endpoint("drain");
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint).unwrap();
        let mut server = listener.accept().unwrap();
        server.write_all(b"last words").unwrap();
        drop(server);

        let mut client = client;
        let mut received = Vec::new();
        client.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"last words");
        remove(&endpoint);
    }

    #[test]
    fn second_listener_on_the_same_endpoint_is_refused() {
        let endpoint = unique_endpoint("taken");
        let _listener = Listener::bind(&endpoint).unwrap();
        let error = Listener::bind(&endpoint).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "received: {error}");
        remove(&endpoint);
    }

    #[test]
    fn connecting_to_nothing_fails_as_not_found_or_refused() {
        let endpoint = unique_endpoint("nobody");
        let error = Stream::connect(&endpoint).unwrap_err();
        assert!(
            matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused),
            "(connect error): expected NotFound | ConnectionRefused | received: {error:?}"
        );
    }

    // Not on macOS, which refuses a connect to a full queue at once.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn connect_within_gives_up_on_a_hung_listener_at_the_callers_limit() {
        let endpoint = unique_endpoint("hung-limit");
        let hung = HungListener::bind(&endpoint).unwrap();

        for wait in [Duration::from_millis(300), Duration::ZERO] {
            let (answer, answered) = std::sync::mpsc::channel();
            let target = endpoint.clone();
            let started = Instant::now();
            thread::spawn(move || answer.send(Stream::connect_within(&target, wait).map(drop)));
            let error = answered
                .recv_timeout(Duration::from_secs(5))
                .unwrap_or_else(|_| {
                    panic!("(connect_within {wait:?}): expected an answer within 5s")
                })
                .unwrap_err();

            assert_eq!(
                error.kind(),
                io::ErrorKind::TimedOut,
                "(connect_within {wait:?} to a hung listener): received: {error:?}"
            );
            assert!(
                started.elapsed() >= wait,
                "(connect_within {wait:?}): expected the whole wait | received: {:?}",
                started.elapsed()
            );
        }
        drop(hung);
        remove(&endpoint);
    }

    #[test]
    fn endpoint_of_the_other_systems_kind_is_unsupported() {
        let foreign = if cfg!(windows) {
            Endpoint::UnixSocket("/run/user/1000/chaveiro/agent.sock".into())
        } else {
            Endpoint::NamedPipe("chaveiro-test".into())
        };
        assert_eq!(Listener::bind(&foreign).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(Stream::connect(&foreign).unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    /// A connected pair whose client never writes: a read on the server end blocks.
    fn silent_pair(label: &str) -> (Endpoint, Listener, Stream, Stream) {
        let endpoint = unique_endpoint(label);
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint).unwrap();
        let server = listener.accept().unwrap();
        (endpoint, listener, client, server)
    }

    fn assert_interrupted<T: fmt::Debug>(what: &str, result: io::Result<T>) {
        let error = result.expect_err("expected the I/O to fail");
        assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionAborted,
            "({what}): expected ConnectionAborted | received: {error:?}"
        );
    }

    #[test]
    fn interrupt_ends_a_blocked_read_and_every_later_one() {
        let (endpoint, _listener, _client, server) = silent_pair("interrupt");
        let interrupter = server.interrupter().unwrap();
        let (started, blocked) = std::sync::mpsc::channel();
        let reader = thread::spawn(move || {
            let mut server = server;
            started.send(()).unwrap();
            let mut byte = [0_u8; 1];
            let result = server.read(&mut byte);
            (result, server)
        });
        blocked.recv().unwrap();
        // Give the reader time to enter the system call; the interrupt must work either way.
        thread::sleep(Duration::from_millis(50));

        let interrupted_at = Instant::now();
        interrupter.interrupt();
        let (result, mut server) = reader.join().unwrap();
        assert!(
            interrupted_at.elapsed() < Duration::from_secs(2),
            "(blocked read): expected it to end within 2s | received: {:?}",
            interrupted_at.elapsed()
        );
        assert_interrupted("pending read", result);
        assert_interrupted("later read", server.read(&mut [0_u8; 1]));
        assert_interrupted("later write", server.write(b"x"));
        // A second call is harmless.
        interrupter.interrupt();
        remove(&endpoint);
    }

    #[test]
    fn interrupt_before_any_io_makes_the_first_read_fail_at_once() {
        let (endpoint, _listener, _client, mut server) = silent_pair("interrupt-early");
        server.interrupter().unwrap().interrupt();
        assert_interrupted("first read", server.read(&mut [0_u8; 1]));
        remove(&endpoint);
    }

    #[test]
    fn peer_sees_the_hang_up_once_the_interrupted_stream_is_gone() {
        let (endpoint, _listener, client, server) = silent_pair("interrupt-hangup");
        let interrupter = server.interrupter().unwrap();
        interrupter.interrupt();
        drop(server);
        drop(interrupter);
        wait_until("the client to see the server gone", || client.peer_has_hung_up());
        remove(&endpoint);
    }

    #[test]
    fn endpoint_is_free_again_after_the_listener_is_dropped() {
        let endpoint = unique_endpoint("rebind");
        drop(Listener::bind(&endpoint).unwrap());
        let listener = Listener::bind(&endpoint).unwrap();
        let _client = Stream::connect(&endpoint).unwrap();
        listener.accept().unwrap();
        remove(&endpoint);
    }
}
