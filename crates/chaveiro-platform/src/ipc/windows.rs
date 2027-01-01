// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: a named pipe only its owner can open.
//!
//! The default security of a named pipe lets every user on the machine read from it, and
//! a pipe name is taken by whoever creates it first. So the listener creates the pipe
//! with an access list naming the current user alone and rejects remote clients, and the
//! connecting side checks who owns the pipe it reached before sending anything.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chaveiro_peercred::Peer;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, ERROR_SUCCESS, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    EqualSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS,
    SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::IO::CancelIoEx;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe,
    WaitNamedPipeW,
};

use super::{connect_timed_out, interrupted_error, unsupported_endpoint};
use crate::paths::Endpoint;
use crate::win32::{CurrentUser, LocalAllocation, SecurityDescriptor, last_error, wide};

/// Threads waiting for a client, each on its own pipe instance. A client that arrives
/// while one instance is being handed over finds another, instead of "pipe busy".
const ACCEPTORS: usize = 4;

/// Kernel buffer size hint for each direction. An agent frame larger than this still goes
/// through; it only takes more than one write.
const BUFFER_SIZE: u32 = 64 * 1024;

fn pipe_path(endpoint: &Endpoint) -> io::Result<String> {
    match endpoint {
        Endpoint::NamedPipe(name) => Ok(format!(r"\\.\pipe\{name}")),
        Endpoint::UnixSocket(_) => Err(unsupported_endpoint(endpoint, "a named pipe")),
    }
}

struct Shared {
    path: Vec<u16>,
    /// Owner and access list of every instance: the current user, and nobody else.
    security: String,
    closing: AtomicBool,
}

impl Shared {
    fn for_current_user(path: &str) -> io::Result<Self> {
        let sid = CurrentUser::query()?.sid_string()?;
        Ok(Self {
            path: wide(path),
            // Owner: the user, even when the process is elevated and would default to the
            // Administrators group. Protected access list with one entry: all access for
            // the user.
            security: format!("O:{sid}D:P(A;;GA;;;{sid})"),
            closing: AtomicBool::new(false),
        })
    }

    fn create_instance(&self, first: bool) -> io::Result<OwnedHandle> {
        let security = SecurityDescriptor::from_sddl(&self.security)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security.as_raw(),
            bInheritHandle: 0,
        };
        // The first instance must be the one that creates the pipe: if the name exists
        // already, someone else owns it.
        let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        // SAFETY: the name is NUL-terminated and the attributes outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                self.path.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER_SIZE,
                BUFFER_SIZE,
                0,
                &raw const attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            // Access denied for a name whose pipe allows more instances, busy for one
            // that allows no more.
            if first
                && matches!(
                    error.raw_os_error().map(i32::cast_unsigned),
                    Some(ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY)
                )
            {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "(pipe name): expected an unused name | received: a pipe with that name exists",
                ));
            }
            return Err(last_error("CreateNamedPipeW"));
        }
        // SAFETY: the call succeeded, so `handle` is an open handle this code owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

/// Waits for a client on `instance`.
fn wait_for_client(instance: &OwnedHandle) -> io::Result<()> {
    // SAFETY: `instance` is an open pipe server handle in blocking mode, so no OVERLAPPED
    // structure is needed.
    if unsafe { ConnectNamedPipe(instance.as_raw_handle(), ptr::null_mut()) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    // The client connected between the creation of the instance and this call.
    if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) { Ok(()) } else { Err(error) }
}

fn accept_loop(
    shared: &Shared,
    first: Option<OwnedHandle>,
    accepted: &Sender<io::Result<OwnedHandle>>,
) {
    let mut ready = first;
    while !shared.closing.load(Ordering::Acquire) {
        let instance = match ready.take().map_or_else(|| shared.create_instance(false), Ok) {
            Ok(instance) => instance,
            Err(error) => {
                if accepted.send(Err(error)).is_err() {
                    return;
                }
                thread::sleep(super::ACCEPT_ERROR_PAUSE);
                continue;
            }
        };
        let connected = wait_for_client(&instance);
        if shared.closing.load(Ordering::Acquire) {
            return;
        }
        // Made while this instance is still open: the pipe's name lasts as long as any
        // instance, and without one a client finds no pipe and another program can take the
        // name. A failure is reported by the next turn, which tries again.
        ready = shared.create_instance(false).ok();
        match connected {
            Ok(()) => {
                if accepted.send(Ok(instance)).is_err() {
                    return;
                }
            }
            // A client that connected and left before it was accepted.
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA as i32) => {}
            Err(error) => {
                if accepted.send(Err(error)).is_err() {
                    return;
                }
                thread::sleep(super::ACCEPT_ERROR_PAUSE);
            }
        }
    }
}

pub(super) struct Listener {
    shared: Arc<Shared>,
    accepted: Mutex<Receiver<io::Result<OwnedHandle>>>,
    /// Behind a lock so that [`Listener::close`] can join them through a shared reference
    /// while another thread is blocked in [`Listener::accept`].
    acceptors: Mutex<Vec<JoinHandle<()>>>,
    path: String,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener").field("path", &self.path).finish_non_exhaustive()
    }
}

impl Listener {
    pub(super) fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let path = pipe_path(endpoint)?;
        let shared = Arc::new(Shared::for_current_user(&path)?);
        let mut first = Some(shared.create_instance(true)?);

        let (sender, receiver) = mpsc::channel();
        let acceptors = (0..ACCEPTORS)
            .map(|index| {
                let (shared, sender, first) = (Arc::clone(&shared), sender.clone(), first.take());
                thread::Builder::new()
                    .name(format!("pipe-accept-{index}"))
                    .spawn(move || accept_loop(&shared, first, &sender))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self { shared, accepted: Mutex::new(receiver), acceptors: Mutex::new(acceptors), path })
    }

    /// Closes every instance still waiting for a client, which frees the name for the
    /// next `bind` once the connections already accepted are closed too: the pipe exists,
    /// and FILE_FLAG_FIRST_PIPE_INSTANCE refuses the name, while any instance is open.
    ///
    /// Each acceptor ends with its sender, so once all have, `accept` returns what they
    /// had queued and then fails with [`io::ErrorKind::BrokenPipe`].
    pub(super) fn close(&self) {
        self.shared.closing.store(true, Ordering::Release);
        let mut acceptors = self.acceptors.lock().unwrap_or_else(PoisonError::into_inner);
        // Each acceptor is blocked in ConnectNamedPipe, which only a client ends. Connect
        // and hang up until all of them have woken, seen the flag and closed their
        // instance. A connection an acceptor already took before the flag was set wakes
        // nobody, hence the loop rather than one connection per acceptor.
        let deadline = Instant::now() + Duration::from_secs(2);
        while acceptors.iter().any(|acceptor| !acceptor.is_finished()) && Instant::now() < deadline
        {
            drop(OpenOptions::new().read(true).write(true).open(&self.path));
            thread::yield_now();
        }
        // One still running after the deadline is left behind rather than joined forever.
        acceptors.retain(|acceptor| !acceptor.is_finished());
    }

    pub(super) fn accept(&self) -> io::Result<Stream> {
        let accepted = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
        let instance = accepted.recv().map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "the pipe listener has stopped")
        })??;
        Ok(Stream::new(File::from(instance)))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.close();
    }
}

/// One pipe instance, taken by one client, and nobody to create another: a hung
/// [`Listener`] whose clients took them all looks like this.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub(super) struct HungListener {
    _instance: OwnedHandle,
    _client: Stream,
}

#[cfg(any(test, feature = "test-support"))]
impl HungListener {
    pub(super) fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let instance = Shared::for_current_user(&pipe_path(endpoint)?)?.create_instance(true)?;
        let client = Stream::connect(endpoint, super::CONNECT_WAIT)?;
        Ok(Self { _instance: instance, _client: client })
    }
}

/// What an [`Interrupter`] shares with its stream.
#[derive(Debug, Default)]
struct IoGuard {
    /// Set once by the interrupter; no I/O starts after it.
    stopped: AtomicBool,
    /// Reads and writes in progress on the stream.
    in_progress: AtomicUsize,
}

#[derive(Debug)]
pub(super) struct Stream {
    pipe: File,
    guard: Arc<IoGuard>,
}

impl Stream {
    fn new(pipe: File) -> Self {
        Self { pipe, guard: Arc::default() }
    }

    /// Runs one read or write so that an interrupter can end it.
    ///
    /// The call is counted before `stopped` is checked, and the interrupter sets `stopped`
    /// before it looks at the count. With sequentially consistent ordering one of the two
    /// sees the other: either this call fails without starting, or the interrupter keeps
    /// cancelling until the call has returned.
    fn unless_interrupted<T>(
        &mut self,
        io: impl FnOnce(&mut File) -> io::Result<T>,
    ) -> io::Result<T> {
        self.guard.in_progress.fetch_add(1, Ordering::SeqCst);
        let result = if self.guard.stopped.load(Ordering::SeqCst) {
            Err(interrupted_error())
        } else {
            io(&mut self.pipe)
        };
        self.guard.in_progress.fetch_sub(1, Ordering::SeqCst);
        // A cancelled call fails with ERROR_OPERATION_ABORTED; report it like any other.
        if self.guard.stopped.load(Ordering::SeqCst) { Err(interrupted_error()) } else { result }
    }

    pub(super) fn interrupter(&self) -> io::Result<Interrupter> {
        Ok(Interrupter {
            pipe: OwnedHandle::from(self.pipe.try_clone()?),
            guard: Arc::clone(&self.guard),
        })
    }

    /// Connects to `endpoint`, waiting up to `wait` for a free pipe instance. Every
    /// instance stays taken while a hung listener does not disconnect its clients, even
    /// those that gave up; nothing this side can free one.
    pub(super) fn connect(endpoint: &Endpoint, wait: Duration) -> io::Result<Self> {
        let pipe = open_pipe(&pipe_path(endpoint)?, wait).map_err(|error| match error {
            OpenPipeError::Busy => connect_timed_out(endpoint, wait, "every pipe instance busy"),
            OpenPipeError::Open(error) | OpenPipeError::Owner(error) => error,
        })?;
        Ok(Self::new(pipe))
    }

    pub(super) fn peer(&self) -> io::Result<Peer> {
        Peer::of_named_pipe(self.pipe.as_handle())
    }

    pub(super) fn listener_process_id(&self) -> io::Result<u32> {
        let mut process_id = 0_u32;
        // SAFETY: the handle is an open pipe client end and `process_id` a writable u32.
        if unsafe { GetNamedPipeServerProcessId(self.pipe.as_raw_handle(), &raw mut process_id) }
            == 0
        {
            return Err(last_error("GetNamedPipeServerProcessId"));
        }
        Ok(process_id)
    }

    /// How many bytes wait to be read, without reading them.
    fn peek(&self) -> io::Result<u32> {
        let mut available = 0_u32;
        // SAFETY: the handle is an open pipe; no data is copied out, only the count of
        // waiting bytes is written.
        let ok = unsafe {
            PeekNamedPipe(
                self.pipe.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut available,
                ptr::null_mut(),
            )
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(available) }
    }

    pub(super) fn peer_has_hung_up(&self) -> bool {
        self.peek().is_err_and(|error| {
            matches!(
                error.raw_os_error().map(i32::cast_unsigned),
                Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
            )
        })
    }

    pub(super) fn input_waiting(&self) -> bool {
        // A pipe that cannot be peeked is closed or broken, and a read says which at once.
        self.peek().map_or(true, |available| available > 0)
    }
}

/// Why [`open_pipe`] returned no pipe, for the caller to word.
#[derive(Debug)]
pub(crate) enum OpenPipeError {
    /// Every instance stayed taken for the whole wait.
    Busy,
    /// The pipe could not be opened.
    Open(io::Error),
    /// The pipe opened, and the owner check refused it or failed.
    Owner(io::Error),
}

/// Opens the pipe at `path` as a client, waiting up to `wait` while every instance is
/// taken. The pipe returned is one the current user owns.
pub(crate) fn open_pipe(path: &str, wait: Duration) -> Result<File, OpenPipeError> {
    // SECURITY_IDENTIFICATION: the server may learn who connected, and may not act as
    // that user.
    let mut options = OpenOptions::new();
    options.read(true).write(true).security_qos_flags(SECURITY_IDENTIFICATION);
    let pipe = open_when_free(path, wait, &options)?;
    ensure_owned_by_current_user(&pipe).map_err(OpenPipeError::Owner)?;
    Ok(pipe)
}

/// Opens the pipe at `path` with `options`, waiting up to `wait` while every instance is
/// taken. Whoever owns it: the caller checks, or sends nothing.
fn open_when_free(
    path: &str,
    wait: Duration,
    options: &OpenOptions,
) -> Result<File, OpenPipeError> {
    let wide_path = wide(path);
    let deadline = Instant::now() + wait;
    loop {
        match options.open(path) {
            Ok(pipe) => return Ok(pipe),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY.cast_signed()) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(OpenPipeError::Busy);
                }
                // At least 1 ms: 0 asks for the pipe's default wait instead.
                let left_ms = u32::try_from(left.as_millis()).unwrap_or(u32::MAX).max(1);
                // SAFETY: the name is NUL-terminated. The result does not matter: the next
                // attempt reports what happened.
                unsafe { WaitNamedPipeW(wide_path.as_ptr(), left_ms) };
            }
            Err(error) => return Err(OpenPipeError::Open(error)),
        }
    }
}

/// How long [`server_process_id`] waits for a pipe whose instances are all taken.
const HOLDER_WAIT: Duration = Duration::from_secs(1);

/// The process that created the pipe `endpoint` names, whoever owns it, or `None` where
/// the pipe cannot be opened. It connects, asks the kernel and hangs up: nothing is sent,
/// and the server may not identify this process as the user.
pub(super) fn server_process_id(endpoint: &Endpoint) -> Option<u32> {
    let mut options = OpenOptions::new();
    options.access_mode(FILE_READ_ATTRIBUTES).security_qos_flags(SECURITY_ANONYMOUS);
    let pipe = open_when_free(&pipe_path(endpoint).ok()?, HOLDER_WAIT, &options).ok()?;
    Stream::new(pipe).listener_process_id().ok()
}

/// Refuses a pipe created by anyone but the current user.
fn ensure_owned_by_current_user(pipe: &File) -> io::Result<()> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is open with READ_CONTROL (part of generic read); `owner` and
    // `descriptor` are writable slots, and the unused outputs are null.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        let error = io::Error::from_raw_os_error(status.cast_signed());
        return Err(io::Error::new(
            error.kind(),
            format!("(GetSecurityInfo): expected the pipe's owner | received: {error}"),
        ));
    }
    // `owner` points into the descriptor, which stays allocated until the end of scope.
    let _free = LocalAllocation(descriptor);
    let user = CurrentUser::query()?;
    // SAFETY: both SIDs are valid: one inside the live descriptor, one inside `user`.
    if unsafe { EqualSid(owner, user.sid()) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "(pipe owner): expected the current user | received: another account",
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct Interrupter {
    /// A duplicate of the stream's handle. Cancelling I/O through it cancels what was
    /// started through the original: both name the same open pipe.
    pipe: OwnedHandle,
    guard: Arc<IoGuard>,
}

impl Interrupter {
    pub(super) fn interrupt(&self) {
        self.guard.stopped.store(true, Ordering::SeqCst);
        // A call counted just before `stopped` was set may not have reached the system
        // yet, and a cancel finds nothing to cancel then: repeat until it has returned.
        while self.guard.in_progress.load(Ordering::SeqCst) > 0 {
            // SAFETY: the handle is open for as long as `self`; a null OVERLAPPED cancels
            // every pending I/O this process started on the pipe, synchronous reads
            // included. Its result does not matter: the loop checks what it achieved.
            unsafe { CancelIoEx(self.pipe.as_raw_handle(), ptr::null()) };
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.unless_interrupted(|pipe| match pipe.read(buffer) {
            // The other end closed: that is end of stream, as on a socket.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            other => other,
        })
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.unless_interrupted(|pipe| pipe.write(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        // Written bytes are already in the pipe. FlushFileBuffers would block until the
        // other end has read them, which a reply to a slow client must not do.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::CONNECT_WAIT;
    use crate::ipc::tests::unique_endpoint;

    /// Regression: an acceptor handed its instance over before it made the next one. With
    /// all of them in between and the connections closed, no instance was left, and a
    /// client was told that the pipe of a running agent does not exist.
    #[test]
    fn the_name_exists_while_quick_connections_come_and_go() {
        let endpoint = unique_endpoint("always-there");
        let listener = Listener::bind(&endpoint).unwrap();
        let refused = thread::scope(|scope| {
            scope.spawn(|| while listener.accept().is_ok() {});
            let clients: Vec<_> = (0..ACCEPTORS * 2)
                .map(|_| {
                    scope.spawn(|| {
                        (0..500).find_map(|_| Stream::connect(&endpoint, CONNECT_WAIT).err())
                    })
                })
                .collect();
            let refused: Vec<_> =
                clients.into_iter().filter_map(|client| client.join().unwrap()).collect();
            listener.close();
            refused
        });
        assert!(
            refused.is_empty(),
            "(connections to a running listener): expected every one taken | received: {refused:?}"
        );
    }

    #[test]
    fn pipe_created_without_the_owner_rule_is_still_ours_and_passes_the_check() {
        // The listener's pipe names the user as owner; the connecting side accepts it.
        let endpoint = unique_endpoint("owner");
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint, CONNECT_WAIT).unwrap();
        ensure_owned_by_current_user(&client.pipe).unwrap();
        drop(listener.accept().unwrap());
    }

    #[test]
    fn closing_a_listener_frees_the_name_and_ends_a_pending_accept() {
        let endpoint = unique_endpoint("close");
        let listener = Arc::new(Listener::bind(&endpoint).unwrap());
        let waiting = Arc::clone(&listener);
        let pending = thread::spawn(move || waiting.accept().map(drop));

        listener.close();

        let ended = pending.join().unwrap();
        assert_eq!(
            ended.as_ref().err().map(io::Error::kind),
            Some(io::ErrorKind::BrokenPipe),
            "(accept after close): expected a broken pipe | received: {ended:?}"
        );
        // The first listener is still alive, only closed: the name is free all the same.
        let next = Listener::bind(&endpoint);
        assert!(next.is_ok(), "(bind after close): expected the name free | received: {next:?}");
    }

    /// Regression: an instance on which the wait for a client fails was replaced at once, so
    /// a lasting failure span.
    #[test]
    fn a_failed_wait_for_a_client_pauses_before_the_next_wait() {
        let endpoint = unique_endpoint("accept-error");
        let path = pipe_path(&endpoint).unwrap();
        let shared = Arc::new(Shared::for_current_user(&path).unwrap());
        let (sender, receiver) = mpsc::channel();
        // ConnectNamedPipe fails on anything but a pipe.
        let not_a_pipe = OwnedHandle::from(File::open("NUL").unwrap());
        let started = Instant::now();
        let accepting = Arc::clone(&shared);
        let acceptor = thread::spawn(move || accept_loop(&accepting, Some(not_a_pipe), &sender));
        let listener = Listener {
            shared,
            accepted: Mutex::new(receiver),
            acceptors: Mutex::new(vec![acceptor]),
            path,
        };
        let error = listener.accept().unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::BrokenPipe, "(accept): received: {error}");
        // The next instance takes a client at once, and is waited on after the pause.
        let _client = Stream::connect(&endpoint, CONNECT_WAIT).unwrap();
        listener.accept().unwrap();
        let waited = started.elapsed();
        assert!(
            waited >= crate::ipc::ACCEPT_ERROR_PAUSE,
            "(client after {error}): expected a pause of {:?} | received: {waited:?}",
            crate::ipc::ACCEPT_ERROR_PAUSE
        );
    }

    #[test]
    fn a_pipe_whose_every_instance_is_taken_times_out_after_the_wait() {
        let endpoint = unique_endpoint("busy");
        let _hung = HungListener::bind(&endpoint).unwrap();

        let wait = Duration::from_millis(300);
        let started = Instant::now();
        let error = Stream::connect(&endpoint, wait).unwrap_err();
        let waited = started.elapsed();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "(busy pipe): received: {error:?}");
        assert!(
            waited >= wait && waited < Duration::from_secs(5),
            "(busy pipe): expected to give up after 0.3s | received: after {waited:?}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "(endpoint {endpoint}): expected the listener to take a connection within 0.3s | \
                 received: every pipe instance busy"
            )
        );
    }

    #[test]
    fn name_taken_by_a_foreign_pipe_is_reported_as_in_use() {
        // A pipe created outside the listener, as a squatter would.
        let endpoint = unique_endpoint("squat");
        let path = pipe_path(&endpoint).unwrap();
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        let squatter = Shared {
            path: wide(&path),
            security: format!("D:P(A;;GA;;;{sid})"),
            closing: AtomicBool::new(false),
        };
        let _instance = squatter.create_instance(true).unwrap();
        assert_eq!(Listener::bind(&endpoint).unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn name_taken_by_a_pipe_of_one_instance_is_reported_as_in_use() {
        let endpoint = unique_endpoint("single");
        let path = wide(pipe_path(&endpoint).unwrap());
        // SAFETY: the name is NUL-terminated; no security attributes are passed.
        let instance = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                64,
                64,
                0,
                ptr::null(),
            )
        };
        assert_ne!(instance, INVALID_HANDLE_VALUE, "(one-instance pipe): expected it created");
        // SAFETY: the call succeeded, so `instance` is open and this code owns it.
        let _instance = unsafe { OwnedHandle::from_raw_handle(instance) };

        let error = Listener::bind(&endpoint).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "(bind): received: {error}");
    }

    #[test]
    fn the_server_of_a_pipe_is_found_without_sending_it_anything() {
        let endpoint = unique_endpoint("server");
        // One instance and no listener: the look hangs up before anything accepts it,
        // and a listener would drop such a client and wait for another one.
        let path = pipe_path(&endpoint).unwrap();
        let instance = Shared::for_current_user(&path).unwrap().create_instance(true).unwrap();

        assert_eq!(server_process_id(&endpoint), Some(std::process::id()));

        // The end of the pipe, at once: a client came and left nothing to read. An instance
        // no client reached would give an error.
        let read = File::from(instance).read(&mut [0_u8; 1]);
        assert!(matches!(read, Ok(0)), "(bytes from the look): expected none | {read:?}");
        assert_eq!(server_process_id(&unique_endpoint("nobody")), None);
    }
}
