// SPDX-License-Identifier: GPL-3.0-or-later

//! Unix: a stream socket inside a directory only its owner can enter.

#![allow(unsafe_code)]

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chaveiro_peercred::Peer;

use super::{connect_timed_out, interrupted_error, unsupported_endpoint};
use crate::paths::Endpoint;

/// The effective user id of this process.
pub(crate) fn effective_user_id() -> u32 {
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

fn socket_path(endpoint: &Endpoint) -> io::Result<&Path> {
    match endpoint {
        Endpoint::UnixSocket(path) => Ok(path),
        Endpoint::NamedPipe(_) => Err(unsupported_endpoint(endpoint, "a Unix socket path")),
    }
}

#[derive(Debug)]
pub(super) struct Listener {
    listener: UnixListener,
    path: PathBuf,
    // Device and inode of the socket this listener created, so dropping it never removes
    // a socket a newer listener bound at the same path.
    identity: (u64, u64),
    /// Set by [`Listener::close`]; every `accept` from then on fails.
    closed: AtomicBool,
    /// Held for the listener's lifetime: it is what tells a second `bind` that this
    /// listener is alive. Declared last so it is released after `Drop` removed the socket.
    lock: SocketLock,
}

impl Listener {
    pub(super) fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let path = socket_path(endpoint)?;
        let directory =
            path.parent().filter(|parent| !parent.as_os_str().is_empty()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "(socket path): expected a path inside a directory | received: {}",
                        path.display()
                    ),
                )
            })?;
        prepare_private_directory(directory)?;

        // Whether a listener is alive is settled by the lock, which the kernel drops the
        // moment its holder dies, and not by a connect: macOS refuses a connect to a full
        // queue exactly as it refuses one to a socket nobody listens on.
        let lock = SocketLock::acquire(path)?;

        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                // Nobody holds the lock, so no listener of this program is alive. The
                // connect is the second check, for one that bound the path without taking
                // the lock. A full queue is a listener too, one that hangs: not a socket
                // left behind.
                let listening = match connect_within(path, super::CONNECT_WAIT) {
                    Ok(_) => true,
                    Err(error) => error.kind() == io::ErrorKind::WouldBlock,
                };
                if listening {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "(socket {}): expected no listener | received: one is accepting connections",
                            path.display()
                        ),
                    ));
                }
                // Left behind by a listener that did not exit cleanly.
                fs::remove_file(path)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "(socket path {}): expected a socket or nothing | received: another kind of file",
                        path.display()
                    ),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let listener = UnixListener::bind(path)?;
        // The directory already keeps other users out; the mode is for anything that
        // inspects the socket itself.
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        let metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            identity: (metadata.dev(), metadata.ino()),
            closed: AtomicBool::new(false),
            lock,
        })
    }

    pub(super) fn accept(&self) -> io::Result<Stream> {
        let closed =
            || io::Error::new(io::ErrorKind::BrokenPipe, "the socket listener has stopped");
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed());
        }
        let accepted = self.listener.accept();
        // The connection that woke this call may be the one `close` made.
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed());
        }
        if accepted.as_ref().is_err_and(|error| error.kind() != io::ErrorKind::Interrupted) {
            std::thread::sleep(super::ACCEPT_ERROR_PAUSE);
        }
        accepted.map(|(stream, _address)| Stream::new(stream))
    }

    /// Removes the socket and makes `accept`, pending or later, fail with
    /// [`io::ErrorKind::BrokenPipe`].
    pub(super) fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // A blocked `accept` returns only when a client arrives: be that client, before
        // the path that reaches the socket is gone. Bounded: a plain connect waits without
        // limit while the queue is full, and close must never hang a stopping daemon.
        drop(connect_within(&self.path, Duration::from_millis(500)));
        self.remove_socket_if_ours();
        // The path is free for a new listener, even in this process while this one lives.
        self.lock.release();
    }

    /// Removes the socket file, unless a newer listener bound one at the same path.
    fn remove_socket_if_ours(&self) {
        let still_ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity);
        if still_ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Nobody can be blocked in `accept` any more: removing the file is all there is.
        self.remove_socket_if_ours();
    }
}

/// How many times [`SocketLock::acquire`] retries after losing a race to a lock file's
/// removal, before it gives up.
const LOCK_ATTEMPTS: usize = 8;

/// An exclusive `flock` on a file beside the socket, held while a listener lives.
///
/// The kernel releases it when its holder exits, however it exits, so a lock nobody holds
/// means no listener is alive. A connect cannot say that: the answer for a listener whose
/// queue is full differs between Linux (it waits) and macOS (it refuses, as for a dead
/// socket).
#[derive(Debug)]
struct SocketLock {
    file: File,
    path: PathBuf,
    /// Device and inode of the lock file this value locked, so releasing it never removes
    /// a lock file a newer listener created at the same path.
    identity: (u64, u64),
}

impl SocketLock {
    /// The lock file of the socket at `socket`: the same name plus `.lock`, in the same
    /// private directory.
    fn path_beside(socket: &Path) -> PathBuf {
        let mut name = socket.as_os_str().to_owned();
        name.push(".lock");
        PathBuf::from(name)
    }

    /// Takes the lock, creating its file.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::AddrInUse`] when another holder has it, and
    /// [`io::ErrorKind::PermissionDenied`] when the lock file is a symlink, not a regular
    /// file, or not this user's.
    fn acquire(socket: &Path) -> io::Result<Self> {
        let path = Self::path_beside(socket);
        for _ in 0..LOCK_ATTEMPTS {
            // `O_NOFOLLOW`: a symlink planted at the lock path is refused, not opened.
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
                .map_err(|error| {
                    if error.raw_os_error() == Some(libc::ELOOP) {
                        refuse_lock_file(&path, "a symbolic link")
                    } else {
                        error
                    }
                })?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(refuse_lock_file(&path, "something other than a regular file"));
            }
            if metadata.uid() != effective_user_id() {
                return Err(refuse_lock_file(&path, &format!("owned by uid {}", metadata.uid())));
            }
            // SAFETY: the descriptor is open; a non-blocking exclusive lock takes no memory.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::WouldBlock {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "(socket {}): expected no listener | received: another process holds {}",
                            socket.display(),
                            path.display()
                        ),
                    ));
                }
                return Err(error);
            }
            // The previous holder removes the file while it still holds the lock. If it did
            // between the open and the lock, this is a lock on a file nobody can find: a
            // second listener would lock the new file beside it.
            let identity = (metadata.dev(), metadata.ino());
            let at_path = fs::symlink_metadata(&path).map(|found| (found.dev(), found.ino()));
            if at_path.is_ok_and(|found| found == identity) {
                return Ok(Self { file, path, identity });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "(lock file {}): expected to lock it | received: it kept being replaced over {LOCK_ATTEMPTS} attempts",
                path.display()
            ),
        ))
    }

    /// Removes the lock file, unless a newer one took its place, and then unlocks. In that
    /// order: while the lock is held no `acquire` can succeed on the file being removed,
    /// and one that opened it earlier finds the path empty or new and tries again.
    fn release(&self) {
        let still_ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity);
        if still_ours {
            let _ = fs::remove_file(&self.path);
        }
        // SAFETY: the descriptor is open for as long as `self.file` is.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl Drop for SocketLock {
    fn drop(&mut self) {
        self.release();
    }
}

fn refuse_lock_file(path: &Path, received: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "(lock file {}): expected a regular file of this user | received: {received}",
            path.display()
        ),
    )
}

/// Creates `directory` for this user alone, or checks that an existing one is.
pub(crate) fn prepare_private_directory(directory: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(directory)?;
    // `symlink_metadata`: a symlink planted where the directory should be is refused, not
    // followed.
    let metadata = fs::symlink_metadata(directory)?;
    let refuse = |what: &str, expected: String, received: String| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "({what} of {}): expected {expected} | received: {received}",
                directory.display()
            ),
        ))
    };
    if !metadata.is_dir() {
        return refuse("kind", "a directory".to_owned(), "something else".to_owned());
    }
    let user_id = effective_user_id();
    if metadata.uid() != user_id {
        return refuse("owner", format!("uid {user_id}"), format!("uid {}", metadata.uid()));
    }
    if metadata.mode() & 0o077 != 0 {
        // Ours but open to others, as a directory made by hand often is.
        fs::set_permissions(directory, Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct Stream {
    stream: UnixStream,
    /// Set by an [`Interrupter`]. Checked around every call, because a shut-down socket
    /// reads as a clean end of stream, not as a failure.
    interrupted: Arc<AtomicBool>,
}

impl Stream {
    fn new(stream: UnixStream) -> Self {
        Self { stream, interrupted: Arc::default() }
    }

    /// Runs one read or write, failing it when the stream was interrupted before or
    /// during the call.
    fn unless_interrupted<T>(
        &mut self,
        io: impl FnOnce(&mut UnixStream) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.interrupted.load(Ordering::SeqCst) {
            return Err(interrupted_error());
        }
        let result = io(&mut self.stream);
        if self.interrupted.load(Ordering::SeqCst) {
            return Err(interrupted_error());
        }
        result
    }

    pub(super) fn interrupter(&self) -> io::Result<Interrupter> {
        Ok(Interrupter {
            socket: self.stream.try_clone()?,
            interrupted: Arc::clone(&self.interrupted),
        })
    }

    pub(super) fn connect(endpoint: &Endpoint, wait: Duration) -> io::Result<Self> {
        let path = socket_path(endpoint)?;
        let stream = connect_socket(path, wait)?;
        require_own_listener(path, &stream, effective_user_id())?;
        Ok(Self::new(stream))
    }

    pub(super) fn peer(&self) -> io::Result<Peer> {
        Peer::of_unix_stream(&self.stream)
    }

    /// On the client end, `SO_PEERCRED` names the process that called `listen`, recorded
    /// at `connect` time, before and without any `accept`.
    pub(super) fn listener_process_id(&self) -> io::Result<u32> {
        Peer::of_unix_stream(&self.stream).map(|peer| peer.process_id())
    }

    pub(super) fn peer_has_hung_up(&self) -> bool {
        // Linux reports POLLHUP for a fully closed socket whatever is asked for. macOS's
        // poll reports nothing for an empty request, and sets POLLHUP only on the
        // direction asked about; the write direction is the one that ends when the peer
        // closes, while a peer that only shut down its writing side leaves it open. A peer
        // that shut down both directions but still holds the socket is not seen on macOS
        // until it closes; Linux reports it. The hang-up tests pin each case, as measured
        // on a macOS runner.
        let events = if cfg!(target_os = "macos") { libc::POLLOUT } else { 0 };
        let mut poll = libc::pollfd { fd: self.stream.as_raw_fd(), events, revents: 0 };
        // SAFETY: `poll` points to one valid pollfd for the duration of the call, and a
        // zero timeout returns at once.
        let ready = unsafe { libc::poll(&raw mut poll, 1, 0) };
        // POLLHUP means both directions are closed. A client that only shut down its
        // writing side after sending a request is still waiting for the reply.
        ready > 0 && poll.revents & (libc::POLLHUP | libc::POLLERR) != 0
    }

    pub(super) fn input_waiting(&self) -> bool {
        let mut poll =
            libc::pollfd { fd: self.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: `poll` points to one valid pollfd for the duration of the call, and a
        // zero timeout returns at once.
        let ready = unsafe { libc::poll(&raw mut poll, 1, 0) };
        // A closed or broken connection reads at once too: as the end of the stream.
        ready > 0 && poll.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
    }
}

/// Fails with [`io::ErrorKind::PermissionDenied`] unless the listener at `path`, on the
/// other end of the freshly connected `stream`, runs as the user `user_id`.
///
/// The listener's user comes from the kernel where it tells, else from the owner of the
/// socket file: only that user can have bound it.
fn require_own_listener(path: &Path, stream: &UnixStream, user_id: u32) -> io::Result<()> {
    let listener_user_id = match kernel_listener_user_id(stream) {
        Ok(listener_user_id) => listener_user_id,
        Err(error) if error.kind() == io::ErrorKind::Unsupported => None,
        Err(error) => return Err(error),
    };
    let listener_user_id = match listener_user_id {
        Some(listener_user_id) => listener_user_id,
        None => fs::metadata(path)?.uid(),
    };
    if listener_user_id != user_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "(listener of {}): expected uid {user_id} | received: uid {listener_user_id}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// The user id of the process that listens on the other end of the freshly connected
/// `stream`, or `None` where the kernel does not tell.
///
/// macOS asks `getpeereid` alone. The full [`Peer`] also reads `LOCAL_PEERPID`, which fails
/// with `ENOTCONN` once a listener that accepted the connection has closed it, and the
/// client needs only the user id to decide whether to trust the listener. A listener that
/// turns clients away right after `accept` must reach them as an ended stream, not as a
/// failed connect. Linux keeps `SO_PEERCRED` after the peer closes, so there the full
/// identification is safe.
#[cfg(target_os = "macos")]
fn kernel_listener_user_id(stream: &UnixStream) -> io::Result<Option<u32>> {
    let mut user_id: libc::uid_t = 0;
    let mut group_id: libc::gid_t = 0;
    // SAFETY: both outputs are writable and live for the call; the descriptor is open for
    // as long as `stream` is borrowed.
    let result =
        unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut user_id, &raw mut group_id) };
    if result != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("(getpeereid): expected the user of a connected listener | received: {error}"),
        ));
    }
    Ok(Some(user_id))
}

#[cfg(not(target_os = "macos"))]
fn kernel_listener_user_id(stream: &UnixStream) -> io::Result<Option<u32>> {
    Peer::of_unix_stream(stream).map(|peer| peer.user_id())
}

/// Connects to the socket at `path`, waiting at most `wait` while the listener's queue is
/// full; then it fails with [`io::ErrorKind::TimedOut`], naming the path and the wait.
/// Nothing checks who listens.
pub(super) fn connect_socket(path: &Path, wait: Duration) -> io::Result<UnixStream> {
    connect_within(path, wait).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            let endpoint = Endpoint::UnixSocket(path.to_owned());
            connect_timed_out(&endpoint, wait, "its queue of connections stayed full")
        } else {
            error
        }
    })
}

/// Connects to the socket at `path`, waiting at most `wait` while the listener's queue is
/// full; then it fails with [`io::ErrorKind::WouldBlock`].
///
/// `UnixStream::connect` waits without limit for a listener that stopped accepting. The
/// kernel bounds that wait by the socket's send timeout, which `std` can only set once
/// connected, so the socket is made here.
fn connect_within(path: &Path, wait: Duration) -> io::Result<UnixStream> {
    let address = socket_address(path)?;
    let socket = new_stream_socket()?;
    // A timeval of zero means no limit at all.
    let wait = wait.max(Duration::from_micros(1));
    let wait_value = libc::timeval {
        tv_sec: libc::time_t::try_from(wait.as_secs()).unwrap_or(libc::time_t::MAX),
        // Under a million, so it fits `suseconds_t` whether that is 32 bits (macOS) or 64
        // (Linux); a lossless `from` exists on only one of them.
        tv_usec: wait.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: the descriptor is open, and the option value is a timeval of the size given.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const wait_value).cast(),
            libc::socklen_t::try_from(size_of::<libc::timeval>()).unwrap_or_default(),
        )
    };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    let address_length = libc::socklen_t::try_from(size_of::<libc::sockaddr_un>())
        .map_err(|_| io::Error::other("(sockaddr_un): expected a size socklen_t holds"))?;
    // SAFETY: the descriptor is open and `address` is an initialized sockaddr_un of the
    // length given.
    let connected =
        unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), address_length) };
    if connected != 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = UnixStream::from(socket);
    // Later writes are bounded by the caller, as reads are: not by this option.
    match stream.set_write_timeout(None) {
        Ok(()) => {}
        // macOS refuses `setsockopt` with EINVAL on a socket whose peer already closed it,
        // as a listener that turns clients away right after `accept` has by now (#293). A
        // write to such a socket fails by itself, so the leftover timeout bounds nothing.
        Err(error) if cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EINVAL) => {}
        Err(error) => return Err(error),
    }
    Ok(stream)
}

/// `path` as a socket address.
fn socket_address(path: &Path) -> io::Result<libc::sockaddr_un> {
    // SAFETY: sockaddr_un is plain data, for which all zeroes is a valid value: an empty
    // path whose terminating NUL the zeroes also provide.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).unwrap_or_default();
    let bytes = path.as_os_str().as_bytes();
    // One byte stays for the NUL.
    if bytes.is_empty() || bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "(socket path {}): expected 1 to {} bytes | received: {}",
                path.display(),
                address.sun_path.len() - 1,
                bytes.len()
            ),
        ));
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = libc::c_char::from_ne_bytes([*byte]);
    }
    Ok(address)
}

/// A new stream socket of the Unix family, closed on `exec`.
fn new_stream_socket() -> io::Result<OwnedFd> {
    // Linux sets close-on-exec atomically, before another thread can start a program.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: plain system call; a negative result is checked below.
    let descriptor = unsafe { libc::socket(libc::AF_UNIX, kind, 0) };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so the descriptor is open and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(descriptor) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        // SAFETY: the descriptor is open; F_SETFD takes an int flag.
        if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(socket)
}

/// Fills the accept queue of `listener`, which nobody accepts from, until a connect no
/// longer succeeds: it waits on Linux and is refused on macOS. The queued connections
/// are returned, to keep the queue full.
#[cfg(any(test, feature = "test-support"))]
fn fill_accept_queue(listener: &Listener, path: &Path) -> (Vec<UnixStream>, io::Error) {
    // SAFETY: the descriptor is the listener's, open and listening.
    assert_eq!(unsafe { libc::listen(listener.listener.as_raw_fd(), 1) }, 0);
    let mut queued = Vec::new();
    loop {
        assert!(queued.len() < 16, "(full queue): expected a connect to fail within 16");
        match connect_within(path, Duration::from_millis(300)) {
            Ok(stream) => queued.push(stream),
            Err(error) => return (queued, error),
        }
    }
}

/// A [`Listener`] with a full queue and nobody accepting from it.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub(super) struct HungListener {
    _listener: Listener,
    _queued: Vec<UnixStream>,
}

#[cfg(any(test, feature = "test-support"))]
impl HungListener {
    pub(super) fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let listener = Listener::bind(endpoint)?;
        let (queued, _refusal) = fill_accept_queue(&listener, socket_path(endpoint)?);
        Ok(Self { _listener: listener, _queued: queued })
    }
}

#[derive(Debug)]
pub(super) struct Interrupter {
    /// A second descriptor of the same socket: shutting it down wakes a thread blocked on
    /// the first.
    socket: UnixStream,
    interrupted: Arc<AtomicBool>,
}

impl Interrupter {
    pub(super) fn interrupt(&self) {
        // The flag first: a call that the shutdown ends sees it set when it returns.
        self.interrupted.store(true, Ordering::SeqCst);
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.unless_interrupted(|stream| stream.read(buffer))
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.unless_interrupted(|stream| stream.write(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::CONNECT_WAIT;
    use crate::ipc::tests::{remove, unique_endpoint, wait_until};

    fn path_of(endpoint: &Endpoint) -> &Path {
        socket_path(endpoint).unwrap()
    }

    #[test]
    fn socket_and_directory_are_private_to_the_user() {
        let endpoint = unique_endpoint("modes");
        let _listener = Listener::bind(&endpoint).unwrap();
        let path = path_of(&endpoint);
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
        remove(&endpoint);
    }

    /// Regression: an `accept` that kept failing, as with no descriptor left, returned at
    /// once every time, and the accept loops of the agent and the WSL listener span.
    #[test]
    fn a_failed_accept_pauses_before_it_returns() {
        let endpoint = unique_endpoint("accept-error");
        let mut listener = Listener::bind(&endpoint).unwrap();
        // A socket that does not listen: `accept` on it fails at once.
        let (not_listening, _peer) = UnixStream::pair().unwrap();
        listener.listener = UnixListener::from(OwnedFd::from(not_listening));
        let started = std::time::Instant::now();
        let error = listener.accept().unwrap_err();
        let waited = started.elapsed();
        assert_ne!(error.kind(), io::ErrorKind::BrokenPipe, "(accept): received: {error}");
        assert!(
            waited >= crate::ipc::ACCEPT_ERROR_PAUSE,
            "(accept after {error}): expected a pause of {:?} | received: {waited:?}",
            crate::ipc::ACCEPT_ERROR_PAUSE
        );

        listener.closed.store(true, Ordering::SeqCst);
        let error = listener.accept().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "(closed): received: {error}");
        remove(&endpoint);
    }

    #[test]
    fn directory_open_to_others_is_tightened() {
        let endpoint = unique_endpoint("loose");
        let directory = path_of(&endpoint).parent().unwrap();
        fs::create_dir_all(directory).unwrap();
        fs::set_permissions(directory, Permissions::from_mode(0o755)).unwrap();
        let _listener = Listener::bind(&endpoint).unwrap();
        assert_eq!(fs::metadata(directory).unwrap().mode() & 0o777, 0o700);
        remove(&endpoint);
    }

    #[test]
    fn symlink_in_place_of_the_directory_is_refused() {
        let endpoint = unique_endpoint("symlink");
        let directory = path_of(&endpoint).parent().unwrap();
        let target = directory.with_extension("target");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, directory).unwrap();

        let error = Listener::bind(&endpoint).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("expected a directory"), "received: {error}");
        fs::remove_file(directory).unwrap();
        fs::remove_dir_all(target).unwrap();
    }

    #[test]
    fn stale_socket_is_replaced_and_other_files_are_not() {
        let endpoint = unique_endpoint("stale");
        let path = path_of(&endpoint);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        // A bound socket whose listener is gone.
        drop(UnixListener::bind(path).unwrap());
        assert!(path.exists());
        drop(Listener::bind(&endpoint).unwrap());

        fs::write(path, b"not a socket").unwrap();
        let error = Listener::bind(&endpoint).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "received: {error}");
        assert_eq!(fs::read(path).unwrap(), b"not a socket");
        remove(&endpoint);
    }

    #[test]
    fn dropping_the_listener_removes_its_socket() {
        let endpoint = unique_endpoint("cleanup");
        let listener = Listener::bind(&endpoint).unwrap();
        assert!(path_of(&endpoint).exists());
        drop(listener);
        assert!(!path_of(&endpoint).exists());
        remove(&endpoint);
    }

    #[test]
    fn closing_a_listener_frees_the_path_and_ends_a_pending_accept() {
        let endpoint = unique_endpoint("close");
        let listener = Arc::new(Listener::bind(&endpoint).unwrap());
        let waiting = Arc::clone(&listener);
        let pending = std::thread::spawn(move || waiting.accept().map(drop));

        listener.close();

        let ended = pending.join().unwrap();
        assert_eq!(
            ended.as_ref().err().map(io::Error::kind),
            Some(io::ErrorKind::BrokenPipe),
            "(accept after close): expected a broken pipe | received: {ended:?}"
        );
        assert!(!path_of(&endpoint).exists(), "(socket after close): expected it removed");
        let next = Listener::bind(&endpoint);
        assert!(next.is_ok(), "(bind after close): expected the path free | received: {next:?}");
        remove(&endpoint);
    }

    #[test]
    fn half_closed_client_is_not_a_hang_up() {
        let endpoint = unique_endpoint("halfclose");
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint, CONNECT_WAIT).unwrap();
        let server = listener.accept().unwrap();

        client.stream.shutdown(Shutdown::Write).unwrap();
        assert!(!server.peer_has_hung_up());
        remove(&endpoint);
    }

    /// A listener that accepts a connection and closes it before the client asks who
    /// listens, which macOS answers with `ENOTCONN` to `LOCAL_PEERPID` (#293). The check
    /// runs after the end of the stream is already visible, so the order is not left to
    /// chance.
    #[test]
    fn the_listener_check_passes_for_a_connection_the_listener_already_closed() {
        let endpoint = unique_endpoint("closed-before-check");
        let listener = Listener::bind(&endpoint).unwrap();
        let stream = connect_socket(path_of(&endpoint), CONNECT_WAIT).unwrap();
        drop(listener.accept().unwrap());
        let mut client = Stream::new(stream);
        wait_for_input(&client);

        let checked = require_own_listener(path_of(&endpoint), &client.stream, effective_user_id());
        assert!(
            checked.is_ok(),
            "(listener check after the listener closed the connection): expected Ok | received: \
             {checked:?}"
        );
        let mut buffer = [0_u8; 16];
        let read = client.read(&mut buffer).unwrap();
        assert_eq!(read, 0, "(first read after the listener closed): expected 0 bytes");
        remove(&endpoint);
    }

    #[test]
    fn a_listener_that_closes_every_connection_at_once_gives_clients_an_ended_stream() {
        const CLIENTS: usize = 100;
        let endpoint = unique_endpoint("accept-and-close");
        let listener = Arc::new(Listener::bind(&endpoint).unwrap());
        let turning_away = Arc::clone(&listener);
        let turned_away = std::thread::spawn(move || {
            for _ in 0..CLIENTS {
                drop(turning_away.accept().unwrap());
            }
        });

        for client_number in 0..CLIENTS {
            let mut client = Stream::connect(&endpoint, CONNECT_WAIT).unwrap_or_else(|error| {
                panic!("(connect #{client_number} to a listener that closes at once): expected a stream | received: {error}")
            });
            let mut buffer = [0_u8; 16];
            let read = client.read(&mut buffer).unwrap();
            assert_eq!(read, 0, "(first read #{client_number}): expected 0 bytes");
        }
        turned_away.join().unwrap();
        remove(&endpoint);
    }

    #[test]
    fn the_listener_check_refuses_a_listener_of_another_user() {
        let endpoint = unique_endpoint("other-user");
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint, CONNECT_WAIT).unwrap();
        let _server = listener.accept().unwrap();
        let own = effective_user_id();

        let error = require_own_listener(path_of(&endpoint), &client.stream, own.wrapping_add(1))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "received: {error}");
        let expected = format!("expected uid {} | received: uid {own}", own.wrapping_add(1));
        assert!(
            error.to_string().contains(&expected),
            "(refusal): expected `{expected}` | received: {error}"
        );
        remove(&endpoint);
    }

    /// A connected pair of streams on a fresh endpoint: `(endpoint, listener, client, server)`.
    fn connected_pair(label: &str) -> (Endpoint, Listener, Stream, Stream) {
        let endpoint = unique_endpoint(label);
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint, CONNECT_WAIT).unwrap();
        let server = listener.accept().unwrap();
        (endpoint, listener, client, server)
    }

    /// What `peer_has_hung_up` is expected to say about a peer that shut down both its
    /// directions and still holds the socket open. Linux sets `POLLHUP` once both
    /// directions of a socket are shut, whichever end shut them. macOS's `shutdown` on a
    /// Unix socket tells the other end only that no more data comes (the write side), so
    /// the answer stays false until the peer closes, which `hang_up_is_seen_without_reading`
    /// covers. Measured on a macOS runner (#51).
    const SHUT_BOTH_WAYS_IS_A_HANG_UP: bool = !cfg!(target_os = "macos");

    #[test]
    fn a_live_peer_is_not_a_hang_up_with_or_without_a_request_pending() {
        let (endpoint, _listener, mut client, server) = connected_pair("live");
        assert!(!server.peer_has_hung_up(), "(live peer, nothing sent): expected no hang-up");
        client.write_all(b"request").unwrap();
        wait_for_input(&server);
        assert!(!server.peer_has_hung_up(), "(live peer, request pending): expected no hang-up");
        assert!(!client.peer_has_hung_up(), "(live server, reply pending): expected no hang-up");
        remove(&endpoint);
    }

    #[test]
    fn a_peer_that_shut_down_only_one_direction_is_not_a_hang_up() {
        for direction in [Shutdown::Write, Shutdown::Read] {
            let (endpoint, _listener, mut client, server) = connected_pair("one-way");
            client.write_all(b"request").unwrap();
            client.stream.shutdown(direction).unwrap();
            wait_for_input(&server);
            assert!(
                !server.peer_has_hung_up(),
                "(peer that shut down {direction:?} only, request pending): expected no hang-up"
            );
            remove(&endpoint);
        }
    }

    #[test]
    fn a_peer_that_closed_is_a_hang_up_even_with_its_request_unread() {
        let (endpoint, _listener, mut client, server) = connected_pair("closed-unread");
        client.write_all(b"request").unwrap();
        drop(client);
        wait_for_hang_up(&server, "a closed peer with a request pending");
        // The request is still there to read, ahead of the end of the stream.
        assert!(server.input_waiting(), "(closed peer, request pending): expected input waiting");
        remove(&endpoint);
    }

    #[test]
    fn a_peer_that_shut_down_both_ways_and_stayed_open_is_seen_where_the_system_reports_it() {
        let (endpoint, _listener, client, server) = connected_pair("shut-both");
        client.stream.shutdown(Shutdown::Both).unwrap();
        // Let the shutdown reach the other end, then ask: a late answer is the answer.
        wait_for_input(&server);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            server.peer_has_hung_up(),
            SHUT_BOTH_WAYS_IS_A_HANG_UP,
            "(peer that shut down both ways but did not close, on {}): expected {}",
            std::env::consts::OS,
            SHUT_BOTH_WAYS_IS_A_HANG_UP
        );
        remove(&endpoint);
    }

    /// Waits up to five seconds for input to be waiting on `stream`, which a request, or
    /// the end of the stream, makes so.
    fn wait_for_input(stream: &Stream) {
        wait_until("input to be waiting", || stream.input_waiting());
    }

    /// Waits up to five seconds for `stream` to see its peer hang up.
    fn wait_for_hang_up(stream: &Stream, what: &str) {
        wait_until(&format!("a hang-up for {what}"), || stream.peer_has_hung_up());
    }

    // macOS does not make a connect to a full queue wait: with `listen(fd, 0)` it keeps
    // accepting connections, and with `listen(fd, 1)` a connect past the first is refused at
    // once, so there is no wait for the timeout to bound. Linux's blocking connect is what
    // the next two cover, and the two after them are what macOS does with the same queue.
    #[test]
    #[cfg(not(target_os = "macos"))]
    fn a_listener_whose_queue_stays_full_times_out_after_the_wait() {
        let endpoint = unique_endpoint("full-queue");
        let listener = Listener::bind(&endpoint).unwrap();
        // The smallest queue, and nobody accepts: a listener that hangs once its queue
        // filled up looks like this.
        // SAFETY: the descriptor is the listener's, open and listening.
        assert_eq!(unsafe { libc::listen(listener.listener.as_raw_fd(), 0) }, 0);

        let wait = Duration::from_millis(300);
        let mut queued = Vec::new();
        let (error, waited) = loop {
            assert!(queued.len() < 16, "(full queue): expected a connect to time out");
            let started = std::time::Instant::now();
            match Stream::connect(&endpoint, wait) {
                Ok(stream) => queued.push(stream),
                Err(error) => break (error, started.elapsed()),
            }
        };

        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "(full queue): received: {error:?}");
        assert!(
            waited >= wait && waited < Duration::from_secs(5),
            "(full queue): expected to give up after 0.3s | received: after {waited:?}"
        );
        assert!(
            error.to_string().ends_with("received: its queue of connections stayed full"),
            "(full queue): received: {error}"
        );
        remove(&endpoint);
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn a_plain_socket_connect_gives_up_on_a_full_queue_and_names_the_socket() {
        let endpoint = unique_endpoint("plain-full-queue");
        let listener = Listener::bind(&endpoint).unwrap();
        // SAFETY: the descriptor is the listener's, open and listening.
        assert_eq!(unsafe { libc::listen(listener.listener.as_raw_fd(), 0) }, 0);
        let path = path_of(&endpoint);

        let wait = Duration::from_millis(300);
        let mut queued = Vec::new();
        let error = loop {
            assert!(queued.len() < 16, "(full queue): expected a plain connect to time out");
            match super::super::connect_unix_socket(path, wait) {
                Ok(stream) => queued.push(stream),
                Err(error) => break error,
            }
        };

        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "(full queue): received: {error:?}");
        assert!(
            error.to_string().starts_with(&format!("(endpoint {}): expected", path.display())),
            "(full queue): expected the socket named | received: {error}"
        );
        assert!(!queued.is_empty(), "(queue): expected a first connection to be queued");
        remove(&endpoint);
    }

    /// The macOS side of the two tests above. With `listen(fd, 1)` the first connect
    /// joins the queue and the next is refused at once with `ECONNREFUSED`, the error of a
    /// socket nobody listens on, instead of waiting for room: the send timeout that bounds
    /// Linux's wait never starts. The error is the system's, not a `TimedOut` that names
    /// the socket and the wait.
    #[test]
    #[cfg(target_os = "macos")]
    fn a_full_queue_refuses_a_connect_at_once_where_linux_would_make_it_wait() {
        let endpoint = unique_endpoint("full-queue-macos");
        let listener = Listener::bind(&endpoint).unwrap();
        // SAFETY: the descriptor is the listener's, open and listening.
        assert_eq!(unsafe { libc::listen(listener.listener.as_raw_fd(), 1) }, 0);

        // A wait far beyond the time a refusal takes: reaching it would fail the test below.
        let wait = Duration::from_secs(30);
        let mut queued = Vec::new();
        let (error, took) = loop {
            assert!(queued.len() < 16, "(full queue): expected a connect to fail within 16");
            let started = std::time::Instant::now();
            match connect_socket(path_of(&endpoint), wait) {
                Ok(stream) => queued.push(stream),
                Err(error) => break (error, started.elapsed()),
            }
        };

        assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionRefused,
            "(connect to a full queue on macOS): expected ConnectionRefused | received: {error:?}"
        );
        assert!(
            took < Duration::from_secs(5),
            "(connect to a full queue on macOS): expected a refusal at once | received: after {took:?}"
        );
        assert!(!queued.is_empty(), "(queue): expected a first connection to be queued");
        remove(&endpoint);
    }

    /// The same through `Stream::connect`, which also checks who listens: a refusal comes
    /// back before that check, as the system's error.
    #[test]
    #[cfg(target_os = "macos")]
    fn stream_connect_to_a_full_queue_is_refused_at_once_on_macos() {
        let endpoint = unique_endpoint("full-queue-stream-macos");
        let listener = Listener::bind(&endpoint).unwrap();
        // SAFETY: the descriptor is the listener's, open and listening.
        assert_eq!(unsafe { libc::listen(listener.listener.as_raw_fd(), 1) }, 0);

        let mut streams = Vec::new();
        let (error, took) = loop {
            assert!(streams.len() < 16, "(full queue): expected a connect to fail within 16");
            let started = std::time::Instant::now();
            match Stream::connect(&endpoint, Duration::from_secs(30)) {
                Ok(stream) => streams.push(stream),
                Err(error) => break (error, started.elapsed()),
            }
        };

        assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionRefused,
            "(Stream::connect to a full queue on macOS): expected ConnectionRefused | received: {error:?}"
        );
        assert!(
            took < Duration::from_secs(5),
            "(Stream::connect to a full queue on macOS): expected a refusal at once | received: after {took:?}"
        );
        remove(&endpoint);
    }

    fn lock_path_of(endpoint: &Endpoint) -> PathBuf {
        SocketLock::path_beside(path_of(endpoint))
    }

    #[test]
    fn lock_file_is_private_and_goes_with_its_listener() {
        let endpoint = unique_endpoint("lock-file");
        let lock_path = lock_path_of(&endpoint);
        let listener = Listener::bind(&endpoint).unwrap();
        let metadata = fs::symlink_metadata(&lock_path).unwrap();
        assert!(
            metadata.is_file(),
            "(lock file): expected a regular file | received: {metadata:?}"
        );
        assert_eq!(metadata.mode() & 0o777, 0o600, "(lock file mode): expected 0600");
        assert_eq!(lock_path.parent(), path_of(&endpoint).parent(), "(lock file): same directory");

        drop(listener);
        assert!(!lock_path.exists(), "(lock file after drop): expected it removed");
        remove(&endpoint);
    }

    #[test]
    fn closing_a_listener_removes_its_lock_file_and_frees_the_lock() {
        let endpoint = unique_endpoint("lock-close");
        let listener = Listener::bind(&endpoint).unwrap();
        listener.close();
        assert!(!lock_path_of(&endpoint).exists(), "(lock file after close): expected it removed");
        // The closed listener is still alive here; its lock must not outlast the close.
        let next = Listener::bind(&endpoint);
        assert!(next.is_ok(), "(bind after close): expected the lock free | received: {next:?}");
        remove(&endpoint);
    }

    /// The lock, not a connect, says a listener is alive: a socket that refuses every
    /// connect, as a dead one and a full queue on macOS do, is kept while the lock is held.
    #[test]
    fn a_held_lock_keeps_a_socket_that_refuses_connects() {
        let endpoint = unique_endpoint("lock-held");
        let path = path_of(&endpoint);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        drop(UnixListener::bind(path).unwrap());
        let before = fs::symlink_metadata(path).unwrap();
        let holder = SocketLock::acquire(path).unwrap();

        let error = Listener::bind(&endpoint).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "(bind under a held lock): {error}");
        assert!(
            error.to_string().contains("another process holds"),
            "(bind under a held lock): expected the lock named | received: {error}"
        );
        let after = fs::symlink_metadata(path).unwrap();
        assert_eq!(
            (after.dev(), after.ino()),
            (before.dev(), before.ino()),
            "(socket under a held lock): expected it left in place"
        );
        drop(holder);
        let freed = Listener::bind(&endpoint);
        assert!(freed.is_ok(), "(bind after the lock is released): received: {freed:?}");
        remove(&endpoint);
    }

    #[test]
    fn a_symlink_in_place_of_the_lock_file_is_refused_and_not_followed() {
        let endpoint = unique_endpoint("lock-symlink");
        let path = path_of(&endpoint);
        let directory = path.parent().unwrap();
        fs::create_dir_all(directory).unwrap();
        let target = directory.join("target");
        fs::write(&target, b"untouched").unwrap();
        std::os::unix::fs::symlink(&target, lock_path_of(&endpoint)).unwrap();

        let error = Listener::bind(&endpoint).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "(lock symlink): {error}");
        assert!(
            error.to_string().contains("received: a symbolic link"),
            "(lock symlink): expected the symlink named | received: {error}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        assert!(!path.exists(), "(socket): expected none bound behind a refused lock");
        remove(&endpoint);
    }

    /// Regression test for #136: macOS refuses a connect to a full queue as it does one to
    /// a dead socket, which made `bind` remove a live listener's socket.
    #[test]
    fn a_live_listener_with_a_full_queue_is_not_replaced() {
        let endpoint = unique_endpoint("live-full-queue");
        let path = path_of(&endpoint);
        let listener = Listener::bind(&endpoint).unwrap();
        let (_queued, refusal) = fill_accept_queue(&listener, path);
        assert!(
            matches!(refusal.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionRefused),
            "(connect to a full queue): expected WouldBlock | ConnectionRefused | received: {refusal:?}"
        );
        let before = fs::symlink_metadata(path).unwrap();

        let error = Listener::bind(&endpoint).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "(second bind): received: {error}");
        let after = fs::symlink_metadata(path)
            .expect("(socket of the live listener): expected it still in place");
        assert_eq!(
            (after.dev(), after.ino()),
            (before.dev(), before.ino()),
            "(socket of the live listener): expected the same socket | received: a replaced one"
        );
        drop(listener);
        remove(&endpoint);
    }

    /// Environment variable that turns the test below into the process that binds and waits
    /// to be killed.
    const SOCKET_TO_HOLD: &str = "CHAVEIRO_TEST_UNIX_SOCKET_TO_HOLD";
    const HOLDER_READY: &str = "chaveiro-test-holder-ready";

    /// Kills the child it holds when dropped, so a failed assertion leaves no process.
    struct KillOnDrop(std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Runs twice: as the test, it starts this same test binary as a child that binds the
    /// socket (the branch at the top) and kills it with SIGKILL, so nothing gets to clean up.
    #[test]
    fn a_socket_left_by_a_killed_process_is_replaced() {
        if let Some(path) = std::env::var_os(SOCKET_TO_HOLD) {
            let _listener = Listener::bind(&Endpoint::UnixSocket(path.into())).unwrap();
            println!("{HOLDER_READY}");
            std::thread::sleep(Duration::from_secs(120));
            return;
        }

        let endpoint = unique_endpoint("killed");
        let path = path_of(&endpoint);
        let mut holder = KillOnDrop(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["a_socket_left_by_a_killed_process_is_replaced", "--nocapture"])
                .env(SOCKET_TO_HOLD, path)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let output = holder.0.stdout.take().unwrap();
        let mut lines = io::BufReader::new(output);
        let mut line = String::new();
        loop {
            line.clear();
            let read = io::BufRead::read_line(&mut lines, &mut line).unwrap();
            assert!(read > 0, "(holder process): expected {HOLDER_READY} | received: its exit");
            if line.trim() == HOLDER_READY {
                break;
            }
        }
        holder.0.kill().unwrap();
        holder.0.wait().unwrap();
        assert!(
            fs::symlink_metadata(path).unwrap().file_type().is_socket(),
            "(socket of the killed holder): expected it left behind"
        );

        let listener = Listener::bind(&endpoint)
            .expect("(bind over a socket of a killed process): expected it replaced");

        let _client = Stream::connect(&endpoint, CONNECT_WAIT).unwrap();
        listener.accept().expect("(accept on the replacing listener): expected a client");
        remove(&endpoint);
    }

    #[test]
    fn a_socket_path_too_long_for_the_address_is_refused_by_name() {
        let path = PathBuf::from(format!("/tmp/{}/agent.sock", "x".repeat(200)));
        let error = socket_address(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error:?}");
        assert!(
            error
                .to_string()
                .starts_with(&format!("(socket path {}): expected 1 to ", path.display())),
            "(long path): received: {error}"
        );
        assert!(socket_address(Path::new("/tmp/agent.sock")).is_ok());
    }

    #[test]
    fn effective_user_id_matches_the_owner_of_a_new_file() {
        let endpoint = unique_endpoint("uid");
        let directory = path_of(&endpoint).parent().unwrap();
        fs::create_dir_all(directory).unwrap();
        assert_eq!(fs::metadata(directory).unwrap().uid(), effective_user_id());
        remove(&endpoint);
    }
}
