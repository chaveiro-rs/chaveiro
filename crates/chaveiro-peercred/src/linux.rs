// SPDX-License-Identifier: MIT OR Apache-2.0

//! Linux: `SO_PEERCRED`, `SO_PEERPIDFD` and `/proc`.

#![allow(unsafe_code)]

use std::ffi::c_int;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use crate::isolation::{Isolation, NamespaceKind};
use crate::proc_namespaces::{self, ProcessFiles};
use crate::proc_stat::{self, ProcStat};
use crate::{Peer, PinStrength, ProcessInfo};

/// What ties a [`Peer`] to one process rather than to a PID.
#[derive(Debug)]
pub(crate) struct Pin {
    /// From `SO_PEERPIDFD`; `None` on kernels before 6.5 or when the peer was already gone.
    pidfd: Option<OwnedFd>,
    /// Start time of the peer, read while it was known to be the peer. `None` means the
    /// peer had exited by the time it was identified.
    start_time: Option<u64>,
}

/// Result of asking the kernel for a pidfd of the peer.
#[derive(Debug)]
enum PeerPidfd {
    Pinned(OwnedFd),
    /// The kernel predates `SO_PEERPIDFD`; fall back to comparing start times.
    Unsupported,
    /// The peer exited and was reaped before the pidfd could be created.
    PeerGone,
}

pub(crate) fn peer_of_unix_stream(stream: &UnixStream) -> io::Result<Peer> {
    let credentials = peer_credentials(stream.as_fd())?;
    let pidfd = peer_pidfd(stream.as_fd())?;
    peer_from(credentials, pidfd)
}

fn peer_from(credentials: libc::ucred, pidfd: PeerPidfd) -> io::Result<Peer> {
    // A peer in an ancestor PID namespace has no PID here and is reported as 0.
    let process_id =
        u32::try_from(credentials.pid).ok().filter(|&id| id != 0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "(SO_PEERCRED): expected a PID visible in this PID namespace | received: {}",
                    credentials.pid
                ),
            )
        })?;
    Ok(Peer {
        process_id,
        user_id: Some(credentials.uid),
        group_id: Some(credentials.gid),
        pin: pin_peer(process_id, pidfd),
    })
}

fn pin_peer(process_id: u32, pidfd: PeerPidfd) -> Pin {
    match pidfd {
        PeerPidfd::Pinned(pidfd) => {
            let start_time = read_stat(process_id).ok().map(|stat| stat.start_time);
            // The start time belongs to the peer only if the peer still held the PID after
            // the read.
            let start_time = start_time.filter(|_| !has_exited(pidfd.as_fd()));
            Pin { pidfd: Some(pidfd), start_time }
        }
        PeerPidfd::Unsupported => {
            let start_time = read_stat(process_id)
                .ok()
                .filter(|stat| !stat.has_exited())
                .map(|stat| stat.start_time);
            Pin { pidfd: None, start_time }
        }
        PeerPidfd::PeerGone => Pin { pidfd: None, start_time: None },
    }
}

pub(crate) fn pin_strength(pin: &Pin) -> PinStrength {
    if pin.pidfd.is_some() {
        return PinStrength::Pinned;
    }
    PinStrength::StartTimeOnly {
        reason: "no pidfd: SO_PEERPIDFD needs Linux 6.5 or later, or the peer had already exited"
            .to_owned(),
    }
}

pub(crate) fn is_alive(pin: &Pin, process_id: u32) -> bool {
    let Some(start_time) = pin.start_time else {
        return false;
    };
    match &pin.pidfd {
        Some(pidfd) => !has_exited(pidfd.as_fd()),
        None => read_stat(process_id)
            .is_ok_and(|stat| stat.start_time == start_time && !stat.has_exited()),
    }
}

pub(crate) fn describe_pinned(pin: &Pin, process_id: u32) -> io::Result<ProcessInfo> {
    let Some(expected_start) = pin.start_time else {
        return Err(peer_exited(process_id));
    };
    if !is_alive(pin, process_id) {
        return Err(peer_exited(process_id));
    }
    let info = describe(process_id)?;
    if info.start_time != Some(expected_start) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(peer process): expected PID {process_id} started at tick {expected_start} | \
                 received: a process started at tick {} (the PID was reused)",
                info.start_time.map_or_else(|| "unknown".to_owned(), |tick| tick.to_string())
            ),
        ));
    }
    // A pidfd that is still not readable proves the PID did not change hands during the
    // reads above.
    if !is_alive(pin, process_id) {
        return Err(peer_exited(process_id));
    }
    Ok(info)
}

pub(crate) fn describe(process_id: u32) -> io::Result<ProcessInfo> {
    let stat = read_stat(process_id)?;
    let executable = fs::read_link(format!("/proc/{process_id}/exe")).ok();
    let command_line = fs::read(format!("/proc/{process_id}/cmdline"))
        .ok()
        .and_then(|bytes| split_command_line(&bytes));
    // Reading stat again catches a PID that was reused between the reads.
    let confirmation = read_stat(process_id)?;
    if confirmation.start_time != stat.start_time {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(proc stat): expected PID {process_id} to keep start tick {} while it was read \
                 | received: start tick {}",
                stat.start_time, confirmation.start_time
            ),
        ));
    }
    let name = executable
        .as_deref()
        .and_then(|path| path.file_name())
        .map_or_else(|| stat.comm.clone(), |name| program_name(&name.to_string_lossy()).to_owned());
    Ok(ProcessInfo {
        process_id,
        parent_process_id: Some(stat.parent_process_id).filter(|&id| id != 0),
        name,
        executable,
        command_line,
        start_time: Some(stat.start_time),
        process_group_id: Some(stat.process_group_id),
        session_id: Some(stat.session_id),
        has_controlling_terminal: Some(stat.has_controlling_terminal),
    })
}

/// The name of the program whose executable is called `file_name`: without the ` (deleted)`
/// the kernel adds once an upgrade replaced the file, and without the `.NAME-wrapped` of
/// NixOS, which adds a `_` for each further wrapper.
fn program_name(file_name: &str) -> &str {
    let name = file_name.strip_suffix(" (deleted)").unwrap_or(file_name);
    name.strip_prefix('.')
        .and_then(|name| name.trim_end_matches('_').strip_suffix("-wrapped"))
        .filter(|name| !name.is_empty())
        .unwrap_or(name)
}

/// The `/proc` of the system this process runs on.
struct SystemProcessFiles;

impl ProcessFiles for SystemProcessFiles {
    fn namespace_link(&self, process_id: u32, kind: NamespaceKind) -> io::Result<String> {
        fs::read_link(format!("/proc/{process_id}/ns/{}", kind.name()))
            .map(|target| target.to_string_lossy().into_owned())
    }

    fn cgroup(&self, process_id: u32) -> io::Result<String> {
        fs::read_to_string(format!("/proc/{process_id}/cgroup"))
    }
}

/// How the peer's namespaces compare with this process's, if the PID is still the peer's
/// before and after the reads.
pub(crate) fn isolation(pin: &Pin, process_id: u32) -> Isolation {
    let exited = |when: &str| Isolation::Unreadable {
        reason: format!(
            "(peer process): expected PID {process_id} to be running {when} | received: exited"
        ),
    };
    if !is_alive(pin, process_id) {
        return exited("before its namespaces were read");
    }
    let found = proc_namespaces::compare(&SystemProcessFiles, std::process::id(), process_id);
    // The links named whichever process held the PID when they were read. A peer that is
    // still running now held it throughout.
    if !is_alive(pin, process_id) {
        return exited("after its namespaces were read");
    }
    found
}

/// The target of `/proc/<pid>/cwd`, if the PID still belongs to the process that started at
/// `start_time` before and after the read.
pub(crate) fn working_directory(process_id: u32, start_time: u64) -> io::Result<PathBuf> {
    let reused = |found: u64| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(working directory): expected PID {process_id} started at tick {start_time} | \
                 received: a process started at tick {found} (the PID was reused)"
            ),
        )
    };
    let before = read_stat(process_id)?;
    if before.start_time != start_time {
        return Err(reused(before.start_time));
    }
    let path = format!("/proc/{process_id}/cwd");
    let directory = fs::read_link(&path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("(working directory): expected the target of {path} | received: {error}"),
        )
    })?;
    // The link was read between the two stats: the same start time on both sides means the
    // PID did not change hands in between.
    let after = read_stat(process_id)?;
    if after.start_time != start_time {
        return Err(reused(after.start_time));
    }
    Ok(directory)
}

fn read_stat(process_id: u32) -> io::Result<ProcStat> {
    let path = format!("/proc/{process_id}/stat");
    let line = fs::read_to_string(&path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("(proc stat): expected a readable {path} | received: {error}"),
        )
    })?;
    let stat = proc_stat::parse(&line)?;
    if stat.process_id != process_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(proc stat): expected PID {process_id} in {path} | received: {}",
                stat.process_id
            ),
        ));
    }
    Ok(stat)
}

/// Splits `/proc/<pid>/cmdline`, NUL-separated with a trailing NUL. A process that
/// rewrote its arguments may leave no NUL at all; the text is then one argument.
fn split_command_line(bytes: &[u8]) -> Option<Vec<String>> {
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if bytes.is_empty() {
        return None;
    }
    Some(
        bytes
            .split(|&byte| byte == 0)
            .map(|arg| String::from_utf8_lossy(arg).into_owned())
            .collect(),
    )
}

fn peer_exited(process_id: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("(peer process): expected PID {process_id} to be running | received: exited"),
    )
}

fn peer_credentials(socket: BorrowedFd<'_>) -> io::Result<libc::ucred> {
    let mut credentials = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut length = socklen_of::<libc::ucred>();
    // SAFETY: `credentials` is a writable `ucred` and `length` holds its size, which is
    // what SO_PEERCRED fills; the fd is borrowed for the duration of the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut length,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("(SO_PEERCRED): expected credentials of a connected peer | received: {error}"),
        ));
    }
    Ok(credentials)
}

fn peer_pidfd(socket: BorrowedFd<'_>) -> io::Result<PeerPidfd> {
    let mut raw_pidfd: c_int = -1;
    let mut length = socklen_of::<c_int>();
    // SAFETY: `raw_pidfd` is a writable int and `length` holds its size, which is what
    // SO_PEERPIDFD fills; the fd is borrowed for the duration of the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut raw_pidfd).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return classify_pidfd_error(io::Error::last_os_error());
    }
    if raw_pidfd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("(SO_PEERPIDFD): expected a file descriptor | received: {raw_pidfd}"),
        ));
    }
    // SAFETY: SO_PEERPIDFD returned a new pidfd that nothing else owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd) };
    Ok(PeerPidfd::Pinned(pidfd))
}

fn classify_pidfd_error(error: io::Error) -> io::Result<PeerPidfd> {
    match error.raw_os_error() {
        Some(libc::ENOPROTOOPT) => Ok(PeerPidfd::Unsupported),
        // ESRCH (6.9+) or EINVAL (6.5 to 6.8): the peer has no thread-group leader left.
        Some(libc::ESRCH | libc::EINVAL) => Ok(PeerPidfd::PeerGone),
        _ => Err(io::Error::new(
            error.kind(),
            format!("(SO_PEERPIDFD): expected a pidfd or ENOPROTOOPT | received: {error}"),
        )),
    }
}

/// A pidfd polls readable once its process has exited, zombies included.
fn has_exited(pidfd: BorrowedFd<'_>) -> bool {
    let mut poll_fd = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `poll_fd` is one valid pollfd whose fd is borrowed for the call, and the
    // timeout of 0 makes the call return immediately.
    let ready = unsafe { libc::poll(&raw mut poll_fd, 1, 0) };
    // An error cannot confirm the process is running, so it counts as exited.
    ready != 0
}

fn socklen_of<T>() -> libc::socklen_t {
    libc::socklen_t::try_from(size_of::<T>()).unwrap_or(libc::socklen_t::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{self, ConnectedChild};
    use std::os::unix::net::UnixListener;

    fn own_user_id() -> u32 {
        // SAFETY: getuid has no preconditions and cannot fail.
        unsafe { libc::getuid() }
    }

    #[test]
    fn socket_pair_peer_is_this_process() {
        let (server_end, _client_end) = UnixStream::pair().unwrap();
        let peer = Peer::of_unix_stream(&server_end).unwrap();
        assert_eq!(peer.process_id(), std::process::id());
        assert_eq!(peer.user_id(), Some(own_user_id()));
        // SAFETY: getgid has no preconditions and cannot fail.
        assert_eq!(peer.group_id(), Some(unsafe { libc::getgid() }));
        assert!(peer.pin.pidfd.is_some(), "expected SO_PEERPIDFD (Linux 6.5+) | received: none");
        assert_eq!(peer.pin_strength(), PinStrength::Pinned);
        assert!(peer.is_alive());

        let info = peer.process().unwrap();
        assert_eq!(info.process_id, std::process::id());
        assert_eq!(info.name, test_support::current_executable_name());
        assert_eq!(info.executable, Some(std::env::current_exe().unwrap()));
    }

    /// Regression: after a package upgrade no program was known by its name any more.
    #[test]
    fn a_program_keeps_its_name_when_it_was_upgraded_or_wrapped() {
        for (file_name, expected) in [
            ("ssh", "ssh"),
            ("ssh (deleted)", "ssh"),
            // A file of that very name, deleted: only what the kernel added goes.
            ("ssh (deleted) (deleted)", "ssh (deleted)"),
            (".gnome-shell-wrapped", "gnome-shell"),
            (".gnome-shell-wrapped_", "gnome-shell"),
            (".gnome-shell-wrapped (deleted)", "gnome-shell"),
            ("gnome-shell-wrapped", "gnome-shell-wrapped"),
            (".-wrapped", ".-wrapped"),
            (".hidden", ".hidden"),
        ] {
            assert_eq!(program_name(file_name), expected, "(file name {file_name:?})");
        }
    }

    #[test]
    fn child_peer_is_the_child_and_is_not_described_after_it_dies() {
        if let Some(socket_path) = test_support::child_target() {
            let _connection = UnixStream::connect(socket_path).unwrap();
            test_support::hold_connection_until_stdin_closes();
            return;
        }
        let socket_path = std::env::temp_dir().join(test_support::unique_name("sock"));
        let listener = UnixListener::bind(&socket_path).unwrap();
        let mut child = ConnectedChild::spawn(
            "linux::tests::child_peer_is_the_child_and_is_not_described_after_it_dies",
            socket_path.to_str().unwrap(),
        );
        let (server_end, _) = listener.accept().unwrap();
        fs::remove_file(&socket_path).unwrap();

        let peer = Peer::of_unix_stream(&server_end).unwrap();
        let fallback =
            peer_from(peer_credentials(server_end.as_fd()).unwrap(), PeerPidfd::Unsupported)
                .unwrap();
        assert!(peer.pin.pidfd.is_some(), "expected SO_PEERPIDFD (Linux 6.5+) | received: none");
        assert_eq!(peer.process_id(), child.id());
        assert_eq!(fallback.process_id(), child.id());
        assert!(peer.is_alive());
        assert!(fallback.is_alive());

        let info = peer.process().unwrap();
        assert_eq!(info.parent_process_id, Some(std::process::id()));
        assert_eq!(info.name, test_support::current_executable_name());
        assert_eq!(fallback.process().unwrap(), info);
        let parents = info.ancestors(1);
        assert_eq!(parents.len(), 1);
        assert_eq!(parents[0].process_id, std::process::id());

        child.kill_and_reap();
        for (label, peer) in [("pidfd", &peer), ("start time", &fallback)] {
            assert!(!peer.is_alive(), "({label}): expected a dead peer | received: alive");
            let error = peer.process().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound, "({label}): {error}");
        }
    }

    #[test]
    fn fallback_detects_a_reused_pid_by_start_time() {
        let process_id = std::process::id();
        let pin = pin_peer(process_id, PeerPidfd::Unsupported);
        assert!(pin.pidfd.is_none());
        assert!(
            matches!(pin_strength(&pin), PinStrength::StartTimeOnly { ref reason } if reason.contains("SO_PEERPIDFD")),
            "(pin strength): expected start time only, naming SO_PEERPIDFD | received: {:?}",
            pin_strength(&pin)
        );
        assert!(is_alive(&pin, process_id));
        assert_eq!(describe_pinned(&pin, process_id).unwrap().process_id, process_id);

        let start_time = pin.start_time.unwrap();
        let other_process = Pin { pidfd: None, start_time: Some(start_time + 1) };
        assert!(!is_alive(&other_process, process_id));
        let error = describe_pinned(&other_process, process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            error.to_string(),
            format!("(peer process): expected PID {process_id} to be running | received: exited")
        );
    }

    #[test]
    fn start_time_mismatch_is_reported_as_a_reused_pid() {
        // A live pidfd for this process paired with a start time from another one: only the
        // start-time comparison can catch it.
        let (server_end, _client_end) = UnixStream::pair().unwrap();
        let PeerPidfd::Pinned(pidfd) = peer_pidfd(server_end.as_fd()).unwrap() else {
            panic!("(SO_PEERPIDFD): expected a pidfd on Linux 6.5+ | received: none");
        };
        let process_id = std::process::id();
        let mismatched = Pin { pidfd: Some(pidfd), start_time: Some(0) };
        let error = describe_pinned(&mismatched, process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("(the PID was reused)"), "received: {error}");
    }

    #[test]
    fn peer_that_is_gone_is_dead_and_undescribed() {
        let pin = pin_peer(std::process::id(), PeerPidfd::PeerGone);
        assert!(!is_alive(&pin, std::process::id()));
        let error = describe_pinned(&pin, std::process::id()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn pidfd_errors_select_fallback_gone_or_failure() {
        let unsupported = classify_pidfd_error(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
        assert!(matches!(unsupported, Ok(PeerPidfd::Unsupported)), "received: {unsupported:?}");
        for errno in [libc::ESRCH, libc::EINVAL] {
            let gone = classify_pidfd_error(io::Error::from_raw_os_error(errno));
            assert!(matches!(gone, Ok(PeerPidfd::PeerGone)), "errno {errno}: {gone:?}");
        }
        let error = classify_pidfd_error(io::Error::from_raw_os_error(libc::EBADF)).unwrap_err();
        assert!(
            error.to_string().starts_with("(SO_PEERPIDFD): expected a pidfd or ENOPROTOOPT"),
            "received: {error}"
        );
    }

    #[test]
    fn working_directory_of_this_process_is_read_from_proc_at_its_start_time() {
        let process_id = std::process::id();
        let start_time = read_stat(process_id).unwrap().start_time;
        let read = working_directory(process_id, start_time).unwrap();
        assert_eq!(read, std::env::current_dir().unwrap(), "(working directory)");
        let error = working_directory(process_id, start_time + 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
        assert!(error.to_string().contains("(the PID was reused)"), "received: {error}");
    }

    #[test]
    fn working_directory_that_was_removed_keeps_the_kernels_deleted_suffix() {
        const THIS_TEST: &str =
            "linux::tests::working_directory_that_was_removed_keeps_the_kernels_deleted_suffix";
        if test_support::child_target().is_some() {
            test_support::hold_connection_until_stdin_closes();
            return;
        }
        let scratch = std::env::temp_dir().join(test_support::unique_name("deleted-cwd"));
        fs::create_dir_all(&scratch).unwrap();
        let mut child = ConnectedChild::spawn_in(THIS_TEST, "unused", &scratch);
        fs::remove_dir(&scratch).unwrap();
        let start_time = read_stat(child.id()).unwrap().start_time;
        let read = working_directory(child.id(), start_time);
        child.kill_and_reap();
        let read = read.unwrap();
        assert!(
            read.to_string_lossy().ends_with(" (deleted)"),
            "(working directory): expected the ` (deleted)` suffix | received: {}",
            read.display()
        );
    }

    #[test]
    fn a_peer_in_this_process_shares_its_namespaces() {
        let (server_end, _client_end) = UnixStream::pair().unwrap();
        let peer = Peer::of_unix_stream(&server_end).unwrap();
        assert_eq!(peer.isolation(), Isolation::Shared);
    }

    #[test]
    fn a_peer_that_exited_has_unreadable_namespaces() {
        // A live PID, as the namespaces of any process are readable: only the pin says that
        // the process it names is gone.
        let process_id = std::process::id();
        let pin = pin_peer(process_id, PeerPidfd::PeerGone);
        let Isolation::Unreadable { reason } = isolation(&pin, process_id) else {
            panic!("expected Isolation::Unreadable for a peer that is gone | received: other");
        };
        assert!(
            reason.contains(&format!("expected PID {process_id} to be running")),
            "(reason): expected the PID and what was expected | received: {reason}"
        );
    }

    /// A program that runs its command line in a new user namespace, when this system lets
    /// the user make one: no root, no container runtime. Where it does not, the test prints
    /// why and passes, unless `CHAVEIRO_TEST_USER_NAMESPACES` is set, as on CI.
    fn user_namespace_wrapper() -> Option<[&'static str; 2]> {
        let wrapper = ["unshare", "-Ur"];
        let output =
            std::process::Command::new(wrapper[0]).args(&wrapper[1..]).arg("true").output();
        if output.as_ref().is_ok_and(|output| output.status.success()) {
            return Some(wrapper);
        }
        assert!(
            std::env::var_os("CHAVEIRO_TEST_USER_NAMESPACES").is_none(),
            "(CHAVEIRO_TEST_USER_NAMESPACES set): expected `unshare -Ur` to make a user namespace \
             | received: {output:?}"
        );
        eprintln!("skipped: `unshare -Ur` cannot make a user namespace on this system: {output:?}");
        None
    }

    #[test]
    fn a_peer_in_another_user_namespace_is_separate() {
        const THIS_TEST: &str = "linux::tests::a_peer_in_another_user_namespace_is_separate";
        if let Some(socket_path) = test_support::child_target() {
            let _connection = UnixStream::connect(socket_path).unwrap();
            test_support::hold_connection_until_stdin_closes();
            return;
        }
        let Some(wrapper) = user_namespace_wrapper() else {
            return;
        };
        let socket_path = std::env::temp_dir().join(test_support::unique_name("userns"));
        let listener = UnixListener::bind(&socket_path).unwrap();
        let mut child =
            ConnectedChild::spawn_through(&wrapper, THIS_TEST, socket_path.to_str().unwrap());
        let (server_end, _) = listener.accept().unwrap();
        fs::remove_file(&socket_path).unwrap();

        let peer = Peer::of_unix_stream(&server_end).unwrap();
        let own_user_namespace = fs::read_link("/proc/self/ns/user").unwrap();
        let peer_user_namespace = fs::read_link(format!("/proc/{}/ns/user", child.id())).unwrap();
        let isolation = peer.isolation();
        child.kill_and_reap();

        let Isolation::Separate { namespaces, .. } = isolation else {
            panic!(
                "(isolation): expected Separate for a peer in a new user namespace | received: \
                 {isolation:?}"
            );
        };
        // Only the user namespace is new: `unshare -Ur` leaves the PID and mount ones.
        assert_eq!(
            namespaces.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [peer_user_namespace.to_string_lossy().into_owned()],
            "(namespaces): expected the child's user namespace, which is not {own_user_namespace:?}"
        );
    }

    #[test]
    fn hidden_pid_zero_is_rejected() {
        let credentials = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let error = peer_from(credentials, PeerPidfd::PeerGone).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(SO_PEERCRED): expected a PID visible in this PID namespace | received: 0"
        );
    }

    #[test]
    fn command_line_splits_on_nul() {
        assert_eq!(
            split_command_line(b"ssh\0-T\0git@example.com\0"),
            Some(vec!["ssh".to_owned(), "-T".to_owned(), "git@example.com".to_owned()])
        );
        assert_eq!(
            split_command_line(b"rewritten title"),
            Some(vec!["rewritten title".to_owned()])
        );
        assert_eq!(split_command_line(b""), None);
        assert_eq!(split_command_line(b"\0"), None);
    }
}
