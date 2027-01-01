// SPDX-License-Identifier: MIT OR Apache-2.0

//! Who is on the other end of a local socket or pipe.
//!
//! A local server that makes access decisions per client needs to name the client process
//! and to be sure that the name still belongs to that client when it is shown. A process ID
//! alone does not give that: the client can exit and the ID can be handed to an unrelated
//! process before the server reads `/proc` or opens the process.
//!
//! [`Peer`] captures the client at accept time together with an OS handle that pins its
//! identity:
//!
//! - Linux: `SO_PEERCRED` for the PID, UID and GID, and a pidfd from `SO_PEERPIDFD`
//!   (kernel 6.5 or later). On older kernels the start time read from `/proc/<pid>/stat`
//!   at accept time stands in for the pidfd.
//! - macOS: `getpeereid` for the UID and GID, `LOCAL_PEERPID` for the PID, and the peer's
//!   audit token (`LOCAL_PEERTOKEN`), which must agree with both or the peer is refused.
//!   There is no pidfd, so the pin is the token's PID version, compared at accept time and on
//!   every later read with the live token of that PID (`task_name_for_pid`, then
//!   `task_info`), plus the start time from `proc_pidinfo`. Where the kernel refuses the
//!   task name port, the process's unique ID (`proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)`,
//!   never reused) pins instead, once its PID version matches the token and
//!   `LOCAL_PEERTOKEN` read again shows the same process still holds the PID; otherwise the
//!   peer is reported as exited. The start time alone pins only when that call fails too.
//!   [`Peer::pin_strength`] says which pin was taken. The kernel reads the token of
//!   whichever process holds the PID when the option is read, not at `connect`, so a peer
//!   that exited and whose PID went to another process of the same user before that first
//!   read is still taken for the new one (another user's process fails the UID check), and
//!   a peer that executes another program before that read is accepted as the new image.
//!   One that executes after it is identified is refused. Two processes that share the
//!   descriptor are told apart only by which used it last.
//! - Windows: `GetNamedPipeClientProcessId`, then a process handle opened immediately.
//!   Windows does not reuse a PID while a handle to its process is open.
//!
//! [`Peer::process`] returns a [`ProcessInfo`] snapshot only after checking it against the
//! pinned identity, and fails once the peer has exited. [`ProcessInfo::ancestors`] walks the
//! parent chain for process-tree policies, and [`ProcessInfo::working_directory`] reads where
//! a process is working, on request. [`Peer::isolation`] tells a peer in another user, PID or
//! mount namespace (a container) from one in this process's, and names the container when its
//! cgroup does. Other platforms compile, and every call there returns
//! [`std::io::ErrorKind::Unsupported`], except [`Peer::isolation`], which reports every peer as
//! sharing the namespaces of this process.
//!
//! ```
//! # #[cfg(any(target_os = "linux", target_os = "macos"))]
//! # fn main() -> std::io::Result<()> {
//! use chaveiro_peercred::Peer;
//! use std::os::unix::net::UnixStream;
//!
//! let (server_end, _client_end) = UnixStream::pair()?;
//! let peer = Peer::of_unix_stream(&server_end)?;
//! assert_eq!(peer.process_id(), std::process::id());
//! assert!(peer.is_alive());
//!
//! let process = peer.process()?;
//! let parents = process.ancestors(8);
//! println!("{} ({}), started by {:?}", process.name, process.process_id, parents.first());
//! # Ok(())
//! # }
//! # #[cfg(not(any(target_os = "linux", target_os = "macos")))]
//! # fn main() {}
//! ```

use std::io;
use std::path::PathBuf;

mod isolation;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
// Parsers of what the system returns are built on every host in tests, so their layout is
// checked without a machine of the kind that produces it.
#[cfg(any(target_os = "macos", test))]
mod audit_token;
#[cfg(any(target_os = "macos", test))]
mod proc_args;
#[cfg(any(target_os = "linux", test))]
mod proc_namespaces;
#[cfg(any(target_os = "linux", test))]
mod proc_stat;
// Two attributes, because clippy only treats a bare `cfg(test)` as test code.
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod test_support;
#[cfg(any(target_os = "macos", test))]
mod unique_identity;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod unsupported;
#[cfg(windows)]
mod windows;

pub use isolation::{Container, DifferingNamespace, Isolation, NamespaceKind};

#[cfg(target_os = "linux")]
use linux as sys;
#[cfg(target_os = "macos")]
use macos as sys;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use unsupported as sys;
#[cfg(windows)]
use windows as sys;

/// Identity of the process at the other end of a local connection, captured at accept time.
///
/// Holds an OS handle (a pidfd on Linux, a process handle on Windows) for as long as it
/// lives, so drop it when the connection closes.
#[derive(Debug)]
pub struct Peer {
    process_id: u32,
    user_id: Option<u32>,
    group_id: Option<u32>,
    pin: sys::Pin,
}

impl Peer {
    /// Identifies the process on the other end of a connected Unix stream socket.
    ///
    /// Call it right after `accept`: the kernel records the peer when it connects, and the
    /// pidfd taken here keeps that record from going stale. If the peer has already exited
    /// the call still succeeds, and [`Peer::is_alive`] reports `false`.
    ///
    /// # Errors
    ///
    /// Fails if the socket has no peer credentials, if the peer's PID is not visible in this
    /// PID namespace, on macOS with [`io::ErrorKind::InvalidData`] if the peer's audit token
    /// names another PID or user than `LOCAL_PEERPID` and `getpeereid` do, and with
    /// [`io::ErrorKind::Unsupported`] on Unixes other than Linux and macOS.
    #[cfg(unix)]
    pub fn of_unix_stream(stream: &std::os::unix::net::UnixStream) -> io::Result<Peer> {
        sys::peer_of_unix_stream(stream)
    }

    /// Identifies the client of a connected named pipe, given the server end.
    ///
    /// Call it right after `ConnectNamedPipe`. The client process is opened immediately;
    /// a client that exited before this call and whose PID was already reused cannot be
    /// told apart, so a server that cares should exchange a message first.
    ///
    /// # Errors
    ///
    /// Fails if the handle is not a connected pipe server end or the client process cannot
    /// be opened with `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`.
    #[cfg(windows)]
    pub fn of_named_pipe(server_end: std::os::windows::io::BorrowedHandle<'_>) -> io::Result<Peer> {
        sys::peer_of_named_pipe(server_end)
    }

    /// PID of the peer as reported by the kernel at connect time.
    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    /// Effective UID of the peer at connect time. `None` on Windows.
    pub fn user_id(&self) -> Option<u32> {
        self.user_id
    }

    /// Effective GID of the peer at connect time. `None` on Windows.
    pub fn group_id(&self) -> Option<u32> {
        self.group_id
    }

    /// How firmly the peer is tied to its process, so a server can log when the strongest pin
    /// the platform offers was not available.
    pub fn pin_strength(&self) -> PinStrength {
        sys::pin_strength(&self.pin)
    }

    /// Whether the peer process is still running. A zombie counts as exited.
    pub fn is_alive(&self) -> bool {
        sys::is_alive(&self.pin, self.process_id)
    }

    /// Snapshot of the peer process, verified against the pinned handle so a recycled PID
    /// is never described.
    ///
    /// # Errors
    ///
    /// Fails with [`io::ErrorKind::NotFound`] once the peer has exited or its PID belongs to
    /// another process, and with the underlying error if the process cannot be read.
    pub fn process(&self) -> io::Result<ProcessInfo> {
        sys::describe_pinned(&self.pin, self.process_id)
    }

    /// Whether the peer runs in the user, PID and mount namespaces of this process.
    ///
    /// A process in a container reaches a socket that was bind-mounted into it with the
    /// credentials of an ordinary local client, and a rootless container maps its root to
    /// the user who started it. What tells it apart is its namespaces. On Linux this
    /// compares `/proc/<pid>/ns/{user,pid,mnt}` of the peer with this process's, and reads
    /// the peer's cgroup to name the container when it can. The peer has to still be the
    /// process that connected, before and after the reads.
    ///
    /// A peer whose namespaces cannot be read (it exited, `hidepid` hides it, or it is not
    /// dumpable, which forbids following its links) is [`Isolation::Unreadable`], never
    /// [`Isolation::Shared`]. Other platforms have no such namespaces and report
    /// [`Isolation::Shared`].
    pub fn isolation(&self) -> Isolation {
        #[cfg(target_os = "linux")]
        {
            sys::isolation(&self.pin, self.process_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Isolation::Shared
        }
    }
}

/// What ties a [`Peer`] to one process rather than to a PID; see [`Peer::pin_strength`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinStrength {
    /// The platform's strongest pin: a pidfd (Linux 6.5 or later), an open process handle
    /// (Windows), or the audit token's PID version checked against the live token or, where
    /// the name port is refused, against the never-reused unique ID (macOS).
    Pinned,
    /// Only the start time read at accept time; a PID reused before that read is not caught,
    /// and a process that started at the same time is not told apart.
    StartTimeOnly {
        /// Why nothing stronger was available, for a log line.
        reason: String,
    },
}

/// A snapshot of one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// The process ID.
    pub process_id: u32,
    /// The parent's PID; `None` when the process has no parent (PID 0 on either OS).
    pub parent_process_id: Option<u32>,
    /// File name of the executable. On Linux, the kernel's 15-byte `comm` when the
    /// executable link cannot be read (another user's process, a kernel thread, a zombie).
    /// There it is the program's name, without the ` (deleted)` of an upgraded package and
    /// without the `.NAME-wrapped` that NixOS gives a program behind a wrapper.
    pub name: String,
    /// Full path of the executable, when readable. On Linux a deleted executable keeps the
    /// kernel's ` (deleted)` suffix.
    pub executable: Option<PathBuf>,
    /// Arguments, starting with `argv[0]`; `None` when unreadable or empty.
    pub command_line: Option<Vec<String>>,
    /// Opaque start time, only comparable between processes on the same host: clock ticks
    /// since boot on Linux, microseconds since the epoch on macOS, the creation `FILETIME`
    /// on Windows.
    pub start_time: Option<u64>,
    /// Process group ID. Unix only.
    pub process_group_id: Option<u32>,
    /// Unix session ID, or the Windows terminal-services session ID.
    pub session_id: Option<u32>,
    /// Whether it has a controlling terminal. Unix only.
    pub has_controlling_terminal: Option<bool>,
}

impl ProcessInfo {
    /// Reads the process with this PID now.
    ///
    /// Nothing pins the PID, so the result describes whichever process holds it at the time
    /// of the call. Use [`Peer::process`] for a connection's peer.
    ///
    /// # Errors
    ///
    /// Fails if no process has this PID, if it cannot be opened or read, and with
    /// [`io::ErrorKind::Unsupported`] on platforms other than Linux, macOS and Windows.
    pub fn of(process_id: u32) -> io::Result<ProcessInfo> {
        sys::describe(process_id)
    }

    /// The directory this process is working in now.
    ///
    /// Read on demand rather than stored in [`ProcessInfo`]: most callers never need it, and
    /// Windows needs a stronger process handle for it than for the rest. The process's own
    /// `chdir` moves it at any time and can point it anywhere, so treat it as a hint about
    /// what the process is doing, never as a fact about where it was started or what it may
    /// touch.
    ///
    /// The directory is read only if the process holding the PID still started at
    /// [`ProcessInfo::start_time`], both before and after the read, so a recycled PID is
    /// never described.
    ///
    /// - Linux: the target of `/proc/<pid>/cwd`. A directory that was removed keeps the
    ///   kernel's ` (deleted)` suffix.
    /// - macOS: `proc_pidinfo(PROC_PIDVNODEPATHINFO)`.
    /// - Windows: `CurrentDirectory` in the process's PEB, read with `ReadProcessMemory`. This
    ///   opens the process with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`, which
    ///   [`Peer`] and [`ProcessInfo::of`] do not need, so a process that refuses those rights
    ///   (a protected one) is described without it. A 32-bit process on 64-bit Windows keeps
    ///   its directory in a second PEB and is refused with [`io::ErrorKind::Unsupported`].
    ///   So is every call from a program built for a 32-bit target: it would see the 32-bit
    ///   views of the system structures, and only the 64-bit ones are read.
    ///
    /// # Errors
    ///
    /// Fails with [`io::ErrorKind::InvalidInput`] when this snapshot has no start time to
    /// check against, with [`io::ErrorKind::NotFound`] when the process has exited or its PID
    /// belongs to another process, with the underlying error when the system refuses (another
    /// user's process, a protected one), and with [`io::ErrorKind::Unsupported`] on platforms
    /// other than Linux, macOS and Windows.
    pub fn working_directory(&self) -> io::Result<PathBuf> {
        let Some(start_time) = self.start_time else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "(working directory): expected PID {} to have a start time, to tell it from \
                     a reused PID | received: none",
                    self.process_id
                ),
            ));
        };
        sys::working_directory(self.process_id, start_time)
    }

    /// Parent, grandparent, and so on, nearest first, at most `limit` entries.
    ///
    /// Stops before PID 0 and 1, at a process that cannot be read, and at a "parent" that
    /// started after its child: Windows hands an exited parent's PID to new processes, and
    /// a PID that changed hands is not part of this tree.
    pub fn ancestors(&self, limit: usize) -> Vec<ProcessInfo> {
        let mut chain: Vec<ProcessInfo> = Vec::new();
        let mut child_id = self.process_id;
        let mut child_start = self.start_time;
        let mut next = self.parent_process_id;
        while chain.len() < limit {
            let Some(parent_id) = next.filter(|&id| id > 1 && id != child_id) else {
                break;
            };
            let Ok(parent) = ProcessInfo::of(parent_id) else {
                break;
            };
            if !started_no_later(parent.start_time, child_start) {
                break;
            }
            child_id = parent.process_id;
            child_start = parent.start_time;
            next = parent.parent_process_id;
            chain.push(parent);
        }
        chain
    }
}

/// Whether a parent with start time `parent` can have created a child started at `child`.
/// An unknown start time cannot rule out a reused PID, so it fails the check.
fn started_no_later(parent: Option<u64>, child: Option<u64>) -> bool {
    matches!((parent, child), (Some(parent), Some(child)) if parent <= child)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_started_after_child_is_rejected() {
        assert!(started_no_later(Some(10), Some(10)));
        assert!(started_no_later(Some(9), Some(10)));
        assert!(!started_no_later(Some(11), Some(10)));
        assert!(!started_no_later(None, Some(10)));
        assert!(!started_no_later(Some(10), None));
    }
}

/// Tests that read real processes, on the platforms that have a backend.
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod live_tests {
    use super::*;

    #[test]
    fn describes_the_current_process() {
        let info = ProcessInfo::of(std::process::id()).unwrap();
        assert_eq!(info.process_id, std::process::id());
        assert_eq!(info.name, test_support::current_executable_name());
        assert!(info.start_time.is_some(), "expected a start time | received: {info:?}");
        assert!(info.parent_process_id.is_some(), "expected a parent | received: {info:?}");
        assert!(
            info.command_line.as_ref().is_some_and(|arguments| !arguments.is_empty()),
            "expected a non-empty command line | received: {info:?}"
        );
    }

    /// Whether two paths name the same directory, whatever the spelling: the system may
    /// return a long form, a symlink target or another case than `current_dir`.
    fn same_directory(left: &std::path::Path, right: &std::path::Path) -> bool {
        match (left.canonicalize(), right.canonicalize()) {
            (Ok(left), Ok(right)) => left == right,
            _ => false,
        }
    }

    #[test]
    fn working_directory_of_this_process_is_its_current_directory() {
        let info = ProcessInfo::of(std::process::id()).unwrap();
        let read = info.working_directory().unwrap();
        let expected = std::env::current_dir().unwrap();
        assert!(
            same_directory(&read, &expected),
            "(working directory): expected {} | received: {}",
            expected.display(),
            read.display()
        );
    }

    #[test]
    fn working_directory_of_a_child_is_the_directory_it_was_started_in() {
        const THIS_TEST: &str =
            "live_tests::working_directory_of_a_child_is_the_directory_it_was_started_in";
        if test_support::child_target().is_some() {
            test_support::hold_connection_until_stdin_closes();
            return;
        }
        let scratch = std::env::temp_dir().join(test_support::unique_name("cwd"));
        std::fs::create_dir_all(&scratch).unwrap();
        let mut child = test_support::ConnectedChild::spawn_in(THIS_TEST, "unused", &scratch);
        let read = ProcessInfo::of(child.id()).and_then(|info| info.working_directory());
        let matches = read.as_ref().is_ok_and(|read| same_directory(read, &scratch));
        // The child holds its directory open: end it before removing the directory.
        child.kill_and_reap();
        std::fs::remove_dir_all(&scratch).unwrap();
        assert!(
            matches,
            "(working directory): expected {} | received: {read:?}",
            scratch.display()
        );
    }

    #[test]
    fn working_directory_needs_a_start_time_to_rule_out_a_reused_pid() {
        let info = ProcessInfo { start_time: None, ..ProcessInfo::of(std::process::id()).unwrap() };
        let error = info.working_directory().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
        assert!(
            error.to_string().contains(&format!("PID {}", std::process::id())),
            "expected the PID in the message | received: {error}"
        );
    }

    #[test]
    fn working_directory_of_another_process_with_the_same_pid_is_refused() {
        // The PID is this process's, the start time is not: the PID looks reused.
        let real = ProcessInfo::of(std::process::id()).unwrap();
        let reused = ProcessInfo { start_time: real.start_time.map(|time| time + 1), ..real };
        let error = reused.working_directory().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[test]
    fn unknown_process_id_is_an_error_naming_it() {
        let error = ProcessInfo::of(u32::MAX).unwrap_err();
        assert!(
            error.to_string().contains(&u32::MAX.to_string()),
            "expected the PID in the message | received: {error}"
        );
    }

    #[test]
    fn ancestors_start_at_the_parent_and_respect_the_limit() {
        let info = ProcessInfo::of(std::process::id()).unwrap();
        assert!(info.ancestors(0).is_empty());

        let parents = info.ancestors(1);
        assert_eq!(parents.len(), 1, "expected the test runner as parent | received: {parents:?}");
        assert_eq!(Some(parents[0].process_id), info.parent_process_id);
        assert!(parents[0].start_time <= info.start_time);

        let chain = info.ancestors(64);
        assert!(chain.len() <= 64);
        assert!(chain.iter().all(|ancestor| ancestor.process_id > 1));
        for pair in chain.windows(2) {
            assert_eq!(Some(pair[1].process_id), pair[0].parent_process_id);
        }
    }
}
