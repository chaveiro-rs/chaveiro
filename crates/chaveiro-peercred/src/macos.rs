// SPDX-License-Identifier: MIT OR Apache-2.0

//! macOS: `getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, `proc_pidinfo` and the Mach task
//! name port.
//!
//! macOS has no pidfd, so a [`Peer`] is pinned by what the kernel keeps apart for each
//! process, read when it is identified, and every later read must find the same:
//!
//! 1. The audit token of the peer (`LOCAL_PEERTOKEN`) gives its PID, effective UID and PID
//!    version. The UID must equal the one `getpeereid` recorded at connect, and the PID must
//!    equal `LOCAL_PEERPID`; otherwise the peer is refused. The PID version comes from a
//!    counter that every fork and exec advances, so a reused PID, and a process that
//!    executed another program, carry another one.
//! 2. The live token of that PID is read through the task name port (`task_name_for_pid`,
//!    then `task_info(TASK_AUDIT_TOKEN)`), when pinning and on every later read, and must
//!    carry the same PID version. The kernel allows the name port to the same user (real and
//!    effective UID both) without an entitlement, unless a security policy refuses it.
//! 3. Where the name port is refused, `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)` stands in
//!    for the live token. It needs no permission and returns `p_uniqueid`, which the kernel
//!    never reuses, and `p_idversion`, the token's PID version. It must carry the peer
//!    token's version when it is read, and every later read must find the same unique ID and
//!    version. `Pin::version` keeps the refusal (the `kern_return_t`) for the log.
//! 4. The start time from `proc_pidinfo` is kept as a further pin. It comes from another
//!    kernel structure than the token, and it is the only pin left when the peer token cannot
//!    be read at all.
//!
//! What `LOCAL_PEERTOKEN` does not give, from xnu's `bsd/kern/uipc_usrreq.c`: it is not
//! recorded at `connect`. The kernel takes the PID the peer socket last used
//! (`peerso->last_pid`, the same field `LOCAL_PEERPID` returns), finds the process that holds
//! that PID now, and returns its task's token. `getpeereid` (`LOCAL_PEERCRED`) is the one
//! value recorded at connect.
//!
//! What stays open:
//!
//! - A peer that exits and whose PID is reused before this module first reads the token is
//!   pinned as the new process, when that process runs as the same user (a different user
//!   fails the UID cross-check). The window is the time a connection waits in the
//!   listener's queue; the same window exists on Linux before 6.5. A kqueue registration
//!   (`EVFILT_PROC` with `NOTE_EXIT`) at accept time does not narrow it: it attaches to
//!   whichever process holds the PID when it is made, which in this case is the new one,
//!   so it could only report that process's own exit, which the pin already finds.
//! - `last_pid` is the last process that used the socket, not the one that connected. When
//!   the descriptor is shared (fork, `SCM_RIGHTS`) the token names whichever of the holders
//!   used it last, and the UID cross-check only catches a holder of another user.
//! - A peer that executes another program after it is identified is refused from then on,
//!   because the exec advances its PID version; Linux's pidfd keeps accepting it.

#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;

use crate::audit_token::{AUDIT_TOKEN_BYTES, AUDIT_TOKEN_WORDS, AuditToken, kern_return_name};
use crate::unique_identity::{UNIQUE_IDENTITY_BYTES, UniqueIdentity};
use crate::{Peer, PinStrength, ProcessInfo, proc_args};

/// What ties a [`Peer`] to one process rather than to a PID.
#[derive(Debug)]
pub(crate) struct Pin {
    /// Start time of the peer in microseconds since the epoch, read while it was known to be
    /// the peer. `None` means the peer had exited by the time it was identified.
    start_time: Option<u64>,
    /// The audit token pin, or why there is none.
    version: VersionPin,
}

/// The PID version part of a [`Pin`].
#[derive(Debug, PartialEq, Eq)]
enum VersionPin {
    /// Every read must find the live token of the PID at this PID version.
    Pinned(u32),
    /// The name port was refused (`reason`), so every read must instead find the PID at this
    /// `p_uniqueid` and PID version, from `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)`. Its PID
    /// version matched the peer's token when it was read, which ties the unique ID to the
    /// peer as firmly as the live token would.
    UniqueId { identity: UniqueIdentity, reason: String },
    /// The pin fell back to the start time alone; this says what failed, for the log of a
    /// caller that wants it and for the tests.
    Unavailable(String),
}

/// `TASK_AUDIT_TOKEN` of `osfmk/mach/task_info.h`; the `libc` crate does not export it.
const TASK_AUDIT_TOKEN: libc::task_flavor_t = 15;
/// `PROC_PIDUNIQIDENTIFIERINFO` of xnu's `bsd/sys/proc_info_private.h`; the `libc` crate does
/// not export it.
const PROC_PIDUNIQIDENTIFIERINFO: c_int = 17;
const KERN_SUCCESS: libc::kern_return_t = 0;
const MACH_PORT_NULL: libc::mach_port_t = 0;

// All of these are in libSystem, which every macOS binary links. The `libc` crate declares none
// of the two functions, and deprecates its `mach_task_self` in favor of a crate this one does
// not depend on.
unsafe extern "C" {
    /// The port name of this task, which `mach_task_self()` of `<mach/mach_init.h>` reads. It
    /// is a name the task always holds, so it is never released.
    static mach_task_self_: libc::mach_port_t;

    /// `<mach/mach_traps.h>`: a send right to the task name port of `pid`, written to `name`.
    /// The kernel grants it to root, to a process with the same real and effective UID, and
    /// to one with `com.apple.system-task-ports.name.safe`, and a MAC policy may refuse it;
    /// every refusal, and a PID nobody holds, is `KERN_FAILURE` (`bsd/kern/kern_proc.c`). A
    /// process that exists but has no task gets `KERN_SUCCESS` and `MACH_PORT_NULL`, with no
    /// right made.
    fn task_name_for_pid(
        target_tport: libc::mach_port_t,
        pid: c_int,
        name: *mut libc::mach_port_t,
    ) -> libc::kern_return_t;

    /// `<mach/mach_port.h>`: drops one user reference on `name` in the task `task`.
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

/// Where the audit tokens and unique IDs come from. The kernel is one implementation; tests use
/// a named fake to put a value the kernel would never produce at the seam.
trait TokenReader {
    /// The token `LOCAL_PEERTOKEN` returns for `socket`.
    fn peer_token(&self, socket: BorrowedFd<'_>) -> io::Result<AuditToken>;
    /// The token of the process that holds `process_id` now.
    fn live_token(&self, process_id: u32) -> io::Result<AuditToken>;
    /// The unique ID and PID version of the process that holds `process_id` now.
    fn unique_identity(&self, process_id: u32) -> io::Result<UniqueIdentity>;
}

/// [`TokenReader`] over the real system calls.
struct KernelTokens;

pub(crate) fn peer_of_unix_stream(stream: &UnixStream) -> io::Result<Peer> {
    identify(stream.as_fd(), &KernelTokens)
}

/// Identifies the peer of `socket`, with the tokens read through `tokens`.
///
/// A peer whose token cannot be read at all (`LOCAL_PEERTOKEN` is `EINVAL` for a peer that has
/// already exited, and fails on a kernel without the option) is still identified, pinned by
/// start time.
/// A token that contradicts `getpeereid` or `LOCAL_PEERPID` is an error: the process holding
/// the PID is not the one that connected, so nothing about it is trusted.
fn identify(socket: BorrowedFd<'_>, tokens: &impl TokenReader) -> io::Result<Peer> {
    let (user_id, group_id) = peer_ids(socket)?;
    let process_id = peer_process_id(socket)?;
    let pin = match tokens.peer_token(socket) {
        Ok(token) => {
            cross_check(&token, user_id, process_id)?;
            pin_with_token(tokens, socket, process_id, &token)
        }
        Err(error) => pin_by_start_time(process_id, format!("no peer token: {error}")),
    };
    Ok(Peer { process_id, user_id: Some(user_id), group_id: Some(group_id), pin })
}

/// Requires the token to agree with the two values read apart from it.
///
/// On a mismatch the peer is refused rather than one side trusted. `getpeereid` is the only
/// value recorded at connect, so it is the better witness, but the token (and
/// `LOCAL_PEERPID`, which reads the same `last_pid` field) is the one that names the process
/// that every later check pins; with the two in conflict the process behind the socket is not
/// the one that connected, or its PID changed hands between the reads, and neither can be
/// told apart from the other here.
fn cross_check(token: &AuditToken, user_id: u32, process_id: u32) -> io::Result<()> {
    if token.process_id() != process_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(LOCAL_PEERTOKEN): expected a token for PID {process_id}, as LOCAL_PEERPID \
                 reports | received: a token for PID {}",
                token.process_id()
            ),
        ));
    }
    if token.effective_user_id() != user_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(LOCAL_PEERTOKEN): expected a token for effective UID {user_id}, as getpeereid \
                 reports | received: a token for UID {} (PID {process_id})",
                token.effective_user_id()
            ),
        ));
    }
    Ok(())
}

/// Pins `process_id` by the PID version of `token`, confirmed by the live token.
///
/// The version is pinned whatever happens here. When the peer is found gone, the pin carries no
/// start time, which reports the peer as exited; the start time of whichever process holds the
/// PID now is never kept next to the peer's version.
fn pin_with_token(
    tokens: &impl TokenReader,
    socket: BorrowedFd<'_>,
    process_id: u32,
    token: &AuditToken,
) -> Pin {
    let pinned = || VersionPin::Pinned(token.process_id_version());
    // Read before the live token: a PID that changes hands between the two reads shows in
    // the live token, never as the new process's start time next to the old one's version.
    let start_time = read_bsd_info(process_id).ok().and_then(running_start_time);
    match tokens.live_token(process_id) {
        Ok(live) if same_process(&live, token) => Pin { start_time, version: pinned() },
        // The peer is gone and its PID belongs to another process.
        Ok(_) => Pin { start_time: None, version: pinned() },
        Err(error) => {
            // No live token means one of three things: the peer is gone (`KERN_FAILURE`), its
            // task has ended (`KERN_INVALID_ARGUMENT`), or the kernel refuses this caller the
            // name port (another user's process, or a policy). The first two are not a
            // fallback, and the third could be a process of another user that took the PID
            // after the cross-check, whose start time must not be pinned as the peer's.
            // `LOCAL_PEERTOKEN` needs no permission, and read after the start time it says
            // whether the process that holds the PID is still the one first seen.
            //
            // The unique ID needs no permission either. It is read after the start time and
            // before the second token, and its PID version must be the token's: a PID that
            // changed hands before it was read shows another version here, and one that
            // changed hands after shows in the second token. Either way no unique ID is pinned
            // that the peer did not hold.
            let reason = format!("no live token: {error}");
            let unique = tokens.unique_identity(process_id);
            match (tokens.peer_token(socket), unique) {
                (Ok(again), _) if !same_process(&again, token) => {
                    Pin { start_time: None, version: pinned() }
                }
                (Err(_), _) => Pin { start_time: None, version: pinned() },
                (Ok(_), Ok(identity))
                    if identity.process_id_version == token.process_id_version() =>
                {
                    Pin { start_time, version: VersionPin::UniqueId { identity, reason } }
                }
                (Ok(_), Ok(_)) => Pin { start_time: None, version: pinned() },
                // Not expected, since the call asks for no privilege; the start time is then
                // the only pin left, as before the unique ID was read.
                (Ok(_), Err(unique_error)) => Pin {
                    start_time,
                    version: VersionPin::Unavailable(format!(
                        "{reason}; no unique ID: {unique_error}"
                    )),
                },
            }
        }
    }
}

fn same_process(live: &AuditToken, token: &AuditToken) -> bool {
    live.process_id() == token.process_id()
        && live.process_id_version() == token.process_id_version()
}

/// The start-time pin alone; `reason` records why there is no token pin.
fn pin_by_start_time(process_id: u32, reason: String) -> Pin {
    Pin {
        start_time: read_bsd_info(process_id).ok().and_then(running_start_time),
        version: VersionPin::Unavailable(reason),
    }
}

/// The start time of a process that is running; a zombie has no identity worth pinning.
fn running_start_time(info: libc::proc_bsdinfo) -> Option<u64> {
    (info.pbi_status != libc::SZOMB).then(|| start_time_of(&info))
}

fn start_time_of(info: &libc::proc_bsdinfo) -> u64 {
    info.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(info.pbi_start_tvusec)
}

/// `Pinned` when the audit token's PID version is pinned, through the live token or through
/// the unique ID; otherwise the start time alone, with what made the token pin unavailable.
pub(crate) fn pin_strength(pin: &Pin) -> PinStrength {
    match &pin.version {
        VersionPin::Pinned(_) | VersionPin::UniqueId { .. } => PinStrength::Pinned,
        VersionPin::Unavailable(reason) => PinStrength::StartTimeOnly { reason: reason.clone() },
    }
}

pub(crate) fn is_alive(pin: &Pin, process_id: u32) -> bool {
    still_pinned(&KernelTokens, pin, process_id).is_ok()
}

/// Whether `process_id` is still the process `pin` was taken from: running, at the pinned
/// start time, and at the pinned PID version when there is one.
fn still_pinned(tokens: &impl TokenReader, pin: &Pin, process_id: u32) -> io::Result<()> {
    // The unique ID supplements the start time rather than replacing it. The start time is the
    // only pin of a peer whose token could not be read, `describe_pinned_with` compares it to
    // the snapshot it returns, and it costs one call that this check makes anyway to tell a
    // zombie from a running process.
    let Some(start_time) = pin.start_time else {
        return Err(peer_exited(process_id));
    };
    if read_bsd_info(process_id).ok().and_then(running_start_time) != Some(start_time) {
        return Err(peer_exited(process_id));
    }
    let expected = match &pin.version {
        VersionPin::Pinned(expected) => *expected,
        VersionPin::UniqueId { identity, .. } => {
            return still_unique(tokens, *identity, process_id);
        }
        VersionPin::Unavailable(_) => return Ok(()),
    };
    let received = match tokens.live_token(process_id) {
        Ok(live) if live.process_id() == process_id && live.process_id_version() == expected => {
            return Ok(());
        }
        Ok(live) => format!(
            "a token for PID {} at pid-version {} (the PID was reused, or the peer executed \
             another program)",
            live.process_id(),
            live.process_id_version()
        ),
        Err(error) => format!("no live token ({error})"),
    };
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "(peer process): expected PID {process_id} to keep pid-version {expected} | \
             received: {received}"
        ),
    ))
}

/// Whether `process_id` still has the pinned unique ID and PID version. The version is compared
/// too, so a peer that executes another program is refused as it is under the live-token pin.
fn still_unique(
    tokens: &impl TokenReader,
    expected: UniqueIdentity,
    process_id: u32,
) -> io::Result<()> {
    let received = match tokens.unique_identity(process_id) {
        Ok(found) if found == expected => return Ok(()),
        Ok(found) => format!(
            "unique ID {} at pid-version {} (the PID was reused, or the peer executed another \
             program)",
            found.unique_id, found.process_id_version
        ),
        Err(error) => format!("no unique ID ({error})"),
    };
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "(peer process): expected PID {process_id} to keep unique ID {} at pid-version {} | \
             received: {received}",
            expected.unique_id, expected.process_id_version
        ),
    ))
}

pub(crate) fn describe_pinned(pin: &Pin, process_id: u32) -> io::Result<ProcessInfo> {
    describe_pinned_with(&KernelTokens, pin, process_id)
}

fn describe_pinned_with(
    tokens: &impl TokenReader,
    pin: &Pin,
    process_id: u32,
) -> io::Result<ProcessInfo> {
    still_pinned(tokens, pin, process_id)?;
    let info = describe(process_id)?;
    // `still_pinned` fails for a missing start time, so there is one here.
    let expected_start = pin.start_time.unwrap_or_default();
    if info.start_time != Some(expected_start) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(peer process): expected PID {process_id} started at {expected_start} us | \
                 received: a process started at {} us (the PID was reused)",
                info.start_time.map_or_else(|| "unknown".to_owned(), |time| time.to_string())
            ),
        ));
    }
    // Without a pidfd the pin is read again: a PID that changed hands during the reads above
    // shows as another start time or PID version.
    still_pinned(tokens, pin, process_id)?;
    Ok(info)
}

pub(crate) fn describe(process_id: u32) -> io::Result<ProcessInfo> {
    let info = read_bsd_info(process_id)?;
    let executable = read_executable(process_id);
    let command_line = read_command_line(process_id);
    // Reading again catches a PID that was reused between the reads.
    let confirmation = read_bsd_info(process_id)?;
    if start_time_of(&confirmation) != start_time_of(&info) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(proc_pidinfo): expected PID {process_id} to keep start time {} while it was \
                 read | received: start time {}",
                start_time_of(&info),
                start_time_of(&confirmation)
            ),
        ));
    }
    let name = executable
        .as_deref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| kernel_name(&info));
    // SAFETY: `getsid` takes a PID and touches no memory; it fails (-1) for a process that
    // is gone, whoever's it was, which leaves the field empty.
    let session = pid_of(process_id).map(|pid| unsafe { libc::getsid(pid) });
    Ok(ProcessInfo {
        process_id,
        parent_process_id: Some(info.pbi_ppid).filter(|&id| id != 0),
        name,
        executable,
        command_line,
        start_time: Some(start_time_of(&info)),
        process_group_id: Some(info.pbi_pgid),
        session_id: session.ok().and_then(|session| u32::try_from(session).ok()),
        has_controlling_terminal: Some(info.pbi_flags & PROC_FLAG_CONTROLT != 0),
    })
}

/// `PROC_FLAG_CONTROLT` of `sys/proc_info.h`, which `libc` does not declare: the process has a
/// controlling terminal.
const PROC_FLAG_CONTROLT: u32 = 0x80;

/// The name the kernel keeps: `pbi_name` (32 bytes) when set, else `pbi_comm` (16 bytes).
fn kernel_name(info: &libc::proc_bsdinfo) -> String {
    let name = c_chars_to_string(&info.pbi_name);
    if name.is_empty() { c_chars_to_string(&info.pbi_comm) } else { name }
}

fn c_chars_to_string(chars: &[libc::c_char]) -> String {
    let bytes: Vec<u8> =
        chars.iter().take_while(|&&byte| byte != 0).map(|&byte| byte.cast_unsigned()).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn pid_of(process_id: u32) -> io::Result<libc::pid_t> {
    libc::pid_t::try_from(process_id).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("(process id): expected one a pid_t holds | received: {process_id}"),
        )
    })
}

fn read_bsd_info(process_id: u32) -> io::Result<libc::proc_bsdinfo> {
    let pid = pid_of(process_id)?;
    // SAFETY: `proc_bsdinfo` is plain integers and character arrays, for which all zeroes is
    // a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = c_int::try_from(size_of::<libc::proc_bsdinfo>())
        .map_err(|_| io::Error::other("(proc_bsdinfo): expected a size an int holds"))?;
    // SAFETY: `info` is writable for `size` bytes, which is what PROC_PIDTBSDINFO fills at
    // most; the call keeps no pointer.
    let written =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if written == size {
        return Ok(info);
    }
    Err(pid_info_error("PROC_PIDTBSDINFO", process_id, size, written))
}

/// The failure of a `proc_pidinfo` of `flavor` that wrote `written` bytes where `size` were
/// expected. Call it before any other system call: a failed one is described by errno.
fn pid_info_error(flavor: &str, process_id: u32, size: c_int, written: c_int) -> io::Error {
    // 0 is the failure value; the call sets errno only then.
    let (kind, received) = if written <= 0 {
        let error = io::Error::last_os_error();
        let kind = if error.raw_os_error() == Some(libc::ESRCH) {
            io::ErrorKind::NotFound
        } else {
            error.kind()
        };
        (kind, error.to_string())
    } else {
        (io::ErrorKind::InvalidData, format!("{written} bytes"))
    };
    io::Error::new(
        kind,
        format!(
            "(proc_pidinfo {flavor} of PID {process_id}): expected {size} bytes | received: \
             {received}"
        ),
    )
}

/// The current directory of `process_id`, if the PID still belongs to the process that started
/// at `start_time` (microseconds since the epoch) before and after the read.
pub(crate) fn working_directory(process_id: u32, start_time: u64) -> io::Result<PathBuf> {
    let reused = |found: u64| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(working directory): expected PID {process_id} started at {start_time} us | \
                 received: a process started at {found} us (the PID was reused)"
            ),
        )
    };
    let before = start_time_of(&read_bsd_info(process_id)?);
    if before != start_time {
        return Err(reused(before));
    }
    let directory = read_current_directory(process_id)?;
    let after = start_time_of(&read_bsd_info(process_id)?);
    if after != start_time {
        return Err(reused(after));
    }
    Ok(directory)
}

/// `proc_pidinfo(PROC_PIDVNODEPATHINFO)`: the current and root directory of a process of the
/// same user (or any, as root), of which this returns the first.
fn read_current_directory(process_id: u32) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let pid = pid_of(process_id)?;
    // SAFETY: `proc_vnodepathinfo` is plain integers and character arrays, for which all
    // zeroes is a valid value.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let size = c_int::try_from(size_of::<libc::proc_vnodepathinfo>())
        .map_err(|_| io::Error::other("(proc_vnodepathinfo): expected a size an int holds"))?;
    // SAFETY: `info` is writable for `size` bytes, which is what PROC_PIDVNODEPATHINFO fills
    // at most; the call keeps no pointer.
    let written = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDVNODEPATHINFO, 0, (&raw mut info).cast(), size)
    };
    if written != size {
        return Err(pid_info_error("PROC_PIDVNODEPATHINFO", process_id, size, written));
    }
    let path: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .as_flattened()
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte.cast_unsigned())
        .collect();
    if path.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(proc_pidinfo PROC_PIDVNODEPATHINFO of PID {process_id}): expected a current \
                 directory path | received: an empty path"
            ),
        ));
    }
    Ok(PathBuf::from(std::ffi::OsString::from_vec(path)))
}

/// The executable's path. Another user's process refuses it; the caller then has the name.
fn read_executable(process_id: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let pid = pid_of(process_id).ok()?;
    let mut buffer = vec![0u8; usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).ok()?];
    // SAFETY: `buffer` is writable for the length given, which `proc_pidpath` does not
    // exceed.
    let length = unsafe {
        libc::proc_pidpath(
            pid,
            buffer.as_mut_ptr().cast::<c_void>(),
            u32::try_from(buffer.len()).ok()?,
        )
    };
    let length = usize::try_from(length).ok().filter(|&length| length > 0)?;
    buffer.truncate(length);
    Some(PathBuf::from(std::ffi::OsString::from_vec(buffer)))
}

fn read_command_line(process_id: u32) -> Option<Vec<String>> {
    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_of(process_id).ok()?];
    let name_length = libc::c_uint::try_from(name.len()).ok()?;
    let mut size: libc::size_t = 0;
    // SAFETY: `name` holds three ints as the length says; a null `oldp` asks only for the
    // size, which goes to `size`.
    let sized = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            name_length,
            ptr::null_mut(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if sized != 0 {
        return None;
    }
    let mut buffer = vec![0u8; size];
    // SAFETY: `buffer` is writable for `size` bytes, and `size` is updated to the bytes
    // written.
    let read = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            name_length,
            buffer.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return None;
    }
    buffer.truncate(size);
    proc_args::parse(&buffer)
}

fn peer_exited(process_id: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("(peer process): expected PID {process_id} to be running | received: exited"),
    )
}

/// Effective UID and GID of the peer when it connected.
fn peer_ids(socket: BorrowedFd<'_>) -> io::Result<(u32, u32)> {
    let mut user_id: libc::uid_t = 0;
    let mut group_id: libc::gid_t = 0;
    // SAFETY: both outputs are writable and live for the call; the fd is borrowed for it.
    let result =
        unsafe { libc::getpeereid(socket.as_raw_fd(), &raw mut user_id, &raw mut group_id) };
    if result != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("(getpeereid): expected credentials of a connected peer | received: {error}"),
        ));
    }
    Ok((user_id, group_id))
}

/// The PID of the peer when it connected, from `LOCAL_PEERPID`.
fn peer_process_id(socket: BorrowedFd<'_>) -> io::Result<u32> {
    let mut pid: libc::pid_t = 0;
    let mut length = libc::socklen_t::try_from(size_of::<libc::pid_t>()).unwrap_or(4);
    // SAFETY: `pid` is a writable pid_t and `length` holds its size, which is what
    // LOCAL_PEERPID fills; the fd is borrowed for the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("(LOCAL_PEERPID): expected the PID of a connected peer | received: {error}"),
        ));
    }
    u32::try_from(pid).ok().filter(|&id| id != 0).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("(LOCAL_PEERPID): expected a positive PID | received: {pid}"),
        )
    })
}

impl TokenReader for KernelTokens {
    /// `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`: the kernel finds the process that holds the
    /// PID the peer socket last used and returns that task's audit token.
    fn peer_token(&self, socket: BorrowedFd<'_>) -> io::Result<AuditToken> {
        let mut buffer = [0u8; AUDIT_TOKEN_BYTES];
        let mut length = libc::socklen_t::try_from(buffer.len()).unwrap_or(32);
        // SAFETY: `buffer` is writable for `length` bytes, which is what LOCAL_PEERTOKEN
        // fills (an `audit_token_t`), and `length` is updated to the bytes written; the fd is
        // borrowed for the call.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                buffer.as_mut_ptr().cast(),
                &raw mut length,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "(LOCAL_PEERTOKEN): expected the audit token of a connected peer | \
                     received: {error}"
                ),
            ));
        }
        let written = usize::try_from(length).ok().and_then(|length| buffer.get(..length));
        AuditToken::from_bytes(written.unwrap_or_default())
    }

    fn live_token(&self, process_id: u32) -> io::Result<AuditToken> {
        NamePort::of_process(process_id)?.audit_token(process_id)
    }

    /// `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)` with `arg` 0, so a zombie is not found
    /// (`ESRCH`), as a process that has exited.
    fn unique_identity(&self, process_id: u32) -> io::Result<UniqueIdentity> {
        let pid = pid_of(process_id)?;
        let mut buffer = [0u8; UNIQUE_IDENTITY_BYTES];
        let size = c_int::try_from(buffer.len()).map_err(|_| {
            io::Error::other("(proc_uniqidentifierinfo): expected a size an int holds")
        })?;
        // SAFETY: `buffer` is writable for `size` bytes, the size of the struct this flavor
        // writes in full; the call keeps no pointer.
        let written = unsafe {
            libc::proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, buffer.as_mut_ptr().cast(), size)
        };
        if written <= 0 {
            return Err(pid_info_error("PROC_PIDUNIQIDENTIFIERINFO", process_id, size, written));
        }
        let written = usize::try_from(written).ok().and_then(|written| buffer.get(..written));
        UniqueIdentity::from_bytes(written.unwrap_or_default())
    }
}

/// The port name of this task. It is a name the task always holds and nothing is released
/// for it.
fn own_task() -> libc::mach_port_t {
    // SAFETY: `mach_task_self_` is set by libSystem before `main` and never changes.
    unsafe { mach_task_self_ }
}

/// Whether what `task_name_for_pid` returned for `process_id` is a usable name port.
///
/// The kernel can return `KERN_SUCCESS` with `MACH_PORT_NULL`: the process exists and may be
/// named but `proc_task` is null (`bsd/kern/kern_proc.c`). No right was made then, and `status`
/// alone would read as success.
fn check_name_port_reply(
    process_id: u32,
    status: libc::kern_return_t,
    port: libc::mach_port_t,
) -> io::Result<()> {
    if status != KERN_SUCCESS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "(task_name_for_pid of PID {process_id}): expected a task name port | received: \
                 {} (the kernel returns it for a PID nobody holds and for a refused caller \
                 alike)",
                kern_return_name(status)
            ),
        ));
    }
    if port == MACH_PORT_NULL {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(task_name_for_pid of PID {process_id}): expected a task name port | received: \
                 KERN_SUCCESS with MACH_PORT_NULL (the process has no task)"
            ),
        ));
    }
    Ok(())
}

/// A send right to a process's task name port, released when dropped.
///
/// The name port is the least privileged of a task's ports: it names the task for
/// `task_info` and grants nothing else, which is why the kernel hands it to the same user
/// without an entitlement. It is a reference to the task, not to the PID, so reading the
/// token through it never describes a process that took over the PID later: once the task
/// ends, `task_info` fails.
struct NamePort(libc::mach_port_t);

impl NamePort {
    fn of_process(process_id: u32) -> io::Result<NamePort> {
        let pid = pid_of(process_id)?;
        let mut port: libc::mach_port_t = MACH_PORT_NULL;
        let own_task = own_task();
        // SAFETY: `port` is writable for one port name and lives for the call. On success
        // the kernel adds a send right to this task's port namespace and writes its name
        // there; `NamePort` owns that right from here on. On failure it writes
        // MACH_PORT_NULL and no right was made.
        let status = unsafe { task_name_for_pid(own_task, pid, &raw mut port) };
        check_name_port_reply(process_id, status, port)?;
        Ok(NamePort(port))
    }

    /// `task_info(TASK_AUDIT_TOKEN)` on the name port: the token of the task as it is now.
    fn audit_token(&self, process_id: u32) -> io::Result<AuditToken> {
        let mut words = [0u32; AUDIT_TOKEN_WORDS];
        // TASK_AUDIT_TOKEN_COUNT: the words of an `audit_token_t`.
        let mut count = libc::mach_msg_type_number_t::try_from(AUDIT_TOKEN_WORDS).unwrap_or(8);
        // SAFETY: `words` is writable for `count` natural_t (u32) values, which is what
        // TASK_AUDIT_TOKEN fills, and `count` is updated to the values written. The name port
        // is a right this struct owns for the call; `task_info` keeps no reference to it or
        // to `words`. `integer_t` is a signed int of the same size as `u32`.
        let status = unsafe {
            libc::task_info(self.0, TASK_AUDIT_TOKEN, words.as_mut_ptr().cast(), &raw mut count)
        };
        if status != KERN_SUCCESS || usize::try_from(count) != Ok(AUDIT_TOKEN_WORDS) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "(task_info TASK_AUDIT_TOKEN of PID {process_id}): expected \
                     {AUDIT_TOKEN_WORDS} words | received: {} with {count} words (the task \
                     has ended if it is KERN_INVALID_ARGUMENT)",
                    kern_return_name(status)
                ),
            ));
        }
        Ok(AuditToken::from_words(words))
    }
}

impl Drop for NamePort {
    fn drop(&mut self) {
        let own_task = own_task();
        // SAFETY: the name is a send right this struct got from `task_name_for_pid` and has
        // not released; this drops that one user reference, once. A failure has nothing to
        // recover (the name was already invalid), so the status is not used.
        let _status = unsafe { mach_port_deallocate(own_task, self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{self, ConnectedChild};
    use std::cell::Cell;
    use std::fs;
    use std::os::unix::net::UnixListener;

    /// A [`TokenReader`] that returns what a test sets: `None` is a read that fails.
    struct FakeTokens {
        /// What each `LOCAL_PEERTOKEN` read returns, in order; the last one repeats.
        peer_reads: Vec<Option<AuditToken>>,
        peer_reads_taken: Cell<usize>,
        live: Cell<Option<AuditToken>>,
        unique: Cell<Option<UniqueIdentity>>,
    }

    impl FakeTokens {
        fn new(peer: Option<AuditToken>, live: Option<AuditToken>) -> FakeTokens {
            FakeTokens::with_peer_reads(vec![peer], live)
        }

        /// Reads of the peer token that change between calls, as when the pid changes hands.
        fn with_peer_reads(
            peer_reads: Vec<Option<AuditToken>>,
            live: Option<AuditToken>,
        ) -> FakeTokens {
            FakeTokens {
                peer_reads,
                peer_reads_taken: Cell::new(0),
                live: Cell::new(live),
                unique: Cell::new(None),
            }
        }

        /// The name port refused, and `unique` from every unique-ID read.
        fn with_unique(peer: AuditToken, unique: UniqueIdentity) -> FakeTokens {
            let tokens = FakeTokens::new(Some(peer), None);
            tokens.unique.set(Some(unique));
            tokens
        }
    }

    impl TokenReader for FakeTokens {
        fn peer_token(&self, _socket: BorrowedFd<'_>) -> io::Result<AuditToken> {
            let taken = self.peer_reads_taken.get();
            self.peer_reads_taken.set(taken + 1);
            self.peer_reads
                .get(taken)
                .or(self.peer_reads.last())
                .copied()
                .flatten()
                .ok_or_else(|| io::Error::other("fake: no peer token"))
        }

        fn live_token(&self, _process_id: u32) -> io::Result<AuditToken> {
            self.live.get().ok_or_else(|| io::Error::other("fake: no live token"))
        }

        fn unique_identity(&self, _process_id: u32) -> io::Result<UniqueIdentity> {
            self.unique.get().ok_or_else(|| io::Error::other("fake: no unique ID"))
        }
    }

    fn token_of(process_id: u32, user_id: u32, version: u32) -> AuditToken {
        AuditToken::from_words([0, user_id, 0, user_id, 0, process_id, 0, version])
    }

    fn this_user() -> u32 {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    /// Why the live-token path was not taken, for the assertion that it was.
    fn fallback_reason(pin: &Pin) -> String {
        match &pin.version {
            VersionPin::Pinned(version) => format!("pinned at pid-version {version}"),
            VersionPin::UniqueId { identity, reason } => {
                format!("pinned by unique ID {identity:?}: {reason}")
            }
            VersionPin::Unavailable(reason) => format!("fell back to the start time: {reason}"),
        }
    }

    #[test]
    fn socket_pair_peer_is_this_process() {
        let (server_end, _client_end) = UnixStream::pair().unwrap();
        let peer = Peer::of_unix_stream(&server_end).unwrap();
        assert_eq!(peer.process_id(), std::process::id());
        // SAFETY: geteuid has no preconditions and cannot fail.
        assert_eq!(peer.user_id(), Some(unsafe { libc::geteuid() }));
        // SAFETY: getegid has no preconditions and cannot fail.
        assert_eq!(peer.group_id(), Some(unsafe { libc::getegid() }));
        assert!(peer.pin.start_time.is_some(), "expected a pinned start time | received: none");
        let own_version = KernelTokens.live_token(std::process::id()).unwrap().process_id_version();
        assert_eq!(
            peer.pin.version,
            VersionPin::Pinned(own_version),
            "(pin): expected the live-token path | received: {}",
            fallback_reason(&peer.pin)
        );
        assert_eq!(peer.pin_strength(), PinStrength::Pinned);
        assert!(peer.is_alive());

        let info = peer.process().unwrap();
        assert_eq!(info.process_id, std::process::id());
        assert_eq!(info.name, test_support::current_executable_name());
        // The path may differ in symlinks (/var is /private/var), so compare the file name.
        assert_eq!(
            info.executable.as_deref().and_then(|path| path.file_name()),
            std::env::current_exe().unwrap().file_name()
        );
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
            "macos::tests::child_peer_is_the_child_and_is_not_described_after_it_dies",
            socket_path.to_str().unwrap(),
        );
        let (server_end, _) = listener.accept().unwrap();
        fs::remove_file(&socket_path).unwrap();

        let peer = Peer::of_unix_stream(&server_end).unwrap();
        assert_eq!(peer.process_id(), child.id());
        let child_version = KernelTokens.live_token(child.id()).unwrap().process_id_version();
        assert_eq!(
            peer.pin.version,
            VersionPin::Pinned(child_version),
            "(pin): expected the live-token path | received: {}",
            fallback_reason(&peer.pin)
        );
        assert_ne!(
            child_version,
            KernelTokens.live_token(std::process::id()).unwrap().process_id_version(),
            "(pid version): expected the child to differ from its parent"
        );
        assert!(peer.is_alive());

        let info = peer.process().unwrap();
        assert_eq!(info.parent_process_id, Some(std::process::id()));
        assert_eq!(info.name, test_support::current_executable_name());
        let parents = info.ancestors(1);
        assert_eq!(parents.len(), 1);
        assert_eq!(parents[0].process_id, std::process::id());

        child.kill_and_reap();
        assert!(!peer.is_alive(), "(peer): expected a dead peer | received: alive");
        let error = peer.process().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    }

    #[test]
    fn a_pin_with_another_start_time_is_a_reused_pid() {
        let process_id = std::process::id();
        let pin = pin_by_start_time(process_id, "test".to_owned());
        let start_time = pin.start_time.unwrap();
        assert!(is_alive(&pin, process_id));
        assert_eq!(describe_pinned(&pin, process_id).unwrap().process_id, process_id);

        let other_process = Pin {
            start_time: Some(start_time + 1),
            version: VersionPin::Unavailable(String::new()),
        };
        assert!(!is_alive(&other_process, process_id));
        let error = describe_pinned(&other_process, process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            error.to_string(),
            format!("(peer process): expected PID {process_id} to be running | received: exited")
        );
    }

    #[test]
    fn a_peer_that_was_gone_when_identified_is_dead_and_undescribed() {
        let pin = Pin { start_time: None, version: VersionPin::Unavailable(String::new()) };
        assert!(!is_alive(&pin, std::process::id()));
        let error = describe_pinned(&pin, std::process::id()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn the_pin_of_a_pid_nobody_holds_is_empty_and_says_why() {
        // Above the kernel's PID limit (99999), so no process has it.
        let pin = pin_by_start_time(2_000_000_000, "no peer token: why".to_owned());
        assert!(pin.start_time.is_none());
        assert_eq!(pin.version, VersionPin::Unavailable("no peer token: why".to_owned()));
    }

    #[test]
    fn a_short_proc_pidinfo_answer_is_invalid_data_and_says_how_short() {
        let error = pid_info_error("PROC_PIDTBSDINFO", 7, 136, 8);
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert_eq!(
            error.to_string(),
            "(proc_pidinfo PROC_PIDTBSDINFO of PID 7): expected 136 bytes | received: 8 bytes"
        );
    }

    /// A connected pair in this process, and the PID and user the kernel reports for it.
    fn pair_and_ids() -> (UnixStream, UnixStream, u32, u32) {
        let (server_end, client_end) = UnixStream::pair().unwrap();
        (server_end, client_end, std::process::id(), this_user())
    }

    #[test]
    fn a_token_for_another_pid_than_local_peerpid_is_refused() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let tokens = FakeTokens::new(Some(token_of(process_id + 1, user_id, 7)), None);
        let error = identify(server_end.as_fd(), &tokens).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            format!(
                "(LOCAL_PEERTOKEN): expected a token for PID {process_id}, as LOCAL_PEERPID \
                 reports | received: a token for PID {}",
                process_id + 1
            )
        );
    }

    #[test]
    fn a_token_for_another_uid_than_getpeereid_is_refused() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let tokens = FakeTokens::new(Some(token_of(process_id, user_id + 1, 7)), None);
        let error = identify(server_end.as_fd(), &tokens).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            format!(
                "(LOCAL_PEERTOKEN): expected a token for effective UID {user_id}, as getpeereid \
                 reports | received: a token for UID {} (PID {process_id})",
                user_id + 1
            )
        );
    }

    #[test]
    fn cross_check_accepts_a_token_that_agrees() {
        assert!(cross_check(&token_of(10, 501, 3), 501, 10).is_ok());
        assert!(cross_check(&token_of(10, 501, 3), 502, 10).is_err());
        assert!(cross_check(&token_of(10, 501, 3), 501, 11).is_err());
    }

    #[test]
    fn a_matching_token_pins_the_version_and_a_later_version_is_refused() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let token = token_of(process_id, user_id, 40);
        let tokens = FakeTokens::new(Some(token), Some(token));
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(peer.pin.version, VersionPin::Pinned(40));
        assert!(peer.pin.start_time.is_some());
        still_pinned(&tokens, &peer.pin, process_id).unwrap();
        assert_eq!(
            describe_pinned_with(&tokens, &peer.pin, process_id).unwrap().process_id,
            process_id
        );

        // The same PID at the next version: a reused PID, or the peer executed a program.
        tokens.live.set(Some(token_of(process_id, user_id, 41)));
        let error = still_pinned(&tokens, &peer.pin, process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            error.to_string(),
            format!(
                "(peer process): expected PID {process_id} to keep pid-version 40 | received: a \
                 token for PID {process_id} at pid-version 41 (the PID was reused, or the peer \
                 executed another program)"
            )
        );
        let error = describe_pinned_with(&tokens, &peer.pin, process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);

        // Another PID in the live token, at the pinned version.
        tokens.live.set(Some(token_of(process_id + 1, user_id, 40)));
        assert!(still_pinned(&tokens, &peer.pin, process_id).is_err());

        // A task that ended: the name port or `task_info` fails.
        tokens.live.set(None);
        let error = still_pinned(&tokens, &peer.pin, process_id).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "(peer process): expected PID {process_id} to keep pid-version 40 | received: no \
                 live token (fake: no live token)"
            )
        );
    }

    #[test]
    fn a_live_token_of_another_version_at_pinning_is_a_peer_that_is_gone() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let tokens = FakeTokens::new(
            Some(token_of(process_id, user_id, 40)),
            Some(token_of(process_id, user_id, 41)),
        );
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(peer.pin.version, VersionPin::Pinned(40));
        assert!(peer.pin.start_time.is_none(), "(start time): expected none | received: some");
        assert!(!is_alive(&peer.pin, process_id));
    }

    #[test]
    fn a_name_port_and_unique_id_both_refused_fall_back_to_the_start_time() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let tokens = FakeTokens::new(Some(token_of(process_id, user_id, 40)), None);
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        let reason = "no live token: fake: no live token; no unique ID: fake: no unique ID";
        assert_eq!(peer.pin.version, VersionPin::Unavailable(reason.to_owned()));
        assert!(peer.pin.start_time.is_some());
        assert_eq!(peer.pin_strength(), PinStrength::StartTimeOnly { reason: reason.to_owned() });
        // The start time still pins: a live token is not consulted, and the peer is alive.
        still_pinned(&tokens, &peer.pin, process_id).unwrap();
        assert!(peer.is_alive());
    }

    #[test]
    fn a_refused_name_port_pins_the_unique_id_and_a_later_one_is_refused() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let identity = UniqueIdentity { unique_id: 9_000, process_id_version: 40 };
        let tokens = FakeTokens::with_unique(token_of(process_id, user_id, 40), identity);
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(
            peer.pin.version,
            VersionPin::UniqueId { identity, reason: "no live token: fake: no live token".into() },
            "(pin): expected the unique-ID path | received: {}",
            fallback_reason(&peer.pin)
        );
        assert!(peer.pin.start_time.is_some());
        assert_eq!(peer.pin_strength(), PinStrength::Pinned);
        still_pinned(&tokens, &peer.pin, process_id).unwrap();
        assert_eq!(
            describe_pinned_with(&tokens, &peer.pin, process_id).unwrap().process_id,
            process_id
        );

        // Another process at the same PID version: a reused PID.
        tokens.unique.set(Some(UniqueIdentity { unique_id: 9_001, process_id_version: 40 }));
        let error = still_pinned(&tokens, &peer.pin, process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            error.to_string(),
            format!(
                "(peer process): expected PID {process_id} to keep unique ID 9000 at pid-version \
                 40 | received: unique ID 9001 at pid-version 40 (the PID was reused, or the \
                 peer executed another program)"
            )
        );
        assert!(describe_pinned_with(&tokens, &peer.pin, process_id).is_err());

        // The same process after an exec.
        tokens.unique.set(Some(UniqueIdentity { unique_id: 9_000, process_id_version: 41 }));
        assert!(still_pinned(&tokens, &peer.pin, process_id).is_err());

        // A process that exited.
        tokens.unique.set(None);
        let error = still_pinned(&tokens, &peer.pin, process_id).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "(peer process): expected PID {process_id} to keep unique ID 9000 at pid-version \
                 40 | received: no unique ID (fake: no unique ID)"
            )
        );
    }

    /// The unique ID matches the first token, but the PID changed hands before the second
    /// token read: the second token wins and no unique ID is pinned.
    #[test]
    fn a_matching_unique_id_with_a_second_token_at_another_version_is_a_peer_that_is_gone() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let first = token_of(process_id, user_id, 40);
        let reused = token_of(process_id, user_id, 41);
        let tokens = FakeTokens::with_peer_reads(vec![Some(first), Some(reused)], None);
        tokens.unique.set(Some(UniqueIdentity { unique_id: 9_000, process_id_version: 40 }));
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(
            peer.pin.start_time,
            None,
            "(start time): expected none, the second token is at pid-version 41 | received: \
             some; pin: {}",
            fallback_reason(&peer.pin)
        );
        assert_eq!(peer.pin.version, VersionPin::Pinned(40));
        assert!(!peer.is_alive());
    }

    /// The PID changed hands between the cross-check and the unique-ID read: the unique ID is
    /// another process's, and its PID version says so.
    #[test]
    fn a_unique_id_at_another_version_than_the_token_is_a_peer_that_is_gone() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let other = UniqueIdentity { unique_id: 9_000, process_id_version: 41 };
        let tokens = FakeTokens::with_unique(token_of(process_id, user_id, 40), other);
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(
            peer.pin.start_time,
            None,
            "(start time): expected none, the unique ID is at pid-version 41 | received: some; \
             pin: {}",
            fallback_reason(&peer.pin)
        );
        assert_eq!(peer.pin.version, VersionPin::Pinned(40));
        assert!(!peer.is_alive());
    }

    /// Peer P passes the cross-check, exits, and another process takes its PID before the
    /// start time is read; the name port is refused across users. The fallback must not
    /// pin that process: the second read of `LOCAL_PEERTOKEN` shows another PID version.
    #[test]
    fn a_pid_that_changes_hands_before_the_start_time_fallback_is_not_pinned() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let first = token_of(process_id, user_id, 40);
        let reused = token_of(process_id, 0, 41);
        let tokens = FakeTokens::with_peer_reads(vec![Some(first), Some(reused)], None);
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(
            peer.pin.start_time,
            None,
            "(start time): expected none, the PID was reused at pid-version 41 | received: the \
             start time of the process that holds PID {process_id}; pin: {}",
            fallback_reason(&peer.pin)
        );
        assert_eq!(peer.pin.version, VersionPin::Pinned(40));
        // A peer found gone is not reported as a fallback.
        assert_eq!(peer.pin_strength(), PinStrength::Pinned);
        assert!(!peer.is_alive());
        let error = peer.process().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    }

    #[test]
    fn a_pid_whose_token_cannot_be_read_again_is_a_peer_that_is_gone() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let first = token_of(process_id, user_id, 40);
        let tokens = FakeTokens::with_peer_reads(vec![Some(first), None], None);
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(peer.pin.start_time, None, "pin: {}", fallback_reason(&peer.pin));
        assert_eq!(peer.pin.version, VersionPin::Pinned(40));
        assert!(!peer.is_alive());
    }

    #[test]
    fn a_second_token_for_another_pid_is_a_peer_that_is_gone() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let first = token_of(process_id, user_id, 40);
        let other_pid = token_of(process_id + 1, user_id, 40);
        let tokens = FakeTokens::with_peer_reads(vec![Some(first), Some(other_pid)], None);
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(peer.pin.start_time, None, "pin: {}", fallback_reason(&peer.pin));
        assert!(!peer.is_alive());
    }

    #[test]
    fn a_peer_token_that_cannot_be_read_falls_back_to_the_start_time() {
        let (server_end, _client_end, _process_id, _user_id) = pair_and_ids();
        let tokens = FakeTokens::new(None, None);
        let peer = identify(server_end.as_fd(), &tokens).unwrap();
        assert_eq!(
            peer.pin.version,
            VersionPin::Unavailable("no peer token: fake: no peer token".to_owned())
        );
        assert!(peer.pin.start_time.is_some());
        assert_eq!(
            peer.pin_strength(),
            PinStrength::StartTimeOnly { reason: "no peer token: fake: no peer token".to_owned() }
        );
        assert!(peer.is_alive());
    }

    #[test]
    fn the_kernel_token_of_a_socket_pair_is_this_process_and_equals_its_live_token() {
        let (server_end, _client_end, process_id, user_id) = pair_and_ids();
        let peer_token = KernelTokens.peer_token(server_end.as_fd()).unwrap();
        let live_token = KernelTokens.live_token(process_id).unwrap();
        assert_eq!(peer_token.process_id(), process_id);
        assert_eq!(peer_token.effective_user_id(), user_id);
        assert_eq!(live_token, peer_token, "(token): expected LOCAL_PEERTOKEN to equal task_info");
    }

    #[test]
    fn a_listener_accepting_this_process_pins_the_live_token() {
        let socket_path = std::env::temp_dir().join(test_support::unique_name("sock"));
        let listener = UnixListener::bind(&socket_path).unwrap();
        let _client = UnixStream::connect(&socket_path).unwrap();
        let (server_end, _) = listener.accept().unwrap();
        fs::remove_file(&socket_path).unwrap();

        let peer = Peer::of_unix_stream(&server_end).unwrap();
        assert_eq!(peer.process_id(), std::process::id());
        assert!(
            matches!(peer.pin.version, VersionPin::Pinned(_)),
            "(pin): expected the live-token path | received: {}",
            fallback_reason(&peer.pin)
        );
        assert!(peer.is_alive());
    }

    #[test]
    fn a_listening_socket_has_no_peer_token_and_the_error_names_the_option() {
        let socket_path = std::env::temp_dir().join(test_support::unique_name("sock"));
        let listener = UnixListener::bind(&socket_path).unwrap();
        fs::remove_file(&socket_path).unwrap();
        let error = KernelTokens.peer_token(listener.as_fd()).unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(LOCAL_PEERTOKEN): expected the audit token of a connected peer | received: "
            ),
            "received: {error}"
        );
    }

    #[test]
    fn the_live_token_of_a_pid_nobody_holds_names_the_kern_return() {
        let error = KernelTokens.live_token(2_000_000_000).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error.to_string().starts_with(
                "(task_name_for_pid of PID 2000000000): expected a task name port | received: \
                 kern_return_t 5 (KERN_FAILURE)"
            ),
            "received: {error}"
        );
    }

    #[test]
    fn a_name_port_reply_is_judged_by_the_status_and_the_port() {
        check_name_port_reply(77, KERN_SUCCESS, 4099).unwrap();

        let refused = check_name_port_reply(77, 5, MACH_PORT_NULL).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            refused.to_string().contains("received: kern_return_t 5 (KERN_FAILURE)"),
            "received: {refused}"
        );

        // Success with no port must not read as "kern_return_t 0 (KERN_SUCCESS)" refused.
        let no_task = check_name_port_reply(77, KERN_SUCCESS, MACH_PORT_NULL).unwrap_err();
        assert_eq!(no_task.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            no_task.to_string(),
            "(task_name_for_pid of PID 77): expected a task name port | received: KERN_SUCCESS \
             with MACH_PORT_NULL (the process has no task)"
        );
    }

    #[test]
    fn the_live_token_of_a_pid_a_pid_t_cannot_hold_is_refused_by_name() {
        let error = KernelTokens.live_token(u32::MAX).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains(&u32::MAX.to_string()), "received: {error}");
    }

    #[test]
    fn the_live_token_of_an_exited_child_is_an_error() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let process_id = child.id();
        child.wait().unwrap();
        let error = KernelTokens.live_token(process_id).unwrap_err();
        assert!(error.to_string().contains(&format!("PID {process_id}")), "received: {error}");
    }

    #[test]
    fn the_kernel_unique_id_of_this_process_is_stable_and_at_its_token_version() {
        let process_id = std::process::id();
        let identity = KernelTokens.unique_identity(process_id).unwrap();
        let live = KernelTokens.live_token(process_id).unwrap();
        assert_eq!(
            identity.process_id_version,
            live.process_id_version(),
            "(p_idversion): expected the audit token's pid-version | received: {identity:?}"
        );
        assert_ne!(identity.unique_id, 0, "(p_uniqueid): expected nonzero | received: 0");
        assert_eq!(KernelTokens.unique_identity(process_id).unwrap(), identity);
    }

    #[test]
    fn the_kernel_unique_id_of_a_child_differs_and_is_gone_once_it_is_reaped() {
        let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let process_id = child.id();
        let identity = KernelTokens.unique_identity(process_id);
        child.kill().unwrap();
        child.wait().unwrap();
        let identity = identity.unwrap();
        let own = KernelTokens.unique_identity(std::process::id()).unwrap();
        assert_ne!(
            identity.unique_id, own.unique_id,
            "(p_uniqueid): expected the child to differ from its parent | received: {identity:?}"
        );
        let error = KernelTokens.unique_identity(process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
        assert!(
            error.to_string().starts_with(&format!(
                "(proc_pidinfo PROC_PIDUNIQIDENTIFIERINFO of PID {process_id}): expected 56 bytes"
            )),
            "received: {error}"
        );
    }

    #[test]
    fn this_tasks_own_port_is_a_name_and_names_this_process() {
        assert_ne!(own_task(), MACH_PORT_NULL);
        // `task_info` on the own port is the audit token of this process.
        let mut words = [0u32; AUDIT_TOKEN_WORDS];
        let mut count = 8;
        // SAFETY: `words` is writable for the 8 values TASK_AUDIT_TOKEN fills, and `count`
        // says so; the own port is valid for the process's life.
        let status = unsafe {
            libc::task_info(own_task(), TASK_AUDIT_TOKEN, words.as_mut_ptr().cast(), &raw mut count)
        };
        assert_eq!(status, KERN_SUCCESS, "(task_info): {}", kern_return_name(status));
        assert_eq!(AuditToken::from_words(words).process_id(), std::process::id());
    }

    #[test]
    fn a_name_port_is_released_each_time_so_many_reads_succeed() {
        // Every read adds a user reference to this task's own name port, and a task holds at
        // most 65 535; a read that did not release its reference would stop working here.
        for _ in 0..70_000 {
            KernelTokens.live_token(std::process::id()).unwrap();
        }
    }

    #[test]
    fn a_pid_a_pid_t_cannot_hold_is_refused_by_name() {
        let error = read_bsd_info(u32::MAX).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains(&u32::MAX.to_string()), "received: {error}");
    }

    #[test]
    fn this_process_has_a_command_line_a_session_and_a_start_time() {
        let info = describe(std::process::id()).unwrap();
        let arguments = info.command_line.unwrap();
        assert!(!arguments.is_empty(), "(command line): expected arguments | received: none");
        assert!(info.session_id.is_some(), "expected a session | received: none");
        assert!(info.start_time.is_some_and(|time| time > 0));
    }

    #[test]
    fn this_process_reads_its_own_current_directory_at_its_start_time() {
        let info = describe(std::process::id()).unwrap();
        let start_time = info.start_time.unwrap();
        let read = working_directory(std::process::id(), start_time).unwrap();
        // The kernel resolves symlinks (`/tmp` is `/private/tmp`), so compare real paths.
        assert_eq!(
            read.canonicalize().unwrap(),
            std::env::current_dir().unwrap().canonicalize().unwrap(),
            "(working directory): expected this process's current directory"
        );
        let error = working_directory(std::process::id(), start_time + 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
        assert!(error.to_string().contains("(the PID was reused)"), "received: {error}");
    }

    #[test]
    fn kernel_name_prefers_the_long_name_and_falls_back_to_the_short_one() {
        // SAFETY: plain integers and arrays; all zeroes is valid.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        for (slot, byte) in info.pbi_comm.iter_mut().zip(b"short") {
            *slot = byte.cast_signed();
        }
        assert_eq!(kernel_name(&info), "short");
        for (slot, byte) in info.pbi_name.iter_mut().zip(b"the long name") {
            *slot = byte.cast_signed();
        }
        assert_eq!(kernel_name(&info), "the long name");
    }
}
