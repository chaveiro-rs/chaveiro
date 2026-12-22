// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS: a process held by its PID and start time, `SIGTERM` and `SIGKILL` sent by PID.
//!
//! macOS has no pidfd and no handle that keeps a PID from being reused, so the handle is a
//! check: before each signal the process behind the PID must still have the start time it
//! had when it was opened. A PID that changes hands in the instant between that check and
//! `kill` is not caught; the window is microseconds, and the process would have to exit
//! and a new one take its PID in that time.

#![allow(unsafe_code)]

use std::io;
use std::time::{Duration, Instant};

pub(super) use super::end_with_signals as end;

/// How often [`ProcessHandle::wait_for_exit`] looks. macOS offers a kqueue exit event, but
/// it needs a descriptor whose lifetime this handle would have to manage; ending the agent is
/// rare and a poll this short is not noticed.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The state of a process as `proc_pidinfo` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessState {
    /// Exited, waiting for its parent to collect it. It runs nothing, so it counts as gone.
    zombie: bool,
    /// Start time in microseconds since the epoch.
    start_time: u64,
}

fn process_state(pid: libc::pid_t) -> Option<ProcessState> {
    // SAFETY: `proc_bsdinfo` is plain integers and character arrays, for which all zeroes is
    // a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = i32::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `info` is writable for `size` bytes, which is what PROC_PIDTBSDINFO fills at
    // most; the call keeps no pointer.
    let written =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    (written == size).then(|| ProcessState {
        zombie: info.pbi_status == libc::SZOMB,
        start_time: info
            .pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(info.pbi_start_tvusec),
    })
}

/// A process identified by PID and start time.
#[derive(Debug)]
pub(super) struct ProcessHandle {
    pid: libc::pid_t,
    start_time: u64,
}

impl ProcessHandle {
    pub(super) fn open(process_id: u32) -> io::Result<Self> {
        let pid = libc::pid_t::try_from(process_id).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("(process id): expected one a pid_t holds | received: {process_id}"),
            )
        })?;
        match process_state(pid) {
            Some(state) if !state.zombie => Ok(Self { pid, start_time: state.start_time }),
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "(proc_pidinfo of PID {process_id}): expected a running process | received: none"
                ),
            )),
        }
    }

    /// Whether the process this handle was opened on still runs.
    fn is_running(&self) -> bool {
        process_state(self.pid) == Some(ProcessState { zombie: false, start_time: self.start_time })
    }

    pub(super) fn wait_for_exit(&self, timeout: Duration) -> io::Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.is_running() {
                return Ok(true);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            std::thread::sleep(left.min(POLL_INTERVAL));
        }
    }

    /// Sends `signal`. Returns false when the process is already gone.
    pub(super) fn signal(&self, signal: libc::c_int, name: &str) -> io::Result<bool> {
        if !self.is_running() {
            return Ok(false);
        }
        // SAFETY: `kill` takes a PID and a signal number and touches no memory.
        if unsafe { libc::kill(self.pid, signal) } == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        Err(io::Error::new(
            error.kind(),
            format!("(kill {name} of PID {}): expected it sent | received: {error}", self.pid),
        ))
    }
}

pub(super) fn running_from(_executable: &std::path::Path) -> io::Result<Vec<(u32, ProcessHandle)>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "(agent process search): expected a way to tell the agent from another program of \
         yours | received: none; any program of yours can run under the agent's name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_is_running_and_has_a_start_time() {
        let handle = ProcessHandle::open(std::process::id()).unwrap();
        assert!(handle.is_running());
        assert!(handle.start_time > 0, "(start time): expected microseconds since the epoch");
        assert!(!handle.wait_for_exit(Duration::from_millis(30)).unwrap());
    }

    #[test]
    fn a_process_that_does_not_exist_is_not_opened_and_is_named() {
        // Above the kernel's PID limit (99999), so no process has it.
        let error = ProcessHandle::open(2_000_000_000).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
        assert!(error.to_string().contains("2000000000"), "received: {error}");
    }

    #[test]
    fn a_pid_that_changed_hands_is_not_the_process_opened() {
        let mut handle = ProcessHandle::open(std::process::id()).unwrap();
        handle.start_time += 1;
        assert!(!handle.is_running());
        // Nothing is signalled, so the answer is "gone" and not an error.
        assert!(!handle.signal(0, "no signal").unwrap());
        assert!(handle.wait_for_exit(Duration::ZERO).unwrap());
    }
}
