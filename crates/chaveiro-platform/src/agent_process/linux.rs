// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux: a pidfd, `SIGTERM` and `SIGKILL` sent through it.

#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

pub(super) use super::end_with_signals as end;

/// A process held by a pidfd: signals sent through it reach this process, never another
/// that took its id.
#[derive(Debug)]
pub(super) struct ProcessHandle(OwnedFd);

impl ProcessHandle {
    pub(super) fn open(process_id: u32) -> io::Result<Self> {
        let pid = libc::pid_t::try_from(process_id).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("(process id): expected one a pid_t holds | received: {process_id}"),
            )
        })?;
        // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("(pidfd_open({process_id})): expected a pidfd | received: {error}"),
            ));
        }
        let fd =
            i32::try_from(fd).map_err(|_| io::Error::other("(pidfd_open): fd out of range"))?;
        // SAFETY: the call succeeded, so `fd` is a new descriptor that nothing else owns.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// A pidfd reads as ready once its process has exited.
    pub(super) fn wait_for_exit(&self, timeout: Duration) -> io::Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            // Rounded up: a wait cut to whole milliseconds would end before the deadline.
            let milliseconds = i32::try_from(left.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
            let mut poll =
                libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: `poll` points to one valid pollfd for the duration of the call.
            let ready = unsafe { libc::poll(&raw mut poll, 1, milliseconds) };
            if ready > 0 {
                return Ok(true);
            }
            // The kernel's clock and this one may disagree by a little: only a deadline
            // that has passed here ends the wait.
            if ready == 0 && Instant::now() >= deadline {
                return Ok(false);
            }
            if ready == 0 {
                continue;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(io::Error::new(
                    error.kind(),
                    format!("(poll on a pidfd): expected an answer | received: {error}"),
                ));
            }
        }
    }

    /// Sends `signal`. Returns false when the process is already gone.
    pub(super) fn signal(&self, signal: libc::c_int, name: &str) -> io::Result<bool> {
        let no_info: *const libc::siginfo_t = ptr::null();
        // SAFETY: the pidfd is open; a null siginfo sends the signal as kill(2) would.
        let result = unsafe {
            libc::syscall(libc::SYS_pidfd_send_signal, self.0.as_raw_fd(), signal, no_info, 0)
        };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        Err(io::Error::new(
            error.kind(),
            format!("(pidfd_send_signal {name}): expected it sent | received: {error}"),
        ))
    }
}

pub(super) fn running_from(_executable: &Path) -> io::Result<Vec<(u32, ProcessHandle)>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "(agent process search): expected a way to tell the agent from another program of \
         yours | received: none; the agent hides its program from your other processes \
         (PR_SET_DUMPABLE), which leaves only a name any program can take",
    ))
}
