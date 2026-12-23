// SPDX-License-Identifier: GPL-3.0-or-later

//! Ending the agent's process from outside, for `chaveiro stop --force`: an agent that
//! hangs does not answer `stop`, and on Windows its access list refuses `Stop-Process` and
//! `taskkill`, which ask for more than the right to end it.
//!
//! The process is named by the kernel, never by a file the agent writes: the listener of
//! a connection to its control endpoint ([`EndableProcess::listening_on`]). Where that
//! endpoint takes no more connections, Windows can look for it among the user's processes
//! by the program it runs ([`EndableProcess::running_from`]).
//!
//! An [`EndableProcess`] holds the process open from the moment it is found (a process
//! handle on Windows, a pidfd on Linux), so its id cannot pass to another process before
//! it is ended. (macOS has no such handle: it keeps the PID and start time and checks them
//! before each signal.) On Windows that handle has `PROCESS_TERMINATE | SYNCHRONIZE` and nothing
//! more, which is what the agent's access list grants the user's programs.
//!
//! The kernel records the listener when the pipe instance or the listening socket is
//! created. A program can create one, hand it to another process and exit, and its id can
//! then go to an unrelated process while the connection holds. So the listener is no
//! proof of identity by itself: [`EndableProcess::program_name`] gives what a caller
//! checks before it ends one.

use std::io;
use std::path::Path;
use std::time::Duration;

use crate::ipc::Stream;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
mod unsupported;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as sys;
#[cfg(target_os = "macos")]
use macos as sys;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
use unsupported as sys;
#[cfg(windows)]
use windows as sys;

/// The file name of the program process `process_id` runs, also for one this user may not
/// open, such as a service.
#[cfg(windows)]
pub(crate) fn program_name_of(process_id: u32) -> Option<String> {
    sys::program_name_of(process_id)
}

/// How [`EndableProcess::end`] went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The process had exited before it was ended.
    AlreadyExited,
    /// Windows: ended with `TerminateProcess`.
    Terminated,
    /// Unix: it exited on `SIGTERM`.
    ExitedOnSigterm,
    /// Unix: it was still running the grace time after `SIGTERM`, and `SIGKILL` ended it.
    Killed,
}

/// A process held open so that it can be waited for and ended, and nothing more.
#[derive(Debug)]
pub struct EndableProcess {
    process_id: u32,
    handle: sys::ProcessHandle,
}

impl EndableProcess {
    /// The process listening on the other end of `stream`, a connected client end, as the
    /// kernel recorded it. It does not need the listener to accept or answer anything.
    ///
    /// # Errors
    ///
    /// The error of the system calls; [`io::ErrorKind::NotFound`] when the listener exited
    /// while it was being opened; [`io::ErrorKind::Unsupported`] on Unixes other than
    /// Linux and macOS.
    pub fn listening_on(stream: &Stream) -> io::Result<Self> {
        let process_id = stream.listener_process_id()?;
        let handle = sys::ProcessHandle::open(process_id)?;
        // The id was read before the process was opened. A listener that exited in between
        // broke this connection when it did; one that still holds it is running, so the id
        // has not passed to another process, and the handle now keeps it from doing so.
        if stream.peer_has_hung_up() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "(listener process {process_id}): expected it running | received: it \
                     closed the connection while it was being opened"
                ),
            ));
        }
        Ok(Self { process_id, handle })
    }

    /// The running processes of the current user whose program is the file `executable`.
    ///
    /// # Errors
    ///
    /// The error of the system calls, or of reading `executable`'s full path. On Unix
    /// [`io::ErrorKind::Unsupported`]: the agent hides its program from the user's other
    /// processes there (`PR_SET_DUMPABLE`), which leaves a name any program can take.
    pub fn running_from(executable: &Path) -> io::Result<Vec<Self>> {
        Ok(sys::running_from(executable)?
            .into_iter()
            .map(|(process_id, handle)| Self { process_id, handle })
            .collect())
    }

    /// The process id.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.process_id
    }

    /// The file name of the program the process runs, such as `chaveiro-agent.exe`. On
    /// Linux, where the agent hides its executable, the kernel's name of the process
    /// (`comm`, at most 15 bytes), which `chaveiro-agent` fits in.
    ///
    /// The name is read by process id, and counts only if the process is still running
    /// afterwards: while it runs, its id cannot belong to another one.
    ///
    /// # Errors
    ///
    /// The error of reading it, or [`io::ErrorKind::NotFound`] once the process exited.
    pub fn program_name(&self) -> io::Result<String> {
        let exited = || {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "(process {}): expected it running while its name was read | received: \
                     it exited",
                    self.process_id
                ),
            )
        };
        if self.wait_for_exit(Duration::ZERO)? {
            return Err(exited());
        }
        let name = chaveiro_peercred::ProcessInfo::of(self.process_id)?.name;
        if self.wait_for_exit(Duration::ZERO)? {
            return Err(exited());
        }
        Ok(name)
    }

    /// Waits up to `timeout` for the process to exit. Returns whether it did.
    ///
    /// # Errors
    ///
    /// The error of the system call.
    pub fn wait_for_exit(&self, timeout: Duration) -> io::Result<bool> {
        self.handle.wait_for_exit(timeout)
    }

    /// Ends the process and waits for it to be gone. Windows: `TerminateProcess`, then up
    /// to `wait` for the exit. Unix: `SIGTERM`, up to `wait` for the exit, then `SIGKILL`
    /// and up to `wait` again.
    ///
    /// # Errors
    ///
    /// The error of the system calls, or [`io::ErrorKind::TimedOut`] naming the process
    /// when it still runs after all that.
    pub fn end(&self, wait: Duration) -> io::Result<Ending> {
        sys::end(&self.handle, self.process_id, wait)
    }
}

/// [`EndableProcess::end`] where a process is ended by signals: `SIGTERM`, then `SIGKILL`
/// for one still running after `wait`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn end_with_signals(
    handle: &sys::ProcessHandle,
    process_id: u32,
    wait: Duration,
) -> io::Result<Ending> {
    if handle.wait_for_exit(Duration::ZERO)? || !handle.signal(libc::SIGTERM, "SIGTERM")? {
        return Ok(Ending::AlreadyExited);
    }
    if handle.wait_for_exit(wait)? {
        return Ok(Ending::ExitedOnSigterm);
    }
    // A stopped or deadlocked process never acts on SIGTERM; SIGKILL needs nothing of it.
    if !handle.signal(libc::SIGKILL, "SIGKILL")? {
        return Ok(Ending::ExitedOnSigterm);
    }
    if handle.wait_for_exit(wait)? {
        Ok(Ending::Killed)
    } else {
        Err(still_running(process_id, "SIGKILL", wait))
    }
}

/// The error of an [`EndableProcess::end`] whose process outlived the last wait.
fn still_running(process_id: u32, after: &str, wait: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "(process {process_id}): expected it to exit within {}s of {after} | received: \
             still running",
            wait.as_secs_f32()
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Command};

    use super::*;
    use crate::ipc::Listener;
    use crate::ipc::tests::unique_endpoint;

    /// Set in a child of the test binary: the child then sleeps instead of testing.
    const SLEEPER_VARIABLE: &str = "CHAVEIRO_TEST_AGENT_PROCESS_SLEEPER";

    /// What the sleeper child runs. In the parent it does nothing.
    #[test]
    fn sleeper_child() {
        if std::env::var_os(SLEEPER_VARIABLE).is_some() {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    /// A child process of the test binary that sleeps for a minute.
    fn spawn_sleeper() -> Child {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "agent_process::tests::sleeper_child", "--nocapture"])
            .env(SLEEPER_VARIABLE, "1")
            .spawn()
            .unwrap()
    }

    /// A child that ignores `SIGTERM` and sleeps for a minute: the shell sets the
    /// disposition, and `exec` keeps an ignored signal ignored.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn spawn_sigterm_ignoring_sleeper() -> Child {
        Command::new("/bin/sh").args(["-c", "trap '' TERM; exec sleep 60"]).spawn().unwrap()
    }

    fn open_child(child: &Child) -> EndableProcess {
        EndableProcess {
            process_id: child.id(),
            handle: sys::ProcessHandle::open(child.id()).unwrap(),
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn the_listener_of_a_connection_is_this_process_and_still_running() {
        let endpoint = unique_endpoint("endable");
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint).unwrap();

        let process = EndableProcess::listening_on(&client).unwrap();

        assert_eq!(process.id(), std::process::id());
        assert!(
            !process.wait_for_exit(Duration::ZERO).unwrap(),
            "(this process): expected running | received: exited"
        );
        drop(listener);
        crate::ipc::tests::remove(&endpoint);
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn a_sleeping_child_is_ended_and_waited_for() {
        let mut child = spawn_sleeper();
        let process = open_child(&child);
        assert!(!process.wait_for_exit(Duration::from_millis(50)).unwrap());

        let name = process.program_name().unwrap();
        let expected = std::env::current_exe().unwrap();
        let expected = expected.file_name().unwrap().to_string_lossy();
        // Linux names a process by at most 15 bytes of its program's name.
        assert!(
            expected.starts_with(&name) && !name.is_empty(),
            "(program name of pid {}): expected {expected} | received: {name}",
            child.id()
        );

        let ending = process.end(Duration::from_secs(5)).unwrap();

        let expected = if cfg!(windows) { Ending::Terminated } else { Ending::ExitedOnSigterm };
        assert_eq!(ending, expected, "(ending of pid {}): expected {expected:?}", child.id());
        assert!(!child.wait().unwrap().success());
        // Once gone, ending it again says so instead of failing, and it has no name.
        assert_eq!(process.end(Duration::from_secs(1)).unwrap(), Ending::AlreadyExited);
        let error = process.program_name().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn a_child_that_ignores_sigterm_is_killed_after_the_grace_time() {
        let mut child = spawn_sigterm_ignoring_sleeper();
        let process = open_child(&child);
        // Let the shell reach the `trap` before the signal comes.
        std::thread::sleep(Duration::from_millis(500));

        let started = std::time::Instant::now();
        let ending = process.end(Duration::from_millis(300)).unwrap();

        assert_eq!(ending, Ending::Killed, "(ending of pid {}): expected Killed", child.id());
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "(SIGKILL): expected it only after the grace time | received: after {:?}",
            started.elapsed()
        );
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    #[cfg(windows)]
    fn running_from_finds_this_test_binary_and_not_a_missing_program() {
        let found = EndableProcess::running_from(&std::env::current_exe().unwrap()).unwrap();
        let ids: Vec<u32> = found.iter().map(EndableProcess::id).collect();
        assert!(
            ids.contains(&std::process::id()),
            "(processes of this test binary): expected pid {} among them | received: {ids:?}",
            std::process::id()
        );

        let missing = std::env::temp_dir().join("chaveiro-no-such-agent.exe");
        let error = EndableProcess::running_from(&missing).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[test]
    #[cfg(unix)]
    fn running_from_is_refused_on_unix() {
        let error = EndableProcess::running_from(&std::env::current_exe().unwrap()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "received: {error}");
    }

    #[test]
    fn still_running_names_the_process_and_the_wait() {
        assert_eq!(
            still_running(4242, "SIGKILL", Duration::from_millis(1500)).to_string(),
            "(process 4242): expected it to exit within 1.5s of SIGKILL | received: still running"
        );
    }
}
