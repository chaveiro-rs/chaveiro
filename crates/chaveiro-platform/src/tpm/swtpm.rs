// SPDX-License-Identifier: GPL-3.0-or-later

//! A software TPM 2.0 (`swtpm`) for the tests, and the transport that reaches it.
//!
//! The tests of the Linux TPM source run against a real TPM implementation (IBM's libtpms,
//! behind `swtpm`) and not a model of one: the commands, the session HMACs and the lockout
//! are the TPM's own. Each [`Swtpm`] is a TPM of its own, with its own seeds, so a key
//! wrapped by one fails to load into another, as it would on two machines.
//!
//! `swtpm` listens on a Unix socket the test makes in its own directory: no device, no
//! root, and nothing of the machine's real TPM is touched. It speaks the raw TPM command
//! stream there (no resource manager: this program flushes what it loads).
//!
//! The tests that need it run only when `CHAVEIRO_TEST_SWTPM` is set (as the sshd logins
//! need `CHAVEIRO_TEST_SSHD`) and print a note otherwise; with it set, a missing `swtpm` fails
//! them with the package to install.
#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test fixture: a failure here is a broken test, and the message says what"
)]

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::TpmFailure;
use super::linux::TpmTransport;

/// The variable that turns the tests against a software TPM on.
pub const GATE_VARIABLE: &str = "CHAVEIRO_TEST_SWTPM";

/// How long a started `swtpm` has to open its socket.
const START_DEADLINE: Duration = Duration::from_secs(10);

/// Whether the value of [`GATE_VARIABLE`] asks for the tests: set, not empty, not `0`.
#[must_use]
pub fn requested(value: Option<&OsStr>) -> bool {
    value.is_some_and(|value| !value.is_empty() && value != "0")
}

/// The first executable called `swtpm` in the `PATH` given.
fn find_swtpm(path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?).map(|directory| directory.join("swtpm")).find(|candidate| {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(candidate)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    })
}

/// A running `swtpm`, killed when dropped, and its state directory removed.
#[derive(Debug)]
pub struct Swtpm {
    child: Child,
    directory: PathBuf,
    socket: PathBuf,
}

impl Swtpm {
    /// A new software TPM, when [`GATE_VARIABLE`] asks for one. `None`, with a note on the
    /// test's output, when it does not; a panic naming the package when it does and `swtpm`
    /// is not on the `PATH`.
    #[must_use]
    pub fn requested() -> Option<Self> {
        if !requested(std::env::var_os(GATE_VARIABLE).as_deref()) {
            eprintln!("skipped: set {GATE_VARIABLE}=1 to run against a software TPM (swtpm)");
            return None;
        }
        Some(Self::start())
    }

    /// Starts a software TPM with fresh state: new seeds, so a new storage key.
    ///
    /// # Panics
    ///
    /// When `swtpm` is not on the `PATH`, does not start, or does not open its socket in time.
    #[must_use]
    pub fn start() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let program = find_swtpm(std::env::var_os("PATH").as_deref()).unwrap_or_else(|| {
            panic!(
                "({GATE_VARIABLE} is set): expected the program `swtpm` on the PATH | received: not found. Install the swtpm package, or unset {GATE_VARIABLE}"
            )
        });
        // Short and in the system's temporary directory: a Unix socket path holds about
        // 100 bytes.
        let directory = std::env::temp_dir().join(format!(
            "chaveiro-swtpm-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("state")).expect("(swtpm directory): expected it made");
        let socket = directory.join("tpm.sock");
        let log = fs::File::create(directory.join("swtpm.log")).expect("(swtpm log)");
        let child = Command::new(&program)
            .args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!("dir={}", directory.join("state").display()))
            .arg("--server")
            .arg(format!("type=unixio,path={}", socket.display()))
            // Started by the flags: no control channel to send the startup command on.
            .args(["--flags", "not-need-init,startup-clear"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap_or_else(|error| {
                panic!("({}): expected swtpm to start | received: {error}", program.display())
            });
        let mut swtpm = Self { child, directory, socket };
        swtpm.wait_until_listening();
        swtpm
    }

    fn wait_until_listening(&mut self) {
        let started = Instant::now();
        while started.elapsed() < START_DEADLINE {
            if let Some(status) = self.child.try_wait().expect("(swtpm): expected a status") {
                panic!(
                    "(swtpm): expected it to keep running | received: exited with {status}; log:\n{}",
                    self.log()
                );
            }
            if self.socket.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "(swtpm socket {}): expected it within {START_DEADLINE:?} | received: none; log:\n{}",
            self.socket.display(),
            self.log()
        );
    }

    /// What `swtpm` wrote to its stderr so far.
    #[must_use]
    pub fn log(&self) -> String {
        fs::read_to_string(self.directory.join("swtpm.log")).unwrap_or_default()
    }

    /// The directory the software TPM keeps its state in, and a test its scratch files.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// A connection to the software TPM. It serves one at a time: drop the previous one
    /// before asking for another.
    ///
    /// # Panics
    ///
    /// When the socket does not accept a connection within a few seconds.
    #[must_use]
    pub fn transport(&self) -> SocketTransport {
        let started = Instant::now();
        loop {
            match UnixStream::connect(&self.socket) {
                Ok(stream) => return SocketTransport { stream },
                Err(error) if started.elapsed() < START_DEADLINE => {
                    let _ = error;
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!(
                    "(swtpm socket {}): expected a connection | received: {error}",
                    self.socket.display()
                ),
            }
        }
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// The raw command stream of a software TPM's socket: a command is written, its answer read
/// by the size in its header.
#[derive(Debug)]
pub struct SocketTransport {
    stream: UnixStream,
}

impl TpmTransport for SocketTransport {
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmFailure> {
        let broken = |step: &str, error: &io::Error| {
            TpmFailure::NoTpm(format!(
                "(swtpm socket): expected the TPM to take the command and answer | received: {step} failed: {error}"
            ))
        };
        self.stream.write_all(command).map_err(|error| broken("the write", &error))?;
        let mut header = [0u8; 10];
        self.stream.read_exact(&mut header).map_err(|error| broken("the header read", &error))?;
        let mut size_bytes = [0u8; 4];
        size_bytes.copy_from_slice(header.get(2..6).unwrap_or_default());
        let size = usize::try_from(u32::from_be_bytes(size_bytes)).unwrap_or(usize::MAX);
        let mut answer = header.to_vec();
        answer.resize(size.max(header.len()), 0);
        self.stream
            .read_exact(answer.get_mut(header.len()..).unwrap_or_default())
            .map_err(|error| broken("the body read", &error))?;
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_variable_means_set_not_empty_and_not_zero() {
        assert!(!requested(None));
        assert!(!requested(Some(OsStr::new(""))));
        assert!(!requested(Some(OsStr::new("0"))));
        assert!(requested(Some(OsStr::new("1"))));
        assert!(requested(Some(OsStr::new("yes"))));
    }

    #[test]
    fn swtpm_is_found_only_as_an_executable_file_on_the_path() {
        let directory =
            std::env::temp_dir().join(format!("chaveiro-find-swtpm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let program = directory.join("swtpm");
        fs::write(&program, b"#!/bin/sh\n").unwrap();
        let path = std::env::join_paths([&directory]).unwrap();
        assert_eq!(find_swtpm(Some(&path)), None, "(file without the execute bit)");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(find_swtpm(Some(&path)), Some(program));
        assert_eq!(find_swtpm(None), None);
        let _ = fs::remove_dir_all(&directory);
    }
}
