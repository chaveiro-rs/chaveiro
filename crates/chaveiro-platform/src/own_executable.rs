// SPDX-License-Identifier: GPL-3.0-or-later

//! Telling that the program that is running was replaced on disk.
//!
//! A package manager or an installer replaces `chaveiro-agent` while the agent runs, and
//! the running process keeps the old program. That is an update waiting for a restart, and
//! the agent says so ([`ExecutableWatch::replaced`]) instead of reporting a problem.
//!
//! On Linux the kernel says it: when the file a process runs is unlinked, as a rename over
//! its path does, `/proc/self/exe` reads as the path followed by ` (deleted)`. The check
//! also compares the file at the path with the one the process started from, which is the
//! whole check on macOS and Windows: a file that took the path has another identity
//! ([`file_identity`](crate::file_identity)).

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::file_identity::{FileIdentity, identity_of};

/// What the kernel appends to the path of a running program whose file was unlinked.
#[cfg(target_os = "linux")]
const DELETED_SUFFIX: &[u8] = b" (deleted)";

/// The link in `/proc` that names the file this process runs.
const SELF_EXECUTABLE_LINK: &str = "/proc/self/exe";

/// The program that runs, and which file it was at the start.
#[derive(Debug, Clone)]
pub struct ExecutableWatch {
    path: PathBuf,
    /// Which file `path` named at the start; `None` when it could not be told.
    started_as: Option<FileIdentity>,
    /// The link the kernel keeps for this process's own file, where there is one.
    link: Option<PathBuf>,
}

impl ExecutableWatch {
    /// Watches the program this process runs, as it is now. Without a path to look at,
    /// nothing is ever reported as replaced.
    #[must_use]
    pub fn of_this_process() -> Self {
        let mut watch = std::env::current_exe().map_or_else(
            |_| Self { path: PathBuf::new(), started_as: None, link: None },
            |path| Self::watching(&path),
        );
        if cfg!(target_os = "linux") {
            watch.link = Some(PathBuf::from(SELF_EXECUTABLE_LINK));
        }
        watch
    }

    /// Watches the file at `path`, as it is now. For a program other than this process,
    /// and for tests; the kernel's own word for this process is not used.
    #[must_use]
    pub fn watching(path: &Path) -> Self {
        Self { path: path.to_owned(), started_as: identity_at(path).ok(), link: None }
    }

    /// Whether the program that runs was replaced or removed since the start: the kernel
    /// says its file is gone, or the path now names another file.
    ///
    /// A file that cannot be looked at for another reason than being gone is not a
    /// replacement: nothing is known, and the answer is no.
    #[must_use]
    pub fn replaced(&self) -> bool {
        if let Some(link) = &self.link
            && link_says_deleted(link)
        {
            return true;
        }
        let Some(started_as) = self.started_as else { return false };
        match identity_at(&self.path) {
            Ok(now) => now != started_as,
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        }
    }
}

fn identity_at(path: &Path) -> io::Result<FileIdentity> {
    identity_of(&File::open(path)?)
}

/// Whether the link at `link`, one of the kernel's own for a process's executable, names a
/// file that was unlinked. False where the system has no such link, or it cannot be read.
fn link_says_deleted(link: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;

        std::fs::read_link(link)
            .is_ok_and(|target| target.as_os_str().as_bytes().ends_with(DELETED_SUFFIX))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = link;
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the file")]
mod tests {
    use std::fs;

    use super::*;
    use crate::scratch_directory::ScratchDirectory;

    #[test]
    fn a_program_nobody_touched_is_not_replaced() {
        let sandbox = ScratchDirectory::created("own-executable-untouched");
        let path = sandbox.path().join("chaveiro-agent");
        fs::write(&path, b"version 1").unwrap();
        let watch = ExecutableWatch::watching(&path);
        assert!(!watch.replaced(), "(program as started): expected replaced() = false");
    }

    #[test]
    fn another_file_taking_the_path_is_a_replacement() {
        let sandbox = ScratchDirectory::created("own-executable-renamed-over");
        let path = sandbox.path().join("chaveiro-agent");
        fs::write(&path, b"version 1").unwrap();
        let watch = ExecutableWatch::watching(&path);

        // The new file is open while the rename happens, so its file index cannot go to
        // the old file's successor by chance on a system that reuses them.
        let incoming = sandbox.path().join("incoming");
        fs::write(&incoming, b"version 2").unwrap();
        let held = File::open(&incoming).unwrap();
        fs::rename(&incoming, &path).unwrap();

        assert!(
            watch.replaced(),
            "(path renamed over after the start): expected replaced() = true"
        );
        drop(held);
    }

    #[test]
    fn a_program_that_was_removed_is_a_replacement() {
        let sandbox = ScratchDirectory::created("own-executable-removed");
        let path = sandbox.path().join("chaveiro-agent");
        fs::write(&path, b"version 1").unwrap();
        let watch = ExecutableWatch::watching(&path);
        fs::remove_file(&path).unwrap();
        assert!(watch.replaced(), "(path removed after the start): expected replaced() = true");
    }

    #[test]
    fn a_program_that_could_not_be_looked_at_at_the_start_is_never_replaced() {
        let sandbox = ScratchDirectory::created("own-executable-unknown");
        let path = sandbox.path().join("chaveiro-agent");
        let watch = ExecutableWatch::watching(&path);
        fs::write(&path, b"appeared later").unwrap();
        assert!(!watch.replaced(), "(no identity at the start): expected replaced() = false");
    }

    #[test]
    fn this_test_binary_is_not_replaced() {
        assert!(
            !ExecutableWatch::of_this_process().replaced(),
            "(test binary as started): expected replaced() = false"
        );
    }

    /// Set for the copy of the test binary that
    /// [`the_kernels_deleted_marker_is_read_from_the_link_of_a_running_program`] runs.
    #[cfg(target_os = "linux")]
    const WAITING_CHILD_VARIABLE: &str = "CHAVEIRO_TEST_OWN_EXECUTABLE_WAITING_CHILD";

    /// A child process that is killed and collected when the test ends, passed or failed.
    #[cfg(target_os = "linux")]
    struct KilledOnDrop(std::process::Child);

    #[cfg(target_os = "linux")]
    impl Drop for KilledOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The child's half: a program that keeps running until it is killed. Does nothing
    /// outside the child.
    #[cfg(target_os = "linux")]
    #[test]
    fn waiting_child_runs_until_killed() {
        if std::env::var_os(WAITING_CHILD_VARIABLE).is_none() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(30));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernels_deleted_marker_is_read_from_the_link_of_a_running_program() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};

        // A copy of this test binary, not of /bin/sleep: where coreutils is one multi-call
        // binary, a copy under another name picks no applet and exits at once.
        let sandbox = ScratchDirectory::created("own-executable-kernel-marker");
        let program = sandbox.path().join("waiter");
        fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        // The kernel names the file by its resolved path.
        let resolved = fs::canonicalize(&program).unwrap();
        let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let child = Command::new(&program)
            .args([
                &format!("{module}::waiting_child_runs_until_killed"),
                "--exact",
                "--test-threads=1",
            ])
            .env(WAITING_CHILD_VARIABLE, "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let child = KilledOnDrop(child);
        let link = PathBuf::from(format!("/proc/{}/exe", child.0.id()));
        // The link names the copy only while the child runs it: a child that exited, or one
        // still running something else, would make the checks below say nothing. `spawn` may
        // return just before the kernel switches the child to its new program, while the link
        // still names this test binary, so the link is given time to change.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let target = loop {
            let target = fs::read_link(&link);
            let arrived = target.as_ref().is_ok_and(|target| *target == resolved);
            if arrived || std::time::Instant::now() > deadline {
                break target;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert!(
            target.as_ref().is_ok_and(|target| *target == resolved),
            "(link of the running copy): expected {} | received: {target:?}",
            resolved.display()
        );
        assert!(
            !link_says_deleted(&link),
            "(running program, file in place): expected the link to carry no marker"
        );

        // As dpkg replaces it: a new file by rename. The running process keeps the old one.
        let incoming = sandbox.path().join("incoming");
        fs::write(&incoming, b"version 2").unwrap();
        fs::rename(&incoming, &program).unwrap();

        let says_deleted = link_says_deleted(&link);
        drop(child);
        assert!(
            says_deleted,
            "(running program, file renamed over): expected the link to end in ' (deleted)'"
        );
    }

    #[test]
    fn a_link_that_is_not_there_does_not_say_deleted() {
        let sandbox = ScratchDirectory::created("own-executable-no-link");
        assert!(
            !link_says_deleted(&sandbox.path().join("no-such-link")),
            "(missing link): expected false"
        );
    }
}
