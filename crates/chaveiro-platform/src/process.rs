// SPDX-License-Identifier: GPL-3.0-or-later

//! Starting child processes from a hardened daemon.
//!
//! On Windows, [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon) restricts
//! the token's default access list. [`spawn_restricted`] starts a child whose process
//! object and first thread are born with that restricted list, while the child itself
//! starts with the user's normal default list, as any program of the user's does, and
//! restricts that from its own `main`
//! ([`HardeningScope::Leaf`](crate::memory::HardeningScope::Leaf)). What a child needs at
//! normal access, such as the pipes of its standard streams, is made inside
//! [`with_default_access`] or in the `prepare` step of [`spawn_restricted_after`].
//!
//! A child is described by a [`ChildRequest`] and not a [`std::process::Command`]: on
//! Windows the child is created with `CreateProcessW`, which `Command` cannot make with
//! the security attributes this needs.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, PipeReader, PipeWriter};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};

#[cfg(target_os = "linux")]
mod descriptor;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(unix)]
type OwnedStdio = std::os::fd::OwnedFd;
#[cfg(windows)]
type OwnedStdio = std::os::windows::io::OwnedHandle;

/// Where one of a child's standard streams goes.
pub struct ChildStdio(StdioSource);

enum StdioSource {
    Null,
    Inherit,
    /// An end of a pipe or another handle the child gets as its own.
    Owned(OwnedStdio),
}

impl ChildStdio {
    /// The null device: reads end at once and writes are discarded.
    #[must_use]
    pub const fn null() -> Self {
        Self(StdioSource::Null)
    }

    /// The same stream as this process has.
    #[must_use]
    pub const fn inherit() -> Self {
        Self(StdioSource::Inherit)
    }

    /// For [`std::process::Command`], which the paths without a restricted spawn use.
    fn into_stdio(self) -> Stdio {
        match self.0 {
            StdioSource::Null => Stdio::null(),
            StdioSource::Inherit => Stdio::inherit(),
            StdioSource::Owned(owned) => Stdio::from(owned),
        }
    }
}

impl From<PipeReader> for ChildStdio {
    fn from(pipe: PipeReader) -> Self {
        Self(StdioSource::Owned(pipe.into()))
    }
}

impl From<PipeWriter> for ChildStdio {
    fn from(pipe: PipeWriter) -> Self {
        Self(StdioSource::Owned(pipe.into()))
    }
}

/// A child process this one started: what [`std::process::Child`] offers to identify,
/// poll, wait for and end it. It has no pipes of its own; those are the ends the caller
/// made.
///
/// It is its own type because `std` cannot make a `Child` from the handles `CreateProcessW`
/// returns. Dropping it neither waits for the child nor ends it.
#[derive(Debug)]
pub struct ChildProcess(ChildKind);

#[derive(Debug)]
enum ChildKind {
    Standard(Child),
    #[cfg(windows)]
    Created(windows::CreatedChild),
}

impl ChildProcess {
    /// The process id.
    #[must_use]
    pub fn id(&self) -> u32 {
        match &self.0 {
            ChildKind::Standard(child) => child.id(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.id(),
        }
    }

    /// Ends the child. Succeeds if it had ended already.
    ///
    /// # Errors
    ///
    /// The error of the system call, when the child is still running.
    pub fn kill(&mut self) -> io::Result<()> {
        match &mut self.0 {
            ChildKind::Standard(child) => child.kill(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.kill(),
        }
    }

    /// Waits for the child to end.
    ///
    /// # Errors
    ///
    /// The error of the system call.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.0 {
            ChildKind::Standard(child) => child.wait(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.wait(),
        }
    }

    /// The exit status if the child ended, without waiting.
    ///
    /// # Errors
    ///
    /// The error of the system call.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.0 {
            ChildKind::Standard(child) => child.try_wait(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.try_wait(),
        }
    }
}

impl From<Child> for ChildProcess {
    fn from(child: Child) -> Self {
        Self(ChildKind::Standard(child))
    }
}

/// A child process to start: program, arguments, environment and standard streams.
///
/// The child gets this process's environment plus the variables set here, and no console
/// window on Windows. Its streams are the null device unless set. Nothing else this
/// process holds open reaches it: on Windows only the three standard handles are
/// inherited, on Unix `std` marks every descriptor close-on-exec.
pub struct ChildRequest {
    program: PathBuf,
    /// The open file to start instead of resolving `program` again; see
    /// [`ChildRequest::executing_file`].
    #[cfg(target_os = "linux")]
    executable: Option<File>,
    arguments: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
    /// See [`ChildRequest::bundled_helper_environment`].
    #[cfg(unix)]
    helper_environment: bool,
    stdin: ChildStdio,
    stdout: ChildStdio,
    stderr: ChildStdio,
}

impl ChildRequest {
    /// A child that runs `program`. On Windows with a restricted spawn, `program` is the
    /// file to run, with its extension and its directory: no search path is used.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            #[cfg(target_os = "linux")]
            executable: None,
            arguments: Vec::new(),
            environment: Vec::new(),
            #[cfg(unix)]
            helper_environment: false,
            stdin: ChildStdio::null(),
            stdout: ChildStdio::null(),
            stderr: ChildStdio::null(),
        }
    }

    /// Starts `file`, an open program, and not the file `program` names when the child
    /// starts: `program` is then only the name the child is given as its own.
    ///
    /// On Linux the kernel starts the file by its descriptor (`execveat` with
    /// `AT_EMPTY_PATH`), so a program that was checked through `file` is the program that
    /// runs even if another file takes its path in between. It works for a program the
    /// kernel loads itself, such as an ELF executable; a script, which names an
    /// interpreter to open it by a path, is refused. The file may be open without read
    /// access (`O_PATH`).
    ///
    /// Elsewhere `file` is closed and the child starts from `program` by path, which can
    /// name another file by then: the check and the start are two steps there.
    ///
    /// Only [`ChildRequest::spawn`] starts a child this way; the restricted spawn of
    /// Windows, the one other system that has one, always starts by path.
    #[must_use]
    pub fn executing_file(self, file: File) -> Self {
        #[cfg(target_os = "linux")]
        {
            Self { executable: Some(file), ..self }
        }
        #[cfg(not(target_os = "linux"))]
        {
            drop(file);
            self
        }
    }

    /// Appends `arguments`.
    #[must_use]
    pub fn args<I, S>(mut self, arguments: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.arguments.extend(arguments.into_iter().map(|argument| argument.as_ref().to_owned()));
        self
    }

    /// Sets environment variables for the child, replacing a variable of the same name
    /// that this process has.
    #[must_use]
    pub fn envs<I, K, V>(mut self, variables: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.environment.extend(
            variables
                .into_iter()
                .map(|(name, value)| (name.as_ref().to_owned(), value.as_ref().to_owned())),
        );
        self
    }

    /// Gives the child only the variables of this process's environment that
    /// [`crate::environment::is_kept_for_bundled_helper`] keeps, and those set with
    /// [`ChildRequest::envs`]: for the bundled dialog and window, which nothing in the
    /// environment should load code into.
    ///
    /// On Windows, which has no loader variables, the child keeps the whole environment.
    #[must_use]
    pub fn bundled_helper_environment(self) -> Self {
        #[cfg(unix)]
        {
            Self { helper_environment: true, ..self }
        }
        #[cfg(not(unix))]
        {
            self
        }
    }

    /// The variables of this process's environment the child starts with, before those
    /// set with [`ChildRequest::envs`].
    #[cfg(unix)]
    fn inherited_environment(&self) -> Vec<(OsString, OsString)> {
        std::env::vars_os()
            .filter(|(name, _)| {
                !self.helper_environment || crate::environment::is_kept_for_bundled_helper(name)
            })
            .collect()
    }

    /// Sets the child's standard input.
    #[must_use]
    pub fn stdin(mut self, stdio: impl Into<ChildStdio>) -> Self {
        self.stdin = stdio.into();
        self
    }

    /// Sets the child's standard output.
    #[must_use]
    pub fn stdout(mut self, stdio: impl Into<ChildStdio>) -> Self {
        self.stdout = stdio.into();
        self
    }

    /// Sets the child's standard error.
    #[must_use]
    pub fn stderr(mut self, stdio: impl Into<ChildStdio>) -> Self {
        self.stderr = stdio.into();
        self
    }

    /// Starts the child as [`std::process::Command`] does, with this process's own access
    /// lists on its objects. For a program that is not one of ours, run inside
    /// [`with_default_access`].
    ///
    /// # Errors
    ///
    /// The error of `Command::spawn`.
    pub fn spawn(self) -> io::Result<ChildProcess> {
        let mut command = Command::new(&self.program);
        #[cfg(unix)]
        if self.helper_environment {
            command.env_clear().envs(self.inherited_environment());
        }
        command.args(&self.arguments).envs(self.environment.iter().map(|(n, v)| (n, v)));
        #[cfg(target_os = "linux")]
        if let Some(file) = &self.executable {
            descriptor::execute_from(
                &mut command,
                file,
                self.program.as_os_str(),
                &self.arguments,
                &self.inherited_environment(),
                &self.environment,
            )?;
        }
        command.stdin(self.stdin.into_stdio());
        command.stdout(self.stdout.into_stdio());
        command.stderr(self.stderr.into_stdio());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows::NO_CONSOLE_WINDOW);
        }
        let spawned = command.spawn();
        #[cfg(target_os = "linux")]
        let spawned = spawned.map_err(|error| match &self.executable {
            Some(file) => descriptor::explain_refusal(error, file, &self.program),
            None => error,
        });
        spawned.map(ChildProcess::from)
    }
}

/// Runs `work` with the user's normal default access list, and returns its result.
///
/// On Windows, after [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon),
/// this opens a window for the duration of `work`: the normal default list goes back,
/// `work` runs, and the restricted list returns even if `work` panics. During the window
/// every new kernel object of the process takes the user's normal access; a sweep
/// afterwards restricts the threads created in it. Concurrent calls, and
/// [`spawn_restricted`], wait for each other, so they share one window at a time. Keep
/// `work` short: other threads that create objects meanwhile get the normal access too.
///
/// Without that hardening, and on other systems, it just runs `work`.
///
/// # Errors
///
/// The error that kept the restricted list from coming back. `work` has run by then, and
/// its result is dropped.
pub fn with_default_access<T>(work: impl FnOnce() -> T) -> io::Result<T> {
    crate::memory::with_open_window(work)
}

/// Starts `request` so that the child's process and its first thread are born restricted:
/// the user's other programs can query, wait for and end the child, and nothing more, from
/// the first instant. The handle in the returned [`ChildProcess`] keeps full access.
///
/// On Windows, after [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon),
/// the child is created with the restricted access list as the explicit security
/// descriptor of its process and its primary thread, while the daemon's token default list
/// is the user's normal one again. So the child's token, the objects the loader and the
/// kernel make for it before `main`, and the pipes and children it makes later take the
/// normal list: the restricted list is the one thing set at birth, and the child's own
/// [`HardeningScope::Leaf`](crate::memory::HardeningScope::Leaf) hardening restricts its
/// default list, and sweeps its threads, from the first lines of `main`. Only the three
/// standard handles reach the child.
///
/// Make pipes for the child in [`spawn_restricted_after`], or in [`with_default_access`]:
/// the pipes of [`std::io::pipe`] made outside one are made under the restricted list,
/// which the child could not open its end of.
///
/// Without that hardening, and on other systems, it starts the child as usual.
///
/// # Errors
///
/// The error of the child's creation, or the one that kept the restricted list from
/// coming back, in which case the child, if it started, is killed.
pub fn spawn_restricted(request: ChildRequest) -> io::Result<ChildProcess> {
    crate::memory::spawn_restricted(request)
}

/// [`with_default_access`] for `prepare`, then [`spawn_restricted`] for the request it
/// returns, as one step: for a restricted child that needs pipes. `prepare` makes the
/// pipes, gives the child its ends through the request, and returns ours beside it.
///
/// Prefer it to the two calls in a row. Closing the window of [`with_default_access`]
/// ends with a sweep over every thread of the system that takes tens of milliseconds;
/// here that runs after the child was started, so the child does not wait for it.
///
/// # Errors
///
/// The error of `prepare`, of the spawn, or the one that kept the restricted list from
/// coming back; in that last case the child, if it started, is killed.
pub fn spawn_restricted_after<P>(
    prepare: impl FnOnce() -> io::Result<(ChildRequest, P)>,
) -> io::Result<(ChildProcess, P)> {
    crate::memory::spawn_restricted_after(prepare)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test binary listing its tests, which ends in success and prints to stdout.
    fn list_tests_request() -> ChildRequest {
        ChildRequest::new(std::env::current_exe().unwrap()).args(["--list"])
    }

    #[test]
    fn unhardened_process_spawns_as_usual() {
        let status = spawn_restricted(list_tests_request()).unwrap().wait().unwrap();
        assert!(status.success(), "(test binary --list): expected success | received: {status}");

        let error = spawn_restricted(ChildRequest::new("chaveiro-no-such-program")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[test]
    fn unhardened_process_prepares_then_spawns() {
        let (mut child, kept) =
            spawn_restricted_after(|| Ok((list_tests_request(), "kept"))).unwrap();
        assert_eq!(kept, "kept");
        assert!(child.wait().unwrap().success());

        // What `prepare` refuses is the error, and nothing is spawned.
        let refused = spawn_restricted_after(|| {
            Err::<(ChildRequest, ()), _>(io::Error::other("(prepare): refused"))
        })
        .unwrap_err();
        assert_eq!(refused.to_string(), "(prepare): refused");
    }

    #[test]
    fn plain_spawn_runs_the_request() {
        let status = list_tests_request().spawn().unwrap().wait().unwrap();
        assert!(status.success(), "(test binary --list): expected success | received: {status}");
    }

    #[test]
    fn unhardened_process_runs_work_as_usual() {
        assert_eq!(with_default_access(|| 6 * 7).unwrap(), 42);
    }

    /// What a shell started from `request` prints for `$CARGO_MANIFEST_DIR`, `$HOME` and a
    /// variable the request sets. Cargo and nextest give every test `CARGO_MANIFEST_DIR`,
    /// and no bundled helper keeps it. (Not `PATH`: a shell makes up its own when none is
    /// set.)
    #[cfg(unix)]
    fn helper_sees(request: ChildRequest) -> String {
        use std::io::Read as _;

        let (mut output, child_output) = io::pipe().unwrap();
        let mut child = request
            .args([
                "-c",
                "echo \"${CARGO_MANIFEST_DIR:+cargo} ${HOME:+home} ${CHAVEIRO_SET_HERE-unset}\"",
            ])
            .envs([("CHAVEIRO_SET_HERE", "set")])
            .stdout(child_output)
            .spawn()
            .unwrap();
        let mut printed = String::new();
        output.read_to_string(&mut printed).unwrap();
        assert!(child.wait().unwrap().success(), "(shell): expected success");
        printed
    }

    #[cfg(unix)]
    #[test]
    fn a_bundled_helper_gets_the_allowed_variables_and_those_set_for_it_only() {
        for name in ["HOME", "CARGO_MANIFEST_DIR"] {
            assert!(std::env::var_os(name).is_some(), "(test environment): expected {name}");
        }
        let by_path = helper_sees(ChildRequest::new("/bin/sh").bundled_helper_environment());
        assert_eq!(
            by_path, " home set\n",
            "(bundled helper started by path): expected no CARGO_MANIFEST_DIR, HOME, and the \
             set variable"
        );
        let everything = helper_sees(ChildRequest::new("/bin/sh"));
        assert_eq!(
            everything, "cargo home set\n",
            "(any other program): expected the whole environment, CARGO_MANIFEST_DIR included"
        );
        #[cfg(target_os = "linux")]
        {
            let held = File::open("/bin/sh").unwrap();
            let by_descriptor = helper_sees(
                ChildRequest::new("/bin/sh").executing_file(held).bundled_helper_environment(),
            );
            assert_eq!(
                by_descriptor, " home set\n",
                "(bundled helper started from a descriptor): expected the same environment"
            );
        }
    }

    /// What a child started from a descriptor can be told apart by.
    #[cfg(target_os = "linux")]
    mod from_a_descriptor {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt as _;

        use super::*;

        const SHELL: &str = "/bin/sh";
        /// The words only a refused script gets.
        const SCRIPT_HINT: &str = "a script cannot be started from a descriptor";

        /// Runs `script` in the shell that `file` is open on, with a request whose program
        /// path names nothing, and returns what it printed.
        fn print_from(file: File, script: &str, variable: (&str, &str)) -> String {
            let (output, child_output) = io::pipe().unwrap();
            let mut child = ChildRequest::new("/nonexistent/chaveiro-program-name")
                .args(["-c", script, "argument-zero-is-the-name"])
                .envs([variable])
                .stdout(child_output)
                .executing_file(file)
                .spawn()
                .unwrap();
            let mut printed = String::new();
            let mut output = output;
            output.read_to_string(&mut printed).unwrap();
            let status = child.wait().unwrap();
            assert!(status.success(), "(shell from a descriptor): expected success | {status}");
            printed
        }

        #[test]
        fn the_open_file_runs_and_the_path_is_not_looked_at() {
            let shell = File::open(SHELL).unwrap();
            // The request's program path is only the name the program is given, and no
            // file is there to start by path.
            let printed = print_from(
                shell,
                "echo \"$CHAVEIRO_DESCRIPTOR_TEST\"",
                ("CHAVEIRO_DESCRIPTOR_TEST", "kept"),
            );
            assert_eq!(
                printed, "kept\n",
                "(environment of the child): expected the request's variable"
            );
        }

        #[test]
        fn a_file_open_without_read_access_runs_too() {
            use std::os::unix::fs::OpenOptionsExt as _;

            let reference =
                File::options().read(true).custom_flags(libc::O_PATH).open(SHELL).unwrap();
            let printed =
                print_from(reference, "echo reference", ("CHAVEIRO_DESCRIPTOR_TEST", "x"));
            assert_eq!(printed, "reference\n");
        }

        #[test]
        fn a_replacement_of_the_path_after_the_open_does_not_run() {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-test-descriptor-swap-{}", std::process::id()));
            std::fs::create_dir_all(&directory).unwrap();
            let program = directory.join("helper");
            std::fs::copy(SHELL, &program).unwrap();
            let checked = File::open(&program).unwrap();

            // Another program takes the path after the check: one that fails when run.
            let decoy = directory.join("decoy");
            std::fs::write(&decoy, b"#!/bin/sh\nexit 7\n").unwrap();
            std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::rename(&decoy, &program).unwrap();

            let status = ChildRequest::new(&program)
                .args(["-c", "exit 0"])
                .executing_file(checked)
                .spawn()
                .unwrap()
                .wait()
                .unwrap();
            assert!(
                status.success(),
                "(program replaced after the open): expected the opened file to run | received: {status}"
            );
            // The same request without the descriptor runs what the path names now.
            let by_path =
                ChildRequest::new(&program).args(["-c", "exit 0"]).spawn().unwrap().wait().unwrap();
            assert_eq!(by_path.code(), Some(7), "(control, started by path): expected the decoy");
            std::fs::remove_dir_all(&directory).unwrap();
        }

        #[test]
        fn a_script_is_refused_with_a_message_that_says_why() {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-test-descriptor-script-{}", std::process::id()));
            std::fs::create_dir_all(&directory).unwrap();
            let script = directory.join("script");
            std::fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

            let error = ChildRequest::new(&script)
                .executing_file(File::open(&script).unwrap())
                .spawn()
                .unwrap_err();
            let message = error.to_string();
            assert!(
                message.starts_with("(execveat ") && message.contains("a script cannot be started"),
                "(script from a descriptor): expected the refusal to name execveat and scripts | received: {message}"
            );
            std::fs::remove_dir_all(&directory).unwrap();
        }

        #[test]
        fn a_file_that_is_not_executable_is_refused_without_the_script_hint() {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-test-descriptor-eacces-{}", std::process::id()));
            std::fs::create_dir_all(&directory).unwrap();
            // A script that is also not executable: the kernel answers EACCES before it
            // looks at the first line, so the script hint would name the wrong cause.
            let program = directory.join("not-executable");
            std::fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o644)).unwrap();

            let error = ChildRequest::new(&program)
                .executing_file(File::open(&program).unwrap())
                .spawn()
                .unwrap_err();
            let message = error.to_string();
            assert_eq!(
                error.kind(),
                io::ErrorKind::PermissionDenied,
                "(file without execute permission): expected PermissionDenied | received: {message}"
            );
            assert!(
                message.starts_with("(execveat ") && !message.contains(SCRIPT_HINT),
                "(file without execute permission): expected the errno and no script hint | received: {message}"
            );
            std::fs::remove_dir_all(&directory).unwrap();
        }

        #[test]
        fn a_program_that_a_writer_holds_open_is_refused_without_the_script_hint() {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-test-descriptor-etxtbsy-{}", std::process::id()));
            std::fs::create_dir_all(&directory).unwrap();
            let program = directory.join("busy");
            std::fs::copy(SHELL, &program).unwrap();
            // The kernel refuses to run a file that is open for writing (ETXTBSY).
            let writer = File::options().write(true).open(&program).unwrap();

            let error = ChildRequest::new(&program)
                .executing_file(File::open(&program).unwrap())
                .spawn()
                .unwrap_err();
            drop(writer);
            let message = error.to_string();
            assert!(
                message.starts_with("(execveat ")
                    && message.contains("Text file busy")
                    && !message.contains(SCRIPT_HINT),
                "(program open for writing): expected ETXTBSY and no script hint | received: {message}"
            );
            std::fs::remove_dir_all(&directory).unwrap();
        }
    }
}
