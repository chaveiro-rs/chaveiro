// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-agent` executable's command line, run as a user runs it: what it prints,
//! where, and the status it exits with.
//!
//! Every run gets a directory of its own for the configuration, the state, the cache and
//! the endpoints, so none of them can reach an agent or a configuration of the machine's
//! user, and a run that wrongly started serving would listen on endpoints nobody uses.

// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The longest a run may take. A daemon that wrongly started would never end.
const DEADLINE: Duration = Duration::from_secs(60);

/// A directory the agent is pointed at, removed on drop.
struct Sandbox {
    directory: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        // Not `temp_dir()` itself: on macOS a socket under it passes the 104 bytes of
        // `sun_path`, and a run that should serve would end at its start.
        let directory = chaveiro_platform::paths::Paths::sandbox_base_directory()
            .join(format!("chaveiro-agent-command-line-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("home")).unwrap();
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    /// The prefix of this sandbox's endpoints: tests of one process must not share it.
    fn pipe_prefix(&self) -> String {
        self.directory.file_name().unwrap().to_string_lossy().into_owned()
    }

    /// Points `command` at this sandbox's directories and endpoints.
    fn point_here(&self, command: &mut Command) {
        let text = |path: PathBuf| path.display().to_string().replace('\\', "/");
        command
            .env("CHAVEIRO_CONFIG_DIR", text(self.path("config")))
            .env("CHAVEIRO_STATE_DIR", text(self.path("state")))
            .env("CHAVEIRO_CACHE_DIR", text(self.path("cache")))
            .env("CHAVEIRO_RUNTIME_DIR", text(self.path("run")))
            .env("CHAVEIRO_PIPE_PREFIX", self.pipe_prefix())
            .env("HOME", text(self.path("home")))
            .env("USERPROFILE", text(self.path("home")));
    }

    /// Runs the agent with `arguments`, ending it at the deadline.
    fn run(&self, arguments: &[&Path]) -> Output {
        self.run_command(Command::new(env!("CARGO_BIN_EXE_chaveiro-agent")), arguments)
    }

    /// Runs `command`, the agent prepared by the caller, as [`Sandbox::run`] does.
    fn run_command(&self, command: Command, arguments: &[&Path]) -> Output {
        self.run_command_until(command, arguments, DEADLINE).unwrap_or_else(|stderr| {
            panic!(
                "(chaveiro-agent {arguments:?}): expected it to end | received: still running \
                 after {DEADLINE:?}; stderr: {stderr}"
            )
        })
    }

    /// Runs the agent with `arguments` as [`Sandbox::run_command_until`] does.
    fn run_until(&self, arguments: &[&Path], deadline: Duration) -> Result<Output, String> {
        let agent = Command::new(env!("CARGO_BIN_EXE_chaveiro-agent"));
        self.run_command_until(agent, arguments, deadline)
    }

    /// Runs `command` with `arguments`; past `deadline`, ends it and every process it
    /// started, and returns what it wrote to standard error as the error.
    ///
    /// On Windows the agent restarts as a second process that shares its standard streams:
    /// ending only the first would leave the second running and holding the pipes, and the
    /// read of the output would never end.
    fn run_command_until(
        &self,
        mut command: Command,
        arguments: &[&Path],
        deadline: Duration,
    ) -> Result<Output, String> {
        command.args(arguments);
        self.point_here(&mut command);
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let (mut child, contained) = contained::spawn(&mut command);
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > deadline {
                contained.end_all(&mut child);
                let output = child.wait_with_output().unwrap();
                return Err(String::from_utf8_lossy(&output.stderr).into_owned());
            }
            thread::sleep(Duration::from_millis(20));
        }
        // An agent that restarted and served would still be running in the second process,
        // holding the output pipes open.
        contained.end_all(&mut child);
        Ok(child.wait_with_output().unwrap())
    }
}

/// The agent and every process it starts, ended together.
#[cfg(windows)]
mod contained {
    #![allow(unsafe_code)]

    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command};
    use std::ptr;

    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;

    #[link(name = "ntdll", kind = "raw-dylib")]
    unsafe extern "system" {
        /// Resumes every thread of a process; `std` keeps no handle to its first thread.
        fn NtResumeProcess(process: *mut core::ffi::c_void) -> i32;
    }

    /// A job object that ends every process in it when it is closed, so a test that panics
    /// leaves no agent behind either.
    pub(super) struct KillOnCloseJob(OwnedHandle);

    impl KillOnCloseJob {
        fn new() -> Self {
            // SAFETY: no attributes and no name: a new anonymous job.
            let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            assert!(!job.is_null(), "(CreateJobObjectW): {}", std::io::Error::last_os_error());
            // SAFETY: the call succeeded, so `job` is open and this code owns it.
            let job = unsafe { OwnedHandle::from_raw_handle(job) };
            // SAFETY: the structure is plain data, valid zeroed.
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `limits` is the structure the class names, and lives across the call.
            let ok = unsafe {
                SetInformationJobObject(
                    job.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    u32::try_from(size_of_val(&limits)).unwrap(),
                )
            };
            assert_ne!(ok, 0, "(SetInformationJobObject): {}", std::io::Error::last_os_error());
            Self(job)
        }

        /// Ends every process in the job now.
        pub(super) fn end_all(&self, child: &mut Child) {
            // SAFETY: the job is open with all access.
            let ok = unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) };
            assert_ne!(ok, 0, "(TerminateJobObject): {}", std::io::Error::last_os_error());
            let _ = child.wait();
        }
    }

    /// Starts `command` suspended, puts it in a new [`KillOnCloseJob`], then lets it run:
    /// the agent's restart, which happens first thing, starts its second process inside the
    /// job.
    pub(super) fn spawn(command: &mut Command) -> (Child, KillOnCloseJob) {
        let job = KillOnCloseJob::new();
        let child = command.creation_flags(CREATE_SUSPENDED).spawn().unwrap();
        // SAFETY: both handles are open; the child's has the access std opens it with.
        let assigned =
            unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), child.as_raw_handle()) };
        assert_ne!(assigned, 0, "(AssignProcessToJobObject): {}", std::io::Error::last_os_error());
        // SAFETY: the child's handle is open with PROCESS_SUSPEND_RESUME (all access).
        let status = unsafe { NtResumeProcess(child.as_raw_handle()) };
        assert!(status >= 0, "(NtResumeProcess): expected success | received: {status:#x}");
        (child, job)
    }
}

/// Elsewhere the agent does not restart: ending it ends everything it started.
#[cfg(not(windows))]
mod contained {
    use std::process::{Child, Command};

    pub(super) struct Alone;

    impl Alone {
        pub(super) fn end_all(&self, child: &mut Child) {
            // An agent that already ended has nothing left to end.
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub(super) fn spawn(command: &mut Command) -> (Child, Alone) {
        (command.spawn().unwrap(), Alone)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn check_prints_a_verdict_on_standard_output_and_exits_0_for_a_valid_file() {
    let sandbox = Sandbox::new("check-valid");
    let file = sandbox.path("good.toml");
    fs::write(&file, "[agent]\nprompt_timeout = \"30s\"\n").unwrap();

    let output = sandbox.run(&[Path::new("--check"), Path::new("--config"), &file]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "(exit status): expected 0 | stdout: {stdout}");
    let verdict =
        format!("The configuration {} is valid: no keys would be served.\n", file.display());
    // The programs run from the build directory, which the account that built them can
    // write: the install warning follows the verdict, and does not change it.
    let Some(rest) = stdout.strip_prefix(&verdict) else {
        panic!("(stdout): expected the verdict first | received: {stdout}");
    };
    assert!(
        rest.starts_with("Install:\n  install directory  "),
        "(stdout): expected the writable build directory to be warned about | received: {rest}"
    );
    // Last, what would seal the secrets of an unlocked vault. On Linux the kernel may lack
    // AF_ALG; CI's has it and says so with CHAVEIRO_TEST_AF_ALG. A Mac without a Secure
    // Enclave the process can use only pins them.
    let memory = if cfg!(windows) {
        "Memory: unlocked secrets would be sealed under CryptProtectMemory.\n"
    } else if cfg!(target_os = "linux")
        && (std::env::var_os("CHAVEIRO_TEST_AF_ALG").is_some()
            || !rest.contains("Memory: unlocked secrets would only be pinned"))
    {
        "Memory: unlocked secrets would be sealed under AF_ALG.\n"
    } else if cfg!(target_os = "macos")
        && !rest.contains("Memory: unlocked secrets would only be pinned")
    {
        "Memory: unlocked secrets would be sealed under Secure Enclave.\n"
    } else {
        "Memory: unlocked secrets would only be pinned, not sealed: "
    };
    assert!(
        rest.contains(memory),
        "(stdout): expected the memory line {memory:?} | received: {rest}"
    );
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "`pre_exec` installs the seccomp filter in the child")]
#[test]
fn check_says_secrets_would_only_be_pinned_where_seccomp_refuses_af_alg() {
    use std::os::unix::process::CommandExt;

    let sandbox = Sandbox::new("check-seccomp");
    let file = sandbox.path("good.toml");
    fs::write(&file, "[agent]\nprompt_timeout = \"30s\"\n").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_chaveiro-agent"));
    // SAFETY: the closure runs in the forked child before `exec` and makes two `prctl`
    // calls on a static filter, which allocate nothing and are async-signal-safe.
    unsafe {
        command.pre_exec(chaveiro_platform::sealing::refuse_af_alg_sockets);
    }

    let output =
        sandbox.run_command(command, &[Path::new("--check"), Path::new("--config"), &file]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "(exit status): expected 0 | stdout: {stdout}");
    let memory = "Memory: unlocked secrets would only be pinned, not sealed: (memory sealing, \
                  AF_ALG): expected to open an AF_ALG socket | received: Address family not \
                  supported by protocol (os error 97): the kernel has no AF_ALG, or a seccomp \
                  filter refuses it\n";
    assert!(
        stdout.contains(memory),
        "(stdout under a filter refusing AF_ALG): expected {memory:?} | received: {stdout}"
    );
}

#[test]
fn check_prints_every_problem_and_exits_4_for_a_file_the_agent_refuses() {
    let sandbox = Sandbox::new("check-invalid");
    let file = sandbox.path("bad.toml");
    fs::write(&file, "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\n").unwrap();

    let output = sandbox.run(&[Path::new("--check"), Path::new("--config"), &file]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(4), "(exit status): expected 4 | stdout: {stdout}");
    assert!(
        stdout.starts_with(&format!("the configuration {} has problems:", file.display()))
            && stdout.contains("keys.work.gate"),
        "(stdout): expected the file and the bad setting named | received: {stdout}"
    );
}

#[test]
fn check_of_a_config_path_that_does_not_exist_exits_4() {
    let sandbox = Sandbox::new("check-missing");
    let typo = sandbox.path("confg.toml");

    let output = sandbox.run(&[Path::new("--check"), Path::new("--config"), &typo]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(4), "(exit status): expected 4 | stdout: {stdout}");
    assert!(
        stdout.contains("expected a file that exists | received: no such file"),
        "(stdout): expected the missing --config file named | received: {stdout}"
    );
}

#[test]
fn check_without_a_config_option_reads_the_default_file() {
    let sandbox = Sandbox::new("check-default");

    let absent = sandbox.run(&[Path::new("--check")]);
    let stdout = String::from_utf8_lossy(&absent.stdout);
    assert_eq!(absent.status.code(), Some(0), "(exit status): expected 0 | stdout: {stdout}");
    assert!(stdout.starts_with("No configuration at "), "(stdout): received: {stdout}");

    fs::create_dir_all(sandbox.path("config")).unwrap();
    fs::write(sandbox.path("config").join("config.toml"), "[agent]\nbogus = 1\n").unwrap();
    let broken = sandbox.run(&[Path::new("--check")]);
    let stdout = String::from_utf8_lossy(&broken.stdout);
    assert_eq!(broken.status.code(), Some(4), "(exit status): expected 4 | stdout: {stdout}");
}

#[test]
fn check_exits_1_for_a_configuration_the_agent_starts_with_and_a_key_that_does_not_load() {
    let sandbox = Sandbox::new("check-key-gone");
    let file = sandbox.path("key-gone.toml");
    fs::write(&file, "[keys.gone]\npath = \"~/no-such-key\"\n").unwrap();

    let output = sandbox.run(&[Path::new("--check"), Path::new("--config"), &file]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "(exit status): expected 1 | stdout: {stdout}");
    assert!(
        stdout.contains("is valid, but 1 key did not load"),
        "(stdout): expected the key counted | received: {stdout}"
    );
}

/// A run of an agent that serves returns, and leaves no agent behind. On Windows the agent
/// restarts as a second process sharing its output pipes, and the first exits with 0 once
/// the second serves: the read of the output used to wait for the second forever. Elsewhere
/// the agent serves until the deadline ends it.
#[test]
fn a_run_of_a_serving_agent_returns_and_ends_the_process_it_restarted_as() {
    let sandbox = Sandbox::new("serving");
    let (sender, receiver) = std::sync::mpsc::channel();
    let runner = thread::spawn(move || {
        // No configuration file: the agent serves an empty one until it is ended.
        let result = sandbox.run_until(&[], Duration::from_secs(3));
        let _ =
            sender.send(result.map(|output| {
                (output.status, String::from_utf8_lossy(&output.stderr).into_owned())
            }));
    });

    let result = receiver.recv_timeout(Duration::from_secs(30)).unwrap_or_else(|_| {
        panic!(
            "(run of a serving agent): expected it to return once the agent is ended | received: \
             still waiting after 30 s"
        )
    });
    runner.join().unwrap();
    if cfg!(windows) {
        assert!(
            matches!(&result, Ok((status, _)) if status.code() == Some(0)),
            "(first process of a serving agent): expected status 0 once the second serves | \
             received: {result:?}"
        );
    } else {
        assert!(
            result.is_err(),
            "(serving agent): expected it ended at the deadline | received: it exited by \
             itself with {result:?}"
        );
    }
}

/// A launcher that reads the output of the agent it started sees its end once the agent
/// serves, although the agent goes on: the second process of the restart lets go of the
/// standard streams it was given.
#[cfg(windows)]
#[test]
fn a_serving_agent_lets_go_of_the_streams_it_was_started_with() {
    use std::io::{Read, Write};

    let sandbox = Sandbox::new("streams");
    let mut command = Command::new(env!("CARGO_BIN_EXE_chaveiro-agent"));
    sandbox.point_here(&mut command);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let (mut child, contained) = contained::spawn(&mut command);
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (mut out, mut error) = (Vec::new(), Vec::new());
        let _ = stdout.read_to_end(&mut out);
        let _ = stderr.read_to_end(&mut error);
        let _ = sender.send(error);
    });

    let ended = receiver.recv_timeout(Duration::from_secs(30));
    // Taken before the wait, which closes the input it finds.
    let mut stdin = child.stdin.take().unwrap();
    let status = child.wait().unwrap();
    let stdin_write = stdin.write_all(b"x");
    let endpoint = format!(r"\\.\pipe\{}-agent", sandbox.pipe_prefix());
    let serving = fs::OpenOptions::new().read(true).write(true).open(&endpoint);
    contained.end_all(&mut child);

    let error = ended.expect(
        "(output of a serving agent): expected its end while it serves | received: still open \
         after 30 s",
    );
    let error = String::from_utf8_lossy(&error);
    assert_eq!(status.code(), Some(0), "(first process): expected 0 | stderr: {error}");
    assert!(
        serving.is_ok(),
        "({endpoint} after the output ended): expected the agent serving | received: {serving:?}; \
         stderr: {error}"
    );
    assert!(
        stdin_write.is_err(),
        "(write to the agent's standard input): expected no reader | received: {stdin_write:?}"
    );
}

/// Windows PowerShell holding the pipe `name`, allowing `instances` of it (-1 for any
/// number), until a client connects and leaves. It says `ready` once it holds the name,
/// then how many bytes the client sent.
#[cfg(windows)]
struct PipeSquatter {
    child: std::process::Child,
    said: std::io::BufReader<std::process::ChildStdout>,
}

#[cfg(windows)]
impl PipeSquatter {
    fn hold(name: &str, instances: i32) -> Self {
        // The wait starts before `ready`: a client that came and left before it would
        // make it fail. Any failure ends the script, so a read of its output ends too.
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             $pipe = [IO.Pipes.NamedPipeServerStream]::new(\
             '{name}', 'InOut', {instances}, 'Byte', 'Asynchronous'); \
             $wait = $pipe.BeginWaitForConnection($null, $null); 'ready'; \
             $pipe.EndWaitForConnection($wait); \
             $pipe.Read((New-Object byte[] 64), 0, 64); [void][Console]::In.ReadLine()"
        );
        let system = std::env::var_os("SystemRoot").unwrap();
        let mut child = Command::new(
            Path::new(&system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
        )
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
        let said = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut squatter = Self { child, said };
        assert_eq!(squatter.line(), "ready", "(pipe squatter {name})");
        squatter
    }

    fn line(&mut self) -> String {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.said.read_line(&mut line).unwrap();
        line.trim().to_owned()
    }
}

#[cfg(windows)]
impl Drop for PipeSquatter {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(windows)]
#[test]
fn a_pipe_name_another_program_holds_is_reported_with_its_name_and_pid() {
    for (label, instances) in [("held-many", -1), ("held-one", 1)] {
        let sandbox = Sandbox::new(label);
        let mut squatter =
            PipeSquatter::hold(&format!("{}-agent", sandbox.pipe_prefix()), instances);

        let output = sandbox.run(&[]);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "({label}: exit status): expected 1, not 3 | stderr: {stderr}"
        );
        let held = format!("received: held by powershell.exe (PID {})", squatter.child.id());
        assert!(stderr.contains(&held), "({label}): expected {held:?} | received: {stderr}");
        assert_eq!(squatter.line(), "0", "({label}: bytes the holder was sent): expected none");
    }
}

#[test]
fn a_config_path_that_does_not_exist_is_an_error_and_nothing_starts() {
    let sandbox = Sandbox::new("missing-config");
    let typo = sandbox.path("confg.toml");

    let output = sandbox.run(&[Path::new("--config"), &typo]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "(exit status): expected 1 | stderr: {stderr}");
    assert!(
        stderr.contains("expected a file that exists | received: no such file"),
        "(stderr): expected the missing --config file named | received: {stderr}"
    );
}
