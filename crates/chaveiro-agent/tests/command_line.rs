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
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-agent-command-line-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("home")).unwrap();
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    /// Runs the agent with `arguments`, killing it at the deadline.
    fn run(&self, arguments: &[&Path]) -> Output {
        self.run_command(Command::new(env!("CARGO_BIN_EXE_chaveiro-agent")), arguments)
    }

    /// Runs `command`, the agent prepared by the caller, as [`Sandbox::run`] does.
    fn run_command(&self, mut command: Command, arguments: &[&Path]) -> Output {
        let text = |path: PathBuf| path.display().to_string().replace('\\', "/");
        let mut child = command
            .args(arguments)
            .env("CHAVEIRO_CONFIG_DIR", text(self.path("config")))
            .env("CHAVEIRO_STATE_DIR", text(self.path("state")))
            .env("CHAVEIRO_CACHE_DIR", text(self.path("cache")))
            .env("CHAVEIRO_RUNTIME_DIR", text(self.path("run")))
            .env("CHAVEIRO_PIPE_PREFIX", format!("command-line-{}", std::process::id()))
            .env("HOME", text(self.path("home")))
            .env("USERPROFILE", text(self.path("home")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > DEADLINE {
                child.kill().unwrap();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "(chaveiro-agent {arguments:?}): expected it to end | received: still running \
                     after {DEADLINE:?}; stderr: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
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
    // AF_ALG; CI's has it and says so with CHAVEIRO_TEST_AF_ALG.
    let memory = if cfg!(windows) {
        "Memory: unlocked secrets would be sealed under CryptProtectMemory.\n"
    } else if cfg!(target_os = "linux")
        && (std::env::var_os("CHAVEIRO_TEST_AF_ALG").is_some()
            || !rest.contains("Memory: unlocked secrets would only be pinned"))
    {
        "Memory: unlocked secrets would be sealed under AF_ALG.\n"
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
fn check_prints_every_problem_and_exits_1_for_a_file_with_problems() {
    let sandbox = Sandbox::new("check-invalid");
    let file = sandbox.path("bad.toml");
    fs::write(&file, "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\n").unwrap();

    let output = sandbox.run(&[Path::new("--check"), Path::new("--config"), &file]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "(exit status): expected 1 | stdout: {stdout}");
    assert!(
        stdout.starts_with(&format!("the configuration {} has problems:", file.display()))
            && stdout.contains("keys.work.gate"),
        "(stdout): expected the file and the bad setting named | received: {stdout}"
    );
}

#[test]
fn check_of_a_config_path_that_does_not_exist_exits_1() {
    let sandbox = Sandbox::new("check-missing");
    let typo = sandbox.path("confg.toml");

    let output = sandbox.run(&[Path::new("--check"), Path::new("--config"), &typo]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "(exit status): expected 1 | stdout: {stdout}");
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
    assert_eq!(broken.status.code(), Some(1), "(exit status): expected 1 | stdout: {stdout}");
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
