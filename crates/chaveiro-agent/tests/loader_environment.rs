// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent started with `LD_PRELOAD` naming a library: it starts again without the
//! variable, so the library is not in the process that serves, and its log says so.
//!
//! The library is built here with the system's C compiler, the one Rust links with on
//! Linux. Its constructor appends the process id and the program's arguments to a file
//! each time the loader loads it, so the file tells how many starts had it.
//!
//! The serving agent is not dumpable, which closes its `/proc/<pid>/maps` to the processes
//! of the same user: the test reads the file where the system lets it, and the record of
//! the constructor stands in for it where it does not.

#![cfg(target_os = "linux")]
// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The longest the agent gets to start again and log it.
const DEADLINE: Duration = Duration::from_secs(60);

/// The longest a refused agent gets to exit: it reads nothing first, and the test must end
/// with its own message before nextest's 60 s limit.
const REFUSAL_DEADLINE: Duration = Duration::from_secs(20);

/// The constructor of the library preloaded into the agent: one line per load.
const PRELOADED_LIBRARY_SOURCE: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor)) static void chaveiro_test_preload_loaded(void) {
    const char *record = getenv("CHAVEIRO_TEST_PRELOAD_RECORD");
    if (record == NULL) return;
    FILE *file = fopen(record, "a");
    if (file == NULL) return;
    fprintf(file, "loaded in %d\n", (int)getpid());
    fclose(file);
}
"#;

/// A directory for one run, removed on drop, with the agent killed first.
struct Sandbox {
    directory: PathBuf,
    agent: Option<Child>,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-agent-loader-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("home")).unwrap();
        Self { directory, agent: None }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    /// Builds the preloaded library with `cc` and returns its path.
    fn build_preloaded_library(&self) -> PathBuf {
        let source = self.path("preload.c");
        fs::write(&source, PRELOADED_LIBRARY_SOURCE).unwrap();
        let library = self.path("libchaveiro_test_preload.so");
        let output = Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(&source)
            .output()
            .unwrap_or_else(|error| {
                panic!("(cc): expected the C compiler Rust links with | received: {error}")
            });
        assert!(
            output.status.success(),
            "(cc {}): expected a shared library | received: {}\n{}",
            source.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        library
    }

    /// Starts the agent as a daemon in this sandbox, with `variables` set.
    fn start_agent(&mut self, variables: &[(&str, &Path)]) -> u32 {
        // Nothing reads a serving agent's standard error, whose pipe would fill up.
        let agent = self.agent_command(variables).stderr(Stdio::null()).spawn().unwrap();
        let pid = agent.id();
        self.agent = Some(agent);
        pid
    }

    /// The agent's command line in this sandbox, with `variables` set and standard error
    /// piped.
    fn agent_command(&self, variables: &[(&str, &Path)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_chaveiro-agent"));
        command
            .env("CHAVEIRO_CONFIG_DIR", self.path("config"))
            .env("CHAVEIRO_STATE_DIR", self.path("state"))
            .env("CHAVEIRO_CACHE_DIR", self.path("cache"))
            .env("CHAVEIRO_RUNTIME_DIR", self.path("run"))
            .env("HOME", self.path("home"))
            // No dialog or window can open from this agent.
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            // Cargo sets LD_LIBRARY_PATH for the programs it runs: the agent gets only the
            // loader variables the test names.
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("LD_PRELOAD")
            .env_remove("LD_AUDIT")
            .env_remove("LD_ORIGIN_PATH")
            .env_remove("GCONV_PATH")
            .env_remove("GLIBC_TUNABLES")
            .env_remove("CHAVEIRO_REMOVED_LOADER_VARIABLES")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for (name, value) in variables {
            command.env(name, value);
        }
        command
    }

    /// Starts the agent with `variables` set and waits for it to exit, killing it after
    /// [`REFUSAL_DEADLINE`]: its exit status, or what kept it from one, and its standard error.
    fn run_agent_until_it_exits(&self, variables: &[(&str, &Path)]) -> (String, String) {
        use std::io::Read as _;

        let mut agent = self.agent_command(variables).spawn().unwrap();
        let mut stderr = agent.stderr.take().unwrap();
        let reader = thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        let started = Instant::now();
        let status = loop {
            if let Some(status) = agent.try_wait().unwrap() {
                break status.to_string();
            }
            if started.elapsed() > REFUSAL_DEADLINE {
                let _ = agent.kill();
                let _ = agent.wait();
                break format!("still running after {REFUSAL_DEADLINE:?}");
            }
            thread::sleep(Duration::from_millis(50));
        };
        (status, reader.join().unwrap())
    }

    /// The agent's log once it holds `line`, or a panic at the deadline.
    fn log_once_it_says(&mut self, line: &str) -> String {
        let log = self.path("state").join("agent.log");
        let started = Instant::now();
        loop {
            let text = fs::read_to_string(&log).unwrap_or_default();
            if text.contains(line) {
                return text;
            }
            if let Some(status) = self.agent.as_mut().and_then(|agent| agent.try_wait().unwrap()) {
                panic!(
                    "(agent): expected it to keep running | received: it exited {status}\n{text}"
                );
            }
            assert!(
                started.elapsed() < DEADLINE,
                "(agent log {}): expected a line with {line:?} within {DEADLINE:?} | received:\n{text}",
                log.display()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Some(mut agent) = self.agent.take() {
            let _ = agent.kill();
            let _ = agent.wait();
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn an_agent_started_with_ld_preload_serves_without_the_library_and_logs_the_variable() {
    let mut sandbox = Sandbox::new("preload");
    let library = sandbox.build_preloaded_library();
    let record = sandbox.path("loads.txt");

    let pid =
        sandbox.start_agent(&[("LD_PRELOAD", &library), ("CHAVEIRO_TEST_PRELOAD_RECORD", &record)]);

    // The log opens in the second start, so the line is there once that start is running.
    let log = sandbox.log_once_it_says("started again without LD_PRELOAD in the environment");
    // Hardening comes after the line: once it is logged, every library the serving process
    // loads at its start is in.
    let log =
        if log.contains("hardening: ") { log } else { sandbox.log_once_it_says("hardening: ") };
    assert!(
        log.contains("no_new_privileges"),
        "(agent log): expected no_new_privileges among the measures in effect | received:\n{log}"
    );

    let loads = fs::read_to_string(&record).unwrap_or_default();
    assert_eq!(
        loads,
        format!("loaded in {pid}\n"),
        "(loads of the preloaded library): expected one, in the first start of process {pid}, \
         and none in the start that serves"
    );
    // A hardened agent closes its maps to processes of the same user; where the system
    // lets this one read them, the library must not be among them.
    if let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) {
        assert!(
            !maps.contains("libchaveiro_test_preload.so"),
            "(/proc/{pid}/maps): expected no libchaveiro_test_preload.so | received:\n{maps}"
        );
    }
    let environment = fs::read(format!("/proc/{pid}/environ"));
    if let Ok(environment) = environment {
        let environment = String::from_utf8_lossy(&environment);
        assert!(
            !environment.split('\0').any(|variable| variable.starts_with("LD_PRELOAD=")),
            "(/proc/{pid}/environ): expected no LD_PRELOAD | received: {environment}"
        );
    }
}

#[test]
fn an_agent_started_with_ld_preload_and_a_forged_marker_refuses_to_start() {
    let sandbox = Sandbox::new("forged-marker");
    let library = sandbox.build_preloaded_library();

    // The marker a second start has, set by hand: before, the agent took it for one, logged
    // a warning and served with the library loaded.
    let (status, stderr) = sandbox.run_agent_until_it_exits(&[
        ("LD_PRELOAD", &library),
        ("CHAVEIRO_REMOVED_LOADER_VARIABLES", Path::new("x")),
    ]);

    assert_eq!(
        status, "exit status: 1",
        "(agent with LD_PRELOAD and a forged marker): expected it to exit 1 | received: \
         {status}\n{stderr}"
    );
    assert!(
        stderr.contains("(CHAVEIRO_REMOVED_LOADER_VARIABLES with LD_PRELOAD): expected"),
        "(agent standard error): expected the refusal naming LD_PRELOAD | received:\n{stderr}"
    );
    let log = sandbox.path("state").join("agent.log");
    assert!(
        !log.exists(),
        "({}): expected no log, as the refused agent reads nothing | received: {}",
        log.display(),
        fs::read_to_string(&log).unwrap_or_default()
    );
}

#[test]
fn an_agent_started_without_a_loader_variable_starts_once_and_says_nothing_of_it() {
    let mut sandbox = Sandbox::new("clean");

    sandbox.start_agent(&[]);

    let log = sandbox.log_once_it_says("hardening: ");
    assert!(
        !log.contains("started again without"),
        "(agent log without a loader variable): expected no second start | received:\n{log}"
    );
}
