// SPDX-License-Identifier: GPL-3.0-or-later

//! Asking the agent of a downloaded release whether it loads the configuration, before
//! `chaveiro update apply` stops the agent that runs.
//!
//! The program comes from an archive whose signature and hash were verified, and has not
//! been installed yet. It is run as `chaveiro-agent --check`, which serves nothing and does
//! not touch the running agent, without the variables a loader would take code from, and is
//! ended when it takes too long.

use std::ffi::OsString;
use std::io::{PipeReader, Read, pipe};
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use chaveiro_core::config::EXIT_CONFIGURATION_REFUSED;
use chaveiro_core::display_text::lines_without_disguises;
use chaveiro_platform::process::ChildRequest;
use chaveiro_update::apply::ConfigurationCheck;

use crate::autostart::wait_until;

/// How long the new agent has to check the configuration. It takes well under a second; the
/// first run of a new program can wait for the system to scan it.
const CHECK_WAIT: Duration = Duration::from_secs(15);
const CHECK_INTERVAL: Duration = Duration::from_millis(20);

/// How long an agent that was ended has to be gone. One held up in the system stays behind:
/// waiting for it without an end would hold the update, and with it the update lock.
const END_WAIT: Duration = Duration::from_secs(3);

/// How long the output of an agent that ended has to arrive.
const OUTPUT_WAIT: Duration = Duration::from_secs(1);

/// The most that is kept of each output stream.
const LARGEST_OUTPUT: u64 = 64 * 1024;

/// How a run of a program ended.
#[derive(Debug)]
struct Ended {
    /// The exit status, `None` when a signal ended it.
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Asks `agent_program` whether it loads `config_file`, or its default file for `None`.
pub(crate) fn check_configuration(
    agent_program: &Path,
    config_file: Option<&Path>,
) -> ConfigurationCheck {
    match run(agent_program, check_arguments(config_file), CHECK_WAIT) {
        Ok(ended) => verdict(agent_program, &ended),
        Err(reason) => ConfigurationCheck::NotChecked(reason),
    }
}

fn check_arguments(config_file: Option<&Path>) -> Vec<OsString> {
    let mut arguments = vec![OsString::from("--check")];
    if let Some(file) = config_file {
        arguments.extend(["--config".into(), file.as_os_str().to_owned()]);
    }
    arguments
}

/// What the exit status of `--check` says. 1 is a key file or a database with a problem,
/// which an agent starts with; a program that could not start at all can end with it too,
/// and is told apart by printing no report.
fn verdict(agent_program: &Path, ended: &Ended) -> ConfigurationCheck {
    let report = ended.stdout.trim();
    match ended.code {
        Some(code) if code == i32::from(EXIT_CONFIGURATION_REFUSED) => {
            ConfigurationCheck::Refused(lines_without_disguises(report))
        }
        Some(0) => ConfigurationCheck::Loads,
        Some(1) if !report.is_empty() => ConfigurationCheck::Loads,
        code => {
            let status = code.map_or_else(|| "a signal".to_owned(), |code| code.to_string());
            let said = ended.stderr.lines().next().unwrap_or("nothing on standard error");
            ConfigurationCheck::NotChecked(format!(
                "({} --check): expected exit status 0, 1 or {EXIT_CONFIGURATION_REFUSED} and a \
                 report | received: {status}, {}",
                agent_program.display(),
                lines_without_disguises(said)
            ))
        }
    }
}

/// Runs `program` to its end, and ends it after `limit`.
fn run(program: &Path, arguments: Vec<OsString>, limit: Duration) -> Result<Ended, String> {
    let failed = |expected: &str, received: &dyn std::fmt::Display| {
        format!("({} --check): expected {expected} | received: {received}", program.display())
    };
    let (stdout, child_stdout) = pipe().map_err(|error| failed("a pipe for its output", &error))?;
    let (stderr, child_stderr) = pipe().map_err(|error| failed("a pipe for its output", &error))?;
    let mut child = ChildRequest::new(program)
        .args(arguments)
        .bundled_helper_environment()
        .stdout(child_stdout)
        .stderr(child_stderr)
        .spawn()
        .map_err(|error| failed("it to start", &error))?;
    let (stdout, stderr) = (collect(stdout), collect(stderr));
    let mut ended = None;
    wait_until(limit, CHECK_INTERVAL, |_| {
        ended = child.try_wait().transpose();
        ended.is_some()
    });
    let Some(ended) = ended else {
        let _ = child.kill();
        wait_until(END_WAIT, CHECK_INTERVAL, |_| !matches!(child.try_wait(), Ok(None)));
        return Err(failed(
            &format!("an answer within {} ms", limit.as_millis()),
            &"none, and it was ended",
        ));
    };
    let status = ended.map_err(|error| failed("its exit status", &error))?;
    let text = |output: Receiver<Vec<u8>>| {
        String::from_utf8_lossy(&output.recv_timeout(OUTPUT_WAIT).unwrap_or_default()).into_owned()
    };
    Ok(Ended { code: status.code(), stdout: text(stdout), stderr: text(stderr) })
}

/// Reads `stream` to its end away from this thread, so that a child that prints a lot is not
/// held up by a full pipe, and keeps the start of it.
fn collect(mut stream: PipeReader) -> Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut kept = Vec::new();
        let _ = stream.by_ref().take(LARGEST_OUTPUT).read_to_end(&mut kept);
        let _ = std::io::copy(&mut stream, &mut std::io::sink());
        let _ = sender.send(kept);
    });
    receiver
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = "/unpacked/chaveiro-agent";

    fn verdict_of(code: Option<i32>, stdout: &str, stderr: &str) -> ConfigurationCheck {
        let ended = Ended { code, stdout: stdout.to_owned(), stderr: stderr.to_owned() };
        verdict(Path::new(AGENT), &ended)
    }

    #[test]
    fn a_problem_of_a_key_is_no_reason_to_refuse_and_the_arguments_name_the_file() {
        assert_eq!(
            verdict_of(Some(0), "The configuration is valid", ""),
            ConfigurationCheck::Loads
        );
        assert_eq!(
            verdict_of(Some(1), "1 key did not load:\n  work  no such file\n", ""),
            ConfigurationCheck::Loads
        );
        assert_eq!(check_arguments(None), ["--check"]);
        assert_eq!(
            check_arguments(Some(Path::new("-odd.toml"))),
            ["--check", "--config", "-odd.toml"]
        );
    }

    #[test]
    fn a_refused_configuration_gives_its_problems_without_control_characters() {
        assert_eq!(
            verdict_of(
                Some(4),
                "the configuration has problems:\nunknown field `\u{1b}[2Jbogus`\n",
                ""
            ),
            ConfigurationCheck::Refused(
                "the configuration has problems:\nunknown field `[2Jbogus`".to_owned()
            )
        );
    }

    #[test]
    fn a_program_that_gave_no_report_is_not_taken_for_an_answer() {
        for (code, stderr, received) in [
            (Some(1), "version `GLIBC_2.99' not found\nmore", "1, version `GLIBC_2.99' not found"),
            (Some(127), "", "127, nothing on standard error"),
            (None, "", "a signal, nothing on standard error"),
        ] {
            assert_eq!(
                verdict_of(code, "", stderr),
                ConfigurationCheck::NotChecked(format!(
                    "({AGENT} --check): expected exit status 0, 1 or 4 and a report | received: \
                     {received}"
                ))
            );
        }
    }

    #[test]
    fn a_program_that_is_not_there_is_not_an_answer() {
        let checked = check_configuration(Path::new("/no/such/chaveiro-agent"), None);
        assert!(
            matches!(&checked, ConfigurationCheck::NotChecked(reason)
                if reason.contains("expected it to start | received: ")),
            "received: {checked:?}"
        );
    }

    /// Runs `script` in the system's shell, as the agent would be run.
    #[cfg(unix)]
    fn run_script(script: &str, limit: Duration) -> Result<Ended, String> {
        run(Path::new("/bin/sh"), vec!["-c".into(), script.into()], limit)
    }

    #[cfg(unix)]
    #[test]
    fn the_status_and_the_start_of_a_long_output_are_read() {
        let ended = run_script(
            "echo report; head -c 300000 /dev/zero; echo trouble >&2; exit 4",
            Duration::from_secs(20),
        )
        .unwrap();
        assert_eq!((ended.code, ended.stderr.as_str()), (Some(4), "trouble\n"));
        assert!(
            ended.stdout.starts_with("report\n") && ended.stdout.len() as u64 == LARGEST_OUTPUT,
            "(stdout): expected its first {LARGEST_OUTPUT} bytes | received: {}",
            ended.stdout.len()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_hangs_is_ended_at_the_limit() {
        let started = std::time::Instant::now();
        let error = run_script("exec sleep 60", Duration::from_millis(200)).unwrap_err();
        assert_eq!(
            error,
            "(/bin/sh --check): expected an answer within 200 ms | received: none, and it was ended"
        );
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "(run): expected it back at the limit | received: after {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_program_gets_only_the_variables_a_bundled_program_keeps() {
        let env = if Path::new("/usr/bin/env").exists() { "/usr/bin/env" } else { "/bin/env" };
        let ended = run(Path::new(env), Vec::new(), Duration::from_secs(20)).unwrap();
        // Cargo sets its own for every test.
        assert!(std::env::vars_os().any(|(name, _)| name.to_string_lossy().starts_with("CARGO")));
        assert!(
            !ended.stdout.lines().any(|line| line.starts_with("CARGO")),
            "(environment): expected none of Cargo's | received: {}",
            ended.stdout
        );
    }
}
