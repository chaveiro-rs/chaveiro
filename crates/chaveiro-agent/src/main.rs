// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-agent` executable.

// A release build on Windows has no console: it starts at logon and must not open a
// window. A debug build keeps one, so its log is visible while developing.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::ExitCode;

use chaveiro_agent::arguments::{self, Invocation};
use chaveiro_agent::daemon::{self, Daemon, Options, Replacements, StartError, StopReason};
use chaveiro_agent::update_check::UpdateCheckPlan;
use chaveiro_agent::{autostart_notice, check, diagnostics, hardening};
use chaveiro_core::config::EXIT_CONFIGURATION_REFUSED;
use chaveiro_platform::console;
use chaveiro_platform::environment::{self, LoaderStart};
use chaveiro_platform::memory::{HardeningScope, harden_process};
use chaveiro_platform::mitigation;
use chaveiro_platform::paths::Paths;
use chaveiro_platform::restart::{self, Restart};
use chaveiro_platform::system_log::{self, SystemLog};
use chaveiro_platform::termination;

/// Exit status for a command line that was not understood.
const EXIT_USAGE: u8 = 2;
/// Exit status when another daemon is already serving this user.
const EXIT_ALREADY_RUNNING: u8 = 3;

/// The system log the audit entries are copied to. Not having one is normal (a Linux without
/// a journal, macOS) and is said once; a system log that refuses the agent is a warning.
fn open_system_log() -> Option<Box<dyn SystemLog>> {
    match system_log::open("chaveiro-audit") {
        Ok(Some(log)) => {
            diagnostics::info(format_args!("audit entries are copied to the system log"));
            Some(log)
        }
        Ok(None) => {
            diagnostics::info(format_args!(
                "no system log to copy audit entries to: the audit file cannot be checked \
                 against a copy out of the user's reach"
            ));
            None
        }
        Err(error) => {
            diagnostics::warning(format_args!(
                "audit entries are not copied to the system log: {error}"
            ));
            None
        }
    }
}

/// Logs what [`environment::start_without_loader_variables`] found, once the log is open.
fn log_loader_start(start: LoaderStart) {
    match start {
        // `main` ends the process on a refusal before the log is open.
        LoaderStart::Clean | LoaderStart::Refused(_) => {}
        LoaderStart::StartedAgainWithout(removed) => diagnostics::info(format_args!(
            "started again without {} in the environment: the loader loads code into the \
             agent from them",
            removed.join(", ")
        )),
        LoaderStart::NotStartedAgain { variables, error } => diagnostics::warning(format_args!(
            "({}): expected the agent to start again without them | received: {error}; \
             the agent runs with them",
            variables.join(", ")
        )),
    }
}

/// Prints what `--check` found on standard output and ends with its verdict.
fn check(config_file: Option<PathBuf>) -> ExitCode {
    let explicit = config_file.is_some();
    let report = match (Paths::from_process_environment(), std::env::home_dir()) {
        (Ok(paths), Some(home)) => {
            let config_file = config_file.unwrap_or_else(|| paths.config_file());
            let (mut report, checked) =
                check::check_configuration(&config_file, &home, &paths.state_dir, explicit);
            // Of a file the agent refuses, only why: nothing was read that the rest could be
            // about, and `chaveiro update apply` shows this text as the reason.
            if report.verdict != check::Verdict::Refused {
                // After the verdict's text, and not part of it: see `install_report`.
                report.text.push_str(&check::install_report(&checked, &home));
                report.text.push_str(&check::sealing_report());
                // Notes, never a failure: see `machine_report`.
                let stored_dirs = [paths.state_dir.as_path(), paths.cache_dir.as_path()];
                report.text.push_str(&check::machine_report(&checked, &stored_dirs));
            }
            report
        }
        (Err(error), _) => {
            check::Report { text: format!("{error}\n"), verdict: check::Verdict::Problems }
        }
        (_, None) => check::Report {
            text: "(home directory): expected one for this user | received: none\n".to_owned(),
            verdict: check::Verdict::Problems,
        },
    };
    print!("{}", report.text);
    match report.verdict {
        check::Verdict::Passed => ExitCode::SUCCESS,
        check::Verdict::Problems => ExitCode::FAILURE,
        check::Verdict::Refused => ExitCode::from(EXIT_CONFIGURATION_REFUSED),
    }
}

/// [`environment::start_without_loader_variables`], which `main` calls first.
#[allow(unsafe_code, reason = "the loader start changes the environment; see SAFETY")]
fn start_without_loader_variables_from_main() -> LoaderStart {
    // SAFETY: only `main` calls this, before anything that starts a thread (the library
    // search restriction before it starts none), so this is the only thread.
    unsafe { environment::start_without_loader_variables() }
}

fn main() -> ExitCode {
    // First thing: a library loaded from here on comes from System32, never from the
    // working directory or PATH. The status reports how it went.
    let library_search = mitigation::restrict_library_search();
    // Then, on Linux, a loader variable in the environment starts the agent
    // again without it, so the library it names is not in the process that holds the keys.
    // Nothing is read or held yet, and this does not return when it starts again.
    let loader_start = start_without_loader_variables_from_main();
    // Loader variables beside the marker of a second start: no second start has them, so
    // nothing is read, not even the arguments, in a process with their library in it.
    if let Some(refusal) = loader_start.refusal() {
        diagnostics::error(format_args!("{refusal}"));
        return ExitCode::FAILURE;
    }
    // Before anything that can panic: the default hook would print the message, and with it
    // whatever value the program was holding.
    chaveiro_platform::panic_report::install();
    // Only a command that has something to print takes the console of whoever typed it:
    // a daemon holding one would end when that terminal closed. In a debug build, and on
    // other systems, the process has its streams already and this does nothing.
    let (config_file, started_signal) = match arguments::parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Run { config_file, started_signal }) => {
            (config_file.map(daemon::whole_config_path), started_signal)
        }
        Ok(Invocation::Check { config_file }) => {
            // The check reads the key files the configuration names, so what it holds
            // gets what the prompter and the window get: no dumps, no reach for the
            // user's other programs. Best effort, as there; `Leaf` because it starts no
            // programs and makes no pipes. Nothing observable changes, so no test can
            // tell whether this ran.
            let _hardening = harden_process(HardeningScope::Leaf);
            console::attach_parent_console();
            return check(config_file);
        }
        Ok(Invocation::Help) => {
            console::attach_parent_console();
            print!("{}", arguments::USAGE);
            return ExitCode::SUCCESS;
        }
        Ok(Invocation::Version) => {
            console::attach_parent_console();
            println!("chaveiro-agent {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            console::attach_parent_console();
            eprintln!("{message}\n\n{}", arguments::USAGE);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // On Windows the process the launcher started only starts the agent again, out of the
    // launcher's reach, and exits with the status the agent gives it. Before anything else:
    // the log, the lock and the endpoints are the second process's. A debug build started
    // from a terminal stays in it, so Ctrl+C still ends it.
    let (started, restarted) = match restart::restart_detached(started_signal.as_deref()) {
        Restart::Exit { code } => std::process::exit(code),
        Restart::CarryOn { started, outcome } => (started, outcome),
    };
    // Without the restart this process was not born with the policies: set what can still
    // be set. The hardening report reads each back like the others.
    let set_late = if restarted.is_applied() {
        Vec::new()
    } else {
        mitigation::apply_missing(mitigation::Policies::ALL)
    };

    let paths = match Paths::from_process_environment() {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    diagnostics::set_level_from(std::env::var(diagnostics::LOG_LEVEL_VARIABLE).ok().as_deref());
    if let Err(error) = diagnostics::log_to_file(&paths.state_dir.join("agent.log")) {
        diagnostics::warning(format_args!("no log file: {error}"));
    }
    log_loader_start(loader_start);
    // Before any key is read: the measures protect only what comes after them.
    for (name, outcome) in &set_late {
        diagnostics::info(format_args!(
            "hardening: {name} set at run time, without the restart: {outcome}"
        ));
    }
    hardening::harden_process(restarted, library_search);
    let Some(home) = std::env::home_dir() else {
        diagnostics::error(format_args!(
            "(home directory): expected one for this user | received: none"
        ));
        return ExitCode::FAILURE;
    };

    if let Some(file) = &config_file
        && let Err(error) = daemon::require_config_file(file)
    {
        diagnostics::error(format_args!("{error}"));
        return ExitCode::FAILURE;
    }
    let options =
        Options { config_file: config_file.unwrap_or_else(|| paths.config_file()), paths, home };
    let replacements = Replacements {
        system_log: open_system_log(),
        update_check: Some(UpdateCheckPlan::system()),
        ..Replacements::default()
    };
    match Daemon::start_replacing(&options, replacements) {
        Ok(daemon) => {
            // SIGTERM, Ctrl+C or a closing console end the daemon the way `chaveiro stop`
            // does: keys wiped, sockets removed.
            let stopper = daemon.stopper();
            let listening = termination::on_termination(move |termination| {
                stopper.stop(StopReason::Terminated(termination));
            });
            if let Err(error) = listening {
                diagnostics::warning(format_args!(
                    "a request to terminate will end the daemon without clean-up: {error}"
                ));
            }
            // The first process, if any, exits now with status 0: the agent serves, and
            // from here agent.log alone has its lines.
            if let Err(error) = started.send() {
                diagnostics::warning(format_args!(
                    "a launcher that reads the agent's output will wait until it stops: {error}"
                ));
            }
            // After the handler is in place, so a SIGTERM while the service manager or
            // the registry answers still ends the daemon cleanly.
            autostart_notice::warn_if_registration_is_stale();
            match daemon.wait() {
                reason @ (StopReason::Requested | StopReason::Terminated(_)) => {
                    diagnostics::info(format_args!("stopping: {reason}"));
                    ExitCode::SUCCESS
                }
                reason @ StopReason::ListenerFailed { .. } => {
                    diagnostics::error(format_args!("stopping: {reason}"));
                    ExitCode::FAILURE
                }
            }
        }
        Err(error @ StartError::AlreadyRunning(_)) => {
            diagnostics::info(format_args!("{error}"));
            ExitCode::from(EXIT_ALREADY_RUNNING)
        }
        Err(error) => {
            diagnostics::error(format_args!("{error}"));
            ExitCode::FAILURE
        }
    }
}
