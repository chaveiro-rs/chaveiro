// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent starting itself again, out of reach of whoever launched it (Windows).
//!
//! `CreateProcess` hands the launcher a process handle with full access, whatever the
//! child's access list says. Explorer, a shell or `chaveiro autostart enable` holds it for
//! a moment or for good, and any other program of the user can duplicate it out of the
//! launcher, then read the agent's memory through it. So the agent, started by anyone,
//! starts its own program again with [`restart_detached`] and leaves the work to that
//! second process:
//!
//! - The second process and its first thread are born with the restricted access list
//!   [`crate::memory::harden_process`] gives the agent: query, wait and end for the user.
//! - The first process restricts its own process and threads the same way before it starts
//!   the second, so only the launcher's handle reaches it. It turns the full-access
//!   handle `CreateProcess` returned into one that can only query and wait, as soon as
//!   the call returns: that is the window in which the full handle exists.
//! - The two talk over a named pipe with a random name, which the second process gets on
//!   its command line ([`STARTED_SIGNAL_OPTION`]). Only the user can open it, and the first
//!   process talks only to a client whose process id is the second process's. It tells the
//!   second whether restricting its own access list worked; the second reports the restart
//!   as applied only once it has heard that it did.
//! - The second process has the launcher's standard streams, so a startup error reaches
//!   them. Once it serves it points all three at the null device: a launcher that reads
//!   the output would otherwise wait until the agent stops.
//! - The first process waits until the second says it serves and exits with status 0, or
//!   until it ends, and exits with its status. The launcher sees the status it saw
//!   before, and only one agent is left running.
//! - The second process has no console (`DETACHED_PROCESS`): a console host would hold a
//!   full handle to it too. So Ctrl+C in the terminal that started it does not reach it.
//!   A debug build started from a terminal does not restart, to keep Ctrl+C for
//!   development, and reports the measure as not applied.
//!
//! On other systems nothing is restarted: the agent carries on as it was started.

use std::fmt;
use std::io;

use crate::memory::MeasureOutcome;

#[cfg(windows)]
mod windows;

/// The option the first process gives the second, followed by the name of the pipe to
/// say it serves through. Not for users: an agent started with it does not restart.
pub const STARTED_SIGNAL_OPTION: &str = "--started-signal";

/// What [`restart_detached`] decided.
#[derive(Debug)]
pub enum Restart {
    /// This process is the agent: go on, and [`StartedSignal::send`] once it serves.
    CarryOn {
        /// Tells the first process, if there is one, that this one serves.
        started: StartedSignal,
        /// Whether the agent runs out of its launcher's reach: applied in a second process
        /// that heard from its first one that the first restricted itself, unsupported on
        /// other systems, failed otherwise (the restart could not be made, the signal was
        /// not received, or it was skipped in a debug build run from a terminal).
        outcome: MeasureOutcome,
    },
    /// This process started the agent, which serves or ended: exit with `code`.
    Exit {
        /// The status to exit with: 0 once the agent serves, its own status if it ended
        /// before.
        code: i32,
    },
}

/// Starts this program again out of its launcher's reach, unless this process is the one
/// started that way, which its command line said with [`STARTED_SIGNAL_OPTION`]
/// (`started_signal` is the value that followed). See the module documentation.
///
/// The second process gets this one's arguments, standard streams and environment, with
/// the option added. Call it first thing, before a file is opened or a lock taken: the
/// second process takes them.
#[must_use]
pub fn restart_detached(started_signal: Option<&str>) -> Restart {
    if let Some(value) = started_signal {
        let (started, outcome) = connect_started_signal(value);
        return Restart::CarryOn { started, outcome };
    }
    if stays_in_terminal(cfg!(debug_assertions), stdin_is_terminal()) {
        return Restart::CarryOn {
            started: StartedSignal::none(),
            outcome: MeasureOutcome::Failed(kept_in_terminal()),
        };
    }
    restart_detached_with(std::env::args_os().skip(1).collect())
}

/// Whether to skip the restart so Ctrl+C keeps working: only a debug build, and only with
/// a terminal on standard input, where a developer runs it. The restarted process would
/// have no console, so Ctrl+C would end the first process and leave the agent running.
const fn stays_in_terminal(debug_build: bool, stdin_is_terminal: bool) -> bool {
    debug_build && stdin_is_terminal
}

/// Why the restart was skipped, as the measure's failure.
fn kept_in_terminal() -> io::Error {
    io::Error::other(
        "skipped: a debug build started from a terminal stays in it, so Ctrl+C ends it",
    )
}

#[cfg(windows)]
fn stdin_is_terminal() -> bool {
    use std::io::IsTerminal as _;
    io::stdin().is_terminal()
}

// Nothing restarts elsewhere, so there is nothing to keep.
#[cfg(not(windows))]
const fn stdin_is_terminal() -> bool {
    false
}

#[cfg(windows)]
fn restart_detached_with(arguments: Vec<std::ffi::OsString>) -> Restart {
    windows::restart_detached(arguments)
}

#[cfg(not(windows))]
fn restart_detached_with(_arguments: Vec<std::ffi::OsString>) -> Restart {
    Restart::CarryOn { started: StartedSignal::none(), outcome: MeasureOutcome::Unsupported }
}

#[cfg(windows)]
fn connect_started_signal(value: &str) -> (StartedSignal, MeasureOutcome) {
    match SignalName::parse(value).and_then(|name| windows::connect(&name)) {
        Ok((pipe, outcome)) => (StartedSignal { pipe: Some(pipe) }, outcome),
        Err(error) => (StartedSignal::none(), MeasureOutcome::Failed(error)),
    }
}

// Other systems never restart, so a value given there comes from no first process: the
// measure is unsupported, and only a malformed value is worth a failure.
#[cfg(not(windows))]
fn connect_started_signal(value: &str) -> (StartedSignal, MeasureOutcome) {
    let outcome = SignalName::parse(value)
        .map_or_else(MeasureOutcome::Failed, |_| MeasureOutcome::Unsupported);
    (StartedSignal::none(), outcome)
}

/// The name of the pipe the two processes of a restart talk over: [`SignalName::PREFIX`]
/// and 32 lowercase hexadecimal digits from the system's random generator. The second
/// process builds the pipe's path from a name it checked, so a value on its command line
/// cannot point it at another machine's pipe or at another path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignalName(String);

impl SignalName {
    const PREFIX: &str = "chaveiro-restart-";
    const DIGITS: usize = 32;

    #[cfg(windows)]
    fn random() -> io::Result<Self> {
        let mut bytes = [0_u8; Self::DIGITS / 2];
        getrandom::fill(&mut bytes).map_err(|error| {
            io::Error::other(format!(
                "(random pipe name): expected random bytes | received: {error}"
            ))
        })?;
        let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self(format!("{}{digits}", Self::PREFIX)))
    }

    fn parse(value: &str) -> io::Result<Self> {
        let well_formed = value.strip_prefix(Self::PREFIX).is_some_and(|digits| {
            digits.len() == Self::DIGITS
                && digits.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        });
        if well_formed {
            Ok(Self(value.to_owned()))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "({STARTED_SIGNAL_OPTION}): expected {}<{} lowercase hex digits> | received: \
                     {value:?}",
                    Self::PREFIX,
                    Self::DIGITS
                ),
            ))
        }
    }

    #[cfg(windows)]
    fn pipe_path(&self) -> String {
        format!(r"\\.\pipe\{}", self.0)
    }
}

impl fmt::Display for SignalName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The pipe the second process says it serves through. Dropping it unsent closes the
/// pipe, and the first process then waits for the agent's exit status instead.
#[derive(Debug)]
pub struct StartedSignal {
    #[cfg(windows)]
    pipe: Option<std::fs::File>,
}

impl StartedSignal {
    /// Nothing to tell: no process waits.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            #[cfg(windows)]
            pipe: None,
        }
    }

    /// Tells the first process that the agent serves, which then exits with status 0.
    ///
    /// With a first process to tell, the standard streams are first pointed at the null
    /// device, so that whoever reads them sees their end: later writes to them go nowhere.
    ///
    /// # Errors
    ///
    /// When a stream could not be redirected, and whoever reads it keeps waiting. The
    /// first process is told either way.
    pub fn send(self) -> io::Result<()> {
        #[cfg(windows)]
        if let Some(mut pipe) = self.pipe {
            use std::io::Write as _;
            let released = windows::release_standard_streams();
            // Best effort: a first process that is gone has nothing to be told.
            let _ = pipe.write_all(&[windows::SERVES]);
            return released;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A well-formed name that no first process created.
    const UNSERVED_NAME: &str = "chaveiro-restart-0123456789abcdef0123456789abcdef";

    /// The value alone proves nothing: without a first process that answers, the restart is
    /// not reported as applied. Before, any value gave `applied`.
    #[test]
    fn a_started_signal_nobody_answers_is_not_reported_as_applied() {
        let Restart::CarryOn { started, outcome } = restart_detached(Some(UNSERVED_NAME)) else {
            panic!("(restart with a started signal): expected to carry on | received: an exit");
        };
        #[cfg(windows)]
        assert!(
            matches!(&outcome, MeasureOutcome::Failed(error)
                if error.kind() == io::ErrorKind::NotFound),
            "(restart with an unserved started signal): expected failed, no such pipe | \
             received: {outcome}"
        );
        #[cfg(not(windows))]
        assert!(
            matches!(outcome, MeasureOutcome::Unsupported),
            "(restart with a started signal off Windows): expected unsupported | received: \
             {outcome}"
        );
        // Nothing was opened, so there is nothing to send through, and no stream to let go.
        started.send().unwrap();
    }

    #[test]
    fn a_malformed_started_signal_is_refused_before_anything_is_opened() {
        for value in [
            "",
            "0",
            "1234",
            r"\\server\pipe\chaveiro-restart-0123456789abcdef0123456789abcdef",
            "chaveiro-restart-0123456789abcdef0123456789abcde",
            "chaveiro-restart-0123456789abcdef0123456789abcdef0",
            "chaveiro-restart-0123456789ABCDEF0123456789ABCDEF",
            "chaveiro-restart-0123456789abcdef0123456789abcde\\",
            "other-0123456789abcdef0123456789abcdef",
        ] {
            let error = SignalName::parse(value).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "({value:?})");
            assert_eq!(
                error.to_string(),
                format!(
                    "(--started-signal): expected chaveiro-restart-<32 lowercase hex digits> | \
                     received: {value:?}"
                )
            );
        }
        assert_eq!(SignalName::parse(UNSERVED_NAME).unwrap().to_string(), UNSERVED_NAME);
    }

    #[cfg(windows)]
    #[test]
    fn random_names_are_well_formed_and_differ() {
        let first = SignalName::random().unwrap();
        let second = SignalName::random().unwrap();
        assert_eq!(SignalName::parse(&first.to_string()).unwrap(), first);
        assert_ne!(first, second, "(two random names): expected different names");
        assert_eq!(first.pipe_path(), format!(r"\\.\pipe\{first}"));
    }

    #[test]
    fn only_a_debug_build_with_a_terminal_on_stdin_skips_the_restart() {
        assert!(stays_in_terminal(true, true));
        assert!(!stays_in_terminal(true, false), "(debug build, stdin not a terminal)");
        assert!(!stays_in_terminal(false, true), "(release build, stdin a terminal)");
        assert!(!stays_in_terminal(false, false));
        assert_eq!(
            kept_in_terminal().to_string(),
            "skipped: a debug build started from a terminal stays in it, so Ctrl+C ends it"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn other_systems_carry_on_without_a_restart() {
        let Restart::CarryOn { outcome, .. } = restart_detached(None) else {
            panic!("(restart): expected to carry on | received: an exit");
        };
        assert!(
            matches!(outcome, MeasureOutcome::Unsupported),
            "(restart): expected unsupported | received: {outcome}"
        );
    }
}
