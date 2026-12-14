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
//! - It waits until the second process says it serves, through an inherited pipe, and
//!   exits with status 0; or until it ends, and exits with its status. The launcher sees
//!   the status it saw before, and only one agent is left running.
//! - The second process has no console (`DETACHED_PROCESS`): a console host would hold a
//!   full handle to it too.
//!
//! On other systems nothing is restarted: the agent carries on as it was started.

use std::ffi::OsString;

use crate::memory::MeasureOutcome;

#[cfg(windows)]
mod windows;

/// The option the first process gives the second, followed by the value that names the
/// pipe to say it serves through. Not for users: an agent started with it does not
/// restart.
pub const STARTED_SIGNAL_OPTION: &str = "--started-signal";

/// What [`restart_detached`] decided.
#[derive(Debug)]
pub enum Restart {
    /// This process is the agent: go on, and [`StartedSignal::send`] once it serves.
    CarryOn {
        /// Tells the first process, if there is one, that this one serves.
        started: StartedSignal,
        /// Whether the agent runs out of its launcher's reach: applied in the second
        /// process, unsupported on other systems, failed when the restart could not be
        /// made and this process carries on as the agent.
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
pub fn restart_detached(started_signal: Option<u64>) -> Restart {
    if let Some(value) = started_signal {
        return Restart::CarryOn {
            started: StartedSignal::from_value(value),
            outcome: MeasureOutcome::Applied,
        };
    }
    restart_detached_with(std::env::args_os().skip(1).collect())
}

#[cfg(windows)]
fn restart_detached_with(arguments: Vec<OsString>) -> Restart {
    windows::restart_detached(arguments)
}

#[cfg(not(windows))]
fn restart_detached_with(_arguments: Vec<OsString>) -> Restart {
    Restart::CarryOn { started: StartedSignal::none(), outcome: MeasureOutcome::Unsupported }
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

    #[cfg(windows)]
    fn from_value(value: u64) -> Self {
        Self { pipe: windows::inherited_pipe(value) }
    }

    #[cfg(not(windows))]
    const fn from_value(_value: u64) -> Self {
        Self::none()
    }

    /// Tells the first process that the agent serves, which then exits with status 0.
    pub fn send(self) {
        #[cfg(windows)]
        if let Some(mut pipe) = self.pipe {
            use std::io::Write as _;
            // Best effort: a first process that is gone has nothing to be told.
            let _ = pipe.write_all(&[1]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agent_started_with_the_option_carries_on_as_restarted() {
        let Restart::CarryOn { started, outcome } = restart_detached(Some(0)) else {
            panic!("(restart with a started signal): expected to carry on | received: an exit");
        };
        assert!(
            outcome.is_applied(),
            "(restart with a started signal): expected applied | received: {outcome}"
        );
        // A value that names no pipe of this process gives nothing to send through.
        started.send();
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
