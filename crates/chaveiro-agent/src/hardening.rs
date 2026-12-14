// SPDX-License-Identifier: GPL-3.0-or-later

//! Start-up hardening of the daemon: its memory out of dumps and swap, and out of the reach
//! of the user's other programs.

use std::sync::OnceLock;

use chaveiro_core::seal::{
    IN_PROCESS_BACKEND, MemorySealer, SealingFallbacks, registered_backend, sealing_fallbacks,
    set_memory_sealer,
};
use chaveiro_platform::memory::{
    HardeningScope, LockedMemory, MeasureOutcome, harden_process as harden_this_process,
};
use chaveiro_platform::mitigation::{self, Policies};
use chaveiro_platform::sealing::detect_memory_sealer;

use crate::diagnostics;

/// Pins the pages under every secret buffer for the life of the process.
static LOCKED_MEMORY: LockedMemory = LockedMemory::new();

/// How the hardening went, kept for `chaveiro status`.
static REPORT: OnceLock<HardeningReport> = OnceLock::new();

/// What seals the secrets, kept for `chaveiro status`.
static SEALING: OnceLock<SealingReport> = OnceLock::new();

/// The name of the restart out of the launcher's reach among the measures: on Windows, no
/// program that started the agent keeps a full-access handle to it.
const RESTART_MEASURE: &str = "launcher_handle_dropped";

/// Hardens this process, registers the sealer of this system, and logs how each went, with
/// the measures taken before: `restarted`, how the restart out of the launcher's reach went
/// ([`chaveiro_platform::restart::restart_detached`]), `library_search`, how
/// [`mitigation::restrict_library_search`] went, and the mitigation policies the restart
/// gave the process, read back from the system.
///
/// Call it once, first thing, before any key is loaded: the measures cannot be undone and
/// only protect what is created after them. A measure that fails is logged and the daemon
/// goes on; running with most of the protection beats not running.
pub fn harden_process(restarted: MeasureOutcome, library_search: MeasureOutcome) {
    let hardening = harden_this_process(HardeningScope::Daemon);
    chaveiro_core::secret::set_memory_guard(&LOCKED_MEMORY);
    let policies = mitigation::read_back(Policies::ALL);
    let report = REPORT.get_or_init(|| {
        let mut startup = vec![
            (RESTART_MEASURE, &restarted),
            (mitigation::LIBRARY_SEARCH_MEASURE, &library_search),
        ];
        startup.extend(policies.iter().map(|(name, outcome)| (*name, outcome)));
        HardeningReport::with_startup(&hardening.measures(), &startup)
    });
    diagnostics::info(format_args!("hardening: {}", report.summary()));
    for failure in &report.failures {
        diagnostics::warning(format_args!("hardening: {failure}"));
    }
    let sealing = SEALING.get_or_init(|| register_memory_sealer(detect_memory_sealer()));
    match &sealing.pinned_only_because {
        None => diagnostics::info(format_args!(
            "memory sealing: unlocked secrets are sealed under {}",
            sealing.backend
        )),
        Some(reason) => diagnostics::warning(format_args!(
            "memory sealing: unlocked secrets are only pinned: {reason}"
        )),
    }
}

/// What seals the secrets of this process.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SealingReport {
    /// The backend's name, [`IN_PROCESS_BACKEND`] without one.
    backend: &'static str,
    /// Why there is no backend: the secrets are then sealed under a key in the agent's own
    /// memory, which leaves them pinned and no more.
    pinned_only_because: Option<String>,
}

/// Registers what the detection found, and says what seals the secrets from now on.
fn register_memory_sealer(detected: Result<&'static dyn MemorySealer, String>) -> SealingReport {
    match detected {
        Ok(sealer) => {
            set_memory_sealer(sealer);
            SealingReport { backend: sealer.backend(), pinned_only_because: None }
        }
        Err(reason) => {
            SealingReport { backend: IN_PROCESS_BACKEND, pinned_only_because: Some(reason) }
        }
    }
}

/// The backend that seals unlocked secrets, for `chaveiro status`: the one registered at
/// startup, else [`IN_PROCESS_BACKEND`].
#[must_use]
pub fn sealing_backend() -> String {
    SEALING
        .get()
        .map(|report| report.backend)
        .or_else(registered_backend)
        .unwrap_or(IN_PROCESS_BACKEND)
        .to_owned()
}

/// What is wrong with the sealing, one line each: no backend, so the secrets are only
/// pinned; sessions that fell back to the agent's memory when the backend failed.
fn sealing_problems(report: &SealingReport, fallbacks: Option<&SealingFallbacks>) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(reason) = &report.pinned_only_because {
        problems.push(format!(
            "(secret memory): expected unlocked secrets sealed under a key outside the agent's \
             memory | received: only pinned, not sealed: {reason}"
        ));
    }
    if let Some(fallbacks) = fallbacks {
        problems.push(format!(
            "(secret memory): expected every sealing session under {} | received: {} in the \
             agent's memory, the latest because {}",
            report.backend, fallbacks.count, fallbacks.latest
        ));
    }
    problems
}

/// Names of the measures in effect. Empty when the process was not hardened.
#[must_use]
pub fn measures_in_effect() -> Vec<String> {
    REPORT
        .get()
        .map(|report| report.applied.iter().map(ToString::to_string).collect())
        .unwrap_or_default()
}

/// What is wrong with the protection right now, one line each: the measures that did not
/// apply, secrets that could not be pinned, and secrets that are not sealed.
#[must_use]
pub fn problems() -> Vec<String> {
    let mut problems = REPORT.get().map(|report| report.failures.clone()).unwrap_or_default();
    problems.extend(unpinned_secrets_problem(failed_memory_pins()));
    if let Some(sealing) = SEALING.get() {
        problems.extend(sealing_problems(sealing, sealing_fallbacks().as_ref()));
    }
    problems
}

/// How many pins of secret memory have failed since the daemon started.
#[must_use]
pub fn failed_memory_pins() -> u64 {
    LOCKED_MEMORY.failures()
}

fn unpinned_secrets_problem(failed_pins: u64) -> Option<String> {
    (failed_pins > 0).then(|| {
        format!(
            "(secret memory): expected every secret pinned in RAM | received: {failed_pins} that may reach swap"
        )
    })
}

/// The outcome of the hardening measures.
#[derive(Debug, PartialEq, Eq)]
struct HardeningReport {
    /// The measures in effect.
    applied: Vec<&'static str>,
    /// One line per measure that failed.
    failures: Vec<String>,
}

impl HardeningReport {
    fn of(measures: &[(&'static str, &MeasureOutcome)]) -> Self {
        let mut applied = Vec::new();
        let mut failures = Vec::new();
        for (name, outcome) in measures {
            match outcome {
                MeasureOutcome::Applied => applied.push(*name),
                // Measures of another system are not news.
                MeasureOutcome::Unsupported => {}
                MeasureOutcome::Failed(error) => {
                    failures.push(format!("({name}): expected it to apply | received: {error}"))
                }
            }
        }
        Self { applied, failures }
    }

    /// [`HardeningReport::of`] the process's `measures`, then the ones taken at `startup`
    /// before them.
    fn with_startup(
        measures: &[(&'static str, &MeasureOutcome)],
        startup: &[(&'static str, &MeasureOutcome)],
    ) -> Self {
        Self::of(&[measures, startup].concat())
    }

    /// One line naming the measures in effect.
    fn summary(&self) -> String {
        if self.applied.is_empty() {
            "no measure is in effect".to_owned()
        } else {
            format!("{} in effect", self.applied.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn report_names_what_is_in_effect_and_each_failure() {
        let failed = MeasureOutcome::Failed(io::Error::from(io::ErrorKind::PermissionDenied));
        let measures = [
            ("not_dumpable", &MeasureOutcome::Applied),
            ("core_size_zeroed", &MeasureOutcome::Applied),
            ("working_set_raised", &MeasureOutcome::Unsupported),
            ("default_access_restricted", &MeasureOutcome::Unsupported),
            ("thread_access_restricted", &failed),
        ];

        let report = HardeningReport::of(&measures);

        assert_eq!(report.applied, ["not_dumpable", "core_size_zeroed"]);
        assert_eq!(report.summary(), "not_dumpable, core_size_zeroed in effect");
        assert_eq!(
            report.failures,
            ["(thread_access_restricted): expected it to apply | received: permission denied"]
        );
    }

    #[test]
    fn the_measures_taken_at_startup_are_reported_like_the_others() {
        let measures = [("process_access_restricted", &MeasureOutcome::Applied)];
        let applied = MeasureOutcome::Applied;
        let policy_off = MeasureOutcome::Failed(io::Error::other("the policy is off (flags 0x0)"));

        let windows = HardeningReport::with_startup(
            &measures,
            &[
                (RESTART_MEASURE, &applied),
                (mitigation::LIBRARY_SEARCH_MEASURE, &applied),
                ("extension_points_disabled", &applied),
                ("microsoft_signed_only", &policy_off),
            ],
        );
        assert_eq!(
            windows.applied,
            [
                "process_access_restricted",
                "launcher_handle_dropped",
                "library_search_system32",
                "extension_points_disabled"
            ]
        );
        assert_eq!(
            windows.failures,
            [
                "(microsoft_signed_only): expected it to apply | received: the policy is off (flags 0x0)"
            ]
        );

        // Other systems neither restart nor have the policies, which is not news.
        let unsupported = MeasureOutcome::Unsupported;
        let elsewhere = HardeningReport::with_startup(
            &measures,
            &[(RESTART_MEASURE, &unsupported), ("extension_points_disabled", &unsupported)],
        );
        assert_eq!(elsewhere.applied, ["process_access_restricted"]);
        assert_eq!(elsewhere.failures, [] as [String; 0]);
    }

    #[test]
    fn report_says_so_when_nothing_is_in_effect() {
        let report = HardeningReport::of(&[("not_dumpable", &MeasureOutcome::Unsupported)]);

        assert_eq!(report.summary(), "no measure is in effect");
        assert_eq!(report.failures, [] as [String; 0]);
    }

    #[test]
    fn an_unhardened_process_reports_no_measure_and_no_problem() {
        // `harden_process` is not called in tests: its measures cannot be undone and would
        // outlive the test. So nothing is registered and no pin has been tried.
        assert_eq!(failed_memory_pins(), 0);
        assert_eq!(measures_in_effect(), [] as [String; 0]);
        assert_eq!(problems(), [] as [String; 0]);
        // No sealer either: sessions keep their keys in the process, and say so.
        assert_eq!(sealing_backend(), IN_PROCESS_BACKEND);
    }

    #[test]
    fn without_a_sealer_the_secrets_are_only_pinned_and_that_is_a_problem() {
        let report = register_memory_sealer(Err("none on plan9 yet".to_owned()));
        assert_eq!(
            report,
            SealingReport {
                backend: IN_PROCESS_BACKEND,
                pinned_only_because: Some("none on plan9 yet".to_owned())
            }
        );
        assert_eq!(registered_backend(), None, "(a failed detection): expected nothing registered");
        assert_eq!(
            sealing_problems(&report, None),
            ["(secret memory): expected unlocked secrets sealed under a key outside the \
                 agent's memory | received: only pinned, not sealed: none on plan9 yet"]
        );
        // Sessions still seal, under a key of their own in the process.
        let session = chaveiro_core::seal::SealingSession::start().unwrap();
        assert_eq!(session.backend(), IN_PROCESS_BACKEND);
    }

    #[test]
    fn a_backend_is_no_problem_until_a_session_falls_back() {
        let report = SealingReport { backend: "CryptProtectMemory", pinned_only_because: None };
        assert_eq!(sealing_problems(&report, None), [] as [String; 0]);
        let fallbacks = SealingFallbacks {
            count: 2,
            latest: chaveiro_core::seal::SealError::Backend {
                backend: "CryptProtectMemory",
                step: "protect the session key",
                detail: "access denied".to_owned(),
            },
        };
        assert_eq!(
            sealing_problems(&report, Some(&fallbacks)),
            ["(secret memory): expected every sealing session under CryptProtectMemory | \
                 received: 2 in the agent's memory, the latest because (memory sealing, \
                 CryptProtectMemory): expected to protect the session key | received: access \
                 denied"]
        );
    }

    #[test]
    fn secrets_that_were_not_pinned_are_a_problem() {
        assert_eq!(unpinned_secrets_problem(0), None);
        assert_eq!(
            unpinned_secrets_problem(3).as_deref(),
            Some(
                "(secret memory): expected every secret pinned in RAM | received: 3 that may reach swap"
            )
        );
    }
}
