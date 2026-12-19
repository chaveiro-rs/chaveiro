// SPDX-License-Identifier: GPL-3.0-or-later

//! The daily look at the update feed, and what `chaveiro status` says about its result.
//!
//! The agent holds unlocked keys, so it contains no network code: it does not link the HTTPS
//! source of `chaveiro-update`. Once a day it starts `chaveiro update check` beside its own
//! program with the channel the agent has in effect, which asks the feed, verifies the signed
//! manifest and keeps what it found in the state directory. The agent only reads that back: `available_version` verifies the kept
//! manifest again with the keys built into this program, so a file another program put in
//! the state directory is not reported.
//!
//! The agent writes the time of the attempt itself, under the update lock, before it starts the
//! child: a child that fails, hangs or reads another configuration file does not make the
//! agent start it again every hour.
//!
//! With `[update] check = false` the agent starts nothing and reports nothing.

use std::ffi::OsString;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chaveiro_core::config::{UpdateChannel, UpdateConfig};
use chaveiro_platform::process::{ChildRequest, spawn_restricted};
use chaveiro_update::check::{check_is_due, stored_update};
use chaveiro_update::signers::TrustedSigners;
use chaveiro_update::store::UpdateStore;
use chaveiro_update::version::Version;

use crate::diagnostics;
use crate::helpers::helper_beside_this_executable;

/// How long after the agent starts the first check is looked at. A check on every start
/// would be a request each time a test, a script or a login starts an agent.
const FIRST_LOOK_AFTER: Duration = Duration::from_secs(10 * 60);

/// How often the agent looks at whether a check is due.
const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);

/// The longest a check may run. It makes two small requests with their own timeouts; a
/// process that runs longer is stuck, and is ended.
const LONGEST_CHECK: Duration = Duration::from_secs(5 * 60);

/// Runs one `chaveiro update check`.
pub trait UpdateCheckRunner: Send + Sync {
    /// Runs the check of `channel` to its end.
    ///
    /// # Errors
    ///
    /// Why the check did not run or did not succeed, for the diagnostics.
    fn run_check(&self, channel: UpdateChannel) -> Result<(), String>;
}

/// Starts `chaveiro update check` as a child process, and waits for it.
#[derive(Debug, Clone)]
pub struct ProgramUpdateCheck {
    program: PathBuf,
    longest: Duration,
}

impl ProgramUpdateCheck {
    /// `chaveiro` beside the running executable.
    #[must_use]
    pub fn beside_this_executable() -> Self {
        Self::new(helper_beside_this_executable("chaveiro"), LONGEST_CHECK)
    }

    fn new(program: PathBuf, longest: Duration) -> Self {
        Self { program, longest }
    }

    /// The arguments of the child. The channel is given outright: the child would otherwise
    /// read the default configuration file, which is not the one an agent started with
    /// `--config` reads, and not the settings the agent has approved.
    fn arguments(channel: UpdateChannel) -> [OsString; 4] {
        ["update".into(), "check".into(), "--channel".into(), channel.as_str().into()]
    }
}

impl UpdateCheckRunner for ProgramUpdateCheck {
    fn run_check(&self, channel: UpdateChannel) -> Result<(), String> {
        let shown = self.program.display();
        // Null streams: the check keeps its result in the state directory, and what it
        // would print is for a person at a terminal.
        let request = ChildRequest::new(&self.program).args(Self::arguments(channel));
        // As every other program of ours the agent starts (the window, the prompter): on
        // Windows the agent restricts the default access list of its token, and a child
        // started with plain `spawn` would inherit it for its own objects. `spawn_restricted`
        // gives the child's process the restricted list and the child itself the user's
        // normal one, which is what its HTTPS client (the system's certificate store) runs
        // under when the user starts the same command from a shell.
        let mut child = spawn_restricted(request).map_err(|error| {
            format!("({shown}): expected the program to start | received: {error}")
        })?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => {
                    return Err(format!(
                        "({shown} update check): expected exit status 0 | received: {status}"
                    ));
                }
                Ok(None) if started.elapsed() >= self.longest => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "({shown} update check): expected it to end within {} seconds | received: \
                         still running; it was ended",
                        self.longest.as_secs()
                    ));
                }
                Ok(None) => thread::sleep(Duration::from_millis(200)),
                Err(error) => {
                    return Err(format!(
                        "({shown} update check): expected its exit status | received: {error}"
                    ));
                }
            }
        }
    }
}

/// When the agent looks at the feed, and what runs the check.
pub struct UpdateCheckPlan {
    /// What runs `chaveiro update check`.
    pub runner: Box<dyn UpdateCheckRunner>,
    /// How long after the start the first look is.
    pub first_look_after: Duration,
    /// How long between looks after that.
    pub look_every: Duration,
}

impl UpdateCheckPlan {
    /// The plan of a running agent: `chaveiro` beside it, a first look after ten minutes and
    /// one every hour; a check is due once a day.
    #[must_use]
    pub fn system() -> Self {
        Self {
            runner: Box::new(ProgramUpdateCheck::beside_this_executable()),
            first_look_after: FIRST_LOOK_AFTER,
            look_every: LOOK_EVERY,
        }
    }
}

impl std::fmt::Debug for UpdateCheckPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateCheckPlan")
            .field("first_look_after", &self.first_look_after)
            .field("look_every", &self.look_every)
            .finish_non_exhaustive()
    }
}

/// What one look at the schedule did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Look {
    /// `[update] check = false`: nothing was started.
    Off,
    /// The last check began less than a day ago.
    NotDue,
    /// Another `chaveiro update` holds the update lock; the next look tries again.
    Busy,
    /// The check ran and succeeded.
    Checked,
    /// The check could not run or failed, with why.
    Failed(String),
}

/// Starts the check when it is due, `settings` allow it, and `store` can say when the last
/// one began. The attempt is recorded before the child starts.
pub(crate) fn look_at_schedule(
    settings: &UpdateConfig,
    store: &UpdateStore,
    now: SystemTime,
    runner: &dyn UpdateCheckRunner,
) -> Look {
    if !settings.check {
        return Look::Off;
    }
    // A state file that cannot be read stops the check, as it stops `chaveiro update check`:
    // starting it every hour would only fail every hour.
    let last_attempt = match store.load_state() {
        Ok(state) => state.last_attempt_at(),
        Err(error) => return Look::Failed(error.to_string()),
    };
    if !check_is_due(last_attempt, now) {
        return Look::NotDue;
    }
    match record_attempt(store, now) {
        Ok(true) => {}
        Ok(false) => return Look::Busy,
        Err(error) => return Look::Failed(error),
    }
    match runner.run_check(settings.channel) {
        Ok(()) => Look::Checked,
        Err(error) => Look::Failed(error),
    }
}

/// Writes `now` as the time of the last attempt, under the update lock, which is released
/// before the child needs it. `Ok(false)` when another process holds the lock.
fn record_attempt(store: &UpdateStore, now: SystemTime) -> Result<bool, String> {
    let Some(_lock) = store.try_lock().map_err(|error| error.to_string())? else {
        return Ok(false);
    };
    // Read again under the lock: the check that just ended may have written a newer state.
    let mut state = store.load_state().map_err(|error| error.to_string())?;
    state.last_attempt = now.duration_since(UNIX_EPOCH).ok().map(|since| since.as_secs());
    store.save_state(&state).map_err(|error| error.to_string())?;
    Ok(true)
}

/// The version of a newer release the last check found, for `chaveiro status`.
///
/// `None` with `[update] check = false`, when no check has found one, and when the kept
/// manifest does not verify against `signers`.
#[must_use]
pub(crate) fn available_version(
    settings: &UpdateConfig,
    store: &UpdateStore,
    signers: &TrustedSigners,
    installed: &str,
) -> Option<String> {
    if !settings.check {
        return None;
    }
    let installed: Version = installed.parse().ok()?;
    stored_update(store, signers, &installed).map(|version| version.to_string())
}

/// What a running agent reads for the schedule: the configuration in effect, and where the
/// state directory is.
pub(crate) trait ScheduleSource: Send + Sync {
    /// The `[update]` settings in effect, or `None` when the agent is gone.
    fn settings(&self) -> Option<(UpdateConfig, UpdateStore)>;
}

/// Starts the thread that looks at the schedule until the agent is gone.
///
/// # Errors
///
/// The thread cannot be started.
pub(crate) fn start(
    source: impl ScheduleSource + 'static,
    plan: UpdateCheckPlan,
) -> std::io::Result<()> {
    thread::Builder::new().name("update-check".to_owned()).spawn(move || {
        let mut wait = plan.first_look_after;
        loop {
            thread::sleep(wait);
            wait = plan.look_every;
            let Some((settings, store)) = source.settings() else { return };
            if let Look::Failed(error) =
                look_at_schedule(&settings, &store, SystemTime::now(), plan.runner.as_ref())
            {
                diagnostics::warning(format_args!("daily update check: {error}"));
            }
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chaveiro_update::fake::{AssetSpec, TempState, TestKey, manifest_json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::UNIX_EPOCH;

    const NOW: u64 = 1_780_000_000;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW)
    }

    /// A runner that counts its runs, remembers the channel and the recorded attempt it was
    /// started with, and answers as told. It never writes the attempt itself: that is the
    /// agent's to write before it starts the child.
    #[derive(Default)]
    struct CountingRunner {
        runs: AtomicUsize,
        answer: Mutex<Option<String>>,
        /// The state directory, to read the attempt as the child finds it.
        state: Option<Arc<TempState>>,
        started_with: Mutex<Vec<(UpdateChannel, Option<u64>)>>,
    }

    impl CountingRunner {
        fn failing(error: &str) -> Self {
            Self { answer: Mutex::new(Some(error.to_owned())), ..Self::default() }
        }

        fn watching(state: &Arc<TempState>) -> Self {
            Self { state: Some(Arc::clone(state)), ..Self::default() }
        }

        fn runs(&self) -> usize {
            self.runs.load(Ordering::SeqCst)
        }

        fn started_with(&self) -> Vec<(UpdateChannel, Option<u64>)> {
            self.started_with.lock().unwrap().clone()
        }
    }

    impl UpdateCheckRunner for CountingRunner {
        fn run_check(&self, channel: UpdateChannel) -> Result<(), String> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            let attempt = self
                .state
                .as_ref()
                .and_then(|state| state.store().load_state().ok())
                .and_then(|state| state.last_attempt);
            self.started_with.lock().unwrap().push((channel, attempt));
            match self.answer.lock().unwrap().clone() {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }
    }

    fn state_attempted_at(state: &TempState, seconds: u64) {
        let store = state.store();
        let mut remembered = store.load_state().unwrap();
        remembered.last_attempt = Some(seconds);
        store.save_state(&remembered).unwrap();
    }

    #[test]
    fn a_check_that_never_ran_is_started_and_one_that_ran_today_is_not() {
        let state = TempState::new("agent-schedule-due");
        let runner = CountingRunner::default();
        let settings = UpdateConfig::default();

        assert_eq!(look_at_schedule(&settings, &state.store(), now(), &runner), Look::Checked);
        assert_eq!(runner.runs(), 1, "(never attempted): expected one run");

        state_attempted_at(&state, NOW - 60);
        assert_eq!(look_at_schedule(&settings, &state.store(), now(), &runner), Look::NotDue);
        assert_eq!(runner.runs(), 1, "(attempted a minute ago): expected no second run");

        state_attempted_at(&state, NOW - 25 * 60 * 60);
        assert_eq!(look_at_schedule(&settings, &state.store(), now(), &runner), Look::Checked);
        assert_eq!(runner.runs(), 2, "(attempted 25 hours ago): expected a run");
    }

    #[test]
    fn with_check_off_nothing_is_started() {
        let state = TempState::new("agent-schedule-off");
        let runner = CountingRunner::default();
        let off = UpdateConfig { check: false, ..UpdateConfig::default() };
        assert_eq!(look_at_schedule(&off, &state.store(), now(), &runner), Look::Off);
        assert_eq!(runner.runs(), 0, "([update] check = false): expected no run");
    }

    #[test]
    fn a_failed_check_is_reported_and_a_damaged_state_file_stops_it() {
        let state = TempState::new("agent-schedule-failed");
        let settings = UpdateConfig::default();
        let failing = CountingRunner::failing("(chaveiro): expected the program to start");
        assert_eq!(
            look_at_schedule(&settings, &state.store(), now(), &failing),
            Look::Failed("(chaveiro): expected the program to start".to_owned())
        );

        std::fs::write(state.store().state_file(), b"{ not json").unwrap();
        let runner = CountingRunner::default();
        let look = look_at_schedule(&settings, &state.store(), now(), &runner);
        assert!(
            matches!(&look, Look::Failed(error) if error.contains("update-state.json")),
            "(damaged state file): expected a failure naming the file | received: {look:?}"
        );
        assert_eq!(runner.runs(), 0, "(damaged state file): expected no run");

        // A `seen` entry that cannot be read back stops it as well.
        std::fs::write(
            state.store().state_file(),
            br#"{"seen":{"stable":{"version":"x","published_at":"2026-02-01T12:00:00Z"}}}"#,
        )
        .unwrap();
        let look = look_at_schedule(&settings, &state.store(), now(), &runner);
        assert!(
            matches!(&look, Look::Failed(error) if error.contains("seen.version")),
            "(unreadable seen.version): expected a failure naming the field | received: {look:?}"
        );
        assert_eq!(runner.runs(), 0, "(unreadable seen.version): expected no run");
    }

    #[test]
    fn the_child_gets_the_agents_channel_and_finds_the_attempt_already_recorded() {
        let state = Arc::new(TempState::new("agent-schedule-channel"));
        let beta = UpdateConfig { channel: UpdateChannel::Beta, ..UpdateConfig::default() };
        let runner = CountingRunner::watching(&state);

        assert_eq!(look_at_schedule(&beta, &state.store(), now(), &runner), Look::Checked);
        assert_eq!(
            runner.started_with(),
            [(UpdateChannel::Beta, Some(NOW))],
            "(child started): expected the agent's channel and the attempt written before it"
        );
    }

    #[test]
    fn a_child_that_fails_is_not_started_again_before_the_day_is_out() {
        let state = Arc::new(TempState::new("agent-schedule-failed-once"));
        let settings = UpdateConfig::default();
        // The child ends without writing anything, as one that reads another configuration
        // file and finds the check off does.
        let runner = CountingRunner::failing("(chaveiro update check): expected exit status 0");
        assert!(matches!(
            look_at_schedule(&settings, &state.store(), now(), &runner),
            Look::Failed(_)
        ));
        let an_hour_later = now() + Duration::from_secs(60 * 60);
        assert_eq!(
            look_at_schedule(&settings, &state.store(), an_hour_later, &runner),
            Look::NotDue
        );
        assert_eq!(runner.runs(), 1, "(an hour after a failed child): expected no second start");
    }

    #[test]
    fn nothing_is_started_while_another_update_run_holds_the_lock() {
        let state = TempState::new("agent-schedule-busy");
        let runner = CountingRunner::default();
        let held = state.store().try_lock().unwrap().unwrap();
        assert_eq!(
            look_at_schedule(&UpdateConfig::default(), &state.store(), now(), &runner),
            Look::Busy
        );
        assert_eq!(runner.runs(), 0, "(lock held elsewhere): expected no child");
        assert_eq!(state.store().load_state().unwrap().last_attempt, None);
        drop(held);
        assert_eq!(
            look_at_schedule(&UpdateConfig::default(), &state.store(), now(), &runner),
            Look::Checked
        );
    }

    #[test]
    fn the_child_is_started_with_the_channel_on_its_command_line() {
        for (channel, name) in [(UpdateChannel::Stable, "stable"), (UpdateChannel::Beta, "beta")] {
            assert_eq!(
                ProgramUpdateCheck::arguments(channel),
                ["update", "check", "--channel", name].map(OsString::from),
                "(arguments for {name}): expected `update check --channel {name}`"
            );
        }
    }

    fn kept_release(state: &TempState, key: &TestKey, version: &str) {
        let manifest = manifest_json(
            version,
            "stable",
            "2026-02-01T12:00:00Z",
            &[AssetSpec::of("x86_64-unknown-linux-gnu", "tar.gz", b"archive")],
        );
        state.store().save_latest(&key.sign_manifest(&manifest)).unwrap();
    }

    #[test]
    fn status_reports_a_kept_newer_release_only_with_check_on_and_a_trusted_signature() {
        let state = TempState::new("agent-available");
        let key = TestKey::from_seed(1);
        let signers = key.trusted();
        let on = UpdateConfig::default();
        let off = UpdateConfig { check: false, ..UpdateConfig::default() };

        assert_eq!(
            available_version(&on, &state.store(), &signers, "0.1.0"),
            None,
            "(nothing kept)"
        );

        kept_release(&state, &key, "0.2.0");
        assert_eq!(
            available_version(&on, &state.store(), &signers, "0.1.0"),
            Some("0.2.0".to_owned()),
            "(newer release kept)"
        );
        assert_eq!(available_version(&off, &state.store(), &signers, "0.1.0"), None, "(check off)");
        assert_eq!(
            available_version(&on, &state.store(), &signers, "0.2.0"),
            None,
            "(same version)"
        );
        assert_eq!(available_version(&on, &state.store(), &signers, "not a version"), None);

        let other = TestKey::from_seed(2);
        assert_eq!(
            available_version(&on, &state.store(), &other.trusted(), "0.1.0"),
            None,
            "(signed by a key this build does not trust)"
        );
    }

    /// The schedule of a test agent: settings and store given, gone after `looks` looks.
    struct ScriptedSchedule {
        settings: UpdateConfig,
        state: Arc<TempState>,
        looks: AtomicUsize,
        until: usize,
    }

    impl ScheduleSource for Arc<ScriptedSchedule> {
        fn settings(&self) -> Option<(UpdateConfig, UpdateStore)> {
            let looked = self.looks.fetch_add(1, Ordering::SeqCst);
            (looked < self.until).then(|| (self.settings, self.state.store()))
        }
    }

    /// A runner that shares its count with the test. It writes nothing: the next look finds
    /// the check done only because the agent recorded the attempt.
    struct RecordingRunner {
        runs: Arc<AtomicUsize>,
    }

    impl UpdateCheckRunner for RecordingRunner {
        fn run_check(&self, _channel: UpdateChannel) -> Result<(), String> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn the_thread_looks_on_its_plan_runs_one_check_and_ends_with_the_agent() {
        let state = Arc::new(TempState::new("agent-thread"));
        let runs = Arc::new(AtomicUsize::new(0));
        let schedule = Arc::new(ScriptedSchedule {
            settings: UpdateConfig::default(),
            state: Arc::clone(&state),
            looks: AtomicUsize::new(0),
            until: 3,
        });
        start(
            Arc::clone(&schedule),
            UpdateCheckPlan {
                runner: Box::new(RecordingRunner { runs: Arc::clone(&runs) }),
                first_look_after: Duration::ZERO,
                look_every: Duration::from_millis(10),
            },
        )
        .unwrap();
        // Three looks are answered and the fourth finds the agent gone, which ends the
        // thread; the first started the check, the others found it done today.
        let deadline = Instant::now() + Duration::from_secs(20);
        while schedule.looks.load(Ordering::SeqCst) < 4 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            schedule.looks.load(Ordering::SeqCst),
            4,
            "(thread looks): expected 3 looks and the one that ends it"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1, "(checks run): expected one in the day");
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_exits_zero_is_a_check_that_ran_and_one_that_fails_or_is_missing_is_not() {
        // `true` and `false` ignore the `update check` arguments.
        let found = |name: &str| {
            ["/bin", "/usr/bin"]
                .iter()
                .map(|directory| PathBuf::from(directory).join(name))
                .find(|path| path.is_file())
                .unwrap_or_else(|| panic!("(program {name}): expected it in /bin or /usr/bin"))
        };
        let long = Duration::from_secs(30);
        let stable = UpdateChannel::Stable;
        assert_eq!(ProgramUpdateCheck::new(found("true"), long).run_check(stable), Ok(()));
        let failed = ProgramUpdateCheck::new(found("false"), long).run_check(stable).unwrap_err();
        assert!(
            failed.contains("expected exit status 0"),
            "(program false): expected the exit status named | received: {failed}"
        );
        let missing = ProgramUpdateCheck::new(PathBuf::from("/nonexistent/chaveiro"), long)
            .run_check(stable)
            .unwrap_err();
        assert!(
            missing.contains("expected the program to start"),
            "(missing program): expected the start failure named | received: {missing}"
        );
    }
}
