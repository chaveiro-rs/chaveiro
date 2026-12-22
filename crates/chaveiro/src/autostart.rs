// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro autostart`: registering the agent beside this command to start at login. It
//! works whether or not the agent runs, so it never needs the control channel to answer.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_platform::autostart::{self, AutostartState};
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::Endpoint;

use crate::cli::AutostartAction;
use crate::render;

/// The agent's file name on this system.
const AGENT_FILE_NAME: &str = if cfg!(windows) { "chaveiro-agent.exe" } else { "chaveiro-agent" };

/// How long `enable` waits for the agent it started to answer.
const START_WAIT: Duration = Duration::from_secs(3);
const START_INTERVAL: Duration = Duration::from_millis(100);

/// The running `chaveiro` with symlinks resolved, so the programs beside it are the ones of
/// the install even when it was started through a link on the `PATH`, such as
/// `~/.local/bin/chaveiro` pointing into `Chaveiro.app/Contents/MacOS`. Linux's
/// `current_exe` resolves them already; macOS's gives the path as it was run. Left alone on
/// Windows, where resolving gives a `\\?\` path that nothing else shows.
///
/// # Errors
///
/// The error of `current_exe` when the system cannot name the running program.
pub fn running_executable() -> std::io::Result<PathBuf> {
    std::env::current_exe().map(resolve_links)
}

/// `executable` with symlinks resolved on Unix; as given when it cannot be resolved.
fn resolve_links(executable: PathBuf) -> PathBuf {
    if cfg!(unix) { std::fs::canonicalize(&executable).unwrap_or(executable) } else { executable }
}

/// The agent in the directory of `executable`, the running `chaveiro`. The daemon finds
/// `chaveiro-prompt` the same way.
///
/// # Errors
///
/// A message naming the path where the agent was expected.
pub fn agent_beside(executable: &Path) -> Result<PathBuf, String> {
    let agent = agent_path_beside(executable);
    if agent.is_file() {
        return Ok(agent);
    }
    Err(format!(
        "(agent program): expected {AGENT_FILE_NAME} beside chaveiro | received: no file at {}",
        agent.display()
    ))
}

/// Where the agent of this install is: in the directory of `executable`, the running
/// `chaveiro`, whether or not a file is there.
#[must_use]
pub fn agent_path_beside(executable: &Path) -> PathBuf {
    executable.parent().unwrap_or(Path::new(".")).join(AGENT_FILE_NAME)
}

/// Calls `check` every `interval` until it returns true or `limit` has passed. `check` is
/// given the time left, so that one that blocks can bound itself by it.
pub fn wait_until(
    limit: Duration,
    interval: Duration,
    mut check: impl FnMut(Duration) -> bool,
) -> bool {
    let deadline = Instant::now() + limit;
    let time_left = || deadline.saturating_duration_since(Instant::now());
    loop {
        if check(time_left()) {
            return true;
        }
        thread::sleep(interval.min(time_left()));
        if time_left().is_zero() {
            return false;
        }
    }
}

/// Whether a started agent takes a connection on `control` before `limit` has passed,
/// asked every `interval`.
fn agent_takes_a_connection(control: &Endpoint, limit: Duration, interval: Duration) -> bool {
    wait_until(limit, interval, |left| Stream::connect_within(control, left).is_ok())
}

/// Carries out `action` and returns the text to print. `control` is the daemon's control
/// endpoint, used to tell whether the agent runs after `enable`.
///
/// # Errors
///
/// A message naming what failed: the agent missing beside this command, or the system
/// refusing to read or change the registration.
pub fn execute(action: AutostartAction, control: &Endpoint) -> Result<String, String> {
    let executable = running_executable()
        .map_err(|error| format!("(current executable): expected its path | received: {error}"))?;
    // A login item the app registered is out of this program's sight; say so where it matters.
    let beyond_reach = autostart::bundle_beyond_reach();
    let with_note = |text: String, note: fn(&Path) -> String| {
        append_note(text, beyond_reach.as_deref().map(note))
    };
    match action {
        AutostartAction::Status => {
            let state = autostart::status().map_err(|error| error.to_string())?;
            let text =
                status_text(&state, agent_beside(&executable).ok().as_deref(), Path::is_file);
            Ok(with_note(text, render::autostart_status_beyond_reach))
        }
        AutostartAction::Enable => {
            let agent = agent_beside(&executable)?;
            // Read before the registration is replaced; a state that cannot be read has
            // nothing to say about what it replaced.
            let earlier = autostart::status().ok();
            let mut text = match autostart::enable(&agent).map_err(|error| error.to_string())? {
                autostart::Enabled::AtNextLogin => render::autostart_enabled_at_next_login(),
                autostart::Enabled::NeedsApproval => render::autostart_needs_approval(),
                autostart::Enabled::Now => {
                    let running = agent_takes_a_connection(control, START_WAIT, START_INTERVAL);
                    render::autostart_enabled(running)
                }
            };
            if let Some(earlier) = earlier {
                text = append_note(text, replaced_note(&earlier, &agent, Path::is_file));
            }
            Ok(with_note(text, render::autostart_enable_beyond_reach))
        }
        AutostartAction::Disable => {
            let removed = autostart::disable().map_err(|error| error.to_string())?;
            Ok(with_note(
                render::autostart_disabled(removed),
                render::autostart_disable_beyond_reach,
            ))
        }
    }
}

/// What `chaveiro autostart` says about `state`: the program that no longer exists, when
/// `exists` finds no file for the registered one, and the usual report otherwise.
fn status_text(
    state: &AutostartState,
    agent: Option<&Path>,
    exists: impl Fn(&Path) -> bool,
) -> String {
    match state.missing_program(exists) {
        Some(program) => render::autostart_program_missing(program, agent),
        None => render::autostart_status(state, agent),
    }
}

/// What `enable` adds when the registration it replaced (`earlier`) named a program that
/// `exists` finds no file for.
fn replaced_note(
    earlier: &AutostartState,
    agent: &Path,
    exists: impl Fn(&Path) -> bool,
) -> Option<String> {
    earlier
        .missing_program(exists)
        .map(|program| render::autostart_replaced_missing_program(program, agent))
}

/// `text` followed by `note`, when there is one.
fn append_note(text: String, note: Option<String>) -> String {
    match note {
        Some(note) => format!("{text}{note}"),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use chaveiro_platform::ipc::{HungListener, Listener};
    use chaveiro_platform::paths::Paths;
    use chaveiro_platform::scratch_directory::ScratchDirectory;

    use super::*;

    /// The files a test says exist, standing in for the file system.
    struct FakeFiles(Vec<PathBuf>);

    impl FakeFiles {
        fn exists(&self, path: &Path) -> bool {
            self.0.iter().any(|file| file == path)
        }
    }

    #[test]
    fn status_names_a_registered_program_that_is_gone() {
        let gone = PathBuf::from(r"C:\Program Files\chaveiro\chaveiro-agent.exe");
        let here = PathBuf::from(r"D:\tools\chaveiro-agent.exe");
        let files = FakeFiles(vec![here.clone()]);
        let registered = AutostartState::Registered { program: gone.clone() };

        let text = status_text(&registered, Some(&here), |path| files.exists(path));
        assert_eq!(
            text,
            render::autostart_program_missing(&gone, Some(&here)),
            "(status of a registration whose program is gone): expected the missing-program text | received: {text}"
        );

        let present = AutostartState::Registered { program: here.clone() };
        assert_eq!(
            status_text(&present, Some(&here), |path| files.exists(path)),
            render::autostart_status(&present, Some(&here)),
            "(status of a registration whose program exists): expected the usual report"
        );
        assert_eq!(
            status_text(&AutostartState::NotRegistered, Some(&here), |path| files.exists(path)),
            render::autostart_status(&AutostartState::NotRegistered, Some(&here)),
            "(status with nothing registered): expected the usual report"
        );
    }

    #[test]
    fn enable_notes_only_a_replaced_registration_whose_program_was_gone() {
        let gone = PathBuf::from(r"C:\Program Files\chaveiro\chaveiro-agent.exe");
        let here = PathBuf::from(r"D:\tools\chaveiro-agent.exe");
        let files = FakeFiles(vec![here.clone()]);

        let note =
            replaced_note(&AutostartState::Registered { program: gone.clone() }, &here, |path| {
                files.exists(path)
            });
        assert_eq!(note, Some(render::autostart_replaced_missing_program(&gone, &here)));

        for earlier in
            [AutostartState::NotRegistered, AutostartState::Registered { program: here.clone() }]
        {
            assert_eq!(
                replaced_note(&earlier, &here, |path| files.exists(path)),
                None,
                "(note for the replaced registration {earlier:?}): expected none, its program exists or there was none"
            );
        }
    }

    #[test]
    fn a_note_follows_the_text_and_none_changes_nothing() {
        assert_eq!(append_note("Done.\n".to_owned(), None), "Done.\n");
        assert_eq!(append_note("Done.\n".to_owned(), Some("Note.\n".to_owned())), "Done.\nNote.\n");
    }

    #[test]
    fn agent_is_found_beside_the_command() {
        let install = ScratchDirectory::created("autostart-found");
        let agent = install.path().join(AGENT_FILE_NAME);
        fs::write(&agent, b"").unwrap();
        assert_eq!(agent_beside(&install.path().join("chaveiro")), Ok(agent));
    }

    #[test]
    fn agent_path_is_beside_the_command_even_without_a_file() {
        let install = ScratchDirectory::created("autostart-path");
        let beside = agent_path_beside(&install.path().join("chaveiro"));
        assert_eq!(beside, install.path().join(AGENT_FILE_NAME));
    }

    #[test]
    fn missing_agent_names_the_expected_path() {
        let install = ScratchDirectory::created("autostart-missing");
        let error = agent_beside(&install.path().join("chaveiro")).unwrap_err();
        let expected = install.path().join(AGENT_FILE_NAME);
        assert!(
            error.ends_with(&format!("received: no file at {}", expected.display())),
            "(missing agent error): expected the path it looked at | received: {error}"
        );
    }

    /// `chaveiro` linked from a `bin` directory into an app bundle must find the agent
    /// beside the bundle's copy, not beside the link.
    #[cfg(unix)]
    #[test]
    fn a_link_to_the_command_resolves_to_the_install_the_agent_is_in() {
        let install = ScratchDirectory::created("autostart-link");
        let bundle = install.path().join("Chaveiro.app").join("Contents").join("MacOS");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(bundle.join("chaveiro"), b"").unwrap();
        fs::write(bundle.join(AGENT_FILE_NAME), b"").unwrap();
        let bin = install.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(bundle.join("chaveiro"), bin.join("chaveiro")).unwrap();

        let resolved = resolve_links(bin.join("chaveiro"));
        let expected = fs::canonicalize(bundle.join("chaveiro")).unwrap();
        assert_eq!(resolved, expected, "(resolved link): expected the program in the bundle");
        assert_eq!(
            agent_beside(&resolved),
            Ok(fs::canonicalize(bundle.join(AGENT_FILE_NAME)).unwrap()),
            "(agent beside the resolved link): expected the bundle's agent"
        );
        // Without resolving, the agent is looked for beside the link, where it is not.
        assert!(agent_beside(&bin.join("chaveiro")).is_err());
    }

    #[test]
    fn a_path_that_cannot_be_resolved_is_kept_as_given() {
        let install = ScratchDirectory::created("autostart-unresolved");
        let nowhere = install.path().join("no-such-chaveiro");
        assert_eq!(resolve_links(nowhere.clone()), nowhere);
    }

    #[test]
    fn wait_until_stops_at_the_first_success_or_the_limit() {
        let mut calls = 0;
        assert!(wait_until(Duration::from_secs(60), Duration::ZERO, |_| {
            calls += 1;
            calls == 3
        }));
        assert_eq!(calls, 3, "(checks until success): expected 3 | received: {calls}");

        let mut calls = 0;
        assert!(!wait_until(Duration::ZERO, Duration::ZERO, |_| {
            calls += 1;
            false
        }));
        assert_eq!(calls, 1, "(checks with no time): expected 1 | received: {calls}");
    }

    #[test]
    fn wait_until_counts_the_time_its_checks_take_against_the_limit() {
        let limit = Duration::from_millis(50);
        let mut given = Vec::new();
        // A check that blocks for all the time it is given.
        assert!(!wait_until(limit, Duration::from_millis(1), |left| {
            given.push(left);
            thread::sleep(left);
            false
        }));
        assert!(
            matches!(given.as_slice(), [first] if *first <= limit),
            "(time given to a check that takes it all): expected one of at most {limit:?} | \
             received: {given:?}"
        );
    }

    /// A control endpoint of one test, and the directory its socket goes in.
    fn control_endpoint(label: &str) -> (Endpoint, ScratchDirectory) {
        let directory = ScratchDirectory::under(&Paths::sandbox_base_directory(), label);
        let control = if cfg!(windows) {
            Endpoint::NamedPipe(format!("chaveiro-test-{label}-{}", std::process::id()))
        } else {
            Endpoint::UnixSocket(directory.path().join("control.sock"))
        };
        (control, directory)
    }

    #[test]
    fn waiting_for_a_started_agent_that_hangs_ends_at_the_limit() {
        let (control, _directory) = control_endpoint("autostart-hung");
        let _hung = HungListener::bind(&control).unwrap();

        let limit = Duration::from_millis(300);
        let started = Instant::now();
        let running = agent_takes_a_connection(&control, limit, Duration::from_millis(50));
        let waited = started.elapsed();

        assert!(!running, "(hung agent): expected no connection taken");
        assert!(
            waited >= limit && waited < Duration::from_secs(5),
            "(wait for a hung agent): expected about {limit:?} | received: {waited:?}"
        );
    }

    #[test]
    fn waiting_for_a_started_agent_ends_when_it_takes_a_connection() {
        let (control, _directory) = control_endpoint("autostart-up");
        let _listener = Listener::bind(&control).unwrap();

        let limit = Duration::from_secs(5);
        assert!(
            agent_takes_a_connection(&control, limit, Duration::from_millis(50)),
            "(listening agent on {control}): expected a connection taken within {limit:?}"
        );
    }

    // Not on macOS, where reading the registration would ask launchd about the developer's
    // own agent.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn status_never_fails_for_a_missing_agent() {
        // Read-only: the registration is looked at, never changed.
        let result = execute(AutostartAction::Status, &Endpoint::NamedPipe("unused".into()));
        // Linux machines without a user manager have no state to read.
        if cfg!(windows) {
            assert!(result.is_ok(), "(autostart status): expected text | received: {result:?}");
        }
    }
}
