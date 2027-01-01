// SPDX-License-Identifier: GPL-3.0-or-later

//! Starting the agent when the user logs in.
//!
//! - Linux: a systemd user unit, `~/.config/systemd/user/chaveiro-agent.service`, enabled
//!   and started with `systemctl --user`.
//! - macOS: from a Developer ID signed `Chaveiro.app` on macOS 13 or later, a login item
//!   registered with `SMAppService`, which the user allows in
//!   System Settings > General > Login Items. Otherwise a LaunchAgent,
//!   `~/Library/LaunchAgents/io.github.chaveiro-rs.chaveiro.agent.plist`, loaded into
//!   the login session with `launchctl bootstrap`.
//! - Windows: the value `chaveiro-agent` under the per-user `Run` key, which needs no
//!   elevation. Enabling also starts the agent now, detached and without a window.
//! - Other systems: [`io::ErrorKind::Unsupported`].
//!
//! Disabling removes the registration only: an agent that is running keeps running.
//!
//! [`systemd`] holds the general form of the Linux side, for other user services such as
//! the WSL listener.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::safe_replace::{SystemSteps, replace_file};

mod launch_agent;
#[cfg(windows)]
mod run_key;
// The decisions are built under test everywhere; the system's side is in `smappservice`.
#[cfg(any(target_os = "macos", test))]
mod service_management;
#[cfg(target_os = "macos")]
mod smappservice;
pub mod systemd;

/// The name of the agent's systemd user unit.
pub const AGENT_SERVICE_NAME: &str = "chaveiro-agent.service";

/// The agent's systemd user service, running `program` with no arguments.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn agent_service(program: &Path) -> systemd::UserService {
    systemd::UserService {
        name: AGENT_SERVICE_NAME.to_owned(),
        description: "chaveiro SSH agent".to_owned(),
        program: program.to_path_buf(),
        arguments: Vec::new(),
        environment: Vec::new(),
        final_exit_statuses: vec![
            systemd::FinalExitStatus {
                status: 2,
                meaning: "the command line was not understood".to_owned(),
            },
            systemd::FinalExitStatus {
                status: 3,
                meaning: "another agent already serves this user".to_owned(),
            },
        ],
        // Unchanged since the agent's unit was first written: see the test that pins it.
        restart_pacing: None,
    }
}

/// What a run of `launchctl` or `systemctl` printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceCommandOutput {
    pub(crate) success: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl From<std::process::Output> for ServiceCommandOutput {
    fn from(output: std::process::Output) -> Self {
        Self {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

/// Whether the agent starts at login, and which program does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartState {
    /// Nothing starts the agent at login.
    NotRegistered,
    /// `program` starts at login. It may differ from the agent the caller would register,
    /// for example after the binaries moved.
    Registered {
        /// The program the registration runs.
        program: PathBuf,
    },
    /// macOS registered `program` through `SMAppService`, but the user has not allowed it in
    /// System Settings > General > Login Items, or switched it off there. Nothing starts
    /// the agent at login until they do.
    NeedsApproval {
        /// The program the registration runs once it is allowed.
        program: PathBuf,
    },
}

impl AutostartState {
    /// The program the registration runs, when `exists` says no file is there: an
    /// uninstall removes the programs but cannot reach the registration of every user (the
    /// `Run` value is under each user's own hive), so it can outlive them and start nothing
    /// at login.
    pub fn missing_program(&self, exists: impl Fn(&Path) -> bool) -> Option<&Path> {
        match self {
            Self::NotRegistered => None,
            Self::Registered { program } | Self::NeedsApproval { program } => {
                (!exists(program)).then_some(program.as_path())
            }
        }
    }
}

impl fmt::Display for AutostartState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegistered => f.write_str("not registered"),
            Self::Registered { program } => write!(f, "registered for {}", program.display()),
            Self::NeedsApproval { program } => {
                write!(f, "registered for {}, waiting for approval", program.display())
            }
        }
    }
}

/// What [`enable`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enabled {
    /// The agent starts at login, and was started now unless it already ran.
    Now,
    /// The agent starts at the next login, but there was no login session to start it in
    /// now: macOS over SSH with nobody logged in at the screen.
    AtNextLogin,
    /// macOS registered the agent through `SMAppService`, and it starts at login only once
    /// the user allows it in System Settings > General > Login Items.
    NeedsApproval,
}

/// Whether the agent starts at login.
///
/// # Errors
///
/// The system's error when the registration cannot be read, such as a missing
/// `systemctl`; [`io::ErrorKind::Unsupported`] on systems other than Linux, macOS and
/// Windows.
pub fn status() -> io::Result<AutostartState> {
    #[cfg(target_os = "linux")]
    {
        Ok(match systemd::state(AGENT_SERVICE_NAME)? {
            systemd::UserServiceState::Installed { program, enabled: true, .. } => {
                AutostartState::Registered { program }
            }
            _ => AutostartState::NotRegistered,
        })
    }
    #[cfg(target_os = "macos")]
    {
        macos_registrar()?.status(&running_executable())
    }
    #[cfg(windows)]
    {
        run_key::RunKey::current_user().status()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(unsupported())
    }
}

/// Registers `program` to start at login, replacing any earlier registration, and starts
/// it now. A second agent that finds one already running exits by itself, so starting it
/// is safe when one runs.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a program path the registration cannot hold, the
/// system's error when it cannot be written or the agent cannot be started, and
/// [`io::ErrorKind::Unsupported`] on systems other than Linux, macOS and Windows.
pub fn enable(program: &Path) -> io::Result<Enabled> {
    #[cfg(target_os = "linux")]
    {
        // A running agent keeps its unlocked keys: it is started only when stopped.
        systemd::install(&agent_service(program), systemd::OnInstall::StartIfStopped)
            .map(|()| Enabled::Now)
    }
    #[cfg(target_os = "macos")]
    {
        // As on Linux, a running agent keeps running with its unlocked keys.
        macos_registrar()?.enable(program)
    }
    #[cfg(windows)]
    {
        run_key::RunKey::current_user().enable(program)?;
        run_key::start_detached(program).map(|()| Enabled::Now)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = program;
        Err(unsupported())
    }
}

/// The arguments of an agent that is to read `configuration`, or its default file for `None`.
#[must_use]
pub fn configuration_arguments(configuration: Option<&Path>) -> Vec<OsString> {
    configuration.map_or_else(Vec::new, |file| vec!["--config".into(), file.into()])
}

/// Whether an agent given `arguments` reads `configuration`, `None` being the file at
/// `default`, and is asked for nothing else. The agent takes its file in three ways, and one
/// that names the default file is as good as none.
#[cfg(any(target_os = "linux", test))]
fn reads_configuration(arguments: &[String], configuration: Option<&Path>, default: &Path) -> bool {
    let read = match arguments {
        [] => default,
        [option, file] if option == "--config" || option == "-c" => Path::new(file),
        [both] => match both.strip_prefix("--config=") {
            Some(file) => Path::new(file),
            None => return false,
        },
        _ => return false,
    };
    read == configuration.unwrap_or(default)
}

/// Starts the agent through its registration, when that runs `program` on `configuration`,
/// `None` being the file at `default`, and with no other argument. Returns false when nothing
/// was started: there is no such registration, or no login session to start it in. A
/// registration is never changed: the user may have written it.
///
/// On Windows it is always false: the `Run` value starts programs at a login only.
///
/// # Errors
///
/// The system refused to start it.
pub fn start_registered(
    program: &Path,
    configuration: Option<&Path>,
    default: &Path,
) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        systemd::start_running(AGENT_SERVICE_NAME, program, &|arguments| {
            reads_configuration(arguments, configuration, default)
        })
    }
    #[cfg(target_os = "macos")]
    {
        // A login item has no arguments, and neither has the property list `enable` writes.
        if configuration.is_some_and(|file| file != default) {
            return Ok(false);
        }
        macos_registrar()?.start_registered(program, &running_executable())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (program, configuration, default);
        Ok(false)
    }
}

/// Stops what would start the agent again behind an update's back: on Linux the systemd
/// user service, whose `Restart=on-failure` brings back an agent that was killed. The
/// registration stays, so the agent starts at the next login. Returns false when there was
/// nothing to stop: another system, or no unit.
///
/// # Errors
///
/// The message of the `systemctl` command that failed.
pub fn stop_registered_agent() -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        systemd::stop(AGENT_SERVICE_NAME)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(false)
    }
}

/// Stops starting the agent at login. A running agent keeps running. Returns false when
/// nothing was registered.
///
/// # Errors
///
/// The system's error when the registration cannot be removed, and
/// [`io::ErrorKind::Unsupported`] on systems other than Linux, macOS and Windows.
pub fn disable() -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        systemd::remove(AGENT_SERVICE_NAME, systemd::OnRemove::KeepRunning)
    }
    #[cfg(target_os = "macos")]
    {
        macos_registrar()?.disable(&running_executable())
    }
    #[cfg(windows)]
    {
        run_key::RunKey::current_user().disable()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(unsupported())
    }
}

/// An installed `Chaveiro.app` that may hold a login item this program cannot see or change,
/// on macOS when the running program is outside every app bundle: `SMAppService` answers
/// only for the bundle of the program that asks, so `status` reads nothing of what the app
/// registered, `disable` cannot remove it and `enable` would add a LaunchAgent beside it.
/// `None` on other systems, and for a program inside a bundle.
#[must_use]
pub fn bundle_beyond_reach() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Applications"));
        let roots: Vec<PathBuf> =
            std::iter::once(PathBuf::from("/Applications")).chain(home).collect();
        service_management::bundle_beyond_reach(&running_executable(), &roots)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// The macOS registration of this user: `SMAppService` from a Developer ID signed bundle,
/// the LaunchAgent otherwise (see `service_management`).
#[cfg(target_os = "macos")]
fn macos_registrar() -> io::Result<
    service_management::Registrar<
        smappservice::SystemServiceManagement,
        smappservice::SystemCodeSigning,
        launch_agent::SystemLaunchctl,
    >,
> {
    Ok(service_management::Registrar::new(
        smappservice::SystemServiceManagement,
        smappservice::SystemCodeSigning,
        launch_agent::LaunchAgents::for_current_user()?,
    ))
}

/// The running program with symlinks resolved, so a link such as `~/.local/bin/chaveiro`
/// into `Chaveiro.app` still says which bundle it belongs to. An empty path when it cannot
/// be named, which belongs to no bundle.
#[cfg(target_os = "macos")]
fn running_executable() -> PathBuf {
    std::env::current_exe().and_then(std::fs::canonicalize).unwrap_or_default()
}

fn invalid_input(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Writes `text` to `file`, a file in `directory`, with mode 0644 by [`replace_file`], so a
/// service manager never reads half of it, not even after a crash. The directory is made if
/// it is missing.
fn write_through_temporary(directory: &Path, file: &Path, text: &str) -> io::Result<()> {
    std::fs::create_dir_all(directory)?;
    // `replace_file` never puts a new file over something, which a link that points nowhere
    // is, so enabling would fail until the user removed it by hand. Such a link is not a
    // registration anybody can lose, and the name is this program's own, so the link goes. A
    // rename that replaces would repair it too, but would also replace a file that appeared
    // meanwhile.
    if file.is_symlink() && !file.exists() {
        std::fs::remove_file(file)?;
    }
    replace_file(file, text.as_bytes(), &SystemSteps::new(), &mut |temporary| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temporary, std::fs::Permissions::from_mode(0o644))?;
        }
        #[cfg(not(unix))]
        let _ = temporary;
        Ok(())
    })
}

#[cfg(any(not(any(target_os = "linux", target_os = "macos", windows)), test))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "(start at login): expected Linux with systemd, macOS or Windows | received: {}",
            std::env::consts::OS
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where nothing of a service manager restarts the agent there is nothing to stop. (On
    /// Linux the call would reach this machine's real user manager, so it is not made here;
    /// `systemd::tests` runs the stop against a recording `systemctl`.)
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn nothing_is_stopped_where_no_service_manager_restarts_the_agent() {
        assert!(!stop_registered_agent().unwrap(), "(stop_registered_agent): expected false");
    }

    #[test]
    fn state_says_what_is_registered() {
        assert_eq!(AutostartState::NotRegistered.to_string(), "not registered");
        let registered = AutostartState::Registered { program: PathBuf::from("agent") };
        assert_eq!(registered.to_string(), "registered for agent");
        let waiting = AutostartState::NeedsApproval { program: PathBuf::from("agent") };
        assert_eq!(waiting.to_string(), "registered for agent, waiting for approval");
    }

    #[test]
    fn a_registered_program_with_no_file_is_missing() {
        let cases = [
            (AutostartState::NotRegistered, None),
            (AutostartState::Registered { program: PathBuf::from("present-agent") }, None),
            (
                AutostartState::Registered { program: PathBuf::from("gone-agent") },
                Some(Path::new("gone-agent")),
            ),
            (
                AutostartState::NeedsApproval { program: PathBuf::from("gone-agent") },
                Some(Path::new("gone-agent")),
            ),
        ];
        for (state, expected) in cases {
            assert_eq!(
                state.missing_program(|path| path == Path::new("present-agent")),
                expected,
                "(missing program of {state:?}): expected {expected:?}"
            );
        }
    }

    /// Regression: a registration file that could not be put in place left its temporary file
    /// behind.
    #[test]
    fn a_registration_file_is_replaced_whole_and_a_failure_leaves_nothing() {
        let scratch = crate::scratch_directory::ScratchDirectory::new("autostart-write");
        let directory = scratch.path().join("units");
        let file = directory.join("agent.service");
        let names = || {
            let entries = std::fs::read_dir(&directory).unwrap();
            entries.map(|entry| entry.unwrap().file_name()).collect::<Vec<_>>()
        };
        for text in ["first", "second"] {
            write_through_temporary(&directory, &file, text).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), text, "({text}): the file");
            assert_eq!(names(), ["agent.service"], "({text}): expected the file alone");
        }

        std::fs::remove_file(&file).unwrap();
        // No file takes the place of a directory that holds something.
        std::fs::create_dir_all(file.join("drop-in")).unwrap();
        let written = write_through_temporary(&directory, &file, "third");
        assert!(written.is_err(), "(over a directory): expected an error | received: {written:?}");
        assert_eq!(names(), ["agent.service"], "(after the failure): expected no temporary file");
    }

    /// Regression: a registration file that was a link to nothing made every later enable
    /// fail.
    #[cfg(unix)]
    #[test]
    fn a_registration_file_that_is_a_link_to_nothing_is_replaced() {
        let scratch = crate::scratch_directory::ScratchDirectory::created("autostart-link");
        let file = scratch.path().join("agent.service");
        let gone = scratch.path().join("gone.service");
        std::os::unix::fs::symlink(&gone, &file).unwrap();

        let written = write_through_temporary(scratch.path(), &file, "unit");

        assert!(
            written.is_ok(),
            "(over a dangling link): expected it written | received: {written:?}"
        );
        assert!(!file.is_symlink(), "(agent.service): expected a file | received: a link");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "unit");
        assert!(!gone.exists(), "(what the link named): expected nothing made there");
    }

    #[test]
    fn unsupported_names_the_system() {
        let error = unsupported();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            format!(
                "(start at login): expected Linux with systemd, macOS or Windows | received: {}",
                std::env::consts::OS
            )
        );
    }

    /// The real registration of this machine is read, never changed. macOS is left out:
    /// reading it there would ask launchd about the developer's own agent.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn status_reads_the_real_registration() {
        // A machine without a user manager, such as a container, has no state to read.
        let result = status();
        #[cfg(windows)]
        assert!(result.is_ok(), "(autostart status): expected a state | received: {result:?}");
        #[cfg(target_os = "linux")]
        drop(result);
    }
}
