// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux: systemd user services, written as unit files under
//! `~/.config/systemd/user` and driven with `systemctl --user`.
//!
//! A [`UserService`] describes one service as data: its name, the program and arguments it
//! runs, its environment and the exit statuses that must not restart it. [`install`]
//! writes its unit file, enables it and starts it; [`state`], [`is_active`] and [`remove`]
//! read and undo that. The agent's own registration in [`super`] is one such service; the
//! WSL listener is another.
//!
//! The unit text is built on every system, so it can be checked anywhere. The functions
//! that talk to `systemctl` fail with [`io::ErrorKind::Unsupported`] outside Linux.
//!
//! ```
//! use chaveiro_platform::autostart::systemd::{FinalExitStatus, RestartPacing, UserService};
//!
//! let service = UserService {
//!     name: "example.service".to_owned(),
//!     description: "An example".to_owned(),
//!     program: "/opt/example/bin/example".into(),
//!     arguments: vec!["--socket".to_owned(), "/run/user/1000/example.sock".to_owned()],
//!     environment: vec![("EXAMPLE_MODE".to_owned(), "quiet".to_owned())],
//!     final_exit_statuses: vec![FinalExitStatus {
//!         status: 2,
//!         meaning: "the command line was not understood".to_owned(),
//!     }],
//!     restart_pacing: Some(RestartPacing { delay_seconds: 5, starts: 10, window_seconds: 120 }),
//! };
//! let text = service.unit_text()?;
//! assert!(text.contains(
//!     "ExecStart=\"/opt/example/bin/example\" \"--socket\" \"/run/user/1000/example.sock\"\n"
//! ));
//! assert!(text.contains("Environment=\"EXAMPLE_MODE=quiet\"\n"));
//! assert!(text.contains("StartLimitBurst=10\n") && text.contains("RestartSec=5\n"));
//! # Ok::<(), std::io::Error>(())
//! ```

// The unit text and the escaping are built and tested on every system; the parts that run
// `systemctl` are used on Linux only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{invalid_input, write_through_temporary};

/// Where the project documents itself, for the `Documentation=` line of every unit.
const DOCUMENTATION: &str = "https://github.com/chaveiro-rs/chaveiro";

/// A systemd user service, as data. [`UserService::unit_text`] renders it.
///
/// Every service starts with `default.target`, which is reached at every login on every
/// system, and restarts after a failure unless it exits with one of
/// [`final_exit_statuses`](Self::final_exit_statuses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserService {
    /// The unit's file name, which is also its name for `systemctl`, such as
    /// `chaveiro-agent.service`.
    pub name: String,
    /// One line for `systemctl status` and the journal.
    pub description: String,
    /// The program to run. It should be absolute: the user manager does not search the
    /// login shell's `PATH`.
    pub program: PathBuf,
    /// The arguments after the program, each passed as written.
    pub arguments: Vec<String>,
    /// Variables to set for the program, as name and value, in this order.
    pub environment: Vec<(String, String)>,
    /// Exit statuses after which systemd must not restart the program, because a restart
    /// would only fail again the same way.
    pub final_exit_statuses: Vec<FinalExitStatus>,
    /// How fast and how often systemd restarts the program after a failure. `None` keeps
    /// systemd's defaults: a restart 100 ms later, at most 5 starts in 10 seconds.
    pub restart_pacing: Option<RestartPacing>,
}

/// How systemd paces the restarts of a failing service: a pause before each, and a limit
/// on starts within a window, after which the service stays failed until started again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartPacing {
    /// Seconds between a failure and the restart (`RestartSec=`).
    pub delay_seconds: u32,
    /// Starts allowed within [`window_seconds`](Self::window_seconds) (`StartLimitBurst=`).
    pub starts: u32,
    /// The window the starts are counted in (`StartLimitIntervalSec=`).
    pub window_seconds: u32,
}

/// An exit status that ends a service for good, and what it means. The meaning becomes a
/// comment in the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalExitStatus {
    /// The exit status.
    pub status: u8,
    /// Why the program exits with it, such as `the command line was not understood`.
    pub meaning: String,
}

/// What [`install`] does when the service already runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnInstall {
    /// Start the service only if it is stopped: a running copy keeps running as it is.
    StartIfStopped,
    /// Restart the service, so a changed unit takes effect now.
    Restart,
}

/// What [`remove`] does with a running service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnRemove {
    /// Leave it running until it exits or the user logs out.
    KeepRunning,
    /// Stop it.
    Stop,
}

/// Whether a user service is installed, and what it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserServiceState {
    /// There is no unit file.
    NotInstalled,
    /// The unit file exists.
    Installed {
        /// The program its `ExecStart=` line runs.
        program: PathBuf,
        /// The arguments after the program.
        arguments: Vec<String>,
        /// Whether systemd starts it at login.
        enabled: bool,
    },
}

impl UserService {
    /// The text of the unit file.
    ///
    /// The program, every argument and every environment value are quoted, with `%`
    /// doubled where systemd would expand a specifier and `$` doubled where it would expand
    /// a variable, so each reaches the program exactly as given.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a name that is not a service name, an
    /// environment variable name that is not one, or any value that is not UTF-8 or holds
    /// a control character: a unit file can hold neither.
    pub fn unit_text(&self) -> io::Result<String> {
        check_service_name(&self.name)?;
        let name = &self.name;
        let description = escape_specifiers(&format!("description of {name}"), &self.description)?;
        let program = self.program.to_str().ok_or_else(|| {
            invalid_input(format!(
                "(program of {name}): expected UTF-8 text without control characters | \
                 received: {}",
                self.program.display()
            ))
        })?;
        let mut exec_start = quote_exec_argument(&format!("program of {name}"), program)?;
        for (position, argument) in self.arguments.iter().enumerate() {
            exec_start.push(' ');
            exec_start.push_str(&quote_exec_argument(
                &format!("argument {} of {name}", position + 1),
                argument,
            )?);
        }
        let mut environment = String::new();
        for (variable, value) in &self.environment {
            environment.push_str("Environment=");
            environment.push_str(&quote_environment_assignment(name, variable, value)?);
            environment.push('\n');
        }
        let mut final_exits = String::new();
        if !self.final_exit_statuses.is_empty() {
            let mut meanings = Vec::new();
            let mut statuses = Vec::new();
            for FinalExitStatus { status, meaning } in &self.final_exit_statuses {
                refuse_control_characters(&format!("meaning of exit status {status}"), meaning)?;
                meanings.push(format!("{status}: {meaning}."));
                statuses.push(status.to_string());
            }
            final_exits = format!(
                "# {}\nRestartPreventExitStatus={}\n",
                meanings.join(" "),
                statuses.join(" ")
            );
        }
        // The start limit belongs to [Unit], the pause between restarts to [Service].
        let (start_limit, restart_delay) = self.restart_pacing.map_or_else(
            || (String::new(), String::new()),
            |pacing| {
                (
                    format!(
                        "StartLimitIntervalSec={}\nStartLimitBurst={}\n",
                        pacing.window_seconds, pacing.starts
                    ),
                    format!("RestartSec={}\n", pacing.delay_seconds),
                )
            },
        );
        // `default.target` is reached at every login, on every system. `graphical-session.target`
        // would hand the program the session's display, but a plain window manager and WSL never
        // start it, and `ssh` needs the agent there too. The agent finds the display by itself
        // when a dialog is due.
        Ok(format!(
            "[Unit]
Description={description}
Documentation={DOCUMENTATION}
{start_limit}
[Service]
ExecStart={exec_start}
{environment}Restart=on-failure
{restart_delay}{final_exits}
[Install]
WantedBy=default.target
"
        ))
    }
}

/// Refuses a service name `systemctl` would not take, or one that would leave the unit
/// directory: letters, digits and `:-_.@`, ending in `.service`.
fn check_service_name(name: &str) -> io::Result<()> {
    let allowed =
        |character: char| character.is_ascii_alphanumeric() || ":-_.@".contains(character);
    let stem = name.strip_suffix(".service").unwrap_or_default();
    if !stem.is_empty() && !stem.starts_with('.') && stem.chars().all(allowed) {
        return Ok(());
    }
    Err(invalid_input(format!(
        "(service name): expected <name>.service with letters, digits and :-_.@ in the name | \
         received: {name}"
    )))
}

fn refuse_control_characters<'a>(what: &str, text: &'a str) -> io::Result<&'a str> {
    if text.chars().any(char::is_control) {
        return Err(invalid_input(format!(
            "({what}): expected UTF-8 text without control characters | received: {text}"
        )));
    }
    Ok(text)
}

/// `text` with `%` doubled, for a line where systemd expands specifiers but nothing else.
fn escape_specifiers(what: &str, text: &str) -> io::Result<String> {
    Ok(refuse_control_characters(what, text)?.replace('%', "%%"))
}

/// `text` in double quotes, with `\` and `"` escaped for the quoting and every character
/// of `doubled` doubled so systemd does not expand it.
fn quote(what: &str, text: &str, doubled: &[char]) -> io::Result<String> {
    let text = refuse_control_characters(what, text)?;
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        if character == '\\' || character == '"' {
            quoted.push('\\');
        } else if doubled.contains(&character) {
            quoted.push(character);
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted)
}

/// One word of `ExecStart=`, where systemd expands both `%` specifiers and `$` variables.
fn quote_exec_argument(what: &str, text: &str) -> io::Result<String> {
    quote(what, text, &['%', '$'])
}

/// One `NAME=value` word of `Environment=`. systemd expands `%` specifiers there but takes
/// `$` as it is, so only `%` is doubled.
fn quote_environment_assignment(service: &str, variable: &str, value: &str) -> io::Result<String> {
    let mut characters = variable.chars();
    let valid_name =
        characters.next().is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
            && characters.all(|character| character == '_' || character.is_ascii_alphanumeric());
    if !valid_name {
        return Err(invalid_input(format!(
            "(environment variable of {service}): expected a name of letters, digits and _ \
             that does not start with a digit | received: {variable}"
        )));
    }
    quote(&format!("value of {variable} for {service}"), &format!("{variable}={value}"), &['%'])
}

/// The words of the `ExecStart=` line of `unit`, undoing [`quote_exec_argument`]. An
/// unquoted word is read up to the next space; a lone `%` or `$` in it is a specifier or
/// a variable this cannot resolve, and makes the line unreadable.
fn command_in_unit(unit: &str) -> Option<Vec<String>> {
    let value = unit.lines().find_map(|line| line.trim().strip_prefix("ExecStart="))?;
    let mut words = Vec::new();
    let mut characters = value.chars().peekable();
    loop {
        while characters.next_if(|character| *character == ' ' || *character == '\t').is_some() {}
        let Some(first) = characters.next() else { break };
        let quoted = first == '"';
        let mut word = String::new();
        let mut pending = (!quoted).then_some(first);
        loop {
            let Some(character) = pending.take().or_else(|| characters.next()) else {
                // A quote that never closes is not a word.
                if quoted {
                    return None;
                }
                break;
            };
            match character {
                '"' if quoted => break,
                ' ' | '\t' if !quoted => break,
                '\\' if quoted => word.push(characters.next()?),
                '%' | '$' => {
                    // A doubled specifier stands for itself.
                    if characters.next()? != character {
                        return None;
                    }
                    word.push(character);
                }
                _ => word.push(character),
            }
        }
        words.push(word);
    }
    (!words.is_empty()).then_some(words)
}

/// Where systemd looks for the user's own units: `$XDG_CONFIG_HOME/systemd/user`, or
/// `~/.config/systemd/user`. Relative values are ignored, as the XDG rules say.
fn unit_directory(variable: &dyn Fn(&str) -> Option<OsString>) -> io::Result<PathBuf> {
    let absolute = |name: &str| variable(name).map(PathBuf::from).filter(|path| path.is_absolute());
    absolute("XDG_CONFIG_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".config")))
        .map(|config| config.join("systemd").join("user"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "(systemd user unit directory): expected an absolute XDG_CONFIG_HOME or HOME \
                 | received: neither",
            )
        })
}

/// What a `systemctl` run printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceManagerOutput {
    pub(crate) success: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Runs `systemctl --user` with the given arguments. A trait so tests record the calls
/// instead of changing the user manager.
pub(crate) trait ServiceManager {
    /// # Errors
    ///
    /// The error from starting `systemctl`, such as [`io::ErrorKind::NotFound`].
    fn run(&self, arguments: &[&str]) -> io::Result<ServiceManagerOutput>;
}

/// The real `systemctl --user`.
pub(crate) struct Systemctl;

impl ServiceManager for Systemctl {
    fn run(&self, arguments: &[&str]) -> io::Result<ServiceManagerOutput> {
        let output =
            Command::new("systemctl").arg("--user").args(arguments).output().map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "(systemctl): expected the systemd command on PATH | received: {error}"
                    ),
                )
            })?;
        Ok(ServiceManagerOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Runs `arguments` and fails unless `systemctl` reports success.
fn run_checked(manager: &dyn ServiceManager, arguments: &[&str]) -> io::Result<()> {
    let output = manager.run(arguments)?;
    if output.success {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "(systemctl --user {}): expected success | received: {}",
        arguments.join(" "),
        output.stderr.trim()
    )))
}

/// Runs a `systemctl` query that prints one word whatever its exit status, such as
/// `is-enabled`, which exits 1 for a disabled unit. No word at all means systemctl could
/// not ask, such as with no user manager.
fn query_word(
    manager: &dyn ServiceManager,
    arguments: &[&str],
    expected: &str,
) -> io::Result<String> {
    let output = manager.run(arguments)?;
    let answer = output.stdout.trim();
    if answer.is_empty() {
        return Err(io::Error::other(format!(
            "(systemctl --user {}): expected {expected} | received: {}",
            arguments.join(" "),
            output.stderr.trim()
        )));
    }
    Ok(answer.to_owned())
}

/// The user's unit directory and the manager that loads it.
pub(crate) struct UserUnits<M> {
    directory: PathBuf,
    manager: M,
}

impl UserUnits<Systemctl> {
    /// The units of the user this process runs as.
    #[cfg(target_os = "linux")]
    pub(crate) fn for_current_user() -> io::Result<Self> {
        Ok(Self::new(unit_directory(&|name| std::env::var_os(name))?, Systemctl))
    }
}

impl<M: ServiceManager> UserUnits<M> {
    pub(crate) fn new(directory: PathBuf, manager: M) -> Self {
        Self { directory, manager }
    }

    fn unit_file(&self, name: &str) -> io::Result<PathBuf> {
        check_service_name(name)?;
        Ok(self.directory.join(name))
    }

    /// Whether the unit file exists, what it runs and whether systemd says it is enabled.
    pub(crate) fn state(&self, name: &str) -> io::Result<UserServiceState> {
        let unit_file = self.unit_file(name)?;
        let unit = match fs::read_to_string(&unit_file) {
            Ok(unit) => unit,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(UserServiceState::NotInstalled);
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "({}): expected a readable unit file | received: {error}",
                        unit_file.display()
                    ),
                ));
            }
        };
        let enabled =
            query_word(&self.manager, &["is-enabled", name], "enabled, disabled or another state")?
                == "enabled";
        let mut words = command_in_unit(&unit).unwrap_or_default().into_iter();
        let Some(program) = words.next() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "({}): expected an ExecStart= line with a program | received: none",
                    unit_file.display()
                ),
            ));
        };
        Ok(UserServiceState::Installed {
            program: PathBuf::from(program),
            arguments: words.collect(),
            enabled,
        })
    }

    /// Whether systemd says the service runs now.
    pub(crate) fn is_active(&self, name: &str) -> io::Result<bool> {
        check_service_name(name)?;
        // `is-active` exits 3 for a stopped unit, so its answer is the printed word too.
        Ok(query_word(&self.manager, &["is-active", name], "active, inactive or another state")?
            == "active")
    }

    /// Stops the service `name` so that systemd does not start it again (`Restart=` restarts
    /// a process that was killed, and an update replaces the program under it). Returns false
    /// when there is no unit file, so nothing of systemd's runs it. It stays enabled: it
    /// starts at the next login, or when [`Self::install`] starts it.
    pub(crate) fn stop(&self, name: &str) -> io::Result<bool> {
        if !self.unit_file(name)?.exists() {
            return Ok(false);
        }
        // Stopping a unit that is not running succeeds, so there is no look first: one that
        // is waiting to be restarted after a failure is "activating", not "active".
        run_checked(&self.manager, &["stop", name])?;
        Ok(true)
    }

    /// Starts the service `name` as its unit file is, when it is enabled and its command is
    /// `program` with arguments `accepts` takes. Returns false, with nothing started, for any
    /// other unit.
    pub(crate) fn start_running(
        &self,
        name: &str,
        program: &Path,
        accepts: &dyn Fn(&[String]) -> bool,
    ) -> io::Result<bool> {
        let Ok(UserServiceState::Installed {
            program: unit_program,
            arguments: given,
            enabled: true,
        }) = self.state(name)
        else {
            return Ok(false);
        };
        // The unit can name a link to the program.
        let same_program = unit_program == program
            || fs::canonicalize(&unit_program)
                .is_ok_and(|unit| fs::canonicalize(program).is_ok_and(|other| unit == other));
        if !same_program || !accepts(&given) {
            return Ok(false);
        }
        run_checked(&self.manager, &["start", name])?;
        Ok(true)
    }

    /// Writes the unit of `service`, then enables and starts it.
    pub(crate) fn install(&self, service: &UserService, on_install: OnInstall) -> io::Result<()> {
        let text = service.unit_text()?;
        let unit_file = self.unit_file(&service.name)?;
        let name = service.name.as_str();
        let existed = unit_file.exists();
        self.write_unit(&unit_file, &text)?;
        let loaded =
            run_checked(&self.manager, &["daemon-reload"]).and_then(|()| match on_install {
                OnInstall::StartIfStopped => run_checked(&self.manager, &["enable", "--now", name]),
                OnInstall::Restart => run_checked(&self.manager, &["enable", name]),
            });
        if let Err(error) = loaded {
            // A unit file nobody could load would read as half an installation. One that was
            // there before stays: the next install replaces it anyway.
            if !existed {
                let _ = fs::remove_file(&unit_file);
            }
            return Err(error);
        }
        if on_install == OnInstall::Restart {
            // The unit is installed and enabled by now. A start that fails leaves it so:
            // the journal says why, and a later install or remove picks it up.
            run_checked(&self.manager, &["restart", name])?;
        }
        Ok(())
    }

    /// Disables the unit and removes its file. Returns false when there was no unit file.
    pub(crate) fn remove(&self, name: &str, on_remove: OnRemove) -> io::Result<bool> {
        let unit_file = self.unit_file(name)?;
        if !unit_file.exists() {
            return Ok(false);
        }
        match on_remove {
            OnRemove::KeepRunning => run_checked(&self.manager, &["disable", name])?,
            OnRemove::Stop => run_checked(&self.manager, &["disable", "--now", name])?,
        }
        fs::remove_file(&unit_file).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "({}): expected to remove the unit file | received: {error}",
                    unit_file.display()
                ),
            )
        })?;
        run_checked(&self.manager, &["daemon-reload"])?;
        Ok(true)
    }

    /// Writes the unit file with mode 0644 through a temporary file, so a reader never
    /// sees half of it.
    fn write_unit(&self, unit_file: &Path, text: &str) -> io::Result<()> {
        write_through_temporary(&self.directory, unit_file, text).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "({}): expected to write the unit file | received: {error}",
                    unit_file.display()
                ),
            )
        })
    }
}

/// The error of every `systemctl` function outside Linux.
#[cfg(any(not(target_os = "linux"), test))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "(systemd user service): expected Linux with systemd | received: {}",
            std::env::consts::OS
        ),
    )
}

/// Writes the unit of `service` into the user's unit directory, replacing an earlier one,
/// reloads the user manager and enables the service. `on_install` says whether a copy that
/// already runs keeps running or restarts with the new unit.
///
/// A new unit file that systemd could not load is removed again.
///
/// # Errors
///
/// What [`UserService::unit_text`] refuses; the system's error when the unit cannot be
/// written; a message naming the `systemctl` command that failed and what it printed, such
/// as `Failed to connect to bus` without a user manager; [`io::ErrorKind::Unsupported`]
/// outside Linux.
pub fn install(service: &UserService, on_install: OnInstall) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        UserUnits::for_current_user()?.install(service, on_install)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (service, on_install);
        Err(unsupported())
    }
}

/// Whether the user service `name`, such as `chaveiro-agent.service`, is installed, what it
/// runs and whether it starts at login.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a name that is not a service name; the system's
/// error when the unit file cannot be read; [`io::ErrorKind::InvalidData`] for a unit
/// without a readable `ExecStart=` line; a message naming `systemctl` when it cannot answer;
/// [`io::ErrorKind::Unsupported`] outside Linux.
pub fn state(name: &str) -> io::Result<UserServiceState> {
    #[cfg(target_os = "linux")]
    {
        UserUnits::for_current_user()?.state(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(unsupported())
    }
}

/// Whether the user service `name` runs now.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a name that is not a service name; a message naming
/// `systemctl` when it cannot answer; [`io::ErrorKind::Unsupported`] outside Linux.
pub fn is_active(name: &str) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        UserUnits::for_current_user()?.is_active(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(unsupported())
    }
}

/// Stops the user service `name`, which stays enabled. Returns false when it has no unit
/// file.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a name that is not a service name; a message naming
/// the `systemctl` command that failed; [`io::ErrorKind::Unsupported`] outside Linux.
pub fn stop(name: &str) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        UserUnits::for_current_user()?.stop(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(unsupported())
    }
}

/// Starts the user service `name` without changing its unit, when it is enabled and runs
/// `program` with arguments `accepts` takes. Returns false, with nothing started, when it is
/// not so.
///
/// # Errors
///
/// A message naming the `systemctl` command that failed; [`io::ErrorKind::Unsupported`]
/// outside Linux.
pub fn start_running(
    name: &str,
    program: &Path,
    accepts: &dyn Fn(&[String]) -> bool,
) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        UserUnits::for_current_user()?.start_running(name, program, accepts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (name, program, accepts);
        Err(unsupported())
    }
}

/// Disables the user service `name` and removes its unit file. `on_remove` says whether a
/// running copy keeps running or stops. Returns false when there was no unit file.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a name that is not a service name; a message naming
/// the `systemctl` command that failed; the system's error when the file cannot be removed;
/// [`io::ErrorKind::Unsupported`] outside Linux.
pub fn remove(name: &str, on_remove: OnRemove) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        UserUnits::for_current_user()?.remove(name, on_remove)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (name, on_remove);
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::autostart::{AGENT_SERVICE_NAME, agent_service};
    use crate::scratch_directory::ScratchDirectory;

    /// A `systemctl` that records each call and answers from a script: `is-enabled` prints
    /// `is_enabled`, `is-active` prints `is_active`, a command listed in `failing` fails,
    /// and `missing` makes every call fail as if the program were not installed.
    #[derive(Default)]
    pub(crate) struct RecordingServiceManager {
        calls: RefCell<Vec<String>>,
        is_enabled: &'static str,
        is_active: &'static str,
        failing: &'static [&'static str],
        missing: bool,
    }

    impl RecordingServiceManager {
        fn answering_is_enabled(is_enabled: &'static str) -> Self {
            Self { is_enabled, ..Self::default() }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl ServiceManager for &RecordingServiceManager {
        fn run(&self, arguments: &[&str]) -> io::Result<ServiceManagerOutput> {
            if self.missing {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "(systemctl): expected the systemd command on PATH | received: not found",
                ));
            }
            self.calls.borrow_mut().push(arguments.join(" "));
            let command = arguments.first().copied().unwrap_or_default();
            if self.failing.contains(&command) {
                return Ok(ServiceManagerOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: "Failed to connect to bus: No medium found\n".to_owned(),
                });
            }
            let stdout = match command {
                "is-enabled" => format!("{}\n", self.is_enabled),
                "is-active" => format!("{}\n", self.is_active),
                _ => String::new(),
            };
            Ok(ServiceManagerOutput { success: true, stdout, stderr: String::new() })
        }
    }

    /// Where a test's units go, in a scratch directory that is not there until something
    /// is written into it.
    struct ScratchUnitDirectory(ScratchDirectory);

    impl ScratchUnitDirectory {
        fn new(label: &str) -> Self {
            Self(ScratchDirectory::new(&format!("systemd-{label}")))
        }

        fn directory(&self) -> PathBuf {
            self.0.path().join("systemd").join("user")
        }

        fn unit_file(&self, name: &str) -> PathBuf {
            self.directory().join(name)
        }
    }

    /// A service with every part filled in, for the tests that are not about the agent.
    fn listener_like_service() -> UserService {
        UserService {
            name: "chaveiro-test.service".to_owned(),
            description: "chaveiro test service".to_owned(),
            program: PathBuf::from("/opt/test/listener"),
            arguments: vec!["--relay".to_owned(), "/mnt/c/Program Files/relay.exe".to_owned()],
            environment: vec![("WSL_DISTRO_NAME".to_owned(), "Ubuntu".to_owned())],
            final_exit_statuses: vec![FinalExitStatus {
                status: 3,
                meaning: "something already listens on the socket".to_owned(),
            }],
            restart_pacing: None,
        }
    }

    #[test]
    fn only_a_unit_that_runs_this_very_command_is_started_and_none_is_changed() {
        let scratch = ScratchUnitDirectory::new("start-running");
        fs::create_dir_all(scratch.directory()).unwrap();
        // As a user writes it: quoted nowhere, with a setting of their own.
        let own = |arguments: &str| {
            format!("[Service]\nNice=5\nExecStart=/opt/chaveiro-agent{arguments}\n")
        };
        let program = Path::new("/opt/chaveiro-agent");
        let default = Path::new("/home/ana/.config/chaveiro/config.toml");
        let start = |arguments: &str, is_enabled, program: &Path, file: Option<&str>| {
            let unit = own(arguments);
            fs::write(scratch.unit_file(AGENT_SERVICE_NAME), &unit).unwrap();
            let manager = RecordingServiceManager::answering_is_enabled(is_enabled);
            let started = UserUnits::new(scratch.directory(), &manager)
                .start_running(AGENT_SERVICE_NAME, program, &|given| {
                    crate::autostart::reads_configuration(given, file.map(Path::new), default)
                })
                .unwrap();
            assert_eq!(fs::read_to_string(scratch.unit_file(AGENT_SERVICE_NAME)).unwrap(), unit);
            let asked_to_start =
                manager.calls().iter().any(|call| call.ends_with("start chaveiro-agent.service"));
            assert_eq!(started, asked_to_start, "(systemctl calls): {:?}", manager.calls());
            started
        };
        let alt = Some("/home/ana/alt.toml");
        for given in [
            " --config /home/ana/alt.toml",
            " -c /home/ana/alt.toml",
            " --config=/home/ana/alt.toml",
        ] {
            assert!(start(given, "enabled", program, alt), "(the same file as{given})");
            assert!(!start(given, "enabled", program, None), "(the default file, not{given})");
            assert!(!start(given, "enabled", program, Some("/etc/other.toml")), "(not{given})");
            assert!(!start(given, "enabled", Path::new("/usr/bin/other"), alt), "(other program)");
            assert!(!start(given, "disabled", program, alt), "(a unit that is off)");
        }
        for given in [
            "",
            " --config /home/ana/.config/chaveiro/config.toml",
            " --config=/home/ana/.config/chaveiro/config.toml",
        ] {
            assert!(start(given, "enabled", program, None), "(the default file as {given:?})");
            assert!(!start(given, "enabled", program, alt), "(another file than {given:?})");
        }
        for given in [" --check", " --config", " --config /home/ana/alt.toml --check"] {
            assert!(!start(given, "enabled", program, alt), "(a command of its own:{given})");
            assert!(!start(given, "enabled", program, None), "(a command of its own:{given})");
        }
    }

    #[test]
    fn exec_argument_escapes_what_systemd_would_expand_or_split() {
        let cases = [
            ("/usr/bin/chaveiro-agent", r#""/usr/bin/chaveiro-agent""#),
            ("/opt/my apps/agent", r#""/opt/my apps/agent""#),
            ("/opt/100%/agent", r#""/opt/100%%/agent""#),
            ("/opt/$HOME/agent", r#""/opt/$$HOME/agent""#),
            (r#"/opt/"q"/agent"#, r#""/opt/\"q\"/agent""#),
            (r"/opt/back\slash", r#""/opt/back\\slash""#),
        ];
        for (path, expected) in cases {
            let quoted = quote_exec_argument("program", path).unwrap();
            assert_eq!(quoted, expected, "(ExecStart for {path:?}): expected {expected}");
            let unit = format!("[Service]\nExecStart={quoted}\n");
            assert_eq!(
                command_in_unit(&unit),
                Some(vec![path.to_owned()]),
                "(program read back from {quoted}): expected {path:?}"
            );
        }
    }

    #[test]
    fn every_argument_is_quoted_and_read_back_as_written() {
        let arguments = ["plain", "with space", "100%", "$HOME", r#"say "hi""#, r"a\b", ""];
        let service = UserService {
            arguments: arguments.iter().map(|argument| (*argument).to_owned()).collect(),
            ..listener_like_service()
        };
        let text = service.unit_text().unwrap();
        assert!(
            text.contains(
                r#"ExecStart="/opt/test/listener" "plain" "with space" "100%%" "$$HOME" "say \"hi\"" "a\\b" """#
            ),
            "(ExecStart line): expected every argument quoted and escaped | received: {text}"
        );
        let mut expected = vec!["/opt/test/listener".to_owned()];
        expected.extend(arguments.iter().map(|argument| (*argument).to_owned()));
        assert_eq!(command_in_unit(&text), Some(expected), "(words read back from {text})");
    }

    #[test]
    fn environment_values_are_quoted_without_doubling_dollar_signs() {
        // systemd takes `$` literally in `Environment=` but still expands `%`.
        let cases = [
            ("Ubuntu", r#"Environment="WSL_DISTRO_NAME=Ubuntu""#),
            ("Ubuntu 24.04", r#"Environment="WSL_DISTRO_NAME=Ubuntu 24.04""#),
            ("100%", r#"Environment="WSL_DISTRO_NAME=100%%""#),
            ("$HOME", r#"Environment="WSL_DISTRO_NAME=$HOME""#),
            (r#"a "q" b"#, r#"Environment="WSL_DISTRO_NAME=a \"q\" b""#),
            (r"back\slash", r#"Environment="WSL_DISTRO_NAME=back\\slash""#),
        ];
        for (value, expected) in cases {
            let service = UserService {
                environment: vec![("WSL_DISTRO_NAME".to_owned(), value.to_owned())],
                ..listener_like_service()
            };
            let text = service.unit_text().unwrap();
            assert!(
                text.lines().any(|line| line == expected),
                "(Environment line for {value:?}): expected {expected} | received: {text}"
            );
        }
    }

    #[test]
    fn unit_text_refuses_what_a_unit_file_cannot_hold() {
        let cases: [(UserService, &str); 6] = [
            (
                UserService { program: PathBuf::from("/opt/a\nb"), ..listener_like_service() },
                "(program of chaveiro-test.service): expected UTF-8 text without control \
                 characters | received: /opt/a\nb",
            ),
            (
                UserService { arguments: vec!["a\nb".to_owned()], ..listener_like_service() },
                "(argument 1 of chaveiro-test.service): expected UTF-8 text without control \
                 characters | received: a\nb",
            ),
            (
                UserService {
                    environment: vec![("2BAD".to_owned(), "x".to_owned())],
                    ..listener_like_service()
                },
                "(environment variable of chaveiro-test.service): expected a name of letters, \
                 digits and _ that does not start with a digit | received: 2BAD",
            ),
            (
                UserService {
                    environment: vec![("NAME".to_owned(), "a\rb".to_owned())],
                    ..listener_like_service()
                },
                "(value of NAME for chaveiro-test.service): expected UTF-8 text without control \
                 characters | received: NAME=a\rb",
            ),
            (
                UserService { description: "two\nlines".to_owned(), ..listener_like_service() },
                "(description of chaveiro-test.service): expected UTF-8 text without control \
                 characters | received: two\nlines",
            ),
            (
                UserService { name: "../escape.service".to_owned(), ..listener_like_service() },
                "(service name): expected <name>.service with letters, digits and :-_.@ in the \
                 name | received: ../escape.service",
            ),
        ];
        for (service, expected) in cases {
            let error = service.unit_text().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn service_names_are_checked() {
        for good in ["chaveiro-agent.service", "a.b_c:d@e.service"] {
            assert!(check_service_name(good).is_ok(), "(service name {good}): expected accepted");
        }
        for bad in ["", ".service", "agent", "a/b.service", ".hidden.service", "a b.service"] {
            assert!(check_service_name(bad).is_err(), "(service name {bad:?}): expected refused");
        }
    }

    #[test]
    fn words_are_read_from_unquoted_and_refused_from_broken_lines() {
        assert_eq!(
            command_in_unit("ExecStart=/usr/bin/agent --flag  \"two words\""),
            Some(vec!["/usr/bin/agent".to_owned(), "--flag".to_owned(), "two words".to_owned()])
        );
        for broken in
            ["", "[Service]\n", "ExecStart=\"/never/closed", "ExecStart=/a%b", "ExecStart="]
        {
            assert_eq!(command_in_unit(broken), None, "(unit {broken:?}): expected no command");
        }
    }

    /// The agent's unit, byte for byte. Users compare it with what they wrote by hand, and a
    /// change here changes every installed agent at its next `autostart enable`.
    #[test]
    fn agent_unit_text_is_unchanged() {
        let text = agent_service(Path::new("/usr/bin/chaveiro-agent")).unit_text().unwrap();
        assert_eq!(
            text,
            "[Unit]
Description=chaveiro SSH agent
Documentation=https://github.com/chaveiro-rs/chaveiro

[Service]
ExecStart=\"/usr/bin/chaveiro-agent\"
Restart=on-failure
# 2: the command line was not understood. 3: another agent already serves this user.
RestartPreventExitStatus=2 3

[Install]
WantedBy=default.target
"
        );
        // A session without `graphical-session.target` must not keep the agent from starting.
        assert!(
            !text.contains("graphical-session.target"),
            "(unit text): expected no tie to the graphical session | received: {text}"
        );
    }

    #[test]
    fn a_service_without_final_exits_or_environment_has_neither_line() {
        let service = UserService {
            environment: Vec::new(),
            final_exit_statuses: Vec::new(),
            ..listener_like_service()
        };
        let text = service.unit_text().unwrap();
        for absent in ["Environment=", "RestartPreventExitStatus=", "#"] {
            assert!(!text.contains(absent), "(unit text): expected no {absent} | received: {text}");
        }
        assert!(text.contains("Restart=on-failure\n\n[Install]"), "received: {text}");
    }

    #[test]
    fn restart_pacing_puts_the_start_limit_in_unit_and_the_delay_in_service() {
        let service = UserService {
            restart_pacing: Some(RestartPacing {
                delay_seconds: 5,
                starts: 10,
                window_seconds: 120,
            }),
            ..listener_like_service()
        };
        let text = service.unit_text().unwrap();
        let (unit, rest) = text.split_once("[Service]").unwrap();
        let (service_section, _) = rest.split_once("[Install]").unwrap();
        for line in ["StartLimitIntervalSec=120", "StartLimitBurst=10"] {
            assert!(
                unit.lines().any(|candidate| candidate == line),
                "([Unit]): expected {line} | received: {unit}"
            );
        }
        assert!(
            service_section.contains("Restart=on-failure\nRestartSec=5\n# 3:"),
            "([Service]): expected RestartSec=5 after Restart= | received: {service_section}"
        );
    }

    #[test]
    fn unit_directory_prefers_xdg_config_home_and_ignores_relative_values() {
        type Variables<'a> = &'a [(&'a str, &'a str)];
        let cases: [(Variables<'_>, Option<&str>); 4] = [
            (&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")], Some("/x/systemd/user")),
            (&[("XDG_CONFIG_HOME", "relative"), ("HOME", "/h")], Some("/h/.config/systemd/user")),
            (&[("HOME", "/h")], Some("/h/.config/systemd/user")),
            (&[("HOME", "")], None),
        ];
        for (variables, expected) in cases {
            let lookup = |name: &str| {
                variables.iter().find(|(key, _)| *key == name).map(|(_, value)| value.into())
            };
            let result = unit_directory(&lookup);
            // `is_absolute` on Windows wants a drive, so compare only where `/x` is absolute.
            if cfg!(unix) {
                assert_eq!(
                    result.as_ref().ok(),
                    expected.map(PathBuf::from).as_ref(),
                    "(unit directory for {variables:?}): expected {expected:?} | received: {result:?}"
                );
            } else if expected.is_none() {
                assert!(result.is_err(), "(unit directory for {variables:?}): expected an error");
            }
        }
    }

    #[test]
    fn enable_writes_the_unit_then_reloads_and_starts_it() {
        let scratch = ScratchUnitDirectory::new("enable");
        let manager = RecordingServiceManager::answering_is_enabled("enabled");
        let units = UserUnits::new(scratch.directory(), &manager);
        assert_eq!(units.state(AGENT_SERVICE_NAME).unwrap(), UserServiceState::NotInstalled);

        let agent = agent_service(Path::new("/opt/chaveiro/chaveiro-agent"));
        units.install(&agent, OnInstall::StartIfStopped).unwrap();
        assert_eq!(
            manager.calls(),
            ["daemon-reload", "enable --now chaveiro-agent.service"],
            "(systemctl calls of enable): expected a reload, then enable --now"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unit_file = scratch.unit_file(AGENT_SERVICE_NAME);
            let mode = fs::metadata(unit_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "(unit file mode): expected 0644 | received: {mode:o}");
        }
        assert_eq!(
            units.state(AGENT_SERVICE_NAME).unwrap(),
            UserServiceState::Installed {
                program: PathBuf::from("/opt/chaveiro/chaveiro-agent"),
                arguments: Vec::new(),
                enabled: true,
            }
        );
    }

    #[test]
    fn install_with_restart_replaces_a_running_service() {
        let scratch = ScratchUnitDirectory::new("restart");
        let manager = RecordingServiceManager::answering_is_enabled("enabled");
        let units = UserUnits::new(scratch.directory(), &manager);
        let first = listener_like_service();
        units.install(&first, OnInstall::Restart).unwrap();
        let moved = UserService {
            arguments: vec!["--socket".to_owned(), "/run/elsewhere.sock".to_owned()],
            ..listener_like_service()
        };
        units.install(&moved, OnInstall::Restart).unwrap();
        assert_eq!(
            manager.calls(),
            [
                "daemon-reload",
                "enable chaveiro-test.service",
                "restart chaveiro-test.service",
                "daemon-reload",
                "enable chaveiro-test.service",
                "restart chaveiro-test.service",
            ],
            "(systemctl calls of two installs): expected reload, enable and restart each time"
        );
        assert_eq!(
            fs::read_to_string(scratch.unit_file("chaveiro-test.service")).unwrap(),
            moved.unit_text().unwrap(),
            "(unit file after the second install): expected the second unit"
        );
        assert_eq!(
            units.state("chaveiro-test.service").unwrap(),
            UserServiceState::Installed {
                program: PathBuf::from("/opt/test/listener"),
                arguments: moved.arguments,
                enabled: true,
            }
        );
    }

    #[test]
    fn a_failed_restart_keeps_the_installed_unit_and_names_the_command() {
        let scratch = ScratchUnitDirectory::new("failed-restart");
        let manager = RecordingServiceManager { failing: &["restart"], ..Default::default() };
        let units = UserUnits::new(scratch.directory(), &manager);
        let error = units.install(&listener_like_service(), OnInstall::Restart).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(systemctl --user restart chaveiro-test.service): expected success | received: \
             Failed to connect to bus: No medium found"
        );
        assert!(
            scratch.unit_file("chaveiro-test.service").exists(),
            "(unit file after a failed restart): expected it kept, enabled, for the journal to explain"
        );
    }

    #[test]
    fn a_unit_systemd_calls_disabled_is_installed_but_not_enabled() {
        let scratch = ScratchUnitDirectory::new("disabled");
        let manager = RecordingServiceManager::answering_is_enabled("disabled");
        let units = UserUnits::new(scratch.directory(), &manager);
        units.install(&agent_service(Path::new("/opt/agent")), OnInstall::StartIfStopped).unwrap();
        assert!(
            matches!(
                units.state(AGENT_SERVICE_NAME).unwrap(),
                UserServiceState::Installed { enabled: false, .. }
            ),
            "(state of a disabled unit): expected installed, not enabled"
        );
    }

    #[test]
    fn is_active_reads_the_printed_word() {
        for (answer, expected) in [("active", true), ("inactive", false), ("failed", false)] {
            let manager = RecordingServiceManager { is_active: answer, ..Default::default() };
            let units = UserUnits::new(PathBuf::from("/unused"), &manager);
            assert_eq!(
                units.is_active("chaveiro-test.service").unwrap(),
                expected,
                "(is-active answering {answer}): expected {expected}"
            );
        }
        let silent = RecordingServiceManager::default();
        let error = UserUnits::new(PathBuf::from("/unused"), &silent)
            .is_active("chaveiro-test.service")
            .unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(systemctl --user is-active chaveiro-test.service): expected active, inactive"
            ),
            "received: {error}"
        );
    }

    #[test]
    fn stop_runs_systemctl_stop_only_for_a_unit_that_exists() {
        let scratch = ScratchUnitDirectory::new("stop");
        let manager = RecordingServiceManager::default();
        let units = UserUnits::new(scratch.directory(), &manager);
        assert!(
            !units.stop(AGENT_SERVICE_NAME).unwrap(),
            "(stop with no unit file): expected false"
        );
        assert!(manager.calls().is_empty(), "(stop with no unit file): expected no systemctl call");

        units.install(&agent_service(Path::new("/opt/agent")), OnInstall::StartIfStopped).unwrap();
        let before = manager.calls().len();
        assert!(
            units.stop(AGENT_SERVICE_NAME).unwrap(),
            "(stop of an installed unit): expected true"
        );
        assert_eq!(
            manager.calls().split_off(before),
            [format!("stop {AGENT_SERVICE_NAME}")],
            "(systemctl calls of stop): expected only a stop, which leaves the unit enabled"
        );
    }

    #[test]
    fn a_stop_that_systemctl_refuses_is_an_error_naming_the_command() {
        let scratch = ScratchUnitDirectory::new("stop-fails");
        let ok = RecordingServiceManager::default();
        UserUnits::new(scratch.directory(), &ok)
            .install(&agent_service(Path::new("/opt/agent")), OnInstall::StartIfStopped)
            .unwrap();
        let refusing = RecordingServiceManager { failing: &["stop"], ..Default::default() };
        let error =
            UserUnits::new(scratch.directory(), &refusing).stop(AGENT_SERVICE_NAME).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("(systemctl --user stop chaveiro-agent.service): expected success"),
            "(stop refused): expected the command named | received: {error}"
        );
    }

    #[test]
    fn remove_keeping_the_service_running_only_disables_it() {
        let scratch = ScratchUnitDirectory::new("disable");
        let manager = RecordingServiceManager::answering_is_enabled("enabled");
        let units = UserUnits::new(scratch.directory(), &manager);
        assert!(
            !units.remove(AGENT_SERVICE_NAME, OnRemove::KeepRunning).unwrap(),
            "(remove with no unit): expected false"
        );
        assert!(manager.calls().is_empty(), "(remove with no unit): expected no systemctl call");

        units.install(&agent_service(Path::new("/opt/agent")), OnInstall::StartIfStopped).unwrap();
        assert!(
            units.remove(AGENT_SERVICE_NAME, OnRemove::KeepRunning).unwrap(),
            "(remove of an enabled unit): expected true"
        );
        assert_eq!(
            manager.calls().get(2..),
            Some(
                ["disable chaveiro-agent.service".to_owned(), "daemon-reload".to_owned()]
                    .as_slice()
            ),
            "(systemctl calls of remove): expected disable without --now, then a reload"
        );
        assert!(
            !scratch.unit_file(AGENT_SERVICE_NAME).exists(),
            "(unit file after remove): expected none"
        );
        assert_eq!(units.state(AGENT_SERVICE_NAME).unwrap(), UserServiceState::NotInstalled);
    }

    #[test]
    fn remove_stopping_the_service_disables_it_now() {
        let scratch = ScratchUnitDirectory::new("stop");
        let manager = RecordingServiceManager::default();
        let units = UserUnits::new(scratch.directory(), &manager);
        units.install(&listener_like_service(), OnInstall::Restart).unwrap();
        assert!(units.remove("chaveiro-test.service", OnRemove::Stop).unwrap());
        assert_eq!(
            manager.calls().get(3..),
            Some(
                ["disable --now chaveiro-test.service".to_owned(), "daemon-reload".to_owned()]
                    .as_slice()
            ),
            "(systemctl calls of remove): expected disable --now, then a reload"
        );
        assert!(!scratch.unit_file("chaveiro-test.service").exists());
    }

    #[test]
    fn missing_systemctl_leaves_no_unit_behind() {
        let scratch = ScratchUnitDirectory::new("missing");
        let manager = RecordingServiceManager { missing: true, ..Default::default() };
        let units = UserUnits::new(scratch.directory(), &manager);
        let error = units
            .install(&agent_service(Path::new("/opt/agent")), OnInstall::StartIfStopped)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
        assert!(error.to_string().contains("expected the systemd command"), "received: {error}");
        assert!(
            !scratch.unit_file(AGENT_SERVICE_NAME).exists(),
            "(unit file after a failed install): expected none"
        );
    }

    #[test]
    fn no_user_manager_is_named_in_the_error() {
        let scratch = ScratchUnitDirectory::new("no-manager");
        let manager = RecordingServiceManager {
            failing: &["daemon-reload", "is-enabled"],
            ..Default::default()
        };
        let units = UserUnits::new(scratch.directory(), &manager);
        let agent = agent_service(Path::new("/opt/agent"));
        let error = units.install(&agent, OnInstall::StartIfStopped).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(systemctl --user daemon-reload): expected success | received: Failed to connect \
             to bus: No medium found"
        );
        let unit_file = scratch.unit_file(AGENT_SERVICE_NAME);
        assert!(!unit_file.exists(), "(unit file after a failed install): expected none");

        // A unit left by hand, with no manager to ask, is an error rather than a guess.
        fs::create_dir_all(scratch.directory()).unwrap();
        fs::write(&unit_file, agent.unit_text().unwrap()).unwrap();
        let error = units.state(AGENT_SERVICE_NAME).unwrap_err();
        assert!(error.to_string().contains("received: Failed to connect"), "received: {error}");
    }

    #[test]
    fn functions_outside_linux_say_they_need_systemd() {
        let error = unsupported();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error.to_string().ends_with(&format!("received: {}", std::env::consts::OS)),
            "(unsupported error): expected the system name at the end | received: {error}"
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            state(AGENT_SERVICE_NAME).unwrap_err().kind(),
            io::ErrorKind::Unsupported,
            "(state outside Linux): expected Unsupported"
        );
    }
}
