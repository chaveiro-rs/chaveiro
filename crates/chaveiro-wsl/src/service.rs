// SPDX-License-Identifier: GPL-3.0-or-later

//! The listener as a systemd user service: what `chaveiro-wsl install` checks and writes,
//! and what `install` and `status` print.
//!
//! The service runs the listener with absolute paths for itself, the relay and the socket,
//! so it does not depend on the `PATH` or the variables of the shell that installed it.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use chaveiro_platform::autostart::systemd::{
    FinalExitStatus, RestartPacing, UserService, UserServiceState,
};
use chaveiro_platform::paths::{Endpoint, Paths};

use crate::arguments::{self, Invocation, Options, Role};
use crate::probe::SocketAnswer;

/// The name of the listener's systemd user unit.
pub const SERVICE_NAME: &str = "chaveiro-wsl.service";

/// Where the kernel lists the interpreters of foreign executables.
pub const BINFMT_DIRECTORY: &str = "/proc/sys/fs/binfmt_misc";

/// The entries WSL registers there to run Windows programs. Newer WSL releases register
/// `WSLInterop-late` once systemd has started, older ones `WSLInterop`.
const INTEROP_ENTRIES: [&str; 2] = ["WSLInterop", "WSLInterop-late"];

/// The directory that exists when systemd runs the system, as `sd_booted(3)` checks.
pub const SYSTEMD_BOOTED_DIRECTORY: &str = "/run/systemd/system";

/// Said on standard error when `install` finds no distribution name to give the service.
pub const NO_DISTRIBUTION_WARNING: &str = "WSL_DISTRO_NAME is not set, so the service runs \
    without it: the dialog will say just \"WSL\" and the audit log will record the origin as \
    wsl";

/// Exit status for a command line that was not understood, of the listener and the relay.
/// The service does not restart after it.
pub const EXIT_USAGE: u8 = 2;

/// The listener's exit status when something already listens on the socket. The service
/// does not restart after it either.
pub const EXIT_ALREADY_RUNNING: u8 = 3;

/// The listener's exit status when the relay cannot be found or run: moved, deleted, or
/// on a drive not mounted yet. The service retries it like any failure, slowly.
pub const EXIT_RELAY_MISSING: u8 = 4;

/// How the service restarts a listener that fails. What makes it fail is usually passing:
/// at boot, WSL registers interop for Windows programs only once systemd runs, and a
/// listener started before that cannot start its relay. A pause of a few seconds rides
/// that out; after the starts the window allows, about a minute of failures, the service
/// stays failed and `status` says so. A Windows agent that is not running does not fail
/// the listener: each connection reports it, and the next one tries again.
pub const LISTENER_RESTART_PACING: RestartPacing =
    RestartPacing { delay_seconds: 5, starts: 12, window_seconds: 120 };

/// How `chaveiro-wsl status` found the listener, and the exit status that says so to a
/// script. 1 stays for a status that could not be read at all, such as no user manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerHealth {
    /// The service runs and the agent answers through its socket. Exit status 0.
    Healthy,
    /// There is no service. Exit status 3.
    NotInstalled,
    /// The service is installed but does not run: stopped, or failed and out of
    /// restarts. Exit status 4.
    NotRunning,
    /// The service runs, but nothing answers through the socket: the relay cannot reach
    /// the agent, or the socket is not the one it listens on. Exit status 5.
    NotAnswering,
}

impl ListenerHealth {
    /// What `state`, `active` and the socket's `answer` add up to.
    #[must_use]
    pub const fn of(state: &UserServiceState, active: Option<bool>, answer: &SocketAnswer) -> Self {
        match (state, active) {
            (UserServiceState::NotInstalled, _) => Self::NotInstalled,
            (UserServiceState::Installed { .. }, Some(true)) => match answer {
                // The agent answered, whatever it said.
                SocketAnswer::Keys(_) | SocketAnswer::Refused => Self::Healthy,
                SocketAnswer::Closed | SocketAnswer::NotListening(_) | SocketAnswer::Failed(_) => {
                    Self::NotAnswering
                }
            },
            (UserServiceState::Installed { .. }, _) => Self::NotRunning,
        }
    }

    /// The exit status of `chaveiro-wsl status`.
    #[must_use]
    pub const fn exit_status(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::NotInstalled => 3,
            Self::NotRunning => 4,
            Self::NotAnswering => 5,
        }
    }
}

/// What the listener's service runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerSetup {
    /// The listener itself, the program that installs the service.
    pub program: PathBuf,
    /// The relay, `chaveiro-wsl.exe`, as an absolute path inside WSL.
    pub relay: PathBuf,
    /// The socket to listen on, as an absolute path.
    pub socket: PathBuf,
    /// The `CHAVEIRO_PIPE_PREFIX` of the agent to reach, if not the default.
    pub pipe_prefix: Option<String>,
    /// The distribution's name, for the dialog and the audit log. The user manager does
    /// not get WSL's variables, so the unit sets it.
    pub distribution: Option<String>,
}

/// The systemd user service that runs the listener as `setup` says.
///
/// # Errors
///
/// A message naming a path that is not UTF-8, which a unit file cannot hold.
pub fn listener_service(setup: &ListenerSetup) -> Result<UserService, String> {
    let text = |what: &str, path: &Path| {
        path.to_str().map(str::to_owned).ok_or_else(|| {
            format!("({what}): expected a UTF-8 path | received: {}", path.display())
        })
    };
    let mut arguments = vec![
        "--relay".to_owned(),
        text("relay path", &setup.relay)?,
        "--socket".to_owned(),
        text("socket path", &setup.socket)?,
    ];
    if let Some(prefix) = &setup.pipe_prefix {
        arguments.extend(["--pipe-prefix".to_owned(), prefix.clone()]);
    }
    Ok(UserService {
        name: SERVICE_NAME.to_owned(),
        description: "chaveiro WSL relay".to_owned(),
        program: setup.program.clone(),
        arguments,
        environment: setup
            .distribution
            .iter()
            .map(|name| ("WSL_DISTRO_NAME".to_owned(), name.clone()))
            .collect(),
        final_exit_statuses: vec![
            FinalExitStatus {
                status: EXIT_USAGE,
                meaning: "the command line was not understood".to_owned(),
            },
            FinalExitStatus {
                status: EXIT_ALREADY_RUNNING,
                meaning: "something already listens on the socket".to_owned(),
            },
        ],
        restart_pacing: Some(LISTENER_RESTART_PACING),
    })
}

/// Checks that Windows programs can be started from here, by any process: the relay is
/// one, and the service that starts it has no terminal session.
///
/// This reads WSL's entry in `binfmt_directory` rather than `WSL_INTEROP`. That variable
/// names the interop socket of one terminal session: a service never has it, and a shell
/// started through `su` or `sudo` loses it, while interop still works for both. The
/// `binfmt_misc` entry is what hands a `.exe` to WSL for every process, and WSL removes or
/// disables it when interop is turned off. Outside WSL it does not exist.
///
/// # Errors
///
/// A message naming what was found and how to turn interop on.
pub fn check_interop(binfmt_directory: &Path) -> Result<(), String> {
    let mut disabled = Vec::new();
    for entry in INTEROP_ENTRIES {
        if let Ok(registration) = fs::read_to_string(binfmt_directory.join(entry)) {
            if registration.lines().next() == Some("enabled") {
                return Ok(());
            }
            disabled.push(entry);
        }
    }
    let received = if disabled.is_empty() {
        format!("no {} entry", INTEROP_ENTRIES.join(" or "))
    } else {
        format!("{} disabled", disabled.join(" and "))
    };
    Err(format!(
        "(WSL interop): expected an enabled WSLInterop entry in {}, which lets WSL 2 start \
         Windows programs | received: {received}; run chaveiro-wsl inside a WSL 2 distribution, \
         with [interop] enabled=true in /etc/wsl.conf",
        binfmt_directory.display()
    ))
}

/// Checks that systemd runs this distribution, which a user service needs.
///
/// # Errors
///
/// A message naming how to turn systemd on.
pub fn check_systemd(booted_directory: &Path) -> Result<(), String> {
    if booted_directory.is_dir() {
        return Ok(());
    }
    Err(format!(
        "(systemd): expected systemd to run this distribution, which creates {} | received: \
         no such directory; add [boot] systemd=true to /etc/wsl.conf, run wsl.exe --shutdown \
         from Windows, then open the distribution again",
        booted_directory.display()
    ))
}

/// The socket the listener takes without `--socket`: the Linux agent's,
/// `$XDG_RUNTIME_DIR/chaveiro/agent.sock`.
///
/// # Errors
///
/// A message naming the variables that were looked at.
pub fn default_socket(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<PathBuf, String> {
    match Paths::from_variables(variable).map(|paths| paths.agent) {
        Ok(Endpoint::UnixSocket(socket)) => Ok(socket),
        Ok(other) => Err(format!("(socket): expected a Unix socket path | received: {other}")),
        Err(error) => Err(error.to_string()),
    }
}

/// The listener options in the arguments of an installed service, if they parse.
#[must_use]
pub fn installed_options(arguments: &[String]) -> Option<Options> {
    match arguments::parse(Role::Listener, arguments.iter().map(OsString::from)) {
        Ok(Invocation::Run(options)) => Some(options),
        _ => None,
    }
}

/// `path` as the value of an `ssh_config` keyword: `%` doubled, since `ssh` expands
/// `%` tokens there, and in double quotes when it holds a space.
fn ssh_config_value(path: &Path) -> String {
    let text = path.display().to_string().replace('%', "%%");
    if text.contains(char::is_whitespace) { format!("\"{text}\"") } else { text }
}

/// `path` as one word for a POSIX shell: as it is when nothing in it is special, else in
/// single quotes.
fn shell_word(path: &Path) -> String {
    let text = path.display().to_string();
    let plain =
        |character: char| character.is_ascii_alphanumeric() || "/._-+:@,=".contains(character);
    if !text.is_empty() && text.chars().all(plain) {
        return text;
    }
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// What `install` prints once the service is in place: where it listens, and how to
/// point `ssh` at it.
#[must_use]
pub fn installed_text(setup: &ListenerSetup, answer: &SocketAnswer) -> String {
    let socket = &setup.socket;
    let mut text = format!(
        "{SERVICE_NAME} runs {}, relaying through {}.\nSocket {}: {answer}\n",
        setup.program.display(),
        setup.relay.display(),
        socket.display()
    );
    let _ = write!(
        text,
        "
Point ssh at the socket, in ~/.ssh/config:

    Host *
        IdentityAgent {}

or for every program of the shell, in ~/.bashrc:

    export SSH_AUTH_SOCK={}

A key signs from WSL only when its origins in the agent's config.toml list \"wsl\":

    origins = [\"local\", \"wsl\"]
",
        ssh_config_value(socket),
        shell_word(socket)
    );
    text
}

/// What `status` prints: the service, what it runs, and whether its socket answers.
/// `active` is `None` when there is no service to ask about.
#[must_use]
pub fn status_text(
    state: &UserServiceState,
    active: Option<bool>,
    socket: &Path,
    answer: &SocketAnswer,
) -> String {
    let mut text = String::new();
    match state {
        UserServiceState::NotInstalled => {
            let _ =
                writeln!(text, "{SERVICE_NAME}: not installed; chaveiro-wsl install sets it up");
        }
        UserServiceState::Installed { program, arguments, enabled } => {
            let starts = if *enabled { "starts with the distribution" } else { "disabled" };
            let runs = if active == Some(true) { "running" } else { "not running" };
            let _ = writeln!(text, "{SERVICE_NAME}: installed, {starts}, {runs}");
            let _ = writeln!(text, "  program: {}", program.display());
            match installed_options(arguments) {
                Some(options) => {
                    if let Some(relay) = options.relay {
                        let _ = writeln!(text, "  relay: {}", relay.display());
                    }
                    if let Some(prefix) = options.pipe_prefix {
                        let _ = writeln!(text, "  pipe prefix: {prefix}");
                    }
                }
                None => {
                    let _ = writeln!(text, "  arguments: {} (not understood)", arguments.join(" "));
                }
            }
        }
    }
    let _ = writeln!(text, "socket {}: {answer}", socket.display());
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory under the system's temporary directory, removed on drop, standing
    /// in for `/proc/sys/fs/binfmt_misc` or `/run/systemd/system`.
    struct ScratchSystemDirectory(PathBuf);

    impl ScratchSystemDirectory {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("chaveiro-wsl-service-test-{}-{label}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn with_entry(self, name: &str, contents: &str) -> Self {
            fs::write(self.0.join(name), contents).unwrap();
            self
        }
    }

    impl Drop for ScratchSystemDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> ListenerSetup {
        ListenerSetup {
            program: PathBuf::from("/home/ana/.local/bin/chaveiro-wsl"),
            relay: PathBuf::from("/mnt/c/Program Files/chaveiro/chaveiro-wsl.exe"),
            socket: PathBuf::from("/run/user/1000/chaveiro/agent.sock"),
            pipe_prefix: None,
            distribution: Some("Ubuntu".to_owned()),
        }
    }

    /// The unit `install` writes, byte for byte: docs/wsl.md shows it to users.
    #[test]
    fn listener_unit_runs_this_program_with_absolute_paths() {
        let text = listener_service(&setup()).unwrap().unit_text().unwrap();
        assert_eq!(
            text,
            "[Unit]
Description=chaveiro WSL relay
Documentation=https://github.com/chaveiro-rs/chaveiro
StartLimitIntervalSec=120
StartLimitBurst=12

[Service]
ExecStart=\"/home/ana/.local/bin/chaveiro-wsl\" \"--relay\" \"/mnt/c/Program Files/chaveiro/chaveiro-wsl.exe\" \"--socket\" \"/run/user/1000/chaveiro/agent.sock\"
Environment=\"WSL_DISTRO_NAME=Ubuntu\"
Restart=on-failure
RestartSec=5
# 2: the command line was not understood. 3: something already listens on the socket.
RestartPreventExitStatus=2 3

[Install]
WantedBy=default.target
"
        );
    }

    #[test]
    fn listener_unit_passes_the_pipe_prefix_and_omits_a_missing_distribution() {
        let service = listener_service(&ListenerSetup {
            pipe_prefix: Some("sandbox 1".to_owned()),
            distribution: None,
            ..setup()
        })
        .unwrap();
        assert_eq!(
            service.arguments.get(4..),
            Some(["--pipe-prefix".to_owned(), "sandbox 1".to_owned()].as_slice())
        );
        assert!(
            service.environment.is_empty(),
            "(environment): expected none | received: {:?}",
            service.environment
        );
        let text = service.unit_text().unwrap();
        assert!(
            !text.contains("Environment="),
            "(unit text): expected no Environment= | received: {text}"
        );
        assert_eq!(
            installed_options(&service.arguments).and_then(|options| options.pipe_prefix),
            Some("sandbox 1".to_owned())
        );
    }

    #[cfg(unix)]
    #[test]
    fn listener_unit_refuses_a_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let relay = PathBuf::from(std::ffi::OsStr::from_bytes(b"/mnt/c/\xff.exe"));
        let error = listener_service(&ListenerSetup { relay, ..setup() }).unwrap_err();
        assert!(error.starts_with("(relay path): expected a UTF-8 path"), "received: {error}");
    }

    #[test]
    fn interop_is_found_in_either_entry() {
        for entry in INTEROP_ENTRIES {
            let binfmt = ScratchSystemDirectory::new(entry)
                .with_entry(entry, "enabled\ninterpreter /init\nflags: PF\n");
            assert_eq!(check_interop(&binfmt.0), Ok(()), "(interop through {entry})");
        }
    }

    #[test]
    fn missing_or_disabled_interop_names_the_fix() {
        let none = ScratchSystemDirectory::new("no-interop");
        let error = check_interop(&none.0).unwrap_err();
        assert!(
            error.contains("| received: no WSLInterop or WSLInterop-late entry; run chaveiro-wsl inside a WSL 2 distribution, with [interop] enabled=true in /etc/wsl.conf"),
            "received: {error}"
        );
        let disabled =
            ScratchSystemDirectory::new("disabled-interop").with_entry("WSLInterop", "disabled\n");
        let error = check_interop(&disabled.0).unwrap_err();
        assert!(error.contains("| received: WSLInterop disabled;"), "received: {error}");
    }

    #[test]
    fn systemd_is_required_and_the_fix_named() {
        let booted = ScratchSystemDirectory::new("booted");
        assert_eq!(check_systemd(&booted.0), Ok(()));
        let missing = booted.0.join("missing");
        let error = check_systemd(&missing).unwrap_err();
        assert!(
            error.ends_with("add [boot] systemd=true to /etc/wsl.conf, run wsl.exe --shutdown from Windows, then open the distribution again"),
            "received: {error}"
        );
    }

    #[test]
    fn default_socket_is_the_linux_agents() {
        let variables = |name: &str| match name {
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HOME" => Some(OsString::from("/home/ana")),
            _ => None,
        };
        let socket = default_socket(&variables);
        if cfg!(windows) {
            // Windows has pipes, not sockets: the listener is never built there.
            assert!(socket.is_err(), "(default socket on Windows): expected an error");
        } else if cfg!(target_os = "macos") {
            // macOS keeps its sockets under the home directory, short enough for `sun_path`.
            assert_eq!(socket, Ok(PathBuf::from("/home/ana/.chaveiro/agent.sock")));
        } else {
            assert_eq!(socket, Ok(PathBuf::from("/run/user/1000/chaveiro/agent.sock")));
        }
    }

    #[test]
    fn values_for_ssh_config_and_the_shell_are_quoted_when_needed() {
        assert_eq!(ssh_config_value(Path::new("/run/a.sock")), "/run/a.sock");
        assert_eq!(
            ssh_config_value(Path::new("/run/my dir/100%.sock")),
            "\"/run/my dir/100%%.sock\""
        );
        assert_eq!(shell_word(Path::new("/run/user/1000/a.sock")), "/run/user/1000/a.sock");
        assert_eq!(shell_word(Path::new("/run/my dir/it's $x")), r"'/run/my dir/it'\''s $x'");
    }

    #[test]
    fn installed_text_says_how_to_point_ssh_at_the_socket() {
        let text = installed_text(&setup(), &SocketAnswer::Keys(1));
        for expected in [
            "chaveiro-wsl.service runs /home/ana/.local/bin/chaveiro-wsl, relaying through /mnt/c/Program Files/chaveiro/chaveiro-wsl.exe.",
            "Socket /run/user/1000/chaveiro/agent.sock: answers; the agent lists 1 key",
            "        IdentityAgent /run/user/1000/chaveiro/agent.sock",
            "    export SSH_AUTH_SOCK=/run/user/1000/chaveiro/agent.sock",
            "    origins = [\"local\", \"wsl\"]",
        ] {
            assert!(
                text.lines().any(|line| line == expected),
                "(install text): expected the line {expected} | received: {text}"
            );
        }
    }

    #[test]
    fn status_text_names_the_program_relay_and_socket() {
        let service =
            listener_service(&ListenerSetup { pipe_prefix: Some("p".to_owned()), ..setup() })
                .unwrap();
        let state = UserServiceState::Installed {
            program: service.program.clone(),
            arguments: service.arguments,
            enabled: true,
        };
        let socket = Path::new("/run/user/1000/chaveiro/agent.sock");
        assert_eq!(
            status_text(&state, Some(true), socket, &SocketAnswer::Keys(2)),
            "chaveiro-wsl.service: installed, starts with the distribution, running
  program: /home/ana/.local/bin/chaveiro-wsl
  relay: /mnt/c/Program Files/chaveiro/chaveiro-wsl.exe
  pipe prefix: p
socket /run/user/1000/chaveiro/agent.sock: answers; the agent lists 2 keys
"
        );
        let hand_written = UserServiceState::Installed {
            program: PathBuf::from("/x"),
            arguments: vec!["--bogus".to_owned()],
            enabled: false,
        };
        let text = status_text(
            &hand_written,
            Some(false),
            socket,
            &SocketAnswer::NotListening("No such file or directory".to_owned()),
        );
        assert!(
            text.starts_with("chaveiro-wsl.service: installed, disabled, not running\n"),
            "received: {text}"
        );
        assert!(text.contains("  arguments: --bogus (not understood)\n"), "received: {text}");
        assert_eq!(
            status_text(
                &UserServiceState::NotInstalled,
                None,
                socket,
                &SocketAnswer::NotListening("No such file or directory".to_owned())
            ),
            "chaveiro-wsl.service: not installed; chaveiro-wsl install sets it up
socket /run/user/1000/chaveiro/agent.sock: nothing listens there (No such file or directory)
"
        );
    }

    #[test]
    fn listener_restarts_are_paced_so_a_failing_one_stops_within_the_window() {
        let RestartPacing { delay_seconds, starts, window_seconds } = LISTENER_RESTART_PACING;
        assert!(delay_seconds >= 1, "(RestartSec): expected a pause | received: {delay_seconds}");
        // Every start allowed must fit in the window, or the limit never trips and a
        // failing listener restarts forever.
        assert!(
            delay_seconds * starts < window_seconds,
            "(pacing): expected {starts} starts {delay_seconds}s apart within {window_seconds}s"
        );
    }

    #[test]
    fn status_health_maps_each_case_to_its_exit_status() {
        let installed = |enabled| UserServiceState::Installed {
            program: PathBuf::from("/x"),
            arguments: Vec::new(),
            enabled,
        };
        let not_listening = SocketAnswer::NotListening("No such file or directory".to_owned());
        let cases = [
            (installed(true), Some(true), SocketAnswer::Keys(2), ListenerHealth::Healthy, 0),
            (installed(true), Some(true), SocketAnswer::Refused, ListenerHealth::Healthy, 0),
            (
                UserServiceState::NotInstalled,
                None,
                SocketAnswer::Keys(1),
                ListenerHealth::NotInstalled,
                3,
            ),
            (installed(true), Some(false), not_listening.clone(), ListenerHealth::NotRunning, 4),
            (installed(false), None, not_listening.clone(), ListenerHealth::NotRunning, 4),
            (installed(true), Some(true), SocketAnswer::Closed, ListenerHealth::NotAnswering, 5),
            (installed(true), Some(true), not_listening, ListenerHealth::NotAnswering, 5),
        ];
        for (state, active, answer, health, status) in cases {
            let found = ListenerHealth::of(&state, active, &answer);
            assert_eq!(
                (found, found.exit_status()),
                (health, status),
                "(chaveiro-wsl status for {state:?}, active {active:?}, {answer:?}): expected exit {status}"
            );
        }
    }

    #[test]
    fn no_distribution_warning_says_what_the_dialog_shows() {
        assert!(
            NO_DISTRIBUTION_WARNING.contains("just \"WSL\""),
            "received: {NO_DISTRIBUTION_WARNING}"
        );
    }
}
