// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line of both roles. A handful of options, parsed by hand.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// What this build of the program does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Inside WSL: listens for `ssh` and starts the relay.
    Listener,
    /// On Windows: carries the listener's connections to the agent's pipe.
    Relay,
}

impl Role {
    /// The role of a build for this system.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(windows) { Self::Relay } else { Self::Listener }
    }

    /// The usage text of this role.
    #[must_use]
    pub const fn usage(self) -> &'static str {
        match self {
            Self::Listener => LISTENER_USAGE,
            Self::Relay => RELAY_USAGE,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Listener => "listener",
            Self::Relay => "relay",
        })
    }
}

/// The usage text of the listener.
pub const LISTENER_USAGE: &str = "\
chaveiro-wsl: lets ssh inside WSL use the chaveiro agent running on Windows

It listens on a socket for ssh and starts chaveiro-wsl.exe, the relay, on the Windows
side. The relay hands every request to the agent, which asks you before it signs.

Usage: chaveiro-wsl install [--relay <path>] [--socket <path>] [--pipe-prefix <name>]
       chaveiro-wsl status
       chaveiro-wsl uninstall
       chaveiro-wsl [--relay <path>] [--socket <path>] [--pipe-prefix <name>]

Commands:
  install    Start the listener now and with the distribution, as the systemd user
             service chaveiro-wsl.service; run it again to change its options
  status     Say whether the service is installed and whether its socket answers
  uninstall  Stop the service and remove it
  (none)     Run the listener in this terminal until it is stopped

Options:
  --relay <path>        chaveiro-wsl.exe, as a path inside WSL. Without it, the listener
                        takes CHAVEIRO_WSL_RELAY, then looks for chaveiro-wsl.exe on PATH
  --socket <path>       Listen here instead of $XDG_RUNTIME_DIR/chaveiro/agent.sock
  --pipe-prefix <name>  The CHAVEIRO_PIPE_PREFIX of the agent to reach
  -V, --version         Print the version
  -h, --help            Print this help
";

/// The usage text of the relay.
pub const RELAY_USAGE: &str = "\
chaveiro-wsl.exe: the Windows side of chaveiro's WSL relay

chaveiro-wsl starts it inside WSL and talks to it over standard input and output; it is
not meant to be run by hand.

Usage: chaveiro-wsl.exe [--pipe-prefix <name>]

Options:
  --pipe-prefix <name>  The CHAVEIRO_PIPE_PREFIX of the agent to reach
  -V, --version         Print the version
  -h, --help            Print this help
";

/// The options of a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// The relay program. Listener only.
    pub relay: Option<PathBuf>,
    /// The socket to listen on. Listener only.
    pub socket: Option<PathBuf>,
    /// The agent's pipe prefix, which the listener passes on to the relay.
    pub pipe_prefix: Option<String>,
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Run with these options.
    Run(Options),
    /// Manage the listener's systemd user service. Listener only.
    Service(ServiceCommand),
    /// Print the version and exit.
    Version,
    /// Print the usage text and exit.
    Help,
}

/// What to do with the listener's systemd user service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceCommand {
    /// Write the service for these options, enable it and (re)start it.
    Install(Options),
    /// Report the service and whether its socket answers.
    Status,
    /// Stop the service and remove it.
    Uninstall,
}

/// Parses the arguments after the program name, for `role`.
///
/// # Errors
///
/// A message naming the argument that was not understood.
pub fn parse(
    role: Role,
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Invocation, String> {
    let mut arguments = arguments.into_iter().peekable();
    // A command comes first; the options of a plain run follow no word.
    let command = match (role, arguments.peek().and_then(|first| first.to_str())) {
        (Role::Listener, Some("install")) => Some(Command::Install),
        (Role::Listener, Some("status")) => Some(Command::Status),
        (Role::Listener, Some("uninstall")) => Some(Command::Uninstall),
        _ => None,
    };
    if command.is_some() {
        arguments.next();
    }
    let accepted = match (role, command) {
        (Role::Listener, None | Some(Command::Install)) => {
            "--relay <path> | --socket <path> | --pipe-prefix <name>"
        }
        (Role::Listener, Some(Command::Status | Command::Uninstall)) => "no option",
        (Role::Relay, _) => "--pipe-prefix <name>",
    };
    let takes_run_options = matches!(command, None | Some(Command::Install));
    let mut options = Options::default();
    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy().into_owned();
        let (name, inline_value) = match text.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_owned(), Some(value.to_owned()))
            }
            _ => (text.clone(), None),
        };
        let mut value =
            || {
                inline_value.clone().map(OsString::from).or_else(|| arguments.next()).ok_or_else(
                    || format!("({name}): expected a value after it | received: nothing"),
                )
            };
        match (role, name.as_str()) {
            (_, "-h" | "--help") => return Ok(Invocation::Help),
            (_, "-V" | "--version") => return Ok(Invocation::Version),
            (Role::Listener, "--relay") if takes_run_options => {
                options.relay = Some(PathBuf::from(value()?));
            }
            (Role::Listener, "--socket") if takes_run_options => {
                options.socket = Some(PathBuf::from(value()?));
            }
            (_, "--pipe-prefix") if takes_run_options => {
                let prefix = value()?;
                // An empty prefix would be read as "not given" further on and connect to the
                // real agent's pipe, and `install` would write it into the unit.
                if prefix.is_empty() {
                    return Err(
                        "(--pipe-prefix): expected a non-empty name | received: \"\"".to_owned()
                    );
                }
                options.pipe_prefix = Some(prefix.to_string_lossy().into_owned());
            }
            _ => {
                return Err(format!(
                    "(argument): expected {accepted} | --version | --help | received: {text}"
                ));
            }
        }
    }
    Ok(match command {
        None => Invocation::Run(options),
        Some(Command::Install) => Invocation::Service(ServiceCommand::Install(options)),
        Some(Command::Status) => Invocation::Service(ServiceCommand::Status),
        Some(Command::Uninstall) => Invocation::Service(ServiceCommand::Uninstall),
    })
}

/// The command word at the start of a listener's command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Install,
    Status,
    Uninstall,
}

/// The relay's file name on Windows, as `PATH` lists it.
pub const RELAY_FILE_NAME: &str = "chaveiro-wsl.exe";

/// The relay program to start, as an absolute path: `given` on the command line, else
/// `from_environment` (`CHAVEIRO_WSL_RELAY`), else the first runnable `chaveiro-wsl.exe` in
/// `search_path` (`PATH`, to which WSL appends the Windows `PATH`).
///
/// A path given by the user that cannot be run is an error rather than a reason to look
/// further: the user meant that one.
///
/// # Errors
///
/// A message naming what is missing or wrong, and what was expected.
pub fn relay_program(
    given: Option<PathBuf>,
    from_environment: Option<OsString>,
    search_path: Option<OsString>,
) -> Result<PathBuf, String> {
    let expected = "the path of chaveiro-wsl.exe as seen from WSL, such as \
                    /mnt/c/Users/<you>/chaveiro/chaveiro-wsl.exe";
    let named = given.map(|program| ("--relay", program)).or_else(|| {
        from_environment
            .filter(|value| !value.is_empty())
            .map(|value| ("CHAVEIRO_WSL_RELAY", PathBuf::from(value)))
    });
    if let Some((source, program)) = named {
        return runnable_program(&program).map_err(|received| {
            format!("({source} {}): expected {expected} | received: {received}", program.display())
        });
    }
    search_path
        .iter()
        .flat_map(std::env::split_paths)
        .filter(|directory| !directory.as_os_str().is_empty())
        .find_map(|directory| runnable_program(&directory.join(RELAY_FILE_NAME)).ok())
        .ok_or_else(|| {
            format!(
                "(relay program): expected {RELAY_FILE_NAME} from --relay, CHAVEIRO_WSL_RELAY or \
                 PATH | received: none"
            )
        })
}

/// `program` as an absolute path, when it is a file this process may run; otherwise what
/// is wrong with it.
fn runnable_program(program: &Path) -> Result<PathBuf, String> {
    let metadata = fs::metadata(program).map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("something that is not a file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err("a file without permission to execute it".to_owned());
        }
    }
    // A service started at boot has another working directory, so the path it gets must
    // not depend on this one.
    std::path::absolute(program).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use chaveiro_platform::scratch_directory::ScratchDirectory;

    use super::*;

    fn parse_all(role: Role, arguments: &[&str]) -> Result<Invocation, String> {
        parse(role, arguments.iter().map(OsString::from))
    }

    #[test]
    fn the_listener_takes_its_three_options_in_both_spellings() {
        let expected = Invocation::Run(Options {
            relay: Some(PathBuf::from("/mnt/c/r.exe")),
            socket: Some(PathBuf::from("/tmp/s/agent.sock")),
            pipe_prefix: Some("sandbox".to_owned()),
        });
        let spaced = [
            "--relay",
            "/mnt/c/r.exe",
            "--socket",
            "/tmp/s/agent.sock",
            "--pipe-prefix",
            "sandbox",
        ];
        assert_eq!(parse_all(Role::Listener, &spaced), Ok(expected.clone()));
        let joined =
            ["--relay=/mnt/c/r.exe", "--socket=/tmp/s/agent.sock", "--pipe-prefix=sandbox"];
        assert_eq!(parse_all(Role::Listener, &joined), Ok(expected));
        assert_eq!(parse_all(Role::Listener, &[]), Ok(Invocation::Run(Options::default())));
    }

    #[test]
    fn the_relay_takes_only_the_pipe_prefix() {
        assert_eq!(
            parse_all(Role::Relay, &["--pipe-prefix", "p"]),
            Ok(Invocation::Run(Options { pipe_prefix: Some("p".into()), ..Options::default() }))
        );
        assert_eq!(
            parse_all(Role::Relay, &["--socket", "/tmp/x"]).unwrap_err(),
            "(argument): expected --pipe-prefix <name> | --version | --help | received: --socket"
        );
    }

    #[test]
    fn help_version_and_mistakes_are_answered() {
        for role in [Role::Listener, Role::Relay] {
            assert_eq!(parse_all(role, &["-h", "--bogus"]), Ok(Invocation::Help));
            assert_eq!(parse_all(role, &["--version"]), Ok(Invocation::Version));
        }
        assert_eq!(
            parse_all(Role::Listener, &["--relay"]).unwrap_err(),
            "(--relay): expected a value after it | received: nothing"
        );
        assert_eq!(
            parse_all(Role::Listener, &["--verbose"]).unwrap_err(),
            "(argument): expected --relay <path> | --socket <path> | --pipe-prefix <name> | \
             --version | --help | received: --verbose"
        );
    }

    #[test]
    fn an_empty_pipe_prefix_is_refused_in_both_spellings_and_for_both_roles() {
        let refused = "(--pipe-prefix): expected a non-empty name | received: \"\"";
        for role in [Role::Listener, Role::Relay] {
            assert_eq!(parse_all(role, &["--pipe-prefix", ""]), Err(refused.to_owned()));
            assert_eq!(parse_all(role, &["--pipe-prefix="]), Err(refused.to_owned()));
        }
        // `install` would otherwise write the empty prefix into the unit.
        assert_eq!(
            parse_all(Role::Listener, &["install", "--pipe-prefix", ""]),
            Err(refused.to_owned())
        );
    }

    #[test]
    fn the_listener_takes_a_command_before_its_options() {
        assert_eq!(
            parse_all(Role::Listener, &["install", "--relay=/mnt/c/r.exe", "--pipe-prefix", "p"]),
            Ok(Invocation::Service(ServiceCommand::Install(Options {
                relay: Some(PathBuf::from("/mnt/c/r.exe")),
                pipe_prefix: Some("p".to_owned()),
                ..Options::default()
            })))
        );
        assert_eq!(
            parse_all(Role::Listener, &["status"]),
            Ok(Invocation::Service(ServiceCommand::Status))
        );
        assert_eq!(
            parse_all(Role::Listener, &["uninstall"]),
            Ok(Invocation::Service(ServiceCommand::Uninstall))
        );
        assert_eq!(parse_all(Role::Listener, &["install", "--help"]), Ok(Invocation::Help));
        assert_eq!(
            parse_all(Role::Listener, &["status", "--socket", "/tmp/x"]).unwrap_err(),
            "(argument): expected no option | --version | --help | received: --socket"
        );
        // A command word after an option is not a command.
        assert_eq!(
            parse_all(Role::Listener, &["--socket", "/tmp/x", "install"]).unwrap_err(),
            "(argument): expected --relay <path> | --socket <path> | --pipe-prefix <name> | \
             --version | --help | received: install"
        );
        // The relay has no service to manage.
        assert_eq!(
            parse_all(Role::Relay, &["install"]).unwrap_err(),
            "(argument): expected --pipe-prefix <name> | --version | --help | received: install"
        );
    }

    #[test]
    fn each_usage_mentions_its_options() {
        for option in [
            "--relay",
            "--socket",
            "--pipe-prefix",
            "CHAVEIRO_WSL_RELAY",
            "PATH",
            "--help",
            "install",
            "status",
            "uninstall",
            "chaveiro-wsl.service",
        ] {
            assert!(
                Role::Listener.usage().contains(option),
                "(listener usage): expected {option} | received: {}",
                Role::Listener.usage()
            );
        }
        assert!(Role::Relay.usage().contains("--pipe-prefix"));
        assert_eq!(Role::current() == Role::Relay, cfg!(windows));
        assert_eq!(Role::Listener.to_string(), "listener");
        assert_eq!(Role::Relay.to_string(), "relay");
    }

    /// A scratch directory where a test puts a stand-in for `chaveiro-wsl.exe`.
    struct ScratchRelayDirectory(ScratchDirectory);

    impl ScratchRelayDirectory {
        fn new(label: &str) -> Self {
            Self(ScratchDirectory::created(&format!("wsl-relay-{label}")))
        }

        /// Writes a stand-in relay that this process may run, and returns its path.
        fn with_relay(&self) -> PathBuf {
            let relay = self.0.path().join(RELAY_FILE_NAME);
            fs::write(&relay, b"MZ").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&relay, fs::Permissions::from_mode(0o755)).unwrap();
            }
            relay
        }
    }

    #[test]
    fn a_missing_relay_program_names_where_it_is_looked_for() {
        let empty = ScratchRelayDirectory::new("missing");
        let search_path = std::env::join_paths([empty.0.path()]).unwrap();
        assert_eq!(
            relay_program(None, Some(OsString::new()), Some(search_path)),
            Err("(relay program): expected chaveiro-wsl.exe from --relay, CHAVEIRO_WSL_RELAY \
                 or PATH | received: none"
                .to_owned())
        );
        assert!(relay_program(None, None, None).is_err(), "(no PATH at all): expected an error");

        let nowhere = std::env::temp_dir().join("chaveiro-wsl-test-no-such-relay.exe");
        let error = relay_program(Some(nowhere.clone()), None, None).unwrap_err();
        assert!(
            error.starts_with(&format!("(--relay {}): expected the path", nowhere.display())),
            "received: {error}"
        );
        let error = relay_program(None, Some(nowhere.clone().into()), None).unwrap_err();
        assert!(
            error.starts_with(&format!("(CHAVEIRO_WSL_RELAY {}): expected", nowhere.display())),
            "(error for a bad CHAVEIRO_WSL_RELAY): expected it named | received: {error}"
        );

        let directory = relay_program(Some(std::env::temp_dir()), None, None).unwrap_err();
        assert!(
            directory.ends_with("received: something that is not a file"),
            "received: {directory}"
        );
    }

    #[test]
    fn the_relay_program_comes_from_the_command_line_then_the_environment_then_path() {
        let first = ScratchRelayDirectory::new("first");
        let second = ScratchRelayDirectory::new("second");
        let on_path = second.with_relay();
        // An empty entry is skipped rather than read as the working directory.
        let search_path =
            std::env::join_paths([Path::new(""), first.0.path(), second.0.path()]).unwrap();

        let this_program = std::env::current_exe().unwrap();
        assert_eq!(
            relay_program(
                Some(this_program.clone()),
                Some("/elsewhere".into()),
                Some(search_path.clone())
            ),
            Ok(this_program.clone())
        );
        assert_eq!(
            relay_program(None, Some(this_program.clone().into()), Some(search_path.clone())),
            Ok(this_program)
        );
        let found = relay_program(None, None, Some(search_path)).unwrap();
        assert_eq!(
            found, on_path,
            "(relay from PATH): expected the first directory that holds one"
        );
        assert!(found.is_absolute(), "(relay from PATH): expected absolute | received: {found:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_relay_program_without_permission_to_execute_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = ScratchRelayDirectory::new("not-executable");
        let file = scratch.with_relay();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let error = relay_program(Some(file.clone()), None, None).unwrap_err();
        assert!(error.ends_with("a file without permission to execute it"), "received: {error}");
        // On PATH, such a file is passed over, as a shell would.
        let search_path = std::env::join_paths([scratch.0.path()]).unwrap();
        assert!(relay_program(None, None, Some(search_path)).is_err());
    }
}
