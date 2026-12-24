// SPDX-License-Identifier: GPL-3.0-or-later

//! Where chaveiro keeps its files and listens, following each system's conventions.
//!
//! Every location can be moved with an environment variable, which is also how a test or a
//! second instance runs beside the real one:
//!
//! | Variable | Moves |
//! | --- | --- |
//! | `CHAVEIRO_CONFIG_DIR` | `config.toml` |
//! | `CHAVEIRO_CACHE_DIR` | the offline vault cache |
//! | `CHAVEIRO_STATE_DIR` | the audit log, and the name of the credentials in Credential Manager, the Keychain and Windows Hello |
//! | `CHAVEIRO_RUNTIME_DIR` | the sockets (Unix) |
//! | `CHAVEIRO_PIPE_PREFIX` | the pipe names (Windows), and the name of the credentials there |
//!
//! The two that name credentials do it through [`Paths::credential_namespace`], so a second
//! instance does not share them with the real one.
//!
//! An override that is unset is not given, and the system's location applies. One that is
//! set to anything other than an absolute path (for the prefix, non-empty text) is an error
//! ([`PathsError::Override`]), an empty one included: falling back would run a sandbox on
//! the user's real files, and `CHAVEIRO_CONFIG_DIR="$SANDBOX"` with `$SANDBOX` unset is a
//! likelier typo than a deliberate empty value.
//! The system variables (`HOME`, `APPDATA`, `LOCALAPPDATA`, `XDG_*`) are lenient instead: an
//! empty or relative one is skipped, as the XDG specification asks.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::credentials;

const APP: &str = "chaveiro";

/// The system whose conventions apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum System {
    /// Linux and other XDG systems.
    Linux,
    /// macOS.
    MacOs,
    /// Windows.
    Windows,
}

impl System {
    /// The system this binary was built for.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

/// An address the local IPC transport can listen on or connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A Unix domain socket at this path.
    UnixSocket(PathBuf),
    /// A Windows named pipe with this name, without the `\\.\pipe\` prefix.
    NamedPipe(String),
}

impl Endpoint {
    /// The value for `IdentityAgent` in `~/.ssh/config`.
    ///
    /// A pipe is written with forward slashes: the OpenSSH configuration parser eats one
    /// backslash of `\\.\pipe\name`.
    #[must_use]
    pub fn identity_agent(&self) -> String {
        match self {
            Self::UnixSocket(path) => path.display().to_string(),
            Self::NamedPipe(name) => format!("//./pipe/{name}"),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(path) => write!(f, "{}", path.display()),
            Self::NamedPipe(name) => write!(f, r"\\.\pipe\{name}"),
        }
    }
}

/// A location could not be worked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathsError {
    /// No variable settled a location.
    Unset {
        /// What was being located.
        location: &'static str,
        /// The variables that would have settled it, in the order they are tried.
        tried: &'static [&'static str],
    },
    /// A `CHAVEIRO_*` override is set but cannot be used. It is refused rather than skipped:
    /// the person who set it wants the files there, and falling back to the real per-user
    /// directories would make a sandbox or a second instance read and write the real ones.
    Override {
        /// The variable.
        variable: &'static str,
        /// The shape the value must have.
        expected: &'static str,
        /// What the variable held.
        value: OsString,
    },
}

impl fmt::Display for PathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset { location, tried } => write!(
                f,
                "({location}): expected an absolute path in one of {} | received: none set",
                tried.join(", ")
            ),
            // Not `{value:?}`: it doubles the backslashes of a Windows path, so `\sandbox`
            // would read as a UNC path.
            Self::Override { variable, expected, value } => {
                write!(
                    f,
                    "({variable}): expected {expected} | received: \"{}\"",
                    value.to_string_lossy()
                )
            }
        }
    }
}

impl std::error::Error for PathsError {}

/// Every location chaveiro uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Holds `config.toml`.
    pub config_dir: PathBuf,
    /// Holds the offline copy of the vault.
    pub cache_dir: PathBuf,
    /// Holds the audit log.
    pub state_dir: PathBuf,
    /// Where `ssh` reaches the agent.
    pub agent: Endpoint,
    /// Where the CLI and the GUI reach the daemon.
    pub control: Endpoint,
    /// Where the WSL relay reaches the agent. Windows only: requests arriving here are
    /// classified as coming from WSL.
    pub wsl: Option<Endpoint>,
    /// The name the OpenSSH agent's pipe has, which the agent also serves with
    /// `[agent] openssh_pipe`. Windows only. An instance with `CHAVEIRO_PIPE_PREFIX` gets a
    /// name of its own under the prefix, so a sandbox or a test never takes the real one.
    pub openssh: Option<Endpoint>,
    /// What the credentials in Credential Manager, the Keychain and Windows Hello are named
    /// under: `chaveiro` unless `CHAVEIRO_STATE_DIR` or, on Windows, `CHAVEIRO_PIPE_PREFIX`
    /// moves the instance, then a name of its own. See [`credentials::namespace`].
    pub credential_namespace: String,
}

impl Paths {
    /// Resolves the locations for the running process.
    pub fn from_process_environment() -> Result<Self, PathsError> {
        Self::from_variables(&|name| std::env::var_os(name))
    }

    /// Resolves the locations for the running process with `variable` in place of the
    /// environment, for a program that takes some of them from its command line.
    pub fn from_variables(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, PathsError> {
        Self::resolve(System::current(), variable, &current_user_id())
    }

    /// Resolves the locations for `system` from `variable`, a lookup of environment
    /// variables. `user_id` tells users apart where a name is machine-wide: the numeric id
    /// on Unix, the account name on Windows.
    pub fn resolve(
        system: System,
        variable: &dyn Fn(&str) -> Option<OsString>,
        user_id: &str,
    ) -> Result<Self, PathsError> {
        // The system variables (`HOME`, `APPDATA`, `XDG_*`) stay lenient: an empty or
        // relative value counts as unset, as the XDG specification asks, and the next source
        // is tried. Programs other than chaveiro set them and cannot be asked to correct
        // them, and there is always a further source behind them.
        let absolute = |name: &str| {
            variable(name).map(PathBuf::from).filter(|path| is_absolute_for(system, path))
        };
        // A `CHAVEIRO_*` directory override is strict: only an unset variable falls through
        // to the system directories. Any value that is not an absolute path is an error,
        // never a fall-back, and that includes an empty one: it is most likely an unset
        // shell variable in `CHAVEIRO_CONFIG_DIR="$SANDBOX"`.
        let chaveiro_directory = |name: &'static str| match variable(name) {
            None => Ok(None),
            Some(value) if is_absolute_for(system, Path::new(&value)) => {
                Ok(Some(PathBuf::from(value)))
            }
            Some(value) => {
                Err(PathsError::Override { variable: name, expected: "an absolute path", value })
            }
        };
        let first = |location: &'static str, tried: &'static [&'static str], suffix: &[&str]| {
            // The first variable is the chaveiro override and is used as it is; the others
            // are system directories that get the application's own subdirectory.
            let (override_name, system_names) =
                tried.split_first().ok_or(PathsError::Unset { location, tried })?;
            if let Some(path) = chaveiro_directory(override_name)? {
                return Ok(path);
            }
            system_names
                .iter()
                .find_map(|name| absolute(name))
                .map(|base| suffix.iter().fold(base, |path, part| path.join(part)))
                .ok_or(PathsError::Unset { location, tried })
        };

        // Read as the override, not as the directory it resolves to: every arm below turns a
        // bad one into an error before the namespace is used.
        let state_override = variable("CHAVEIRO_STATE_DIR");
        // What the state directory is without it: an override that names that very
        // directory moves no credentials. Unknown when the environment lacks what the
        // default needs, and then the override counts.
        let default_state_dir = state_override.as_ref().and_then(|_| {
            let without_overrides = |name: &str| match name {
                "CHAVEIRO_STATE_DIR" | "CHAVEIRO_PIPE_PREFIX" => None,
                other => variable(other),
            };
            Self::resolve(system, &without_overrides, user_id).ok().map(|paths| paths.state_dir)
        });
        // `pipe_prefix` and `default_prefix` are Windows only.
        let namespace = |pipe_prefix: Option<&str>, default_prefix: Option<&str>| {
            credentials::namespace(
                system,
                credentials::Overrides { state_dir: state_override.as_deref(), pipe_prefix },
                credentials::Overrides {
                    state_dir: default_state_dir.as_deref().map(Path::as_os_str),
                    pipe_prefix: default_prefix,
                },
            )
        };

        match system {
            System::Linux => {
                let home = absolute("HOME");
                // `tried` ends in HOME, which is not a base like the others: the XDG
                // default sits in a dot directory under it.
                let xdg = |location: &'static str,
                           tried: &'static [&'static str; 3],
                           home_relative: &str| {
                    let [override_name, xdg_name, _home] = *tried;
                    if let Some(path) = chaveiro_directory(override_name)? {
                        return Ok(path);
                    }
                    absolute(xdg_name)
                        .map(|base| base.join(APP))
                        .or_else(|| home.as_ref().map(|home| home.join(home_relative).join(APP)))
                        .ok_or(PathsError::Unset { location, tried })
                };
                let runtime_dir = match first(
                    "runtime directory",
                    &["CHAVEIRO_RUNTIME_DIR", "XDG_RUNTIME_DIR"],
                    &[APP],
                ) {
                    Ok(directory) => directory,
                    // A bad override stops here; only "nothing set" has a fall-back.
                    Err(error @ PathsError::Override { .. }) => return Err(error),
                    // No session manager set one up: a per-user directory under /tmp, whose
                    // ownership and mode the transport checks before using it.
                    Err(PathsError::Unset { .. }) => PathBuf::from(format!("/tmp/{APP}-{user_id}")),
                };
                Ok(Self {
                    config_dir: xdg(
                        "configuration directory",
                        &["CHAVEIRO_CONFIG_DIR", "XDG_CONFIG_HOME", "HOME"],
                        ".config",
                    )?,
                    cache_dir: xdg(
                        "cache directory",
                        &["CHAVEIRO_CACHE_DIR", "XDG_CACHE_HOME", "HOME"],
                        ".cache",
                    )?,
                    state_dir: xdg(
                        "state directory",
                        &["CHAVEIRO_STATE_DIR", "XDG_STATE_HOME", "HOME"],
                        ".local/state",
                    )?,
                    agent: Endpoint::UnixSocket(runtime_dir.join("agent.sock")),
                    control: Endpoint::UnixSocket(runtime_dir.join("control.sock")),
                    wsl: None,
                    openssh: None,
                    credential_namespace: namespace(None, None),
                })
            }
            System::MacOs => {
                let library =
                    |location: &'static str, tried: &'static [&'static str], folder: &str| {
                        first(location, tried, &["Library", folder, APP])
                    };
                // The socket path has to fit the 104 bytes of `sun_path`, which a path
                // under `$TMPDIR` does not always do.
                let runtime_dir =
                    first("runtime directory", &["CHAVEIRO_RUNTIME_DIR", "HOME"], &[".chaveiro"])?;
                Ok(Self {
                    config_dir: library(
                        "configuration directory",
                        &["CHAVEIRO_CONFIG_DIR", "HOME"],
                        "Application Support",
                    )?,
                    cache_dir: library(
                        "cache directory",
                        &["CHAVEIRO_CACHE_DIR", "HOME"],
                        "Caches",
                    )?,
                    state_dir: library("state directory", &["CHAVEIRO_STATE_DIR", "HOME"], "Logs")?,
                    agent: Endpoint::UnixSocket(runtime_dir.join("agent.sock")),
                    control: Endpoint::UnixSocket(runtime_dir.join("control.sock")),
                    wsl: None,
                    openssh: None,
                    credential_namespace: namespace(None, None),
                })
            }
            System::Windows => {
                // Pipe names are shared by every session on the machine, so each user gets
                // their own.
                // Like the directories, only an unset prefix is "not given". An empty one or
                // one that is not text is refused: dropping it would put the sandbox on the
                // real pipes.
                let default_prefix = format!("{APP}-{}", pipe_name_part(user_id));
                let (prefix, prefix_override) = match variable("CHAVEIRO_PIPE_PREFIX") {
                    None => (default_prefix.clone(), None),
                    Some(value) => match value.to_str().filter(|text| !text.is_empty()) {
                        Some(text) => {
                            let prefix = pipe_name_part(text);
                            (prefix.clone(), Some(prefix))
                        }
                        None => {
                            return Err(PathsError::Override {
                                variable: "CHAVEIRO_PIPE_PREFIX",
                                expected: "non-empty UTF-8 text",
                                value,
                            });
                        }
                    },
                };
                Ok(Self {
                    config_dir: first(
                        "configuration directory",
                        &["CHAVEIRO_CONFIG_DIR", "APPDATA"],
                        &[APP],
                    )?,
                    cache_dir: first(
                        "cache directory",
                        &["CHAVEIRO_CACHE_DIR", "LOCALAPPDATA"],
                        &[APP, "cache"],
                    )?,
                    state_dir: first(
                        "state directory",
                        &["CHAVEIRO_STATE_DIR", "LOCALAPPDATA"],
                        &[APP],
                    )?,
                    agent: Endpoint::NamedPipe(format!("{prefix}-agent")),
                    control: Endpoint::NamedPipe(format!("{prefix}-control")),
                    wsl: Some(Endpoint::NamedPipe(format!("{prefix}-wsl"))),
                    openssh: Some(Endpoint::NamedPipe(openssh_pipe_name(
                        prefix_override.as_deref(),
                    ))),
                    credential_namespace: namespace(
                        prefix_override.as_deref(),
                        Some(&default_prefix),
                    ),
                })
            }
        }
    }

    /// The directory a test makes its sandbox, or the directory of a socket, in: the
    /// system's temporary directory, unless its path is too long to leave room for a socket
    /// on Unix. macOS's is `/var/folders/xx/<30 characters>/T/`, about 50 bytes, and a socket
    /// path may hold 103 there: with a test's name, `run/` and `agent.sock` added, it does
    /// not fit. Such a system gets `/tmp`.
    #[must_use]
    pub fn sandbox_base_directory() -> PathBuf {
        short_base_for(std::env::temp_dir())
    }

    /// The locations of a test: every directory under `directory` (`config`, `cache`,
    /// `state` and `run`), the pipe prefix `unique` (Windows), and the credential namespace
    /// [`credentials::test_namespace`]`(unique)`. Every test that starts a daemon, or builds
    /// the paths of one, goes through this, so none can reach the credentials of the real
    /// install: the namespace is never `chaveiro` and never `chaveiro-<16 hex>`, and what
    /// a killed test leaves behind is recognised by [`credentials::TEST_NAMESPACE_PREFIX`].
    ///
    /// `unique` is unique to the test run, such as the name of its scratch directory.
    ///
    /// # Errors
    ///
    /// [`PathsError`] when `directory` is not absolute.
    pub fn sandboxed(directory: &Path, unique: &str) -> Result<Self, PathsError> {
        let text = |part: &str| directory.join(part).display().to_string().replace('\\', "/");
        let environment = [
            ("CHAVEIRO_CONFIG_DIR", text("config")),
            ("CHAVEIRO_CACHE_DIR", text("cache")),
            ("CHAVEIRO_STATE_DIR", text("state")),
            ("CHAVEIRO_RUNTIME_DIR", text("run")),
            ("CHAVEIRO_PIPE_PREFIX", unique.to_owned()),
        ];
        let mut paths = Self::resolve(
            System::current(),
            &|name| environment.iter().find(|(key, _)| *key == name).map(|(_, value)| value.into()),
            "test",
        )?;
        paths.credential_namespace = credentials::test_namespace(unique);
        Ok(paths)
    }

    /// The configuration file.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// The audit log.
    #[must_use]
    pub fn audit_log(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    /// The baseline of the configuration: what the user last approved, authenticated by a
    /// key the agent holds only while a vault or a key file is unlocked.
    #[must_use]
    pub fn config_baseline(&self) -> PathBuf {
        self.state_dir.join("config-baseline.json")
    }

    /// The browser profiles paired with each vault, authenticated by a key the agent holds
    /// only while that vault is unlocked.
    #[must_use]
    pub fn browser_pairings(&self) -> PathBuf {
        self.state_dir.join("browser-pairings.json")
    }
}

/// The pipe OpenSSH's agent serves, or the one that stands for it under `prefix_override`.
fn openssh_pipe_name(prefix_override: Option<&str>) -> String {
    const OPENSSH: &str = "openssh-ssh-agent";
    prefix_override.map_or_else(|| OPENSSH.to_owned(), |prefix| format!("{prefix}-{OPENSSH}"))
}

/// The longest temporary directory, in bytes, that [`Paths::sandbox_base_directory`] keeps.
/// A sandbox adds its name (up to about 45 bytes), `/run/agent.sock` (15) to it, and macOS's
/// `sun_path` takes 103 bytes of path.
const LONGEST_KEPT_BASE: usize = 32;

/// `temp_dir`, or `/tmp` on Unix when `temp_dir` is longer than [`LONGEST_KEPT_BASE`].
fn short_base_for(temp_dir: PathBuf) -> PathBuf {
    if cfg!(unix) && temp_dir.as_os_str().len() > LONGEST_KEPT_BASE {
        PathBuf::from("/tmp")
    } else {
        temp_dir
    }
}

/// Whether `path` is absolute on `system`, whatever system this code runs on.
#[must_use]
pub fn is_absolute_for(system: System, path: &Path) -> bool {
    let Some(text) = path.to_str() else { return path.is_absolute() };
    match system {
        System::Linux | System::MacOs => text.starts_with('/'),
        System::Windows => {
            let bytes = text.as_bytes();
            let drive = bytes.len() >= 3
                && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                && bytes.get(1) == Some(&b':')
                && matches!(bytes.get(2), Some(b'\\' | b'/'));
            drive || text.starts_with(r"\\")
        }
    }
}

/// Reduces `text` to what is safe inside a pipe name and an `ssh_config` value: lowercase
/// letters, digits, `.`, `_` and `-`.
fn pipe_name_part(text: &str) -> String {
    text.chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .collect()
}

#[cfg(unix)]
fn current_user_id() -> String {
    crate::ipc::effective_user_id().to_string()
}

#[cfg(windows)]
fn current_user_id() -> String {
    std::env::var("USERNAME").unwrap_or_else(|_| "user".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn linux_defaults_follow_xdg_under_home() {
        let paths =
            Paths::resolve(System::Linux, &lookup(&[("HOME", "/home/ana")]), "1000").unwrap();
        assert_eq!(paths.config_dir, Path::new("/home/ana/.config/chaveiro"));
        assert_eq!(paths.cache_dir, Path::new("/home/ana/.cache/chaveiro"));
        assert_eq!(paths.state_dir, Path::new("/home/ana/.local/state/chaveiro"));
        assert_eq!(paths.config_file(), Path::new("/home/ana/.config/chaveiro/config.toml"));
        assert_eq!(paths.audit_log(), Path::new("/home/ana/.local/state/chaveiro/audit.jsonl"));
        assert_eq!(
            paths.config_baseline(),
            Path::new("/home/ana/.local/state/chaveiro/config-baseline.json")
        );
        assert_eq!(
            paths.browser_pairings(),
            Path::new("/home/ana/.local/state/chaveiro/browser-pairings.json")
        );
        // Without a session runtime directory the sockets go to a per-user directory.
        assert_eq!(paths.agent, Endpoint::UnixSocket("/tmp/chaveiro-1000/agent.sock".into()));
        assert_eq!(paths.control, Endpoint::UnixSocket("/tmp/chaveiro-1000/control.sock".into()));
        assert_eq!(paths.wsl, None);
    }

    #[test]
    fn linux_xdg_variables_win_over_home_and_relative_ones_are_ignored() {
        let environment = [
            ("HOME", "/home/ana"),
            ("XDG_CONFIG_HOME", "/etc/xdg-ana"),
            ("XDG_CACHE_HOME", "relative/cache"),
            ("XDG_STATE_HOME", ""),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ];
        let paths = Paths::resolve(System::Linux, &lookup(&environment), "1000").unwrap();
        assert_eq!(paths.config_dir, Path::new("/etc/xdg-ana/chaveiro"));
        assert_eq!(paths.cache_dir, Path::new("/home/ana/.cache/chaveiro"));
        assert_eq!(paths.state_dir, Path::new("/home/ana/.local/state/chaveiro"));
        assert_eq!(paths.agent, Endpoint::UnixSocket("/run/user/1000/chaveiro/agent.sock".into()));
    }

    #[test]
    fn chaveiro_overrides_are_used_exactly_as_given() {
        let environment = [
            ("HOME", "/home/ana"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("CHAVEIRO_CONFIG_DIR", "/srv/c"),
            ("CHAVEIRO_CACHE_DIR", "/srv/k"),
            ("CHAVEIRO_STATE_DIR", "/srv/s"),
            ("CHAVEIRO_RUNTIME_DIR", "/srv/r"),
        ];
        let paths = Paths::resolve(System::Linux, &lookup(&environment), "1000").unwrap();
        assert_eq!(paths.config_dir, Path::new("/srv/c"));
        assert_eq!(paths.cache_dir, Path::new("/srv/k"));
        assert_eq!(paths.state_dir, Path::new("/srv/s"));
        assert_eq!(paths.agent, Endpoint::UnixSocket("/srv/r/agent.sock".into()));
    }

    #[test]
    fn linux_without_home_names_the_variables_it_needs() {
        let error = Paths::resolve(System::Linux, &lookup(&[]), "1000").unwrap_err();
        assert!(
            matches!(error, PathsError::Unset { location: "configuration directory", .. }),
            "(error for no variables): expected the configuration directory unset | received: \
             {error:?}"
        );
        assert_eq!(
            error.to_string(),
            "(configuration directory): expected an absolute path in one of CHAVEIRO_CONFIG_DIR, \
             XDG_CONFIG_HOME, HOME | received: none set"
        );
    }

    #[test]
    fn windows_uses_appdata_and_per_user_pipes() {
        let environment = [
            ("APPDATA", r"C:\Users\Ana\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\Ana\AppData\Local"),
        ];
        let paths = Paths::resolve(System::Windows, &lookup(&environment), "Ana Souza").unwrap();
        assert_eq!(paths.config_dir, Path::new(r"C:\Users\Ana\AppData\Roaming").join("chaveiro"));
        assert_eq!(paths.state_dir, Path::new(r"C:\Users\Ana\AppData\Local").join("chaveiro"));
        assert_eq!(
            paths.cache_dir,
            Path::new(r"C:\Users\Ana\AppData\Local").join("chaveiro").join("cache")
        );
        assert_eq!(paths.agent, Endpoint::NamedPipe("chaveiro-ana_souza-agent".into()));
        assert_eq!(paths.control, Endpoint::NamedPipe("chaveiro-ana_souza-control".into()));
        assert_eq!(paths.wsl, Some(Endpoint::NamedPipe("chaveiro-ana_souza-wsl".into())));
        assert_eq!(paths.openssh, Some(Endpoint::NamedPipe("openssh-ssh-agent".into())));
    }

    #[test]
    fn windows_pipe_prefix_can_be_overridden() {
        let environment = [
            ("APPDATA", r"C:\a"),
            ("LOCALAPPDATA", r"C:\l"),
            ("CHAVEIRO_PIPE_PREFIX", "Test Run/7"),
        ];
        let paths = Paths::resolve(System::Windows, &lookup(&environment), "ana").unwrap();
        assert_eq!(paths.agent, Endpoint::NamedPipe("test_run_7-agent".into()));
    }

    #[test]
    fn windows_ignores_relative_directories() {
        let environment = [("APPDATA", r"AppData\Roaming"), ("LOCALAPPDATA", r"C:\l")];
        let error = Paths::resolve(System::Windows, &lookup(&environment), "ana").unwrap_err();
        assert_eq!(
            error,
            PathsError::Unset {
                location: "configuration directory",
                tried: &["CHAVEIRO_CONFIG_DIR", "APPDATA"]
            }
        );
    }

    /// A system with an environment that holds valid directories (so a fall-back to them is
    /// possible and shows up) and the `CHAVEIRO_*` directory overrides it reads.
    struct Scenario {
        system: System,
        environment: &'static [(&'static str, &'static str)],
        overrides: &'static [&'static str],
    }

    const UNIX_OVERRIDES: &[&str] = &[
        "CHAVEIRO_CONFIG_DIR",
        "CHAVEIRO_CACHE_DIR",
        "CHAVEIRO_STATE_DIR",
        "CHAVEIRO_RUNTIME_DIR",
    ];

    const WINDOWS_ENVIRONMENT: &[(&str, &str)] =
        &[("APPDATA", r"C:\Users\Ana\AppData\Roaming"), ("LOCALAPPDATA", r"C:\l")];

    fn scenarios() -> [Scenario; 3] {
        [
            Scenario {
                system: System::Linux,
                environment: &[
                    ("HOME", "/home/ana"),
                    ("XDG_CONFIG_HOME", "/home/ana/xdg/config"),
                    ("XDG_CACHE_HOME", "/home/ana/xdg/cache"),
                    ("XDG_STATE_HOME", "/home/ana/xdg/state"),
                    ("XDG_RUNTIME_DIR", "/run/user/1000"),
                ],
                overrides: UNIX_OVERRIDES,
            },
            Scenario {
                system: System::MacOs,
                environment: &[("HOME", "/Users/ana")],
                overrides: UNIX_OVERRIDES,
            },
            Scenario {
                system: System::Windows,
                environment: WINDOWS_ENVIRONMENT,
                overrides: &["CHAVEIRO_CONFIG_DIR", "CHAVEIRO_CACHE_DIR", "CHAVEIRO_STATE_DIR"],
            },
        ]
    }

    /// Resolves `system` with `environment` plus `name` set to `value`, expecting a refusal,
    /// and returns its message.
    fn refusal_message(
        system: System,
        environment: &[(&str, &str)],
        name: &str,
        value: &str,
    ) -> String {
        let lookup = |wanted: &str| {
            if wanted == name {
                Some(OsString::from(value))
            } else {
                environment
                    .iter()
                    .find(|(key, _)| *key == wanted)
                    .map(|(_, found)| OsString::from(found))
            }
        };
        match Paths::resolve(system, &lookup, "1000") {
            Err(error) => error.to_string(),
            Ok(paths) => panic!(
                "({name} on {system:?}): expected {value:?} to be refused | received the real \
                 directories: {paths:?}"
            ),
        }
    }

    #[test]
    fn a_relative_chaveiro_override_is_refused_naming_the_variable_and_the_value() {
        for Scenario { system, environment, overrides } in scenarios() {
            for name in overrides {
                for value in ["sandbox", "./sandbox", "../sandbox", " "] {
                    assert_eq!(
                        refusal_message(system, environment, name, value),
                        format!("({name}): expected an absolute path | received: \"{value}\""),
                        "(relative {name} on {system:?})"
                    );
                }
            }
        }
    }

    #[test]
    fn a_home_relative_override_is_refused_because_nothing_expands_the_tilde() {
        // `CHAVEIRO_CONFIG_DIR='~/x'` (quoted, or set by a program) is not expanded by
        // anything between the shell and here.
        assert_eq!(
            refusal_message(
                System::Linux,
                scenarios()[0].environment,
                "CHAVEIRO_CONFIG_DIR",
                "~/x"
            ),
            "(CHAVEIRO_CONFIG_DIR): expected an absolute path | received: \"~/x\"",
        );
    }

    #[test]
    fn a_windows_path_that_names_no_drive_is_refused_and_prints_its_backslashes_once() {
        for value in [r"\sandbox", r"C:sandbox", "/sandbox"] {
            assert_eq!(
                refusal_message(System::Windows, WINDOWS_ENVIRONMENT, "CHAVEIRO_STATE_DIR", value),
                format!("(CHAVEIRO_STATE_DIR): expected an absolute path | received: \"{value}\""),
            );
        }
    }

    #[test]
    fn a_windows_path_with_a_drive_or_a_unc_root_is_accepted() {
        for value in [r"C:\sandbox", "c:/sandbox", r"\\server\share\sandbox"] {
            let lookup = |name: &str| match name {
                "CHAVEIRO_STATE_DIR" => Some(OsString::from(value)),
                other => lookup(WINDOWS_ENVIRONMENT)(other),
            };
            let paths = Paths::resolve(System::Windows, &lookup, "ana").unwrap();
            assert_eq!(paths.state_dir, Path::new(value), "(CHAVEIRO_STATE_DIR {value})");
        }
    }

    #[test]
    fn an_empty_chaveiro_override_is_refused_not_treated_as_unset() {
        // `CHAVEIRO_CONFIG_DIR="$SANDBOX"` with `$SANDBOX` unset exports an empty value,
        // which must not send a sandbox to the real directories.
        for Scenario { system, environment, overrides } in scenarios() {
            for name in overrides {
                assert_eq!(
                    refusal_message(system, environment, name, ""),
                    format!("({name}): expected an absolute path | received: \"\""),
                    "(empty {name} on {system:?})"
                );
            }
        }
        assert_eq!(
            refusal_message(System::Windows, WINDOWS_ENVIRONMENT, "CHAVEIRO_PIPE_PREFIX", ""),
            "(CHAVEIRO_PIPE_PREFIX): expected non-empty UTF-8 text | received: \"\"",
        );
    }

    #[test]
    fn an_empty_system_variable_is_still_skipped() {
        // Only the `CHAVEIRO_*` overrides are strict.
        let environment = [("HOME", "/home/ana"), ("XDG_CONFIG_HOME", ""), ("XDG_RUNTIME_DIR", "")];
        let paths = Paths::resolve(System::Linux, &lookup(&environment), "1000").unwrap();
        assert_eq!(paths.config_dir, Path::new("/home/ana/.config/chaveiro"));
        assert_eq!(paths.agent, Endpoint::UnixSocket("/tmp/chaveiro-1000/agent.sock".into()));
    }

    #[test]
    fn a_relative_override_is_refused_through_the_variables_a_program_passes_in() {
        // `chaveiro-wsl` resolves through `from_variables`, with the prefix from its command
        // line and the rest from the environment.
        let environment = [
            ("HOME", "/home/ana"),
            ("APPDATA", r"C:\a"),
            ("LOCALAPPDATA", r"C:\l"),
            ("CHAVEIRO_CONFIG_DIR", "sandbox"),
        ];
        let resolved = Paths::from_variables(&lookup(&environment));
        assert_eq!(
            resolved.map_err(|error| error.to_string()),
            Err("(CHAVEIRO_CONFIG_DIR): expected an absolute path | received: \"sandbox\""
                .to_owned()),
        );
    }

    #[test]
    fn a_pipe_prefix_that_is_not_text_is_refused_instead_of_the_real_pipes_being_used() {
        #[cfg(windows)]
        let not_text = {
            use std::os::windows::ffi::OsStringExt;
            OsString::from_wide(&[0x0073, 0xD800])
        };
        #[cfg(unix)]
        let not_text = {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(vec![b's', 0xFF])
        };
        let given = not_text.clone();
        let lookup = move |name: &str| match name {
            "CHAVEIRO_PIPE_PREFIX" => Some(given.clone()),
            "APPDATA" | "LOCALAPPDATA" => Some(OsString::from(r"C:\a")),
            _ => None,
        };
        let error = Paths::resolve(System::Windows, &lookup, "ana").map(|paths| paths.agent);
        assert_eq!(
            error.map_err(|error| error.to_string()),
            Err(format!(
                "(CHAVEIRO_PIPE_PREFIX): expected non-empty UTF-8 text | received: \"{}\"",
                not_text.to_string_lossy()
            )),
        );
    }

    #[test]
    fn without_overrides_the_credentials_keep_the_names_of_earlier_versions() {
        for Scenario { system, environment, .. } in scenarios() {
            let paths = Paths::resolve(system, &lookup(environment), "1000").unwrap();
            assert_eq!(
                paths.credential_namespace, "chaveiro",
                "(namespace on {system:?} with no override): expected the legacy one"
            );
        }
        // The other overrides move files and sockets, not the user's credential stores.
        let environment = [
            ("APPDATA", r"C:\a"),
            ("LOCALAPPDATA", r"C:\l"),
            ("CHAVEIRO_CONFIG_DIR", r"C:\config"),
            ("CHAVEIRO_CACHE_DIR", r"C:\cache"),
        ];
        let paths = Paths::resolve(System::Windows, &lookup(&environment), "ana").unwrap();
        assert_eq!(
            paths.credential_namespace, "chaveiro",
            "(namespace with only the config and cache overrides): expected the legacy one"
        );
    }

    #[test]
    fn a_state_directory_override_gives_the_instance_a_namespace_of_its_own() {
        let real = Paths::resolve(System::Linux, &lookup(&[("HOME", "/home/ana")]), "1000");
        let sandbox = |state: &'static str| {
            let environment = [("HOME", "/home/ana"), ("CHAVEIRO_STATE_DIR", state)];
            Paths::resolve(System::MacOs, &lookup(&environment), "501").unwrap()
        };
        let (first, second) = (sandbox("/srv/one"), sandbox("/srv/two"));
        assert_ne!(
            first.credential_namespace, second.credential_namespace,
            "(namespaces of /srv/one and /srv/two): expected different ones"
        );
        assert_ne!(
            first.credential_namespace,
            real.unwrap().credential_namespace,
            "(namespaces of /srv/one and the real install): expected different ones"
        );
        assert_eq!(
            first.credential_namespace,
            sandbox("/srv/one/").credential_namespace,
            "(namespaces of /srv/one and /srv/one/): expected one"
        );
    }

    #[test]
    fn on_windows_the_pipe_prefix_moves_the_credentials_too() {
        let namespace = |prefix: Option<&'static str>| {
            let mut environment = WINDOWS_ENVIRONMENT.to_vec();
            environment.extend(prefix.map(|prefix| ("CHAVEIRO_PIPE_PREFIX", prefix)));
            Paths::resolve(System::Windows, &lookup(&environment), "ana")
                .unwrap()
                .credential_namespace
        };
        assert_eq!(namespace(None), "chaveiro", "(no prefix): expected the legacy namespace");
        assert_ne!(
            namespace(Some("qu-e2e")),
            "chaveiro",
            "(prefix qu-e2e): expected a derived one"
        );
        assert_ne!(
            namespace(Some("qu-e2e")),
            namespace(Some("other")),
            "(prefixes qu-e2e and other): expected different namespaces"
        );
        // The pipes spell it the same, so the instance is the same.
        assert_eq!(
            namespace(Some("QU E2E")),
            namespace(Some("qu_e2e")),
            "(prefixes QU E2E and qu_e2e): expected one namespace"
        );
        // Off Windows the prefix names no pipe, so it moves nothing.
        let environment = [("HOME", "/home/ana"), ("CHAVEIRO_PIPE_PREFIX", "qu-e2e")];
        let linux = Paths::resolve(System::Linux, &lookup(&environment), "1000").unwrap();
        assert_eq!(
            linux.credential_namespace, "chaveiro",
            "(prefix on Linux): expected the legacy namespace"
        );
    }

    /// An install that exports the override for the directory it already uses keeps the
    /// names it stored its credentials under: the override changes nothing there.
    #[test]
    fn an_override_equal_to_the_default_keeps_the_legacy_namespace_on_each_system() {
        /// A system, its environment, the `CHAVEIRO_STATE_DIR` to give it and the user.
        type StateCase<'a> = (System, &'a [(&'a str, &'a str)], &'a str, &'a str);
        let cases: [StateCase<'_>; 5] = [
            (System::Linux, &[("HOME", "/home/ana")], "/home/ana/.local/state/chaveiro/", "1000"),
            (
                System::Linux,
                &[("HOME", "/home/ana"), ("XDG_STATE_HOME", "/home/ana/xdg/state")],
                "/home/ana/xdg/state/chaveiro",
                "1000",
            ),
            (System::MacOs, &[("HOME", "/Users/ana")], "/Users/Ana/Library/Logs/chaveiro", "501"),
            (System::Windows, WINDOWS_ENVIRONMENT, r"C:\L\chaveiro", "ana"),
            (System::Windows, WINDOWS_ENVIRONMENT, "c:/l/./sandbox/../chaveiro/", "ana"),
        ];
        for (system, environment, state_dir, user) in cases {
            // `resolve` joins with the host's separator, so the default of a system with
            // the other kind of separator reads differently here than where it runs.
            // `credentials::tests` covers each system's comparison on its own.
            if cfg!(windows) != (system == System::Windows) {
                continue;
            }
            let mut variables = environment.to_vec();
            variables.push(("CHAVEIRO_STATE_DIR", state_dir));
            let paths = Paths::resolve(system, &lookup(&variables), user).unwrap();
            assert_eq!(
                paths.credential_namespace, "chaveiro",
                "(CHAVEIRO_STATE_DIR={state_dir} on {system:?}, which is its default): expected \
                 the legacy namespace"
            );
        }
        // The default pipe prefix is no override either, and the user name is cleaned the
        // way the pipes clean it.
        let environment = [
            ("APPDATA", r"C:\a"),
            ("LOCALAPPDATA", r"C:\l"),
            ("CHAVEIRO_PIPE_PREFIX", "Chaveiro-Ana Souza"),
        ];
        let paths = Paths::resolve(System::Windows, &lookup(&environment), "Ana Souza").unwrap();
        assert_eq!(
            paths.agent,
            Endpoint::NamedPipe("chaveiro-ana_souza-agent".into()),
            "(pipe of prefix Chaveiro-Ana Souza): expected the default pipe of Ana Souza"
        );
        assert_eq!(
            paths.credential_namespace, "chaveiro",
            "(prefix Chaveiro-Ana Souza, the default of Ana Souza once cleaned): expected the \
             legacy namespace"
        );
    }

    #[test]
    fn an_override_that_is_not_the_default_counts_even_when_the_default_is_unknown() {
        // No HOME on Linux: the default state directory cannot be worked out, and the
        // override is what settles it.
        let environment = [
            ("CHAVEIRO_CONFIG_DIR", "/srv/c"),
            ("CHAVEIRO_CACHE_DIR", "/srv/k"),
            ("CHAVEIRO_STATE_DIR", "/srv/s"),
        ];
        let paths = Paths::resolve(System::Linux, &lookup(&environment), "1000").unwrap();
        assert_ne!(
            paths.credential_namespace, "chaveiro",
            "(CHAVEIRO_STATE_DIR=/srv/s with no default to compare): expected a derived namespace"
        );
    }

    #[test]
    fn macos_uses_the_library_folders_and_a_short_socket_directory() {
        let paths =
            Paths::resolve(System::MacOs, &lookup(&[("HOME", "/Users/ana")]), "501").unwrap();
        assert_eq!(paths.config_dir, Path::new("/Users/ana/Library/Application Support/chaveiro"));
        assert_eq!(paths.cache_dir, Path::new("/Users/ana/Library/Caches/chaveiro"));
        assert_eq!(paths.state_dir, Path::new("/Users/ana/Library/Logs/chaveiro"));
        assert_eq!(paths.agent, Endpoint::UnixSocket("/Users/ana/.chaveiro/agent.sock".into()));
    }

    #[test]
    fn identity_agent_value_uses_forward_slashes_for_a_pipe() {
        let pipe = Endpoint::NamedPipe("chaveiro-ana-agent".into());
        assert_eq!(pipe.identity_agent(), "//./pipe/chaveiro-ana-agent");
        assert_eq!(pipe.to_string(), r"\\.\pipe\chaveiro-ana-agent");
        let socket = Endpoint::UnixSocket("/run/user/1000/chaveiro/agent.sock".into());
        assert_eq!(socket.identity_agent(), "/run/user/1000/chaveiro/agent.sock");
        assert_eq!(socket.to_string(), "/run/user/1000/chaveiro/agent.sock");
    }

    #[test]
    fn variables_given_in_place_of_the_environment_are_used() {
        let given = [
            ("HOME", "/home/ana"),
            ("APPDATA", r"C:\a"),
            ("LOCALAPPDATA", r"C:\l"),
            ("CHAVEIRO_CONFIG_DIR", if cfg!(windows) { r"C:\given" } else { "/given" }),
            ("CHAVEIRO_PIPE_PREFIX", "sandbox"),
        ];
        let paths = Paths::from_variables(&lookup(&given)).unwrap();
        assert!(paths.config_dir.ends_with("given"), "received: {:?}", paths.config_dir);
        if cfg!(windows) {
            assert_eq!(paths.wsl, Some(Endpoint::NamedPipe("sandbox-wsl".into())));
            assert_eq!(
                paths.openssh,
                Some(Endpoint::NamedPipe("sandbox-openssh-ssh-agent".into())),
                "(a sandbox): expected never the real OpenSSH name"
            );
        }
    }

    /// Regression for issue #109: the paths a test builds for a daemon must name its
    /// credentials in a test namespace of their own. With `chaveiro` they would be the user's
    /// real entries, and with `chaveiro-<16 hex>` a leftover could not be told from a real
    /// sandbox's.
    #[test]
    fn sandboxed_paths_name_their_credentials_in_a_test_namespace_of_their_own() {
        let root = std::env::temp_dir().join("chaveiro-paths-sandboxed");
        let first = Paths::sandboxed(&root.join("one"), "chaveiro-paths-one").unwrap();
        let second = Paths::sandboxed(&root.join("two"), "chaveiro-paths-two").unwrap();
        for paths in [&first, &second] {
            assert!(
                paths.credential_namespace.starts_with(credentials::TEST_NAMESPACE_PREFIX),
                "(credential namespace of sandboxed paths): expected it to start with {} | \
                 received: {}",
                credentials::TEST_NAMESPACE_PREFIX,
                paths.credential_namespace
            );
            assert_ne!(
                paths.credential_namespace,
                credentials::LEGACY_NAMESPACE,
                "(credential namespace of sandboxed paths): expected not the legacy one"
            );
        }
        assert_ne!(
            first.credential_namespace, second.credential_namespace,
            "(credential namespaces of two sandboxes): expected them to differ"
        );
        // Everything else resolves as the overrides say.
        assert_eq!(first.state_dir, root.join("one").join("state"));
        assert_eq!(first.cache_dir, root.join("one").join("cache"));
        assert_eq!(first.config_file(), root.join("one").join("config").join("config.toml"));
    }

    #[test]
    fn the_sandbox_base_keeps_a_short_temporary_directory_and_replaces_a_long_one() {
        let macos_style = PathBuf::from("/var/folders/gh/0q0kzs3n3_4pm1ng7yc8bw0000gn/T/");
        let short = PathBuf::from("/tmp");
        assert_eq!(short_base_for(short.clone()), short, "(short temporary directory)");
        if cfg!(unix) {
            assert_eq!(
                short_base_for(macos_style),
                PathBuf::from("/tmp"),
                "(macOS-style temporary directory): expected /tmp"
            );
        } else {
            // Windows binds no sockets by path: the directory is left as it is.
            assert_eq!(short_base_for(macos_style.clone()), macos_style);
        }
        let base = Paths::sandbox_base_directory();
        // The longest sandbox path a test builds must still fit macOS's sun_path.
        let socket = base.join("x".repeat(45)).join("run").join("agent.sock");
        assert!(
            !cfg!(unix) || socket.as_os_str().len() < 104,
            "(sandbox socket path): expected under 104 bytes | received: {} bytes, {}",
            socket.as_os_str().len(),
            socket.display()
        );
    }

    #[test]
    fn sandboxed_paths_of_a_relative_directory_are_an_error() {
        let error = Paths::sandboxed(Path::new("relative/dir"), "x").unwrap_err();
        assert!(
            // Which directory is refused first depends on the system.
            matches!(error, PathsError::Override { expected: "an absolute path", .. }),
            "(sandboxed relative directory): expected an override refused as not absolute | \
             received: {error:?}"
        );
    }

    #[test]
    fn process_environment_resolves_on_this_machine() {
        let paths = Paths::from_process_environment().unwrap();
        assert!(paths.config_dir.is_absolute(), "received: {:?}", paths.config_dir);
        assert_eq!(System::current() == System::Windows, paths.wsl.is_some());
    }
}
