// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's command line. It has four options, so it is parsed by hand, and one more
//! that only the agent gives itself.

use std::ffi::OsString;
use std::path::PathBuf;

use chaveiro_platform::restart::STARTED_SIGNAL_OPTION;

/// The usage text.
pub const USAGE: &str = "\
chaveiro-agent: the chaveiro daemon

It holds your SSH keys, serves the ssh-agent protocol and asks before signing.
It is normally started at login; use the `chaveiro` command to talk to it.

Usage: chaveiro-agent [--config <file>] [--check]

Options:
  -c, --config <file>  Read this configuration instead of the default one. The file
                       must exist
      --check          Read the configuration and the key files the way the daemon
                       does, print what is wrong with them and exit: 0 when nothing
                       is, 1 for a key file or a database, 4 for a configuration the
                       daemon refuses. Nothing is served and no running agent is
                       touched
  -V, --version        Print the version
  -h, --help           Print this help
";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Run the daemon.
    Run {
        /// The configuration file, when given.
        config_file: Option<PathBuf>,
        /// Set in the agent that a first process started out of its launcher's reach: the
        /// pipe name that followed [`STARTED_SIGNAL_OPTION`], which
        /// [`chaveiro_platform::restart::restart_detached`] checks.
        started_signal: Option<String>,
    },
    /// Validate the configuration and the key files it names, without serving.
    Check {
        /// The configuration file, when given.
        config_file: Option<PathBuf>,
    },
    /// Print the version and exit.
    Version,
    /// Print the usage text and exit.
    Help,
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// A message naming the argument that was not understood.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Invocation, String> {
    let mut config_file = None;
    let mut check = false;
    let mut started_signal = None;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("-h" | "--help") => return Ok(Invocation::Help),
            Some("-V" | "--version") => return Ok(Invocation::Version),
            Some("--check") => check = true,
            Some(STARTED_SIGNAL_OPTION) => {
                let value = arguments.next();
                let name = value.as_ref().and_then(|value| value.to_str()).map(str::to_owned);
                started_signal = Some(name.ok_or_else(|| {
                    format!(
                        "({STARTED_SIGNAL_OPTION}): expected a pipe name after it | received: {}",
                        value
                            .map_or_else(|| "nothing".into(), |v| v.to_string_lossy().into_owned())
                    )
                })?);
            }
            Some("-c" | "--config") => {
                let value = arguments.next().ok_or_else(|| {
                    "(--config): expected a file path after it | received: nothing".to_owned()
                })?;
                config_file = Some(PathBuf::from(value));
            }
            Some(text) if text.starts_with("--config=") => {
                config_file = Some(PathBuf::from(text.trim_start_matches("--config=")));
            }
            _ => {
                return Err(format!(
                    "(argument): expected --config <file> | --check | --version | --help | received: {}",
                    argument.to_string_lossy()
                ));
            }
        }
    }
    Ok(if check {
        Invocation::Check { config_file }
    } else {
        Invocation::Run { config_file, started_signal }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(arguments: &[&str]) -> Result<Invocation, String> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn no_arguments_runs_with_the_default_configuration() {
        assert_eq!(parse_all(&[]), Ok(Invocation::Run { config_file: None, started_signal: None }));
    }

    #[test]
    fn the_started_signal_marks_a_restarted_agent_and_keeps_the_rest() {
        assert_eq!(
            parse_all(&["--config", "/etc/c.toml", "--started-signal", "chaveiro-restart-12ab"]),
            Ok(Invocation::Run {
                config_file: Some(PathBuf::from("/etc/c.toml")),
                // The restart checks the name's form, so the parser takes any text.
                started_signal: Some("chaveiro-restart-12ab".to_owned()),
            })
        );
        assert_eq!(
            parse_all(&["--started-signal"]).unwrap_err(),
            "(--started-signal): expected a pipe name after it | received: nothing"
        );
        // Not for users, so the help leaves it out.
        assert!(!USAGE.contains(STARTED_SIGNAL_OPTION));
    }

    #[test]
    fn config_is_accepted_in_three_spellings() {
        let expected = Ok(Invocation::Run {
            config_file: Some(PathBuf::from("/etc/c.toml")),
            started_signal: None,
        });
        assert_eq!(parse_all(&["--config", "/etc/c.toml"]), expected);
        assert_eq!(parse_all(&["-c", "/etc/c.toml"]), expected);
        assert_eq!(parse_all(&["--config=/etc/c.toml"]), expected);
    }

    #[test]
    fn check_validates_instead_of_running_with_or_without_a_configuration() {
        assert_eq!(parse_all(&["--check"]), Ok(Invocation::Check { config_file: None }));
        let expected = Ok(Invocation::Check { config_file: Some(PathBuf::from("/etc/c.toml")) });
        assert_eq!(parse_all(&["--check", "--config", "/etc/c.toml"]), expected);
        assert_eq!(parse_all(&["-c", "/etc/c.toml", "--check"]), expected);
    }

    #[test]
    fn help_and_version_win_over_what_follows() {
        assert_eq!(parse_all(&["--help", "--bogus"]), Ok(Invocation::Help));
        assert_eq!(parse_all(&["-h"]), Ok(Invocation::Help));
        assert_eq!(parse_all(&["--version"]), Ok(Invocation::Version));
        assert_eq!(parse_all(&["-V"]), Ok(Invocation::Version));
    }

    #[test]
    fn unknown_argument_and_missing_value_are_named() {
        assert_eq!(
            parse_all(&["--verbose"]).unwrap_err(),
            "(argument): expected --config <file> | --check | --version | --help | received: --verbose"
        );
        assert_eq!(
            parse_all(&["--config"]).unwrap_err(),
            "(--config): expected a file path after it | received: nothing"
        );
    }

    #[test]
    fn usage_mentions_every_option() {
        for option in ["--config", "--check", "--version", "--help"] {
            assert!(USAGE.contains(option), "option {option}");
        }
    }
}
