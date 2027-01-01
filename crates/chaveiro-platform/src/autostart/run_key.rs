// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: a value under the per-user `Run` key, which Explorer runs at logon.

use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use windows_sys::Win32::System::Registry::REG_SZ;
use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};

use super::AutostartState;
use crate::registry;

/// The per-user key whose values run at logon, under `HKEY_CURRENT_USER`.
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// The name of the agent's value under that key.
pub(crate) const VALUE_NAME: &str = "chaveiro-agent";

/// The agent's value under a key of `HKEY_CURRENT_USER`: the `Run` key, or a throwaway key
/// in tests.
pub(crate) struct RunKey {
    subkey: String,
}

impl RunKey {
    /// The current user's real `Run` key.
    pub(crate) fn current_user() -> Self {
        Self { subkey: RUN_SUBKEY.to_owned() }
    }

    #[cfg(test)]
    fn under(subkey: &str) -> Self {
        Self { subkey: subkey.to_owned() }
    }

    pub(crate) fn status(&self) -> io::Result<AutostartState> {
        Ok(match self.read()? {
            Some(command) => {
                AutostartState::Registered { program: program_in_command(&command, Path::is_file) }
            }
            None => AutostartState::NotRegistered,
        })
    }

    /// Writes the quoted `program` as the value, replacing any earlier one.
    pub(crate) fn enable(&self, program: &Path) -> io::Result<()> {
        registry::write_text(&self.subkey, VALUE_NAME, &quoted_command(program)?, REG_SZ)
    }

    /// Removes the value. Returns false when there was none.
    pub(crate) fn disable(&self) -> io::Result<bool> {
        registry::remove_value(&self.subkey, VALUE_NAME)
    }

    /// The value's text, or `None` when the key or the value does not exist.
    fn read(&self) -> io::Result<Option<String>> {
        let value = registry::read_text(&self.subkey, VALUE_NAME, registry::EXPANDED)?;
        Ok(value.map(|(text, _kind)| text))
    }
}

/// `program` in double quotes, the form a `Run` value needs for a path with spaces.
fn quoted_command(program: &Path) -> io::Result<String> {
    let text = program.to_str().filter(|text| !text.contains(['"', '\0'])).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "(agent path): expected UTF-16 text without quotes or NUL | received: {}",
                program.display()
            ),
        )
    })?;
    Ok(format!("\"{text}\""))
}

/// The program a `Run` value starts: the quoted part, or for an unquoted value the way
/// `CreateProcess` reads it. It tries the text up to each space, shortest first, and takes
/// the first that `exists` finds a file for, so `C:\Tools\agent.exe --x` is the program
/// `C:\Tools\agent.exe`. When none exists, the program is the text up to the first
/// argument (a word starting with `-` or `/`), or all of it, so a program that is gone is
/// still named by its path. This chaveiro writes only quoted values; others come from
/// other tools or an older version.
fn program_in_command(command: &str, exists: impl Fn(&Path) -> bool) -> PathBuf {
    let command = command.trim();
    if let Some((program, _)) = command.strip_prefix('"').and_then(|rest| rest.split_once('"')) {
        return PathBuf::from(program);
    }
    let spaces = command.char_indices().filter(|(_, character)| character.is_whitespace());
    let prefixes = spaces.map(|(index, _)| &command[..index]).chain(std::iter::once(command));
    for prefix in prefixes {
        if exists(Path::new(prefix)) {
            return PathBuf::from(prefix);
        }
    }
    let arguments_start = [command.find(" -"), command.find(" /")].into_iter().flatten().min();
    PathBuf::from(arguments_start.map_or(command, |index| &command[..index]))
}

/// Starts `program` with no window, outside this console's process group and with its
/// standard streams closed, so it outlives the command that started it.
pub(crate) fn start_detached(program: &Path) -> io::Result<()> {
    Command::new(program)
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("({}): expected the agent to start | received: {error}", program.display()),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::tests::ThrowawayKey;

    #[test]
    fn enable_writes_the_quoted_program_and_disable_removes_it() {
        let throwaway = ThrowawayKey::new("autostart");
        let key = RunKey::under(&throwaway.0);
        assert_eq!(key.status().unwrap(), AutostartState::NotRegistered);
        assert!(!key.disable().unwrap(), "(disable with no key): expected false");

        let program = Path::new(r"C:\Program Files\chaveiro\chaveiro-agent.exe");
        key.enable(program).unwrap();
        assert_eq!(
            key.read().unwrap().as_deref(),
            Some(r#""C:\Program Files\chaveiro\chaveiro-agent.exe""#),
            "(Run value): expected the quoted path"
        );
        assert_eq!(key.status().unwrap(), AutostartState::Registered { program: program.into() });

        let moved = Path::new(r"D:\tools\chaveiro-agent.exe");
        key.enable(moved).unwrap();
        assert_eq!(key.status().unwrap(), AutostartState::Registered { program: moved.into() });

        assert!(key.disable().unwrap(), "(disable of a registered agent): expected true");
        assert!(!key.disable().unwrap(), "(second disable): expected false");
        assert_eq!(key.status().unwrap(), AutostartState::NotRegistered);
    }

    #[test]
    fn real_run_key_is_the_per_user_one() {
        assert_eq!(RunKey::current_user().subkey, RUN_SUBKEY);
    }

    #[test]
    fn program_is_read_from_quoted_and_unquoted_commands() {
        let cases = [
            (r#""C:\a b\agent.exe""#, r"C:\a b\agent.exe"),
            (r#""C:\a b\agent.exe" --flag"#, r"C:\a b\agent.exe"),
            (r"C:\agent.exe", r"C:\agent.exe"),
            (r#"  "C:\agent.exe"  "#, r"C:\agent.exe"),
        ];
        for (command, expected) in cases {
            assert_eq!(
                program_in_command(command, |_| false),
                PathBuf::from(expected),
                "(program in {command:?}): expected {expected}"
            );
        }
    }

    /// The files a test says exist, standing in for the file system.
    struct FakeFiles(Vec<PathBuf>);

    impl FakeFiles {
        fn exists(&self, path: &Path) -> bool {
            self.0.iter().any(|file| file == path)
        }
    }

    #[test]
    fn an_unquoted_value_with_arguments_names_the_program_not_the_whole_text() {
        let present = FakeFiles(vec![PathBuf::from(r"C:\Tools\chaveiro-agent.exe")]);
        let spaced = FakeFiles(vec![PathBuf::from(r"C:\Program Files\chaveiro\agent.exe")]);
        let none = FakeFiles(Vec::new());
        let cases = [
            // The program exists: the text up to the space where it ends.
            (&present, r"C:\Tools\chaveiro-agent.exe --x", r"C:\Tools\chaveiro-agent.exe"),
            // A path with spaces, as CreateProcess reads it, with and without arguments.
            (
                &spaced,
                r"C:\Program Files\chaveiro\agent.exe",
                r"C:\Program Files\chaveiro\agent.exe",
            ),
            (
                &spaced,
                r"C:\Program Files\chaveiro\agent.exe /y",
                r"C:\Program Files\chaveiro\agent.exe",
            ),
            // The program is gone: still named by its path, not with its arguments.
            (&none, r"C:\Tools\chaveiro-agent.exe --x", r"C:\Tools\chaveiro-agent.exe"),
            (&none, r"C:\Tools\chaveiro-agent.exe /x --y", r"C:\Tools\chaveiro-agent.exe"),
            (&none, r"C:\Program Files\chaveiro\agent.exe", r"C:\Program Files\chaveiro\agent.exe"),
        ];
        for (files, command, expected) in cases {
            assert_eq!(
                program_in_command(command, |path| files.exists(path)),
                PathBuf::from(expected),
                "(program in {command:?}): expected {expected}"
            );
        }
    }

    #[test]
    fn quoted_command_refuses_a_path_with_a_quote() {
        assert_eq!(quoted_command(Path::new(r"C:\a\b.exe")).unwrap(), r#""C:\a\b.exe""#);
        let error = quoted_command(Path::new(r#"C:\a"b.exe"#)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains(r#"received: C:\a"b.exe"#), "received: {error}");
    }

    #[test]
    fn start_detached_names_a_missing_program() {
        let missing = Path::new(r"C:\chaveiro-test-missing\chaveiro-agent.exe");
        let error = start_detached(missing).unwrap_err();
        assert!(
            error.to_string().starts_with(r"(C:\chaveiro-test-missing\chaveiro-agent.exe)"),
            "(start error): expected the program path first | received: {error}"
        );
    }
}
