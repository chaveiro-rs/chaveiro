// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro wsl`: putting the listener of this install into a WSL distribution, from
//! Windows.
//!
//! The Windows packages hold the Linux `chaveiro-wsl` beside the programs, as
//! [`LISTENER_FILE_NAME`]. `install` runs a short shell script in the distribution that
//! copies it to `~/.local/bin/chaveiro-wsl` and runs that program's own `install`, which
//! writes and starts the service. The listener and the agent then come from one release.
//!
//! The script goes to the shell on standard input: a path on the command line would cross
//! the quoting rules of Windows, `wsl.exe` and the shell. It is in the distribution's own
//! `/bin/sh` that everything runs, as its default user.

use std::path::Path;
use std::process::ExitCode;

use chaveiro_i18n::tr;

use crate::cli::WslAction;

/// The Linux listener in the directory of the Windows programs.
pub const LISTENER_FILE_NAME: &str = "chaveiro-wsl-linux";

/// The relay, in the same directory.
const RELAY_FILE_NAME: &str = "chaveiro-wsl.exe";

/// What `chaveiro-wsl status` exits with when its service is not installed.
const EXIT_NOT_INSTALLED: u8 = 3;

/// Runs a shell script in a WSL distribution.
pub trait DistributionShell {
    /// Runs `script` with `/bin/sh` in `distribution`, or in the default one, with its
    /// output going to this terminal; returns the exit status.
    ///
    /// # Errors
    ///
    /// A message when WSL cannot be started.
    fn run(&self, distribution: Option<&str>, script: &str) -> Result<u8, String>;
}

/// Carries out `chaveiro wsl <action>` for the install that `executable` belongs to.
/// `pipe_prefix` is `CHAVEIRO_PIPE_PREFIX`, which does not cross into WSL by itself.
///
/// # Errors
///
/// A message naming what is missing: a file of the install, or WSL itself.
pub fn execute(
    action: &WslAction,
    executable: &Path,
    pipe_prefix: Option<&str>,
    shell: &dyn DistributionShell,
) -> Result<ExitCode, String> {
    let (distribution, script) = match action {
        WslAction::Install { distribution } => {
            let listener = file_beside(executable, LISTENER_FILE_NAME)?;
            let relay = file_beside(executable, RELAY_FILE_NAME)?;
            (distribution, install_script(&listener, &relay, pipe_prefix))
        }
        WslAction::Status { distribution } => (distribution, status_script()),
        WslAction::Uninstall { distribution } => (distribution, uninstall_script()),
    };
    shell.run(distribution.as_deref(), &script).map(ExitCode::from)
}

/// `name` in the directory of `executable`, as text for the script.
fn file_beside(executable: &Path, name: &str) -> Result<String, String> {
    let path = executable.with_file_name(name);
    if !path.is_file() {
        return Err(format!(
            "({name}): expected it beside chaveiro, where the MSI and the zip put it | \
             received: no file at {}",
            path.display()
        ));
    }
    path.to_str().map(str::to_owned).ok_or_else(|| {
        format!("({name}): expected a path that is Unicode text | received: {}", path.display())
    })
}

/// `text` as one word of a POSIX shell, whatever it holds.
fn shell_word(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Copies the listener into the distribution and has it install its service. The copy is
/// made beside the final name and renamed over it, so a listener that runs keeps its file
/// and an interrupted copy is never started.
fn install_script(listener: &str, relay: &str, pipe_prefix: Option<&str>) -> String {
    let prefix = pipe_prefix
        .map(|prefix| format!(" --pipe-prefix {}", shell_word(prefix)))
        .unwrap_or_default();
    format!(
        "set -eu\n\
         listener=$(wslpath -u {listener})\n\
         relay=$(wslpath -u {relay})\n\
         directory=\"$HOME/.local/bin\"\n\
         mkdir -p \"$directory\"\n\
         copy=\"$directory/.chaveiro-wsl.$$\"\n\
         trap 'rm -f \"$copy\"' EXIT\n\
         cp \"$listener\" \"$copy\"\n\
         chmod 755 \"$copy\"\n\
         mv -f \"$copy\" \"$directory/chaveiro-wsl\"\n\
         \"$directory/chaveiro-wsl\" install --relay \"$relay\"{prefix}\n",
        listener = shell_word(listener),
        relay = shell_word(relay),
    )
}

/// The lines that set `$program` to the listener of the distribution: the one `install`
/// puts in the home directory, or one from a Linux package.
fn find_listener(when_missing: &str) -> String {
    format!(
        "program=\"$HOME/.local/bin/chaveiro-wsl\"\n\
         [ -x \"$program\" ] || program=$(command -v chaveiro-wsl) || {{ {when_missing}; }}\n"
    )
}

fn status_script() -> String {
    let words = tr!(
        "chaveiro-wsl is not installed in this distribution; `chaveiro wsl install` puts it there."
    );
    let missing = format!("printf '%s\\n' {}; exit {EXIT_NOT_INSTALLED}", shell_word(words));
    format!("{}\"$program\" status\n", find_listener(&missing))
}

/// Removes the service, and the program when it is the copy `install` made: one from a
/// Linux package belongs to the package manager.
fn uninstall_script() -> String {
    let words = tr!("chaveiro-wsl is not installed in this distribution.");
    let missing = format!("printf '%s\\n' {}; exit 0", shell_word(words));
    format!(
        "{}\"$program\" uninstall && rm -f \"$HOME/.local/bin/chaveiro-wsl\"\n",
        find_listener(&missing)
    )
}

/// `wsl.exe`, from the system directory.
#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
pub struct SystemWsl;

#[cfg(windows)]
impl DistributionShell for SystemWsl {
    fn run(&self, distribution: Option<&str>, script: &str) -> Result<u8, String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        // By its full path: the name alone is also looked for beside this program and in the
        // working directory.
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let program = Path::new(&system).join("System32").join("wsl.exe");
        let failed = |error: std::io::Error| {
            format!("({}): expected WSL to start a shell | received: {error}", program.display())
        };
        let mut command = Command::new(&program);
        if let Some(distribution) = distribution {
            command.args(["--distribution", distribution]);
        }
        let mut child = command
            .args(["--exec", "/bin/sh", "-s"])
            // Its own messages, such as an unknown distribution, are UTF-16 without this.
            .env("WSL_UTF8", "1")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(failed)?;
        let sent =
            child.stdin.take().map_or(Ok(()), |mut input| input.write_all(script.as_bytes()));
        let status = child.wait().map_err(failed)?;
        match (status.code().map(u8::try_from), sent) {
            (Some(Ok(code)), Ok(())) => Ok(code),
            // wsl.exe ended before it read the script and said why itself.
            (Some(Ok(code)), Err(_)) if code != 0 => Ok(code),
            // Its own failures are -1, outside what a Linux program can return.
            (Some(Err(_)) | None, _) => Ok(1),
            (_, Err(error)) => Err(failed(error)),
        }
    }
}

/// The answer off Windows, where there is no `wsl.exe`.
#[must_use]
pub fn only_on_windows() -> String {
    "(chaveiro wsl): expected it to run on Windows, where it reaches into a WSL distribution | \
     received: another system; inside WSL, use `chaveiro-wsl install`"
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;

    use chaveiro_update::fake::TempState;

    use super::*;

    /// Records the scripts instead of running them.
    #[derive(Default)]
    struct RecordingShell {
        runs: RefCell<Vec<(Option<String>, String)>>,
    }

    impl DistributionShell for RecordingShell {
        fn run(&self, distribution: Option<&str>, script: &str) -> Result<u8, String> {
            self.runs.borrow_mut().push((distribution.map(str::to_owned), script.to_owned()));
            Ok(0)
        }
    }

    fn install_with(files: &[&str]) -> TempState {
        let directory = TempState::new("wsl-install");
        for file in files {
            fs::write(directory.path().join(file), "program").unwrap();
        }
        directory
    }

    #[test]
    fn install_names_the_files_beside_the_program_and_the_distribution() {
        let install = install_with(&[LISTENER_FILE_NAME, RELAY_FILE_NAME]);
        let shell = RecordingShell::default();
        let action = WslAction::Install { distribution: Some("Ubuntu".to_owned()) };
        let _ = execute(&action, &install.path().join("chaveiro.exe"), Some("sandbox"), &shell)
            .unwrap();
        let runs = shell.runs.borrow();
        let [(distribution, script)] = runs.as_slice() else {
            panic!("(shell runs): expected one | received: {runs:?}");
        };
        assert_eq!(distribution.as_deref(), Some("Ubuntu"));
        for name in [LISTENER_FILE_NAME, RELAY_FILE_NAME] {
            let path = install.path().join(name);
            let line = format!("$(wslpath -u {})", shell_word(path.to_str().unwrap()));
            assert!(script.contains(&line), "(script): expected {line} | received: {script}");
        }
        assert!(script.contains(" --pipe-prefix 'sandbox'\n"), "(script): {script}");
    }

    #[test]
    fn install_without_the_listener_names_the_missing_file_and_runs_nothing() {
        let install = install_with(&[RELAY_FILE_NAME]);
        let shell = RecordingShell::default();
        let action = WslAction::Install { distribution: None };
        let error =
            execute(&action, &install.path().join("chaveiro.exe"), None, &shell).unwrap_err();
        assert!(
            error.starts_with("(chaveiro-wsl-linux): expected it beside chaveiro"),
            "(install without the listener): expected the file named | received: {error}"
        );
        assert!(shell.runs.borrow().is_empty(), "(install without the listener): expected no run");
    }

    #[test]
    fn a_quote_in_a_path_stays_inside_the_word() {
        assert_eq!(shell_word(r"C:\Users\ana"), r"'C:\Users\ana'");
        assert_eq!(shell_word("O'Neil; rm -rf ~"), r"'O'\''Neil; rm -rf ~'");
    }

    /// The scripts run by a real shell, with `wslpath` and the listener as fakes.
    #[cfg(unix)]
    mod in_a_shell {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::process::{Command, Stdio};

        use super::*;

        /// A home directory, a `PATH` with a fake `wslpath` that returns its argument, and a
        /// fake listener that writes its arguments to `$HOME/calls`.
        struct FakeDistribution {
            root: TempState,
        }

        impl FakeDistribution {
            fn new() -> Self {
                let root = TempState::new("wsl distribution");
                let distribution = Self { root };
                fs::create_dir_all(distribution.home()).unwrap();
                fs::create_dir_all(distribution.path("bin")).unwrap();
                distribution.program("bin/wslpath", "[ \"$1\" = -u ] && printf '%s\\n' \"$2\"");
                distribution.program(LISTENER_FILE_NAME, "echo \"$@\" >> \"$HOME/calls\"");
                fs::write(distribution.path(RELAY_FILE_NAME), "relay").unwrap();
                distribution
            }

            fn path(&self, name: &str) -> PathBuf {
                self.root.path().join(name)
            }

            fn home(&self) -> PathBuf {
                self.path("home")
            }

            fn program(&self, name: &str, body: &str) {
                let path = self.path(name);
                fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            }

            fn calls(&self) -> String {
                fs::read_to_string(self.home().join("calls")).unwrap_or_default()
            }

            /// Runs `action`; the exit status and what it printed.
            fn run(&self, action: &WslAction) -> (Option<i32>, String) {
                let recorded = RecordingShell::default();
                let _ = execute(action, &self.path("chaveiro.exe"), None, &recorded).unwrap();
                let script = recorded.runs.borrow()[0].1.clone();
                let search = format!("{}:/usr/bin:/bin", self.path("bin").display());
                let mut child = Command::new("/bin/sh")
                    .arg("-s")
                    .env_clear()
                    .env("HOME", self.home())
                    .env("PATH", search)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
                let output = child.wait_with_output().unwrap();
                (output.status.code(), String::from_utf8(output.stdout).unwrap())
            }
        }

        #[test]
        fn install_copies_the_listener_and_runs_its_install_with_the_relay() {
            let distribution = FakeDistribution::new();
            let action = WslAction::Install { distribution: None };
            // Twice: the second one replaces the program the first one put there.
            for _ in 0..2 {
                assert_eq!(distribution.run(&action).0, Some(0), "(install script)");
            }
            let relay = distribution.path(RELAY_FILE_NAME);
            let call = format!("install --relay {}\n", relay.display());
            assert_eq!(distribution.calls(), call.repeat(2));
            let installed: Vec<_> = fs::read_dir(distribution.home().join(".local/bin"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(installed, ["chaveiro-wsl"], "(~/.local/bin): expected no copy left");
        }

        #[test]
        fn a_failed_install_of_the_service_is_the_exit_status() {
            let distribution = FakeDistribution::new();
            distribution.program(LISTENER_FILE_NAME, "exit 7");
            let action = WslAction::Install { distribution: None };
            assert_eq!(distribution.run(&action).0, Some(7));
        }

        #[test]
        fn status_and_uninstall_say_when_there_is_no_listener() {
            let distribution = FakeDistribution::new();
            let (status, text) = distribution.run(&WslAction::Status { distribution: None });
            assert_eq!(status, Some(i32::from(EXIT_NOT_INSTALLED)), "(status): {text}");
            assert!(text.contains("chaveiro wsl install"), "(status): {text}");
            let (status, text) = distribution.run(&WslAction::Uninstall { distribution: None });
            assert_eq!(status, Some(0), "(uninstall): {text}");
            assert!(text.contains("not installed"), "(uninstall): {text}");
        }

        #[test]
        fn uninstall_removes_the_service_and_the_copy() {
            let distribution = FakeDistribution::new();
            distribution.run(&WslAction::Install { distribution: None });
            distribution.run(&WslAction::Status { distribution: None });
            assert_eq!(distribution.run(&WslAction::Uninstall { distribution: None }).0, Some(0));
            assert!(distribution.calls().ends_with("status\nuninstall\n"), "(calls)");
            assert!(!distribution.home().join(".local/bin/chaveiro-wsl").exists(), "(the copy)");
        }

        #[test]
        fn uninstall_leaves_the_program_of_a_linux_package() {
            let distribution = FakeDistribution::new();
            distribution.program("bin/chaveiro-wsl", "echo \"$@\" >> \"$HOME/calls\"");
            assert_eq!(distribution.run(&WslAction::Uninstall { distribution: None }).0, Some(0));
            assert_eq!(distribution.calls(), "uninstall\n");
            assert!(distribution.path("bin/chaveiro-wsl").exists(), "(the package's program)");
        }
    }
}
