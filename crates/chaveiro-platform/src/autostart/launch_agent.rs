// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS: a per-user LaunchAgent, written as a property list under
//! `~/Library/LaunchAgents` and loaded into the login session with `launchctl`.
//!
//! The follow-up is `SMAppService`, which registers the agent from inside a signed app
//! bundle and shows it by name in System Settings > Login Items. It needs the signed
//! bundle first (#48); until then a plain LaunchAgent does the same job (#46).
//!
//! The property list and its reading back are built on every system, so they can be
//! checked anywhere. The parts that run `launchctl` are used on macOS only.

// Hence no dead-code warnings for the launchctl parts outside macOS.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::{AutostartState, Enabled, invalid_input, write_through_temporary};

/// The launchd label of the agent, which also names its property list.
pub(crate) const AGENT_LABEL: &str = "io.github.chaveiro-rs.chaveiro.agent";

/// A LaunchAgent, as data. [`LaunchAgent::plist_text`] renders it.
///
/// Every agent starts at load, which is at login. `KeepAlive` `Crashed` has launchd start
/// it again only after a crash signal, such as `SIGSEGV`, `SIGILL` or the `SIGABRT` of a
/// panic that aborts; not after `SIGTERM` or `SIGKILL`, and not after an exit of its own,
/// whatever the status. So exits 2 (a command line it does not understand) and 3 (another
/// agent already serves the user) end it until the next login, which would only fail the
/// same way again.
///
/// This is narrower than Linux's `Restart=on-failure`, which also restarts after any
/// other non-zero exit and after a kill by any signal other than the clean ones. launchd
/// has no way to exclude exits 2 and 3 alone: `SuccessfulExit` `false` would restart
/// after exit 3 every ten seconds while another agent runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchAgent {
    /// The launchd label, such as [`AGENT_LABEL`].
    pub(crate) label: String,
    /// The program to run. It must be absolute: launchd does not search `PATH` for it.
    pub(crate) program: PathBuf,
    /// The arguments after the program, each passed as written.
    pub(crate) arguments: Vec<String>,
}

/// The agent's LaunchAgent, running `program` with no arguments.
pub(crate) fn agent_launch_agent(program: &Path) -> LaunchAgent {
    LaunchAgent {
        label: AGENT_LABEL.to_owned(),
        program: program.to_path_buf(),
        arguments: Vec::new(),
    }
}

/// Refuses a label that would leave the LaunchAgents directory or that launchd would not
/// take as a reverse-DNS name: letters, digits and `-_.`, not starting with a dot.
fn check_label(label: &str) -> io::Result<()> {
    let allowed = |character: char| character.is_ascii_alphanumeric() || "-_.".contains(character);
    if !label.is_empty() && !label.starts_with('.') && label.chars().all(allowed) {
        return Ok(());
    }
    Err(invalid_input(format!(
        "(launchd label): expected a reverse-DNS name with letters, digits and -_. | received: \
         {label}"
    )))
}

/// `text` escaped for an XML element. Control characters and the noncharacters U+FFFE and
/// U+FFFF are refused: XML 1.0 cannot hold them, besides tab and line breaks, and none
/// belongs in a path or an argument of the agent.
fn escape_xml(what: &str, text: &str) -> io::Result<String> {
    if text
        .chars()
        .any(|character| character.is_control() || matches!(character, '\u{FFFE}' | '\u{FFFF}'))
    {
        return Err(invalid_input(format!(
            "({what}): expected UTF-8 text without control characters or U+FFFE/U+FFFF | \
             received: {text}"
        )));
    }
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(character),
        }
    }
    Ok(escaped)
}

/// Undoes [`escape_xml`], and the numeric references another plist writer may use.
/// Returns `None` for an entity it does not know.
fn unescape_xml(text: &str) -> Option<String> {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        plain.push_str(rest.get(..start)?);
        let after = rest.get(start + 1..)?;
        let end = after.find(';')?;
        let entity = after.get(..end)?;
        let character = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    entity.strip_prefix('#')?.parse().ok()?
                };
                char::from_u32(code)?
            }
        };
        plain.push(character);
        rest = after.get(end + 1..)?;
    }
    plain.push_str(rest);
    Some(plain)
}

impl LaunchAgent {
    /// The text of the property list, in Apple's XML format.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a label that is not a reverse-DNS name, or a
    /// program or argument that is not UTF-8 or holds a control character.
    pub(crate) fn plist_text(&self) -> io::Result<String> {
        check_label(&self.label)?;
        let label = &self.label;
        let program = self.program.to_str().ok_or_else(|| {
            invalid_input(format!(
                "(program of {label}): expected UTF-8 text without control characters | \
                 received: {}",
                self.program.display()
            ))
        })?;
        // launchd does not search PATH, and a plist path is read on macOS, so `/` decides
        // on every system the text is built on.
        if !program.starts_with('/') {
            return Err(invalid_input(format!(
                "(program of {label}): expected an absolute path | received: {program}"
            )));
        }
        let mut arguments = format!(
            "\t\t<string>{}</string>\n",
            escape_xml(&format!("program of {label}"), program)?
        );
        for (position, argument) in self.arguments.iter().enumerate() {
            let what = format!("argument {} of {label}", position + 1);
            arguments.push_str(&format!("\t\t<string>{}</string>\n", escape_xml(&what, argument)?));
        }
        // `Interactive` gives the agent the resource limits of an app rather than the
        // throttled CPU and I/O of `Background`: an `ssh` waiting on a signature is the
        // user waiting.
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>ProgramArguments</key>
	<array>
{arguments}	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>Crashed</key>
		<true/>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#
        ))
    }
}

/// The program of the property list `text`: the first string of `ProgramArguments`.
/// `None` when there is no such string, or when it cannot be read, such as in a binary
/// plist.
fn program_in_plist(text: &str) -> Option<PathBuf> {
    let (_, after_key) = text.split_once("<key>ProgramArguments</key>")?;
    let array = after_key.trim_start().strip_prefix("<array>")?;
    let first = array.trim_start().strip_prefix("<string>")?;
    let (escaped, _) = first.split_once("</string>")?;
    let program = unescape_xml(escaped)?;
    (!program.is_empty()).then(|| PathBuf::from(program))
}

/// Where launchd looks for the user's own agents: `$HOME/Library/LaunchAgents`. A
/// relative `HOME` is refused rather than resolved against the current directory.
fn launch_agents_directory(variable: &dyn Fn(&str) -> Option<OsString>) -> io::Result<PathBuf> {
    variable("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .map(|home| home.join("Library").join("LaunchAgents"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "(LaunchAgents directory): expected an absolute HOME | received: none",
            )
        })
}

/// What a `launchctl` run printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchctlOutput {
    pub(crate) success: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Runs `launchctl` with the given arguments. A trait so tests record the calls instead of
/// changing the login session.
pub(crate) trait Launchctl {
    /// # Errors
    ///
    /// The error from starting `launchctl`, such as [`io::ErrorKind::NotFound`].
    fn run(&self, arguments: &[&str]) -> io::Result<LaunchctlOutput>;
}

/// The real `/bin/launchctl`.
pub(crate) struct SystemLaunchctl;

impl Launchctl for SystemLaunchctl {
    fn run(&self, arguments: &[&str]) -> io::Result<LaunchctlOutput> {
        let output = Command::new("/bin/launchctl").args(arguments).output().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("(launchctl): expected /bin/launchctl to start | received: {error}"),
            )
        })?;
        Ok(LaunchctlOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Runs `arguments` and fails unless `launchctl` reports success.
fn run_checked(launchctl: &dyn Launchctl, arguments: &[&str]) -> io::Result<LaunchctlOutput> {
    let output = launchctl.run(arguments)?;
    failure_unless_success(arguments, output)
}

/// Whether a failed `launchctl` run says the `gui/<uid>` domain does not exist, which is
/// the case when the user has no login session at the screen. launchctl's text is not an
/// API, so this matches only the wordings seen: error 125 from `bootstrap`, and the
/// domain lookup that `print` and `print-disabled` fail.
fn says_no_session(output: &LaunchctlOutput) -> bool {
    !output.success
        && [&output.stdout, &output.stderr].iter().any(|text| {
            text.contains("125: Domain does not support specified action")
                || text.contains("Could not find domain for")
        })
}

/// How often a bootstrap right after a bootout is tried again, [`LaunchAgents`]'s retry
/// interval apart: two seconds in all with the real interval.
const BOOTSTRAP_RETRIES: u32 = 20;
const BOOTSTRAP_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Whether a failed `bootstrap` is launchd's `5: Input/output error`, which it gives while
/// a job of the same label is still being booted out.
fn is_bootout_in_progress(output: &LaunchctlOutput) -> bool {
    !output.success
        && [&output.stdout, &output.stderr]
            .iter()
            .any(|text| text.contains("Bootstrap failed: 5: Input/output error"))
}

/// Runs `arguments`; `None` when launchctl says the user has no login session.
fn run_unless_no_session(
    launchctl: &dyn Launchctl,
    arguments: &[&str],
) -> io::Result<Option<LaunchctlOutput>> {
    let output = launchctl.run(arguments)?;
    if says_no_session(&output) {
        return Ok(None);
    }
    failure_unless_success(arguments, output).map(Some)
}

fn failure_unless_success(
    arguments: &[&str],
    output: LaunchctlOutput,
) -> io::Result<LaunchctlOutput> {
    if output.success {
        return Ok(output);
    }
    // launchctl prints some failures, such as `bootstrap`'s, on stdout.
    let said = if output.stderr.trim().is_empty() { &output.stdout } else { &output.stderr };
    Err(io::Error::other(format!(
        "(launchctl {}): expected success | received: {}",
        arguments.join(" "),
        said.trim()
    )))
}

/// Whether a job is loaded into the session, and whether it has a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobState {
    NotLoaded,
    /// Loaded, and shown with `state = not running` and no pid: booting it out kills
    /// nothing.
    Stopped,
    /// Loaded, and not shown as stopped. `pid` is the process id when the output names
    /// one.
    Running {
        pid: Option<u32>,
    },
}

/// Reads `launchctl print`'s description of a job. launchctl(1) says that output is not an
/// API, so only a positive `state = not running` with no `pid = <number>` line reads as
/// stopped. Anything else that loaded reads as running: a misread then leaves a job alone
/// rather than booting out an agent that holds unlocked keys.
fn job_state_in_print(output: &LaunchctlOutput) -> JobState {
    if !output.success {
        return JobState::NotLoaded;
    }
    let lines = || output.stdout.lines().map(str::trim);
    let pid = lines().find_map(|line| line.strip_prefix("pid = ")?.parse::<u32>().ok());
    let shown_stopped = lines().any(|line| line == "state = not running");
    if pid.is_none() && shown_stopped { JobState::Stopped } else { JobState::Running { pid } }
}

/// Whether `launchctl print-disabled` lists `label` as disabled. macOS 13 and later print
/// `"label" => disabled`; earlier releases print `"label" => true`.
fn is_disabled_in(print_disabled: &str, label: &str) -> bool {
    let quoted = format!("\"{label}\"");
    print_disabled.lines().any(|line| {
        line.trim()
            .strip_prefix(&quoted)
            .and_then(|rest| rest.trim().strip_prefix("=>"))
            .is_some_and(|value| matches!(value.trim(), "disabled" | "true"))
    })
}

/// The user's LaunchAgents directory, the user's login session (`gui/<uid>`) and the
/// `launchctl` that loads agents into it.
pub(crate) struct LaunchAgents<L> {
    directory: PathBuf,
    domain: String,
    launchctl: L,
    /// The pause between bootstrap retries; zero in tests.
    retry_interval: Duration,
}

impl LaunchAgents<SystemLaunchctl> {
    /// The agents of the user this process runs as, in their login session.
    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    pub(crate) fn for_current_user() -> io::Result<Self> {
        // SAFETY: getuid has no preconditions and cannot fail.
        let user_id = unsafe { libc::getuid() };
        Ok(Self::new(
            launch_agents_directory(&|name| std::env::var_os(name))?,
            format!("gui/{user_id}"),
            SystemLaunchctl,
        ))
    }
}

impl<L: Launchctl> LaunchAgents<L> {
    pub(crate) fn new(directory: PathBuf, domain: String, launchctl: L) -> Self {
        Self { directory, domain, launchctl, retry_interval: BOOTSTRAP_RETRY_INTERVAL }
    }

    fn plist_file(&self, label: &str) -> io::Result<PathBuf> {
        check_label(label)?;
        Ok(self.directory.join(format!("{label}.plist")))
    }

    fn service_target(&self, label: &str) -> String {
        format!("{}/{label}", self.domain)
    }

    fn job_state(&self, label: &str) -> io::Result<JobState> {
        Ok(job_state_in_print(&self.launchctl.run(&["print", &self.service_target(label)])?))
    }

    /// Whether `launchctl disable` turned `label` off, or `None` when the user has no
    /// login session to ask.
    fn is_disabled(&self, label: &str) -> io::Result<Option<bool>> {
        Ok(run_unless_no_session(&self.launchctl, &["print-disabled", &self.domain])?
            .map(|output| is_disabled_in(&output.stdout, label)))
    }

    /// Whether the property list of `agent` is not there or is exactly as
    /// [`install`](Self::install) writes it. Any other is the user's own.
    pub(crate) fn is_absent_or_as_written(&self, agent: &LaunchAgent) -> io::Result<bool> {
        match fs::read_to_string(self.plist_file(&agent.label)?) {
            Ok(text) => Ok(text == agent.plist_text()?),
            Err(error) => Ok(error.kind() == io::ErrorKind::NotFound),
        }
    }

    /// Whether the agent `label` starts at login, and which program does. A property list
    /// that `launchctl disable` overrides starts nothing, as `systemctl is-enabled` saying
    /// `disabled` does on Linux.
    pub(crate) fn status(&self, label: &str) -> io::Result<AutostartState> {
        let plist_file = self.plist_file(label)?;
        let text = match fs::read_to_string(&plist_file) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(AutostartState::NotRegistered);
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "({}): expected a readable property list | received: {error}",
                        plist_file.display()
                    ),
                ));
            }
        };
        let program = program_in_plist(&text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "({}): expected an XML property list with a ProgramArguments string | \
                     received: none",
                    plist_file.display()
                ),
            )
        })?;
        // With no login session there is no override to read; the file is what the next
        // login loads.
        if self.is_disabled(label)? == Some(true) {
            return Ok(AutostartState::NotRegistered);
        }
        Ok(AutostartState::Registered { program })
    }

    /// Writes the property list of `agent` and makes sure it runs, without restarting a
    /// copy that already runs: that copy keeps its unlocked keys, and the new property
    /// list takes effect at the next login.
    ///
    /// - Not loaded: `bootstrap` loads it, and `RunAtLoad` starts it.
    /// - Loaded and shown stopped, such as after an exit 3: `bootout`, then `bootstrap`,
    ///   so the new property list is the one loaded. Nothing is killed.
    /// - Loaded and running, or shown in a form this cannot read: left as it is.
    ///
    /// A label `launchctl disable` turned off is turned on first. A new property list that
    /// launchd could not load is removed again.
    ///
    /// With no login session, such as over SSH while nobody is logged in at the screen,
    /// the property list stays and [`Enabled::AtNextLogin`] says it loads at the next
    /// login, as a systemd unit enabled without starting would. An override from
    /// `launchctl disable` cannot be read or cleared then.
    pub(crate) fn install(&self, agent: &LaunchAgent) -> io::Result<Enabled> {
        let text = agent.plist_text()?;
        let plist_file = self.plist_file(&agent.label)?;
        let existed = plist_file.exists();
        self.write_plist(&plist_file, &text)?;
        let loaded = self.load(agent, &plist_file);
        if loaded.is_err() && !existed {
            let _ = fs::remove_file(&plist_file);
        }
        loaded
    }

    fn load(&self, agent: &LaunchAgent, plist_file: &Path) -> io::Result<Enabled> {
        let target = self.service_target(&agent.label);
        match self.is_disabled(&agent.label)? {
            None => return Ok(Enabled::AtNextLogin),
            Some(true) => drop(run_checked(&self.launchctl, &["enable", &target])?),
            Some(false) => {}
        }
        let plist = plist_file.to_str().ok_or_else(|| {
            invalid_input(format!(
                "(property list path): expected UTF-8 text | received: {}",
                plist_file.display()
            ))
        })?;
        let booted_out = match self.job_state(&agent.label)? {
            JobState::Running { .. } => return Ok(Enabled::Now),
            JobState::Stopped => {
                run_checked(&self.launchctl, &["bootout", &target])?;
                true
            }
            JobState::NotLoaded => false,
        };
        let bootstrap = ["bootstrap", self.domain.as_str(), plist];
        // launchd may still be tearing down the job it just booted out, and then refuses
        // the bootstrap with error 5 for a moment. Only that case is tried again.
        let mut retries_left = if booted_out { BOOTSTRAP_RETRIES } else { 0 };
        loop {
            let output = self.launchctl.run(&bootstrap)?;
            if retries_left > 0 && is_bootout_in_progress(&output) {
                retries_left -= 1;
                std::thread::sleep(self.retry_interval);
                continue;
            }
            if says_no_session(&output) {
                return Ok(Enabled::AtNextLogin);
            }
            return failure_unless_success(&bootstrap, output).map(|_| Enabled::Now);
        }
    }

    /// Starts the loaded job `label` when it has no process, and leaves one that runs alone:
    /// it holds unlocked keys. For a job another mechanism loaded, such as `SMAppService`,
    /// whose property list this does not write. `kickstart` has no `-k`, so it never
    /// restarts.
    ///
    /// Returns [`Enabled::AtNextLogin`] when there is no login session to start it in.
    ///
    /// # Errors
    ///
    /// launchctl's failure, such as a job that is not loaded.
    pub(crate) fn start_if_stopped(&self, label: &str) -> io::Result<Enabled> {
        if matches!(self.job_state(label)?, JobState::Running { .. }) {
            return Ok(Enabled::Now);
        }
        let target = self.service_target(label);
        Ok(match run_unless_no_session(&self.launchctl, &["kickstart", &target])? {
            Some(_) => Enabled::Now,
            None => Enabled::AtNextLogin,
        })
    }

    /// Removes the property list of `label`, so nothing starts it at the next login.
    /// launchctl is not called: a running copy keeps running until it exits or the user
    /// logs out, and a loaded copy with no process is harmless until then; the next
    /// [`install`](Self::install) reloads it. Returns false when there was no property
    /// list.
    pub(crate) fn remove(&self, label: &str) -> io::Result<bool> {
        let plist_file = self.plist_file(label)?;
        match fs::remove_file(&plist_file) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(io::Error::new(
                error.kind(),
                format!(
                    "({}): expected to remove the property list | received: {error}",
                    plist_file.display()
                ),
            )),
        }
    }

    /// Writes the property list with mode 0644 through a temporary file in the same
    /// directory, so launchd never reads half of it. The file belongs to the user who
    /// runs this, the only one besides root who can change it.
    fn write_plist(&self, plist_file: &Path, text: &str) -> io::Result<()> {
        write_through_temporary(&self.directory, plist_file, text).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "({}): expected to write the property list | received: {error}",
                    plist_file.display()
                ),
            )
        })
    }
}

#[cfg(test)]
pub(in crate::autostart) mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::scratch_directory::ScratchDirectory;

    const DOMAIN: &str = "gui/501";

    /// A `launchctl` that records each call and answers from a script: `print` succeeds
    /// when `loaded`, showing `state = running` and a `pid` line when `running` and
    /// `state = not running` without one otherwise, or `print_body` in place of both;
    /// `print-disabled` lists the agent as `disabled` when `disabled`; a command listed in
    /// `failing` fails; a command listed in `without_session` fails as it does with no
    /// `gui/<uid>` domain; `missing` makes every call fail as if the program were not there.
    ///
    /// Visible to the registrar's tests, which check what it asks launchctl to do.
    #[derive(Default)]
    pub(in crate::autostart) struct RecordingLaunchctl {
        calls: RefCell<Vec<String>>,
        loaded: bool,
        running: bool,
        print_body: Option<&'static str>,
        disabled: bool,
        failing: &'static [&'static str],
        without_session: &'static [&'static str],
        /// How many `bootstrap` calls fail with error 5 before they succeed.
        bootstrap_failures_left: std::cell::Cell<u32>,
        missing: bool,
    }

    impl RecordingLaunchctl {
        /// A job that is loaded and has no process.
        pub(in crate::autostart) fn stopped() -> Self {
            Self { loaded: true, ..Self::default() }
        }

        /// A job that is loaded and has a process.
        pub(in crate::autostart) fn running() -> Self {
            Self { loaded: true, running: true, ..Self::default() }
        }

        /// A Mac where nobody is logged in at the screen, for the commands `failing`.
        pub(in crate::autostart) fn without_session(failing: &'static [&'static str]) -> Self {
            Self { without_session: failing, ..Self::default() }
        }

        pub(in crate::autostart) fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl Launchctl for &RecordingLaunchctl {
        fn run(&self, arguments: &[&str]) -> io::Result<LaunchctlOutput> {
            if self.missing {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "(launchctl): expected /bin/launchctl to start | received: not found",
                ));
            }
            self.calls.borrow_mut().push(arguments.join(" "));
            let command = arguments.first().copied().unwrap_or_default();
            let failure = |stderr: &str| LaunchctlOutput {
                success: false,
                stdout: String::new(),
                stderr: stderr.to_owned(),
            };
            let transient = command == "bootstrap" && self.bootstrap_failures_left.get() > 0;
            if transient {
                self.bootstrap_failures_left.set(self.bootstrap_failures_left.get() - 1);
            }
            if transient || self.failing.contains(&command) {
                return Ok(failure("Bootstrap failed: 5: Input/output error\n"));
            }
            if self.without_session.contains(&command) {
                return Ok(failure(if command == "bootstrap" {
                    "Bootstrap failed: 125: Domain does not support specified action\n"
                } else {
                    "Could not find domain for user gui: 501\n"
                }));
            }
            let stdout = match command {
                "print" if !self.loaded => {
                    return Ok(failure("Could not find service in domain for user gui: 501\n"));
                }
                "print" => {
                    let body = self.print_body.unwrap_or(if self.running {
                        "\tstate = running\n\tpid = 4242\n"
                    } else {
                        "\tstate = not running\n"
                    });
                    format!("{DOMAIN}/{AGENT_LABEL} = {{\n{body}}}\n")
                }
                "print-disabled" => {
                    let value = if self.disabled { "disabled" } else { "enabled" };
                    format!("disabled services = {{\n\t\"{AGENT_LABEL}\" => {value}\n}}\n")
                }
                _ => String::new(),
            };
            Ok(LaunchctlOutput { success: true, stdout, stderr: String::new() })
        }
    }

    /// A directory standing in for `~/Library/LaunchAgents`, in a scratch directory that
    /// is not there until something is written into it.
    struct ScratchLaunchAgentsDirectory(ScratchDirectory);

    impl ScratchLaunchAgentsDirectory {
        fn new(label: &str) -> Self {
            Self(ScratchDirectory::new(&format!("launchd-{label}")))
        }

        fn directory(&self) -> PathBuf {
            self.0.path().join("LaunchAgents")
        }

        fn agent_plist(&self) -> PathBuf {
            self.directory().join(format!("{AGENT_LABEL}.plist"))
        }
    }

    fn agents<'a>(
        scratch: &ScratchLaunchAgentsDirectory,
        launchctl: &'a RecordingLaunchctl,
    ) -> LaunchAgents<&'a RecordingLaunchctl> {
        LaunchAgents {
            retry_interval: Duration::ZERO,
            ..LaunchAgents::new(scratch.directory(), DOMAIN.to_owned(), launchctl)
        }
    }

    #[test]
    fn a_stopped_job_is_kickstarted_and_a_running_one_is_left_alone() {
        let scratch = ScratchLaunchAgentsDirectory::new("start");
        let stopped = RecordingLaunchctl { loaded: true, ..Default::default() };
        assert_eq!(agents(&scratch, &stopped).start_if_stopped(AGENT_LABEL).unwrap(), Enabled::Now);
        assert_eq!(
            stopped.calls(),
            [format!("print {DOMAIN}/{AGENT_LABEL}"), format!("kickstart {DOMAIN}/{AGENT_LABEL}")],
            "(launchctl calls for a stopped job): expected print, then kickstart without -k"
        );

        let running = RecordingLaunchctl { loaded: true, running: true, ..Default::default() };
        assert_eq!(agents(&scratch, &running).start_if_stopped(AGENT_LABEL).unwrap(), Enabled::Now);
        assert_eq!(
            running.calls(),
            [format!("print {DOMAIN}/{AGENT_LABEL}")],
            "(launchctl calls for a running job): expected print alone, nothing restarted"
        );
    }

    #[test]
    fn a_property_list_the_user_changed_is_told_from_the_one_install_writes() {
        let scratch = ScratchLaunchAgentsDirectory::new("as-written");
        let launchctl = RecordingLaunchctl::default();
        let agents = agents(&scratch, &launchctl);
        let agent = agent_launch_agent(Path::new("/opt/a"));
        assert!(agents.is_absent_or_as_written(&agent).unwrap(), "(no property list)");
        agents.install(&agent).unwrap();
        assert!(agents.is_absent_or_as_written(&agent).unwrap(), "(the one install wrote)");

        let own = LaunchAgent { arguments: vec!["--config".into(), "/alt".into()], ..agent };
        agents.install(&own).unwrap();
        let plain = agent_launch_agent(Path::new("/opt/a"));
        assert!(!agents.is_absent_or_as_written(&plain).unwrap(), "(one with an argument)");
    }

    #[test]
    fn starting_a_job_with_no_login_session_waits_for_the_next_login() {
        let scratch = ScratchLaunchAgentsDirectory::new("start-no-session");
        let no_session =
            RecordingLaunchctl { without_session: &["kickstart"], ..Default::default() };
        assert_eq!(
            agents(&scratch, &no_session).start_if_stopped(AGENT_LABEL).unwrap(),
            Enabled::AtNextLogin
        );
        let refusing =
            RecordingLaunchctl { loaded: true, failing: &["kickstart"], ..Default::default() };
        let error = agents(&scratch, &refusing).start_if_stopped(AGENT_LABEL).unwrap_err();
        assert!(
            error.to_string().contains("(launchctl kickstart gui/501/"),
            "(kickstart failure): expected the command named | received: {error}"
        );
    }

    #[test]
    fn a_bootstrap_racing_a_bootout_is_tried_again_a_bounded_number_of_times() {
        let scratch = ScratchLaunchAgentsDirectory::new("race");
        let racing = RecordingLaunchctl {
            loaded: true,
            bootstrap_failures_left: 3.into(),
            ..Default::default()
        };
        assert_eq!(
            agents(&scratch, &racing).install(&agent_launch_agent(Path::new("/opt/a"))).unwrap(),
            Enabled::Now
        );
        let bootstraps = racing.calls().iter().filter(|call| call.starts_with("bootstrap")).count();
        assert_eq!(
            bootstraps, 4,
            "(bootstraps after 3 races): expected 4 | received: {bootstraps}"
        );

        let stuck =
            RecordingLaunchctl { loaded: true, failing: &["bootstrap"], ..Default::default() };
        let error =
            agents(&scratch, &stuck).install(&agent_launch_agent(Path::new("/opt/a"))).unwrap_err();
        assert!(error.to_string().contains("received: Bootstrap failed: 5"), "received: {error}");
        let bootstraps = stuck.calls().iter().filter(|call| call.starts_with("bootstrap")).count();
        assert_eq!(
            bootstraps,
            BOOTSTRAP_RETRIES as usize + 1,
            "(bootstraps of a stuck job): expected {} | received: {bootstraps}",
            BOOTSTRAP_RETRIES + 1
        );

        // Without a bootout first, error 5 is not a race and is not tried again.
        let unloaded = RecordingLaunchctl { failing: &["bootstrap"], ..Default::default() };
        assert!(
            agents(&scratch, &unloaded).install(&agent_launch_agent(Path::new("/opt/a"))).is_err()
        );
        let bootstraps =
            unloaded.calls().iter().filter(|call| call.starts_with("bootstrap")).count();
        assert_eq!(
            bootstraps, 1,
            "(bootstraps with no bootout): expected 1 | received: {bootstraps}"
        );
    }

    /// The agent's property list, byte for byte. A change here changes every installed
    /// agent at its next `autostart enable`.
    #[test]
    fn agent_plist_text_is_unchanged() {
        let text =
            agent_launch_agent(Path::new("/opt/chaveiro/chaveiro-agent")).plist_text().unwrap();
        assert_eq!(
            text,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>io.github.chaveiro-rs.chaveiro.agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/chaveiro/chaveiro-agent</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>Crashed</key>
		<true/>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#
        );
    }

    #[test]
    fn program_and_arguments_are_escaped_and_read_back_as_written() {
        let paths = [
            "/opt/my apps/agent",
            "/opt/a&b/agent",
            "/opt/<x>/agent",
            r#"/opt/"q'/agent"#,
            "/é/agent",
        ];
        for path in paths {
            let agent = LaunchAgent {
                arguments: vec!["a&<b>".to_owned()],
                ..agent_launch_agent(Path::new(path))
            };
            let text = agent.plist_text().unwrap();
            assert!(
                text.contains("\t\t<string>a&amp;&lt;b&gt;</string>\n\t</array>"),
                "(argument in plist for {path}): expected it escaped after the program | \
                 received: {text}"
            );
            assert_eq!(
                program_in_plist(&text),
                Some(PathBuf::from(path)),
                "(program read back from the plist of {path:?})"
            );
        }
    }

    #[test]
    fn escaping_covers_every_markup_character() {
        assert_eq!(escape_xml("t", r#"&<>"'"#).unwrap(), "&amp;&lt;&gt;&quot;&apos;");
        assert_eq!(
            unescape_xml("&amp;&lt;&gt;&quot;&apos;&#65;&#x42;").as_deref(),
            Some(r#"&<>"'AB"#)
        );
        for broken in ["&nbsp;", "&amp", "&#xZZ;", "&#55296;"] {
            assert_eq!(unescape_xml(broken), None, "(unescape {broken:?}): expected refused");
        }
    }

    #[test]
    fn plist_text_refuses_what_a_plist_cannot_hold() {
        let cases: [(LaunchAgent, &str); 6] = [
            (
                agent_launch_agent(Path::new("/opt/a\nb")),
                "(program of io.github.chaveiro-rs.chaveiro.agent): expected UTF-8 text \
                 without control characters or U+FFFE/U+FFFF | received: /opt/a\nb",
            ),
            (
                agent_launch_agent(Path::new("bin/chaveiro-agent")),
                "(program of io.github.chaveiro-rs.chaveiro.agent): expected an absolute \
                 path | received: bin/chaveiro-agent",
            ),
            (
                agent_launch_agent(Path::new("/opt/a\u{FFFF}")),
                "(program of io.github.chaveiro-rs.chaveiro.agent): expected UTF-8 text \
                 without control characters or U+FFFE/U+FFFF | received: /opt/a\u{FFFF}",
            ),
            (
                LaunchAgent {
                    arguments: vec!["a\u{1}b".to_owned()],
                    ..agent_launch_agent(Path::new("/a"))
                },
                "(argument 1 of io.github.chaveiro-rs.chaveiro.agent): expected UTF-8 text \
                 without control characters or U+FFFE/U+FFFF | received: a\u{1}b",
            ),
            (
                LaunchAgent {
                    arguments: vec!["\u{FFFE}".to_owned()],
                    ..agent_launch_agent(Path::new("/a"))
                },
                "(argument 1 of io.github.chaveiro-rs.chaveiro.agent): expected UTF-8 text \
                 without control characters or U+FFFE/U+FFFF | received: \u{FFFE}",
            ),
            (
                LaunchAgent {
                    label: "../escape".to_owned(),
                    ..agent_launch_agent(Path::new("/a"))
                },
                "(launchd label): expected a reverse-DNS name with letters, digits and -_. | \
                 received: ../escape",
            ),
        ];
        for (agent, expected) in cases {
            let error = agent.plist_text().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn labels_are_checked() {
        for good in [AGENT_LABEL, "a-b_c.d"] {
            assert!(check_label(good).is_ok(), "(label {good}): expected accepted");
        }
        for bad in ["", ".hidden", "a/b", "a b", "a\\b"] {
            assert!(check_label(bad).is_err(), "(label {bad:?}): expected refused");
        }
    }

    #[test]
    fn a_plist_without_a_readable_program_has_none() {
        for unreadable in [
            "",
            "<dict><key>Label</key><string>x</string></dict>",
            "<key>ProgramArguments</key><array></array>",
            "<key>ProgramArguments</key><array><string></string></array>",
            "<key>ProgramArguments</key><array><string>&bogus;</string></array>",
            "bplist00",
        ] {
            assert_eq!(program_in_plist(unreadable), None, "(plist {unreadable:?}): expected none");
        }
    }

    #[test]
    fn launch_agents_directory_needs_an_absolute_home() {
        let lookup = |home: &'static str| move |name: &str| (name == "HOME").then(|| home.into());
        if cfg!(unix) {
            assert_eq!(
                launch_agents_directory(&lookup("/Users/someone")).unwrap(),
                PathBuf::from("/Users/someone/Library/LaunchAgents")
            );
        }
        for home in ["", "relative"] {
            let error = launch_agents_directory(&lookup(home)).unwrap_err();
            assert_eq!(
                error.to_string(),
                "(LaunchAgents directory): expected an absolute HOME | received: none",
                "(HOME={home:?})"
            );
        }
    }

    #[test]
    fn job_state_reads_stopped_only_from_a_positive_not_running() {
        let output = |success: bool, stdout: &str| LaunchctlOutput {
            success,
            stdout: stdout.to_owned(),
            stderr: String::new(),
        };
        assert_eq!(job_state_in_print(&output(false, "")), JobState::NotLoaded);
        assert_eq!(
            job_state_in_print(&output(true, "x = {\n\tstate = running\n\tpid = 12\n}")),
            JobState::Running { pid: Some(12) }
        );
        assert_eq!(
            job_state_in_print(&output(true, "x = {\n\tstate = not running\n}")),
            JobState::Stopped
        );
        // Unread forms are taken as running, so nothing is booted out on a guess.
        for unread in [
            "x = {\n\tstate = running\n}",
            "x = {\n\tstate = waiting\n}",
            "x = {\n\tpid = \n}",
            "\tparent pid = 1",
            "",
            "x = {\n\tstate = not running\n\tpid = 7\n}",
        ] {
            let state = job_state_in_print(&output(true, unread));
            assert!(
                matches!(state, JobState::Running { .. }),
                "(print output {unread:?}): expected running | received: {state:?}"
            );
        }
    }

    #[test]
    fn print_disabled_is_read_in_old_and_new_forms() {
        let label = "a.b";
        for (text, expected) in [
            ("\t\"a.b\" => disabled", true),
            ("\t\"a.b\" => true", true),
            ("\t\"a.b\" => enabled", false),
            ("\t\"a.b\" => false", false),
            ("\t\"a.b.c\" => disabled", false),
            ("", false),
        ] {
            assert_eq!(is_disabled_in(text, label), expected, "(print-disabled {text:?})");
        }
    }

    #[test]
    fn enable_writes_the_plist_then_bootstraps_it() {
        let scratch = ScratchLaunchAgentsDirectory::new("enable");
        let launchctl = RecordingLaunchctl::default();
        let agents = agents(&scratch, &launchctl);
        assert_eq!(agents.status(AGENT_LABEL).unwrap(), AutostartState::NotRegistered);
        assert!(
            launchctl.calls().is_empty(),
            "(status without a plist): expected no launchctl call"
        );

        let program = Path::new("/opt/chaveiro/chaveiro-agent");
        assert_eq!(agents.install(&agent_launch_agent(program)).unwrap(), Enabled::Now);
        let plist = scratch.agent_plist();
        assert_eq!(
            launchctl.calls(),
            [
                "print-disabled gui/501".to_owned(),
                format!("print gui/501/{AGENT_LABEL}"),
                format!("bootstrap gui/501 {}", plist.display()),
            ],
            "(launchctl calls of enable): expected a check, then bootstrap"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&plist).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "(plist mode): expected 0644 | received: {mode:o}");
        }
        assert_eq!(
            agents.status(AGENT_LABEL).unwrap(),
            AutostartState::Registered { program: program.to_path_buf() }
        );
    }

    #[test]
    fn enable_leaves_a_running_agent_alone_and_reloads_a_stopped_one() {
        let scratch = ScratchLaunchAgentsDirectory::new("loaded");
        let running = RecordingLaunchctl { loaded: true, running: true, ..Default::default() };
        agents(&scratch, &running).install(&agent_launch_agent(Path::new("/opt/a"))).unwrap();
        assert_eq!(
            running.calls(),
            ["print-disabled gui/501".to_owned(), format!("print gui/501/{AGENT_LABEL}")],
            "(enable with the agent running): expected no bootout or bootstrap"
        );

        // The binaries moved: the new plist replaces the old one on disk.
        let stopped = RecordingLaunchctl { loaded: true, ..Default::default() };
        let agents = agents(&scratch, &stopped);
        agents.install(&agent_launch_agent(Path::new("/opt/moved"))).unwrap();
        assert_eq!(
            stopped.calls().get(2..),
            Some(
                [
                    format!("bootout gui/501/{AGENT_LABEL}"),
                    format!("bootstrap gui/501 {}", scratch.agent_plist().display()),
                ]
                .as_slice()
            ),
            "(enable with the agent loaded but stopped): expected bootout, then bootstrap"
        );
        assert_eq!(
            agents.status(AGENT_LABEL).unwrap(),
            AutostartState::Registered { program: PathBuf::from("/opt/moved") }
        );
    }

    #[test]
    fn enable_never_boots_out_a_job_whose_print_it_cannot_read() {
        let scratch = ScratchLaunchAgentsDirectory::new("unread-print");
        let launchctl = RecordingLaunchctl {
            loaded: true,
            print_body: Some("\tstate = running\n"),
            ..Default::default()
        };
        agents(&scratch, &launchctl).install(&agent_launch_agent(Path::new("/opt/a"))).unwrap();
        assert_eq!(
            launchctl.calls(),
            ["print-disabled gui/501".to_owned(), format!("print gui/501/{AGENT_LABEL}")],
            "(enable with `state = running` and no pid): expected no bootout or bootstrap"
        );
    }

    #[test]
    fn a_disabled_label_reads_as_not_registered_until_enable_turns_it_on() {
        let scratch = ScratchLaunchAgentsDirectory::new("disabled");
        let launchctl = RecordingLaunchctl { disabled: true, ..Default::default() };
        let agents = agents(&scratch, &launchctl);
        agents.install(&agent_launch_agent(Path::new("/opt/a"))).unwrap();
        assert_eq!(
            launchctl.calls().get(1).map(String::as_str),
            Some(format!("enable gui/501/{AGENT_LABEL}").as_str()),
            "(enable of a disabled label): expected launchctl enable after the check"
        );
        // The fake keeps answering `disabled`, as a real override would if enable failed.
        assert_eq!(agents.status(AGENT_LABEL).unwrap(), AutostartState::NotRegistered);
    }

    #[test]
    fn a_failed_bootstrap_removes_a_new_plist_and_names_the_command() {
        let scratch = ScratchLaunchAgentsDirectory::new("failed");
        let launchctl = RecordingLaunchctl { failing: &["bootstrap"], ..Default::default() };
        let error = agents(&scratch, &launchctl)
            .install(&agent_launch_agent(Path::new("/opt/a")))
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "(launchctl bootstrap gui/501 {}): expected success | received: Bootstrap \
                 failed: 5: Input/output error",
                scratch.agent_plist().display()
            )
        );
        assert!(!scratch.agent_plist().exists(), "(plist after a failed enable): expected none");
    }

    #[test]
    fn a_failed_bootstrap_keeps_a_plist_that_was_there_before() {
        let scratch = ScratchLaunchAgentsDirectory::new("kept");
        let working = RecordingLaunchctl::default();
        agents(&scratch, &working).install(&agent_launch_agent(Path::new("/opt/a"))).unwrap();
        let failing = RecordingLaunchctl { failing: &["bootstrap"], ..Default::default() };
        assert!(
            agents(&scratch, &failing).install(&agent_launch_agent(Path::new("/opt/b"))).is_err()
        );
        assert!(
            scratch.agent_plist().exists(),
            "(earlier plist after a failed enable): expected kept"
        );
    }

    #[test]
    fn no_session_is_read_only_from_its_known_wordings() {
        let failure = |stderr: &str| LaunchctlOutput {
            success: false,
            stdout: String::new(),
            stderr: stderr.to_owned(),
        };
        for no_session in [
            "Bootstrap failed: 125: Domain does not support specified action",
            "Could not find domain for user gui: 501",
        ] {
            assert!(says_no_session(&failure(no_session)), "({no_session:?}): expected no session");
        }
        for other in ["Bootstrap failed: 5: Input/output error", "Operation not permitted", ""] {
            assert!(!says_no_session(&failure(other)), "({other:?}): expected another failure");
        }
        let succeeded = LaunchctlOutput {
            success: true,
            stdout: "Could not find domain for user gui: 501".to_owned(),
            stderr: String::new(),
        };
        assert!(!says_no_session(&succeeded), "(a successful run): expected no verdict");
    }

    #[test]
    fn enable_without_a_session_keeps_the_plist_for_the_next_login() {
        for without_session in [&["print-disabled", "bootstrap"][..], &["bootstrap"][..]] {
            let scratch = ScratchLaunchAgentsDirectory::new("no-session");
            let launchctl = RecordingLaunchctl { without_session, ..Default::default() };
            let agents = agents(&scratch, &launchctl);
            let program = Path::new("/opt/a");
            assert_eq!(
                agents.install(&agent_launch_agent(program)).unwrap(),
                Enabled::AtNextLogin,
                "(enable with {without_session:?} failing for want of a session)"
            );
            assert!(
                scratch.agent_plist().exists(),
                "(plist after enable without a session, {without_session:?}): expected kept"
            );
            assert_eq!(
                agents.status(AGENT_LABEL).unwrap(),
                AutostartState::Registered { program: program.to_path_buf() },
                "(status without a session, {without_session:?})"
            );
        }
    }

    #[test]
    fn missing_launchctl_leaves_no_plist_behind() {
        let scratch = ScratchLaunchAgentsDirectory::new("missing");
        let launchctl = RecordingLaunchctl { missing: true, ..Default::default() };
        let error = agents(&scratch, &launchctl)
            .install(&agent_launch_agent(Path::new("/opt/a")))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
        assert!(!scratch.agent_plist().exists(), "(plist after a failed enable): expected none");
    }

    #[test]
    fn disable_removes_the_plist_and_keeps_a_running_agent() {
        let scratch = ScratchLaunchAgentsDirectory::new("disable-running");
        let launchctl = RecordingLaunchctl { loaded: true, running: true, ..Default::default() };
        let agents = agents(&scratch, &launchctl);
        assert!(!agents.remove(AGENT_LABEL).unwrap(), "(disable with no plist): expected false");
        assert!(
            launchctl.calls().is_empty(),
            "(disable with no plist): expected no launchctl call"
        );

        agents.install(&agent_launch_agent(Path::new("/opt/a"))).unwrap();
        let calls_before_disable = launchctl.calls().len();
        assert!(
            agents.remove(AGENT_LABEL).unwrap(),
            "(disable of an enabled agent): expected true"
        );
        assert_eq!(
            launchctl.calls().get(calls_before_disable..),
            Some([].as_slice()),
            "(launchctl calls of disable): expected none"
        );
        assert!(!scratch.agent_plist().exists(), "(plist after disable): expected none");
        assert_eq!(agents.status(AGENT_LABEL).unwrap(), AutostartState::NotRegistered);
    }

    #[test]
    fn disable_leaves_a_stopped_job_loaded_for_the_next_enable() {
        let scratch = ScratchLaunchAgentsDirectory::new("disable-stopped");
        let launchctl = RecordingLaunchctl { loaded: true, ..Default::default() };
        let agents = agents(&scratch, &launchctl);
        fs::create_dir_all(scratch.directory()).unwrap();
        fs::write(scratch.agent_plist(), "x").unwrap();
        assert!(agents.remove(AGENT_LABEL).unwrap());
        assert!(
            launchctl.calls().is_empty(),
            "(disable of a stopped job): expected no launchctl call"
        );
    }

    #[test]
    fn status_names_an_unreadable_plist() {
        let scratch = ScratchLaunchAgentsDirectory::new("unreadable");
        fs::create_dir_all(scratch.directory()).unwrap();
        fs::write(scratch.agent_plist(), "bplist00").unwrap();
        let launchctl = RecordingLaunchctl::default();
        let error = agents(&scratch, &launchctl).status(AGENT_LABEL).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            format!(
                "({}): expected an XML property list with a ProgramArguments string | received: \
                 none",
                scratch.agent_plist().display()
            )
        );
    }

    /// Against the real launchd: a `gui/<uid>` domain for a user id with no session reads as
    /// no session, in the words this launchctl uses. Prints them, so a new wording shows
    /// in the CI log. Runs only with `CHAVEIRO_TEST_LAUNCHD=1`.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_real_launchd_reports_a_missing_session_in_known_words() {
        if std::env::var_os("CHAVEIRO_TEST_LAUNCHD").is_none() {
            eprintln!(
                "skipped: set CHAVEIRO_TEST_LAUNCHD=1 to ask launchd about a missing session"
            );
            return;
        }
        let scratch = ScratchLaunchAgentsDirectory::new("no-session");
        // No such user has a session; nothing is loaded anywhere.
        let agents =
            LaunchAgents::new(scratch.directory(), "gui/99999".to_owned(), SystemLaunchctl);
        let agent = LaunchAgent {
            label: "io.github.chaveiro-rs.chaveiro.test.no-session".to_owned(),
            program: PathBuf::from("/usr/bin/true"),
            arguments: Vec::new(),
        };
        let plist = agents.plist_file(&agent.label).unwrap();
        fs::create_dir_all(scratch.directory()).unwrap();
        fs::write(&plist, agent.plist_text().unwrap()).unwrap();
        let plist = plist.to_str().unwrap().to_owned();
        for arguments in
            [vec!["print-disabled", "gui/99999"], vec!["bootstrap", "gui/99999", &plist]]
        {
            let output = SystemLaunchctl.run(&arguments).unwrap();
            eprintln!("launchctl {}: {output:?}", arguments.join(" "));
            assert!(
                output.success || says_no_session(&output),
                "(launchctl {}): expected success or a no-session failure | received: {output:?}",
                arguments.join(" ")
            );
        }
        assert_eq!(
            agents.install(&agent).unwrap(),
            Enabled::AtNextLogin,
            "(install into gui/99999): expected registered for the next login"
        );
    }

    /// Against the real launchd of a macOS login session: a uniquely labelled agent that
    /// runs `/bin/sleep`, loaded from a scratch directory, never `~/Library/LaunchAgents`.
    /// It needs a `gui/<uid>` domain, which CI's macOS runner has, so it runs only with
    /// `CHAVEIRO_TEST_LAUNCHD=1`.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_real_launchd_loads_and_boots_out_a_scratch_agent() {
        if std::env::var_os("CHAVEIRO_TEST_LAUNCHD").is_none() {
            eprintln!("skipped: set CHAVEIRO_TEST_LAUNCHD=1 to load a scratch agent into launchd");
            return;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let label = format!("io.github.chaveiro-rs.chaveiro.test.{}-{nanos}", std::process::id());
        let scratch = ScratchLaunchAgentsDirectory::new("real");
        // SAFETY: getuid has no preconditions and cannot fail.
        #[allow(unsafe_code)]
        let user_id = unsafe { libc::getuid() };
        let agents =
            LaunchAgents::new(scratch.directory(), format!("gui/{user_id}"), SystemLaunchctl);

        /// Boots the scratch agent out however the test ends.
        struct BootOutOnDrop<'a>(&'a LaunchAgents<SystemLaunchctl>, &'a str);
        impl Drop for BootOutOnDrop<'_> {
            fn drop(&mut self) {
                let _ = self.0.launchctl.run(&["bootout", &self.0.service_target(self.1)]);
            }
        }
        let _boot_out = BootOutOnDrop(&agents, &label);

        let agent = LaunchAgent {
            label: label.clone(),
            program: PathBuf::from("/bin/sleep"),
            arguments: vec!["30".to_owned()],
        };
        agents.install(&agent).unwrap();
        assert_eq!(
            agents.status(&label).unwrap(),
            AutostartState::Registered { program: PathBuf::from("/bin/sleep") }
        );
        // RunAtLoad starts it; give launchd a moment to spawn the process.
        let mut state = JobState::NotLoaded;
        for _ in 0..50 {
            state = agents.job_state(&label).unwrap();
            if matches!(state, JobState::Running { pid: Some(_) }) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            matches!(state, JobState::Running { pid: Some(_) }),
            "(launchctl print {}): expected running with a pid | received: {state:?}",
            agents.service_target(&label)
        );
        // A second enable leaves the running copy alone: same process before and after.
        assert_eq!(agents.install(&agent).unwrap(), Enabled::Now);
        let after = agents.job_state(&label).unwrap();
        assert_eq!(after, state, "(pid after a second enable): expected the same process");

        // A job that ran and exited 0 stays loaded with no process; enabling it again
        // boots it out and bootstraps it, against the real launchd.
        let exited_label = format!("{label}.exited");
        let _boot_out_exited = BootOutOnDrop(&agents, &exited_label);
        let exited = LaunchAgent {
            label: exited_label.clone(),
            program: PathBuf::from("/usr/bin/true"),
            arguments: Vec::new(),
        };
        assert_eq!(agents.install(&exited).unwrap(), Enabled::Now);
        let mut exited_state = JobState::NotLoaded;
        for _ in 0..50 {
            exited_state = agents.job_state(&exited_label).unwrap();
            if exited_state == JobState::Stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(
            exited_state,
            JobState::Stopped,
            "(launchctl print {}): expected loaded with `state = not running` and no pid",
            agents.service_target(&exited_label)
        );
        assert_eq!(
            agents.install(&exited).unwrap(),
            Enabled::Now,
            "(enable of a stopped job): expected bootout, then bootstrap, to succeed"
        );
        let reloaded = agents.job_state(&exited_label).unwrap();
        assert_ne!(reloaded, JobState::NotLoaded, "(job after the reload): expected loaded");
        assert!(agents.remove(&exited_label).unwrap());

        assert!(agents.remove(&label).unwrap(), "(remove of the scratch agent): expected true");
        assert_eq!(agents.status(&label).unwrap(), AutostartState::NotRegistered);
        run_checked(&agents.launchctl, &["bootout", &agents.service_target(&label)]).unwrap();
        // bootout may return before launchd forgets the job.
        let mut state = agents.job_state(&label).unwrap();
        for _ in 0..50 {
            if state == JobState::NotLoaded {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            state = agents.job_state(&label).unwrap();
        }
        assert_eq!(
            state,
            JobState::NotLoaded,
            "(launchctl print after bootout): expected the scratch agent gone"
        );
    }
}
