// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro update apply`: installing the downloaded release.
//!
//! The order of the steps lives in `chaveiro_update::apply`; this module gives it the real
//! agent (asked through the control channel, stopped as `stop --force` stops it, started
//! again beside this command), the real installers, and a question at the terminal.
//!
//! The publisher check (Developer ID Team ID on macOS, Authenticode subject on Windows) is
//! not enforced: releases are not signed yet. The answer says so, and
//! `PublisherPolicy::Enforced` takes over once there is a signature to compare.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use chaveiro_core::config::UpdateInstall;
use chaveiro_i18n::tr;
use chaveiro_platform::autostart;
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::{Endpoint, Paths};
use chaveiro_platform::process::ChildRequest;
use chaveiro_platform::self_update::is_elevated;
use chaveiro_platform::terminal::{ControllingTerminal, Echo, TerminalDevice, read_line};
use chaveiro_platform::termination::on_termination;
use chaveiro_proto::{Client, DaemonStatus, Request, Response, VaultState};
use chaveiro_update::apply::{
    AgentControl, AgentState, Applied, ApplyPlan, ArchiveInstaller, ConfigurationCheck, Confirm,
    InstallDone, InstallFailure, Installer, PublisherPolicy, Question, ReadyPackage, apply,
};
use chaveiro_update::managed::homebrew_refusal;
use chaveiro_update::manifest::AssetKind;
use chaveiro_update::receipt::{read_receipt, receipt_path};
use chaveiro_update::signers::TrustedSigners;
use chaveiro_update::stage::Verified;
use chaveiro_update::store::UpdateStore;
use chaveiro_update::version::Version;
use serde_json::json;

use crate::autostart::wait_until;
use crate::configuration_check::check_configuration;
use crate::force_stop::{ControlChannelAccess, FORCE_STOP_WAITS, force_stop};
use crate::quick_unlock_input::says_yes;

/// How long the agent has to answer a status request before it is called unresponsive.
const STATUS_WAIT: Duration = Duration::from_secs(5);

/// How long a started agent has to answer.
const START_WAIT: Duration = Duration::from_secs(5);
const START_INTERVAL: Duration = Duration::from_millis(100);

/// What a run needs from the outside. The tests give it a scripted agent and installer.
pub struct ApplyRun<'a> {
    /// The agent's state directory, where the download waits.
    pub state_dir: &'a Path,
    /// The running `chaveiro`, which says which install this is.
    pub executable: &'a Path,
    /// The Caskroom directories of Homebrew to look in ([`chaveiro_update::managed`]).
    pub caskrooms: &'a [PathBuf],
    /// The keys an update may be signed by.
    pub signers: &'a TrustedSigners,
    /// The version of this program.
    pub installed: &'a str,
    /// The target triple of this program.
    pub target: &'a str,
    /// `--yes`.
    pub yes: bool,
    /// The agent.
    pub agent: &'a dyn AgentControl,
    /// What replaces the programs.
    pub installer: &'a dyn Installer,
    /// Who is asked.
    pub confirm: &'a dyn Confirm,
}

/// Carries out `chaveiro update apply` for this install; returns the text to print.
///
/// # Errors
///
/// A message naming what failed or why nothing was changed.
pub fn execute(yes: bool, json: bool, paths: &Paths) -> Result<String, String> {
    let executable = crate::autostart::running_executable()
        .map_err(|error| format!("(current executable): expected its path | received: {error}"))?;
    let signers = TrustedSigners::embedded();
    let caskrooms = chaveiro_update::managed::caskrooms(&|name| std::env::var_os(name));
    let agent = RealAgent {
        control: paths.control.clone(),
        agent_program: crate::autostart::agent_path_beside(&executable),
        agent_log: paths.state_dir.join("agent.log"),
        default_configuration: paths.config_file(),
    };
    run(
        json,
        &ApplyRun {
            state_dir: &paths.state_dir,
            executable: &executable,
            caskrooms: &caskrooms,
            signers: &signers,
            installed: chaveiro_update::INSTALLED_VERSION,
            target: chaveiro_update::TARGET,
            yes,
            agent: &agent,
            installer: &PlatformInstaller::default(),
            confirm: &TerminalConfirm,
        },
    )
}

/// Carries out `chaveiro update apply` against `context`.
///
/// # Errors
///
/// A message naming what failed: an install with no receipt, nothing staged, a staged file
/// that no longer verifies, an agent that cannot be stopped, a replacement that failed.
pub fn run(json: bool, context: &ApplyRun<'_>) -> Result<String, String> {
    let installed: Version = context.installed.parse()?;
    let path = receipt_path(context.executable);
    let Some(receipt) = read_receipt(&path, context.target).map_err(|error| error.to_string())?
    else {
        return Err(crate::update::missing_receipt(&path));
    };
    // The cask's app carries the receipt too (see `managed`), and brew owns it.
    if let Some(refusal) = homebrew_refusal("update apply", context.executable, context.caskrooms) {
        return Err(refusal);
    }
    let store = UpdateStore::new(context.state_dir);
    // The lock of every `chaveiro update` run, held until the answer is made: the agent's
    // check, a `stage` and a second `apply` all wait out this one, so the staged download is
    // not reset, and the programs not replaced, by two runs at once.
    let _lock = crate::update::take_lock(&store)?;
    // Not `[update] install` of config.toml: a program of the user's that can write that
    // file could turn the question off. The running agent holds the approved value; when it
    // cannot say (none running, none that answers, one older than the field), the person
    // is asked, which is the stricter of the two settings.
    let install = context.agent.approved_install().unwrap_or(UpdateInstall::Ask);
    let applied = apply(
        &ApplyPlan {
            install,
            yes: context.yes,
            signers: context.signers,
            store: &store,
            target: context.target,
            receipt: &receipt,
            installed: &installed,
            executable: context.executable,
            // Releases are not signed with a Developer ID or an Authenticode certificate
            // yet, so there is nothing to compare; the answer says the check did not run.
            publisher: PublisherPolicy::NotEnforced,
        },
        context.agent,
        context.installer,
        context.confirm,
    )
    .map_err(|error| error.to_string())?;
    Ok(render(json, &applied))
}

fn render(json: bool, applied: &Applied) -> String {
    if json {
        return format!(
            "{}\n",
            json!({
                "state": "applied",
                "version": applied.version.as_str(),
                "previous": applied.previous.as_str(),
                "kind": applied.kind.as_str(),
                "agent_restarted": applied.agent_restarted,
                "publisher_checked": applied.publisher_checked,
                "restart_required": applied.restart_required,
                "configuration_checked": applied.configuration_checked,
                "configuration_check_failure": applied.configuration_check_failure,
            })
        );
    }
    let mut text = tr!(
        "chaveiro {version} is installed; {previous} was replaced.\n",
        version = applied.version,
        previous = applied.previous,
    );
    text.push_str(if applied.agent_restarted {
        tr!("The agent was started again with every key locked.\n")
    } else {
        tr!("No agent was running, and none was started.\n")
    });
    if applied.restart_required {
        text.push_str(tr!(
            "Windows asks for a restart to finish the install; the new version is installed and the agent runs from it.\n"
        ));
    }
    if let Some(reason) = &applied.configuration_check_failure {
        text.push_str(&tr!(
            "Your configuration was not checked with the new version before the install: {reason}\n",
            reason = reason,
        ));
    }
    if !applied.publisher_checked {
        text.push_str(tr!(
            "The publisher of the package was not compared with yours: releases are not signed yet, and the signed manifest vouched for the file.\n"
        ));
    }
    text
}

/// The question the person is asked, as text.
#[must_use]
pub fn question_text(question: &Question) -> String {
    let mut text = tr!(
        "chaveiro {version} is downloaded and checked; {installed} is installed.\n",
        version = question.version,
        installed = question.installed,
    );
    match question.agent {
        AgentState::NotRunning => {}
        AgentState::Running { unlocked_keys: 0, unlocked_vaults: 0 } => {
            text.push_str(tr!("The agent is stopped and started again for the update.\n"));
        }
        AgentState::Running { unlocked_keys, unlocked_vaults } => {
            text.push_str(&tr!(
                "The agent is stopped and started again for the update, and that locks {keys} unlocked key(s) and {vaults} unlocked vault(s).\n",
                keys = unlocked_keys,
                vaults = unlocked_vaults,
            ));
        }
        AgentState::Unresponsive => {
            text.push_str(tr!(
                "The agent does not answer; it is ended and started again for the update.\n"
            ));
        }
    }
    text.push_str(tr!("Install it? [y/N] "));
    text
}

/// Asks at the controlling terminal.
struct TerminalConfirm;

impl Confirm for TerminalConfirm {
    fn confirm(&self, question: &Question) -> Result<bool, String> {
        let mut device = ControllingTerminal::open()
            .map_err(|error| format!("(terminal): expected one to ask at | received: {error}"))?;
        ask_at(&mut device, question)
    }
}

fn ask_at(device: &mut impl TerminalDevice, question: &Question) -> Result<bool, String> {
    let failed = |error: io::Error| {
        format!("(terminal): expected to ask whether to install the update | received: {error}")
    };
    let answer = read_line(device, &question_text(question), Echo::Shown).map_err(failed)?;
    Ok(answer.is_some_and(|answer| says_yes(&answer)))
}

/// The agent behind the control channel.
struct RealAgent {
    control: Endpoint,
    agent_program: PathBuf,
    /// Where a started agent says why it stopped.
    agent_log: PathBuf,
    /// The file an agent reads that is given none.
    default_configuration: PathBuf,
}

/// What asking the control endpoint for its status came to.
enum StatusAnswer {
    /// Nothing listens there.
    NoAgent,
    /// Something is there and did not give a status.
    Silent,
    /// The agent's status.
    Status(Box<DaemonStatus>),
}

/// Asks `status` of the control endpoint, without keeping the connection.
fn ask_status(control: &Endpoint) -> StatusAnswer {
    let stream = match Stream::connect(control) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return StatusAnswer::NoAgent;
        }
        Err(_) => return StatusAnswer::Silent,
    };
    match Client::new(stream).call(&Request::Status) {
        Ok(Response::Status(status)) => StatusAnswer::Status(status),
        _ => StatusAnswer::Silent,
    }
}

/// What the answer says the agent is doing.
fn state_in(answer: &StatusAnswer) -> AgentState {
    match answer {
        StatusAnswer::NoAgent => AgentState::NotRunning,
        StatusAnswer::Silent => AgentState::Unresponsive,
        StatusAnswer::Status(status) => {
            let unlocked = |state: VaultState| u32::from(state == VaultState::Unlocked);
            let unlocked_vaults = if status.vaults.is_empty() {
                status.vault.as_ref().map_or(0, |vault| unlocked(vault.state))
            } else {
                status.vaults.iter().map(|row| unlocked(row.status.state)).sum()
            };
            AgentState::Running { unlocked_keys: status.unlocked_keys, unlocked_vaults }
        }
    }
}

/// The `[update] install` the answer says the agent has approved; `None` for no agent, a
/// silent one, one older than the field, and a value this program does not know.
fn approved_install_in(answer: &StatusAnswer) -> Option<UpdateInstall> {
    match answer {
        StatusAnswer::Status(status) => approved_install_named(status.update_install.as_deref()),
        StatusAnswer::NoAgent | StatusAnswer::Silent => None,
    }
}

/// The configuration the answer says the agent runs with: `None` for `default`, which an
/// agent finds by itself and needs not exist, and for no status.
fn configuration_in(answer: &StatusAnswer, default: &Path) -> Result<Option<PathBuf>, String> {
    match answer {
        StatusAnswer::Status(status) => configuration_named(&status.config_file, default),
        StatusAnswer::NoAgent | StatusAnswer::Silent => Ok(None),
    }
}

/// See [`configuration_in`]. Agents before 0.1.0 report the file as it was typed, and a
/// relative path is relative to where that agent was started.
fn configuration_named(file: &str, default: &Path) -> Result<Option<PathBuf>, String> {
    let file = Path::new(file);
    if !file.is_absolute() {
        return Err(format!(
            "(configuration of the running agent): expected an absolute path | received: {}; \
             start the agent again with the whole path after --config, then run this again",
            file.display()
        ));
    }
    Ok((file != default).then(|| file.to_path_buf()))
}

/// The setting a status names, when it names one of the two this program knows.
fn approved_install_named(name: Option<&str>) -> Option<UpdateInstall> {
    name?.parse().ok()
}

/// Why the agent may not be started from this process, when it is elevated: a child of an
/// elevated process runs elevated, and an agent that holds keys must not.
fn start_refusal(elevated: bool) -> Result<(), String> {
    if elevated {
        return Err("this command runs as an administrator (or root), and the agent it starts \
                    would too. Run `chaveiro update apply` from a normal terminal, as the user the \
                    agent belongs to; the MSI asks for the elevation it needs by itself"
            .to_owned());
    }
    Ok(())
}

/// What a started agent that stays silent is reported as. The likeliest reason is a
/// configuration the new version refuses, which only the agent can say.
fn no_answer_after_start(control: &Endpoint, agent_log: &Path) -> String {
    format!(
        "(agent {control}): expected it to answer within {} ms | received: no answer; {} says \
         why, and `chaveiro-agent --check` lists what is wrong with the configuration",
        START_WAIT.as_millis(),
        agent_log.display()
    )
}

impl RealAgent {
    /// The agent's answer to `status`, given up on after `wait`.
    fn ask(&self, wait: Duration) -> StatusAnswer {
        // Asked away from this thread: an agent that hangs holds a call for good.
        let (sender, receiver) = mpsc::channel();
        let control = self.control.clone();
        thread::spawn(move || {
            let _ = sender.send(ask_status(&control));
        });
        receiver.recv_timeout(wait).unwrap_or(StatusAnswer::Silent)
    }

    /// Whether the agent gives its status within `limit`.
    fn answers_within(&self, limit: Duration) -> bool {
        wait_until(limit, START_INTERVAL, |left| {
            matches!(state_in(&self.ask(left)), AgentState::Running { .. })
        })
    }
}

impl AgentControl for RealAgent {
    fn state(&self) -> AgentState {
        state_in(&self.ask(STATUS_WAIT))
    }

    fn approved_install(&self) -> Option<UpdateInstall> {
        approved_install_in(&self.ask(STATUS_WAIT))
    }

    fn stop(&self) -> Result<(), String> {
        // First what would start it again: a service manager restarts an agent that is
        // killed (`Restart=on-failure`), in the middle of the swap. A refusal is not fatal;
        // the checks around the install still see an agent that is there.
        let _ = autostart::stop_registered_agent();
        let access = ControlChannelAccess {
            control: self.control.clone(),
            agent_program: self.agent_program.clone(),
        };
        force_stop(&access, &FORCE_STOP_WAITS).map(|_| ())
    }

    fn can_start(&self) -> Result<(), String> {
        start_refusal(is_elevated())
    }

    fn configuration(&self) -> Result<Option<PathBuf>, String> {
        configuration_in(&self.ask(STATUS_WAIT), &self.default_configuration)
    }

    fn check_configuration(
        &self,
        agent_program: &Path,
        configuration: Option<&Path>,
    ) -> ConfigurationCheck {
        check_configuration(agent_program, configuration)
    }

    fn start(&self, configuration: Option<&Path>) -> Result<(), String> {
        start_refusal(is_elevated())?;
        // The login registration starts it the way the system does, when it starts this very
        // command. Otherwise it is started detached, and the registration is left alone.
        let started = match autostart::start_registered(
            &self.agent_program,
            configuration,
            &self.default_configuration,
        ) {
            Ok(true) => Ok(()),
            Ok(false) => ChildRequest::new(&self.agent_program)
                .args(autostart::configuration_arguments(configuration))
                .spawn()
                .map(|_| ()),
            Err(error) => Err(error),
        };
        started.map_err(|error| {
            format!(
                "(agent program {}): expected it to start | received: {error}",
                self.agent_program.display()
            )
        })?;
        if self.answers_within(START_WAIT) {
            Ok(())
        } else {
            Err(no_answer_after_start(&self.control, &self.agent_log))
        }
    }
}

/// Installs by the kind of package: archives by renaming, the MSI with `msiexec`.
#[derive(Default)]
pub struct PlatformInstaller {
    archives: ArchiveInstaller,
}

/// What `msiexec` returns for "done" and "done, a restart is needed": the second still
/// installed everything, and the agent can be started from the new files.
const MSIEXEC_SUCCESS: i32 = 0;
const MSIEXEC_RESTART_REQUIRED: i32 = 3010;

/// Where Windows Installer records what it did, which is what the errors point at: this
/// program gives `msiexec` no log file of its own. A log written by an elevated installer
/// into a directory the user's own programs can write could be turned into a write to any
/// file the elevated process can reach.
const INSTALLER_EVENTS: &str = "the MsiInstaller events in the Windows Application log \
     (Event Viewer, Windows Logs, Application)";

/// The result of `msiexec` as an install result.
fn msiexec_outcome(code: Option<i32>) -> Result<InstallDone, String> {
    match code {
        Some(MSIEXEC_SUCCESS) => Ok(InstallDone::default()),
        // Everything is installed; Windows wants a restart to finish what it held.
        Some(MSIEXEC_RESTART_REQUIRED) => Ok(InstallDone { restart_required: true }),
        // 1602 is the person closing the elevation prompt or the installer's window.
        Some(1602) => {
            Err("(msiexec): expected exit code 0 | received: 1602, the install was cancelled; \
             nothing was changed"
                .to_owned())
        }
        Some(code) => Err(format!(
            "(msiexec): expected exit code 0 | received: {code}; Windows Installer rolled the \
             install back, and {INSTALLER_EVENTS} say why"
        )),
        None => Err("(msiexec): expected an exit code | received: it was ended".to_owned()),
    }
}

/// `msiexec`'s arguments to install `package` without a restart.
///
/// `/passive` and not `/qn`: the MSI installs per machine, and a quiet install started from
/// a process that is not elevated cannot ask for elevation (it fails with 1925), while
/// `/passive` shows a progress bar and the elevation prompt, and only `msiexec` is elevated
/// that way: this program, and the agent it starts again, keep running as the user. No
/// `/l*v`: see [`INSTALLER_EVENTS`]. `MSIRMSHUTDOWN=2` leaves the programs of the install that
/// run alone: without it Windows Installer closes them before it replaces their files, and
/// one of them is this command, which has to start the agent again. Fixed words and paths as
/// single arguments: nothing goes through a shell.
fn msiexec_arguments(package: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "/i".into(),
        package.as_os_str().to_owned(),
        "/passive".into(),
        "/norestart".into(),
        "MSIRMSHUTDOWN=2".into(),
    ]
}

/// Windows Installer, from the system directory.
fn msiexec_program() -> PathBuf {
    let root =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    root.join("System32").join("msiexec.exe")
}

impl Installer for PlatformInstaller {
    fn supports(&self, kind: AssetKind) -> Result<(), String> {
        match kind {
            AssetKind::Msi if cfg!(windows) => Ok(()),
            _ => self.archives.supports(kind),
        }
    }

    fn prepare<'a>(
        &'a self,
        verified: &'a Verified,
        executable: &'a Path,
    ) -> Result<Box<dyn ReadyPackage + 'a>, InstallFailure> {
        if verified.staged().kind == AssetKind::Msi {
            return Ok(Box::new(MsiPackage(verified)));
        }
        self.archives.prepare(verified, executable)
    }
}

/// A Windows Installer package. Its agent is not on the disk before the install, so the
/// configuration is not checked with it.
struct MsiPackage<'a>(&'a Verified);

impl ReadyPackage for MsiPackage<'_> {
    fn agent_program(&self) -> Option<PathBuf> {
        None
    }

    fn install(self: Box<Self>) -> Result<InstallDone, InstallFailure> {
        let staged = self.0.staged();
        // `verified` keeps the package open for as long as it lives, which is past the
        // `wait` below: on Windows nobody can write or swap the file meanwhile.
        let program = msiexec_program();
        // Ctrl+C is not for the install, and would only end this command before it starts the
        // agent again. Without the handler the update goes on all the same.
        let _ = on_termination(|_| {});
        let mut child = ChildRequest::new(&program)
            .args(msiexec_arguments(&staged.path))
            .spawn()
            .map_err(|error| {
            format!("({}): expected msiexec to start | received: {error}", program.display())
        })?;
        let status = child
            .wait()
            .map_err(|error| format!("(msiexec): expected it to finish | received: {error}"))?;
        // Windows Installer rolls a failed install back itself.
        msiexec_outcome(status.code()).map_err(InstallFailure::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    use chaveiro_i18n::with_language;
    use chaveiro_platform::ipc::Listener;
    use chaveiro_update::fake::{
        AssetSpec, BrewCaskInstall, FixedAnswer, RecordingInstaller, ScriptedAgent, ScriptedFeed,
        TempState, TestKey, manifest_json,
    };
    use chaveiro_update::stage::stage_asset;

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const ARCHIVE: &[u8] = b"the archive of 0.2.0";
    const TAR_GZ_RECEIPT: &str =
        r#"{"schema":1,"kind":"tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#;
    const APP_RECEIPT: &str =
        r#"{"schema":1,"kind":"app.tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#;
    const LOCKED: AgentState = AgentState::Running { unlocked_keys: 0, unlocked_vaults: 0 };

    /// A state directory with 0.2.0 staged, and an install directory with a receipt.
    struct Machine {
        key: TestKey,
        state: TempState,
        install: TempState,
    }

    impl Machine {
        fn new(name: &str, receipt: Option<&str>) -> Self {
            let key = TestKey::from_seed(1);
            let signed = key.sign_manifest(&manifest_json(
                "0.2.0",
                "stable",
                "2026-02-01T12:00:00Z",
                &[AssetSpec::of(TARGET, "tar.gz", ARCHIVE)],
            ));
            let feed = ScriptedFeed::empty().serving(
                &format!(
                    "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-{TARGET}.tar.gz"
                ),
                ARCHIVE,
            );
            let state = TempState::new(&format!("{name}-state"));
            stage_asset(
                &feed,
                &key.trusted(),
                &state.store(),
                &signed,
                TARGET,
                AssetKind::TarGz,
                &"0.1.0".parse().unwrap(),
            )
            .unwrap();
            let install = TempState::new(&format!("{name}-install"));
            if let Some(receipt) = receipt {
                std::fs::write(install.path().join("install-receipt.json"), receipt).unwrap();
            }
            Self { key, state, install }
        }

        fn run(
            &self,
            json: bool,
            yes: bool,
            agent: &ScriptedAgent,
            installer: &RecordingInstaller,
            confirm: &FixedAnswer,
        ) -> Result<String, String> {
            let executable = self.install.path().join("chaveiro");
            run(
                json,
                &ApplyRun {
                    state_dir: self.state.path(),
                    executable: &executable,
                    caskrooms: &[],
                    signers: &self.key.trusted(),
                    installed: "0.1.0",
                    target: TARGET,
                    yes,
                    agent,
                    installer,
                    confirm,
                },
            )
        }
    }

    /// An installer that tries to take the update lock as it installs, and says whether
    /// someone else held it: the lock must be held across the install.
    struct LockProbingInstaller<'a> {
        state_dir: &'a Path,
        lock_was_held: std::cell::Cell<Option<bool>>,
    }

    impl Installer for LockProbingInstaller<'_> {
        fn supports(&self, _kind: AssetKind) -> Result<(), String> {
            Ok(())
        }

        fn prepare<'a>(
            &'a self,
            _: &'a Verified,
            _: &'a Path,
        ) -> Result<Box<dyn ReadyPackage + 'a>, InstallFailure> {
            Ok(Box::new(LockProbingPackage(self)))
        }
    }

    struct LockProbingPackage<'a>(&'a LockProbingInstaller<'a>);

    impl ReadyPackage for LockProbingPackage<'_> {
        fn agent_program(&self) -> Option<PathBuf> {
            None
        }

        fn install(self: Box<Self>) -> Result<InstallDone, InstallFailure> {
            let attempt = UpdateStore::new(self.0.state_dir).try_lock().map(|lock| lock.is_none());
            self.0.lock_was_held.set(attempt.ok());
            Ok(InstallDone::default())
        }
    }

    #[test]
    fn a_homebrew_cask_install_is_refused_before_anything_is_asked_stopped_or_replaced() {
        // The disk image's app carries a receipt, as every macOS app does; only the
        // Caskroom link says that brew owns it.
        let machine = Machine::new("apply-brew", None);
        let temp = TempState::new("apply-brew-cask");
        let cask = BrewCaskInstall::in_directory(temp.path(), Some(APP_RECEIPT));
        let agent = ScriptedAgent::running(LOCKED);
        let installer = RecordingInstaller::working();
        let confirm = FixedAnswer::yes();
        let signers = machine.key.trusted();
        let apply_from = |caskrooms: &[PathBuf]| {
            run(
                false,
                &ApplyRun {
                    state_dir: machine.state.path(),
                    executable: &cask.executable,
                    caskrooms,
                    signers: &signers,
                    installed: "0.1.0",
                    target: TARGET,
                    yes: true,
                    agent: &agent,
                    installer: &installer,
                    confirm: &confirm,
                },
            )
        };
        let error = apply_from(std::slice::from_ref(&cask.caskroom)).unwrap_err();
        assert!(
            error.contains("one that Homebrew installed")
                && error.ends_with("run `brew upgrade --cask chaveiro-rs/tap/chaveiro`"),
            "(apply of a cask install): expected the refusal naming brew upgrade | received: {error}"
        );
        assert_eq!(agent.calls(), Vec::<String>::new(), "(agent calls): expected none");
        assert_eq!(installer.installed(), Vec::<String>::new(), "(installs): expected none");
        // The same app with no cask behind it (a drag to /Applications) is not refused for
        // brew's sake: the refusal came from the Caskroom and not from the app or its
        // receipt. (What it meets instead is that the staged file is not an app archive.)
        let other = apply_from(&[]).unwrap_err();
        assert!(!other.contains("Homebrew"), "(apply of a copied app): not brew's | {other}");
    }

    #[test]
    fn the_update_lock_is_held_for_the_whole_apply() {
        let machine = Machine::new("apply-lock-held", Some(TAR_GZ_RECEIPT));
        let executable = machine.install.path().join("chaveiro");
        let installer = LockProbingInstaller {
            state_dir: machine.state.path(),
            lock_was_held: std::cell::Cell::new(None),
        };
        let agent = ScriptedAgent::not_running();
        let confirm = FixedAnswer::yes();
        let signers = machine.key.trusted();
        run(
            true,
            &ApplyRun {
                state_dir: machine.state.path(),
                executable: &executable,
                caskrooms: &[],
                signers: &signers,
                installed: "0.1.0",
                target: TARGET,
                yes: true,
                agent: &agent,
                installer: &installer,
                confirm: &confirm,
            },
        )
        .unwrap();
        assert_eq!(
            installer.lock_was_held.get(),
            Some(true),
            "(update lock during the install): expected it held by the apply"
        );
        assert!(
            UpdateStore::new(machine.state.path()).try_lock().unwrap().is_some(),
            "(update lock after the apply): expected it released"
        );
    }

    #[test]
    fn a_second_apply_while_another_run_holds_the_lock_changes_nothing() {
        let machine = Machine::new("apply-lock-refused", Some(TAR_GZ_RECEIPT));
        let held = UpdateStore::new(machine.state.path()).try_lock().unwrap().unwrap();
        let agent = ScriptedAgent::running(LOCKED);
        let installer = RecordingInstaller::working();
        let error = machine.run(false, true, &agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert!(
            error.contains("expected no other `chaveiro update` to be running"),
            "(second apply): expected the lock refusal | received: {error}"
        );
        assert_eq!(agent.calls(), Vec::<String>::new(), "(agent calls): expected none");
        assert_eq!(installer.installed(), Vec::<String>::new());
        drop(held);
    }

    #[test]
    fn apply_installs_and_says_what_changed() {
        let machine = Machine::new("apply-text", Some(TAR_GZ_RECEIPT));
        let agent = ScriptedAgent::running(LOCKED);
        let installer = RecordingInstaller::working();
        let text = machine.run(false, true, &agent, &installer, &FixedAnswer::no()).unwrap();
        assert_eq!(
            text,
            "chaveiro 0.2.0 is installed; 0.1.0 was replaced.\n\
             The agent was started again with every key locked.\n\
             The publisher of the package was not compared with yours: releases are not signed yet, and the signed manifest vouched for the file.\n"
        );
        assert_eq!(
            installer.installed(),
            [format!("0.2.0 over {}", machine.install.path().join("chaveiro").display())]
        );
    }

    #[test]
    fn the_approved_install_is_what_the_agent_says_and_nothing_else() {
        assert_eq!(approved_install_named(Some("when-locked")), Some(UpdateInstall::WhenLocked));
        assert_eq!(approved_install_named(Some("ask")), Some(UpdateInstall::Ask));
        for unknown in [None, Some("always"), Some("")] {
            assert_eq!(
                approved_install_named(unknown),
                None,
                "(approved install {unknown:?}): expected none from a value that is not one of the two"
            );
        }
        for silent in [StatusAnswer::NoAgent, StatusAnswer::Silent] {
            assert_eq!(approved_install_in(&silent), None, "(no status): expected none");
        }
    }

    #[test]
    fn an_agent_that_approved_when_locked_installs_without_asking_when_every_key_is_locked() {
        let machine = Machine::new("apply-approved-when-locked", Some(TAR_GZ_RECEIPT));
        let agent =
            ScriptedAgent::running(LOCKED).starting_as(LOCKED).approving(UpdateInstall::WhenLocked);
        let confirm = FixedAnswer::no();
        machine.run(false, false, &agent, &RecordingInstaller::working(), &confirm).unwrap();
        assert_eq!(confirm.asked(), [], "(questions): expected none for an approved when-locked");
    }

    #[test]
    fn without_an_agent_to_say_what_was_approved_the_person_is_asked() {
        // `[update] install = "when-locked"` in config.toml cannot be told from an edit by
        // another program, so with no agent that approved it the answer is asked for.
        let machine = Machine::new("apply-unapproved-when-locked", Some(TAR_GZ_RECEIPT));
        let confirm = FixedAnswer::no();
        let error = machine
            .run(
                false,
                false,
                &ScriptedAgent::not_running(),
                &RecordingInstaller::working(),
                &confirm,
            )
            .unwrap_err();
        assert_eq!(confirm.asked().len(), 1, "(questions): expected the person asked | {error}");
        assert!(error.contains("expected a yes"), "(error): expected the refusal said | {error}");
    }

    #[test]
    fn a_restart_the_installer_asks_for_is_said_in_text_and_in_json() {
        let machine = Machine::new("apply-restart-text", Some(TAR_GZ_RECEIPT));
        let installer = RecordingInstaller::working().requiring_a_restart();
        let text = machine
            .run(false, true, &ScriptedAgent::not_running(), &installer, &FixedAnswer::no())
            .unwrap();
        assert!(
            text.contains("Windows asks for a restart to finish the install"),
            "(text): expected the restart said | received: {text}"
        );
        let machine = Machine::new("apply-restart-json", Some(TAR_GZ_RECEIPT));
        let text = machine
            .run(true, true, &ScriptedAgent::not_running(), &installer, &FixedAnswer::no())
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["restart_required"], json!(true), "(json): {text}");
    }

    #[test]
    fn the_file_of_the_running_agent_is_named_unless_it_is_the_default_one() {
        let directory = TempState::new("apply-config-file");
        let default = directory.path().join("config.toml");
        let other = directory.path().join("alt.toml");
        assert_eq!(configuration_named(&default.to_string_lossy(), &default), Ok(None));
        assert_eq!(
            configuration_named(&other.to_string_lossy(), &default),
            Ok(Some(other.clone())),
            "(a file that is not there): expected it named, so that the check refuses it"
        );
        assert_eq!(
            configuration_named("alt.toml", &default).unwrap_err(),
            "(configuration of the running agent): expected an absolute path | received: \
             alt.toml; start the agent again with the whole path after --config, then run this \
             again"
        );
        for no_status in [StatusAnswer::NoAgent, StatusAnswer::Silent] {
            assert_eq!(configuration_in(&no_status, &default), Ok(None));
        }
    }

    #[test]
    fn a_configuration_that_could_not_be_checked_is_said_after_the_install() {
        let machine = Machine::new("apply-unchecked", Some(TAR_GZ_RECEIPT));
        let agent = ScriptedAgent::running(LOCKED)
            .starting_as(LOCKED)
            .checking_as(ConfigurationCheck::NotChecked("it was ended".to_owned()));
        let installer = RecordingInstaller::working().unpacking_an_agent();
        let text = machine.run(false, true, &agent, &installer, &FixedAnswer::no()).unwrap();
        assert!(
            text.contains(
                "Your configuration was not checked with the new version before the install: \
                 it was ended\n"
            ),
            "received: {text}"
        );
    }

    #[test]
    fn apply_in_json_is_one_object() {
        let machine = Machine::new("apply-json", Some(TAR_GZ_RECEIPT));
        let text = machine
            .run(
                true,
                true,
                &ScriptedAgent::not_running(),
                &RecordingInstaller::working(),
                &FixedAnswer::no(),
            )
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value,
            json!({
                "state": "applied",
                "version": "0.2.0",
                "previous": "0.1.0",
                "kind": "tar.gz",
                "agent_restarted": false,
                "publisher_checked": false,
                "restart_required": false,
                "configuration_checked": false,
                "configuration_check_failure": null,
            })
        );
        assert!(text.ends_with('\n') && text.matches('\n').count() == 1, "{text:?}");
    }

    #[test]
    fn an_install_without_a_receipt_is_never_modified_nor_is_its_agent_touched() {
        let machine = Machine::new("apply-no-receipt", None);
        let agent = ScriptedAgent::running(LOCKED);
        let installer = RecordingInstaller::working();
        let error = machine.run(false, true, &agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert!(
            error.contains("expected an install receipt")
                && error.contains("received: none")
                && error.contains("the package manager"),
            "(update apply): expected the missing receipt explained | received: {error}"
        );
        assert_eq!(agent.calls(), Vec::<String>::new());
        assert_eq!(installer.installed(), Vec::<String>::new());
    }

    #[test]
    fn a_damaged_receipt_stops_the_update_with_the_receipts_error() {
        let machine = Machine::new("apply-bad-receipt", Some("not json"));
        let agent = ScriptedAgent::running(LOCKED);
        let error = machine
            .run(false, true, &agent, &RecordingInstaller::working(), &FixedAnswer::yes())
            .unwrap_err();
        assert!(
            error.contains("unreadable JSON") && error.contains("install-receipt.json"),
            "{error}"
        );
        assert_eq!(agent.calls(), Vec::<String>::new());
    }

    #[test]
    fn a_no_at_the_question_changes_nothing_and_says_so() {
        let machine = Machine::new("apply-declined", Some(TAR_GZ_RECEIPT));
        let agent = ScriptedAgent::running(LOCKED);
        let installer = RecordingInstaller::working();
        let error = machine.run(false, false, &agent, &installer, &FixedAnswer::no()).unwrap_err();
        assert_eq!(error, "(update apply): expected a yes | received: no; nothing was changed");
        assert_eq!(installer.installed(), Vec::<String>::new());
    }

    #[test]
    fn the_question_says_what_stopping_the_agent_locks() {
        let question = |agent| Question {
            version: "0.2.0".parse().unwrap(),
            installed: "0.1.0".parse().unwrap(),
            agent,
        };
        assert_eq!(
            question_text(&question(AgentState::NotRunning)),
            "chaveiro 0.2.0 is downloaded and checked; 0.1.0 is installed.\nInstall it? [y/N] "
        );
        let holding =
            question_text(&question(AgentState::Running { unlocked_keys: 2, unlocked_vaults: 1 }));
        assert!(
            holding.contains("that locks 2 unlocked key(s) and 1 unlocked vault(s)."),
            "(question): expected what is locked named | received: {holding}"
        );
        assert!(
            question_text(&question(AgentState::Unresponsive)).contains("does not answer"),
            "(question): expected the silent agent named"
        );
        assert!(
            with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                question_text(&question(AgentState::NotRunning))
            })
            .ends_with("[s/N] "),
            "(question in Portuguese): expected the [s/N] prompt"
        );
    }

    #[test]
    fn msiexec_is_run_without_a_shell_and_its_codes_are_read() {
        let arguments = msiexec_arguments(Path::new("C:/state/update/staged/chaveiro 0.2.0.msi"));
        assert_eq!(
            arguments,
            [
                "/i",
                "C:/state/update/staged/chaveiro 0.2.0.msi",
                "/passive",
                "/norestart",
                "MSIRMSHUTDOWN=2"
            ],
            "(msiexec arguments): expected the path as one argument, /passive, no /qn, no log \
             option (an elevated installer must not write a file in a user's directory) and \
             nothing closed (this command waits for the install)"
        );
        assert_eq!(msiexec_outcome(Some(0)), Ok(InstallDone { restart_required: false }));
        assert_eq!(
            msiexec_outcome(Some(3010)),
            Ok(InstallDone { restart_required: true }),
            "(exit 3010): expected a finished install that asks for a restart"
        );
        let failed = msiexec_outcome(Some(1603)).unwrap_err();
        assert!(
            failed.contains("received: 1603")
                && failed.contains("MsiInstaller events in the Windows Application log"),
            "(exit 1603): expected the code and where the reason is recorded | received: {failed}"
        );
        assert!(msiexec_outcome(Some(1602)).unwrap_err().contains("cancelled"));
        assert!(msiexec_outcome(None).unwrap_err().contains("it was ended"));
        assert!(msiexec_program().ends_with("System32/msiexec.exe"));
    }

    #[test]
    fn an_elevated_process_does_not_start_the_agent_and_a_normal_one_may() {
        let refusal = start_refusal(true).unwrap_err();
        assert!(
            refusal.contains("runs as an administrator") && refusal.contains("normal terminal"),
            "(elevated): expected the reason and what to do | received: {refusal}"
        );
        assert_eq!(start_refusal(false), Ok(()), "(not elevated): expected no refusal");
    }

    #[test]
    fn an_agent_silent_after_the_update_is_reported_with_where_it_says_why() {
        let control = Endpoint::NamedPipe("chaveiro-control".to_owned());
        let said = no_answer_after_start(&control, Path::new("/state/agent.log"));
        for part in ["received: no answer", "/state/agent.log", "`chaveiro-agent --check`"] {
            assert!(said.contains(part), "(silent agent): expected {part:?} | received: {said}");
        }
    }

    #[test]
    fn only_windows_installs_an_msi() {
        let installer = PlatformInstaller::default();
        assert_eq!(installer.supports(AssetKind::Msi).is_ok(), cfg!(windows));
        assert!(installer.supports(AssetKind::TarGz).is_ok());
    }

    /// An agent that hangs: it holds the control endpoint, so a connection succeeds, and
    /// never answers.
    struct HungAgent {
        control: Endpoint,
        _listener: Listener,
    }

    impl HungAgent {
        fn listening() -> Self {
            let name = format!("chaveiro-apply-test-hung-{}", std::process::id());
            let control = if cfg!(windows) {
                Endpoint::NamedPipe(name)
            } else {
                Endpoint::UnixSocket(
                    Paths::sandbox_base_directory().join(name).join("control.sock"),
                )
            };
            let _listener = Listener::bind(&control).unwrap();
            Self { control, _listener }
        }
    }

    impl Drop for HungAgent {
        fn drop(&mut self) {
            if let Endpoint::UnixSocket(path) = &self.control {
                let _ = path.parent().map(std::fs::remove_dir_all);
            }
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn waiting_for_a_hung_agent_ends_at_the_limit() {
        let hung = HungAgent::listening();
        let agent = RealAgent {
            control: hung.control.clone(),
            agent_program: PathBuf::from("unused"),
            agent_log: PathBuf::from("unused"),
            default_configuration: PathBuf::from("unused"),
        };
        let limit = Duration::from_millis(200);
        let started = Instant::now();
        assert!(!agent.answers_within(limit), "(hung agent): expected no answer");
        let waited = started.elapsed();
        assert!(
            waited >= limit && waited < STATUS_WAIT / 2,
            "(wait for a hung agent): expected about {limit:?} | received: {waited:?}"
        );
    }

    #[cfg(unix)]
    mod real_agent {
        use super::*;
        use chaveiro_platform::paths::Endpoint;

        #[test]
        fn nothing_listening_is_no_agent() {
            // A short path under /tmp that nothing creates: the temporary directory of macOS
            // is longer than a socket path may be, and that is another error than "not there".
            let control = Endpoint::UnixSocket(PathBuf::from(format!(
                "/tmp/chv-apply-{}-absent.sock",
                std::process::id()
            )));
            assert_eq!(
                state_in(&ask_status(&control)),
                AgentState::NotRunning,
                "(state of {control}): expected no agent on a socket nothing listens on"
            );
        }
    }
}
