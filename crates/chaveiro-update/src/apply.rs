// SPDX-License-Identifier: GPL-3.0-or-later

//! Installing a staged update: checks, the agent stopped, the programs replaced, the agent
//! started again, and every key locked afterwards.
//!
//! The order is the point. Nothing is modified before the staged file passes the manifest's
//! signature, size and SHA-256 again, and before the install proves with its receipt that it
//! is one of ours. An archive is unpacked, and the agent in it asked whether it loads the
//! configuration, while the old agent still runs: one that refuses it ends the update there,
//! and not after the old agent is gone. The agent is stopped and seen gone before a single program is replaced: a
//! running agent is never replaced, and an agent that survives a stop request ends the
//! update. If the replacement fails the old programs are back (see [`crate::replace`]) and
//! the agent that was running is started again. The agent that comes up afterwards starts
//! locked, and the answer says so only after asking it.
//!
//! The agent, the replacement and the question are traits, so that the tests run the whole
//! order with named fakes and temporary directories, never a real agent or install.

use std::fmt;
use std::path::{Path, PathBuf};

use chaveiro_core::config::UpdateInstall;

use crate::manifest::AssetKind;
use crate::receipt::InstallReceipt;
use crate::replace::{Limits, Placement, Replaced, UnpackedArchive, unpack_archive};
use crate::signers::TrustedSigners;
use crate::stage::{StageError, Verified, verify_staged};
use crate::store::UpdateStore;
use crate::version::Version;

/// What the agent is doing, as far as `update apply` needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    /// Nothing listens on its control endpoint.
    NotRunning,
    /// It answered, and holds this much unlocked.
    Running {
        /// SSH keys that can sign.
        unlocked_keys: u32,
        /// Vaults whose items are readable.
        unlocked_vaults: u32,
    },
    /// Something is there and does not answer: a hung agent, or another program.
    Unresponsive,
}

impl AgentState {
    /// Whether it holds anything unlocked, counting a silent one as holding something: what
    /// it holds cannot be known, so it is not taken for locked.
    #[must_use]
    pub fn may_hold_unlocked(self) -> bool {
        match self {
            Self::NotRunning => false,
            Self::Running { unlocked_keys, unlocked_vaults } => {
                unlocked_keys > 0 || unlocked_vaults > 0
            }
            Self::Unresponsive => true,
        }
    }
}

/// What the agent of the new version said of the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigurationCheck {
    /// It loads it. A key file or a database in it may still have a problem, which the agent
    /// starts with.
    Loads,
    /// It refuses it, for this reason: it would not start.
    Refused(String),
    /// It could not be asked, or gave no answer, for this reason.
    NotChecked(String),
}

/// The agent of this user, which the update stops and starts.
pub trait AgentControl {
    /// What it is doing now.
    fn state(&self) -> AgentState;

    /// Asks it to stop, locking what it holds, and ends one that does not answer when it is
    /// the agent's own program; returns when that is done.
    ///
    /// # Errors
    ///
    /// Why it could not be stopped.
    fn stop(&self) -> Result<(), String>;

    /// `[update] install` as the running agent has it in effect, which is what the user
    /// approved: `config.toml` may have been edited since by a program that is not the user.
    /// `None` when no agent answers or it does not say, and the caller then asks.
    fn approved_install(&self) -> Option<UpdateInstall> {
        None
    }

    /// Whether this process may start the agent again, asked before it is stopped: an
    /// update that stops an agent it then cannot start leaves the person without one.
    ///
    /// # Errors
    ///
    /// Why it may not, and what to do instead.
    fn can_start(&self) -> Result<(), String> {
        Ok(())
    }

    /// The configuration file the running agent was given, which the new one is checked and
    /// started with. `None` for the default file, and for an agent that does not answer.
    ///
    /// # Errors
    ///
    /// Why the same file cannot be named to another agent.
    fn configuration(&self) -> Result<Option<PathBuf>, String>;

    /// Asks `agent_program`, the unpacked agent of the new version, whether it loads
    /// `configuration`, or its default file for `None`. The running agent is not touched.
    fn check_configuration(
        &self,
        agent_program: &Path,
        configuration: Option<&Path>,
    ) -> ConfigurationCheck;

    /// Starts the agent of the install on disk now with `configuration`, or with its default
    /// file for `None`, and returns when it answers.
    ///
    /// # Errors
    ///
    /// Why it could not be started.
    fn start(&self, configuration: Option<&Path>) -> Result<(), String>;
}

/// Why a package was not installed, and whether the old install is still there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallFailure {
    /// What failed.
    pub detail: String,
    /// Whether the old install is as it was. False when undoing a half replacement failed too:
    /// then `detail` says where the old files are.
    pub old_install_intact: bool,
}

impl InstallFailure {
    /// A failure after which the old install is as it was.
    #[must_use]
    pub fn intact(detail: impl Into<String>) -> Self {
        Self { detail: detail.into(), old_install_intact: true }
    }

    /// A failure after which the install is neither the old one nor the new one.
    #[must_use]
    pub fn broken(detail: impl Into<String>) -> Self {
        Self { detail: detail.into(), old_install_intact: false }
    }
}

impl From<String> for InstallFailure {
    fn from(detail: String) -> Self {
        Self::intact(detail)
    }
}

/// What an install that worked says besides that.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallDone {
    /// The installer finished and asks for the machine to be restarted, as Windows Installer
    /// does with exit code 3010: the files are in place, and something it replaced is held
    /// until then.
    pub restart_required: bool,
}

/// Puts the staged package in place of the installed programs.
pub trait Installer {
    /// Whether this installer can install a package of `kind`, said before anything is
    /// stopped.
    ///
    /// # Errors
    ///
    /// Why it cannot.
    fn supports(&self, kind: AssetKind) -> Result<(), String>;

    /// Makes `verified` ready to go over the install `executable` belongs to, and replaces
    /// nothing: the agent still runs. It takes the bytes `verified` holds, or the file it
    /// keeps open, and never reopens the path to read it again.
    ///
    /// # Errors
    ///
    /// Why it failed. The old install is as it was.
    fn prepare<'a>(
        &'a self,
        verified: &'a Verified,
        executable: &'a Path,
    ) -> Result<Box<dyn ReadyPackage + 'a>, InstallFailure>;
}

/// A package that is ready to go in place. Dropping it without installing it leaves nothing
/// behind.
pub trait ReadyPackage {
    /// The agent of the new version, when it can run before the install. Nothing of a
    /// Windows Installer package is there until it is installed.
    fn agent_program(&self) -> Option<PathBuf>;

    /// Puts the package in place. On an error the old install is still the one in place,
    /// unless the failure says otherwise.
    ///
    /// # Errors
    ///
    /// Why it failed, and whether the old install is as it was.
    fn install(self: Box<Self>) -> Result<InstallDone, InstallFailure>;
}

/// What the person is told before an update that asked is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The release to install.
    pub version: Version,
    /// The installed one.
    pub installed: Version,
    /// What the agent holds, which stopping it locks.
    pub agent: AgentState,
}

/// Asks the person.
pub trait Confirm {
    /// Whether to go on.
    ///
    /// # Errors
    ///
    /// Why the question could not be asked: no terminal to ask at.
    fn confirm(&self, question: &Question) -> Result<bool, String>;
}

/// Who published a program, as the platform's signature check says it.
pub trait PublisherLookup {
    /// The signer of the program or package at `path`: the Team ID of a Developer ID, or
    /// the subject of an Authenticode certificate. `None` for one that is not signed.
    ///
    /// # Errors
    ///
    /// The signature could not be read.
    fn publisher_of(&self, path: &Path) -> Result<Option<String>, String>;
}

/// Whether an update must come from the publisher of the install it replaces.
///
/// Releases are not signed with a Developer ID or an Authenticode certificate yet (macOS
/// builds are unsigned, and the Windows signing is tracked separately), so the real command
/// runs with [`PublisherPolicy::NotEnforced`] and says so in its answer. The comparison is
/// written and tested; it is switched on by giving the command a [`PublisherLookup`].
#[derive(Clone, Copy)]
pub enum PublisherPolicy<'a> {
    /// The signature of the packages is not checked, because there is none.
    NotEnforced,
    /// The new package must carry the publisher the installed program carries.
    Enforced(&'a dyn PublisherLookup),
}

/// Checks that `offered` is the publisher of `installed`.
///
/// # Errors
///
/// A message naming both: an unsigned install or package cannot show it is the same
/// publisher, so it is refused too.
pub fn same_publisher(installed: Option<&str>, offered: Option<&str>) -> Result<(), String> {
    match (installed, offered) {
        (Some(installed), Some(offered)) if installed == offered => Ok(()),
        (installed, offered) => Err(format!(
            "(publisher): expected the update signed by the publisher of the install, {} | \
             received: {}",
            installed.unwrap_or("which is not signed"),
            offered.map_or_else(|| "a package that is not signed".to_owned(), str::to_owned)
        )),
    }
}

/// Everything `apply` needs to know that is not an agent, an installer or a question.
pub struct ApplyPlan<'a> {
    /// `[update] install`, as the agent has it approved (see [`AgentControl::approved_install`]).
    pub install: UpdateInstall,
    /// `--yes`: do not ask.
    pub yes: bool,
    /// The keys an update may be signed by.
    pub signers: &'a TrustedSigners,
    /// The updater's state directory, which holds the staged download.
    pub store: &'a UpdateStore,
    /// The target triple of this program.
    pub target: &'a str,
    /// What the install's receipt says.
    pub receipt: &'a InstallReceipt,
    /// The version running.
    pub installed: &'a Version,
    /// The `chaveiro` that is running, which says which install this is.
    pub executable: &'a Path,
    /// Whether the publisher is compared.
    pub publisher: PublisherPolicy<'a>,
}

/// What was done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// The version now installed.
    pub version: Version,
    /// The one it replaced.
    pub previous: Version,
    /// The package kind.
    pub kind: AssetKind,
    /// Whether an agent was running and is running again, locked.
    pub agent_restarted: bool,
    /// Whether the publisher of the package was compared with the install's.
    pub publisher_checked: bool,
    /// Whether the installer asks for a restart of the machine to finish.
    pub restart_required: bool,
    /// Whether the new agent said, before the old one was stopped, that it loads the
    /// configuration. False without an agent to stop and for a package whose agent cannot run
    /// before the install.
    pub configuration_checked: bool,
    /// Why that could not be found out, when it was tried.
    pub configuration_check_failure: Option<String>,
}

/// Why the update was not installed, or not finished.
#[derive(Debug, PartialEq, Eq)]
pub enum ApplyError {
    /// The staged download is not there or does not verify.
    Staged(StageError),
    /// The package kind of this install cannot be installed by this program.
    Unsupported(String),
    /// The publisher check refused it.
    Publisher(String),
    /// `[update] install = "when-locked"` and something is unlocked, or cannot be told.
    NotLocked(AgentState),
    /// The question could not be asked.
    NotAsked(String),
    /// The answer was no.
    Declined,
    /// The agent of the new version refuses the configuration; nothing was stopped or
    /// replaced.
    Configuration {
        /// The version that refuses it.
        version: Version,
        /// What it said.
        reason: String,
    },
    /// The agent could not be stopped, or is still there after it was; nothing was replaced.
    Stop(String),
    /// An agent is running, and this process could not start it again as the user; nothing
    /// was stopped or replaced.
    CannotRestart(String),
    /// The replacement failed; the old install is in place unless `old_install_intact` is
    /// false. `restart` is the reason the agent that was running could not be started again,
    /// when that is so.
    Install {
        /// What failed.
        detail: String,
        /// Whether the old install is as it was.
        old_install_intact: bool,
        /// Why the agent could not be started again.
        restart: Option<String>,
    },
    /// The new programs are in place and the agent does not start.
    Start(String),
    /// The new programs are in place and the agent that started holds something unlocked.
    StartedUnlocked(AgentState),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Staged(error) => error.fmt(f),
            Self::Unsupported(detail) => write!(
                f,
                "(update apply): expected a package this program can install | received: \
                 {detail}"
            ),
            Self::Publisher(detail) => detail.fmt(f),
            Self::NotLocked(state) => write!(
                f,
                "(update apply): expected every key locked with [update] install = \
                 \"when-locked\" | received: {}; lock them, or run `chaveiro update apply` \
                 with install = \"ask\"",
                describe(*state)
            ),
            Self::NotAsked(detail) => write!(
                f,
                "(update apply): expected an answer to \"install it?\" | received: {detail}; \
                 add --yes to install without asking"
            ),
            Self::Declined => {
                f.write_str("(update apply): expected a yes | received: no; nothing was changed")
            }
            Self::CannotRestart(detail) => write!(
                f,
                "(update apply): expected to be able to start the agent again after the update | \
                 received: {detail}; nothing was changed"
            ),
            Self::Configuration { version, reason } => write!(
                f,
                "(update apply): expected a configuration that chaveiro {version} loads | \
                 received: {reason}\nNothing was changed, and the agent keeps running."
            ),
            Self::Stop(detail) => write!(
                f,
                "(agent): expected it stopped before the programs are replaced | received: \
                 {detail}; nothing was replaced"
            ),
            Self::Install { detail, old_install_intact: false, .. } => write!(
                f,
                "(update apply): expected the programs replaced | received: {detail}; the \
                 install is incomplete, and the agent was not started again"
            ),
            Self::Install { detail, old_install_intact: true, restart } => {
                write!(
                    f,
                    "(update apply): expected the programs replaced | received: {detail}; the \
                     installed version is unchanged"
                )?;
                if let Some(restart) = restart {
                    write!(
                        f,
                        ", and the agent that was running could not be started again: {restart}"
                    )?;
                }
                Ok(())
            }
            Self::Start(detail) => write!(
                f,
                "(agent): expected it to start after the update | received: {detail}; the new \
                 version is installed, start the agent the way you did before"
            ),
            Self::StartedUnlocked(state) => write!(
                f,
                "(agent): expected it to start with every key locked | received: {}; it was \
                 stopped again",
                describe(*state)
            ),
        }
    }
}

impl std::error::Error for ApplyError {}

fn describe(state: AgentState) -> String {
    match state {
        AgentState::NotRunning => "no agent running".to_owned(),
        AgentState::Running { unlocked_keys, unlocked_vaults } => {
            format!("{unlocked_keys} unlocked key(s) and {unlocked_vaults} unlocked vault(s)")
        }
        AgentState::Unresponsive => "an agent that does not answer".to_owned(),
    }
}

/// Installs the staged update.
///
/// # Errors
///
/// [`ApplyError`], naming the step that stopped it. Before the agent is stopped nothing was
/// changed; see each variant for what is in place after.
pub fn apply(
    plan: &ApplyPlan<'_>,
    agent: &dyn AgentControl,
    installer: &dyn Installer,
    confirm: &dyn Confirm,
) -> Result<Applied, ApplyError> {
    installer.supports(plan.receipt.kind).map_err(ApplyError::Unsupported)?;
    let verified =
        verify_staged(plan.signers, plan.store, plan.target, plan.receipt.kind, plan.installed)
            .map_err(ApplyError::Staged)?;
    let staged = verified.staged().clone();
    let publisher_checked = match plan.publisher {
        PublisherPolicy::NotEnforced => false,
        PublisherPolicy::Enforced(lookup) => {
            let installed = lookup.publisher_of(plan.executable).map_err(ApplyError::Publisher)?;
            let offered = lookup.publisher_of(&staged.path).map_err(ApplyError::Publisher)?;
            same_publisher(installed.as_deref(), offered.as_deref())
                .map_err(ApplyError::Publisher)?;
            true
        }
    };

    let before = agent.state();
    // An agent that is stopped for the update must be one this process can start again, and
    // before the person is asked or anything stopped.
    let mut configuration = None;
    if before != AgentState::NotRunning {
        agent.can_start().map_err(ApplyError::CannotRestart)?;
        // Asked now, because an agent that was stopped cannot say it any more.
        configuration = agent.configuration().map_err(ApplyError::CannotRestart)?;
    }
    match plan.install {
        UpdateInstall::WhenLocked => {
            if before.may_hold_unlocked() {
                return Err(ApplyError::NotLocked(before));
            }
        }
        UpdateInstall::Ask => {
            if !plan.yes {
                let question = Question {
                    version: staged.version.clone(),
                    installed: plan.installed.clone(),
                    agent: before,
                };
                if !confirm.confirm(&question).map_err(ApplyError::NotAsked)? {
                    return Err(ApplyError::Declined);
                }
            }
        }
    }

    let agent_was_up = before != AgentState::NotRunning;
    let package =
        installer.prepare(&verified, plan.executable).map_err(|failure| ApplyError::Install {
            detail: failure.detail,
            old_install_intact: failure.old_install_intact,
            restart: None,
        })?;
    // Asked only when there is an agent to lose. `can_start` passed for it, so this process
    // is not elevated and neither is the program it runs here.
    let checked = package
        .agent_program()
        .filter(|_| agent_was_up)
        .map(|program| agent.check_configuration(&program, configuration.as_deref()));
    let (mut configuration_checked, mut configuration_check_failure) = match checked {
        None => (false, None),
        Some(ConfigurationCheck::Loads) => (true, None),
        Some(ConfigurationCheck::Refused(reason)) => {
            return Err(ApplyError::Configuration { version: staged.version, reason });
        }
        // It may be this update that repairs the agent, so it does not stop it.
        Some(ConfigurationCheck::NotChecked(reason)) => (false, Some(reason)),
    };
    if agent_was_up && plan.install == UpdateInstall::WhenLocked {
        // Unpacking and asking took a while, in which something may have been unlocked.
        let now = agent.state();
        if now.may_hold_unlocked() {
            return Err(ApplyError::NotLocked(now));
        }
    }
    if agent_was_up {
        agent.stop().map_err(ApplyError::Stop)?;
    }
    // Whatever was said above, a program that still answers is not replaced.
    let after_stop = agent.state();
    if after_stop != AgentState::NotRunning {
        return Err(ApplyError::Stop(format!(
            "{} after the request to stop",
            describe(after_stop)
        )));
    }

    let installed_now = package.install();
    // Let go of the download, which on Windows a handle kept open would otherwise hold.
    drop(verified);
    let done = match installed_now {
        Ok(done) => done,
        Err(failure) => {
            // An install that is neither the old one nor the new one is not started.
            let restart = if agent_was_up && failure.old_install_intact {
                agent.start(configuration.as_deref()).err()
            } else {
                None
            };
            return Err(ApplyError::Install {
                detail: failure.detail,
                old_install_intact: failure.old_install_intact,
                restart,
            });
        }
    };
    // The download is spent: it must not be installed twice, and it is not worth keeping.
    let _ = plan.store.reset_staged_directory();

    // A service manager restarts an agent that was killed, and one that came back while the
    // files were replaced runs programs that were swapped out from under it: stop it, and
    // start it again below from the new files like the one that was stopped.
    let came_back = agent.state() != AgentState::NotRunning;
    if came_back {
        if !agent_was_up {
            configuration = agent.configuration().unwrap_or_default();
        }
        agent.stop().map_err(|detail| {
            ApplyError::Start(format!(
                "an agent that came back during the update could not be stopped: {detail}"
            ))
        })?;
    }
    let agent_was_up = agent_was_up || came_back;
    if agent_was_up {
        agent.start(configuration.as_deref()).map_err(|detail| {
            ApplyError::Start(match &configuration_check_failure {
                Some(reason) => {
                    format!("{detail}; the configuration was not checked before: {reason}")
                }
                None => detail,
            })
        })?;
        let started = agent.state();
        if started != (AgentState::Running { unlocked_keys: 0, unlocked_vaults: 0 }) {
            if started != AgentState::NotRunning {
                let _ = agent.stop();
            }
            return Err(if matches!(started, AgentState::Running { .. }) {
                ApplyError::StartedUnlocked(started)
            } else {
                ApplyError::Start(format!("{} after it was started", describe(started)))
            });
        }
    }
    // What starts the agent can have a configuration of its own, such as a variable of the
    // systemd unit: then the one that was checked says nothing of the agent that runs.
    if configuration_checked && agent.configuration() != Ok(configuration) {
        configuration_checked = false;
        configuration_check_failure =
            Some("the agent was started with another file than the one checked".to_owned());
    }
    Ok(Applied {
        version: staged.version,
        previous: plan.installed.clone(),
        kind: plan.receipt.kind,
        agent_restarted: agent_was_up,
        publisher_checked,
        restart_required: done.restart_required,
        configuration_checked,
        configuration_check_failure,
    })
}

/// Installs `tar.gz` and `app.tar.gz` packages by renaming, as [`crate::replace`] does.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArchiveInstaller {
    /// What an archive may unpack to.
    pub limits: Limits,
}

/// The `Chaveiro.app` that holds `executable`, which is `<bundle>/Contents/MacOS/<program>`.
#[must_use]
pub fn bundle_containing(executable: &Path) -> Option<PathBuf> {
    let macos = executable.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    (macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && bundle.file_name()? == "Chaveiro.app")
        .then(|| bundle.to_path_buf())
}

impl Installer for ArchiveInstaller {
    fn supports(&self, kind: AssetKind) -> Result<(), String> {
        match kind {
            AssetKind::TarGz | AssetKind::AppTarGz => Ok(()),
            AssetKind::Zip => {
                Err("a zip install, which this program does not replace in place because Windows \
                 keeps running programs locked; use the MSI, or unpack the new zip yourself"
                    .to_owned())
            }
            AssetKind::Msi => Err("an MSI, which only Windows installs".to_owned()),
        }
    }

    fn prepare<'a>(
        &'a self,
        verified: &'a Verified,
        executable: &'a Path,
    ) -> Result<Box<dyn ReadyPackage + 'a>, InstallFailure> {
        let staged = verified.staged();
        let archive = verified.bytes().ok_or_else(|| {
            format!(
                "({}): expected the bytes of an archive | received: none kept",
                staged.path.display()
            )
        })?;
        let placement = match staged.kind {
            AssetKind::TarGz => Placement::Programs {
                directory: executable
                    .parent()
                    .ok_or_else(|| {
                        format!("({}): expected a program in a directory", executable.display())
                    })?
                    .to_path_buf(),
            },
            AssetKind::AppTarGz => Placement::Bundle {
                bundle: bundle_containing(executable).ok_or_else(|| {
                    format!(
                        "({}): expected a program in Chaveiro.app/Contents/MacOS | received: \
                         somewhere else",
                        executable.display()
                    )
                })?,
            },
            AssetKind::Zip | AssetKind::Msi => return Err("not an archive".to_owned().into()),
        };
        // The archive's one top directory is named like the file: chaveiro-<version>-<target>.
        let root = staged
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".tar.gz"))
            .ok_or_else(|| {
                format!(
                    "({}): expected a .tar.gz file | received: another name",
                    staged.path.display()
                )
            })?;
        unpack_archive(archive, root, &placement, self.limits)
            .map(|unpacked| -> Box<dyn ReadyPackage> { Box::new(unpacked) })
            .map_err(|error| InstallFailure::intact(error.to_string()))
    }
}

impl ReadyPackage for UnpackedArchive {
    fn agent_program(&self) -> Option<PathBuf> {
        self.program("chaveiro-agent")
    }

    fn install(self: Box<Self>) -> Result<InstallDone, InstallFailure> {
        self.swap_in().map(|_: Replaced| InstallDone::default()).map_err(|error| InstallFailure {
            detail: error.to_string(),
            old_install_intact: !error.leaves_old_files_elsewhere(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{
        AssetSpec, FixedAnswer, RecordingInstaller, ScriptedAgent, ScriptedFeed, TempState,
        TestKey, manifest_json,
    };
    use crate::stage::{Staged, stage_asset};

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const ARCHIVE: &[u8] = b"the archive of 0.2.0";
    const LOCKED: AgentState = AgentState::Running { unlocked_keys: 0, unlocked_vaults: 0 };
    const HOLDING: AgentState = AgentState::Running { unlocked_keys: 2, unlocked_vaults: 1 };

    fn receipt(kind: AssetKind) -> InstallReceipt {
        InstallReceipt { kind, version: "0.1.0".parse().unwrap(), target: TARGET.to_owned() }
    }

    /// A state directory with 0.2.0 staged in it.
    fn staged_update(key: &TestKey, name: &str) -> TempState {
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
        let state = TempState::new(name);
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
        state
    }

    struct Run {
        key: TestKey,
        state: TempState,
        install: UpdateInstall,
        yes: bool,
        publisher: Option<FixedPublisher>,
    }

    struct FixedPublisher {
        installed: Option<&'static str>,
        offered: Option<&'static str>,
    }

    impl PublisherLookup for FixedPublisher {
        fn publisher_of(&self, path: &Path) -> Result<Option<String>, String> {
            let staged = path.to_string_lossy().contains("chaveiro-0.2.0");
            Ok(if staged { self.offered } else { self.installed }.map(str::to_owned))
        }
    }

    impl Run {
        fn new(name: &str) -> Self {
            let key = TestKey::from_seed(1);
            let state = staged_update(&key, name);
            Self { key, state, install: UpdateInstall::Ask, yes: true, publisher: None }
        }

        fn go(
            &self,
            agent: &ScriptedAgent,
            installer: &RecordingInstaller,
            confirm: &FixedAnswer,
        ) -> Result<Applied, ApplyError> {
            let signers = self.key.trusted();
            let store = self.state.store();
            let installed: Version = "0.1.0".parse().unwrap();
            let receipt = receipt(AssetKind::TarGz);
            let executable = PathBuf::from("/opt/chaveiro/chaveiro");
            apply(
                &ApplyPlan {
                    install: self.install,
                    yes: self.yes,
                    signers: &signers,
                    store: &store,
                    target: TARGET,
                    receipt: &receipt,
                    installed: &installed,
                    executable: &executable,
                    publisher: self
                        .publisher
                        .as_ref()
                        .map_or(PublisherPolicy::NotEnforced, |lookup| {
                            PublisherPolicy::Enforced(lookup)
                        }),
                },
                agent,
                installer,
                confirm,
            )
        }

        fn staged_files(&self) -> usize {
            std::fs::read_dir(self.state.store().staged_directory()).unwrap().count()
        }
    }

    #[test]
    fn an_update_stops_the_agent_installs_and_starts_it_locked() {
        let run = Run::new("apply-ok");
        let agent = ScriptedAgent::running(HOLDING).starting_as(LOCKED);
        let installer = RecordingInstaller::working();
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert_eq!(applied.version.as_str(), "0.2.0");
        assert_eq!(applied.previous.as_str(), "0.1.0");
        assert!(applied.agent_restarted && !applied.publisher_checked);
        assert_eq!(
            agent.calls(),
            ["state", "can_start", "stop", "state", "state", "start", "state"],
            "(agent calls): expected stop before the install, a look after it, and the start"
        );
        assert_eq!(installer.installed(), ["0.2.0 over /opt/chaveiro/chaveiro"]);
        assert_eq!(run.staged_files(), 0, "(staged download): expected it removed once installed");
    }

    #[test]
    fn the_installer_gets_the_bytes_that_were_hashed_even_if_the_file_is_swapped_after() {
        let run = Run::new("apply-swapped");
        let agent = ScriptedAgent::not_running();
        let installer = RecordingInstaller::working().swapping_the_download_for(b"not the release");
        run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert_eq!(
            installer.archives_given(),
            [Some(ARCHIVE.to_vec())],
            "(archive given to the installer): expected the verified bytes, not the swapped file"
        );
    }

    #[test]
    fn the_programs_are_replaced_only_after_the_agent_is_gone() {
        let run = Run::new("apply-order");
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        let installer = RecordingInstaller::working().watching(&agent);
        run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert_eq!(
            installer.agent_states_seen(),
            [AgentState::NotRunning],
            "(agent during the install): expected no agent running"
        );
    }

    #[test]
    fn an_agent_that_survives_the_stop_ends_the_update_before_any_replacement() {
        let run = Run::new("apply-survivor");
        for agent in [
            ScriptedAgent::running(LOCKED).stop_leaves_it_running(),
            ScriptedAgent::running(LOCKED).stop_fails("refused"),
        ] {
            let installer = RecordingInstaller::working();
            let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
            assert!(
                matches!(&error, ApplyError::Stop(_))
                    && error.to_string().contains("nothing was replaced"),
                "(stop): expected a Stop error | received: {error}"
            );
            assert_eq!(installer.installed(), Vec::<String>::new());
        }
        assert_ne!(run.staged_files(), 0, "(staged download): expected it kept to try again");
    }

    #[test]
    fn an_agent_that_came_back_during_the_install_is_stopped_and_started_from_the_new_files() {
        let run = Run::new("apply-came-back");
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        let installer = RecordingInstaller::working().bringing_the_agent_back(&agent);
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(applied.agent_restarted, "(applied): expected the agent running again");
        assert_eq!(
            agent.calls(),
            ["state", "can_start", "stop", "state", "state", "stop", "start", "state"],
            "(agent calls): expected a second stop after the install, then the start"
        );

        // The same when no agent was running before: one that appeared is not left running
        // the replaced files.
        let run = Run::new("apply-came-back-unasked");
        let agent = ScriptedAgent::not_running().starting_as(LOCKED);
        let installer = RecordingInstaller::working().bringing_the_agent_back(&agent);
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(applied.agent_restarted);
        assert_eq!(agent.calls(), ["state", "state", "state", "stop", "start", "state"]);
    }

    #[test]
    fn an_agent_that_came_back_and_cannot_be_stopped_is_reported() {
        let run = Run::new("apply-came-back-stuck");
        let agent = ScriptedAgent::running(LOCKED);
        let installer = RecordingInstaller::working().bringing_the_agent_back(&agent);
        // The stop before the install works; the one after it refuses.
        agent.fail_stops_after_the_first("it holds a lock");
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert!(
            matches!(&error, ApplyError::Start(detail) if detail.contains("came back during the update") && detail.contains("it holds a lock")),
            "(error): expected the agent that came back named | received: {error}"
        );
    }

    #[test]
    fn an_agent_this_process_could_not_start_again_is_left_running_and_nothing_is_replaced() {
        let run = Run::new("apply-cannot-start");
        let agent = ScriptedAgent::running(LOCKED).cannot_start("this process is elevated");
        let installer = RecordingInstaller::working();
        let asking = FixedAnswer::yes();
        let error = run.go(&agent, &installer, &asking).unwrap_err();
        assert_eq!(error, ApplyError::CannotRestart("this process is elevated".to_owned()));
        assert!(
            error.to_string().contains("nothing was changed")
                && error.to_string().contains("this process is elevated"),
            "(error): {error}"
        );
        assert_eq!(
            agent.calls(),
            ["state", "can_start"],
            "(agent calls): expected no stop after the refusal"
        );
        assert_eq!(asking.asked(), Vec::<Question>::new(), "(question): expected none asked");
        assert_eq!(installer.installed(), Vec::<String>::new());

        // With no agent running there is nothing to start again, so the same process may go on.
        let agent = ScriptedAgent::not_running().cannot_start("this process is elevated");
        run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
    }

    #[test]
    fn without_an_agent_nothing_is_stopped_or_started() {
        let run = Run::new("apply-no-agent");
        let agent = ScriptedAgent::not_running();
        let installer = RecordingInstaller::working();
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(!applied.agent_restarted);
        assert_eq!(agent.calls(), ["state", "state", "state"]);
    }

    #[test]
    fn ask_asks_unless_yes_and_a_no_changes_nothing() {
        let mut run = Run::new("apply-ask");
        run.yes = false;
        let agent = ScriptedAgent::running(HOLDING);
        let installer = RecordingInstaller::working();
        let declined = FixedAnswer::no();
        let error = run.go(&agent, &installer, &declined).unwrap_err();
        assert_eq!(error, ApplyError::Declined);
        assert_eq!(
            declined.asked(),
            [Question {
                version: "0.2.0".parse().unwrap(),
                installed: "0.1.0".parse().unwrap(),
                agent: HOLDING,
            }]
        );
        assert_eq!(agent.calls(), ["state", "can_start"], "(agent calls): expected only looks");
        assert_eq!(installer.installed(), Vec::<String>::new());

        let unanswerable = FixedAnswer::cannot_ask("no terminal");
        let error = run.go(&agent, &installer, &unanswerable).unwrap_err();
        assert_eq!(error, ApplyError::NotAsked("no terminal".to_owned()));
        assert!(error.to_string().contains("add --yes"), "{error}");

        run.yes = true;
        let never_asked = FixedAnswer::no();
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        run.go(&agent, &installer, &never_asked).unwrap();
        assert_eq!(never_asked.asked(), Vec::<Question>::new(), "(--yes): expected no question");
    }

    #[test]
    fn when_locked_installs_without_asking_only_if_everything_is_locked() {
        let mut run = Run::new("apply-when-locked");
        run.install = UpdateInstall::WhenLocked;
        run.yes = false;
        let installer = RecordingInstaller::working();
        for state in [HOLDING, AgentState::Unresponsive] {
            let agent = ScriptedAgent::running(state);
            let error = run.go(&agent, &installer, &FixedAnswer::no()).unwrap_err();
            assert_eq!(error, ApplyError::NotLocked(state));
            assert!(error.to_string().contains("when-locked"), "{error}");
            assert_eq!(agent.calls(), ["state", "can_start"]);
        }
        assert_eq!(installer.installed(), Vec::<String>::new());

        let asking = FixedAnswer::no();
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        run.go(&agent, &installer, &asking).unwrap();
        assert_eq!(asking.asked(), Vec::<Question>::new(), "(when-locked): expected no question");
        // The first install spent the download: a second run needs its own.
        let mut again = Run::new("apply-when-locked-again");
        again.install = UpdateInstall::WhenLocked;
        again.yes = false;
        let agent = ScriptedAgent::not_running();
        again.go(&agent, &RecordingInstaller::working(), &asking).unwrap();
        assert_eq!(asking.asked(), Vec::<Question>::new());
    }

    #[test]
    fn a_configuration_the_new_agent_refuses_ends_the_update_with_the_old_agent_running() {
        let run = Run::new("apply-configuration-refused");
        let agent = ScriptedAgent::running(HOLDING)
            .checking_as(ConfigurationCheck::Refused("unknown field `bogus`".to_owned()));
        let installer = RecordingInstaller::working().unpacking_an_agent();
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(update apply): expected a configuration that chaveiro 0.2.0 loads | received: \
             unknown field `bogus`\nNothing was changed, and the agent keeps running."
        );
        assert_eq!(
            agent.calls(),
            ["state", "can_start", "check /unpacked/chaveiro-agent"],
            "(agent calls): expected no stop"
        );
        assert_eq!(installer.installed(), Vec::<String>::new());
        assert_ne!(run.staged_files(), 0, "(staged download): expected it kept to try again");
    }

    #[test]
    fn a_check_of_the_configuration_that_gives_no_answer_is_reported_and_blocks_nothing() {
        let run = Run::new("apply-configuration-unchecked");
        let unchecked = ConfigurationCheck::NotChecked("no answer".to_owned());
        let installer = RecordingInstaller::working().unpacking_an_agent();
        let agent =
            ScriptedAgent::running(LOCKED).starting_as(LOCKED).checking_as(unchecked.clone());
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(applied.agent_restarted && !applied.configuration_checked);
        assert_eq!(applied.configuration_check_failure.as_deref(), Some("no answer"));

        let run = Run::new("apply-configuration-unchecked-start");
        let agent = ScriptedAgent::running(LOCKED).start_fails("silent").checking_as(unchecked);
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(
            error,
            ApplyError::Start(
                "silent; the configuration was not checked before: no answer".to_owned()
            )
        );
    }

    #[test]
    fn the_configuration_is_checked_before_the_stop_and_only_for_an_agent_that_runs() {
        let run = Run::new("apply-configuration-loads");
        let installer = RecordingInstaller::working().unpacking_an_agent();
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(applied.configuration_checked && applied.configuration_check_failure.is_none());
        assert_eq!(
            agent.calls()[..4],
            ["state", "can_start", "check /unpacked/chaveiro-agent", "stop"]
        );

        let run = Run::new("apply-configuration-no-agent");
        let agent = ScriptedAgent::not_running();
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(!applied.configuration_checked);
        assert_eq!(agent.calls(), ["state", "state", "state"], "(agent calls): expected no check");
    }

    #[test]
    fn when_locked_does_not_stop_an_agent_that_was_unlocked_during_the_check() {
        let mut run = Run::new("apply-unlocked-meanwhile");
        run.install = UpdateInstall::WhenLocked;
        let agent = ScriptedAgent::running(LOCKED).unlocked_during_the_check(HOLDING);
        let installer = RecordingInstaller::working().unpacking_an_agent();
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(error, ApplyError::NotLocked(HOLDING));
        assert!(!agent.calls().contains(&"stop".to_owned()), "received: {:?}", agent.calls());
        assert_eq!(installer.installed(), Vec::<String>::new());
    }

    #[test]
    fn the_agent_is_started_with_the_file_that_was_checked() {
        let run = Run::new("apply-configuration-file");
        let installer = RecordingInstaller::working().unpacking_an_agent();
        let agent =
            ScriptedAgent::running(LOCKED).starting_as(LOCKED).with_file("/home/ana/alt.toml");
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(applied.configuration_checked);
        assert_eq!(
            agent.calls(),
            [
                "state",
                "can_start",
                "check /unpacked/chaveiro-agent --config /home/ana/alt.toml",
                "stop",
                "state",
                "state",
                "start --config /home/ana/alt.toml",
                "state"
            ]
        );

        // The old agent comes back with its file too when the install fails.
        let failing = RecordingInstaller::failing("disk full");
        let run = Run::new("apply-configuration-file-failed");
        run.go(&agent, &failing, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(
            agent.calls().last().map(String::as_str),
            Some("start --config /home/ana/alt.toml")
        );
    }

    #[test]
    fn an_agent_started_with_another_file_than_the_checked_one_is_not_called_checked() {
        let run = Run::new("apply-configuration-other-file");
        let installer = RecordingInstaller::working().unpacking_an_agent();
        let agent = ScriptedAgent::running(LOCKED)
            .starting_as(LOCKED)
            .with_file("/home/ana/alt.toml")
            .starting_with_file("/etc/other.toml");
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(!applied.configuration_checked);
        assert_eq!(
            applied.configuration_check_failure.as_deref(),
            Some("the agent was started with another file than the one checked")
        );
    }

    #[test]
    fn an_agent_whose_file_cannot_be_named_again_is_not_stopped() {
        let run = Run::new("apply-configuration-unnamed");
        let agent = ScriptedAgent::running(LOCKED).with_unnameable_file("a relative path");
        let error =
            run.go(&agent, &RecordingInstaller::working(), &FixedAnswer::yes()).unwrap_err();
        assert_eq!(error, ApplyError::CannotRestart("a relative path".to_owned()));
        assert_eq!(agent.calls(), ["state", "can_start"], "(agent calls): expected no stop");
    }

    #[test]
    fn a_failed_install_restarts_the_agent_that_was_running_and_says_so() {
        let run = Run::new("apply-install-fails");
        let agent = ScriptedAgent::running(HOLDING).starting_as(LOCKED);
        let installer = RecordingInstaller::failing("disk full");
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(
            error,
            ApplyError::Install {
                detail: "disk full".to_owned(),
                old_install_intact: true,
                restart: None
            }
        );
        assert!(error.to_string().contains("the installed version is unchanged"), "{error}");
        assert_eq!(agent.calls(), ["state", "can_start", "stop", "state", "start"]);
        assert_ne!(run.staged_files(), 0, "(staged download): expected it kept after a failure");

        let agent = ScriptedAgent::running(LOCKED).start_fails("no display");
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(
            error,
            ApplyError::Install {
                detail: "disk full".to_owned(),
                old_install_intact: true,
                restart: Some("no display".to_owned())
            }
        );
        assert!(error.to_string().contains("could not be started again: no display"), "{error}");
    }

    #[test]
    fn an_installer_that_asks_for_a_restart_is_reported_with_the_agent_started_anyway() {
        let run = Run::new("apply-restart-required");
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        let installer = RecordingInstaller::working().requiring_a_restart();
        let applied = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap();
        assert!(applied.restart_required, "(applied): expected restart_required");
        assert!(
            applied.agent_restarted,
            "(applied): expected the agent started from the new files"
        );
        let plain = Run::new("apply-no-restart-required");
        let applied = plain.go(
            &ScriptedAgent::not_running(),
            &RecordingInstaller::working(),
            &FixedAnswer::yes(),
        );
        assert!(!applied.unwrap().restart_required, "(applied): expected no restart asked for");
    }

    #[test]
    fn a_broken_install_is_reported_as_such_and_the_agent_is_not_started() {
        let run = Run::new("apply-install-broken");
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        let installer = RecordingInstaller::breaking("old chaveiro is in /opt/chaveiro/.work");
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(
            error,
            ApplyError::Install {
                detail: "old chaveiro is in /opt/chaveiro/.work".to_owned(),
                old_install_intact: false,
                restart: None
            }
        );
        let text = error.to_string();
        assert!(
            text.contains("/opt/chaveiro/.work")
                && !text.contains("installed version is unchanged"),
            "(error): expected where the old files are, and no claim that nothing changed | received: {text}"
        );
        assert_eq!(
            agent.calls(),
            ["state", "can_start", "stop", "state"],
            "(agent calls): expected no start over a broken install"
        );
        assert_ne!(run.staged_files(), 0, "(staged download): expected it kept");
    }

    #[test]
    fn an_agent_that_does_not_start_or_starts_unlocked_is_reported_after_the_install() {
        let run = Run::new("apply-start-fails");
        let agent = ScriptedAgent::running(LOCKED).start_fails("exec failed");
        let error =
            run.go(&agent, &RecordingInstaller::working(), &FixedAnswer::yes()).unwrap_err();
        assert_eq!(error, ApplyError::Start("exec failed".to_owned()));
        assert!(error.to_string().contains("the new version is installed"), "{error}");

        let run = Run::new("apply-start-unlocked");
        let agent = ScriptedAgent::running(LOCKED).starting_as(HOLDING);
        let error =
            run.go(&agent, &RecordingInstaller::working(), &FixedAnswer::yes()).unwrap_err();
        assert_eq!(error, ApplyError::StartedUnlocked(HOLDING));
        assert_eq!(
            agent.calls().last().map(String::as_str),
            Some("stop"),
            "(agent): expected it stopped again"
        );
    }

    #[test]
    fn a_package_the_installer_cannot_install_stops_before_the_agent_is_touched() {
        let run = Run::new("apply-unsupported");
        let agent = ScriptedAgent::running(LOCKED);
        let installer = RecordingInstaller::working().refusing_every_kind("not on this system");
        let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
        assert_eq!(error, ApplyError::Unsupported("not on this system".to_owned()));
        assert_eq!(agent.calls(), Vec::<String>::new());
    }

    #[test]
    fn a_staged_file_that_no_longer_verifies_stops_before_the_agent_is_touched() {
        let run = Run::new("apply-tampered");
        let staged =
            run.state.store().staged_directory().join(format!("chaveiro-0.2.0-{TARGET}.tar.gz"));
        std::fs::write(&staged, b"swapped for another archive").unwrap();
        let agent = ScriptedAgent::running(LOCKED);
        let error =
            run.go(&agent, &RecordingInstaller::working(), &FixedAnswer::yes()).unwrap_err();
        assert!(
            matches!(&error, ApplyError::Staged(StageError::Mismatch { .. })),
            "(tampered download): expected a mismatch | received: {error}"
        );
        assert_eq!(agent.calls(), Vec::<String>::new());

        let mut nothing = Run::new("apply-nothing");
        nothing.state = TempState::new("apply-nothing-empty");
        let error =
            nothing.go(&agent, &RecordingInstaller::working(), &FixedAnswer::yes()).unwrap_err();
        assert!(matches!(&error, ApplyError::Staged(StageError::NothingStaged { .. })), "{error}");
    }

    #[test]
    fn an_enforced_publisher_check_refuses_another_or_no_publisher() {
        let mut run = Run::new("apply-publisher");
        let installer = RecordingInstaller::working();
        for (installed, offered) in [
            (Some("TEAM1"), Some("TEAM2")),
            (Some("TEAM1"), None),
            (None, Some("TEAM1")),
            (None, None),
        ] {
            run.publisher = Some(FixedPublisher { installed, offered });
            let agent = ScriptedAgent::running(LOCKED);
            let error = run.go(&agent, &installer, &FixedAnswer::yes()).unwrap_err();
            assert!(
                matches!(&error, ApplyError::Publisher(_))
                    && error.to_string().starts_with("(publisher): expected"),
                "({installed:?} then {offered:?}): expected a refusal | received: {error}"
            );
            assert_eq!(agent.calls(), Vec::<String>::new());
        }
        run.publisher = Some(FixedPublisher { installed: Some("TEAM1"), offered: Some("TEAM1") });
        let agent = ScriptedAgent::running(LOCKED).starting_as(LOCKED);
        assert!(run.go(&agent, &installer, &FixedAnswer::yes()).unwrap().publisher_checked);
    }

    #[test]
    fn the_bundle_is_found_from_the_program_inside_it() {
        assert_eq!(
            bundle_containing(Path::new("/Applications/Chaveiro.app/Contents/MacOS/chaveiro")),
            Some(PathBuf::from("/Applications/Chaveiro.app"))
        );
        for other in
            ["/opt/chaveiro/chaveiro", "/opt/Other.app/Contents/MacOS/chaveiro", "chaveiro"]
        {
            assert_eq!(bundle_containing(Path::new(other)), None, "({other})");
        }
    }

    #[test]
    fn the_archive_installer_installs_archives_and_says_why_it_cannot_install_the_rest() {
        let installer = ArchiveInstaller::default();
        assert_eq!(installer.supports(AssetKind::TarGz), Ok(()));
        assert_eq!(installer.supports(AssetKind::AppTarGz), Ok(()));
        assert!(installer.supports(AssetKind::Zip).unwrap_err().contains("use the MSI"));
        assert!(installer.supports(AssetKind::Msi).unwrap_err().contains("only Windows"));
    }

    #[test]
    fn the_archive_installer_replaces_the_programs_beside_the_running_one() {
        let state = TempState::new("archive-installer");
        let bin = state.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("chaveiro"), "old cli").unwrap();
        // A real archive made with the `tar` crate: the root is named like the file.
        let root = format!("chaveiro-0.2.0-{TARGET}");
        let path = state.path().join(format!("{root}.tar.gz"));
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (name, data) in [("chaveiro", &b"new cli"[..]), ("chaveiro-agent", b"new agent")] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, format!("{root}/{name}"), data).unwrap();
        }
        let bytes = builder.into_inner().unwrap().finish().unwrap();
        let staged = Staged {
            version: "0.2.0".parse().unwrap(),
            kind: AssetKind::TarGz,
            path,
            size: bytes.len() as u64,
            sha256: String::new(),
        };
        // The path is only a name here: nothing is on disk, and the bytes are the archive.
        let verified = Verified::from_bytes(staged.clone(), bytes.clone());
        let installer = ArchiveInstaller::default();
        let executable = bin.join("chaveiro");
        let package = installer.prepare(&verified, &executable).unwrap();
        let agent = package.agent_program().unwrap();
        assert_eq!(std::fs::read_to_string(&agent).unwrap(), "new agent");
        assert_eq!(
            std::fs::read_to_string(bin.join("chaveiro")).unwrap(),
            "old cli",
            "(install, once the package is ready): expected it untouched"
        );
        let done = package.install().unwrap();
        assert!(!agent.exists(), "(unpacked agent): expected it gone after the install");
        assert!(!done.restart_required, "(archive install): expected no restart asked for");
        assert_eq!(std::fs::read_to_string(bin.join("chaveiro")).unwrap(), "new cli");
        assert_eq!(std::fs::read_to_string(bin.join("chaveiro-agent")).unwrap(), "new agent");

        let outside = Verified::from_bytes(Staged { kind: AssetKind::AppTarGz, ..staged }, bytes);
        let error = installer
            .prepare(&outside, &bin.join("chaveiro"))
            .err()
            .expect("(bundle archive over plain programs): expected a refusal");
        assert!(error.detail.contains("Chaveiro.app/Contents/MacOS"), "{error:?}");
    }

    #[test]
    fn same_publisher_names_both_sides_when_it_refuses() {
        assert_eq!(same_publisher(Some("A"), Some("A")), Ok(()));
        assert_eq!(
            same_publisher(Some("A"), Some("B")).unwrap_err(),
            "(publisher): expected the update signed by the publisher of the install, A | received: B"
        );
        assert!(same_publisher(None, None).unwrap_err().contains("which is not signed"));
    }
}
