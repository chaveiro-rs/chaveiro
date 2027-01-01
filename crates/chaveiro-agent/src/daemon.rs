// SPDX-License-Identifier: GPL-3.0-or-later

//! Putting the daemon together: configuration, keys, listeners, timers and session events.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::burst::{BurstGrants, Lineage};
use chaveiro_core::config::{
    Config, ConfigErrors, UpdateConfig, VaultConfig, VaultSource, WindowConfig, database_key,
    expand_home,
};
use chaveiro_core::engine::Protection;
use chaveiro_core::explanation::Explanation;
use chaveiro_core::policy::{Gate, Origin, RelockEvent};
use chaveiro_core::source_words::Fit;
use chaveiro_i18n::{Language, LanguageCell};
use chaveiro_platform::credentials;
use chaveiro_platform::display::DisplayEnvironment;
use chaveiro_platform::enclave_key::{EnclaveFailure, EnclaveKeys};
use chaveiro_platform::ipc::{Listener, PipeHolder, pipe_holder};
use chaveiro_platform::own_executable::ExecutableWatch;
use chaveiro_platform::paths::{Endpoint, Paths};
use chaveiro_platform::system_log::SystemLog;
use chaveiro_platform::termination::Termination;
use chaveiro_platform::tpm::{TpmFailure, TpmKeyStore};
use chaveiro_proto::{Event, ProblemKind};
use chaveiro_session::{SessionEvent, SessionMonitor, SuspendWait, SuspendWaitReader};
use chaveiro_ssh::agent::{
    Agent, AgentSettings, Approver, Clock, KeyEntry, KeyStatus, LOCKED_BY_STOP, SignTiming,
    SystemClock, lock_event,
};
use chaveiro_ssh::hosts::KnownHostsFiles;
use chaveiro_ssh::key::KeyBacking;
use chaveiro_ssh::origin::Transport;
use chaveiro_ssh::security_key::{Authenticator, platform_authenticator};
use chaveiro_update::store::UpdateStore;

use crate::audit_log::{AuditLimits, AuditLog};
use crate::baseline::{
    ApprovedPrompter, ComparedKeys, ConfigBaseline, KeyFileWatch, MacKey, Offer,
    SystemBaselineFile, VAULT_LABEL, WarningWitness, account_identity,
};
use crate::control::{Caller, serve_control};
use crate::diagnostics;
use crate::events::{EventHub, STOPPING_FLUSH};
use crate::helpers::{HelperFiles, HelperGuard, SystemHelperFiles};
use crate::keys::{
    KeyProblem, LoadedKeys, forwarded_host_candidates, in_configured_order, known_hosts_paths,
    load_keys_with_devices,
};
use crate::openssh_pipe::OpensshPipe;
use crate::prompter::{DisplayFinder, ProcessApprover};
use crate::server::serve;
use crate::update_check::{self, ScheduleSource, UpdateCheckPlan};
use crate::vault::client::{ClientAccount, CredentialTokenStore};
use crate::vault::items::browser::BrowserPairings;
use crate::vault::keepass::{Backups, KeePassAccount, KeePassLocation};
use crate::vault::quick_unlock::QuickUnlockSettings;
use crate::vault::sso_callback::SsoBrowser;
use crate::vault::{
    QuickUnlockSystem, VaultAccount, VaultChange, VaultKeyQuickUnlock, VaultScope, VaultService,
    claimed_fingerprints, commands, load_scoped_vault_keys,
};
use crate::window::{ProgramWindowLauncher, WindowLauncher, WindowSlot};
use crate::wsl_listeners::WslListeners;
use chaveiro_proto::{ControlError, ErrorCode};
use std::collections::{BTreeMap, BTreeSet};

/// The reason of the record of the first unlock of a vault whose source the baseline of the
/// configuration does not name.
pub(crate) const UNAPPROVED_SOURCE_REASON: &str = "unapproved-source";

/// What the daemon needs to know to start.
#[derive(Debug, Clone)]
pub struct Options {
    /// Where everything lives.
    pub paths: Paths,
    /// The configuration file. A missing file is an empty configuration.
    pub config_file: PathBuf,
    /// The user's home directory, for `~` in the configuration and for `~/.ssh`.
    pub home: PathBuf,
}

/// Why the daemon did not start.
#[derive(Debug)]
pub enum StartError {
    /// The file `--config` names does not exist.
    ConfigMissing {
        /// The file.
        path: PathBuf,
    },
    /// The configuration file exists and cannot be read.
    ConfigUnreadable {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        error: io::Error,
    },
    /// The configuration file has problems. Nothing is served from a configuration that is
    /// only partly understood.
    ConfigInvalid {
        /// The file.
        path: PathBuf,
        /// Every problem found.
        errors: ConfigErrors,
    },
    /// Another daemon of this user is already listening.
    AlreadyRunning(Endpoint),
    /// Another program holds the name of one of the agent's pipes (Windows).
    NameTaken {
        /// The endpoint.
        endpoint: Endpoint,
        /// Who holds it, where that can be told.
        holder: Option<PipeHolder>,
    },
    /// An endpoint could not be opened.
    Listen {
        /// The endpoint.
        endpoint: Endpoint,
        /// The underlying error.
        error: io::Error,
    },
    /// The audit log could not be opened. The daemon does not sign what it cannot record.
    AuditLog {
        /// The log file.
        path: PathBuf,
        /// The underlying error.
        error: io::Error,
    },
    /// A thread could not be started.
    Thread(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigMissing { path } => {
                write!(
                    f,
                    "(--config {}): expected a file that exists | received: no such file",
                    path.display()
                )
            }
            Self::ConfigUnreadable { path, error } => {
                write!(
                    f,
                    "(configuration {}): expected a readable file | received: {error}",
                    path.display()
                )
            }
            Self::ConfigInvalid { path, errors } => {
                write!(f, "the configuration {} has problems:\n{errors}", path.display())
            }
            Self::AlreadyRunning(endpoint) => {
                write!(
                    f,
                    "(agent endpoint {endpoint}): expected it to be free | received: a chaveiro agent is already running"
                )
            }
            Self::NameTaken { endpoint, holder } => {
                write!(
                    f,
                    "(agent endpoint {endpoint}): expected it to be free | received: held by "
                )?;
                match holder {
                    Some(holder) => write!(f, "{holder}"),
                    None => f.write_str("another program"),
                }
            }
            Self::Listen { endpoint, error } => {
                write!(f, "(endpoint {endpoint}): expected to listen | received: {error}")
            }
            Self::AuditLog { path, error } => {
                write!(
                    f,
                    "(audit log {}): expected a writable file | received: {error}",
                    path.display()
                )
            }
            Self::Thread(error) => write!(f, "(thread): expected it to start | received: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Why a running daemon ended.
#[derive(Debug)]
pub enum StopReason {
    /// A client asked for it over the control channel.
    Requested,
    /// The system asked the process to end: a signal, Ctrl+C, a closing console.
    Terminated(Termination),
    /// A listener can no longer accept connections.
    ListenerFailed {
        /// Which listener.
        listener: &'static str,
        /// The underlying error.
        error: io::Error,
    },
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Requested => f.write_str("stop requested over the control channel"),
            Self::Terminated(termination) => write!(f, "{termination}"),
            Self::ListenerFailed { listener, error } => {
                write!(
                    f,
                    "({listener}): expected to keep accepting connections | received: {error}"
                )
            }
        }
    }
}

/// What one remembered approval covers: one field of one item of one vault, until that
/// vault closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevealedField {
    /// The vault's name.
    pub(crate) vault: String,
    /// [`crate::vault::VaultService::times_closed`] when the approval was asked for.
    pub(crate) times_closed: u64,
    /// The item's id.
    pub(crate) item_id: String,
    /// The field's name, as the audit log gives it.
    pub(crate) field: String,
}

/// A vault the daemon opened at start.
pub(crate) struct OpenVault {
    /// Its name: `default` for a `[vault]` table, `<name>` for `[vaults.<name>]`.
    pub(crate) name: String,
    /// True when it came from a `[vaults.<name>]` table: its audit records name it. Those
    /// of a `[vault]` table read as they did before a file could name several vaults.
    pub(crate) named_table: bool,
    /// What names it: the server's URL or the path of the database file, as the
    /// configuration wrote it then.
    pub(crate) source: String,
    /// Where it reads from, as the configuration said at start: what the baseline of the
    /// configuration has to name before its dialogs stop warning about it.
    pub(crate) configured_source: VaultSource,
    /// The key file its KeePass database opens with: the configured one, until a change of
    /// the master key picks another or none.
    pub(crate) key_file_in_use: Mutex<Option<PathBuf>>,
    /// What kind of source it comes from.
    pub(crate) kind: chaveiro_proto::VaultKind,
    pub(crate) service: Arc<VaultService>,
    /// Where the credential of quick unlock lives.
    pub(crate) quick_unlock: Arc<dyn QuickUnlockSystem>,
    /// Which store keeps the vault's tokens and keys, in the words `chaveiro status` shows
    /// (`credentials::SelectedStore::description`). `None` when the vault's account came
    /// from a replacement and uses no store.
    pub(crate) credential_store: Option<String>,
    /// Whether that store is the files under the state directory, which keep the entries
    /// unencrypted: a note of `chaveiro status`.
    pub(crate) credential_store_in_files: bool,
}

/// [`OpenVault::command`] of one vault, for what words a refusal without the vault at hand.
pub(crate) type VaultCommand<'a> = &'a dyn Fn(&str) -> String;

/// [`OpenVault::command`] for the vault of the table `[vaults.<name>]`, or for `[vault]`.
pub(crate) fn vault_command(name: Option<&str>, command: &str) -> String {
    match name {
        Some(name) => format!("`chaveiro vault {command} --vault {name}`"),
        None => format!("`chaveiro vault {command}`"),
    }
}

impl OpenVault {
    /// The name its audit records carry: see [`OpenVault::named_table`].
    pub(crate) fn audit_name(&self) -> Option<String> {
        self.named_table.then(|| self.name.clone())
    }

    /// `chaveiro vault <command>` for this vault, for the end of a message: it names the vault
    /// when the configuration does, because without a name it is for the default one.
    pub(crate) fn command(&self, command: &str) -> String {
        vault_command(self.named_table.then_some(self.name.as_str()), command)
    }

    /// The subject of a dialog that takes the password of `account` in this vault, in the
    /// words of its source warnings: the headline, the subject line and a terminal show
    /// the server as it is reached, never a look-alike as the file writes it.
    pub(crate) fn dialog_subject(&self, account: &str) -> chaveiro_prompt_proto::Subject {
        chaveiro_prompt_proto::Subject::Vault {
            account: chaveiro_core::source_words::email_words(account, Fit::Cut),
            server: self.source_label_words(Fit::Cut),
        }
    }

    /// Its server or database in the words the source warnings show them (see
    /// [`chaveiro_core::source_words`]): cut for a dialog, whole for the audit log.
    pub(crate) fn source_label_words(&self, fit: Fit) -> String {
        match self.kind {
            chaveiro_proto::VaultKind::Bitwarden => {
                chaveiro_core::source_words::server_words(&self.source, fit)
            }
            // A database path, or a kind this build does not know.
            _ => chaveiro_core::source_words::database_words(&self.source, fit),
        }
    }

    /// Whether it holds the served key with `fingerprint`: a vault key is at hand exactly
    /// while its vault is unlocked, so its policy's events and its lock are the vault's.
    pub(crate) fn holds_key(&self, fingerprint: &str) -> bool {
        self.service.holds_public_key(fingerprint)
    }
}

/// The vaults the daemon took from the configuration.
#[derive(Default)]
pub(crate) struct VaultSet {
    /// Those that could be opened, in the order of the file.
    vaults: Vec<OpenVault>,
    /// Why configured vaults are not there.
    failures: Vec<VaultFailure>,
    /// The names of all of them, opened or not, in the order of the file: which one is the
    /// default does not change when one fails to open.
    names: Vec<String>,
    /// The setting that named each one's source, by the vault's name, under the table the
    /// file wrote: `vault.server`, `vaults.work.path`.
    source_settings: BTreeMap<String, String>,
}

impl VaultSet {
    /// The set of the vaults `configured` names, of which `vaults` opened.
    fn new(
        configured: &[VaultConfig],
        vaults: Vec<OpenVault>,
        failures: Vec<VaultFailure>,
    ) -> Self {
        Self {
            vaults,
            failures,
            names: configured.iter().map(|vault| vault.name.clone()).collect(),
            source_settings: configured
                .iter()
                .map(|vault| (vault.name.clone(), source_setting(vault)))
                .collect(),
        }
    }
}

/// The served keys as one request reads them. Building the list takes every vault's lock,
/// so a request builds it once and hands it to each part of its answer.
pub(crate) struct ServedKeys<'vaults> {
    pub(crate) all: Vec<KeyStatus>,
    /// For each of `all`, the vault that serves it; `None` for a key that is no vault's.
    serving: Vec<Option<&'vaults OpenVault>>,
}

impl ServedKeys<'_> {
    /// The keys `vault` serves: its lock, its events and its count of keys are theirs.
    pub(crate) fn of_vault<'keys>(
        &'keys self,
        vault: &'keys OpenVault,
    ) -> impl Iterator<Item = &'keys KeyStatus> {
        self.all
            .iter()
            .zip(&self.serving)
            .filter(move |(_, serving)| serving.is_some_and(|serving| std::ptr::eq(serving, vault)))
            .map(|(key, _)| key)
    }
}

/// What a running daemon is made of. The control channel works on this.
pub(crate) struct DaemonState {
    pub(crate) options: Options,
    pub(crate) agent: Arc<Agent>,
    pub(crate) audit: Arc<AuditLog>,
    hosts: Arc<KnownHostsFiles>,
    /// The prompter program in use. It is fixed at start.
    pub(crate) prompter: PathBuf,
    /// The vaults the configuration named, fixed once set: at start when the file names
    /// one, else when [`DaemonState::add_first_vault`] sets up the first.
    vault_set: OnceLock<VaultSet>,
    /// The account a test gave for the first vault set up while the daemon runs.
    spare_vault_account: Mutex<Option<Box<dyn VaultAccount>>>,
    /// The quick unlock system a test gave, for that vault.
    quick_unlock_replacement: Option<Arc<dyn QuickUnlockSystem>>,
    /// The clock a vault's idle lock runs on.
    idle_clock: Arc<dyn Clock>,
    /// The configuration in effect. Held while the key list is rebuilt, so a reload and a
    /// change of the vault cannot interleave.
    config: Mutex<Config>,
    /// The text the configuration in effect was read from; `None` when there was no file.
    /// A policy edit is written only into this text: a file that differs from it holds an
    /// edit the agent has not loaded, and is not overwritten.
    config_text: Mutex<Option<String>>,
    /// The fields a program may read again without a click, from the approvals that said
    /// so. See [`RevealedField`].
    reveal_grants: Mutex<BurstGrants<RevealedField>>,
    /// Held for the whole of a policy edit, its dialog included: one edit at a time.
    pub(crate) policy_edit: Mutex<()>,
    /// The TPM a test gave instead of the machine's Platform Crypto Provider.
    tpm_replacement: Option<Arc<dyn TpmKeyStore>>,
    /// The authenticator a test gave instead of the machine's security key devices.
    authenticator_replacement: Option<Arc<dyn Authenticator>>,
    /// The Secure Enclave a test gave instead of the Mac's.
    enclave_replacement: Option<Arc<dyn EnclaveKeys>>,
    /// Held for the whole of a vault login, its dialogs included: the check that no other
    /// vault holds the account and the login that takes it are one step, so two logins to
    /// one account in two vaults cannot both pass the check.
    pub(crate) vault_login: Mutex<()>,
    /// The browser and the loopback ports of single sign-on.
    pub(crate) sso_browser: SsoBrowser,
    /// Held across [`DaemonState::follow_source_approvals`]: two threads that each work
    /// out a vault's warning and then set it would otherwise leave the older answer set.
    source_approvals: Mutex<()>,
    /// Something on the device showed an earlier run before this start opened anything
    /// (see [`device_used_before`]).
    used_before_start: bool,
    /// The state itself, for work it hands to a thread of its own.
    myself: OnceLock<std::sync::Weak<DaemonState>>,
    problems: Mutex<Vec<KeyProblem>>,
    pub(crate) started: SystemTime,
    started_at: Instant,
    stop: Mutex<mpsc::Sender<StopReason>>,
    /// The subscriptions of `watch`, told about every change a client shows.
    pub(crate) events: Arc<EventHub>,
    /// The daemon's own window, when it started one.
    pub(crate) window: WindowSlot,
    /// What the daemon recorded about the programs it starts, which it started with: the
    /// dialog and the window, unless a test replaced them.
    pub(crate) helper_guards: Vec<Arc<HelperGuard>>,
    /// The daemon's own program as it was at the start, to tell that an update replaced it.
    pub(crate) executable: ExecutableWatch,
    /// The WSL listeners that connected, and the version held against theirs.
    pub(crate) wsl_listeners: Arc<WslListeners>,
    /// The second name of the agent pipe, served when the configuration asks.
    pub(crate) openssh: OpensshPipe,
    /// The language the dialog and the window are told to speak: `[agent] language`, or the
    /// system's. Followed from the configuration in effect, so a reload changes it for the
    /// next dialog.
    language: Arc<LanguageCell>,
    /// Whether screenshots may capture the dialog and the window: `[agent]
    /// allow_screen_capture` of the configuration in effect, read when each one starts.
    screen_capture: Arc<AtomicBool>,
    /// What the user last approved, which a start holds the file to. See [`crate::baseline`].
    pub(crate) baseline: Arc<ConfigBaseline>,
    /// Where the unlocks hand the keys that authenticate the baseline. Another thread takes
    /// them from there: see [`DaemonState::offer_baseline_key`].
    baseline_keys: Mutex<mpsc::Sender<MacKey>>,
    /// A key verified the baseline, and the file is not compared with it yet: see
    /// [`DaemonState::offer_baseline_key`].
    baseline_file_unchecked: AtomicBool,
    /// Held from the moment the vault's key for the baseline is derived until the baseline
    /// took it: a key derived before a master key change and offered after it would seal the
    /// baseline with a key that opens nothing. Taken after the configuration lock and before
    /// [`DaemonState::source_approvals`].
    baseline_offers: Mutex<()>,
    /// Whether a suspend waits for the session event's lock, read from the session monitor
    /// the [`Daemon`] owns. Unset when the monitor did not start.
    pub(crate) suspend_wait: OnceLock<SuspendWaitReader>,
    /// The items a `vault-move` is moving or merging into, as (vault, item id): a second
    /// move of or into one is refused while the first runs.
    pub(crate) moves_in_progress: Mutex<Vec<(String, String)>>,
    /// The browser profiles paired with each vault, and what each may fill unasked.
    pub(crate) browser_pairings: BrowserPairings,
}

#[cfg(test)]
thread_local! {
    /// What a test runs on its thread between deriving a key for the baseline and offering
    /// it, once.
    static BEFORE_BASELINE_OFFER: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// What a key list is built to do with the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Serving<'a> {
    /// The configuration is what the user approved, or what a reload just loaded: it
    /// becomes the baseline, the prompter it names included. A key that is not one of those
    /// compared, such as one whose file came back since, is held to the baseline before.
    Approved(&'a ComparedKeys),
    /// The configuration is what a settings change, a vault setup or the edit of one key's
    /// entry just wrote. As [`Serving::Approved`], but the prompter stays the one approved,
    /// for nothing was asked about it.
    Compared(&'a ComparedKeys),
    /// The configuration may not be: each key and setting is served as strictly as the
    /// baseline holds it, and the baseline stays as it is.
    HeldToBaseline,
}

impl DaemonState {
    /// The vaults that are open.
    pub(crate) fn vaults(&self) -> &[OpenVault] {
        self.vault_set.get().map_or(&[], |set| set.vaults.as_slice())
    }

    fn vault_failures(&self) -> &[VaultFailure] {
        self.vault_set.get().map_or(&[], |set| set.failures.as_slice())
    }

    fn vault_names(&self) -> &[String] {
        self.vault_set.get().map_or(&[], |set| set.names.as_slice())
    }

    /// Whether the daemon took any vault from a configuration, opened or not.
    pub(crate) fn has_vaults(&self) -> bool {
        self.vault_set.get().is_some()
    }

    /// Takes the vault `configured`, the first of a file that named none until now: opens
    /// it and follows it as a vault the daemon found at start. The caller then loads the
    /// configuration that names it. Holds `policy_edit`, so this happens once.
    ///
    /// The vault's own failure to open is returned as words, and kept as one of the
    /// daemon's problems.
    pub(crate) fn add_first_vault(&self, configured: &VaultConfig) -> Result<(), String> {
        let Some(myself) = self.myself.get().and_then(std::sync::Weak::upgrade) else {
            return Err("(vault): expected a running agent | received: one that stops".to_owned());
        };
        let replacement =
            self.spare_vault_account.lock().unwrap_or_else(PoisonError::into_inner).take();
        let opened = open_vault(
            configured,
            &self.options,
            replacement.map(Ok),
            self.quick_unlock_replacement.clone(),
        );
        let (vaults, failures, changes, problem) = match opened {
            VaultAtStart::Opened { vault, changes } => {
                (vec![vault], Vec::new(), Some(changes), None)
            }
            VaultAtStart::Failed(failure) => {
                let problem = failure.problem.message.clone();
                (Vec::new(), vec![failure], None, Some(problem))
            }
        };
        let set = VaultSet::new(std::slice::from_ref(configured), vaults, failures);
        if self.vault_set.set(set).is_err() {
            return Err("(vault): expected no vault yet | received: one".to_owned());
        }
        if let Some(changes) = changes {
            record_network_refusals(&myself, 0);
            follow_vault(&myself, 0, changes, Arc::clone(&self.idle_clock))
                .map_err(|error| error.to_string())?;
        }
        problem.map_or(Ok(()), Err)
    }

    /// Keys of the configuration that are not served, and why.
    pub(crate) fn problems(&self) -> Vec<KeyProblem> {
        self.problems.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// What `read` makes of the table of the vault called `vault` in the configuration in
    /// effect. `None` when a reload dropped the table: the vault stays open until a
    /// restart, with the defaults.
    fn vault_setting<T>(&self, vault: &str, read: impl FnOnce(Option<&VaultConfig>) -> T) -> T {
        read(self.config.lock().unwrap_or_else(PoisonError::into_inner).vault(vault))
    }

    /// The account the configuration in effect names for the vault called `vault`.
    pub(crate) fn vault_email(&self, vault: &str) -> Option<String> {
        self.vault_setting(vault, |configured| {
            configured.and_then(|configured| configured.source.email().map(str::to_owned))
        })
    }

    /// Whether an earlier approval lets `lineage` read `field` again without a click.
    pub(crate) fn may_read_again(&self, field: &RevealedField, lineage: &Lineage) -> bool {
        self.reveal_grants.lock().unwrap_or_else(PoisonError::into_inner).covers(
            field,
            &Origin::Local,
            lineage,
            Instant::now(),
        )
    }

    /// Lets the family of `lineage` read `field` again for `[agent] burst`.
    pub(crate) fn remember_reveal(&self, field: RevealedField, lineage: Lineage) {
        let mut grants = self.reveal_grants.lock().unwrap_or_else(PoisonError::into_inner);
        // Read with the grants locked, so that a reload cuts this one or it lasts as the
        // reload says.
        let burst = self.agent.settings().burst;
        grants.grant(field, Origin::Local, lineage, Instant::now(), burst);
    }

    /// Puts the `[agent]` settings of a signature in effect. A shorter `burst` ends the
    /// grants in force sooner: those of the keys, and those to read a field again.
    fn follow_agent_settings(&self, settings: AgentSettings) {
        self.agent.set_settings(settings);
        self.reveal_grants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .end_within(settings.burst, Instant::now());
    }

    /// What a secret field read over the control channel requires from the vault called
    /// `vault`, by the configuration in effect.
    pub(crate) fn vault_cli_gate(&self, vault: &str) -> Gate {
        self.vault_setting(vault, |configured| {
            configured.map_or(Gate::Confirm, |configured| configured.cli_gate)
        })
    }

    /// How long a client keeps a secret copied from the vault called `vault` on the
    /// clipboard, by the configuration in effect.
    pub(crate) fn vault_clipboard_clear(&self, vault: &str) -> Duration {
        self.vault_setting(vault, |configured| {
            configured.map_or(VaultConfig::DEFAULT_CLIPBOARD_CLEAR, |configured| {
                configured.clipboard_clear
            })
        })
    }

    /// Quick unlock of the vault called `vault` as the configuration in effect sets it.
    pub(crate) fn quick_unlock_settings(&self, vault: &str) -> QuickUnlockSettings {
        QuickUnlockSettings::of(&self.config.lock().unwrap_or_else(PoisonError::into_inner), vault)
    }

    /// The name a dialog about `vault` shows: its own when the daemon has opened several, so
    /// the user can tell which one is meant; none beside a single vault, whose dialog reads
    /// as it did before there could be several.
    pub(crate) fn vault_name_for_dialog(&self, vault: &OpenVault) -> Option<String> {
        (self.vaults().len() > 1).then(|| vault.name.clone())
    }

    /// The vault a request is for: the one called `name`, or without a name the default
    /// one, called `default` or the only one. A vault the file named that did not open is
    /// refused by its name, never stood in for by another.
    pub(crate) fn vault_for(&self, name: Option<&str>) -> Result<&OpenVault, ControlError> {
        let wanted = name.or_else(|| self.default_vault_name());
        if let Some(wanted) = wanted {
            if let Some(open) = self.open_vault_named(wanted) {
                return Ok(open);
            }
            if let Some(failure) =
                self.vault_failures().iter().find(|failure| failure.name == wanted)
            {
                return Err(ControlError::new(
                    ErrorCode::NoVault,
                    format!(
                        "(vault {wanted:?}): expected a vault the agent opened at start | \
                         received: it did not open: {}; fix it and restart the agent \
                         (`chaveiro stop`, then `chaveiro-agent`)",
                        failure.problem.message
                    ),
                ));
            }
        }
        let names = || {
            self.vault_names()
                .iter()
                .map(|name| format!("{name:?}"))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        Err(match (name, self.vault_names()) {
            (_, []) => ControlError::new(
                ErrorCode::NoVault,
                format!(
                    // The file this agent reads, which `--config` may have moved.
                    "(vault): expected a [vault] section the agent read at start | received: \
                     none; set one up in the window, or add `server = \"<url>\"` under [vault] \
                     in {} and restart the agent (`chaveiro stop`, then `chaveiro-agent`)",
                    self.options.config_file.display()
                ),
            ),
            (Some(name), _) => ControlError::new(
                ErrorCode::NoVault,
                format!("(vault {name:?}): expected one of {} | received: {name:?}", names()),
            ),
            (None, _) => ControlError::new(
                ErrorCode::NoVault,
                format!(
                    "(vault): expected the name of the vault, one of {} | received: none; \
                     the file names several and none is called \"default\"; call the one \
                     a request without a name is for [vaults.default]",
                    names()
                ),
            ),
        })
    }

    /// The vault called `name`, when it opened at start.
    fn open_vault_named(&self, name: &str) -> Option<&OpenVault> {
        self.vaults().iter().find(|vault| vault.name == name)
    }

    /// The name of the vault a request that names none is for: the only one the file named
    /// at start, or the one called `default`. Decided from the file, so a default vault
    /// that did not open is not replaced by another one.
    fn default_vault_name(&self) -> Option<&str> {
        match self.vault_names() {
            [only] => Some(only),
            several => {
                several.iter().map(String::as_str).find(|name| *name == VaultConfig::DEFAULT_NAME)
            }
        }
    }

    /// The vault a request that names none is for, when it opened: see
    /// [`DaemonState::vault_for`].
    pub(crate) fn default_vault(&self) -> Option<&OpenVault> {
        self.open_vault_named(self.default_vault_name()?)
    }

    /// The default vault, else the first the file names, when it opened: the one whose key
    /// seals the baseline, and the one `chaveiro status` shows.
    pub(crate) fn default_or_first_vault(&self) -> Option<&OpenVault> {
        let name =
            self.default_vault_name().or_else(|| self.vault_names().first().map(String::as_str))?;
        self.open_vault_named(name)
    }

    /// Which entries of `config` `vault` serves.
    pub(crate) fn vault_scope<'a>(&self, config: &Config, vault: &'a OpenVault) -> VaultScope<'a> {
        vault_scope(config, vault, self.is_first_vault(vault))
    }

    /// Whether `vault` is the first the file named at start.
    fn is_first_vault(&self, vault: &OpenVault) -> bool {
        self.vault_names().first() == Some(&vault.name)
    }

    /// The vault that serves the key with `fingerprint`: of the vaults that hold it, the
    /// first whose entries select it, else the first, as [`DaemonState::keys_of`] serves
    /// it.
    pub(crate) fn vault_of_key(&self, fingerprint: &str) -> Option<&OpenVault> {
        let holders = self.vaults().iter().filter(|vault| vault.holds_key(fingerprint));
        self.serving_vault(fingerprint, holders)
    }

    /// Which of `holders`, the vaults that hold the key with `fingerprint`, serves it.
    fn serving_vault<'a>(
        &self,
        fingerprint: &str,
        mut holders: impl Iterator<Item = &'a OpenVault>,
    ) -> Option<&'a OpenVault> {
        let first = holders.next()?;
        let Some(second) = holders.next() else { return Some(first) };
        let config = self.config_in_effect();
        let claims = |vault: &OpenVault| {
            claimed_fingerprints(&vault.service, &config, self.vault_scope(&config, vault))
                .contains(fingerprint)
        };
        Some(
            [first, second].into_iter().chain(holders).find(|vault| claims(vault)).unwrap_or(first),
        )
    }

    /// The served keys, each with the vault that serves it: see
    /// [`DaemonState::vault_of_key`]. Each vault's keys are read once, however many keys
    /// there are.
    pub(crate) fn served_keys(&self) -> ServedKeys<'_> {
        let all = self.agent.statuses();
        let held: Vec<(&OpenVault, BTreeSet<String>)> = self
            .vaults()
            .iter()
            .map(|vault| (vault, vault.service.public_key_fingerprints()))
            .collect();
        let serving = all
            .iter()
            .map(|key| {
                if key.kind != chaveiro_prompt_proto::KeySource::Vault {
                    return None;
                }
                let fingerprint = key.public.fingerprint.as_str();
                let holders = held
                    .iter()
                    .filter(|(_, held)| held.contains(fingerprint))
                    .map(|(vault, _)| *vault);
                self.serving_vault(fingerprint, holders)
            })
            .collect();
        ServedKeys { all, serving }
    }

    /// How the daemon runs its window, by the configuration in effect.
    pub(crate) fn window_config(&self) -> WindowConfig {
        self.config.lock().unwrap_or_else(PoisonError::into_inner).window
    }

    /// How often the unlocked vault called `vault` syncs, by the configuration in effect.
    fn vault_sync_interval(&self, vault: &str) -> Duration {
        self.vault_setting(vault, |configured| {
            configured
                .map_or(VaultConfig::DEFAULT_SYNC_INTERVAL, |configured| configured.sync_interval)
        })
    }

    /// How long the daemon waits between two looks at whether `vault` should sync: the
    /// configured interval, or a short one for a source that says cheaply whether it
    /// changed.
    fn vault_sync_look_interval(&self, vault: &OpenVault) -> Duration {
        match vault.service.newer_copy_watch() {
            Some(_) => crate::vault::WATCHED_SOURCE_LOOK_INTERVAL,
            None => self.vault_sync_interval(&vault.name),
        }
    }

    /// How long the unlocked vault called `vault` may go unused before it locks, by the
    /// configuration in effect. `None` never locks it for that.
    pub(crate) fn vault_lock_after(&self, vault: &str) -> Option<Duration> {
        self.vault_setting(vault, |configured| {
            configured
                .map_or(Some(VaultConfig::DEFAULT_LOCK_AFTER), |configured| configured.lock_after)
        })
    }

    /// Whether `event` locks `vault`: its table says so, or one of its keys does. A vault
    /// key is at hand while its vault is unlocked, so the vault is what there is to lock.
    pub(crate) fn vault_relocks_on(
        &self,
        vault: &OpenVault,
        event: RelockEvent,
        served: &ServedKeys<'_>,
    ) -> bool {
        let configured = self.vault_setting(&vault.name, |configured| {
            configured.is_some_and(|configured| configured.relock_on.contains(&event))
        });
        configured || served.of_vault(vault).any(|key| key.policy.relock_on.contains(&event))
    }

    /// The session events that lock `vault`, as [`DaemonState::vault_relocks_on`] reads
    /// them, in their order.
    pub(crate) fn vault_relock_events(
        &self,
        vault: &OpenVault,
        served: &ServedKeys<'_>,
    ) -> Vec<RelockEvent> {
        [RelockEvent::ScreenLock, RelockEvent::Suspend, RelockEvent::Logout]
            .into_iter()
            .filter(|event| self.vault_relocks_on(vault, *event, served))
            .collect()
    }

    /// Whether `event` locks every vault the daemon has, for a note that everything
    /// locks on a suspend. `None` without a vault.
    pub(crate) fn every_vault_relocks_on(
        &self,
        event: RelockEvent,
        served: &ServedKeys<'_>,
    ) -> Option<bool> {
        (!self.vaults().is_empty())
            .then(|| self.vaults().iter().all(|vault| self.vault_relocks_on(vault, event, served)))
    }

    /// Whether `event` locks at least one vault the daemon has, for a note on what a
    /// suspend has to wait for. `None` without a vault.
    pub(crate) fn some_vault_relocks_on(
        &self,
        event: RelockEvent,
        served: &ServedKeys<'_>,
    ) -> Option<bool> {
        (!self.vaults().is_empty())
            .then(|| self.vaults().iter().any(|vault| self.vault_relocks_on(vault, event, served)))
    }

    /// How long the daemon has been running.
    pub(crate) fn uptime(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Asks [`Daemon::wait`] to return.
    pub(crate) fn request_stop(&self, reason: StopReason) {
        // The receiver is gone only when the daemon is already stopping.
        let _ = self.stop.lock().unwrap_or_else(PoisonError::into_inner).send(reason);
    }

    /// Reads the configuration file again, without applying it. See
    /// [`crate::reload_approval`] for what decides whether it is applied.
    pub(crate) fn read_configuration_again(&self) -> Result<(Config, Option<String>), StartError> {
        read_configuration(&self.options.config_file)
    }

    /// Makes `config`, read from `text`, the configuration in effect and tells the
    /// clients. `compared` holds the keys [`crate::reload_approval`] compared and asked
    /// about: the key files are read again here. Returns how many keys are served.
    pub(crate) fn load(
        &self,
        config: Config,
        text: Option<String>,
        compared: &ComparedKeys,
    ) -> usize {
        let served = self.apply_loaded(config, text, None, Serving::Approved(compared));
        self.events.publish(&Event::Reloaded);
        served
    }

    /// As [`DaemonState::load`], for the text a settings change or a vault setup wrote after
    /// [`crate::reload_approval`] compared it whole: it approves that text, not the prompter
    /// the file names.
    pub(crate) fn load_compared(
        &self,
        config: Config,
        text: Option<String>,
        compared: &ComparedKeys,
    ) -> usize {
        let served = self.apply_loaded(config, text, None, Serving::Compared(compared));
        self.events.publish(&Event::Reloaded);
        served
    }

    /// The keys as they are served now: what an edit of one entry leaves as it is.
    pub(crate) fn keys_in_force(&self) -> ComparedKeys {
        let served = self.agent.statuses().into_iter();
        ComparedKeys(served.map(|key| (key.public.fingerprint, key.policy)).collect())
    }

    /// Whether the file loosens what is served and the user has not approved it yet: a
    /// restart served the stricter of the file and the baseline. Loading the file as it is,
    /// by an edit that starts from its text, would approve it unasked.
    pub(crate) fn file_is_held_back(&self) -> bool {
        self.baseline.is_held_back()
    }

    /// Tells the baseline about a first vault set up while the daemon runs: see
    /// [`ConfigBaseline::first_vault_added`].
    pub(crate) fn baseline_first_vault(&self, config: &Config, vault: &VaultConfig) -> bool {
        self.baseline.first_vault_added(config, vault)
    }

    /// Loads the text a setup wrote where no key had checked a baseline: as a start loads
    /// it, held to the baseline until an unlock checks it.
    pub(crate) fn load_as_at_start(&self, config: Config, text: String) {
        self.apply_at_start(config, Some(text));
        self.events.publish(&Event::Reloaded);
    }

    /// Takes a key an unlock produced. Called from the thread that follows the unlocks,
    /// which is the one that compares the file with a baseline just verified: that may open
    /// a dialog, which no unlock waits for.
    fn offer_baseline_key(&self, key: MacKey) {
        if key.is_vault() {
            // Derived again, not taken from the channel: a master key change may have
            // replaced the key since it was sent. Of a vault locked meanwhile there is
            // nothing to offer; the unlock that sent the key offered it already.
            drop(self.offer_current_vault_key());
        } else {
            self.check_baseline_with(key);
        }
        if self.baseline_file_unchecked.swap(false, Ordering::SeqCst) {
            self.check_file_against_baseline();
        }
    }

    /// Lets `key` authenticate the baseline or sign what the user approved.
    fn check_baseline_with(&self, key: MacKey) {
        // The unlock that gives the key went through the warning, if any: the baseline it
        // writes records that vault.
        self.follow_source_approvals();
        #[cfg(test)]
        if let Some(event) = BEFORE_BASELINE_OFFER.take() {
            event();
        }
        let offered = self.baseline.offer(key);
        // A baseline that failed its MAC vouches for no source any more.
        self.follow_source_approvals();
        if offered == Offer::Verified {
            self.baseline_file_unchecked.store(true, Ordering::SeqCst);
        }
    }

    /// The unapproved source of the vault that reads the database at `path`, for the dialog
    /// that creates it: see [`crate::vault::VaultService::unapproved_source`]. `None` when
    /// no vault reads that file, or the one that does is approved. Paths compare as the
    /// start compares two vaults' databases.
    pub(crate) fn unapproved_source_of_database(
        &self,
        path: &Path,
    ) -> Option<chaveiro_prompt_proto::UnapprovedVaultSource> {
        let wanted = database_key(&canonical_file(path).to_string_lossy());
        self.vaults()
            .iter()
            .find(|vault| {
                database_file_key(&vault.configured_source, &self.options.home).as_ref()
                    == Some(&wanted)
            })
            .and_then(|vault| vault.service.unapproved_source())
    }

    /// Records the first sync or write of a run refused for `vault`'s unapproved source.
    fn record_network_refusal(&self, vault: &OpenVault, refused: crate::vault::NetworkUse) {
        let (action, what) = match refused {
            crate::vault::NetworkUse::Sync => (AuditAction::Sync, "sync"),
            crate::vault::NetworkUse::Write => (AuditAction::Write, "write"),
        };
        // The log keeps the source whole: only a dialog's line is cut to fit.
        let source = vault.source_label_words(Fit::Whole);
        self.audit.record(AuditEvent {
            purpose: Some(format!(
                "{what} refused: {source} reads a source the configuration baseline does not \
                 name yet, so its session stays on the device"
            )),
            reason: Some(UNAPPROVED_SOURCE_REASON.to_owned()),
            subject: Some(source),
            vault: vault.audit_name(),
            ..AuditEvent::new(action, AuditOutcome::Refused)
        });
    }

    /// The daemon itself, for work it hands to a thread of its own.
    fn myself(&self) -> Option<Arc<Self>> {
        self.myself.get().and_then(std::sync::Weak::upgrade)
    }

    /// Tells each vault whether the baseline names its source, for the dialogs that take
    /// its secrets, and records the first unlock of a vault whose source it does not name.
    /// Called after each change of the baseline and each change of a vault.
    pub(crate) fn follow_source_approvals(&self) {
        let _one_at_a_time = self.source_approvals.lock().unwrap_or_else(PoisonError::into_inner);
        let approved_warnings = self.baseline.take_approved_warnings();
        for vault in self.vaults() {
            // A warned dialog the user approved approves the vault it unlocked, by its
            // source: another vault shown in the same words stays warned, since the words
            // are cut to fit the dialog and two sources may read alike (#323).
            let identity = vault.configured_source.identity();
            if let Some(shown) = vault.service.unapproved_source()
                && shown.identity == identity
                && approved_warnings.contains(&identity)
                && vault.service.state().is_unlocked()
            {
                self.baseline.approve_source(&vault.name, &identity);
            }
            let unapproved = self.baseline.unapproved_source(&vault.name, &vault.configured_source);
            let unlock_checks_the_floor = unapproved.is_some()
                && self.baseline.unlock_checks_the_floor(&vault.name, &vault.configured_source);
            if self.baseline.is_first_run() {
                diagnostics::debug(format_args!(
                    "vault {}: no baseline and no trace of an earlier run on this device, \
                     taken as a first run: its dialogs do not warn about its source",
                    vault.source
                ));
            }
            // The unlock is judged by the warning in force when it was made: approving that
            // warning may have trusted the source since.
            let unlocked_past = vault.service.first_unapproved_unlock();
            vault.service.set_unapproved_source(unapproved, unlock_checks_the_floor);
            // The baseline was verified, or the user approved the source, since a sync was
            // held back: the first sync after a restart can come before the unlock's key
            // checks the baseline. Apart from this thread, which may be a dialog's.
            if vault.service.take_held_back_sync() {
                let index = self.vaults().iter().position(|open| std::ptr::eq(open, vault));
                if let (Some(index), Some(state)) = (index, self.myself()) {
                    let _ = chaveiro_core::secret::scrubbing_thread("vault-held-sync").spawn(
                        move || {
                            if let Some(vault) = state.vaults().get(index) {
                                commands::sync_unattended(vault);
                            }
                        },
                    );
                }
            }
            let Some(unapproved) = unlocked_past else { continue };
            // The log keeps both sources whole, spelled out when they read alike whole: only
            // a dialog's line is cut to fit.
            let purpose = match &unapproved.audit_words {
                Some((reads, approved)) => format!(
                    "first unlock of a source the configuration baseline does not name: it \
                     reads {reads} and the baseline names {approved}"
                ),
                None => format!(
                    "first unlock of a source the configuration baseline does not name: it \
                     reads {} and the baseline names no such vault",
                    crate::baseline::source_words(&unapproved.identity, Fit::Whole)
                ),
            };
            self.audit.record(AuditEvent {
                purpose: Some(purpose),
                reason: Some(UNAPPROVED_SOURCE_REASON.to_owned()),
                subject: Some(vault.source_label_words(Fit::Whole)),
                vault: vault.audit_name(),
                ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
            });
        }
    }

    /// Opens the reload dialog for a file that loosens the baseline just verified, with the
    /// proof a reload asks for. Approved, the file is loaded and becomes the baseline; not,
    /// the stricter configuration stays and the status says so.
    ///
    /// A file that loosens nothing, met by a record from a version that recorded no vault
    /// sources, is sealed again with the sources in force: nothing else would rewrite that
    /// record, and until then a vault without a source is known by its label alone.
    fn check_file_against_baseline(&self) {
        if !self.baseline.is_held_back() {
            if self.baseline.needs_sources() {
                let config = self.config_in_effect();
                let mut entries = self.keys_of(&config).entries;
                // A key file that was missing at the start was not compared then.
                self.baseline.hold_back_entries(&mut entries);
                self.baseline.adopt_edited(&config, &entries);
            }
            return;
        }
        let requester = chaveiro_ssh::agent::Requester::default();
        let caller = Caller {
            requester: &requester,
            hung_up: &|| false,
            terminal: None,
            window: false,
            browser: None,
            vault: None,
            audit_vault: None,
        };
        if let chaveiro_proto::Response::Error(refusal) =
            crate::reload_approval::reload(self, &caller)
        {
            let first_line = refusal.message.lines().next().unwrap_or_default().to_owned();
            self.baseline.refused(first_line);
        }
    }

    /// Serves the keys the file names at start: the stricter of it and the baseline, until
    /// an unlock verifies the baseline.
    fn apply_at_start(&self, file: Config, text: Option<String>) {
        let LoadedKeys { entries, problems } = self.keys_of(&file);
        // The keys this run can produce: the key of the vault that seals the baseline, and
        // each key file's with a passphrase. A baseline that waits for another one is never
        // checked.
        // Taken from the file, not from the vaults that opened: a default vault that failed
        // to open still names the key the baseline waits for, and its own problem says why
        // the unlock does not come.
        let checking_vault = file
            .vaults
            .iter()
            .find(|vault| vault.name == VaultConfig::DEFAULT_NAME)
            .or_else(|| file.vaults.first())
            .map(|vault| (vault.name.clone(), MacKey::id_of_vault(vault.source.label())));
        let expected_keys = checking_vault
            .iter()
            .map(|(_, key_id)| key_id.clone())
            .chain(
                entries
                    .iter()
                    .filter(|entry| entry.source.protection() == Protection::Passphrase)
                    .map(|entry| format!("key-file:{}", entry.public.fingerprint)),
            )
            .collect();
        self.baseline.begin(&file, &entries, self.used_before_start, expected_keys, checking_vault);
        self.baseline.set_held_back(self.baseline.is_loosened_by(&file, &entries));
        // The keys judged above are the keys served, unless the baseline holds the settings
        // they were loaded under to stricter ones.
        let held = self.baseline.hold_back_config(file.clone());
        let loaded = (held == file).then_some(LoadedKeys { entries, problems });
        self.apply_loaded(held, text, loaded, Serving::HeldToBaseline);
    }

    /// The configuration in effect.
    pub(crate) fn config_in_effect(&self) -> Config {
        self.config.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The text the configuration in effect was read from; `None` when there was no file.
    pub(crate) fn config_text(&self) -> Option<String> {
        self.config_text.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Makes `config`, read from `text`, the configuration in effect, with its keys when the
    /// caller loaded them. Returns how many keys are served.
    fn apply_loaded(
        &self,
        config: Config,
        text: Option<String>,
        loaded: Option<LoadedKeys>,
        serving: Serving<'_>,
    ) -> usize {
        *self.config_text.lock().unwrap_or_else(PoisonError::into_inner) = text;
        self.language.set(Language::detect(config.agent.language));
        self.screen_capture.store(config.agent.allow_screen_capture, Ordering::Relaxed);
        self.follow_agent_settings(AgentSettings {
            prompt_timeout: config.agent.prompt_timeout,
            burst: config.agent.burst,
        });
        self.hosts.set_extra_candidates(forwarded_host_candidates(&config));
        let openssh_pipe = config.agent.openssh_pipe;
        let mut in_effect = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        *in_effect = config;
        let loaded = loaded.unwrap_or_else(|| self.keys_of(&in_effect));
        let served = self.serve_keys(&in_effect, loaded, serving);
        drop(in_effect);
        // After the keys: a client of a pipe just opened finds them. It may wait for the
        // pipe's name, so without the configuration lock.
        self.openssh.follow(openssh_pipe, &self.agent, &self.wsl_listeners);
        served
    }

    /// Builds the key list again from the configuration in effect, after the vault was
    /// unlocked, locked or synced: its keys and their policies depend on that.
    pub(crate) fn rebuild_keys(&self) -> usize {
        let in_effect = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        self.serve_keys(&in_effect, self.keys_of(&in_effect), Serving::HeldToBaseline)
    }

    /// Serves `loaded`, the keys `config` names and the ones the vault holds. The caller
    /// holds the configuration lock.
    fn serve_keys(&self, config: &Config, mut loaded: LoadedKeys, serving: Serving<'_>) -> usize {
        match serving {
            Serving::Approved(compared) => {
                self.baseline.hold_back_uncompared(&mut loaded.entries, compared);
                self.baseline.adopt(config, &loaded.entries);
            }
            Serving::Compared(compared) => {
                self.baseline.hold_back_uncompared(&mut loaded.entries, compared);
                self.baseline.adopt_edited(config, &loaded.entries);
            }
            Serving::HeldToBaseline => self.baseline.hold_back_entries(&mut loaded.entries),
        }
        self.follow_source_approvals();
        self.offer_vault_key_to_baseline();
        loaded.problems.extend(self.fixed_at_start_problems(config));
        for problem in &loaded.problems {
            diagnostics::warning(format_args!("\"{}\": {}", problem.name, problem.message));
        }
        let served = loaded.entries.len();
        diagnostics::info(format_args!("serving {served} key(s) on {}", self.options.paths.agent));
        // A key that is in both sets stays unlocked, unless its new policy forbids it.
        self.agent.replace_keys(in_configured_order(config, loaded.entries));
        *self.problems.lock().unwrap_or_else(PoisonError::into_inner) = loaded.problems;
        served
    }

    /// Hands the baseline the key the unlocked vault derives for it. Every key list built
    /// while the vault is unlocked comes by here, whichever way the vault was unlocked.
    ///
    /// The baseline is checked here and not on the thread that follows the unlocks: an
    /// unlock answers after its key list is built, and a request sent on that answer must
    /// find the source approved, or a sync or a write right after an unlock is refused.
    fn offer_vault_key_to_baseline(&self) {
        if let Some(offered) = self.offer_current_vault_key() {
            // HMAC ran under the key on this thread.
            chaveiro_core::secret::scrub_stack();
            // That thread compares the file with what was just verified, and offers the key
            // once more. Nobody is listening once the daemon stops, and nothing is lost
            // then.
            let _ = self.baseline_keys.lock().unwrap_or_else(PoisonError::into_inner).send(offered);
        }
    }

    /// Lets the key the unlocked vault derives now authenticate the baseline, and returns
    /// it. `None`, with nothing offered, when the vault is locked or derives none.
    fn offer_current_vault_key(&self) -> Option<MacKey> {
        let _derived_and_offered =
            self.baseline_offers.lock().unwrap_or_else(PoisonError::into_inner);
        let key = self.vault_key_for_baseline()?;
        self.check_baseline_with(key.duplicate());
        Some(key)
    }

    /// Hands the baseline the key of the vault's new master key, and waits until it is
    /// sealed again with it: a restart right after must find it trusted.
    pub(crate) fn reseal_baseline_after_key_change(&self) {
        let _derived_and_offered =
            self.baseline_offers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(offered) = self.vault_key_for_baseline() {
            self.baseline.offer(offered);
        }
    }

    /// The key the unlocked vault derives for the baseline. With several vaults, only the
    /// default one, or the first, seals it: one key, so one vault, authenticates it.
    fn vault_key_for_baseline(&self) -> Option<MacKey> {
        let vault = self.default_or_first_vault()?;
        // The account is the one the session holds, not the file's: a login may name
        // another email than the configuration, or the file may name none (#375).
        let crate::vault::VaultState::Unlocked { email, .. } = vault.service.state() else {
            return None;
        };
        let derived = vault.service.derived_key(VAULT_LABEL)?;
        Some(
            MacKey::of_vault(&vault.source, derived)
                .with_account(account_identity(&vault.configured_source, &email)),
        )
    }

    /// The TPM this machine signs TPM keys with, or why it has none.
    pub(crate) fn tpm(&self) -> Result<Arc<dyn TpmKeyStore>, TpmFailure> {
        tpm_of(self.tpm_replacement.as_ref(), &self.options.paths.state_dir)
    }

    /// The Secure Enclave this Mac signs Secure Enclave keys with, or why it has none.
    pub(crate) fn enclave(&self) -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure> {
        enclave_of(self.enclave_replacement.as_ref())
    }

    /// What signs with a security key on this machine.
    pub(crate) fn security_key_authenticator(&self) -> Result<Arc<dyn Authenticator>, String> {
        authenticator_of(self.authenticator_replacement.as_ref())
    }

    /// The keys `config` names and the ones the vault holds, as they stand now, without
    /// serving them.
    pub(crate) fn keys_of(&self, config: &Config) -> LoadedKeys {
        let mut loaded = load_keys_with_devices(
            config,
            &self.options.home,
            &|| authenticator_of(self.authenticator_replacement.as_ref()),
            &|| self.tpm(),
            &|| self.enclave(),
        );
        // A key file's passphrase unlock yields a key for the baseline.
        let offers = self.baseline_keys.lock().unwrap_or_else(PoisonError::into_inner).clone();
        loaded.entries = loaded
            .entries
            .into_iter()
            .map(|entry| match entry.source {
                KeyBacking::PrivateKey(source) if source.protection() == Protection::Passphrase => {
                    let watched =
                        KeyFileWatch::new(source, &entry.public.fingerprint, offers.clone());
                    KeyEntry { source: KeyBacking::PrivateKey(Box::new(watched)), ..entry }
                }
                source => KeyEntry { source, ..entry },
            })
            .collect();
        let claims: Vec<BTreeSet<String>> = self
            .vaults()
            .iter()
            .map(|vault| {
                let scope = vault_scope(config, vault, self.is_first_vault(vault));
                claimed_fingerprints(&vault.service, config, scope)
            })
            .collect();
        for (index, (vault, own)) in self.vaults().iter().zip(&claims).enumerate() {
            let quick_unlock = Arc::new(VaultKeyQuickUnlock {
                system: Arc::clone(&vault.quick_unlock),
                settings: QuickUnlockSettings::of(config, &vault.name),
                audit: Arc::clone(&self.audit) as Arc<dyn AuditSink>,
                server: vault.source.clone(),
                vault: vault.audit_name(),
            });
            let scope = vault_scope(config, vault, self.is_first_vault(vault));
            // A key in two vaults is served from the one whose entry selects it, else from
            // the first: the keys of the vaults before count as served.
            let left_to_others: BTreeSet<String> = claims
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .flat_map(|(_, claimed)| claimed.iter())
                .filter(|fingerprint| !own.contains(*fingerprint))
                .cloned()
                .collect();
            let from_vault = load_scoped_vault_keys(
                &vault.service,
                config,
                scope,
                &left_to_others,
                &loaded.entries,
                Some(&quick_unlock),
                self.vault_name_for_dialog(vault).as_deref(),
            );
            loaded.entries.extend(from_vault.entries);
            loaded.problems.extend(from_vault.problems);
        }
        loaded
    }

    /// What `config` asks for that a running daemon cannot change: the prompter program
    /// and the vault are chosen at start.
    pub(crate) fn fixed_at_start_problems(&self, config: &Config) -> Vec<KeyProblem> {
        let mut problems = Vec::new();
        let prompter = prompter_program(config, &self.options.home);
        if prompter != self.prompter {
            problems.push(waits_for_restart(
                "agent.prompter".to_owned(),
                Explanation::PrompterChanged {
                    now: prompter.display().to_string(),
                    then: self.prompter.display().to_string(),
                },
            ));
        }
        problems.extend(self.vault_failures().iter().map(|failure| failure.problem.clone()));
        // Each vault by its name, those of the file and those opened at start.
        let at_start =
            self.vaults().iter().map(|vault| (vault.name.as_str(), vault.source.as_str())).chain(
                self.vault_failures()
                    .iter()
                    .map(|failure| (failure.name.as_str(), failure.source.as_str())),
            );
        let mut names: Vec<&str> = config.vaults.iter().map(|vault| vault.name.as_str()).collect();
        let at_start: BTreeMap<&str, &str> = at_start.collect();
        names.extend(at_start.keys().filter(|name| config.vault(name).is_none()));
        for name in names {
            let configured = config.vault(name);
            let now = configured.map(|vault| vault.source.label());
            let then = at_start.get(name).copied();
            if now == then {
                continue;
            }
            // The setting that names the source the file now asks for, or named the one
            // the daemon keeps, under the table the file wrote it in then.
            let setting = configured.map_or_else(
                || {
                    self.vault_set
                        .get()
                        .and_then(|set| set.source_settings.get(name).cloned())
                        .unwrap_or_default()
                },
                source_setting,
            );
            let why = Explanation::VaultSourceChanged {
                now: now.map(str::to_owned),
                then: then.map(str::to_owned),
            };
            problems.push(waits_for_restart(setting, why));
        }
        for vault in self.vaults() {
            let Some(configured) = config.vault(&vault.name) else { continue };
            problems.extend(
                changed_keepass_settings(vault, &configured.source, &self.options.home)
                    .into_iter()
                    .map(|setting| {
                        let setting = format!("{}.{setting}", configured.table);
                        waits_for_restart(setting, Explanation::SettingReadAtStart)
                    }),
            );
        }
        problems
    }
}

/// The settings besides the path that `now` changes of the database `vault` was opened
/// with: they are read at start, as the path is. None when the file names another source,
/// which is a change of its own. A key file the file names after the master key changed to
/// it is in use already.
fn changed_keepass_settings(
    vault: &OpenVault,
    now: &VaultSource,
    home: &Path,
) -> Vec<&'static str> {
    let VaultSource::KeePass { path, key_file, accept_weak_kdf, backups } =
        &vault.configured_source
    else {
        return Vec::new();
    };
    let in_use = vault.key_file_in_use.lock().unwrap_or_else(PoisonError::into_inner);
    match now {
        VaultSource::KeePass {
            path: path_now,
            key_file: key_file_now,
            accept_weak_kdf: accept_weak_kdf_now,
            backups: backups_now,
        } if path == path_now => [
            (
                key_file != key_file_now
                    && *in_use != key_file_now.as_deref().map(|file| expand_home(file, home)),
                "key_file",
            ),
            (accept_weak_kdf != accept_weak_kdf_now, "accept_weak_kdf"),
            (backups != backups_now, "backups"),
        ]
        .into_iter()
        .filter_map(|(changed, setting)| changed.then_some(setting))
        .collect(),
        _ => Vec::new(),
    }
}

/// The notice that `setting` changed in a way a running daemon cannot follow.
fn waits_for_restart(setting: String, why: Explanation) -> KeyProblem {
    KeyProblem {
        kind: ProblemKind::Agent,
        name: setting,
        message: why.english(),
        explanation: Some(why),
    }
}

/// The setting that names the source of `vault`, under its table: `vault.server`,
/// `vaults.work.path`.
fn source_setting(vault: &VaultConfig) -> String {
    let setting = match vault.source {
        VaultSource::KeePass { .. } => "path",
        VaultSource::Bitwarden { .. } => "server",
    };
    format!("{}.{setting}", vault.table)
}

/// Which entries of `config` `vault` serves: those that name it, and those that name no
/// vault when it is the default one or, with no vault left in the file after a reload,
/// the `first` one.
fn vault_scope<'a>(config: &Config, vault: &'a OpenVault, first: bool) -> VaultScope<'a> {
    let takes_unnamed =
        config.default_vault().map_or(first, |configured| configured.name == vault.name);
    VaultScope { name: Some(&vault.name), takes_unnamed }
}

/// A configured vault that could not be opened at start.
struct VaultFailure {
    /// The name of the vault, as [`OpenVault::name`].
    name: String,
    /// What names the vault that did not open, as [`OpenVault::source`].
    source: String,
    problem: KeyProblem,
}

/// One vault as the daemon found it at start.
enum VaultAtStart {
    Opened {
        vault: OpenVault,
        /// Told when the vault's state changes. The other end is in the vault's service.
        changes: mpsc::Receiver<VaultChange>,
    },
    Failed(VaultFailure),
}

/// Parts of the daemon's surroundings that a caller replaces: tests do, to run without a
/// display and without a server.
#[derive(Default)]
pub struct Replacements {
    /// Asks the user, instead of the prompter program the configuration names.
    pub approver: Option<Box<dyn Approver>>,
    /// The account of the first vault the configuration names, instead of the vault
    /// client.
    pub vault_account: Option<Box<dyn VaultAccount>>,
    /// The accounts of other vaults the configuration names, by the vault's name.
    pub named_vault_accounts: BTreeMap<String, Box<dyn VaultAccount>>,
    /// Vaults whose account fails to open, by the vault's name, with the error: what a
    /// source the agent cannot read at start, or a cache it cannot create, comes to.
    pub unopenable_vaults: BTreeMap<String, String>,
    /// Starts the window, instead of `chaveiro-gui` beside this executable.
    pub window_launcher: Option<Box<dyn WindowLauncher>>,
    /// Holds the credential of quick unlock, instead of Windows Hello.
    pub quick_unlock_system: Option<Arc<dyn QuickUnlockSystem>>,
    /// Where each audit entry is copied to, out of reach of the user's programs. None by
    /// default, so that nothing but the agent program itself writes to the system's log.
    pub system_log: Option<Box<dyn SystemLog>>,
    /// Finds the user's display for the prompter program, instead of looking for the
    /// session of this system. Without a display the dialog cannot open, and a request
    /// that needs one is refused before the program is started.
    pub display_finder: Option<DisplayFinder>,
    /// The program the daemon takes for its own when it tells whether an update replaced
    /// it, instead of the executable of this process.
    pub executable: Option<ExecutableWatch>,
    /// The clock the idle lock reads, instead of the system's: a test holds it still until
    /// it has seen the vault unlocked.
    pub idle_clock: Option<Arc<dyn Clock>>,
    /// The TPM the TPM keys are served from and made in, instead of the machine's
    /// Platform Crypto Provider.
    pub tpm: Option<Arc<dyn TpmKeyStore>>,
    /// The device security keys are served through, instead of the FIDO devices of this
    /// system.
    pub authenticator: Option<Arc<dyn Authenticator>>,
    /// The Secure Enclave the Secure Enclave keys are served from and made in, instead of
    /// the Mac's.
    pub enclave: Option<Arc<dyn EnclaveKeys>>,
    /// The browser single sign-on opens and the ports it listens on, instead of the
    /// system's.
    pub sso_browser: Option<SsoBrowser>,
    /// When the daemon looks at the update feed and what runs the check. `None`, the default,
    /// starts no daily check: a test that does not care must not be able to start the real
    /// `chaveiro` ten minutes in. The agent program asks for [`UpdateCheckPlan::system`].
    pub update_check: Option<UpdateCheckPlan>,
    /// The version the daemon holds the WSL listeners' versions against, and reports as its
    /// own to them, instead of this build's: a test plays a daemon of another release.
    pub version: Option<String>,
}

impl fmt::Debug for Replacements {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replacements")
            .field("version", &self.version)
            .field("update_check", &self.update_check)
            .field("tpm", &self.tpm.is_some())
            .field("authenticator", &self.authenticator.is_some())
            .field("enclave", &self.enclave.is_some())
            .field("sso_browser", &self.sso_browser)
            .field("executable", &self.executable.is_some())
            .field("idle_clock", &self.idle_clock.is_some())
            .field("display_finder", &self.display_finder.is_some())
            .field("approver", &self.approver.is_some())
            .field("vault_account", &self.vault_account.is_some())
            .field("named_vault_accounts", &self.named_vault_accounts.keys().collect::<Vec<_>>())
            .field("unopenable_vaults", &self.unopenable_vaults)
            .field("window_launcher", &self.window_launcher.is_some())
            .field("quick_unlock_system", &self.quick_unlock_system.is_some())
            .field("system_log", &self.system_log.is_some())
            .finish()
    }
}

/// What the thread of the daily update check reads from a running daemon: the `[update]`
/// settings in effect and the state directory. It does not keep the daemon alive.
struct DaemonSchedule(std::sync::Weak<DaemonState>);

impl ScheduleSource for DaemonSchedule {
    fn settings(&self) -> Option<(UpdateConfig, UpdateStore)> {
        let state = self.0.upgrade()?;
        Some((state.config_in_effect().update, UpdateStore::new(&state.options.paths.state_dir)))
    }
}

/// The TPM TPM keys are served from: `replacement` when a test gave one, else the machine's
/// TPM (with its key files under `state_dir`), or the reason there is none.
fn tpm_of(
    replacement: Option<&Arc<dyn TpmKeyStore>>,
    state_dir: &Path,
) -> Result<Arc<dyn TpmKeyStore>, TpmFailure> {
    match replacement {
        Some(store) => Ok(Arc::clone(store)),
        None => chaveiro_ssh::tpm::platform_tpm(state_dir),
    }
}

/// The device security keys are served through: `replacement` when a test gave one, else the
/// FIDO devices of this system, or the reason there are none.
fn authenticator_of(
    replacement: Option<&Arc<dyn Authenticator>>,
) -> Result<Arc<dyn Authenticator>, String> {
    match replacement {
        Some(authenticator) => Ok(Arc::clone(authenticator)),
        None => platform_authenticator(),
    }
}

/// The Secure Enclave Secure Enclave keys are served from: `replacement` when a test gave
/// one, else this Mac's, or the reason there is none.
fn enclave_of(
    replacement: Option<&Arc<dyn EnclaveKeys>>,
) -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure> {
    match replacement {
        Some(keys) => Ok(Arc::clone(keys)),
        None => chaveiro_ssh::enclave::platform_enclave(),
    }
}

/// Where the vault called `name` keeps its copy, its tokens and its quick unlock
/// envelope under the cache directory `cache_dir`. The default vault keeps the directory
/// every version before several vaults used, so its session, copy and Credential Manager
/// entries, named after this path, are found as they were.
pub(crate) fn vault_cache_dir(cache_dir: &Path, name: &str) -> PathBuf {
    if name == VaultConfig::DEFAULT_NAME {
        cache_dir.join("vault")
    } else {
        cache_dir.join("vaults").join(name)
    }
}

/// Whether anything on the device shows an earlier run, before this start opens
/// anything: then a missing baseline is suspicious rather than a first run.
///
/// Every vault cache under `cache_dir` counts, whatever the file names now, so renaming a
/// vault's table does not hide one: `vault`, and each directory under `vaults`, holding
/// anything but the device id a Bitwarden account writes when it is opened. Any audit
/// history counts too, the rotated files included, so pushing records out of the live
/// file does not hide one either. What cannot be checked counts: a doubt warns.
pub(crate) fn device_used_before(cache_dir: &Path, audit_log: &Path) -> bool {
    let exists = |path: &Path| !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound);
    let holds_more_than_a_device_id = |directory: &Path| match fs::read_dir(directory) {
        Ok(entries) => entries.into_iter().any(|entry| {
            entry.map_or(true, |entry| entry.file_name() != chaveiro_vault::account::DEVICE_ID_FILE)
        }),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    };
    let audit_history = fs::metadata(audit_log).map_or_else(
        |error| error.kind() != io::ErrorKind::NotFound,
        |metadata| metadata.len() > 0,
    ) || (1..=AuditLimits::default().rotated_files).any(|index| {
        let mut name = audit_log.as_os_str().to_owned();
        name.push(format!(".{index}"));
        exists(Path::new(&name))
    });
    let named_vaults = match fs::read_dir(cache_dir.join("vaults")) {
        Ok(entries) => entries
            .into_iter()
            .any(|entry| entry.map_or(true, |entry| holds_more_than_a_device_id(&entry.path()))),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    };
    audit_history || named_vaults || holds_more_than_a_device_id(&cache_dir.join("vault"))
}

/// Opens the vault `configured` names. A vault that cannot be opened is a problem to
/// report, never a reason not to serve the key files or the other vaults.
fn open_vault(
    configured: &VaultConfig,
    options: &Options,
    replacement: Option<Result<Box<dyn VaultAccount>, String>>,
    quick_unlock_system: Option<Arc<dyn QuickUnlockSystem>>,
) -> VaultAtStart {
    let source = configured.source.label().to_owned();
    let cache = vault_cache_dir(&options.paths.cache_dir, &configured.name);
    let kind = match configured.source {
        VaultSource::Bitwarden { .. } => chaveiro_proto::VaultKind::Bitwarden,
        VaultSource::KeePass { .. } => chaveiro_proto::VaultKind::Keepass,
    };
    let quick_unlock: Arc<dyn QuickUnlockSystem> =
        quick_unlock_system.unwrap_or_else(|| platform_quick_unlock_system(options));
    // Set where an account is built on a store, to tell `chaveiro status` which one.
    let mut credential_store: Option<String> = None;
    let mut credential_store_in_files = false;
    let mut keyring_problem: Option<String> = None;
    let account: Result<Box<dyn VaultAccount>, String> = replacement.unwrap_or_else(|| {
        let namespace = &options.paths.credential_namespace;
        let selected = credentials::select_store(&options.paths.state_dir, namespace);
        credential_store = Some(selected.description);
        credential_store_in_files = selected.in_files;
        let forget = forget_in_namespace(Arc::clone(&quick_unlock), namespace);
        match &configured.source {
            VaultSource::Bitwarden { server, .. } => {
                keyring_problem = selected.keyring_problem;
                ClientAccount::open(server, &cache, selected.store)
                    .map(|mut account| {
                        // An envelope the account drops takes its system credential with it.
                        account.on_quick_unlock_dropped(forget);
                        Box::new(account) as Box<dyn VaultAccount>
                    })
                    .map_err(|error| error.to_string())
            }
            VaultSource::KeePass { path, key_file, accept_weak_kdf, backups } => {
                // Only the quick unlock envelope goes through the store; the database and its
                // key file are the user's own files.
                let database = expand_home(path, &options.home);
                let backups = Backups::of(&database, &options.paths.state_dir, *backups);
                let location = KeePassLocation {
                    database,
                    key_file: key_file.as_deref().map(|file| expand_home(file, &options.home)),
                    accept_weak_kdf: *accept_weak_kdf,
                };
                // Entries of its own, so a database never reads the envelope an account left
                // in the same store.
                let envelopes = CredentialTokenStore::new(selected.store, &cache.join("keepass"));
                Ok(Box::new(
                    KeePassAccount::open(location, &cache)
                        .with_backups(backups)
                        .with_quick_unlock(Box::new(envelopes), forget),
                ))
            }
        }
    });
    match account {
        Ok(account) => {
            let (changed, changes) = mpsc::channel();
            let service = VaultService::in_credential_namespace(
                account,
                changed,
                &options.paths.credential_namespace,
            );
            // Files stand in for a keyring this run could not use: a session the keyring
            // holds is not found, and a client should not blame the server for it.
            service.note_keyring_problem(keyring_problem);
            let state = service.state();
            match &state {
                // A source without a login is not logged out: it cannot be read.
                crate::vault::VaultState::LoggedOut { reason: Some(reason) }
                    if !service.capabilities().login =>
                {
                    diagnostics::warning(format_args!("vault {source}: unavailable ({reason})"));
                }
                state => diagnostics::info(format_args!("vault {source}: {state}")),
            }
            let login = vault_command(
                (configured.table != "vault").then_some(configured.name.as_str()),
                "login",
            );
            if let Some(note) =
                empty_namespace_note(&source, &options.paths.credential_namespace, &state, &login)
            {
                diagnostics::info(format_args!("{note}"));
            }
            if let Some(store) = &credential_store {
                diagnostics::info(format_args!("vault {source}: secrets kept in {store}"));
            }
            VaultAtStart::Opened {
                vault: OpenVault {
                    name: configured.name.clone(),
                    named_table: configured.table != "vault",
                    source,
                    configured_source: configured.source.clone(),
                    key_file_in_use: Mutex::new(match &configured.source {
                        VaultSource::KeePass { key_file, .. } => {
                            key_file.as_deref().map(|file| expand_home(file, &options.home))
                        }
                        VaultSource::Bitwarden { .. } => None,
                    }),
                    kind,
                    service,
                    quick_unlock,
                    credential_store,
                    credential_store_in_files,
                },
                changes,
            }
        }
        Err(error) => {
            let message = format!("(vault {source}): expected to open it | received: {error}");
            let problem = KeyProblem {
                kind: ProblemKind::Vault,
                name: configured.table.clone(),
                message,
                explanation: None,
            };
            VaultAtStart::Failed(VaultFailure { name: configured.name.clone(), source, problem })
        }
    }
}

/// What quick unlock opens with on this system: Touch ID through the Secure Enclave on a
/// Mac, with the key material in the credential store the daemon uses; Windows Hello
/// elsewhere, which refuses to be turned on off Windows.
#[cfg(target_os = "macos")]
fn platform_quick_unlock_system(options: &Options) -> Arc<dyn QuickUnlockSystem> {
    let selected =
        credentials::select_store(&options.paths.state_dir, &options.paths.credential_namespace);
    Arc::new(crate::vault::TouchIdSystem::new(
        Arc::new(chaveiro_platform::enclave_key::SystemEnclaveKeys),
        selected.store,
    ))
}

/// Linux seals the secret in the TPM behind a PIN, keeping the sealed blob in the
/// credential store.
#[cfg(target_os = "linux")]
fn platform_quick_unlock_system(options: &Options) -> Arc<dyn QuickUnlockSystem> {
    let selected =
        credentials::select_store(&options.paths.state_dir, &options.paths.credential_namespace);
    let state_dir = options.paths.state_dir.clone();
    Arc::new(crate::vault::TpmPinSystem::new(
        Arc::new(move || {
            chaveiro_platform::tpm::SystemTpm::open(&state_dir)
                .map(|tpm| Arc::new(tpm) as Arc<dyn chaveiro_platform::tpm::TpmSealer>)
        }),
        selected.store,
    ))
}

/// See the macOS one.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_quick_unlock_system(_options: &Options) -> Arc<dyn QuickUnlockSystem> {
    Arc::new(crate::vault::WindowsHelloSystem)
}

/// The database file `source` opens, as [`database_key`] reads it once the home folder is
/// expanded and links are followed: what tells two paths to one file apart from two files.
/// `None` for a source that is no file.
fn database_file_key(source: &VaultSource, home: &Path) -> Option<String> {
    let VaultSource::KeePass { path, .. } = source else { return None };
    Some(database_key(&canonical_file(&expand_home(path, home)).to_string_lossy()))
}

/// `path` as the file system names it. A file that is not there yet, such as a database
/// `vault keepass create` is about to write, is named by its directory as the file system
/// names it and its own name; a path whose directory is not there either, as written.
fn canonical_file(path: &Path) -> PathBuf {
    if let Ok(file) = fs::canonicalize(path) {
        return file;
    }
    match (path.parent().map(fs::canonicalize), path.file_name()) {
        (Some(Ok(directory)), Some(name)) => directory.join(name),
        _ => path.to_owned(),
    }
}

/// The failure of `configured`, whose database the vault of the table `other` opened
/// first under another path. Opened twice, it would lock and unlock apart from itself.
fn one_database_twice(configured: &VaultConfig, other: &str) -> VaultFailure {
    let source = configured.source.label().to_owned();
    let message = format!(
        "(vault {source}): expected a database no other vault opens | received: the file \
         of {other}, written another way; each vault keeps its own copy, session and lock"
    );
    VaultFailure {
        name: configured.name.clone(),
        source,
        problem: KeyProblem {
            kind: ProblemKind::Vault,
            name: format!("{}.path", configured.table),
            message,
            explanation: None,
        },
    }
}

/// What an account that leaves does to its Windows Hello key: have `system` delete the key
/// named `namespace` and the account's id, the key of this instance and no other.
fn forget_in_namespace(
    system: Arc<dyn QuickUnlockSystem>,
    namespace: &str,
) -> Arc<dyn Fn(&str) + Send + Sync> {
    let namespace = namespace.to_owned();
    Arc::new(move |id: &str| {
        system.forget(&chaveiro_core::quick_unlock::credential_name(&namespace, id));
    })
}

/// The one line the log gets when the agent starts in a credential namespace of its own
/// (`CHAVEIRO_STATE_DIR` or `CHAVEIRO_PIPE_PREFIX` set) and finds no account there.
///
/// An install that set one of them before the namespace existed, with an override that is
/// not its default directory, stored its session under `chaveiro`: nothing is lost, but
/// nothing is found either, and without this line the logged-out state looks like a
/// corrupt install.
fn empty_namespace_note(
    server: &str,
    namespace: &str,
    state: &crate::vault::VaultState,
    login_command: &str,
) -> Option<String> {
    let derived = namespace != chaveiro_core::quick_unlock::LEGACY_NAMESPACE;
    (derived && matches!(state, crate::vault::VaultState::LoggedOut { .. })).then(|| {
        format!(
            "vault {server}: no session under the credential namespace {namespace}, which \
             CHAVEIRO_STATE_DIR or CHAVEIRO_PIPE_PREFIX selects; a session stored before \
             they were set is under chaveiro, and {login_command} starts one here"
        )
    })
}

/// Blocks until the vault should sync: `wake` asked for it, or `interval` passed since the
/// last time. Returns false when nobody can ask any more.
fn sync_is_due(wake: &mpsc::Receiver<()>, interval: Duration) -> bool {
    match wake.recv_timeout(interval) {
        Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
        Err(mpsc::RecvTimeoutError::Disconnected) => return false,
    }
    // Several requests that piled up are one sync.
    while wake.try_recv().is_ok() {}
    true
}

/// What the watcher of an idle vault does next.
#[derive(Debug, PartialEq, Eq)]
enum IdleStep {
    /// Nobody used the unlocked vault for as long as `lock_after` allows: lock it.
    Lock,
    /// Look again after this long, or sooner when the vault changes.
    LookAgainIn(Duration),
    /// A locked vault has nothing to time: wait for it to change.
    WaitForChange,
}

/// The longest the watcher sleeps while the vault is unlocked. A use moves the moment the
/// vault locks further away, which waiting longer handles; a reload can bring it closer,
/// which only looking again does.
const IDLE_LOOK_INTERVAL: Duration = Duration::from_secs(60);

/// Decides what to do about a vault that was last used `idle` ago.
fn idle_step(unlocked: bool, idle: Duration, lock_after: Option<Duration>) -> IdleStep {
    match (unlocked, lock_after) {
        (false, _) => IdleStep::WaitForChange,
        (true, None) => IdleStep::LookAgainIn(IDLE_LOOK_INTERVAL),
        (true, Some(limit)) if idle >= limit => IdleStep::Lock,
        (true, Some(limit)) => {
            IdleStep::LookAgainIn(limit.saturating_sub(idle).min(IDLE_LOOK_INTERVAL))
        }
    }
}

/// Locks `vault` once nobody used it for the configured `lock_after`, as `clock` tells the
/// time. Returns when the vault can no longer change.
fn lock_vault_when_idle(
    state: &DaemonState,
    vault: &OpenVault,
    changed: &mpsc::Receiver<()>,
    clock: &dyn Clock,
) {
    loop {
        let step = idle_step(
            vault.service.state().is_unlocked(),
            clock.now().saturating_duration_since(vault.service.last_used()),
            state.vault_lock_after(&vault.name),
        );
        match step {
            // Locked now, so the next step waits for a change.
            IdleStep::Lock => {
                commands::lock_unattended(state, vault, "idle");
            }
            IdleStep::LookAgainIn(wait) => {
                if changed.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Disconnected) {
                    return;
                }
            }
            IdleStep::WaitForChange => {
                if changed.recv().is_err() {
                    return;
                }
            }
        }
    }
}

/// Stops a running daemon from another thread. See [`Daemon::stopper`].
#[derive(Clone)]
pub struct Stopper {
    state: Arc<DaemonState>,
}

impl Stopper {
    /// Asks [`Daemon::wait`] to clean up and return `reason`. Later calls change nothing:
    /// the first reason is the one reported.
    pub fn stop(&self, reason: StopReason) {
        self.state.request_stop(reason);
    }
}

impl fmt::Debug for Stopper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stopper").finish_non_exhaustive()
    }
}

/// A running daemon.
pub struct Daemon {
    state: Arc<DaemonState>,
    stopped: mpsc::Receiver<StopReason>,
    /// Each endpoint's listener and the thread serving it, closed and joined by
    /// [`Daemon::wait`].
    listeners: Vec<ServedListener>,
    // Dropping the monitor stops the session events, so it lives as long as the daemon.
    _session_monitor: Option<SessionMonitor>,
}

/// A listener and the thread that accepts on it.
pub(crate) struct ServedListener {
    pub(crate) name: &'static str,
    pub(crate) listener: Arc<Listener>,
    pub(crate) thread: thread::JoinHandle<()>,
}

impl fmt::Debug for Daemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Daemon").finish_non_exhaustive()
    }
}

/// Reads the configuration, and the text it came from. A file that does not exist is an
/// empty configuration: the daemon then serves vault keys only, once a vault is set up.
fn read_configuration(path: &Path) -> Result<(Config, Option<String>), StartError> {
    let read = read_configuration_silently(path)?;
    if read.1.is_none() {
        diagnostics::info(format_args!(
            "no configuration at {}; starting with defaults",
            path.display()
        ));
    }
    Ok(read)
}

/// [`read_configuration`] without the log line for a file that does not exist: the text
/// is `None` then. `--check` says so in its own words.
pub(crate) fn read_configuration_silently(
    path: &Path,
) -> Result<(Config, Option<String>), StartError> {
    match fs::read_to_string(path) {
        Ok(text) => match text.parse() {
            Ok(config) => Ok((config, Some(text))),
            Err(errors) => Err(StartError::ConfigInvalid { path: path.to_owned(), errors }),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok((Config::default(), None)),
        Err(error) => Err(StartError::ConfigUnreadable { path: path.to_owned(), error }),
    }
}

/// `path` from the root, as `chaveiro status` reports it: `chaveiro update apply` starts the
/// agent of the new version with the same file, and from another directory.
#[must_use]
pub fn whole_config_path(path: PathBuf) -> PathBuf {
    std::path::absolute(&path).unwrap_or(path)
}

/// Refuses a file `--config` names when it does not exist.
///
/// The default file may be absent: a first run has none, and the daemon then serves what
/// the vault holds. A file the user named is a choice, and a typo in it would otherwise
/// start a key agent that serves no keys at all and says so only at info level. Failing
/// is the safer answer: nothing is served from a configuration the user did not write.
///
/// # Errors
///
/// [`StartError::ConfigMissing`] when nothing exists at `path`. Any other failure to
/// reach it is left to the read that follows, which names it.
pub fn require_config_file(path: &Path) -> Result<(), StartError> {
    match fs::metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(StartError::ConfigMissing { path: path.to_owned() })
        }
        _ => Ok(()),
    }
}

/// Starts the window hidden in the tray when the configuration asks for it. A daemon that
/// starts before the graphical session, or without one, says why at info level only: the
/// window opens on `chaveiro gui` as usual.
fn start_window_in_tray(state: &DaemonState) {
    let window = state.window_config();
    if !(window.tray && window.start_in_tray) {
        return;
    }
    if let Err(error) = state.window.start_in_tray() {
        diagnostics::info(format_args!("window not started in the tray: {}", error.message));
    }
}

/// The programs the daemon starts and keeps a record of: the dialog and the window.
pub(crate) fn helper_programs(config: &Config, home: &Path) -> Vec<PathBuf> {
    vec![
        prompter_program(config, home),
        ProgramWindowLauncher::beside_this_executable().program().to_owned(),
    ]
}

/// The prompter to run: the configured one, or `chaveiro-prompt` beside this executable.
fn prompter_program(config: &Config, home: &Path) -> PathBuf {
    if let Some(configured) = &config.agent.prompter {
        return expand_home(configured, home);
    }
    crate::helpers::helper_beside_this_executable("chaveiro-prompt")
}

/// Listens on `endpoint`, one of the endpoints of the agent whose control endpoint is
/// `control`.
fn listen(endpoint: &Endpoint, control: &Endpoint) -> Result<Listener, StartError> {
    Listener::bind(endpoint).map_err(|error| {
        if error.kind() != io::ErrorKind::AddrInUse {
            return StartError::Listen { endpoint: endpoint.clone(), error };
        }
        // A Unix socket is only ever found in use under chaveiro's own lock.
        if cfg!(windows) {
            name_in_use(endpoint, control, &pipe_holder, &own_program_name())
        } else {
            StartError::AlreadyRunning(endpoint.clone())
        }
    })
}

/// The program name of an installed agent.
const AGENT_PROGRAM_NAME: &str = "chaveiro-agent.exe";

/// The file name of the program this process runs.
fn own_program_name() -> String {
    let program = std::env::current_exe().ok();
    program
        .as_deref()
        .and_then(Path::file_name)
        .map_or_else(|| AGENT_PROGRAM_NAME.to_owned(), |name| name.to_string_lossy().into_owned())
}

/// Whether `holder` is a chaveiro agent: it runs the installed program, or the one this
/// agent runs.
fn is_agent(holder: &PipeHolder, own_program: &str) -> bool {
    holder.program.as_deref().is_some_and(|program| {
        program.eq_ignore_ascii_case(AGENT_PROGRAM_NAME)
            || program.eq_ignore_ascii_case(own_program)
    })
}

/// Why a pipe name in use stops the start: a chaveiro agent is running, when one holds the
/// name or the control pipe, and otherwise another program has the name. `holder_of`
/// looks without sending anything.
fn name_in_use(
    endpoint: &Endpoint,
    control: &Endpoint,
    holder_of: &dyn Fn(&Endpoint) -> Option<PipeHolder>,
    own_program: &str,
) -> StartError {
    let holder = holder_of(endpoint);
    let agent = |holder: &PipeHolder| is_agent(holder, own_program);
    if holder.as_ref().is_some_and(agent) || holder_of(control).as_ref().is_some_and(agent) {
        StartError::AlreadyRunning(endpoint.clone())
    } else {
        StartError::NameTaken { endpoint: endpoint.clone(), holder }
    }
}

/// Runs `serve` on `listener` on a thread of its own. A listener that gives up ends the
/// daemon: a daemon that looks alive and accepts nothing is worse than one that is
/// restarted. Closing the listener ends the thread the same way; the stop it requests
/// then is ignored, since the daemon is stopping already.
fn spawn_listener(
    name: &'static str,
    state: &Arc<DaemonState>,
    listener: Listener,
    serve: impl FnOnce(&Listener, &Arc<DaemonState>) -> io::Error + Send + 'static,
) -> Result<ServedListener, StartError> {
    let state = Arc::clone(state);
    let listener = Arc::new(listener);
    let served = Arc::clone(&listener);
    let thread = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let error = serve(&served, &state);
            state.request_stop(StopReason::ListenerFailed { listener: name, error });
        })
        .map_err(StartError::Thread)?;
    Ok(ServedListener { name, listener, thread })
}

/// How long [`Daemon::wait`] waits for its endpoints to close. The process usually ends
/// right after, so a listener that does not close in time must not hang a stop: it is
/// left behind and goes with the process. Above the 1 s that `accept_each` gives open
/// connections, with room for the close itself (up to 2 s for a Windows acceptor that
/// is slow to wake).
const LISTENER_CLOSE_BUDGET: Duration = Duration::from_secs(3);

/// Joins each named thread that ends within `budget`, all sharing that one deadline.
/// Returns the names of those still running at the deadline; their handles are dropped,
/// which detaches them.
fn join_within(
    threads: Vec<(&'static str, thread::JoinHandle<()>)>,
    budget: Duration,
) -> Vec<&'static str> {
    let deadline = Instant::now() + budget;
    let mut running = threads;
    loop {
        let (finished, still): (Vec<_>, Vec<_>) =
            running.into_iter().partition(|(_, thread)| thread.is_finished());
        for (_, thread) in finished {
            // A panic in a listener thread changes nothing for a stop.
            let _ = thread.join();
        }
        running = still;
        if running.is_empty() || Instant::now() >= deadline {
            return running.into_iter().map(|(name, _)| name).collect();
        }
        thread::sleep(Duration::from_millis(5));
    }
}

impl Daemon {
    /// Loads the configuration and the keys, opens the endpoints and starts serving.
    pub fn start(options: &Options) -> Result<Self, StartError> {
        Self::start_with(options, None)
    }

    /// Like [`Daemon::start`], asking the user through `approver` instead of the prompter
    /// program the configuration names.
    pub fn start_with(
        options: &Options,
        approver: Option<Box<dyn Approver>>,
    ) -> Result<Self, StartError> {
        Self::start_replacing(options, Replacements { approver, ..Replacements::default() })
    }

    /// Like [`Daemon::start`], with some of the daemon's surroundings replaced.
    pub fn start_replacing(
        options: &Options,
        replacements: Replacements,
    ) -> Result<Self, StartError> {
        let Replacements {
            approver,
            vault_account,
            mut named_vault_accounts,
            mut unopenable_vaults,
            window_launcher,
            quick_unlock_system,
            system_log,
            display_finder,
            executable,
            idle_clock,
            tpm,
            authenticator,
            enclave,
            sso_browser,
            update_check,
            version,
        } = replacements;
        let (config, config_text) = read_configuration(&options.config_file)?;

        // Bind first: it is what tells a second daemon from the first, before either
        // touches the audit log.
        let control = &options.paths.control;
        let agent_listener = listen(&options.paths.agent, control)?;
        let wsl_listener =
            options.paths.wsl.as_ref().map(|wsl| listen(wsl, control)).transpose()?;
        let control_listener = listen(control, control)?;

        let audit_path = options.paths.audit_log();
        // Before this run writes to it.
        let used_before_start = device_used_before(&options.paths.cache_dir, &audit_path);
        let audit = Arc::new(
            AuditLog::open_mirrored(&audit_path, AuditLimits::default(), system_log)
                .map_err(|error| StartError::AuditLog { path: audit_path, error })?,
        );

        let language = Arc::new(LanguageCell::new(Language::detect(config.agent.language)));
        let screen_capture = Arc::new(AtomicBool::new(config.agent.allow_screen_capture));
        let prompter = prompter_program(&config, &options.home);
        // What the programs the daemon starts are, recorded now: a dialog or a window that
        // is another file by the time it is started is refused.
        let helper_files: Arc<dyn HelperFiles> = Arc::new(SystemHelperFiles);
        let helper_audit = Arc::clone(&audit) as Arc<dyn AuditSink>;
        let mut helper_guards = Vec::new();

        // The vaults come first: whether anything can authenticate a baseline depends on
        // them.
        let mut first_account = vault_account;
        let (mut vaults, mut vault_changes, mut vault_failures) =
            (Vec::new(), Vec::new(), Vec::new());
        // The database file of each KeePass vault opened, with its table.
        let mut databases: Vec<(String, &str)> = Vec::new();
        for configured in &config.vaults {
            let database = database_file_key(&configured.source, &options.home);
            if let Some((_, other)) =
                databases.iter().find(|(opened, _)| Some(opened) == database.as_ref())
            {
                vault_failures.push(one_database_twice(configured, other));
                continue;
            }
            if let Some(database) = database {
                databases.push((database, &configured.table));
            }
            let replacement = match unopenable_vaults.remove(&configured.name) {
                Some(error) => Some(Err(error)),
                None => named_vault_accounts
                    .remove(&configured.name)
                    .or_else(|| first_account.take())
                    .map(Ok),
            };
            match open_vault(configured, options, replacement, quick_unlock_system.clone()) {
                VaultAtStart::Opened { vault, changes } => {
                    vault_changes.push((vaults.len(), changes));
                    vaults.push(vault);
                }
                VaultAtStart::Failed(failure) => vault_failures.push(failure),
            }
        }
        let can_authenticate = !vaults.is_empty()
            || load_keys_with_devices(
                &config,
                &options.home,
                &|| authenticator_of(authenticator.as_ref()),
                &|| tpm_of(tpm.as_ref(), &options.paths.state_dir),
                &|| enclave_of(enclave.as_ref()),
            )
            .entries
            .iter()
            .any(|entry| entry.source.protection() == Protection::Passphrase);
        let baseline = Arc::new(ConfigBaseline::start(
            Box::new(SystemBaselineFile::at(&options.paths.config_baseline())),
            Arc::clone(&helper_audit),
            &config,
            can_authenticate,
        ));

        let find_display: Option<Arc<dyn Fn() -> DisplayEnvironment + Send + Sync>> =
            display_finder.map(Arc::from);
        let approver = approver.unwrap_or_else(|| {
            // Only a prompter that is not the configured one is chaveiro's own.
            let mut process_approver = |program: PathBuf, bundled: bool| {
                if !program.is_file() {
                    diagnostics::warning(format_args!(
                        "prompter {} not found: keys that need an approval will be refused",
                        program.display()
                    ));
                }
                let guard = HelperGuard::record(
                    program.clone(),
                    Arc::clone(&helper_files),
                    Arc::clone(&helper_audit),
                );
                let guard = Arc::new(if bundled { guard.hardening_itself() } else { guard });
                helper_guards.push(Arc::clone(&guard));
                let approver = match &find_display {
                    Some(find) => {
                        let find = Arc::clone(find);
                        ProcessApprover::with_display(program, Box::new(move || find()))
                    }
                    None => ProcessApprover::new(program),
                }
                .guarded(guard)
                .speaking(Arc::clone(&language))
                .capturing(Arc::clone(&screen_capture));
                if bundled { approver.bundled() } else { approver }
            };
            if config.agent.prompter.is_none() {
                return Box::new(process_approver(prompter.clone(), true)) as Box<dyn Approver>;
            }
            // The program the file names is used once the baseline approves it; until
            // then the bundled dialog asks, so a file that names another one at a restart
            // is not what the first questions go to.
            let bundled_program = prompter_program(&Config::default(), &options.home);
            Box::new(ApprovedPrompter::new(
                Box::new(process_approver(bundled_program, true)),
                Box::new(process_approver(prompter.clone(), false)),
                Arc::clone(&baseline),
            ))
        });
        let mut window_guard = None;
        let window_launcher = window_launcher.unwrap_or_else(|| {
            let launcher = ProgramWindowLauncher::beside_this_executable()
                .speaking(Arc::clone(&language))
                .capturing(Arc::clone(&screen_capture));
            let guard = Arc::new(
                HelperGuard::record(
                    launcher.program().to_owned(),
                    Arc::clone(&helper_files),
                    Arc::clone(&helper_audit),
                )
                .hardening_itself(),
            );
            helper_guards.push(Arc::clone(&guard));
            window_guard = Some(Arc::clone(&guard));
            Box::new(launcher.guarded(guard))
        });
        let mut window = WindowSlot::new(window_launcher);
        if let Some(guard) = window_guard {
            window = window.watched_by(guard);
        }
        let hosts = Arc::new(KnownHostsFiles::new(
            known_hosts_paths(&options.home),
            Some(options.home.join(".ssh").join("config")),
            Vec::new(),
        ));
        let agent = Arc::new(Agent::new(
            AgentSettings {
                prompt_timeout: config.agent.prompt_timeout,
                burst: config.agent.burst,
            },
            Box::new(WarningWitness::new(approver, Arc::clone(&baseline))) as Box<dyn Approver>,
            Box::new(Arc::clone(&audit)),
            Box::new(Arc::clone(&hosts)),
            Box::new(SystemClock),
        ));

        let events = Arc::new(EventHub::default());
        let keys_events = Arc::clone(&events);
        agent.watch_keys(Arc::new(move || keys_events.publish(&Event::SshKeys)));
        if diagnostics::debug_enabled() {
            agent.watch_timings(Arc::new(|timing| {
                diagnostics::debug(format_args!("{}", timing_line(timing)))
            }));
        }
        // Every record written from here on, by any thread, tells the windows that the log
        // grew. `publish` never blocks: a subscriber that falls behind is dropped.
        let audit_events = Arc::clone(&events);
        audit.on_append(move || audit_events.publish(&Event::Audit));

        let (stop, stopped) = mpsc::channel();
        let (baseline_keys, unlocked_keys) = mpsc::channel();
        let state = Arc::new(DaemonState {
            options: options.clone(),
            agent: Arc::clone(&agent),
            audit,
            hosts,
            prompter,
            vault_set: OnceLock::new(),
            // Left unused only when the file names no vault: it serves the first one set up.
            spare_vault_account: Mutex::new(first_account),
            quick_unlock_replacement: quick_unlock_system,
            idle_clock: idle_clock.unwrap_or_else(|| Arc::new(SystemClock)),
            config: Mutex::new(Config::default()),
            config_text: Mutex::new(None),
            reveal_grants: Mutex::new(BurstGrants::default()),
            policy_edit: Mutex::new(()),
            tpm_replacement: tpm,
            authenticator_replacement: authenticator,
            enclave_replacement: enclave,
            vault_login: Mutex::new(()),
            sso_browser: sso_browser.unwrap_or_default(),
            source_approvals: Mutex::new(()),
            used_before_start,
            problems: Mutex::new(Vec::new()),
            started: SystemTime::now(),
            started_at: Instant::now(),
            stop: Mutex::new(stop),
            events,
            window,
            openssh: OpensshPipe::new(options.paths.openssh.clone()),
            helper_guards,
            executable: executable.unwrap_or_else(ExecutableWatch::of_this_process),
            wsl_listeners: Arc::new(WslListeners::new(
                version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned()),
            )),
            language,
            screen_capture,
            baseline,
            baseline_keys: Mutex::new(baseline_keys),
            baseline_file_unchecked: AtomicBool::new(false),
            baseline_offers: Mutex::new(()),
            suspend_wait: OnceLock::new(),
            myself: OnceLock::new(),
            moves_in_progress: Mutex::new(Vec::new()),
            browser_pairings: BrowserPairings::new(Box::new(SystemBaselineFile::at(
                &options.paths.browser_pairings(),
            ))),
        });
        let _ = state.myself.set(Arc::downgrade(&state));
        if !config.vaults.is_empty() {
            let set = VaultSet::new(&config.vaults, vaults, vault_failures);
            // Nothing else has seen the state yet.
            let _ = state.vault_set.set(set);
        }
        for index in 0..state.vaults().len() {
            record_network_refusals(&state, index);
        }
        // An approved warned dialog approves the vault it unlocked, and every dialog's
        // warning is refreshed at once, the ssh-sign path's included.
        let approvals = Arc::downgrade(&state);
        state.baseline.on_approved_warning(Box::new(move || {
            if let Some(state) = approvals.upgrade() {
                state.follow_source_approvals();
            }
        }));
        // Follows the unlocks apart from the threads that unlock: what the baseline asks
        // the user must not wait for a dialog that is open, and the dialog's unlock must
        // not wait for the answer. It does not keep the daemon alive.
        let follower = Arc::downgrade(&state);
        chaveiro_core::secret::scrubbing_thread("config-baseline")
            .spawn(move || {
                for key in unlocked_keys {
                    let Some(state) = follower.upgrade() else { return };
                    state.offer_baseline_key(key);
                    // The key was derived on the thread that unlocked, but checking the
                    // baseline runs HMAC under it here, and a file that loosens the baseline
                    // opens the reload dialog on this thread: its proof can check the master
                    // password, and the reload rebuilds the key list, which opens the sealed
                    // user key to derive the baseline's key again.
                    chaveiro_core::secret::scrub_stack();
                }
            })
            .map_err(StartError::Thread)?;
        state.apply_at_start(config, config_text);
        start_window_in_tray(&state);

        for (index, changes) in vault_changes {
            follow_vault(&state, index, changes, Arc::clone(&state.idle_clock))?;
        }

        let mut listeners =
            vec![spawn_listener("agent-listener", &state, agent_listener, |listener, state| {
                serve(listener, Transport::Local, &state.agent, &state.wsl_listeners)
            })?];
        if let Some(listener) = wsl_listener {
            listeners.push(spawn_listener("wsl-listener", &state, listener, |listener, state| {
                serve(listener, Transport::Wsl, &state.agent, &state.wsl_listeners)
            })?);
        }
        listeners.push(spawn_listener(
            "control-listener",
            &state,
            control_listener,
            serve_control,
        )?);

        let sweeper = Arc::clone(&agent);
        thread::Builder::new()
            .name("key-sweeper".to_owned())
            .spawn(move || {
                loop {
                    // Wakes at the next expiry or when a key is retained; the hour is
                    // only a bound for a clock that jumped.
                    sweeper.sweep_and_wait(Duration::from_secs(3600));
                }
            })
            .map_err(StartError::Thread)?;

        // The daily look at the update feed, which `chaveiro update check` makes: the agent
        // starts that program and reads what it kept, and has no network code of its own.
        if let Some(plan) = update_check {
            update_check::start(DaemonSchedule(Arc::downgrade(&state)), plan)
                .map_err(StartError::Thread)?;
        }

        let session_monitor = start_session_monitor(&state);
        Ok(Self { state, stopped, listeners, _session_monitor: session_monitor })
    }

    /// The agent.
    #[must_use]
    pub fn agent(&self) -> &Arc<Agent> {
        &self.state.agent
    }

    /// The daemon's state, for tests that answer a request without a connection.
    #[cfg(test)]
    pub(crate) fn state(&self) -> &Arc<DaemonState> {
        &self.state
    }

    /// The hub the daemon's events go through, for tests that publish their own.
    #[cfg(test)]
    pub(crate) fn events(&self) -> &Arc<EventHub> {
        &self.state.events
    }

    /// A handle that makes [`Daemon::wait`] return, for whoever hears that the process
    /// has to end.
    #[must_use]
    pub fn stopper(&self) -> Stopper {
        Stopper { state: Arc::clone(&self.state) }
    }

    /// Blocks while the daemon serves. When it is asked to stop or can no longer serve,
    /// wipes every unlocked key, closes its endpoints and returns why.
    ///
    /// Once it returns, another daemon can bind the same endpoints in this process or
    /// another, unless a client is still connected: on Windows such a connection keeps
    /// the pipe name taken until the client leaves.
    #[must_use]
    pub fn wait(self) -> StopReason {
        let reason = self.stopped.recv().unwrap_or(StopReason::Requested);
        // Told first, so the subscribers write it while the keys are wiped below.
        let announcement = self.state.events.announce_stop();
        self.state.agent.lock_recording(None, lock_event(LOCKED_BY_STOP));
        for vault in self.state.vaults() {
            // Wipes the vault's keys, as the line above wiped the ones from files, and
            // records it as the keys' lock is.
            commands::lock_unattended(&self.state, vault, LOCKED_BY_STOP);
        }
        // The caller ends the process when this returns, and a subscription not written
        // by then is lost. The wait is for all of them together, not for each.
        let unwritten = announcement.wait_until_written(STOPPING_FLUSH);
        if unwritten > 0 {
            diagnostics::warning(format_args!(
                "stopping: {unwritten} watcher(s) did not read the event in {STOPPING_FLUSH:?}"
            ));
        }
        // A named pipe would otherwise stay taken until the process ends, and a test or
        // anything else that starts a daemon again in the same process would find it
        // "already running". Closing removes a socket; on Windows it closes the waiting
        // pipe instances. Each close runs on a thread of its own, so a slow one neither
        // delays the others nor escapes the budget below: a listener whose close hangs
        // shows up as a serving thread that has not ended.
        //
        // The close threads are joined too, not only the serving ones: a serving thread
        // ends as soon as the close's connection wakes its `accept`, while the close still
        // has the socket to remove and the endpoint's lock to release. A daemon started
        // right after this returns would otherwise find that lock held, "already running".
        let mut threads = Vec::new();
        let openssh = self.state.openssh.stop();
        for served in self.listeners.into_iter().chain(openssh) {
            let listener = Arc::clone(&served.listener);
            if let Ok(closing) = thread::Builder::new()
                .name(format!("{}-close", served.name))
                .spawn(move || listener.close())
            {
                threads.push((served.name, closing));
            }
            threads.push((served.name, served.thread));
        }
        let mut left_behind = join_within(threads, LISTENER_CLOSE_BUDGET);
        left_behind.dedup();
        if !left_behind.is_empty() {
            diagnostics::warning(format_args!(
                "stopping: ({}) expected to close within {LISTENER_CLOSE_BUDGET:?} | received: still running, left behind",
                left_behind.join(", ")
            ));
        }
        reason
    }
}

/// Locks what `event` is set to lock: the keys from files whose policy names it, and the
/// vault when its configuration or one of its keys does.
fn on_session_event(state: &DaemonState, event: SessionEvent) {
    let relock = match event {
        SessionEvent::Locked => RelockEvent::ScreenLock,
        SessionEvent::Suspending => RelockEvent::Suspend,
        SessionEvent::Ending => RelockEvent::Logout,
        // Nothing unlocks by itself.
        SessionEvent::Unlocked | SessionEvent::Resumed => return,
    };
    // Asked before the keys lock: a key's policy is read from the list as it stands.
    let served = state.served_keys();
    let locks_the_vaults: Vec<&OpenVault> = state
        .vaults()
        .iter()
        .filter(|vault| state.vault_relocks_on(vault, relock, &served))
        .collect();
    let locked = state.agent.relock(relock);
    if locked > 0 {
        diagnostics::info(format_args!("{relock}: locked {locked} key(s)"));
    }
    for vault in locks_the_vaults {
        commands::lock_unattended(state, vault, &relock.to_string());
    }
}

/// What the changes of one vault set off.
trait ChangeFollower {
    /// Builds the key list again.
    fn rebuild_keys(&mut self);

    /// Tells whoever waits for `change`, the keys being as it left them.
    fn pass_on(&mut self, change: VaultChange);
}

/// [`ChangeFollower`] for a vault of the running daemon.
struct DaemonFollower {
    state: Arc<DaemonState>,
    /// Each event names its vault, so a client reads again only that one's items.
    vault_name: Option<String>,
    sync_wanted: mpsc::Sender<()>,
    idle_changed: mpsc::Sender<()>,
}

impl ChangeFollower for DaemonFollower {
    fn rebuild_keys(&mut self) {
        self.state.rebuild_keys();
        // The rebuild derives the baseline's key from the unlocked vault: from the user
        // key, opened under its session key, or from a KeePass database's key.
        chaveiro_core::secret::scrub_stack();
    }

    fn pass_on(&mut self, change: VaultChange) {
        // A failed sync changed nothing the idle timer reads.
        if change != VaultChange::SyncFailed {
            // What was just unlocked is as old as the last time it was open.
            if change == VaultChange::Unlocked {
                let _ = self.sync_wanted.send(());
            }
            let _ = self.idle_changed.send(());
        }
        self.state.events.publish(&Event::Vault {
            change: change.on_the_wire(),
            vault: self.vault_name.clone(),
        });
    }
}

/// Follows `changes` until their sender is gone. The changes waiting together share one
/// build of the key list, made before any of them is passed on, so that a client that
/// reads the keys again finds them new.
fn follow_changes(changes: &mpsc::Receiver<VaultChange>, follower: &mut impl ChangeFollower) {
    while let Ok(first) = changes.recv() {
        let waiting: Vec<VaultChange> = std::iter::once(first).chain(changes.try_iter()).collect();
        // A failed sync changed nothing the keys read.
        if waiting.iter().any(|change| *change != VaultChange::SyncFailed) {
            follower.rebuild_keys();
        }
        for change in waiting {
            follower.pass_on(change);
        }
    }
}

/// Records the first sync or write of the vault at `index` refused because the user has
/// not approved the vault's source, as it is refused.
fn record_network_refusals(state: &Arc<DaemonState>, index: usize) {
    let Some(vault) = state.vaults().get(index) else { return };
    let auditor = Arc::downgrade(state);
    vault.service.on_network_refusal(Box::new(move |refused, _| {
        if let Some(state) = auditor.upgrade()
            && let Some(vault) = state.vaults().get(index)
        {
            state.record_network_refusal(vault, refused);
        }
    }));
}

/// Starts the threads that follow the vault at `index` of the state's vaults: one that
/// rebuilds the key list when `changes` tells of a change, one that locks the vault when
/// it goes unused, one that syncs it. Each vault has its own, so one vault's lock or sync
/// waits for nothing of another's. The idle lock reads the time from `idle_clock`.
fn follow_vault(
    state: &Arc<DaemonState>,
    index: usize,
    changes: mpsc::Receiver<VaultChange>,
    idle_clock: Arc<dyn Clock>,
) -> Result<(), StartError> {
    let (sync_wanted, sync_wake) = mpsc::channel();
    let (idle_changed, idle_wake) = mpsc::channel();
    let follower = Arc::clone(state);
    // Each event names its vault, so a client reads again only that one's items.
    let vault_name = state.vaults().get(index).map(|vault| vault.name.clone());
    chaveiro_core::secret::scrubbing_thread("vault-changes")
        .spawn(move || {
            let mut follower =
                DaemonFollower { state: follower, vault_name, sync_wanted, idle_changed };
            follow_changes(&changes, &mut follower);
        })
        .map_err(StartError::Thread)?;
    let idle_watcher = Arc::clone(state);
    thread::Builder::new()
        .name("vault-idle".to_owned())
        .spawn(move || {
            if let Some(vault) = idle_watcher.vaults().get(index) {
                lock_vault_when_idle(&idle_watcher, vault, &idle_wake, &*idle_clock);
            }
        })
        .map_err(StartError::Thread)?;
    let syncer = Arc::clone(state);
    chaveiro_core::secret::scrubbing_thread("vault-sync")
        .spawn(move || {
            let Some(vault) = syncer.vaults().get(index) else { return };
            while sync_is_due(&sync_wake, syncer.vault_sync_look_interval(vault)) {
                commands::sync_unattended(vault);
                // A sync opens the user key and reads every item with it.
                chaveiro_core::secret::scrub_stack();
            }
        })
        .map_err(StartError::Thread)?;
    Ok(())
}

/// Locks keys on session events. Without the monitor the daemon still works; keys then
/// lock by retention and by hand only.
fn start_session_monitor(state: &Arc<DaemonState>) -> Option<SessionMonitor> {
    let callback_state = Arc::clone(state);
    let monitor = SessionMonitor::start(move |event| on_session_event(&callback_state, event));
    match monitor {
        Ok(monitor) => {
            // The status reads it apart from the monitor, which the daemon owns.
            let reader = monitor.suspend_wait_reader();
            if let SuspendWait::Racing(reason) = reader.get() {
                diagnostics::warning(format_args!(
                    "a lock on suspend may race the suspend: {reason}"
                ));
            }
            let _ = state.suspend_wait.set(reader);
            Some(monitor)
        }
        Err(error) => {
            diagnostics::warning(format_args!(
                "no session events, keys will not lock on screen lock or sleep: {error}"
            ));
            None
        }
    }
}

/// The debug line of one timed step of a signature, in microseconds.
fn timing_line(timing: SignTiming<'_>) -> String {
    match timing {
        SignTiming::OpenedRetained { key, took } => {
            format!("timing: \"{key}\": opened the sealed retained key in {} µs", took.as_micros())
        }
        SignTiming::Signed { key, took } => {
            format!("timing: \"{key}\": parsed and signed in {} µs", took.as_micros())
        }
    }
}

#[cfg(test)]
mod several_vaults_tests;

#[cfg(test)]
mod source_approval_tests;

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};

    use chaveiro_core::policy::{Gate, KeyPolicy};
    use chaveiro_platform::display::DisplayEnvironment;
    use chaveiro_platform::ipc::Stream;
    use chaveiro_ssh::agent::KeyState;
    use chaveiro_ssh_parse::wire::{Reader, Writer};

    use super::*;
    use crate::test_support::{copy_key_fixture, scripted_prompter, wait_until};
    use crate::vault::tests::{
        FakeNewerCopyWatch, FakeVaultAccount, MASTER_PASSWORD, ReadOnlyFakeAccount,
    };

    /// The longest label a sandbox name keeps whole. The control socket is
    /// `/tmp/<name>/run/control.sock`, and a Unix socket path holds 103 bytes on macOS:
    /// 49 around the label and a 10-digit process id leave 54, so this has room to spare.
    const SANDBOX_LABEL_LIMIT: usize = 32;

    /// The name of a sandbox directory (and its pipe prefix and credential namespace) for a
    /// test `label` in process `process`. A label past [`SANDBOX_LABEL_LIMIT`] is cut and
    /// given a hash of the whole of it, so no label a test writes can overflow a socket path
    /// and two long labels with one start stay apart.
    fn sandbox_name(label: &str, process: u32) -> String {
        use std::hash::{Hash, Hasher};

        let label = if label.len() > SANDBOX_LABEL_LIMIT {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            label.hash(&mut hasher);
            // 20 + `-` + 8 hex digits: inside the limit. Labels are ASCII, but cut on a
            // character boundary all the same.
            let start: String = label.chars().take(20).collect();
            format!("{start}-{:08x}", hasher.finish() & 0xffff_ffff)
        } else {
            label.to_owned()
        };
        format!("chaveiro-daemon-{label}-{process}")
    }

    /// A daemon environment in a temporary directory: its own endpoints, a copy of one
    /// encrypted key fixture and a configuration that names the scripted prompter.
    pub(crate) struct Sandbox {
        name: String,
        directory: PathBuf,
        pub(crate) options: Options,
    }

    /// The sandboxes of this process. Under `cargo test` every test of the crate runs in one,
    /// and two with one name would share their directory and endpoints.
    static SANDBOXES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

    impl Sandbox {
        pub(crate) fn new(label: &str, config: &str) -> Self {
            let unique = sandbox_name(label, std::process::id());
            let is_free =
                SANDBOXES.lock().unwrap_or_else(PoisonError::into_inner).insert(unique.clone());
            assert!(
                is_free,
                "(sandbox label {label:?}): expected one that no other test uses | received: one \
                 in use"
            );
            // The daemon binds its sockets under this directory: a path macOS can hold.
            let directory = Paths::sandbox_base_directory().join(&unique);
            let _ = fs::remove_dir_all(&directory);
            let home = directory.join("home");
            fs::create_dir_all(&home).unwrap();

            copy_key_fixture("id_ed25519", &home);

            let text = |path: &Path| path.display().to_string().replace('\\', "/");
            // A test namespace of its own: this daemon never meets a real install's entries.
            let paths = Paths::sandboxed(&directory, &unique).unwrap();
            let config_file = paths.config_file();
            fs::create_dir_all(config_file.parent().unwrap()).unwrap();
            fs::write(&config_file, config.replace("{prompter}", &text(&scripted_prompter())))
                .unwrap();
            Self { name: unique, directory, options: Options { paths, config_file, home } }
        }

        /// The sandbox's copy of the fixture key, readable by its owner only, which the
        /// configuration serves as the file key `work`. Tests read this rather than the
        /// fixture itself, whose mode depends on the checkout (0777 on a Windows drive
        /// under WSL).
        pub(crate) fn key_file(&self) -> PathBuf {
            self.directory.join("home").join("id_ed25519")
        }

        /// Replaces the configuration file, as an editor would.
        pub(crate) fn write_config(&self, config: &str) {
            let prompter = scripted_prompter().display().to_string().replace('\\', "/");
            fs::write(&self.options.config_file, config.replace("{prompter}", &prompter)).unwrap();
        }

        /// A new connection to the control endpoint.
        pub(crate) fn control(&self) -> chaveiro_proto::Client<Stream> {
            chaveiro_proto::Client::new(Stream::connect(&self.options.paths.control).unwrap())
        }

        /// Signs a file digest with the first served key, as `ssh-keygen -Y sign` asks.
        /// Returns the reply.
        pub(crate) fn sign_a_file(&self) -> Vec<u8> {
            let keys = listed_keys(&self.request(&[11]));
            let mut data = b"SSHSIG".to_vec();
            Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
            let mut sign = Vec::new();
            Writer::new(&mut sign).u8(13).string(&keys[0].0).string(&data).u32(0);
            self.request(&sign)
        }

        pub(crate) fn request(&self, body: &[u8]) -> Vec<u8> {
            let mut stream = Stream::connect(&self.options.paths.agent).unwrap();
            let mut frame = Vec::new();
            Writer::new(&mut frame).string(body);
            stream.write_all(&frame).unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut reply = vec![0_u8; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut reply).unwrap();
            reply
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
            SANDBOXES.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.name);
        }
    }

    /// The script that types the passphrase of the key fixtures.
    pub(crate) const PASSPHRASE_SCRIPT: &str = "secret:correct horse battery staple";

    /// An approver that runs the scripted prompter with `script`.
    pub(crate) fn scripted(script: &str) -> Option<Box<dyn Approver>> {
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .with_arguments(vec![script.to_owned()]);
        Some(Box::new(approver))
    }

    /// An approver as on a machine with no graphical session: the prompter is there, but
    /// finds no display to open in.
    pub(crate) fn headless() -> Option<Box<dyn Approver>> {
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Absent),
        );
        Some(Box::new(approver))
    }

    /// A daemon with no display and the vault of `account`.
    pub(crate) fn start_headless_with_vault(
        sandbox: &Sandbox,
        account: FakeVaultAccount,
    ) -> Daemon {
        let replacements = Replacements {
            approver: headless(),
            vault_account: Some(Box::new(account)),
            ..Replacements::default()
        };
        Daemon::start_replacing(&sandbox.options, replacements).unwrap()
    }

    /// Reads the file again and applies it without the comparison a `reload` makes: for
    /// tests of what a configuration does once in effect.
    fn apply_the_file(state: &DaemonState) {
        let (config, text) = state.read_configuration_again().unwrap();
        let compared = ComparedKeys::of(&state.keys_of(&config).entries);
        state.load(config, text, &compared);
    }

    pub(crate) fn config_with_key(name: &str) -> String {
        format!(
            "[agent]\nprompter = \"{{prompter}}\"\n\n[keys.\"{name}\"]\npath = \"~/id_ed25519\"\ngate = \"none\"\n"
        )
    }

    pub(crate) fn listed_keys(reply: &[u8]) -> Vec<(Vec<u8>, String)> {
        let mut reader = Reader::new(reply);
        assert_eq!(
            reader.u8("type").unwrap(),
            12,
            "(reply): expected IDENTITIES_ANSWER 12 | received: {reply:?}"
        );
        (0..reader.u32("count").unwrap())
            .map(|_| {
                (
                    reader.string("blob").unwrap().to_vec(),
                    reader.utf8("comment").unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// Counts the checks it is asked to run, and runs none.
    struct CountedChecks(Arc<std::sync::atomic::AtomicUsize>);

    impl update_check::UpdateCheckRunner for CountedChecks {
        fn run_check(&self, _channel: chaveiro_core::config::UpdateChannel) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn no_replacements_means_no_daily_check_and_a_plan_given_is_the_one_that_runs() {
        // The default must not start the real `chaveiro` from a test, ten minutes in.
        assert!(
            Replacements::default().update_check.is_none(),
            "(Replacements::default().update_check): expected no plan, so no daily check"
        );

        let sandbox = Sandbox::new("update-check-plan", &config_with_key("work"));
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let replacements = Replacements {
            approver: headless(),
            update_check: Some(UpdateCheckPlan {
                runner: Box::new(CountedChecks(Arc::clone(&runs))),
                first_look_after: Duration::ZERO,
                look_every: Duration::from_millis(20),
            }),
            ..Replacements::default()
        };
        let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while runs.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            runs.load(Ordering::SeqCst),
            1,
            "(checks run by the plan given): expected exactly one in the day"
        );
    }

    #[test]
    fn a_long_sandbox_label_still_gives_a_socket_path_macos_can_bind() {
        // macOS: sockaddr_un holds 104 bytes with the terminator, and the sandbox base is
        // `/tmp` there.
        let longest_process_id = u32::MAX;
        let label = "move-unread-login-with-a-KeePass-2-TOTP-that-differs-from-otp";
        let name = sandbox_name(label, longest_process_id);
        let control = format!("/tmp/{name}/run/control.sock");
        assert!(
            control.len() < 104,
            "(socket path of label {label:?}): expected under 104 bytes | received: {} in {control}",
            control.len()
        );
        // A label past any limit as well, and one long label that starts like another.
        let absurd = sandbox_name(&"x".repeat(500), longest_process_id);
        assert!(absurd.len() + "/tmp//run/control.sock".len() < 104, "(500-char label): {absurd}");
        let sibling = sandbox_name(&format!("{label}-and-more"), longest_process_id);
        assert_ne!(name, sibling, "(two long labels with one start): expected distinct names");
        // A short label is kept as it is: a test may compute its directory from it.
        assert_eq!(sandbox_name("vaults-one-database", 7), "chaveiro-daemon-vaults-one-database-7");
        // Deterministic: the same label names the same directory in the same process.
        assert_eq!(name, sandbox_name(label, longest_process_id));
    }

    #[test]
    fn a_timing_line_names_the_key_the_step_and_the_microseconds() {
        let took = Duration::from_micros(1234);
        assert_eq!(
            timing_line(SignTiming::OpenedRetained { key: "work", took }),
            "timing: \"work\": opened the sealed retained key in 1234 µs"
        );
        assert_eq!(
            timing_line(SignTiming::Signed { key: "work", took }),
            "timing: \"work\": parsed and signed in 1234 µs"
        );
    }

    /// Regression for issue #109: every daemon a test starts got `chaveiro-<16 hex>`
    /// from its overrides, and each run another one, so vault tokens it stored could not be
    /// told from a real sandbox's. The sandbox every daemon test uses takes a test
    /// namespace, which the daemon's store then accepts in a test run (`default_store`
    /// refuses any other).
    #[test]
    fn the_sandbox_every_daemon_test_uses_has_a_test_namespace_of_its_own() {
        let first = Sandbox::new("namespace-first", "");
        let second = Sandbox::new("namespace-second", "");
        for sandbox in [&first, &second] {
            let namespace = &sandbox.options.paths.credential_namespace;
            assert!(
                namespace.starts_with(credentials::TEST_NAMESPACE_PREFIX),
                "(credential namespace of a daemon test sandbox): expected it to start with {} | \
                 received: {namespace}",
                credentials::TEST_NAMESPACE_PREFIX
            );
            // What `open_vault` does with these paths; it panics on a real namespace in a
            // test run, before it reads or writes an entry.
            let _ = credentials::default_store(&sandbox.options.paths.state_dir, namespace);
        }
        assert_ne!(
            first.options.paths.credential_namespace, second.options.paths.credential_namespace,
            "(credential namespaces of two daemon test sandboxes): expected them to differ"
        );
    }

    /// Under nextest the platform crate's guard must be on in the daemon's tests too, where
    /// that crate is not itself under test: it keys on `NEXTEST_RUN_ID`, which nextest sets
    /// in every test process. `cargo test` has no such variable, and a release build
    /// ignores it, so this checks nothing there. Making a store touches no entry.
    #[test]
    fn nextest_makes_the_credential_store_refuse_the_legacy_namespace() {
        if std::env::var_os("NEXTEST_RUN_ID").is_none() || !cfg!(debug_assertions) {
            return;
        }
        let state_dir = std::env::temp_dir();
        let made = std::panic::catch_unwind(|| {
            let _ = credentials::default_store(&state_dir, credentials::LEGACY_NAMESPACE);
        });
        assert!(
            made.is_err(),
            "(default_store of the legacy namespace under nextest): expected a panic | received: \
             a store"
        );
    }

    #[test]
    fn a_dropped_envelope_forgets_the_hello_key_of_its_own_namespace_only() {
        use crate::vault::quick_unlock::fake::FakeQuickUnlockSystem;

        let system = Arc::new(FakeQuickUnlockSystem::default());
        let forget = forget_in_namespace(system.clone(), "chaveiro-f17d65b429037d5c");
        forget("1f2e3d4c5b6a7980");
        let legacy = forget_in_namespace(system.clone(), "chaveiro");
        legacy("1f2e3d4c5b6a7980");
        assert_eq!(
            system.forgotten(),
            [
                "chaveiro-f17d65b429037d5c-quick-unlock-1f2e3d4c5b6a7980",
                "chaveiro-quick-unlock-1f2e3d4c5b6a7980"
            ],
            "(forgotten keys): expected one per namespace, each in its own"
        );
    }

    #[test]
    fn a_sandbox_that_finds_no_session_says_which_namespace_it_looked_in() {
        let logged_out = crate::vault::VaultState::LoggedOut { reason: None };
        let locked = crate::vault::VaultState::Locked {
            email: "ana@example.com".to_owned(),
            login_required: false,
        };
        let note = empty_namespace_note(
            "https://vault.example.com",
            "chaveiro-f17d65b429037d5c",
            &logged_out,
            "`chaveiro vault login --vault work`",
        )
        .expect("(note): expected a line for a derived namespace with no session");
        assert!(
            note.contains("chaveiro-f17d65b429037d5c") && note.contains("chaveiro vault login"),
            "(note): expected the namespace and the login command | received: {note}"
        );
        assert_eq!(
            empty_namespace_note("https://vault.example.com", "chaveiro", &logged_out, ""),
            None,
            "(legacy namespace, logged out): expected no note"
        );
        assert_eq!(
            empty_namespace_note(
                "https://vault.example.com",
                "chaveiro-f17d65b429037d5c",
                &locked,
                ""
            ),
            None,
            "(derived namespace, session found): expected no note"
        );
    }

    #[test]
    fn daemon_lists_and_signs_over_its_endpoint_and_records_the_signature() {
        let sandbox = Sandbox::new("sign", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();

        let keys = listed_keys(&sandbox.request(&[11]));
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].1, "work");

        // A file signature, as `ssh-keygen -Y sign` asks for.
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
        let mut sign = Vec::new();
        Writer::new(&mut sign).u8(13).string(&keys[0].0).string(&data).u32(0);
        let reply = sandbox.request(&sign);
        assert_eq!(reply[0], 14, "(reply): expected SIGN_RESPONSE 14 | received: {reply:?}");

        // The key is retained now, so a second signature needs no prompter at all.
        assert_eq!(sandbox.request(&sign)[0], 14);
        assert_eq!(daemon.agent().statuses().len(), 1);

        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        let lines: Vec<&str> = audit.lines().collect();
        assert_eq!(lines.len(), 2, "received: {audit}");
        assert!(
            lines[0].contains(r#""action":"sign","outcome":"allowed""#),
            "received: {}",
            lines[0]
        );
        assert!(lines[0].contains(r#""approval":"passphrase""#), "received: {}", lines[0]);
        assert!(lines[0].contains(r#""purpose":"signature file""#), "received: {}", lines[0]);
        assert!(lines[0].contains(r#""origin":"local""#), "received: {}", lines[0]);
        assert!(lines[1].contains(r#""approval":"none""#), "received: {}", lines[1]);
    }

    pub(crate) const VAULT_SECTION: &str = "\n[vault]\nserver = \"https://vault.example.com\"\n";

    /// A `[vault]` that is a database file. The tests put an account in its place.
    pub(crate) const KEEPASS_VAULT_SECTION: &str =
        "\n[vault]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n";

    /// Starts a daemon whose vault is `account` and whose prompter follows `script`.
    pub(crate) fn start_with_vault(
        sandbox: &Sandbox,
        script: &str,
        account: impl VaultAccount + 'static,
    ) -> Daemon {
        start_with_vault_and_window(sandbox, script, account, None)
    }

    /// Like [`start_with_vault`], with the window started by `window_launcher`.
    pub(crate) fn start_with_vault_and_window(
        sandbox: &Sandbox,
        script: &str,
        account: impl VaultAccount + 'static,
        window_launcher: Option<Box<dyn WindowLauncher>>,
    ) -> Daemon {
        let replacements = Replacements {
            approver: scripted(script),
            vault_account: Some(Box::new(account)),
            window_launcher,
            ..Replacements::default()
        };
        Daemon::start_replacing(&sandbox.options, replacements).unwrap()
    }

    /// The clock of the idle lock in a test: it stays at the moment it was made until the
    /// test moves it, so the vault cannot lock before the test has looked at it unlocked.
    struct HeldIdleClock {
        now: Mutex<Instant>,
    }

    impl HeldIdleClock {
        fn new() -> Arc<Self> {
            Arc::new(Self { now: Mutex::new(Instant::now()) })
        }

        fn advance(&self, by: Duration) {
            *self.now.lock().unwrap() += by;
        }
    }

    impl Clock for HeldIdleClock {
        fn now(&self) -> Instant {
            *self.now.lock().unwrap()
        }
    }

    /// Like [`start_with_vault`], with the idle lock reading `clock`.
    fn start_with_vault_and_idle_clock(
        sandbox: &Sandbox,
        script: &str,
        account: impl VaultAccount + 'static,
        clock: Arc<HeldIdleClock>,
    ) -> Daemon {
        let replacements = Replacements {
            approver: scripted(script),
            vault_account: Some(Box::new(account)),
            idle_clock: Some(clock),
            ..Replacements::default()
        };
        Daemon::start_replacing(&sandbox.options, replacements).unwrap()
    }

    pub(crate) fn sign_a_file_with(sandbox: &Sandbox, key_blob: &[u8]) -> Vec<u8> {
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
        let mut sign = Vec::new();
        Writer::new(&mut sign).u8(13).string(key_blob).string(&data).u32(0);
        sandbox.request(&sign)
    }

    #[test]
    fn a_vault_key_signs_after_the_master_password_and_then_follows_its_own_policy() {
        let config = format!("{}{VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new("vault-sign", &config);
        // The item asks for nothing more once the vault is unlocked.
        let carried = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
        let account = FakeVaultAccount::locked().with_key("item-1", "deploy", carried);
        let daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
        let vault_key = || daemon.agent().statuses().into_iter().find(|key| key.name == "deploy");

        let keys = listed_keys(&sandbox.request(&[11]));
        let names: Vec<&str> = keys.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(names, ["work", "deploy"]);
        // Listed from a locked vault: the cautious default, whatever the item says.
        let listed = vault_key().unwrap();
        assert_eq!(listed.kind, chaveiro_prompt_proto::KeySource::Vault);
        assert_eq!(listed.state, KeyState::Locked);
        assert_eq!(listed.policy, KeyPolicy::vault_default());

        let reply = sign_a_file_with(&sandbox, &keys[1].0);
        assert_eq!(reply[0], 14, "(reply): expected SIGN_RESPONSE 14 | received: {reply:?}");
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(audit.contains(r#""approval":"master-password""#), "received: {audit}");
        assert!(audit.contains(r#""subject":"deploy""#), "received: {audit}");

        // The whole vault is unlocked now, and the list is rebuilt with the item's policy.
        wait_until("the key list rebuilt after the unlock", || {
            vault_key().is_some_and(|key| key.policy.gate == Gate::None)
        });
        assert_eq!(vault_key().unwrap().state, KeyState::Unlocked { remaining: None });
        assert_eq!(sign_a_file_with(&sandbox, &keys[1].0)[0], 14);
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(
            audit.lines().last().unwrap().contains(r#""approval":"none""#),
            "received: {audit}"
        );

        // Locking the vault takes the key and its policy back.
        assert!(daemon.state.default_vault().unwrap().service.lock("test"));
        wait_until("the key list rebuilt after the lock", || {
            vault_key().is_some_and(|key| key.policy == KeyPolicy::vault_default())
        });
        assert_eq!(vault_key().unwrap().state, KeyState::Locked);
    }

    #[test]
    fn an_unlocked_vault_syncs_by_itself_and_serves_what_the_server_holds() {
        let config = format!("{}{VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new("vault-sync-on-unlock", &config);
        let account =
            FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
        let server = account.server();
        // Since the device last saw the vault, the item was replaced by another one.
        server.hold_only_the_rsa_key("item-2", "backup", KeyPolicy::vault_default());
        let daemon = start_with_vault(&sandbox, "deny", account);
        let served = || -> Vec<String> {
            daemon.agent().statuses().into_iter().map(|key| key.name).collect()
        };

        // A locked vault is never synced: there are no keys to check the answer against.
        assert_eq!(served(), ["work", "deploy"]);
        assert_eq!(server.syncs_started(), 0);

        let vault = daemon.state.default_vault().unwrap();
        vault.service.prove_password(MASTER_PASSWORD).unwrap();

        wait_until("the keys the sync after the unlock brought", || served() == ["work", "backup"]);
        assert_eq!(server.fetches(), 1);
    }

    #[test]
    fn an_unlocked_vault_nobody_uses_is_locked_when_its_time_is_up() {
        let minute = Duration::from_secs(60);
        let cases = [
            // A locked vault has nothing to time, whatever the setting.
            (false, 99 * minute, Some(15 * minute), IdleStep::WaitForChange),
            (false, 99 * minute, None, IdleStep::WaitForChange),
            // `lock_after = "never"`: only a reload can change that.
            (true, 99 * minute, None, IdleStep::LookAgainIn(IDLE_LOOK_INTERVAL)),
            (true, 15 * minute, Some(15 * minute), IdleStep::Lock),
            (true, 16 * minute, Some(15 * minute), IdleStep::Lock),
            // Twenty seconds left: look again exactly then.
            (
                true,
                15 * minute - Duration::from_secs(20),
                Some(15 * minute),
                IdleStep::LookAgainIn(Duration::from_secs(20)),
            ),
            // Far from it: look again soon enough to notice a shorter setting.
            (true, minute, Some(15 * minute), IdleStep::LookAgainIn(IDLE_LOOK_INTERVAL)),
        ];
        for (unlocked, idle, lock_after, expected) in cases {
            assert_eq!(
                idle_step(unlocked, idle, lock_after),
                expected,
                "(unlocked {unlocked}, idle {idle:?}, lock_after {lock_after:?})"
            );
        }
    }

    #[test]
    fn the_daemon_locks_a_vault_left_unused_and_records_why() {
        let config = format!("{}{VAULT_SECTION}lock_after = \"1s\"\n", config_with_key("work"));
        let sandbox = Sandbox::new("vault-idle-lock", &config);
        let account =
            FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
        let clock = HeldIdleClock::new();
        let daemon = start_with_vault_and_idle_clock(&sandbox, "deny", account, Arc::clone(&clock));
        let vault = daemon.state.default_vault().unwrap();
        assert_eq!(daemon.state.vault_lock_after("default"), Some(Duration::from_secs(1)));

        vault.service.prove_password(MASTER_PASSWORD).unwrap();
        assert!(vault.service.state().is_unlocked());

        clock.advance(Duration::from_secs(3600));
        wait_until("the idle vault locked", || !vault.service.state().is_unlocked());
        // The record is written right after the lock it describes.
        let audit = || fs::read_to_string(sandbox.options.paths.audit_log()).unwrap_or_default();
        wait_until("the record of the lock", || audit().contains(r#""action":"lock""#));
        let audit = audit();
        let record = audit.lines().last().unwrap();
        assert!(record.contains(r#""action":"lock""#), "received: {record}");
        assert!(record.contains(r#""reason":"idle""#), "received: {record}");
        assert!(record.contains(r#""subject":"ana@example.com""#), "received: {record}");
        wait_until("the key list rebuilt after the lock", || {
            daemon.agent().statuses().iter().all(|key| key.state == KeyState::Locked)
        });

        // `never` keeps it; without the section the vault opened at start gets the default.
        sandbox.write_config(&format!(
            "{}{VAULT_SECTION}lock_after = \"never\"\n",
            config_with_key("work")
        ));
        apply_the_file(&daemon.state);
        assert_eq!(daemon.state.vault_lock_after("default"), None);
        sandbox.write_config(&config_with_key("work"));
        apply_the_file(&daemon.state);
        assert_eq!(daemon.state.vault_lock_after("default"), Some(VaultConfig::DEFAULT_LOCK_AFTER));
    }

    #[test]
    fn the_idle_lock_of_a_keepass_database_ends_the_session_its_secrets_are_sealed_in() {
        let config =
            format!("{}{KEEPASS_VAULT_SECTION}lock_after = \"1s\"\n", config_with_key("work"));
        let sandbox = Sandbox::new("keepass-idle-sealed", &config);
        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-kdbx/tests/fixtures");
        let database = sandbox.options.home.join("work.kdbx");
        fs::copy(fixtures.join("kdbx4-aes-kdf-aes.kdbx"), &database).unwrap();
        let location = KeePassLocation { database, key_file: None, accept_weak_kdf: false };
        let mut account = KeePassAccount::open(location, &sandbox.options.paths.cache_dir);
        account.unlock("fixture-password").unwrap();
        let probe = account.sealing_probe().expect("(unlocked database): expected a probe");
        // Held still: under load, starting the daemon can take longer than the timeout.
        let clock = HeldIdleClock::new();
        let daemon = start_with_vault_and_idle_clock(&sandbox, "deny", account, Arc::clone(&clock));
        let vault = daemon.state.default_vault().unwrap();
        assert!(vault.service.state().is_unlocked());
        assert!(probe.unseal().is_ok(), "(before the timeout): expected the value to open");

        clock.advance(Duration::from_secs(3600));
        wait_until("the idle database locked", || !vault.service.state().is_unlocked());
        let error = probe.unseal().unwrap_err();
        assert!(
            matches!(error, chaveiro_core::seal::SealError::SessionEnded { .. }),
            "(sealed value after the vault's timeout): expected SessionEnded | received: {error}"
        );
    }

    #[test]
    fn a_session_event_locks_the_vault_when_its_section_or_one_of_its_keys_says_so() {
        let config = format!(
            "{}{VAULT_SECTION}lock_after = \"never\"\nrelock_on = [\"screen-lock\"]\n",
            config_with_key("work")
        );
        let sandbox = Sandbox::new("vault-session-lock", &config);
        // The item asks for more than the section: it also goes on suspend.
        let carried =
            KeyPolicy { relock_on: [RelockEvent::Suspend].into(), ..KeyPolicy::vault_default() };
        let account = FakeVaultAccount::locked().with_key("item-1", "deploy", carried);
        let daemon = start_with_vault(&sandbox, "deny", account);
        let vault = daemon.state.default_vault().unwrap();
        let unlock = || {
            vault.service.prove_password(MASTER_PASSWORD).unwrap();
            // The item's policy is known once the list is rebuilt from the open vault.
            wait_until("the key list rebuilt after the unlock", || {
                daemon.agent().statuses().iter().any(|key| !key.policy.relock_on.is_empty())
            });
        };
        let last_audit_record = || {
            let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
            audit.lines().last().unwrap_or_default().to_owned()
        };

        unlock();
        // Nothing names these two.
        on_session_event(&daemon.state, SessionEvent::Ending);
        on_session_event(&daemon.state, SessionEvent::Unlocked);
        assert!(vault.service.state().is_unlocked());

        on_session_event(&daemon.state, SessionEvent::Locked);
        assert!(!vault.service.state().is_unlocked(), "(screen lock): expected the vault locked");
        assert!(last_audit_record().contains(r#""reason":"screen-lock""#));

        unlock();
        on_session_event(&daemon.state, SessionEvent::Suspending);
        assert!(!vault.service.state().is_unlocked(), "(suspend): expected the vault locked");
        assert!(last_audit_record().contains(r#""reason":"suspend""#));
    }

    /// #208: a `[vault]` that names no `relock_on` locks on a screen lock and on suspend;
    /// with `relock_on = []`, and a key item that turns its events off too, it stays open.
    #[test]
    fn a_vault_without_relock_on_locks_with_the_system_and_an_empty_list_keeps_it_open() {
        for (case, relock_line, stays_open) in
            [("left out", "", false), ("relock_on = []", "relock_on = []\n", true)]
        {
            let config = format!("{VAULT_SECTION}lock_after = \"never\"\n{relock_line}");
            let label = if stays_open { "vault-relock-none" } else { "vault-relock-default" };
            let sandbox = Sandbox::new(label, &config);
            // The key item turns its own events off, so only the section decides.
            let carried = KeyPolicy { relock_on: BTreeSet::new(), ..KeyPolicy::vault_default() };
            let account = FakeVaultAccount::locked().with_key("item-1", "deploy", carried);
            let daemon = start_with_vault(&sandbox, "deny", account);
            let vault = daemon.state.default_vault().unwrap();
            for event in [SessionEvent::Locked, SessionEvent::Suspending] {
                vault.service.prove_password(MASTER_PASSWORD).unwrap();
                // Until the list is rebuilt from the open vault, the key has the cautious
                // policy of a locked one.
                wait_until("the key list rebuilt after the unlock", || {
                    daemon
                        .agent()
                        .statuses()
                        .iter()
                        .any(|key| key.name == "deploy" && key.policy.relock_on.is_empty())
                });
                on_session_event(&daemon.state, event);
                let open = vault.service.state().is_unlocked();
                assert_eq!(
                    open, stays_open,
                    "(vault relock_on {case}, {event:?}): expected open = {stays_open} | received: {open}"
                );
            }
        }
    }

    /// Regression (review of #33): a screen lock while a login was on the network found
    /// the vault locked and did nothing; the login then unlocked it behind the lock.
    #[test]
    fn a_screen_lock_during_a_login_leaves_the_vault_locked_once_it_comes_back() {
        let config =
            format!("{VAULT_SECTION}lock_after = \"never\"\nrelock_on = [\"screen-lock\"]\n");
        let sandbox = Sandbox::new("vault-session-lock-login", &config);
        let account = FakeVaultAccount::locked().with_login_required();
        let server = account.server();
        let daemon = start_with_vault(&sandbox, "deny", account);
        let vault = daemon.state.default_vault().unwrap();

        crate::vault::tests::login_with_meanwhile(&vault.service, &server, || {
            on_session_event(&daemon.state, SessionEvent::Locked);
        })
        .unwrap();

        assert_eq!(
            vault.service.state(),
            crate::vault::VaultState::Locked {
                email: "ana@example.com".into(),
                login_required: false
            },
            "(screen lock during the login): expected the login applied and the vault locked"
        );
        // Regression (#34): the lock the login applied is recorded with its cause, as the
        // login's own caller does once it has recorded the login.
        commands::record_lock_applied_by_login(&daemon.state, vault);
        let lock_recorded = || {
            fs::read_to_string(sandbox.options.paths.audit_log()).unwrap_or_default().lines().any(
                |line| {
                    line.contains(r#""action":"lock","outcome":"allowed","reason":"screen-lock""#)
                        && line.contains(r#""subject":"ana@example.com""#)
                },
            )
        };
        wait_until("the record of the screen lock the login applied", lock_recorded);
    }

    #[test]
    fn a_sync_is_due_when_asked_for_or_when_the_interval_passed() {
        let (ask, wake) = mpsc::channel();
        let never = Duration::from_secs(3600);

        // Asked three times while nobody looked: one sync, and nothing left to wake it.
        for _ in 0..3 {
            ask.send(()).unwrap();
        }
        assert!(sync_is_due(&wake, never));
        assert!(wake.try_recv().is_err(), "(requests): expected all of them taken as one");

        // Nobody asks: the interval decides.
        let started = Instant::now();
        assert!(sync_is_due(&wake, Duration::from_millis(30)));
        assert!(started.elapsed() >= Duration::from_millis(30));

        drop(ask);
        assert!(!sync_is_due(&wake, never), "(no vault left to ask): expected the loop to end");
    }

    /// A follower that records what was asked of it, and can make a change while it
    /// rebuilds.
    #[derive(Default)]
    struct RecordingFollower {
        asked: Vec<String>,
        during_rebuild: Option<(mpsc::Sender<VaultChange>, VaultChange)>,
    }

    impl ChangeFollower for RecordingFollower {
        fn rebuild_keys(&mut self) {
            self.asked.push("rebuild".to_owned());
            if let Some((changes, change)) = self.during_rebuild.take() {
                changes.send(change).unwrap();
            }
        }

        fn pass_on(&mut self, change: VaultChange) {
            self.asked.push(format!("{change:?}"));
        }
    }

    #[test]
    fn changes_that_wait_together_share_one_build_of_the_key_list() {
        use VaultChange::{Locked, Replaced, SyncFailed, Unlocked};

        let (changed, changes) = mpsc::channel();
        for change in [Unlocked, Replaced, SyncFailed, Locked] {
            changed.send(change).unwrap();
        }
        // One made during the rebuild is not in that key list: it takes one of its own.
        let mut follower = RecordingFollower {
            during_rebuild: Some((changed.clone(), Replaced)),
            ..RecordingFollower::default()
        };
        drop(changed);
        follow_changes(&changes, &mut follower);
        assert_eq!(
            follower.asked,
            ["rebuild", "Unlocked", "Replaced", "SyncFailed", "Locked", "rebuild", "Replaced"]
        );

        let (changed, changes) = mpsc::channel();
        changed.send(SyncFailed).unwrap();
        drop(changed);
        let mut follower = RecordingFollower::default();
        follow_changes(&changes, &mut follower);
        assert_eq!(follower.asked, ["SyncFailed"], "(failed sync): expected no rebuild");
    }

    #[test]
    fn a_keepass_database_unlocks_and_its_keys_sign_through_the_agent() {
        let config = format!("{}{KEEPASS_VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new("keepass-sign", &config);
        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-kdbx/tests/fixtures");
        let database = sandbox.options.home.join("work.kdbx");
        fs::copy(fixtures.join("kdbx4-aes-kdf-aes.kdbx"), &database).unwrap();
        // No account in the vault's place: the daemon opens what the configuration names.
        let replacements = Replacements {
            approver: scripted("secret:fixture-password"),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let vault = daemon.state.default_vault().unwrap();
        assert_eq!(vault.kind, chaveiro_proto::VaultKind::Keepass);
        // A file has no account to log in to, and is written back.
        assert!(!vault.service.capabilities().login && vault.service.capabilities().write);
        let names = || -> Vec<String> {
            listed_keys(&sandbox.request(&[11])).into_iter().map(|(_, name)| name).collect()
        };
        // Never unlocked on this device: the database says nothing of its keys yet.
        assert_eq!(names(), ["work"]);

        let mut control = sandbox.control();
        match control.call(&chaveiro_proto::Request::VaultUnlock).unwrap() {
            chaveiro_proto::Response::Vault(status) => {
                assert_eq!(status.state, chaveiro_proto::VaultState::Unlocked);
                assert_eq!(status.account.as_deref(), Some("work.kdbx"));
                assert!(
                    status.synced_seconds_ago.is_some_and(|seconds| seconds < 60),
                    "(age of the reading): expected the unlock's | received: {:?}",
                    status.synced_seconds_ago
                );
                assert!(
                    matches!(
                        status.warnings.as_slice(),
                        [chaveiro_proto::VaultWarning::KdfWeak { .. }]
                    ),
                    "(warnings): expected AES-KDF named weak | received: {:?}",
                    status.warnings
                );
            }
            other => panic!("(vault-unlock): expected the vault's status | received: {other:?}"),
        }
        wait_until("the keys of the database", || {
            names() == ["work", "Deploy key", "Encrypted deploy key"]
        });

        // Each key signs: the one whose attachment has a passphrase opens with the
        // password of its entry, and nobody is asked for it.
        let keys = listed_keys(&sandbox.request(&[11]));
        for (blob, name) in keys.iter().skip(1) {
            let reply = sign_a_file_with(&sandbox, blob);
            assert_eq!(reply[0], 14, "({name}): expected SIGN_RESPONSE 14 | received: {reply:?}");
        }

        // Locked, the keys stay listed, and using one asks for the master password.
        assert!(vault.service.lock("test"));
        wait_until("the keys locked", || {
            daemon.agent().statuses().iter().skip(1).all(|key| key.state == KeyState::Locked)
        });
        assert_eq!(names(), ["work", "Deploy key", "Encrypted deploy key"]);
        assert_eq!(sign_a_file_with(&sandbox, &keys[1].0)[0], 14);
        assert!(vault.service.state().is_unlocked());

        // KeePassXC saves the database again: the daemon reads it by itself, with the
        // key it holds, and goes on serving.
        // The reading is dated to the second: the save comes in a later one. Whichever
        // looks first reads the file, the daemon's own watch or the look asked for here.
        let read_before = vault.service.last_sync();
        thread::sleep(Duration::from_millis(1100));
        fs::copy(fixtures.join("kdbx4-aes-kdf-aes-resaved.kdbx"), &database).unwrap();
        wait_until("the saved file read again", || {
            commands::sync_unattended(vault);
            vault.service.last_sync() > read_before
        });
        assert_eq!(vault.service.sync_problem(), None);
        assert_eq!(sign_a_file_with(&sandbox, &keys[2].0)[0], 14);
    }

    #[test]
    fn a_database_that_is_not_there_is_unavailable_and_nobody_is_told_to_log_in() {
        let config = format!("{}{KEEPASS_VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new("keepass-missing", &config);
        let replacements = Replacements {
            approver: scripted("secret:fixture-password"),
            ..Replacements::default()
        };
        let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let mut control = sandbox.control();

        match control.call(&chaveiro_proto::Request::VaultStatus).unwrap() {
            chaveiro_proto::Response::Vault(status) => {
                assert_eq!(status.state, chaveiro_proto::VaultState::LoggedOut);
                assert!(
                    status.reason.as_deref().is_some_and(|reason| reason.starts_with("(database ")),
                    "(reason): expected the file named | received: {:?}",
                    status.reason
                );
                assert!(!status.supports.login && status.supports.quick_unlock);
            }
            other => panic!("(vault-status): expected the status | received: {other:?}"),
        }
        for request in [
            chaveiro_proto::Request::VaultUnlock,
            chaveiro_proto::Request::VaultItems { search: None, prompt: true },
        ] {
            match control.call(&request) {
                Err(chaveiro_proto::CallError::Refused(error)) => {
                    assert_eq!(error.code, ErrorCode::VaultLoggedOut);
                    assert!(
                        error.message.contains("expected a vault that can be read to ")
                            && error.message.contains("received: (database ")
                            && !error.message.contains("logged"),
                        "({}): expected the unread file named and no login | received: {}",
                        request.name(),
                        error.message
                    );
                }
                other => panic!("({}): expected a refusal | received: {other:?}", request.name()),
            }
        }

        // The file comes back: the next request finds it, with no restart.
        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-kdbx/tests/fixtures");
        fs::copy(fixtures.join("kdbx4-aes-kdf-aes.kdbx"), sandbox.options.home.join("work.kdbx"))
            .unwrap();
        match control.call(&chaveiro_proto::Request::VaultUnlock).unwrap() {
            chaveiro_proto::Response::Vault(status) => {
                assert_eq!(status.state, chaveiro_proto::VaultState::Unlocked);
                assert_eq!(status.ssh_keys, 2);
            }
            other => panic!("(vault-unlock): expected the vault's status | received: {other:?}"),
        }
    }

    #[test]
    fn a_vault_that_watches_its_source_reads_it_again_when_it_changes_and_not_before() {
        let config = format!("{}{KEEPASS_VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new("vault-watched-source", &config);
        let account =
            FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
        let server = account.server();
        let watch = Arc::new(FakeNewerCopyWatch::default());
        let daemon = start_with_vault(
            &sandbox,
            "deny",
            ReadOnlyFakeAccount::new(account).watched_by(&watch),
        );
        let served = || -> Vec<String> {
            daemon.agent().statuses().into_iter().map(|key| key.name).collect()
        };
        let vault = daemon.state.default_vault().unwrap();
        assert_eq!(
            daemon.state.vault_sync_look_interval(vault),
            crate::vault::WATCHED_SOURCE_LOOK_INTERVAL
        );

        // Unlocked, and the source as it was read: the watch is asked and nothing is read.
        vault.service.prove_password(MASTER_PASSWORD).unwrap();
        wait_until("a look at the source after the unlock", || watch.looks() >= 1);
        assert_eq!(server.fetches(), 0);
        assert_eq!(served(), ["work", "deploy"]);

        // Another program replaced the key in the source.
        server.hold_only_the_rsa_key("item-2", "backup", KeyPolicy::vault_default());
        watch.announce_a_newer_copy();
        wait_until("the keys of the newer copy", || served() == ["work", "backup"]);
        assert_eq!(server.fetches(), 1);
    }

    #[test]
    fn the_sync_interval_follows_the_configuration_in_effect() {
        let config = format!("{}{VAULT_SECTION}sync_interval = \"5m\"\n", config_with_key("work"));
        let sandbox = Sandbox::new("vault-sync-interval", &config);
        let daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::locked());
        assert_eq!(daemon.state.vault_sync_interval("default"), Duration::from_secs(300));

        // The section is gone from the file; the vault opened at start is still there.
        sandbox.write_config(&config_with_key("work"));
        apply_the_file(&daemon.state);
        assert_eq!(daemon.state.vault_sync_interval("default"), VaultConfig::DEFAULT_SYNC_INTERVAL);
    }

    #[test]
    fn vault_keys_take_their_place_in_the_configured_order() {
        let config = format!(
            "[agent]\nprompter = \"{{prompter}}\"\n{VAULT_SECTION}\n\
             [keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\n\n\
             [keys.work]\npath = \"~/id_ed25519\"\ngate = \"none\"\n"
        );
        let sandbox = Sandbox::new("vault-order", &config);
        let account =
            FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
        let daemon = start_with_vault(&sandbox, "deny", account);

        let names: Vec<String> =
            daemon.agent().statuses().into_iter().map(|key| key.name).collect();
        assert_eq!(names, ["infra", "work"]);
        assert!(daemon.state.problems().is_empty(), "received: {:?}", daemon.state.problems());
    }

    #[test]
    fn a_vault_that_does_not_open_is_reported_and_the_key_files_are_served() {
        let config = format!("{}{VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new("vault-broken", &config);
        // A file where the vault's cache directory belongs.
        fs::create_dir_all(&sandbox.options.paths.cache_dir).unwrap();
        fs::write(sandbox.options.paths.cache_dir.join("vault"), b"in the way").unwrap();

        let daemon = Daemon::start_with(&sandbox.options, scripted("deny")).unwrap();

        assert_eq!(daemon.agent().statuses().len(), 1);
        let problems = daemon.state.problems();
        assert_eq!(problems.len(), 1, "received: {problems:?}");
        assert_eq!(problems[0].name, "vault");
        assert_eq!(problems[0].kind, ProblemKind::Vault);
        assert!(
            problems[0]
                .message
                .starts_with("(vault https://vault.example.com): expected to open it | received: "),
            "received: {}",
            problems[0].message
        );

        // The vault is chosen at start: a reload reports a change and keeps what it has.
        sandbox.write_config(&config_with_key("work"));
        apply_the_file(&daemon.state);
        let problems = daemon.state.problems();
        let changed = problems.iter().find(|problem| problem.name == "vault.server").unwrap();
        assert_eq!(changed.kind, ProblemKind::Agent);
        assert_eq!(
            changed.message,
            "changed to no vault; the daemon keeps https://vault.example.com until it is restarted"
        );
    }

    #[test]
    fn denied_request_fails_and_is_recorded() {
        // The approver is given, not taken from the configuration: whether this machine
        // has a graphical session must not decide the outcome.
        let sandbox = Sandbox::new("deny", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted("deny")).unwrap();
        assert_eq!(sandbox.sign_a_file(), [5]);
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(
            audit.contains(r#""outcome":"denied","reason":"user-denied""#),
            "received: {audit}"
        );
    }

    #[test]
    fn a_security_key_signs_through_the_authenticator_the_daemon_was_given() {
        use chaveiro_ssh::security_key::FLAG_USER_PRESENCE_REQUIRED;
        use chaveiro_ssh::security_key::testing::ScriptedAuthenticator;

        let sandbox = Sandbox::new(
            "security-key",
            "[keys.fido]\nsource = \"security-key\"\npath = \"~/id_fido_sk\"\ngate = \"none\"\n",
        );
        let device = Arc::new(ScriptedAuthenticator::ed25519());
        let key_file = sandbox.options.home.join("id_fido_sk");
        fs::write(&key_file, device.key_file_text(FLAG_USER_PRESENCE_REQUIRED)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let replacements = Replacements {
            approver: headless(),
            authenticator: Some(Arc::clone(&device) as Arc<dyn Authenticator>),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();

        assert_eq!(sandbox.sign_a_file()[0], 14, "(security key): expected a signature");

        assert_eq!(
            device.seen().len(),
            1,
            "(authenticator the daemon was given): expected the one signature asked of it"
        );
        let problems = daemon.state.problems();
        assert!(problems.is_empty(), "(problems): expected none | received: {problems:?}");
    }

    #[test]
    fn request_is_refused_without_a_dialog_when_there_is_no_session_to_show_one_in() {
        let sandbox = Sandbox::new("headless", &config_with_key("work"));
        let headless = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Absent),
        )
        .with_arguments(vec![PASSPHRASE_SCRIPT.to_owned()]);
        let _daemon = Daemon::start_with(&sandbox.options, Some(Box::new(headless))).unwrap();
        assert_eq!(sandbox.sign_a_file(), [5]);
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(
            audit.contains(r#""outcome":"refused","reason":"no-prompter""#),
            "received: {audit}"
        );
    }

    #[test]
    fn stop_wipes_the_keys_and_reports_why_the_daemon_ended() {
        let sandbox = Sandbox::new("stop", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        assert_eq!(sandbox.sign_a_file()[0], 14);
        let agent = Arc::clone(daemon.agent());
        assert!(matches!(agent.statuses()[0].state, KeyState::Unlocked { .. }));

        daemon.state.request_stop(StopReason::Requested);
        let reason = daemon.wait();
        assert!(matches!(reason, StopReason::Requested), "received: {reason}");
        assert_eq!(agent.statuses()[0].state, KeyState::Locked);
        for endpoint in [&sandbox.options.paths.agent, &sandbox.options.paths.control] {
            if let Endpoint::UnixSocket(path) = endpoint {
                assert!(!path.exists(), "(socket {}): expected it removed", path.display());
            }
        }
    }

    #[test]
    fn a_termination_request_stops_the_daemon_like_a_stop_command() {
        let sandbox = Sandbox::new("terminated", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        assert_eq!(sandbox.sign_a_file()[0], 14);
        let agent = Arc::clone(daemon.agent());
        let stopper = daemon.stopper();

        // As the termination listener does, from a thread of its own. A second request
        // while the first is being served changes nothing.
        thread::spawn(move || {
            stopper.stop(StopReason::Terminated(Termination::Terminate));
            stopper.stop(StopReason::Terminated(Termination::Interrupt));
        })
        .join()
        .unwrap();
        let reason = daemon.wait();

        assert!(
            matches!(reason, StopReason::Terminated(Termination::Terminate)),
            "expected the first request | received: {reason}"
        );
        assert_eq!(agent.statuses()[0].state, KeyState::Locked);
        for endpoint in [&sandbox.options.paths.agent, &sandbox.options.paths.control] {
            if let Endpoint::UnixSocket(path) = endpoint {
                assert!(!path.exists(), "(socket {}): expected it removed", path.display());
            }
        }
    }

    #[test]
    fn a_stopped_daemon_frees_its_endpoints_for_the_next_one_in_the_same_process() {
        let sandbox = Sandbox::new("restart", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        // Both endpoints served a client before the stop, as in a real session.
        assert_eq!(sandbox.sign_a_file()[0], 14, "(first daemon): expected a signature");
        drop(sandbox.control().call(&chaveiro_proto::Request::Status).unwrap());

        daemon.stopper().stop(StopReason::Requested);
        let reason = daemon.wait();
        assert!(matches!(reason, StopReason::Requested), "received: {reason}");

        let restarted = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT));
        assert!(
            restarted.is_ok(),
            "(second daemon): expected to bind the endpoints the first one freed | received: {:?}",
            restarted.err()
        );
        assert_eq!(sandbox.sign_a_file()[0], 14, "(second daemon): expected a signature");
    }

    /// Found as flaky restarts in CI: `wait` returned once the serving threads ended, which
    /// can be before the close releases the socket's lock, and the next daemon in the same
    /// process was "already running". Release removes the lock file before it unlocks, so
    /// a lock file left after `wait` is a lock maybe still held.
    #[cfg(unix)]
    #[test]
    fn a_stopped_daemon_has_released_its_socket_locks_when_wait_returns() {
        let sandbox = Sandbox::new("wait-releases", &config_with_key("work"));
        for round in 1..=20 {
            let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT))
                .unwrap_or_else(|error| {
                    panic!(
                        "(start, round {round}): expected the endpoints free | received: {error}"
                    )
                });
            daemon.stopper().stop(StopReason::Requested);
            drop(daemon.wait());
            for endpoint in [&sandbox.options.paths.agent, &sandbox.options.paths.control] {
                if let Endpoint::UnixSocket(path) = endpoint {
                    let mut lock = path.clone().into_os_string();
                    lock.push(".lock");
                    let lock = PathBuf::from(lock);
                    assert!(
                        !lock.exists(),
                        "(lock {}, round {round}): expected it released when wait returns | \
                         received: still there",
                        lock.display()
                    );
                }
            }
        }
    }

    /// A listener thread whose accept never wakes: it runs until the test releases it.
    fn never_ending_listener_thread() -> (thread::JoinHandle<()>, mpsc::Sender<()>) {
        let (release, released) = mpsc::channel::<()>();
        // Ends with an error once the sender is dropped; nothing is ever sent.
        (thread::spawn(move || while released.recv().is_ok() {}), release)
    }

    #[test]
    fn a_listener_thread_that_never_ends_does_not_hold_the_stop_past_the_budget() {
        let (stuck, release) = never_ending_listener_thread();
        let quick = thread::spawn(|| {});
        let budget = Duration::from_millis(200);

        let started = Instant::now();
        let left_behind =
            join_within(vec![("stuck-listener", stuck), ("quick-listener", quick)], budget);
        let waited = started.elapsed();

        assert_eq!(left_behind, ["stuck-listener"], "(left behind): expected the stuck one only");
        assert!(
            waited >= budget && waited < Duration::from_secs(5),
            "(join): expected to give up after {budget:?} | received: after {waited:?}"
        );
        drop(release);
    }

    #[test]
    fn stop_reasons_say_what_happened() {
        assert_eq!(StopReason::Requested.to_string(), "stop requested over the control channel");
        assert_eq!(
            StopReason::Terminated(Termination::Terminate).to_string(),
            "asked to terminate"
        );
        let failed = StopReason::ListenerFailed {
            listener: "agent-listener",
            error: io::Error::other("pipe closed"),
        };
        assert_eq!(
            failed.to_string(),
            "(agent-listener): expected to keep accepting connections | received: pipe closed"
        );
    }

    #[test]
    fn second_daemon_on_the_same_endpoints_reports_the_first() {
        let sandbox = Sandbox::new("twice", &config_with_key("deny"));
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        let error = Daemon::start(&sandbox.options).unwrap_err();
        assert!(matches!(error, StartError::AlreadyRunning(_)), "received: {error}");
        assert!(error.to_string().contains("already running"));
    }

    #[test]
    fn a_pipe_name_in_use_is_an_agent_only_where_an_agent_holds_it_or_the_control_pipe() {
        let endpoint = Endpoint::NamedPipe("held-agent".to_owned());
        let control = Endpoint::NamedPipe("held-control".to_owned());
        let held_by = |program: Option<&str>| {
            program.map(|program| PipeHolder {
                process_id: 41,
                program: (!program.is_empty()).then(|| program.to_owned()),
            })
        };
        let outcome = |holder: Option<&str>, on_control: Option<&str>| {
            let holder_of =
                |asked: &Endpoint| held_by(if *asked == endpoint { holder } else { on_control });
            name_in_use(&endpoint, &control, &holder_of, "own.exe")
        };
        for (holder, on_control) in [
            (Some("chaveiro-agent.exe"), None),
            (Some("Chaveiro-Agent.EXE"), None),
            (Some("own.exe"), None),
            (None, Some("chaveiro-agent.exe")),
            (Some("other.exe"), Some("chaveiro-agent.exe")),
        ] {
            let error = outcome(holder, on_control);
            assert!(
                matches!(error, StartError::AlreadyRunning(_)),
                "({holder:?}, control {on_control:?}): expected an agent | received: {error}"
            );
        }
        for (holder, on_control, named) in [
            (Some("other.exe"), None, "other.exe (PID 41)"),
            (Some("other.exe"), Some("other.exe"), "other.exe (PID 41)"),
            (Some(""), None, "the program with PID 41"),
            (None, None, "another program"),
        ] {
            assert_eq!(
                outcome(holder, on_control).to_string(),
                format!(
                    "(agent endpoint {endpoint}): expected it to be free | received: held by \
                     {named}"
                )
            );
        }
    }

    #[cfg(windows)]
    fn config_with_openssh_pipe(on: bool) -> String {
        config_with_key("work").replace("[agent]\n", &format!("[agent]\nopenssh_pipe = {on}\n"))
    }

    /// The keys listed to a client of `endpoint`, or why it cannot be reached.
    #[cfg(windows)]
    fn keys_listed_on(endpoint: &Endpoint) -> io::Result<Vec<String>> {
        keys_listed_over(&mut Stream::connect(endpoint)?)
    }

    /// The keys listed to the client at the other end of `stream`.
    #[cfg(windows)]
    fn keys_listed_over(stream: &mut Stream) -> io::Result<Vec<String>> {
        let mut frame = Vec::new();
        Writer::new(&mut frame).string(&[11]);
        stream.write_all(&frame)?;
        let mut length = [0_u8; 4];
        stream.read_exact(&mut length)?;
        let mut reply = vec![0_u8; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut reply)?;
        Ok(listed_keys(&reply).into_iter().map(|(_, comment)| comment).collect())
    }

    #[cfg(windows)]
    fn openssh_problem(sandbox: &Sandbox) -> Option<String> {
        let response = sandbox.control().call(&chaveiro_proto::Request::Status).unwrap();
        let chaveiro_proto::Response::Status(status) = response else {
            panic!("(status): expected a status | received: {response:?}");
        };
        let found = status.problems.into_iter().find(|p| p.subject == "agent.openssh_pipe");
        found.map(|problem| problem.message)
    }

    #[cfg(windows)]
    #[test]
    fn the_openssh_pipe_is_served_as_the_configuration_says_at_every_load() {
        let sandbox = Sandbox::new("openssh", &config_with_openssh_pipe(false));
        let openssh = sandbox.options.paths.openssh.clone().unwrap();
        assert!(
            openssh.to_string().ends_with("-openssh-ssh-agent")
                && openssh.to_string() != r"\\.\pipe\openssh-ssh-agent",
            "(sandbox endpoint): expected a name of its own | received: {openssh}"
        );
        let daemon = Daemon::start(&sandbox.options).unwrap();
        let off = keys_listed_on(&openssh).unwrap_err();
        assert_eq!(off.kind(), io::ErrorKind::NotFound, "(off by default): received: {off}");

        let reload = |on: bool| {
            sandbox.write_config(&config_with_openssh_pipe(on));
            sandbox.control().call(&chaveiro_proto::Request::Reload).unwrap()
        };
        reload(true);
        let own = keys_listed_on(&sandbox.options.paths.agent).unwrap();
        assert_eq!(keys_listed_on(&openssh).unwrap(), own, "(keys on the second name)");
        assert!(!own.is_empty());
        assert_eq!(openssh_problem(&sandbox), None);

        reload(false);
        let gone = keys_listed_on(&openssh).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "(turned off): received: {gone}");
        assert_eq!(keys_listed_on(&sandbox.options.paths.agent).unwrap(), own);

        reload(true);
        daemon.stopper().stop(StopReason::Requested);
        let _ = daemon.wait();
        // The name is free again: another listener takes it.
        Listener::bind(&openssh).unwrap();
    }

    /// A client that keeps its connection, as `ssh -A` does, neither goes on being served
    /// after the pipe is turned off nor keeps it from being turned on again.
    #[cfg(windows)]
    #[test]
    fn turning_the_openssh_pipe_off_ends_the_connections_it_has() {
        let sandbox = Sandbox::new("openssh-off-on", &config_with_openssh_pipe(true));
        let openssh = sandbox.options.paths.openssh.clone().unwrap();
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        let reload = |on: bool| {
            sandbox.write_config(&config_with_openssh_pipe(on));
            sandbox.control().call(&chaveiro_proto::Request::Reload).unwrap()
        };
        let mut held = Stream::connect(&openssh).unwrap();
        assert!(!keys_listed_over(&mut held).unwrap().is_empty(), "(pipe on): expected keys");

        reload(false);
        let after = keys_listed_over(&mut held);
        assert!(after.is_err(), "(client of a pipe turned off): expected it cut | {after:?}");

        // Turned on while connections of its own are still ending, more than once.
        for round in 0..3 {
            reload(true);
            assert_eq!(openssh_problem(&sandbox), None, "(turned on again, round {round})");
            let mut client = Stream::connect(&openssh).unwrap();
            assert!(!keys_listed_over(&mut client).unwrap().is_empty(), "(round {round})");
            reload(false);
        }
    }

    /// A question open for a client of the pipe closes with it: its answer has nowhere to go.
    #[cfg(windows)]
    #[test]
    fn turning_the_openssh_pipe_off_closes_the_question_open_for_its_client() {
        use crate::test_support::{DialogAnswer, PASSPHRASE, ScriptedDialog, start};

        let sandbox = Sandbox::new("openssh-off-asked", &config_with_openssh_pipe(true));
        let openssh = sandbox.options.paths.openssh.clone().unwrap();
        let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
        let daemon = start(&sandbox, &dialog);
        let key_blob = listed_keys(&sandbox.request(&[11])).remove(0).0;
        let state = Arc::clone(&daemon.state);
        let config = config_with_openssh_pipe(false);
        sandbox.write_config(&config);
        let file = fs::read_to_string(&sandbox.options.config_file).unwrap();
        dialog.while_open(move || {
            let config: Config = file.parse().unwrap();
            let compared = ComparedKeys::of(&state.keys_of(&config).entries);
            state.load(config, Some(file), &compared);
        });

        let mut stream = Stream::connect(&openssh).unwrap();
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
        let mut sign = Vec::new();
        Writer::new(&mut sign).u8(13).string(&key_blob).string(&data).u32(0);
        let mut frame = Vec::new();
        Writer::new(&mut frame).string(&sign);
        stream.write_all(&frame).unwrap();
        let answered = stream.read_exact(&mut [0_u8; 4]);

        assert!(answered.is_err(), "(request on a pipe turned off): expected no answer");
        wait_until("the record of the question", || {
            fs::read_to_string(sandbox.options.paths.audit_log())
                .is_ok_and(|audit| audit.contains(r#""reason":"cancelled""#))
        });
    }

    /// Opening the pipe may wait for its name. Signing and the status read the configuration
    /// meanwhile, and must not wait with it.
    #[cfg(windows)]
    #[test]
    fn waiting_for_the_openssh_pipe_does_not_hold_the_configuration() {
        let sandbox = Sandbox::new("openssh-wait", &config_with_openssh_pipe(false));
        let openssh = sandbox.options.paths.openssh.clone().unwrap();
        let daemon = Daemon::start(&sandbox.options).unwrap();
        // Held by this process, as by a connection that has not ended: the load waits.
        let _holder = Listener::bind(&openssh).unwrap();
        sandbox.write_config(&config_with_openssh_pipe(true));
        let state = Arc::clone(&daemon.state);
        let started = Instant::now();
        let load = thread::spawn(move || apply_the_file(&state));

        let mut longest = Duration::ZERO;
        loop {
            let asked = Instant::now();
            let on = daemon.state.config_in_effect().agent.openssh_pipe;
            longest = longest.max(asked.elapsed());
            if on {
                break;
            }
        }
        load.join().unwrap();

        let waited = started.elapsed();
        assert!(waited >= Duration::from_secs(1), "(setup): expected the load to wait: {waited:?}");
        assert!(
            longest < Duration::from_millis(500),
            "(configuration read during the wait): expected it at once | received: {longest:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn an_openssh_pipe_another_program_holds_is_a_problem_until_a_reload_finds_it_free() {
        let sandbox = Sandbox::new("openssh-held", &config_with_openssh_pipe(true));
        let openssh = sandbox.options.paths.openssh.clone().unwrap();
        let holder = Listener::bind(&openssh).unwrap();

        let _daemon = Daemon::start(&sandbox.options).unwrap();

        assert!(!keys_listed_on(&sandbox.options.paths.agent).unwrap().is_empty());
        let problem = openssh_problem(&sandbox).unwrap();
        let held = format!("(PID {})", std::process::id());
        assert!(
            problem.contains("expected it to be free | received: held by ")
                && problem.contains(&held),
            "(problem): expected the holder named | received: {problem}"
        );
        let reload = || sandbox.control().call(&chaveiro_proto::Request::Reload).unwrap();
        let chaveiro_proto::Response::Reloaded { problems, .. } = reload() else {
            panic!("(reload): expected it to load");
        };
        assert!(
            problems.iter().any(|p| p.subject == "agent.openssh_pipe"),
            "(reload problems): expected the pipe | received: {problems:?}"
        );

        drop(holder);
        reload();
        assert_eq!(openssh_problem(&sandbox), None);
        assert!(!keys_listed_on(&openssh).unwrap().is_empty());
    }

    #[test]
    fn missing_configuration_starts_an_agent_with_no_keys() {
        let sandbox = Sandbox::new("empty", "");
        fs::remove_file(&sandbox.options.config_file).unwrap();
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        assert!(listed_keys(&sandbox.request(&[11])).is_empty());
    }

    #[test]
    fn a_configuration_file_named_by_the_user_must_exist() {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-daemon-explicit-config-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let existing = directory.join("config.toml");
        fs::write(&existing, "").unwrap();
        let typo = directory.join("confg.toml");

        let error = require_config_file(&typo).unwrap_err();

        assert!(matches!(error, StartError::ConfigMissing { .. }), "received: {error}");
        assert_eq!(
            error.to_string(),
            format!(
                "(--config {}): expected a file that exists | received: no such file",
                typo.display()
            )
        );
        let accepted = require_config_file(&existing);
        fs::remove_dir_all(&directory).unwrap();
        accepted.expect("(existing --config file): expected it to be accepted");
    }

    #[test]
    #[should_panic(expected = "expected one that no other test uses")]
    fn two_sandboxes_at_once_do_not_share_a_name() {
        let _first = Sandbox::new("sandbox-twice", "");
        let _second = Sandbox::new("sandbox-twice", "");
    }

    #[test]
    fn a_relative_config_path_is_reported_from_the_root() {
        let here = std::env::current_dir().unwrap();
        assert_eq!(whole_config_path("alt.toml".into()), here.join("alt.toml"));
        assert_eq!(whole_config_path(here.join("alt.toml")), here.join("alt.toml"));
    }

    #[test]
    fn invalid_configuration_is_refused_with_every_problem_named() {
        let sandbox =
            Sandbox::new("invalid", "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\n");
        let error = Daemon::start(&sandbox.options).unwrap_err();
        assert!(matches!(error, StartError::ConfigInvalid { .. }), "received: {error}");
        assert!(error.to_string().contains("keys.work.gate"), "received: {error}");
        // Nothing was bound: a corrected configuration can start right away.
        fs::write(&sandbox.options.config_file, "").unwrap();
        Daemon::start(&sandbox.options).unwrap();
    }

    #[test]
    fn key_that_does_not_load_does_not_stop_the_daemon() {
        let config =
            "[keys.gone]\npath = \"~/no-such-file\"\n\n[keys.work]\npath = \"~/id_ed25519\"\n";
        let sandbox = Sandbox::new("partial", config);
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        let keys = listed_keys(&sandbox.request(&[11]));
        assert_eq!(keys.iter().map(|(_, name)| name.as_str()).collect::<Vec<_>>(), ["work"]);
    }

    #[test]
    fn prompter_defaults_to_the_one_beside_the_executable() {
        let home = Path::new("/home/ana");
        let bundled = prompter_program(&Config::default(), home);
        assert!(bundled.file_name().unwrap().to_str().unwrap().starts_with("chaveiro-prompt"));
        assert_eq!(bundled.parent(), std::env::current_exe().unwrap().parent());

        let configured: Config = "[agent]\nprompter = \"~/bin/my-prompter\"\n".parse().unwrap();
        assert_eq!(prompter_program(&configured, home), home.join("bin/my-prompter"));
    }

    #[test]
    fn start_errors_name_what_was_expected() {
        let path = PathBuf::from("/x/config.toml");
        let unreadable =
            StartError::ConfigUnreadable { path: path.clone(), error: io::Error::other("denied") };
        assert!(unreadable.to_string().contains("expected a readable file | received: denied"));
        let listen = StartError::Listen {
            endpoint: Endpoint::NamedPipe("p".into()),
            error: io::Error::other("no"),
        };
        assert!(listen.to_string().contains("expected to listen | received: no"));
        let audit = StartError::AuditLog { path, error: io::Error::other("full") };
        assert!(audit.to_string().contains("expected a writable file | received: full"));
        assert!(
            StartError::Thread(io::Error::other("limit")).to_string().contains("received: limit")
        );
    }
}
