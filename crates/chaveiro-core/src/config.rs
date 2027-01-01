// SPDX-License-Identifier: GPL-3.0-or-later

//! The per-user configuration file: the server, the keys and their policies.
//!
//! Loading has two steps. serde reads the TOML into raw structs that mirror the file and
//! reject unknown fields, so a typo is an error and not a silently ignored rule. Validation
//! then turns the raw values into the typed [`Config`], collecting every problem instead of
//! stopping at the first.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use chaveiro_i18n::Language;
use serde::Deserialize;
use toml::Spanned;

use crate::duration::parse_duration;
use crate::policy::{
    Gate, KeyPolicy, OriginRule, PolicyOverride, PromptMode, RelockEvent, Retention,
    parse_sign_session,
};
use crate::policy_change::{PolicySetting, settings_at_odds};
use crate::server_url_shape::{ServerUrlFault, split_server_url};
use crate::shortcut::Shortcut;

/// The exit status of `chaveiro-agent --check` for a configuration the agent refuses, with
/// which it would not start. `chaveiro update apply` reads it of the version it is about to
/// install.
pub const EXIT_CONFIGURATION_REFUSED: u8 = 4;

/// A validated configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// Agent-wide settings.
    pub agent: AgentConfig,
    /// How the agent runs its password manager window.
    pub window: WindowConfig,
    /// Whether and how the program looks for a newer release.
    pub update: UpdateConfig,
    /// The vaults, in the order of the file: one for each `[vaults.<name>]` table, or the
    /// one `[vault]` names, called [`VaultConfig::DEFAULT_NAME`]. None runs the agent with
    /// local key files only.
    pub vaults: Vec<VaultConfig>,
    /// Configured keys, in the order they appear in the file. The agent lists them to
    /// `ssh` in this order, and servers count every key offered against their attempt
    /// limit.
    pub keys: Vec<KeyConfig>,
}

impl Config {
    /// The vault called `name`.
    #[must_use]
    pub fn vault(&self, name: &str) -> Option<&VaultConfig> {
        self.vaults.iter().find(|vault| vault.name == name)
    }

    /// The vault a request that names none is for: the one called
    /// [`VaultConfig::DEFAULT_NAME`], or the only one. `None` when there is no vault, or
    /// several and none of them is the default.
    #[must_use]
    pub fn default_vault(&self) -> Option<&VaultConfig> {
        match self.vaults.as_slice() {
            [only] => Some(only),
            several => several.iter().find(|vault| vault.name == VaultConfig::DEFAULT_NAME),
        }
    }
}

/// Settings of the agent as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    /// How long an approval dialog waits. Kept under the 120 s `sshd` allows for a login.
    pub prompt_timeout: Duration,
    /// How long "allow this process" lasts.
    pub burst: Duration,
    /// A prompter to run instead of the bundled one.
    pub prompter: Option<String>,
    /// The language of the dialog and the window. `None` follows the system's.
    pub language: Option<Language>,
    /// Lets screenshots and screen sharing capture the dialog and the window. Off, they
    /// are left out of every capture where the system allows it (Windows and macOS).
    pub allow_screen_capture: bool,
    /// Also serves the pipe OpenSSH's agent has, `\\.\pipe\openssh-ssh-agent`, for the
    /// Windows programs that look for no other. Nothing on other systems.
    pub openssh_pipe: bool,
}

impl AgentConfig {
    const DEFAULT_PROMPT_TIMEOUT: Duration = Duration::from_secs(90);
    const MAX_PROMPT_TIMEOUT: Duration = Duration::from_secs(110);
    const MIN_PROMPT_TIMEOUT: Duration = Duration::from_secs(5);
    const DEFAULT_BURST: Duration = Duration::from_secs(30);
    const MAX_BURST: Duration = Duration::from_secs(300);
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            prompt_timeout: Self::DEFAULT_PROMPT_TIMEOUT,
            burst: Self::DEFAULT_BURST,
            prompter: None,
            language: None,
            allow_screen_capture: false,
            openssh_pipe: false,
        }
    }
}

/// How the agent runs its window, `chaveiro-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowConfig {
    /// The window the agent starts gets a tray icon, and closing it hides it in the tray.
    /// Without a tray to show the icon in, closing the window closes it.
    pub tray: bool,
    /// The agent starts its window when it starts, hidden in the tray. Needs `tray`.
    pub start_in_tray: bool,
    /// The system-wide shortcut that opens the window on its search field; `None` is off.
    pub shortcut: Option<Shortcut>,
    /// After the shortcut, the window offers to type a login into the program that was in
    /// front. Off by default: what is typed is keystrokes any program that reads the
    /// keyboard sees.
    pub auto_type: bool,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self { tray: true, start_in_tray: false, shortcut: None, auto_type: false }
    }
}

/// The feed an update is looked up in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdateChannel {
    /// Releases without a pre-release suffix, such as `0.2.0`.
    Stable,
    /// Every release, pre-releases such as `0.3.0-beta.1` included.
    Beta,
}

impl UpdateChannel {
    /// The channel of this build when the configuration names none. Someone who installed a
    /// pre-release is offered the next one too: on `stable` they would stay on it, faults
    /// included, until the release that ends its series.
    pub const OF_THIS_BUILD: Self = Self::of_version(env!("CARGO_PKG_VERSION"));

    /// The channel `version` is published on: a pre-release suffix (`0.2.0-beta.1`) puts it
    /// on `beta`.
    #[must_use]
    pub const fn of_version(version: &str) -> Self {
        let mut rest = version.as_bytes();
        while let [first, after @ ..] = rest {
            match first {
                b'-' => return Self::Beta,
                // What follows is build metadata, where a hyphen says nothing.
                b'+' => return Self::Stable,
                _ => rest = after,
            }
        }
        Self::Stable
    }

    /// The name the configuration, the feed and the manifest give it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }
}

impl FromStr for UpdateChannel {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "stable" => Ok(Self::Stable),
            "beta" => Ok(Self::Beta),
            other => Err(format!("expected \"stable\" or \"beta\" | received: {other:?}")),
        }
    }
}

/// When `chaveiro update apply` may be run for an update the user has not asked for by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateInstall {
    /// The user is asked, and nothing is installed without them running `update apply`.
    #[default]
    Ask,
    /// The update is installed on its own once every key is locked.
    WhenLocked,
}

impl UpdateInstall {
    /// The name the configuration gives it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::WhenLocked => "when-locked",
        }
    }
}

impl FromStr for UpdateInstall {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "ask" => Ok(Self::Ask),
            "when-locked" => Ok(Self::WhenLocked),
            other => Err(format!("expected \"ask\" or \"when-locked\" | received: {other:?}")),
        }
    }
}

/// The `[update]` table: whether the program looks for a newer release, in which feed, and
/// what it does about one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateConfig {
    /// The agent looks for an update once a day, and `chaveiro update check` does. Off, no
    /// request is made to the feed at all.
    pub check: bool,
    /// The feed to look in.
    pub channel: UpdateChannel,
    /// What happens when a newer release is found.
    pub install: UpdateInstall,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self { check: true, channel: UpdateChannel::OF_THIS_BUILD, install: UpdateInstall::Ask }
    }
}

/// Where the vault comes from: `kind` of `[vault]` and the settings only that kind has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultSource {
    /// An account on a server that speaks the Bitwarden client API: `kind = "bitwarden"`,
    /// and what a `[vault]` without `kind` means.
    Bitwarden {
        /// Base URL of the server, without a trailing slash.
        server: String,
        /// Account email, to prefill the login.
        email: Option<String>,
    },
    /// A KeePass database file: `kind = "keepass"`.
    KeePass {
        /// The `.kdbx` file as written: an absolute path, or one starting with `~/`. See
        /// [`expand_home`].
        path: String,
        /// The key file that opens it with the password or in its place, as written.
        key_file: Option<String>,
        /// Open the file even when its key derivation is below the minimum
        /// (`chaveiro_core::kdf::KdfLimits::FILE`).
        accept_weak_kdf: bool,
        /// How many copies of the database from before a change are kept; 0 makes none.
        backups: u32,
    },
}

impl VaultSource {
    /// What names the vault in messages and in the status: the server's URL, or the path
    /// of the database as the configuration writes it.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Bitwarden { server, .. } => server,
            Self::KeePass { path, .. } => path,
        }
    }

    /// What tells this source from another in a baseline of the configuration: its kind,
    /// then the database path, or the server and the account email, as the file writes
    /// them. Two vaults with the same name and another identity read different secrets.
    #[must_use]
    pub fn identity(&self) -> String {
        match self {
            Self::Bitwarden { server, email } => {
                format!("bitwarden {server} {}", email.as_deref().unwrap_or_default())
            }
            Self::KeePass { path, .. } => format!("keepass {path}"),
        }
    }

    /// What the vault reads in the words the dialogs and the terminal show, or the audit
    /// log records with [`Fit::Whole`]: the server as it is reached and the account in
    /// brackets, or the database path. See [`crate::source_words`].
    ///
    /// [`Fit::Whole`]: crate::source_words::Fit::Whole
    #[must_use]
    pub fn words(&self, fit: crate::source_words::Fit) -> String {
        match self {
            Self::Bitwarden { server, email } => {
                crate::source_words::bitwarden_source_words(server, email.as_deref(), fit)
            }
            Self::KeePass { path, .. } => crate::source_words::database_words(path, fit),
        }
    }

    /// The account email the configuration names, for a source that has accounts.
    #[must_use]
    pub fn email(&self) -> Option<&str> {
        match self {
            Self::Bitwarden { email, .. } => email.as_deref(),
            Self::KeePass { .. } => None,
        }
    }
}

/// Settings of one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultConfig {
    /// What the vault is called: the `<name>` of `[vaults.<name>]`, or
    /// [`VaultConfig::DEFAULT_NAME`] for `[vault]`.
    pub name: String,
    /// The table the file writes it in, `vault` or `vaults.<name>`, which names its
    /// settings in messages: `vault.lock_after`, `vaults.work.lock_after`.
    pub table: String,
    /// Where the vault comes from.
    pub source: VaultSource,
    /// Idle time after which the vault locks. `None` keeps it unlocked until an event or
    /// the user locks it.
    pub lock_after: Option<Duration>,
    /// Session events that lock the vault: [`RelockEvent::defaults`] when the file names
    /// none, nothing for `relock_on = []`.
    pub relock_on: BTreeSet<RelockEvent>,
    /// What a secret field read by the CLI or another IPC client requires.
    pub cli_gate: Gate,
    /// How long a copied secret stays on the clipboard.
    pub clipboard_clear: Duration,
    /// How often the vault syncs while unlocked. A source that has no server to sync
    /// with does not use it.
    pub sync_interval: Duration,
    /// How long quick unlock (Windows Hello) keeps working after the master password last
    /// opened the vault; past it, the master password is needed again.
    pub quick_unlock_max_age: Duration,
    /// Whether quick unlock works for the first unlock after the agent starts, as after a
    /// restart of the computer. When false, that unlock takes the master password.
    pub quick_unlock_after_restart: bool,
    /// Whether the Touch ID key of quick unlock also opens with the Mac's login password
    /// (`biometryCurrentSet` or `devicePasscode`). The access control is fixed inside the
    /// key, so a change takes a new enrolment. Only Touch ID has the choice: the daemon
    /// refuses it on a system whose quick unlock is Windows Hello.
    pub quick_unlock_login_password: bool,
}

impl VaultConfig {
    /// The name of the vault `[vault]` writes, and of the one a request that names no
    /// vault is for when there are several.
    pub const DEFAULT_NAME: &str = "default";
    /// How long an unlocked vault may go unused when the configuration does not say.
    pub const DEFAULT_LOCK_AFTER: Duration = Duration::from_secs(15 * 60);
    /// How many copies of a KeePass database from before a change are kept when the
    /// configuration does not say.
    pub const DEFAULT_BACKUPS: u32 = 10;
    /// The most copies the configuration may ask for.
    pub const MAX_BACKUPS: u32 = 1000;
    /// How long a copied secret stays on the clipboard when the configuration does not say.
    pub const DEFAULT_CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
    /// How often an unlocked vault syncs when the configuration does not say.
    pub const DEFAULT_SYNC_INTERVAL: Duration = Duration::from_secs(30 * 60);
    const MIN_SYNC_INTERVAL: Duration = Duration::from_secs(60);
    /// How long quick unlock works after the master password, when the configuration does
    /// not say: 14 days.
    pub const DEFAULT_QUICK_UNLOCK_MAX_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);
    /// The shortest `quick_unlock_max_age`: an hour.
    pub const MIN_QUICK_UNLOCK_MAX_AGE: Duration = Duration::from_secs(60 * 60);
    /// The longest `quick_unlock_max_age`: 90 days. Past that the master password would be
    /// typed so rarely that it is forgotten, and a stolen PIN would open the vault for
    /// months.
    pub const MAX_QUICK_UNLOCK_MAX_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);
    /// Whether quick unlock works after a restart, when the configuration does not say.
    pub const DEFAULT_QUICK_UNLOCK_AFTER_RESTART: bool = true;
    /// Whether Touch ID quick unlock also takes the Mac's login password, when the
    /// configuration does not say: no, only a fingerprint.
    pub const DEFAULT_QUICK_UNLOCK_LOGIN_PASSWORD: bool = false;
}

/// One `[keys.<name>]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyConfig {
    /// The table name, used on the command line and in the audit log.
    pub name: String,
    /// Where the key lives and the policy that applies to it.
    pub source: KeySource,
}

/// Where a configured key lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// An OpenSSH private key file on this device.
    File {
        /// Path as written, possibly starting with `~/`. See [`expand_home`].
        path: String,
        /// The key's policy.
        policy: KeyPolicy,
        /// Accept the file even when it is not passphrase-encrypted.
        allow_unencrypted: bool,
        /// Where the key's SSH user certificate is, as written: an absolute path or one
        /// starting with `~/`. `None` leaves it to the OpenSSH convention: the file
        /// `<path>-cert.pub` beside the key, when there is one.
        certificate: Option<String>,
    },
    /// An SSH key item in the vault. The synced policy comes from the item; this entry can
    /// only tighten it.
    Vault {
        /// The vault that holds the item: `vault = "<name>"`. `None` only where the file
        /// has one vault or none, and then it is that one.
        vault: Option<String>,
        /// Which item.
        selector: VaultKeySelector,
        /// The local restrictions.
        tighten: PolicyOverride,
    },
    /// A FIDO security key: an `id_*_sk` file holding the handle of a key its device keeps.
    /// The agent holds no secret for it, so only the settings that apply to a request
    /// can be set: `gate` (`none` or `confirm`), `origins`, `prompt` and `burst`.
    SecurityKey {
        /// Path of the `id_*_sk` file as written, possibly starting with `~/`. See
        /// [`expand_home`].
        path: String,
        /// The key's policy. Nothing is unlocked or kept, so its retention is `never`.
        policy: KeyPolicy,
    },
    /// An ECDSA P-256 key made in the machine's TPM (Windows and Linux). The entry holds the
    /// key's name and its public half, nothing secret, and takes the same
    /// settings as a security key: the TPM signs, so nothing is unlocked or kept.
    Tpm {
        /// The key's name in the Platform Crypto Provider on Windows, and the name of its
        /// wrapped-key file on Linux: `chaveiro-ssh-<user>-<entry>`.
        key_name: String,
        /// The public key as an `ecdsa-sha2-nistp256` OpenSSH line, the half the agent
        /// lists. A key the provider holds under that name with another public half is
        /// refused.
        public_key: String,
        /// The key's policy. Nothing is unlocked or kept, so its retention is `never`.
        policy: KeyPolicy,
    },
    /// An ECDSA P-256 key made in the Secure Enclave of this Mac (macOS only). The entry holds
    /// the wrapped blob that gives the key back to this Mac's chip and its public half, nothing
    /// secret: the blob opens nothing anywhere else. It takes the same settings as a security
    /// key: the enclave signs, so nothing is unlocked or kept. Whether a signature asks for
    /// Touch ID or the password is the key's access control, set when it was made and kept in
    /// the blob.
    SecureEnclave {
        /// The wrapped key as base64, which the enclave takes back
        /// (`kSecAttrTokenOID` of the key). The agent decodes it and bounds its size.
        blob: String,
        /// The public key as an `ecdsa-sha2-nistp256` OpenSSH line, the half the agent lists.
        /// A blob that gives another public half is refused.
        public_key: String,
        /// The key's policy. Nothing is unlocked or kept, so its retention is `never`.
        policy: KeyPolicy,
    },
}

impl KeySource {
    /// The most characters of base64 a Secure Enclave blob has in the file: 4096 bytes, the
    /// most the agent takes, as base64 with padding. The enclave's blobs are a few hundred
    /// bytes.
    pub const ENCLAVE_BLOB_MAX_CHARACTERS: usize = 5464;

    /// The prefix every TPM key name of this program has. A configuration naming a key
    /// without it would point the agent, and the key's deletion, at a key some other program
    /// made in the provider.
    pub const TPM_KEY_NAME_PREFIX: &'static str = "chaveiro-ssh-";

    /// The algorithm of a TPM or Secure Enclave key's public line.
    pub const TPM_PUBLIC_KEY_ALGORITHM: &'static str = "ecdsa-sha2-nistp256";

    /// Whether this is a vault key that the vault called `vault` holds: one naming it, or
    /// one naming none, which the file allows only beside a single vault.
    #[must_use]
    pub fn is_held_by_vault(&self, vault: &str) -> bool {
        match self {
            Self::Vault { vault: named, .. } => named.as_deref().is_none_or(|name| name == vault),
            Self::File { .. }
            | Self::SecurityKey { .. }
            | Self::Tpm { .. }
            | Self::SecureEnclave { .. } => false,
        }
    }

    /// The whole policy the entry sets, for a key whose entry is the only place its
    /// policy lives: a key file, a security key, a TPM key or a Secure Enclave key. `None` for
    /// a vault key, whose item carries the policy and whose entry can only tighten it.
    #[must_use]
    pub fn own_policy(&self) -> Option<&KeyPolicy> {
        match self {
            Self::File { policy, .. }
            | Self::SecurityKey { policy, .. }
            | Self::Tpm { policy, .. }
            | Self::SecureEnclave { policy, .. } => Some(policy),
            Self::Vault { .. } => None,
        }
    }
}

/// How a `[keys.<name>]` entry names a vault item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultKeySelector {
    /// The item's UUID.
    ItemId(String),
    /// The `SHA256:...` fingerprint of the public key.
    Fingerprint(String),
    /// The item's display name. Signing is refused when two items share it.
    ItemName(String),
}

/// One problem in the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Dotted path of the offending value, such as `keys.infra.gate`.
    pub location: String,
    /// What was expected and what was found.
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}): {}", self.location, self.message)
    }
}

/// Every problem found in a configuration, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigErrors(pub Vec<ConfigError>);

impl fmt::Display for ConfigErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigErrors {}

impl FromStr for Config {
    type Err = ConfigErrors;

    /// Parses and validates a configuration file.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let raw: RawConfig = toml::from_str(text).map_err(|error| {
            // The TOML error renders the offending line with a caret, which is more
            // useful than anything rebuilt from it.
            ConfigErrors(vec![ConfigError {
                location: "config".to_owned(),
                message: error.to_string().trim_end().to_owned(),
            }])
        })?;
        let mut problems = Problems::default();
        // In the order of the file's usual tables, so the problems are too.
        let agent = validate_agent(raw.agent.unwrap_or_default(), &mut problems);
        let window = validate_window(raw.window.unwrap_or_default(), &mut problems);
        let update = validate_update(raw.update.unwrap_or_default(), &mut problems);
        let vaults = validate_vaults(raw.vault, raw.vaults, &mut problems);
        let keys = validate_keys(raw.keys, &vaults, &mut problems);
        let config = Self { agent, window, update, vaults, keys };
        if problems.0.is_empty() { Ok(config) } else { Err(ConfigErrors(problems.0)) }
    }
}

/// Replaces a leading `~` or `~/` with `home`. Other paths are returned unchanged.
#[must_use]
pub fn expand_home(path: &str, home: &Path) -> PathBuf {
    match path.strip_prefix('~') {
        Some("") => home.to_path_buf(),
        Some(rest) if rest.starts_with(['/', '\\']) => {
            home.join(rest.trim_start_matches(['/', '\\']))
        }
        _ => PathBuf::from(path),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    agent: Option<RawAgent>,
    window: Option<RawWindow>,
    update: Option<RawUpdate>,
    vault: Option<RawVault>,
    vaults: Option<BTreeMap<String, Spanned<RawVault>>>,
    #[serde(default)]
    keys: BTreeMap<String, Spanned<RawKey>>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawAgent {
    prompt_timeout: Option<String>,
    burst: Option<String>,
    prompter: Option<String>,
    language: Option<String>,
    allow_screen_capture: Option<bool>,
    openssh_pipe: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawWindow {
    tray: Option<bool>,
    start_in_tray: Option<bool>,
    shortcut: Option<String>,
    auto_type: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawUpdate {
    check: Option<bool>,
    channel: Option<String>,
    install: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVault {
    kind: Option<String>,
    server: Option<String>,
    email: Option<String>,
    path: Option<String>,
    key_file: Option<String>,
    accept_weak_kdf: Option<bool>,
    backups: Option<u32>,
    lock_after: Option<String>,
    relock_on: Option<Vec<String>>,
    cli_gate: Option<String>,
    clipboard_clear: Option<String>,
    sync_interval: Option<String>,
    quick_unlock_max_age: Option<String>,
    quick_unlock_after_restart: Option<bool>,
    quick_unlock_login_password: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    source: Option<String>,
    vault: Option<String>,
    path: Option<String>,
    item_id: Option<String>,
    fingerprint: Option<String>,
    item: Option<String>,
    retain: Option<String>,
    max_retain: Option<String>,
    gate: Option<String>,
    relock_on: Option<Vec<String>>,
    origins: Option<Vec<String>>,
    prompt: Option<String>,
    allow_unencrypted: Option<bool>,
    burst: Option<bool>,
    sign_session: Option<String>,
    certificate: Option<String>,
    key_name: Option<String>,
    public_key: Option<String>,
    blob: Option<String>,
}

#[derive(Default)]
struct Problems(Vec<ConfigError>);

impl Problems {
    fn add(&mut self, location: impl Into<String>, message: impl Into<String>) {
        self.0.push(ConfigError { location: location.into(), message: message.into() });
    }

    /// `written`, the path of `what` at `location`, when it is absolute or under the home
    /// folder. A relative one would depend on the directory the agent was started from,
    /// which nobody chooses.
    fn file_location(
        &mut self,
        location: impl Into<String>,
        written: Option<&str>,
        what: &str,
    ) -> Option<String> {
        let path = written.unwrap_or_default();
        let starts_in_home = path == "~" || path.starts_with("~/") || path.starts_with("~\\");
        if starts_in_home || Path::new(path).is_absolute() {
            return Some(path.to_owned());
        }
        let received = written.map_or_else(|| "nothing".to_owned(), |path| format!("{path:?}"));
        self.add(
            location,
            format!(
                "expected an absolute path to {what}, or one starting with ~/ | received: {received}"
            ),
        );
        None
    }

    /// Records, under `location.<field>`, the `message` of each of `fields` the file wrote
    /// (the ones marked `true`), in the order given.
    fn refuse_present<M: Into<String>>(
        &mut self,
        location: &str,
        fields: &[(&str, bool)],
        message: impl Fn(&str) -> M,
    ) {
        for &(field, present) in fields {
            if present {
                self.add(format!("{location}.{field}"), message(field));
            }
        }
    }

    /// Parses an optional field, recording a failure under `location`.
    fn parse<T>(
        &mut self,
        location: &str,
        value: Option<&str>,
        parse: impl FnOnce(&str) -> Result<T, String>,
    ) -> Option<T> {
        match parse(value?) {
            Ok(parsed) => Some(parsed),
            Err(message) => {
                self.add(location, message);
                None
            }
        }
    }

    /// Parses an optional list field, recording each failure under `location[index]`.
    fn parse_list<T: FromStr<Err = String>>(
        &mut self,
        location: &str,
        values: Option<&[String]>,
    ) -> Option<Vec<T>> {
        let values = values?;
        let mut parsed = Vec::with_capacity(values.len());
        for (index, value) in values.iter().enumerate() {
            match value.parse() {
                Ok(item) => parsed.push(item),
                Err(message) => self.add(format!("{location}[{index}]"), message),
            }
        }
        Some(parsed)
    }
}

fn validate_agent(raw: RawAgent, problems: &mut Problems) -> AgentConfig {
    let mut agent = AgentConfig::default();
    if let Some(timeout) =
        problems.parse("agent.prompt_timeout", raw.prompt_timeout.as_deref(), parse_duration)
    {
        if (AgentConfig::MIN_PROMPT_TIMEOUT..=AgentConfig::MAX_PROMPT_TIMEOUT).contains(&timeout) {
            agent.prompt_timeout = timeout;
        } else {
            // sshd gives a login 120 s; the dialog has to give up first.
            problems.add(
                "agent.prompt_timeout",
                format!(
                    "expected 5s to 110s | received: {:?}",
                    raw.prompt_timeout.as_deref().unwrap_or_default()
                ),
            );
        }
    }
    if let Some(burst) = problems.parse("agent.burst", raw.burst.as_deref(), parse_duration) {
        if burst.is_zero() || burst > AgentConfig::MAX_BURST {
            problems.add(
                "agent.burst",
                format!(
                    "expected 1s to 5m | received: {:?}",
                    raw.burst.as_deref().unwrap_or_default()
                ),
            );
        } else {
            agent.burst = burst;
        }
    }
    agent.prompter = raw.prompter.filter(|prompter| !prompter.is_empty()).and_then(|prompter| {
        problems.file_location("agent.prompter", Some(&prompter), "a program")
    });
    if let Some(written) = raw.language {
        match Language::from_tag(&written) {
            Some(language) => agent.language = Some(language),
            None => problems.add(
                "agent.language",
                format!(
                    "expected one of {} | received: {written:?}",
                    Language::ALL.map(|language| format!("{:?}", language.tag())).join(", ")
                ),
            ),
        }
    }
    agent.allow_screen_capture = raw.allow_screen_capture.unwrap_or(false);
    agent.openssh_pipe = raw.openssh_pipe.unwrap_or(false);
    agent
}

fn validate_window(raw: RawWindow, problems: &mut Problems) -> WindowConfig {
    let defaults = WindowConfig::default();
    let window = WindowConfig {
        tray: raw.tray.unwrap_or(defaults.tray),
        start_in_tray: raw.start_in_tray.unwrap_or(defaults.start_in_tray),
        shortcut: problems.parse("window.shortcut", raw.shortcut.as_deref(), str::parse),
        auto_type: raw.auto_type.unwrap_or(defaults.auto_type),
    };
    // A window started hidden with no tray icon would have no way back but `chaveiro gui`.
    if window.start_in_tray && !window.tray {
        problems.add(
            "window.start_in_tray",
            "expected false while window.tray is false | received: true",
        );
    }
    window
}

fn validate_update(raw: RawUpdate, problems: &mut Problems) -> UpdateConfig {
    let defaults = UpdateConfig::default();
    UpdateConfig {
        check: raw.check.unwrap_or(defaults.check),
        channel: problems
            .parse("update.channel", raw.channel.as_deref(), |text| text.parse())
            .unwrap_or(defaults.channel),
        install: problems
            .parse("update.install", raw.install.as_deref(), |text| text.parse())
            .unwrap_or(defaults.install),
    }
}

/// Checks the vaults of the file: `[vault]`, read as one called
/// [`VaultConfig::DEFAULT_NAME`], or the `[vaults.<name>]` tables, in the order of the
/// file. Not both: which one a request without a name is for would be anybody's guess.
fn validate_vaults(
    legacy: Option<RawVault>,
    named: Option<BTreeMap<String, Spanned<RawVault>>>,
    problems: &mut Problems,
) -> Vec<VaultConfig> {
    let named = match (legacy, named) {
        (Some(_), Some(named)) if !named.is_empty() => {
            problems.add(
                "vaults",
                "expected either one [vault] table or [vaults.<name>] tables | received: both; \
                 move the settings of [vault] to [vaults.default]",
            );
            return Vec::new();
        }
        (Some(raw), _) => {
            return vec![validate_vault(VaultConfig::DEFAULT_NAME, "vault", raw, problems)];
        }
        (None, named) => named.unwrap_or_default(),
    };
    // The map sorts by name; the span of each table restores the order of the file.
    let mut entries: Vec<(String, Spanned<RawVault>)> = named.into_iter().collect();
    entries.sort_by_key(|(_, raw)| raw.span().start);
    let mut vaults: Vec<VaultConfig> = Vec::with_capacity(entries.len());
    for (name, raw) in entries {
        let table = format!("vaults.{name}");
        if let Some(problem) = vault_name_problem(&name) {
            problems.add(&table, problem);
        } else if let Some(other) =
            vaults.iter().find(|other| other.name.eq_ignore_ascii_case(&name))
        {
            // One directory on a file system that ignores case, as Windows and macOS do.
            problems.add(
                &table,
                format!(
                    "expected a name no other vault has, ignoring case | received: {name:?}, \
                     beside {:?}",
                    other.name
                ),
            );
        }
        let vault = validate_vault(&name, &table, raw.into_inner(), problems);
        if let Some(other) = vaults.iter().find(|other| same_source(&other.source, &vault.source)) {
            let (setting, what) = match &vault.source {
                VaultSource::KeePass { .. } => ("path", "a database"),
                VaultSource::Bitwarden { .. } => ("email", "an account"),
            };
            problems.add(
                format!("{table}.{setting}"),
                format!(
                    "expected {what} no other vault opens | received: the one of {}; each vault \
                     keeps its own copy, session and lock, so one source in two would unlock \
                     and lock apart from itself",
                    other.table
                ),
            );
        }
        vaults.push(vault);
    }
    vaults
}

/// Whether two vaults read the same source: one database file, or one account on one
/// server. Accounts that the file does not name by email cannot be told apart here.
fn same_source(one: &VaultSource, other: &VaultSource) -> bool {
    match (one, other) {
        (VaultSource::KeePass { path: one, .. }, VaultSource::KeePass { path: other, .. }) => {
            !one.is_empty() && database_key(one) == database_key(other)
        }
        (
            VaultSource::Bitwarden { server: one_server, email: Some(one_email) },
            VaultSource::Bitwarden { server: other_server, email: Some(other_email) },
        ) => one_server == other_server && one_email.eq_ignore_ascii_case(other_email),
        _ => false,
    }
}

/// What is wrong with `name` as the name of a vault, which is also the name of its
/// directory under the cache directory: characters outside [`is_plain_name`], `.` and
/// `..`, which leave that directory, a name Windows would trim (a leading dot hides it
/// elsewhere, so it is refused too), and a Windows device name, which opens the device
/// whatever extension follows.
fn vault_name_problem(name: &str) -> Option<String> {
    if !is_plain_name(name) {
        return Some(format!(
            "expected a name made of letters, digits, '_', '-' or '.' | received: {name:?}"
        ));
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Some(format!(
            "expected a name that neither starts nor ends with '.' | received: {name:?}"
        ));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|digit| matches!(digit.as_bytes(), [b'0'..=b'9']))
    };
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numbered("COM") || numbered("LPT")
    {
        return Some(format!(
            "expected a name that is not a Windows device name (CON, PRN, AUX, NUL, COM0-COM9, \
             LPT0-LPT9, with or without an extension) | received: {name:?}"
        ));
    }
    None
}

/// `path` as the file system reads it, to tell whether two paths written apart name one
/// file: separators collapsed, `\` read as `/` on Windows, and letter case ignored on
/// Windows and macOS, whose file systems ignore it. The agent compares the files
/// themselves at start, where it knows the home folder and can follow links.
#[must_use]
pub fn database_key(path: &str) -> String {
    let unified = if cfg!(windows) { path.replace('\\', "/") } else { path.to_owned() };
    let parts: Vec<&str> = unified.split('/').filter(|part| !part.is_empty()).collect();
    let root = if unified.starts_with('/') { "/" } else { "" };
    let key = format!("{root}{}", parts.join("/"));
    if cfg!(any(windows, target_os = "macos")) { key.to_lowercase() } else { key }
}

/// Whether `name` is made of the characters a key or a vault name may have: ASCII letters,
/// digits, `_`, `-` and `.`, and at least one.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Reports a setting of the vault table `table` that belongs to another `kind` than the
/// one in force.
fn only_for_kind(
    problems: &mut Problems,
    table: &str,
    setting: &str,
    set: bool,
    kind: &str,
    written: &str,
) {
    if set {
        problems.add(
            format!("{table}.{setting}"),
            format!("expected it only with kind = \"{kind}\" | received: kind = \"{written}\""),
        );
    }
}

/// The source the vault table `table` names, with every setting of the other kind
/// reported.
fn validate_vault_source(table: &str, raw: &RawVault, problems: &mut Problems) -> VaultSource {
    let at = |setting: &str| format!("{table}.{setting}");
    match raw.kind.as_deref() {
        Some("keepass") => {
            let mut other_kind = |setting, set| {
                only_for_kind(problems, table, setting, set, "bitwarden", "keepass");
            };
            other_kind("server", raw.server.is_some());
            other_kind("email", raw.email.is_some());
            // Nothing to sync with: the file is read again when it changes.
            other_kind("sync_interval", raw.sync_interval.is_some());
            let path = problems
                .file_location(at("path"), raw.path.as_deref(), "a .kdbx file")
                .unwrap_or_default();
            let key_file = raw.key_file.as_deref().and_then(|key_file| {
                problems.file_location(at("key_file"), Some(key_file), "a key file")
            });
            let backups = raw.backups.unwrap_or(VaultConfig::DEFAULT_BACKUPS);
            if backups > VaultConfig::MAX_BACKUPS {
                problems.add(
                    at("backups"),
                    format!(
                        "expected 0 to {} copies | received: {backups}",
                        VaultConfig::MAX_BACKUPS
                    ),
                );
            }
            VaultSource::KeePass {
                path,
                key_file,
                accept_weak_kdf: raw.accept_weak_kdf.unwrap_or(false),
                backups,
            }
        }
        kind => {
            let written = kind.unwrap_or("bitwarden");
            if written != "bitwarden" {
                problems.add(
                    at("kind"),
                    format!("expected bitwarden | keepass | received: {written:?}"),
                );
            }
            let mut other_kind = |setting, set| {
                only_for_kind(problems, table, setting, set, "keepass", written);
            };
            other_kind("path", raw.path.is_some());
            other_kind("key_file", raw.key_file.is_some());
            other_kind("accept_weak_kdf", raw.accept_weak_kdf.is_some());
            other_kind("backups", raw.backups.is_some());
            let server = match raw.server.as_deref().map(validate_server) {
                Some(Ok(server)) => server,
                Some(Err(message)) => {
                    problems.add(at("server"), message);
                    String::new()
                }
                None => {
                    problems.add(at("server"), "expected a server URL | received: nothing");
                    String::new()
                }
            };
            VaultSource::Bitwarden {
                server,
                email: raw.email.clone().filter(|email| !email.is_empty()),
            }
        }
    }
}

/// Checks the vault called `name`, written as the table `table`.
fn validate_vault(name: &str, table: &str, raw: RawVault, problems: &mut Problems) -> VaultConfig {
    let at = |setting: &str| format!("{table}.{setting}");
    let source = validate_vault_source(table, &raw, problems);
    let cli_gate = match problems.parse(&at("cli_gate"), raw.cli_gate.as_deref(), Gate::from_str) {
        Some(Gate::Passphrase) => {
            problems
                .add(at("cli_gate"), "expected none | confirm | master | received: \"passphrase\"");
            Gate::Confirm
        }
        Some(gate) => gate,
        None => Gate::Confirm,
    };
    let lock_after = match raw.lock_after.as_deref() {
        Some("never") => None,
        other => problems
            .parse(&at("lock_after"), other, |text| {
                parse_duration(text).map_err(|_| {
                    format!("expected never | a duration such as 15m | received: {text:?}")
                })
            })
            .or(other.is_none().then_some(VaultConfig::DEFAULT_LOCK_AFTER)),
    };
    let sync_interval = problems
        .parse(&at("sync_interval"), raw.sync_interval.as_deref(), parse_duration)
        .map_or(VaultConfig::DEFAULT_SYNC_INTERVAL, |interval| {
            if interval < VaultConfig::MIN_SYNC_INTERVAL {
                problems.add(
                    at("sync_interval"),
                    format!(
                        "expected at least 1m | received: {:?}",
                        raw.sync_interval.as_deref().unwrap_or_default()
                    ),
                );
            }
            interval
        });
    let quick_unlock_max_age = problems
        .parse(&at("quick_unlock_max_age"), raw.quick_unlock_max_age.as_deref(), parse_duration)
        .map_or(VaultConfig::DEFAULT_QUICK_UNLOCK_MAX_AGE, |age| {
            let allowed =
                VaultConfig::MIN_QUICK_UNLOCK_MAX_AGE..=VaultConfig::MAX_QUICK_UNLOCK_MAX_AGE;
            if allowed.contains(&age) {
                age
            } else {
                problems.add(
                    at("quick_unlock_max_age"),
                    format!(
                        "expected 1h to 90d | received: {:?}",
                        raw.quick_unlock_max_age.as_deref().unwrap_or_default()
                    ),
                );
                VaultConfig::DEFAULT_QUICK_UNLOCK_MAX_AGE
            }
        });
    VaultConfig {
        name: name.to_owned(),
        table: table.to_owned(),
        source,
        lock_after,
        relock_on: problems
            .parse_list(&at("relock_on"), raw.relock_on.as_deref())
            .map(BTreeSet::from_iter)
            .unwrap_or_else(RelockEvent::defaults),
        cli_gate,
        clipboard_clear: problems
            .parse(&at("clipboard_clear"), raw.clipboard_clear.as_deref(), parse_duration)
            .unwrap_or(VaultConfig::DEFAULT_CLIPBOARD_CLEAR),
        sync_interval,
        quick_unlock_max_age,
        quick_unlock_after_restart: raw
            .quick_unlock_after_restart
            .unwrap_or(VaultConfig::DEFAULT_QUICK_UNLOCK_AFTER_RESTART),
        quick_unlock_login_password: raw
            .quick_unlock_login_password
            .unwrap_or(VaultConfig::DEFAULT_QUICK_UNLOCK_LOGIN_PASSWORD),
    }
}

/// Checks the server URL. Plain `http` is accepted only for a loopback host: anywhere else
/// it would send the master password hash in the clear.
fn validate_server(server: &str) -> Result<String, String> {
    // The vault client takes the URL apart through the same function, so a server this
    // accepts is one it connects to. The scheme is read without regard to case and stored
    // in lower case. An internationalized name is taken: the client connects to its ASCII
    // form, and the dialogs show that form (`xn--…`), so a look-alike letter from another
    // script does not pass for the server the user approved.
    match split_server_url(server) {
        Ok(shape) => Ok(shape.base),
        // These say what a server URL looks like, which tells the user more than the
        // reason does.
        Err(
            ServerUrlFault::NoScheme
            | ServerUrlFault::UnsupportedScheme
            | ServerUrlFault::Credentials
            | ServerUrlFault::EmptyHost
            | ServerUrlFault::HttpNeedsLoopback,
        ) => Err(format!(
            "expected https://<host> (http only for a loopback host) | received: {server:?}"
        )),
        // Each of these names its own reason.
        Err(fault) => Err(format!("expected {} | received: {server:?}", fault.expected())),
    }
}

fn validate_keys(
    raw: BTreeMap<String, Spanned<RawKey>>,
    vaults: &[VaultConfig],
    problems: &mut Problems,
) -> Vec<KeyConfig> {
    // The map sorts by name; the span of each table restores the order of the file.
    let mut entries: Vec<(String, Spanned<RawKey>)> = raw.into_iter().collect();
    entries.sort_by_key(|(_, key)| key.span().start);

    let mut keys = Vec::with_capacity(entries.len());
    for (name, raw_key) in entries {
        let location = format!("keys.{name}");
        if !is_plain_name(&name) {
            problems.add(
                &location,
                format!(
                    "expected a name made of letters, digits, '_', '-' or '.' | received: {name:?}"
                ),
            );
        }
        let problems_before = problems.0.len();
        let source = validate_key(&location, raw_key.into_inner(), vaults, problems);
        if problems.0.len() == problems_before {
            keys.extend(source.map(|source| KeyConfig { name, source }));
        }
    }
    refuse_a_tpm_key_name_two_entries_share(&keys, problems);
    keys
}

/// Two entries naming one provider key would be two names for one key: removing either would
/// delete the other's key, and a TPM key cannot be made again. The provider's key names
/// ignore case, so the comparison does too.
fn refuse_a_tpm_key_name_two_entries_share(keys: &[KeyConfig], problems: &mut Problems) {
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    for key in keys {
        let KeySource::Tpm { key_name, .. } = &key.source else { continue };
        if let Some(first) = seen.insert(key_name.to_ascii_lowercase(), &key.name) {
            problems.add(
                format!("keys.{}.key_name", key.name),
                format!(
                    "expected a key name no other entry uses | received: {key_name:?}, which \
                     keys.{first} names too"
                ),
            );
        }
    }
}

/// The vault a vault key's `vault` names, checked against the `vaults` of the file. `None`
/// when it names none and the file has at most one vault; a missing name beside several
/// is reported, since the agent would have to guess where the item is.
fn validate_key_vault(
    location: &str,
    named: Option<String>,
    vaults: &[VaultConfig],
    problems: &mut Problems,
) -> Option<String> {
    let names =
        || vaults.iter().map(|vault| format!("{:?}", vault.name)).collect::<Vec<_>>().join(" | ");
    match named {
        Some(name) if vaults.iter().any(|vault| vault.name == name) => Some(name),
        Some(name) if vaults.is_empty() => {
            problems.add(
                format!("{location}.vault"),
                format!(
                    "expected the name of a vault of the file | received: {name:?}; the file has \
                     no [vault] or [vaults.<name>] table"
                ),
            );
            None
        }
        Some(name) => {
            problems.add(
                format!("{location}.vault"),
                format!("expected one of {} | received: {name:?}", names()),
            );
            None
        }
        None if vaults.len() > 1 => {
            problems.add(
                format!("{location}.vault"),
                format!(
                    "expected the vault that holds the item, one of {} | received: nothing",
                    names()
                ),
            );
            None
        }
        None => None,
    }
}

fn validate_key(
    location: &str,
    raw: RawKey,
    vaults: &[VaultConfig],
    problems: &mut Problems,
) -> Option<KeySource> {
    let at = |field: &str| format!("{location}.{field}");
    let gate = problems.parse(&at("gate"), raw.gate.as_deref(), Gate::from_str);
    let retain = problems.parse(&at("retain"), raw.retain.as_deref(), Retention::from_str);
    let max_retain =
        problems.parse(&at("max_retain"), raw.max_retain.as_deref(), Retention::from_str);
    let relock_on: Option<BTreeSet<RelockEvent>> =
        problems.parse_list(&at("relock_on"), raw.relock_on.as_deref()).map(BTreeSet::from_iter);
    let origins: Option<Vec<OriginRule>> =
        problems.parse_list(&at("origins"), raw.origins.as_deref());
    if origins.as_ref().is_some_and(Vec::is_empty) {
        problems.add(at("origins"), "expected at least one origin | received: []");
    }
    let prompt = problems.parse(&at("prompt"), raw.prompt.as_deref(), PromptMode::from_str);
    let sign_session =
        problems.parse(&at("sign_session"), raw.sign_session.as_deref(), parse_sign_session);

    let source = raw.source.as_deref().unwrap_or("file");
    if matches!(source, "file" | "vault") {
        let device_fields = [
            ("key_name", raw.key_name.is_some()),
            ("public_key", raw.public_key.is_some()),
            ("blob", raw.blob.is_some()),
        ];
        problems.refuse_present(location, &device_fields, device_field_message);
    }
    // What picks a vault item, which only a vault key has.
    let vault_selectors = [
        ("vault", raw.vault.is_some()),
        ("item_id", raw.item_id.is_some()),
        ("fingerprint", raw.fingerprint.is_some()),
        ("item", raw.item.is_some()),
    ];
    match source {
        "file" => {
            problems.refuse_present(
                location,
                &vault_selectors,
                |_| "expected no vault selector on a file key | received: a value",
            );
            let path =
                problems.file_location(at("path"), raw.path.as_deref(), "a private key file")?;
            let allow_unencrypted = raw.allow_unencrypted.unwrap_or(false);
            let certificate = raw.certificate.as_deref().and_then(|certificate| {
                problems.file_location(at("certificate"), Some(certificate), "a certificate file")
            });
            let policy = file_key_policy(
                location,
                FilePolicyInput {
                    gate,
                    retain,
                    max_retain,
                    relock_on,
                    origins,
                    prompt,
                    burst: raw.burst,
                    sign_session,
                },
                allow_unencrypted,
                problems,
            );
            Some(KeySource::File { path, policy, allow_unencrypted, certificate })
        }
        "vault" => {
            if raw.path.is_some() {
                problems.add(at("path"), "expected no path on a vault key | received: a value");
            }
            if raw.certificate.is_some() {
                problems.add(
                    at("certificate"),
                    "expected this field only on a file key | received: a value; a vault key's \
                     certificate is the item's chaveiro.certificate custom field",
                );
            }
            if raw.allow_unencrypted.is_some() {
                problems.add(
                    at("allow_unencrypted"),
                    "expected this field only on a file key | received: a value",
                );
            }
            if gate == Some(Gate::Passphrase) {
                problems.add(
                    at("gate"),
                    "expected none | confirm | master for a vault key | received: \"passphrase\"",
                );
            }
            let vault = validate_key_vault(location, raw.vault, vaults, problems);
            let selectors: Vec<VaultKeySelector> = [
                raw.item_id.map(VaultKeySelector::ItemId),
                raw.fingerprint.map(VaultKeySelector::Fingerprint),
                raw.item.map(VaultKeySelector::ItemName),
            ]
            .into_iter()
            .flatten()
            .collect();
            let [selector] = <[VaultKeySelector; 1]>::try_from(selectors)
                .map_err(|selectors| {
                    problems.add(
                        location,
                        format!(
                            "expected exactly one of item_id | fingerprint | item | received: {}",
                            selectors.len()
                        ),
                    );
                })
                .ok()?;
            if let VaultKeySelector::Fingerprint(fingerprint) = &selector
                && !fingerprint.starts_with("SHA256:")
            {
                problems.add(
                    at("fingerprint"),
                    format!("expected SHA256:<base64> | received: {fingerprint:?}"),
                );
            }
            Some(KeySource::Vault {
                vault,
                selector,
                tighten: PolicyOverride {
                    gate,
                    retain,
                    max_retain,
                    relock_on,
                    origins,
                    prompt,
                    burst: raw.burst,
                    sign_session,
                },
            })
        }
        device @ ("security-key" | "tpm" | "secure-enclave") => {
            // What the entry is, as the messages name it.
            let what = match device {
                "tpm" => "a TPM key",
                "secure-enclave" => "a Secure Enclave key",
                _ => "a security key",
            };
            problems.refuse_present(location, &vault_selectors, |_| {
                format!("expected no vault selector on {what} | received: a value")
            });
            let file_fields = [
                ("allow_unencrypted", raw.allow_unencrypted.is_some()),
                ("certificate", raw.certificate.is_some()),
            ];
            problems.refuse_present(
                location,
                &file_fields,
                |_| "expected this field only on a file key | received: a value",
            );
            // Nothing is unlocked for a key its device signs with, so nothing is kept or
            // locked: refusing the settings is better than accepting what never applies.
            // `PolicySetting::applies_to_security_key` decides which, and the window's
            // policy editor reads the same answer to leave out the controls of those.
            for (setting, present) in [
                (PolicySetting::Gate, raw.gate.is_some()),
                (PolicySetting::Retain, raw.retain.is_some()),
                (PolicySetting::MaxRetain, raw.max_retain.is_some()),
                (PolicySetting::RelockOn, raw.relock_on.is_some()),
                (PolicySetting::Origins, raw.origins.is_some()),
                (PolicySetting::Prompt, raw.prompt.is_some()),
                (PolicySetting::Burst, raw.burst.is_some()),
                (PolicySetting::SignSession, raw.sign_session.is_some()),
            ] {
                if present && !setting.applies_to_security_key() {
                    problems.add(
                        at(setting.as_str()),
                        format!(
                            "expected no retention or relock setting on {what} | received: a \
                             value (the device signs after each touch; nothing is kept unlocked)"
                        ),
                    );
                }
            }
            let policy = security_key_policy(
                location,
                FilePolicyInput {
                    gate,
                    retain: None,
                    max_retain: None,
                    relock_on: None,
                    origins,
                    prompt,
                    burst: raw.burst,
                    sign_session,
                },
                what,
                problems,
            );
            // The fields of the other devices' entries do not belong on this one.
            let misplaced = [
                ("key_name", raw.key_name.is_some() && device != "tpm"),
                ("public_key", raw.public_key.is_some() && device == "security-key"),
                ("blob", raw.blob.is_some() && device != "secure-enclave"),
            ];
            problems.refuse_present(location, &misplaced, device_field_message);
            if device == "tpm" {
                if raw.path.is_some() {
                    problems.add(
                        at("path"),
                        "expected no path on a TPM key | received: a value; the key is named by \
                         key_name",
                    );
                }
                let (key_name, public_key) =
                    tpm_identity(location, raw.key_name, raw.public_key, problems)?;
                return Some(KeySource::Tpm { key_name, public_key, policy });
            }
            if device == "secure-enclave" {
                if raw.path.is_some() {
                    problems.add(
                        at("path"),
                        "expected no path on a Secure Enclave key | received: a value; the key \
                         is the one blob gives back",
                    );
                }
                let (blob, public_key) =
                    enclave_identity(location, raw.blob, raw.public_key, problems)?;
                return Some(KeySource::SecureEnclave { blob, public_key, policy });
            }
            let path = problems.file_location(
                at("path"),
                raw.path.as_deref(),
                "a security key file (id_ed25519_sk, id_ecdsa_sk)",
            )?;
            Some(KeySource::SecurityKey { path, policy })
        }
        other => {
            problems.add(
                at("source"),
                format!(
                    "expected file | vault | security-key | tpm | secure-enclave | received: \
                     {other:?}"
                ),
            );
            None
        }
    }
}

/// Why `field` is refused on an entry that is not of the source it belongs to.
fn device_field_message(field: &str) -> &'static str {
    match field {
        "blob" => "expected this field only on a Secure Enclave key | received: a value",
        "public_key" => {
            "expected this field only on a TPM or Secure Enclave key | received: a value"
        }
        _ => "expected this field only on a TPM key | received: a value",
    }
}

/// The `blob` and `public_key` of a `source = "secure-enclave"` entry, when both are right.
///
/// The blob is checked for its alphabet and size only: the agent decodes it, and the enclave
/// is the one that says whether it is one of its own.
fn enclave_identity(
    location: &str,
    blob: Option<String>,
    public_key: Option<String>,
    problems: &mut Problems,
) -> Option<(String, String)> {
    let at = |field: &str| format!("{location}.{field}");
    let blob_problem = match blob.as_deref() {
        None | Some("") => Some("nothing".to_owned()),
        Some(text)
            if text.len() > KeySource::ENCLAVE_BLOB_MAX_CHARACTERS
                || !text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                || text.len() % 4 != 0 =>
        {
            let shown: String = text.chars().take(24).collect();
            Some(format!("{} characters starting {shown:?}", text.chars().count()))
        }
        Some(_) => None,
    };
    if let Some(received) = &blob_problem {
        problems.add(
            at("blob"),
            format!(
                "expected the base64 of the wrapped key chaveiro made in the Secure Enclave, up \
                 to {} characters | received: {received}",
                KeySource::ENCLAVE_BLOB_MAX_CHARACTERS
            ),
        );
    }
    let public_problem = public_key_line_problem(public_key.as_deref());
    if let Some(received) = &public_problem {
        problems.add(
            at("public_key"),
            format!(
                "expected the public key of the Secure Enclave key, an {} line | received: \
                 {received}",
                KeySource::TPM_PUBLIC_KEY_ALGORITHM
            ),
        );
    }
    match (blob, public_key, blob_problem, public_problem) {
        (Some(blob), Some(public), None, None) => Some((blob, public)),
        _ => None,
    }
}

/// What is wrong with a device key's `public_key` line, as the text after `received:`.
fn public_key_line_problem(line: Option<&str>) -> Option<String> {
    match line {
        None | Some("") => Some("nothing".to_owned()),
        Some(line)
            if line.split_whitespace().next() != Some(KeySource::TPM_PUBLIC_KEY_ALGORITHM)
                || line.split_whitespace().nth(1).is_none() =>
        {
            Some(format!("{line:?}"))
        }
        Some(_) => None,
    }
}

/// The `key_name` and `public_key` of a `source = "tpm"` entry, when both are right.
fn tpm_identity(
    location: &str,
    key_name: Option<String>,
    public_key: Option<String>,
    problems: &mut Problems,
) -> Option<(String, String)> {
    let at = |field: &str| format!("{location}.{field}");
    let name_problem = match key_name.as_deref() {
        None | Some("") => Some("nothing".to_owned()),
        Some(name)
            if !name.starts_with(KeySource::TPM_KEY_NAME_PREFIX)
                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
        {
            Some(format!("{name:?}"))
        }
        Some(_) => None,
    };
    if let Some(received) = &name_problem {
        problems.add(
            at("key_name"),
            format!(
                "expected the name of a key chaveiro made in the TPM, {}<user>-<key> in letters, \
                 digits, '-' and '_' | received: {received}",
                KeySource::TPM_KEY_NAME_PREFIX
            ),
        );
    }
    let public_problem = public_key_line_problem(public_key.as_deref());
    if let Some(received) = &public_problem {
        problems.add(
            at("public_key"),
            format!(
                "expected the public key of the TPM key, an {} line | received: {received}",
                KeySource::TPM_PUBLIC_KEY_ALGORITHM
            ),
        );
    }
    match (key_name, public_key, name_problem, public_problem) {
        (Some(name), Some(public), None, None) => Some((name, public)),
        _ => None,
    }
}

/// Builds the policy of a security key or a TPM key (`what` names it in the message): the
/// gate is `none` or `confirm`, and the settings about unlocking take the values that mean
/// nothing is unlocked.
fn security_key_policy(
    location: &str,
    input: FilePolicyInput,
    what: &str,
    problems: &mut Problems,
) -> KeyPolicy {
    let gate = input.gate.unwrap_or(Gate::Confirm);
    if !Gate::SECURITY_KEY.contains(&gate) {
        problems.add(
            format!("{location}.gate"),
            format!(
                "expected none | confirm for {what} | received: \"{gate}\" (the key has \
                 no passphrase or master password; the device asks for its own touch or PIN)"
            ),
        );
    }
    KeyPolicy {
        gate,
        retain: Retention::Never,
        max_retain: Retention::Never,
        // The default, so that an entry that sets nothing is not a change from the defaults.
        relock_on: RelockEvent::defaults(),
        origins: input.origins.unwrap_or_else(|| vec![OriginRule::Local]),
        prompt: input.prompt.unwrap_or_default(),
        burst: input.burst.unwrap_or(gate == Gate::Confirm),
        sign_session: input.sign_session.unwrap_or_default(),
    }
}

struct FilePolicyInput {
    gate: Option<Gate>,
    retain: Option<Retention>,
    max_retain: Option<Retention>,
    relock_on: Option<BTreeSet<RelockEvent>>,
    origins: Option<Vec<OriginRule>>,
    prompt: Option<PromptMode>,
    burst: Option<bool>,
    sign_session: Option<Duration>,
}

/// The policy of a `[keys.<name>]` file entry that sets nothing but its path.
#[must_use]
pub fn default_file_key_policy() -> KeyPolicy {
    let nothing_set = FilePolicyInput {
        gate: None,
        retain: None,
        max_retain: None,
        relock_on: None,
        origins: None,
        prompt: None,
        burst: None,
        sign_session: None,
    };
    file_key_policy("keys.default", nothing_set, false, &mut Problems::default())
}

/// Builds the policy of a file key, filling the defaults of its profile.
fn file_key_policy(
    location: &str,
    input: FilePolicyInput,
    allow_unencrypted: bool,
    problems: &mut Problems,
) -> KeyPolicy {
    let at = |field: &str| format!("{location}.{field}");
    let gate = input.gate.unwrap_or(Gate::Confirm);
    if gate == Gate::Master {
        problems.add(
            at("gate"),
            "expected none | confirm | passphrase for a file key | received: \"master\"",
        );
    }
    if gate == Gate::Passphrase && allow_unencrypted {
        problems.add(
            at("gate"),
            "expected none | confirm with allow_unencrypted = true | received: \"passphrase\" (an unencrypted key has no passphrase to ask for)",
        );
    }

    // The default retention is what gives each gate its profile: Session keeps the key
    // until logout, Confirm for a working day, Strict not at all.
    let profile_retain = match gate {
        Gate::None => Retention::Session,
        Gate::Confirm => Retention::For(Duration::from_secs(8 * 3600)),
        Gate::Passphrase | Gate::Master => Retention::Never,
    };
    let (retain, max_retain) = match (input.retain, input.max_retain) {
        (Some(retain), Some(max_retain)) => (retain, max_retain),
        (Some(retain), None) => (retain, retain),
        (None, Some(max_retain)) => (profile_retain.min(max_retain), max_retain),
        (None, None) => (profile_retain, profile_retain),
    };
    let sign_session = input.sign_session.unwrap_or_default();
    for (setting, message) in settings_at_odds(gate, retain, max_retain, sign_session) {
        // A retention the file leaves out follows the one it writes, which is named.
        let written = match setting {
            PolicySetting::Retain => input.retain.is_some(),
            PolicySetting::MaxRetain => input.max_retain.is_some(),
            _ => true,
        };
        if written {
            problems.add(at(setting.as_str()), message);
        }
    }

    KeyPolicy {
        gate,
        retain,
        max_retain,
        relock_on: input.relock_on.unwrap_or_else(RelockEvent::defaults),
        origins: input.origins.unwrap_or_else(|| vec![OriginRule::Local]),
        prompt: input.prompt.unwrap_or_default(),
        burst: input.burst.unwrap_or(gate == Gate::Confirm),
        sign_session,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFERENCE: &str = r#"
[vault]
server = "https://vault.example.com/"
lock_after = "15m"
relock_on = ["screen-lock", "suspend"]
cli_gate = "confirm"
clipboard_clear = "30s"

[keys.key1]                       # infra: Confirm profile
path = "~/.ssh/id_ed25519_infra"
retain = "8h"
max_retain = "8h"
gate = "confirm"
relock_on = ["screen-lock", "suspend"]
origins = ["local", "forwarded:*.jcpt.uk"]

[keys.key2]                       # git: Session profile
path = "~/.ssh/id_ed25519_git"
retain = "session"
gate = "none"
origins = ["local", "wsl"]

[keys.key3]                       # legacy RSA: Strict profile
path = "~/.ssh/id_rsa_legacy"
retain = "never"
gate = "passphrase"
prompt = "gui-only"
origins = ["local"]

[keys.key4]                       # vault item: tightens the synced default
source = "vault"
fingerprint = "SHA256:abcdef"
gate = "master"
origins = ["local"]
"#;

    fn errors(text: &str) -> Vec<String> {
        match text.parse::<Config>() {
            Ok(config) => panic!("expected ConfigErrors | received: {config:?}"),
            Err(errors) => errors.0.iter().map(ToString::to_string).collect(),
        }
    }

    fn file_policy(config: &Config, name: &str) -> KeyPolicy {
        match &config.keys.iter().find(|key| key.name == name).unwrap().source {
            KeySource::File { policy, .. } => policy.clone(),
            other => panic!("expected a file key | received: {other:?}"),
        }
    }

    #[test]
    fn the_default_file_key_policy_is_what_an_entry_with_only_a_path_gets() {
        let config: Config = "[keys.bare]\npath = \"~/.ssh/id_ed25519\"\n".parse().unwrap();
        assert_eq!(file_policy(&config, "bare"), default_file_key_policy());
        assert_eq!(default_file_key_policy().gate, Gate::Confirm);
    }

    #[test]
    fn a_key_may_allow_requests_from_a_container() {
        let config: Config =
            "[keys.dev]\npath = \"~/.ssh/id_ed25519\"\norigins = [\"local\", \"container\"]\n"
                .parse()
                .unwrap();
        assert_eq!(file_policy(&config, "dev").origins, [OriginRule::Local, OriginRule::Container]);
    }

    #[test]
    fn empty_file_is_a_valid_local_only_configuration() {
        let config: Config = "".parse().unwrap();
        assert_eq!(config, Config::default());
        assert_eq!(config.vaults, []);
        assert_eq!(config.agent.prompt_timeout, Duration::from_secs(90));
        assert_eq!(config.agent.burst, Duration::from_secs(30));
    }

    #[test]
    fn reference_configuration_loads_with_every_profile() {
        let config: Config = REFERENCE.parse().unwrap();

        let vault = config.vaults.first().unwrap();
        assert_eq!(vault.source.label(), "https://vault.example.com");
        assert_eq!(vault.lock_after, Some(Duration::from_secs(900)));
        assert_eq!(
            vault.relock_on,
            BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Suspend])
        );
        assert_eq!(vault.cli_gate, Gate::Confirm);
        assert_eq!(vault.clipboard_clear, Duration::from_secs(30));
        assert_eq!(vault.sync_interval, Duration::from_secs(1800));

        let names: Vec<&str> = config.keys.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(names, ["key1", "key2", "key3", "key4"]);

        let confirm = file_policy(&config, "key1");
        assert_eq!(confirm.gate, Gate::Confirm);
        assert_eq!(confirm.retain.to_string(), "8h");
        assert!(confirm.burst);
        assert_eq!(
            confirm.origins,
            [OriginRule::Local, OriginRule::ForwardedHost("*.jcpt.uk".into())]
        );

        let session = file_policy(&config, "key2");
        assert_eq!((session.gate, session.retain), (Gate::None, Retention::Session));
        assert_eq!(session.origins, [OriginRule::Local, OriginRule::Wsl]);

        let strict = file_policy(&config, "key3");
        assert_eq!((strict.gate, strict.retain), (Gate::Passphrase, Retention::Never));
        assert_eq!(strict.prompt, PromptMode::GuiOnly);
        assert!(!strict.burst);

        assert_eq!(
            config.keys[3].source,
            KeySource::Vault {
                vault: None,
                selector: VaultKeySelector::Fingerprint("SHA256:abcdef".into()),
                tighten: PolicyOverride {
                    gate: Some(Gate::Master),
                    origins: Some(vec![OriginRule::Local]),
                    ..PolicyOverride::default()
                },
            }
        );
    }

    #[test]
    fn keys_keep_the_order_of_the_file_not_of_their_names() {
        let config: Config =
            "[keys.zeta]\npath = \"~/z\"\n[keys.alpha]\npath = \"~/a\"\n[keys.mid]\npath = \"~/m\"\n"
                .parse()
                .unwrap();
        let names: Vec<&str> = config.keys.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(names, ["zeta", "alpha", "mid"]);
    }

    #[test]
    fn a_bare_file_key_gets_the_confirm_profile_and_local_origin() {
        let config: Config = "[keys.work]\npath = \"~/.ssh/id_ed25519\"\n".parse().unwrap();
        let policy = file_policy(&config, "work");
        assert_eq!(policy.gate, Gate::Confirm);
        assert_eq!(policy.retain.to_string(), "8h");
        assert_eq!(policy.max_retain.to_string(), "8h");
        assert_eq!(policy.origins, [OriginRule::Local]);
        assert_eq!(policy.prompt, PromptMode::Any);
        assert!(policy.burst);
        assert_eq!(policy.relock_on, RelockEvent::defaults());
    }

    /// #208: what names no events locks with the system; `relock_on = []` keeps it open.
    #[test]
    fn relock_on_left_out_locks_with_the_system_and_an_empty_list_keeps_it_open() {
        let unset: Config = "[vault]\nserver = \"https://vault.example.com\"\n\
                             [keys.work]\npath = \"~/w\"\n"
            .parse()
            .unwrap();
        let emptied: Config = "[vault]\nserver = \"https://vault.example.com\"\nrelock_on = []\n\
                               [keys.work]\npath = \"~/w\"\nrelock_on = []\n"
            .parse()
            .unwrap();
        for (case, config, expected) in [
            ("left out", &unset, RelockEvent::defaults()),
            ("relock_on = []", &emptied, BTreeSet::new()),
        ] {
            let vault = config.vaults.first().map(|vault| vault.relock_on.clone());
            assert_eq!(
                vault.as_ref(),
                Some(&expected),
                "(vault.relock_on {case}): expected {expected:?} | received: {vault:?}"
            );
            let key = file_policy(config, "work").relock_on;
            assert_eq!(key, expected, "(keys.work.relock_on {case}): expected {expected:?}");
        }
    }

    #[test]
    fn gate_alone_selects_the_profile_retention() {
        let config: Config = "[keys.a]\npath = \"~/a\"\ngate = \"none\"\n[keys.b]\npath = \"~/b\"\ngate = \"passphrase\"\n"
            .parse()
            .unwrap();
        assert_eq!(file_policy(&config, "a").retain, Retention::Session);
        assert_eq!(file_policy(&config, "b").retain, Retention::Never);
        assert_eq!(file_policy(&config, "b").max_retain, Retention::Never);
    }

    #[test]
    fn max_retain_alone_caps_the_profile_default() {
        let config: Config = "[keys.a]\npath = \"~/a\"\nmax_retain = \"1h\"\n".parse().unwrap();
        let policy = file_policy(&config, "a");
        assert_eq!(policy.retain.to_string(), "1h");
        assert_eq!(policy.max_retain.to_string(), "1h");
    }

    #[test]
    fn every_problem_is_reported_with_its_location() {
        let reported = errors(
            r#"
[agent]
prompt_timeout = "5m"
burst = "0s"

[vault]
server = "http://vault.example.com"
cli_gate = "passphrase"
relock_on = ["screen-lock", "lid-close"]
sync_interval = "10s"

[keys.bad]
path = "~/x"
gate = "strict"
retain = "soon"
origins = ["local", "remote"]
prompt = "tty"
"#,
        );
        assert_eq!(
            reported,
            [
                "(agent.prompt_timeout): expected 5s to 110s | received: \"5m\"",
                "(agent.burst): expected 1s to 5m | received: \"0s\"",
                "(vault.server): expected https://<host> (http only for a loopback host) | received: \"http://vault.example.com\"",
                "(vault.cli_gate): expected none | confirm | master | received: \"passphrase\"",
                "(vault.sync_interval): expected at least 1m | received: \"10s\"",
                "(vault.relock_on[1]): expected screen-lock | suspend | logout | received: \"lid-close\"",
                "(keys.bad.gate): expected none | confirm | passphrase | master | received: \"strict\"",
                "(keys.bad.retain): expected never | session | a duration such as 15m or 8h | received: \"soon\"",
                "(keys.bad.origins[1]): expected local | wsl | container | unknown | forwarded:<host pattern> | forwarded:SHA256:<fingerprint> | received: \"remote\"",
                "(keys.bad.prompt): expected any | gui-only | received: \"tty\"",
            ]
        );
    }

    #[test]
    fn a_key_with_a_problem_is_left_out_and_the_load_fails() {
        let reported = errors("[keys.good]\npath = \"~/a\"\n[keys.bad]\ngate = \"confirm\"\n");
        assert_eq!(
            reported,
            [
                "(keys.bad.path): expected an absolute path to a private key file, or one starting with ~/ | received: nothing"
            ]
        );
    }

    #[test]
    fn unknown_fields_are_errors_that_show_the_line() {
        let reported = errors("[keys.a]\npath = \"~/a\"\ngatee = \"confirm\"\n");
        assert_eq!(reported.len(), 1);
        assert!(reported[0].starts_with("(config): "), "received: {}", reported[0]);
        assert!(reported[0].contains("unknown field `gatee`"), "received: {}", reported[0]);
        assert!(reported[0].contains("line 3"), "received: {}", reported[0]);
    }

    #[test]
    fn server_url_must_be_https_unless_loopback() {
        for server in [
            "https://vault.example.com",
            "https://vault.example.com:8443/base",
            "http://localhost:8222",
            "http://127.0.0.1:8222/",
            "http://[::1]:8222",
            // An internationalized name, kept as written: the client and the dialogs
            // use its ASCII form.
            "https://b\u{fc}cher.example",
            "https://v\u{430}ult.example.com",
        ] {
            let config: Config = format!("[vault]\nserver = \"{server}\"\n").parse().unwrap();
            assert_eq!(
                config.vaults.into_iter().next().unwrap().source.label(),
                server.trim_end_matches('/')
            );
        }
        for server in [
            "http://vault.example.com",
            "http://localhost.example.com",
            "http://user@evil.example.com:80@localhost",
            "http://localhost@evil.example.com",
            "vault.example.com",
            "ftp://localhost",
            "https://",
            // http is for `localhost` as written, not for a fullwidth look-alike.
            "http://\u{ff4c}ocalhost",
            "http://127.0.0.1.evil.example",
        ] {
            let reported = errors(&format!("[vault]\nserver = \"{server}\"\n"));
            assert_eq!(
                reported,
                [format!(
                    "(vault.server): expected https://<host> (http only for a loopback host) | received: {server:?}"
                )]
            );
        }
    }

    /// The refusal of a plain-http server names the rule the client's refusal names.
    #[test]
    fn the_refusal_of_plain_http_names_the_loopback_rule() {
        let reported = errors("[vault]\nserver = \"http://vault.example.com\"\n");
        assert_eq!(reported.len(), 1);
        assert!(
            reported[0].contains("(http only for a loopback host)"),
            "(refusal): expected it to name the loopback rule | received: {}",
            reported[0]
        );
        assert!(
            !reported[0].contains("only for localhost"),
            "(refusal): expected no mention of localhost alone | received: {}",
            reported[0]
        );
    }

    /// Text after an IPv6 literal's `]` was ignored, so `[::1]evil.example` passed as
    /// loopback: now only `:port` may follow, and the brackets must hold an IPv6 address.
    #[test]
    fn text_after_an_ipv6_literal_is_refused() {
        use crate::server_host::HostFault;
        for server in [
            "http://[::1]evil.example",
            "http://[::1]evil.example:8222",
            "https://[::1]evil.example",
            "http://[::1]:",
            "http://[::1]:80a",
            "http://[::1",
            "http://[evil.example]",
            "http://[]",
            "http://[fe80::1%25eth0]",
        ] {
            assert_eq!(
                errors(&format!("[vault]\nserver = \"{server}\"\n")),
                [format!(
                    "(vault.server): expected {} | received: {server:?}",
                    HostFault::BadIpv6Literal.expected()
                )]
            );
        }
        for server in ["http://[::1]", "http://[::1]:8222/vw", "https://[2001:db8::1]:8443"] {
            let config: Config = format!("[vault]\nserver = \"{server}\"\n").parse().unwrap();
            assert_eq!(config.vaults.len(), 1, "(server {server:?}): expected it taken");
        }
    }

    /// Issue #341: a host a URL parser or a resolver reads as another address than the one
    /// written, or one with a character no URL host holds, is refused at load, so the
    /// reload approval never shows a number the agent reaches as loopback.
    #[test]
    fn server_hosts_that_are_not_hosts_are_refused_with_the_reason() {
        use crate::server_host::HostFault;
        let refused = [
            ("https://2130706433", HostFault::NumericShorthand),
            ("https://0x7f.1", HostFault::NumericShorthand),
            ("https://127.1", HostFault::NumericShorthand),
            ("https://0x7f000001", HostFault::NumericShorthand),
            ("https://127.0.0.1.", HostFault::NumericShorthand),
            ("https://256.0.0.1", HostFault::NumericShorthand),
            ("https://0177.0.0.1", HostFault::LeadingZero),
            ("https://127.0.0.01:8443/vw", HostFault::LeadingZero),
            // `127.1` is loopback to a resolver; it is refused as a shorthand, not as an
            // http host that is not loopback.
            ("http://127.1", HostFault::NumericShorthand),
            ("http://2130706433:8222", HostFault::NumericShorthand),
            ("https://vault%2eexample.com", HostFault::NotAHost),
            ("https://vault.example.com\\evil", HostFault::NotAHost),
            ("https://vault\u{ff20}evil.example", HostFault::NotAHost),
        ];
        for (server, fault) in refused {
            assert_eq!(
                errors(&format!("[vault]\nserver = '{server}'\n")),
                [format!("(vault.server): expected {} | received: {server:?}", fault.expected())]
            );
        }
        // Loopback http is any plain 127/8 quad, as the vault client takes it.
        for server in ["http://127.0.0.2:8222", "http://LOCALHOST:8222", "https://127.0.0.1"] {
            let config: Config = format!("[vault]\nserver = \"{server}\"\n").parse().unwrap();
            assert_eq!(config.vaults.len(), 1, "(server {server:?}): expected it taken");
        }
    }

    /// Issue #353: the scheme is read without regard to case and stored in lower case, and
    /// a query, a fragment or whitespace is refused, as the vault client refuses them.
    #[test]
    fn server_url_scheme_case_query_fragment_and_whitespace() {
        for (server, stored) in [
            ("HTTPS://vault.example.com", "https://vault.example.com"),
            ("Https://vault.example.com:8443/vw/", "https://vault.example.com:8443/vw"),
            ("HTTP://localhost:8222", "http://localhost:8222"),
        ] {
            let config: Config = format!("[vault]\nserver = \"{server}\"\n").parse().unwrap();
            assert_eq!(config.vaults.into_iter().next().unwrap().source.label(), stored);
        }
        for (server, expected) in [
            ("https://vault.example.com?x=1", "no query or fragment"),
            ("https://vault.example.com/p?x", "no query or fragment"),
            ("HTTPS://vault.example.com#x", "no query or fragment"),
            ("https://vault.example.com/a b", "no spaces or control characters"),
            ("https://vault.example.com ", "no spaces or control characters"),
            (" https://vault.example.com", "no spaces or control characters"),
        ] {
            assert_eq!(
                errors(&format!("[vault]\nserver = '{server}'\n")),
                [format!("(vault.server): expected {expected} | received: {server:?}")]
            );
        }
        // Still refused for the same reason as before, in any case.
        for server in ["HTTP://vault.example.com", "FTP://localhost"] {
            assert_eq!(
                errors(&format!("[vault]\nserver = \"{server}\"\n")),
                [format!(
                    "(vault.server): expected https://<host> (http only for a loopback host) | received: {server:?}"
                )]
            );
        }
    }

    #[test]
    fn vault_section_needs_a_server() {
        assert_eq!(
            errors("[vault]\nlock_after = \"never\"\n"),
            ["(vault.server): expected a server URL | received: nothing"]
        );
    }

    #[test]
    fn quick_unlock_settings_default_to_fourteen_days_and_after_a_restart() {
        let default: Config = "[vault]\nserver = \"https://v\"\n".parse().unwrap();
        let vault = default.vaults.into_iter().next().unwrap();
        assert_eq!(vault.quick_unlock_max_age, Duration::from_secs(14 * 24 * 3600));
        assert!(vault.quick_unlock_after_restart);

        let set: Config = "[vault]\nserver = \"https://v\"\nquick_unlock_max_age = \"7d\"\n\
                           quick_unlock_after_restart = false\n"
            .parse()
            .unwrap();
        let vault = set.vaults.into_iter().next().unwrap();
        assert_eq!(vault.quick_unlock_max_age, Duration::from_secs(7 * 24 * 3600));
        assert!(!vault.quick_unlock_after_restart);
    }

    #[test]
    fn the_login_password_for_touch_id_is_off_until_the_file_turns_it_on() {
        let default: Config = "[vault]\nserver = \"https://v\"\n".parse().unwrap();
        let vault = default.vaults.into_iter().next().unwrap();
        assert!(
            !vault.quick_unlock_login_password,
            "(vault.quick_unlock_login_password): expected off by default | received: on"
        );

        let set: Config = "[vault]\nserver = \"https://v\"\nquick_unlock_login_password = true\n"
            .parse()
            .unwrap();
        let vault = set.vaults.into_iter().next().unwrap();
        assert!(vault.quick_unlock_login_password);

        let wrong =
            errors("[vault]\nserver = \"https://v\"\nquick_unlock_login_password = \"yes\"\n");
        assert_eq!(wrong.len(), 1, "(quick_unlock_login_password = \"yes\"): received: {wrong:?}");
    }

    #[test]
    fn quick_unlock_max_age_is_an_hour_to_ninety_days() {
        for (age, accepted) in
            [("59m", false), ("1h", true), ("90d", true), ("91d", false), ("0s", false)]
        {
            let text =
                format!("[vault]\nserver = \"https://v\"\nquick_unlock_max_age = \"{age}\"\n");
            match text.parse::<Config>() {
                Ok(config) => assert!(
                    accepted,
                    "(quick_unlock_max_age {age}): expected a refusal | received: {:?}",
                    config.vaults.into_iter().next().map(|vault| vault.quick_unlock_max_age)
                ),
                Err(errors) => {
                    assert!(!accepted, "(quick_unlock_max_age {age}): received: {errors}");
                    assert_eq!(
                        errors.to_string(),
                        format!(
                            "(vault.quick_unlock_max_age): expected 1h to 90d | received: {age:?}"
                        )
                    );
                }
            }
        }
        assert_eq!(
            errors("[vault]\nserver = \"https://v\"\nquick_unlock_max_age = \"soon\"\n").len(),
            1,
            "(quick_unlock_max_age soon): expected one problem"
        );
    }

    #[test]
    fn vault_lock_after_accepts_never_and_defaults_to_fifteen_minutes() {
        let never: Config =
            "[vault]\nserver = \"https://v\"\nlock_after = \"never\"\n".parse().unwrap();
        assert_eq!(never.vaults.into_iter().next().unwrap().lock_after, None);
        let default: Config = "[vault]\nserver = \"https://v\"\n".parse().unwrap();
        assert_eq!(
            default.vaults.into_iter().next().unwrap().lock_after,
            Some(Duration::from_secs(900))
        );
        assert_eq!(
            errors("[vault]\nserver = \"https://v\"\nlock_after = \"soon\"\n"),
            ["(vault.lock_after): expected never | a duration such as 15m | received: \"soon\""]
        );
    }

    #[test]
    fn strict_gate_refuses_retention() {
        assert_eq!(
            errors("[keys.a]\npath = \"~/a\"\ngate = \"passphrase\"\nretain = \"8h\"\n"),
            [
                "(keys.a.retain): expected never with gate = \"passphrase\" (the key is asked for on every use) | received: \"8h\""
            ]
        );
        assert_eq!(
            errors("[keys.a]\npath = \"~/a\"\ngate = \"passphrase\"\nmax_retain = \"1h\"\n"),
            [
                "(keys.a.max_retain): expected never with gate = \"passphrase\" (the key is asked for on every use) | received: \"1h\""
            ]
        );
    }

    #[test]
    fn retain_above_the_ceiling_is_an_error() {
        assert_eq!(
            errors("[keys.a]\npath = \"~/a\"\nretain = \"8h\"\nmax_retain = \"1h\"\n"),
            ["(keys.a.retain): expected at most max_retain (1h) | received: \"8h\""]
        );
    }

    #[test]
    fn unencrypted_key_needs_the_opt_in_and_cannot_use_the_passphrase_gate() {
        let config: Config =
            "[keys.ci]\npath = \"~/a\"\nallow_unencrypted = true\ngate = \"none\"\n"
                .parse()
                .unwrap();
        assert!(matches!(config.keys[0].source, KeySource::File { allow_unencrypted: true, .. }));
        let reported =
            errors("[keys.ci]\npath = \"~/a\"\nallow_unencrypted = true\ngate = \"passphrase\"\n");
        assert_eq!(reported.len(), 1);
        assert!(
            reported[0].starts_with(
                "(keys.ci.gate): expected none | confirm with allow_unencrypted = true"
            ),
            "received: {}",
            reported[0]
        );
    }

    #[test]
    fn a_file_key_may_name_its_certificate_by_an_absolute_or_home_path() {
        let absolute = std::env::temp_dir().join("work-cert.pub");
        for certificate in [absolute.to_str().unwrap(), "~/certs/work-cert.pub", "~"] {
            let text = format!("[keys.work]\npath = \"~/a\"\ncertificate = {certificate:?}\n");
            let config: Config = text.parse().unwrap_or_else(|errors| {
                panic!("(certificate {certificate:?}): expected it accepted | received: {errors}")
            });
            let KeySource::File { certificate: read, .. } = &config.keys[0].source else {
                panic!("expected a file key | received: {:?}", config.keys[0].source);
            };
            assert_eq!(read.as_deref(), Some(certificate), "(certificate {certificate:?})");
        }
        let bare: Config = "[keys.work]\npath = \"~/a\"\n".parse().unwrap();
        assert!(
            matches!(bare.keys[0].source, KeySource::File { certificate: None, .. }),
            "(no certificate setting): expected None | received: {:?}",
            bare.keys[0].source
        );
    }

    #[test]
    fn a_certificate_path_that_is_relative_or_empty_is_refused() {
        for (written, shown) in [("certs/work-cert.pub", "\"certs/work-cert.pub\""), ("", "\"\"")] {
            let reported =
                errors(&format!("[keys.work]\npath = \"~/a\"\ncertificate = {written:?}\n"));
            assert_eq!(
                reported,
                [format!(
                    "(keys.work.certificate): expected an absolute path to a certificate file, \
                     or one starting with ~/ | received: {shown}"
                )]
            );
        }
    }

    /// A relative path worked from the shell that started the agent and failed once the
    /// agent started at login.
    #[test]
    fn a_relative_path_to_a_key_or_a_prompter_is_refused() {
        for (setting, file, what) in [
            ("agent.prompter", "[agent]\nprompter", "a program"),
            ("keys.work.path", "[keys.work]\npath", "a private key file"),
            (
                "keys.work.path",
                "[keys.work]\nsource = \"security-key\"\npath",
                "a security key file (id_ed25519_sk, id_ecdsa_sk)",
            ),
        ] {
            for relative in ["id", "./id", "~other/id"] {
                assert_eq!(
                    errors(&format!("{file} = {relative:?}\n")),
                    [format!(
                        "({setting}): expected an absolute path to {what}, or one starting with \
                         ~/ | received: {relative:?}"
                    )]
                );
            }
        }
        let bundled: Config = "[agent]\nprompter = \"\"\n".parse().unwrap();
        assert_eq!(bundled.agent.prompter, None, "(empty prompter): expected the bundled one");
    }

    #[test]
    fn a_vault_key_takes_no_certificate_setting() {
        let reported = errors(
            "[keys.a]\nsource = \"vault\"\nitem = \"GitHub\"\ncertificate = \"/tmp/a-cert.pub\"\n",
        );
        assert_eq!(reported.len(), 1, "received: {reported:?}");
        assert!(
            reported[0].starts_with(
                "(keys.a.certificate): expected this field only on a file key | received: a value"
            ),
            "received: {}",
            reported[0]
        );
    }

    #[test]
    fn file_and_vault_fields_do_not_mix() {
        assert_eq!(
            errors("[keys.a]\npath = \"~/a\"\nitem = \"GitHub\"\ngate = \"master\"\n"),
            [
                "(keys.a.item): expected no vault selector on a file key | received: a value",
                "(keys.a.gate): expected none | confirm | passphrase for a file key | received: \"master\"",
            ]
        );
        assert_eq!(
            errors(
                "[keys.a]\nsource = \"vault\"\nitem = \"GitHub\"\npath = \"~/a\"\nallow_unencrypted = true\ngate = \"passphrase\"\n"
            ),
            [
                "(keys.a.path): expected no path on a vault key | received: a value",
                "(keys.a.allow_unencrypted): expected this field only on a file key | received: a value",
                "(keys.a.gate): expected none | confirm | master for a vault key | received: \"passphrase\"",
            ]
        );
    }

    #[test]
    fn vault_key_needs_exactly_one_selector() {
        assert_eq!(
            errors("[keys.a]\nsource = \"vault\"\n"),
            ["(keys.a): expected exactly one of item_id | fingerprint | item | received: 0"]
        );
        assert_eq!(
            errors("[keys.a]\nsource = \"vault\"\nitem = \"x\"\nitem_id = \"y\"\n"),
            ["(keys.a): expected exactly one of item_id | fingerprint | item | received: 2"]
        );
        assert_eq!(
            errors("[keys.a]\nsource = \"vault\"\nfingerprint = \"MD5:aa\"\n"),
            ["(keys.a.fingerprint): expected SHA256:<base64> | received: \"MD5:aa\""]
        );
        let by_id: Config = "[keys.a]\nsource = \"vault\"\nitem_id = \"uuid\"\n".parse().unwrap();
        assert!(matches!(
            &by_id.keys[0].source,
            KeySource::Vault { selector: VaultKeySelector::ItemId(id), .. } if id == "uuid"
        ));
    }

    #[test]
    fn key_names_are_restricted_to_safe_characters() {
        let reported = errors("[keys.\"my key\"]\npath = \"~/a\"\n");
        assert_eq!(
            reported,
            [
                "(keys.my key): expected a name made of letters, digits, '_', '-' or '.' | received: \"my key\""
            ]
        );
    }

    #[test]
    fn unknown_source_and_empty_origins_are_errors() {
        assert_eq!(
            errors("[keys.a]\nsource = \"keychain\"\npath = \"~/a\"\n"),
            [
                "(keys.a.source): expected file | vault | security-key | tpm | secure-enclave | received: \"keychain\""
            ]
        );
        assert_eq!(
            errors("[keys.a]\npath = \"~/a\"\norigins = []\n"),
            ["(keys.a.origins): expected at least one origin | received: []"]
        );
    }

    #[test]
    fn refused_fields_are_reported_in_order_and_only_when_written() {
        let mut problems = Problems(Vec::new());
        let fields = [("blob", true), ("vault", false), ("path", true)];
        problems.refuse_present("keys.a", &fields, |field| format!("refused {field}"));
        let received: Vec<String> = problems.0.iter().map(ToString::to_string).collect();
        assert_eq!(
            received,
            ["(keys.a.blob): refused blob", "(keys.a.path): refused path"],
            "(refused fields): expected the written ones in the order given"
        );
    }

    fn security_key_entry(config: &Config) -> (&str, &KeyPolicy) {
        match &config.keys[0].source {
            KeySource::SecurityKey { path, policy } => (path, policy),
            other => panic!("expected a security key entry | received: {other:?}"),
        }
    }

    #[test]
    fn a_security_key_entry_takes_a_path_and_the_settings_of_a_request() {
        let config: Config =
            "[keys.fido]\nsource = \"security-key\"\npath = \"~/.ssh/id_ed25519_sk\"\n"
                .parse()
                .unwrap();
        let (path, policy) = security_key_entry(&config);
        assert_eq!(path, "~/.ssh/id_ed25519_sk");
        assert_eq!(policy.gate, Gate::Confirm, "(default gate): expected confirm");
        assert_eq!(policy.origins, [OriginRule::Local]);
        assert!(policy.burst, "(burst under confirm): expected the default of a confirm gate");
        // Nothing is unlocked for a device key, so nothing is retained, and the rest is as
        // an entry that sets nothing, so adding one is no change from the defaults.
        assert_eq!((policy.retain, policy.max_retain), (Retention::Never, Retention::Never));
        assert_eq!(policy.relock_on, RelockEvent::defaults());

        let open: Config = "[keys.fido]\nsource = \"security-key\"\npath = \"~/id_ecdsa_sk\"\n\
                            gate = \"none\"\norigins = [\"local\", \"wsl\"]\nprompt = \"gui-only\"\n\
                            burst = false\n"
            .parse()
            .unwrap();
        let (_, policy) = security_key_entry(&open);
        assert_eq!(policy.gate, Gate::None);
        assert_eq!(policy.origins, [OriginRule::Local, OriginRule::Wsl]);
        assert_eq!(policy.prompt, PromptMode::GuiOnly);
        assert!(!policy.burst);
    }

    #[test]
    fn a_security_key_entry_needs_a_path_and_refuses_what_never_applies() {
        assert_eq!(
            errors("[keys.fido]\nsource = \"security-key\"\n"),
            ["(keys.fido.path): expected an absolute path to a security key file (id_ed25519_sk, \
                 id_ecdsa_sk), or one starting with ~/ | received: nothing"]
        );
        let gate = |gate: &str| {
            errors(&format!(
                "[keys.fido]\nsource = \"security-key\"\npath = \"~/k\"\ngate = \"{gate}\"\n"
            ))
        };
        for refused in ["passphrase", "master"] {
            let problems = gate(refused);
            assert_eq!(problems.len(), 1, "(gate {refused}): received: {problems:?}");
            assert!(
                problems[0].starts_with(&format!(
                    "(keys.fido.gate): expected none | confirm for a security key | received: \"{refused}\""
                )),
                "(gate {refused}): received: {problems:?}"
            );
        }
        let unlock_setting = |setting: &str| {
            errors(&format!("[keys.fido]\nsource = \"security-key\"\npath = \"~/k\"\n{setting}\n"))
        };
        for (field, line) in [
            ("retain", "retain = \"8h\""),
            ("max_retain", "max_retain = \"8h\""),
            ("relock_on", "relock_on = [\"suspend\"]"),
        ] {
            let problems = unlock_setting(line);
            assert_eq!(problems.len(), 1, "({field}): received: {problems:?}");
            assert!(
                problems[0].starts_with(&format!(
                    "(keys.fido.{field}): expected no retention or relock setting on a security key | received: a value"
                )),
                "({field}): received: {problems:?}"
            );
        }
        for (field, line) in [
            ("allow_unencrypted", "allow_unencrypted = true"),
            ("certificate", "certificate = \"/k-cert.pub\""),
        ] {
            assert_eq!(
                unlock_setting(line),
                [format!(
                    "(keys.fido.{field}): expected this field only on a file key | received: a value"
                )]
            );
        }
        for (field, line) in [
            ("vault", "vault = \"work\""),
            ("item", "item = \"x\""),
            ("item_id", "item_id = \"x\""),
        ] {
            assert_eq!(
                unlock_setting(line),
                [format!(
                    "(keys.fido.{field}): expected no vault selector on a security key | received: a value"
                )]
            );
        }
    }

    /// The window's policy editor offers the controls this table names (a gate from
    /// `Gate::SECURITY_KEY`, the settings that apply), so the file's parser has to take
    /// exactly those and refuse the rest.
    #[test]
    fn the_parser_takes_the_settings_and_gates_the_editor_offers_a_security_key() {
        let loads = |line: &str| {
            let text = format!("[keys.fido]\nsource = \"security-key\"\npath = \"~/k\"\n{line}\n");
            text.parse::<Config>().is_ok()
        };
        for setting in PolicySetting::ALL {
            let line = match setting {
                PolicySetting::Gate => "gate = \"confirm\"",
                PolicySetting::Retain => "retain = \"8h\"",
                PolicySetting::MaxRetain => "max_retain = \"8h\"",
                PolicySetting::RelockOn => "relock_on = [\"suspend\"]",
                PolicySetting::Origins => "origins = [\"local\", \"wsl\"]",
                PolicySetting::Prompt => "prompt = \"gui-only\"",
                PolicySetting::Burst => "burst = false",
                PolicySetting::SignSession => "sign_session = \"1h\"",
            };
            assert_eq!(
                loads(line),
                setting.applies_to_security_key(),
                "({setting} on a security key): expected the configuration to take it exactly when \
                 applies_to_security_key says so | received: {line:?}"
            );
        }
        for gate in [Gate::None, Gate::Confirm, Gate::Passphrase, Gate::Master] {
            assert_eq!(
                loads(&format!("gate = \"{gate}\"")),
                Gate::SECURITY_KEY.contains(&gate),
                "(gate {gate} on a security key): expected the configuration to take it exactly \
                 when Gate::SECURITY_KEY lists it"
            );
        }
    }

    const TPM_ENTRY: &str = "[keys.tpm]\nsource = \"tpm\"\nkey_name = \"chaveiro-ssh-julio-tpm\"\n\
                             public_key = \"ecdsa-sha2-nistp256 AAAAE2VjZHNh\"\n";

    #[test]
    fn a_tpm_entry_takes_a_key_name_a_public_key_and_the_settings_of_a_request() {
        let config: Config = TPM_ENTRY.parse().unwrap();
        let KeySource::Tpm { key_name, public_key, policy } = &config.keys[0].source else {
            panic!("expected a TPM entry | received: {:?}", config.keys[0].source);
        };
        assert_eq!(key_name, "chaveiro-ssh-julio-tpm");
        assert_eq!(public_key, "ecdsa-sha2-nistp256 AAAAE2VjZHNh");
        assert_eq!(policy.gate, Gate::Confirm, "(default gate): expected confirm");
        assert_eq!(policy.origins, [OriginRule::Local]);
        assert_eq!((policy.retain, policy.max_retain), (Retention::Never, Retention::Never));
        let open: Config =
            format!("{TPM_ENTRY}gate = \"none\"\norigins = [\"local\", \"wsl\"]\nburst = false\n")
                .parse()
                .unwrap();
        let (_, policy) = (&open.keys[0].name, open.keys[0].source.own_policy().unwrap());
        assert_eq!(policy.gate, Gate::None);
        assert_eq!(policy.origins, [OriginRule::Local, OriginRule::Wsl]);
        assert!(!open.keys[0].source.is_held_by_vault(VaultConfig::DEFAULT_NAME));
    }

    #[test]
    fn a_tpm_entry_needs_a_name_of_this_program_and_a_p256_public_line() {
        assert_eq!(
            errors("[keys.tpm]\nsource = \"tpm\"\n"),
            [
                "(keys.tpm.key_name): expected the name of a key chaveiro made in the TPM, \
                 chaveiro-ssh-<user>-<key> in letters, digits, '-' and '_' | received: nothing",
                "(keys.tpm.public_key): expected the public key of the TPM key, an \
                 ecdsa-sha2-nistp256 line | received: nothing"
            ]
        );
        for name in ["Windows Hello", "chaveiro-ssh-a b", "other-julio-tpm", "chaveiro-ssh-é"] {
            let problems = errors(&format!(
                "[keys.tpm]\nsource = \"tpm\"\nkey_name = \"{name}\"\n\
                 public_key = \"ecdsa-sha2-nistp256 AAAA\"\n"
            ));
            assert_eq!(
                problems.len(),
                1,
                "(key_name {name:?}): expected one problem | received: {problems:?}"
            );
            assert!(
                problems[0]
                    .starts_with("(keys.tpm.key_name): expected the name of a key chaveiro made"),
                "(key_name {name:?}): received: {problems:?}"
            );
        }
        for line in ["ssh-ed25519 AAAA", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384 AAAA"] {
            let problems = errors(&format!(
                "[keys.tpm]\nsource = \"tpm\"\nkey_name = \"chaveiro-ssh-a-b\"\npublic_key = \"{line}\"\n"
            ));
            assert_eq!(
                problems,
                [format!(
                    "(keys.tpm.public_key): expected the public key of the TPM key, an \
                     ecdsa-sha2-nistp256 line | received: {line:?}"
                )]
            );
        }
    }

    #[test]
    fn a_tpm_entry_refuses_a_path_unlock_settings_and_a_gate_it_cannot_keep() {
        let with = |extra: &str| errors(&format!("{TPM_ENTRY}{extra}\n"));
        assert_eq!(
            with("path = \"~/k\""),
            [
                "(keys.tpm.path): expected no path on a TPM key | received: a value; the key is named by key_name"
            ]
        );
        for refused in ["passphrase", "master"] {
            let problems = with(&format!("gate = \"{refused}\""));
            assert_eq!(problems.len(), 1, "(gate {refused}): received: {problems:?}");
            assert!(
                problems[0].starts_with(&format!(
                    "(keys.tpm.gate): expected none | confirm for a TPM key | received: \"{refused}\""
                )),
                "(gate {refused}): received: {problems:?}"
            );
        }
        let problems = with("retain = \"8h\"");
        assert!(
            problems.len() == 1
                && problems[0].starts_with(
                    "(keys.tpm.retain): expected no retention or relock setting on a TPM key | received: a value"
                ),
            "(retain on a TPM key): received: {problems:?}"
        );
        assert_eq!(
            with("vault = \"work\""),
            ["(keys.tpm.vault): expected no vault selector on a TPM key | received: a value"]
        );
        assert_eq!(
            with("certificate = \"/c-cert.pub\""),
            ["(keys.tpm.certificate): expected this field only on a file key | received: a value"]
        );
    }

    #[test]
    fn two_tpm_entries_may_not_name_one_provider_key() {
        // A copied entry would make `ssh rm` of one delete the key of the other, for good.
        let copied = format!("{TPM_ENTRY}\n{}", TPM_ENTRY.replace("[keys.tpm]", "[keys.copy]"));
        assert_eq!(
            errors(&copied),
            ["(keys.copy.key_name): expected a key name no other entry uses | received: \
                 \"chaveiro-ssh-julio-tpm\", which keys.tpm names too"]
        );
        // The provider's names ignore case, so a name that differs only by it is the same key.
        let shouting = format!(
            "{TPM_ENTRY}\n{}",
            TPM_ENTRY
                .replace("[keys.tpm]", "[keys.other]")
                .replace("chaveiro-ssh-julio-tpm", "CHAVEIRO-SSH-JULIO-TPM")
        );
        assert_eq!(
            errors(&shouting).len(),
            1,
            "(key name in another case): {:?}",
            errors(&shouting)
        );
        let apart = format!(
            "{TPM_ENTRY}\n{}",
            TPM_ENTRY
                .replace("[keys.tpm]", "[keys.apart]")
                .replace("chaveiro-ssh-julio-tpm", "chaveiro-ssh-julio-apart")
        );
        assert!(
            apart.parse::<Config>().is_ok(),
            "(two TPM entries with two key names): expected the file to load"
        );
    }

    #[test]
    fn the_device_fields_belong_to_the_entries_of_their_own_source_only() {
        for source in
            ["file\"\npath = \"~/k", "security-key\"\npath = \"~/k", "vault\"\nitem = \"x"]
        {
            for (field, line, belongs_to) in [
                ("key_name", "key_name = \"chaveiro-ssh-a-b\"", "a TPM key"),
                (
                    "public_key",
                    "public_key = \"ecdsa-sha2-nistp256 AAAA\"",
                    "a TPM or Secure Enclave key",
                ),
                ("blob", "blob = \"AAAA\"", "a Secure Enclave key"),
            ] {
                let problems = errors(&format!(
                    "[vault]\nserver = \"https://v\"\n[keys.k]\nsource = \"{source}\"\n{line}\n"
                ));
                assert_eq!(
                    problems,
                    [format!(
                        "(keys.k.{field}): expected this field only on {belongs_to} | received: a value"
                    )],
                    "({field} on {source:?})"
                );
            }
        }
    }

    const ENCLAVE_ENTRY: &str = "[keys.mac]\nsource = \"secure-enclave\"\nblob = \"AAECAwQF\"\n\
         public_key = \"ecdsa-sha2-nistp256 AAAAE2VjZHNh\"\n";

    #[test]
    fn a_secure_enclave_entry_takes_a_blob_a_public_key_and_the_settings_of_a_request() {
        let config: Config = ENCLAVE_ENTRY.parse().unwrap();
        let KeySource::SecureEnclave { blob, public_key, policy } = &config.keys[0].source else {
            panic!("expected a Secure Enclave entry | received: {:?}", config.keys[0].source);
        };
        assert_eq!(blob, "AAECAwQF");
        assert_eq!(public_key, "ecdsa-sha2-nistp256 AAAAE2VjZHNh");
        assert_eq!(policy.gate, Gate::Confirm, "(default gate): expected confirm");
        assert_eq!(policy.origins, [OriginRule::Local]);
        assert_eq!((policy.retain, policy.max_retain), (Retention::Never, Retention::Never));
        let source = &config.keys[0].source;
        assert!(!source.is_held_by_vault(VaultConfig::DEFAULT_NAME));
        assert!(
            source.own_policy().is_some(),
            "(own_policy of a Secure Enclave key): expected Some"
        );
        let open: Config = format!(
            "{ENCLAVE_ENTRY}gate = \"none\"\norigins = [\"local\", \"wsl\"]\nburst = false\n"
        )
        .parse()
        .unwrap();
        let policy = open.keys[0].source.own_policy().unwrap();
        assert_eq!(policy.gate, Gate::None);
        assert_eq!(policy.origins, [OriginRule::Local, OriginRule::Wsl]);
        assert!(!policy.burst);
    }

    #[test]
    fn a_secure_enclave_entry_needs_a_base64_blob_and_a_p256_public_line() {
        assert_eq!(
            errors("[keys.mac]\nsource = \"secure-enclave\"\n"),
            [
                "(keys.mac.blob): expected the base64 of the wrapped key chaveiro made in the \
                 Secure Enclave, up to 5464 characters | received: nothing",
                "(keys.mac.public_key): expected the public key of the Secure Enclave key, an \
                 ecdsa-sha2-nistp256 line | received: nothing"
            ]
        );
        let too_long = "A".repeat(KeySource::ENCLAVE_BLOB_MAX_CHARACTERS + 4);
        for (label, blob, received) in [
            ("not base64", "not base64!".to_owned(), "11 characters starting \"not base64!\""),
            ("unpadded", "AAECA".to_owned(), "5 characters starting \"AAECA\""),
            ("too long", too_long.clone(), "5468 characters starting \"AAAAAAAAAAAAAAAAAAAAAAAA\""),
        ] {
            assert_eq!(
                errors(&format!(
                    "[keys.mac]\nsource = \"secure-enclave\"\nblob = \"{blob}\"\n\
                     public_key = \"ecdsa-sha2-nistp256 AAAA\"\n"
                )),
                [format!(
                    "(keys.mac.blob): expected the base64 of the wrapped key chaveiro made in \
                     the Secure Enclave, up to 5464 characters | received: {received}"
                )],
                "({label})"
            );
        }
        let largest = "A".repeat(KeySource::ENCLAVE_BLOB_MAX_CHARACTERS);
        assert!(
            format!(
                "[keys.mac]\nsource = \"secure-enclave\"\nblob = \"{largest}\"\n\
                 public_key = \"ecdsa-sha2-nistp256 AAAA\"\n"
            )
            .parse::<Config>()
            .is_ok(),
            "(blob of the most characters): expected the configuration to load"
        );
        for line in ["ssh-ed25519 AAAA", "ecdsa-sha2-nistp256", ""] {
            assert_eq!(
                errors(&format!(
                    "[keys.mac]\nsource = \"secure-enclave\"\nblob = \"AAAA\"\npublic_key = \"{line}\"\n"
                )),
                [format!(
                    "(keys.mac.public_key): expected the public key of the Secure Enclave key, an \
                     ecdsa-sha2-nistp256 line | received: {}",
                    if line.is_empty() { "nothing".to_owned() } else { format!("{line:?}") }
                )],
                "(public key {line:?})"
            );
        }
    }

    #[test]
    fn a_secure_enclave_entry_refuses_a_path_a_key_name_and_what_it_cannot_keep() {
        let with = |extra: &str| errors(&format!("{ENCLAVE_ENTRY}{extra}\n"));
        assert_eq!(
            with("path = \"~/k\""),
            ["(keys.mac.path): expected no path on a Secure Enclave key | received: a value; \
              the key is the one blob gives back"]
        );
        assert_eq!(
            with("key_name = \"chaveiro-ssh-a-b\""),
            ["(keys.mac.key_name): expected this field only on a TPM key | received: a value"]
        );
        assert_eq!(
            with("gate = \"passphrase\""),
            ["(keys.mac.gate): expected none | confirm for a Secure Enclave key | received: \
              \"passphrase\" (the key has no passphrase or master password; the device asks for \
              its own touch or PIN)"]
        );
        assert_eq!(
            with("retain = \"8h\""),
            ["(keys.mac.retain): expected no retention or relock setting on a Secure Enclave key \
              | received: a value (the device signs after each touch; nothing is kept unlocked)"]
        );
    }

    #[test]
    fn a_tpm_entry_refuses_a_blob() {
        assert_eq!(
            errors(&format!("{TPM_ENTRY}blob = \"AAAA\"\n")),
            [
                "(keys.tpm.blob): expected this field only on a Secure Enclave key | received: a value"
            ]
        );
    }

    #[test]
    fn the_parser_takes_the_settings_and_gates_the_editor_offers_a_tpm_key() {
        let loads = |line: &str| format!("{TPM_ENTRY}{line}\n").parse::<Config>().is_ok();
        for setting in PolicySetting::ALL {
            let line = match setting {
                PolicySetting::Gate => "gate = \"confirm\"",
                PolicySetting::Retain => "retain = \"8h\"",
                PolicySetting::MaxRetain => "max_retain = \"8h\"",
                PolicySetting::RelockOn => "relock_on = [\"suspend\"]",
                PolicySetting::Origins => "origins = [\"local\", \"wsl\"]",
                PolicySetting::Prompt => "prompt = \"gui-only\"",
                PolicySetting::Burst => "burst = false",
                PolicySetting::SignSession => "sign_session = \"1h\"",
            };
            assert_eq!(
                loads(line),
                setting.applies_to_security_key(),
                "({setting} on a TPM key): expected the configuration to take it exactly when \
                 applies_to_security_key says so | received: {line:?}"
            );
        }
        for gate in [Gate::None, Gate::Confirm, Gate::Passphrase, Gate::Master] {
            assert_eq!(loads(&format!("gate = \"{gate}\"")), Gate::SECURITY_KEY.contains(&gate));
        }
    }

    #[test]
    fn a_security_key_is_not_held_by_a_vault_and_owns_its_policy() {
        let config: Config =
            "[keys.fido]\nsource = \"security-key\"\npath = \"~/k\"\n".parse().unwrap();
        let source = &config.keys[0].source;
        assert!(!source.is_held_by_vault(VaultConfig::DEFAULT_NAME));
        assert!(source.own_policy().is_some(), "(own_policy of a security key): expected Some");
        let vault: Config =
            "[vault]\nserver = \"https://v\"\n[keys.a]\nsource = \"vault\"\nitem = \"x\"\n"
                .parse()
                .unwrap();
        assert!(
            vault.keys[0].source.own_policy().is_none(),
            "(own_policy of a vault key): expected None, its item carries the policy"
        );
    }

    #[test]
    fn a_vault_without_a_kind_is_an_account_on_a_server() {
        let implied: Config =
            "[vault]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n".parse().unwrap();
        let named: Config = "[vault]\nkind = \"bitwarden\"\nserver = \"https://v\"\n\
                             email = \"ana@example.com\"\n"
            .parse()
            .unwrap();
        let source = VaultSource::Bitwarden {
            server: "https://v".into(),
            email: Some("ana@example.com".into()),
        };
        assert_eq!(implied.vaults.first().map(|vault| &vault.source), Some(&source));
        assert_eq!(named.vaults, implied.vaults);
        assert_eq!(source.label(), "https://v");
        assert_eq!(source.email(), Some("ana@example.com"));
    }

    #[test]
    fn a_keepass_vault_names_a_file_and_maybe_a_key_file() {
        let bare: Config = "[vault]\nkind = \"keepass\"\npath = \"~/keys.kdbx\"\n".parse().unwrap();
        let bare = bare.vaults.into_iter().next().unwrap();
        assert_eq!(
            bare.source,
            VaultSource::KeePass {
                path: "~/keys.kdbx".into(),
                key_file: None,
                accept_weak_kdf: false,
                backups: VaultConfig::DEFAULT_BACKUPS,
            }
        );
        assert_eq!(bare.source.label(), "~/keys.kdbx");
        assert_eq!(bare.source.email(), None);
        // What every vault has keeps its default.
        assert_eq!(bare.lock_after, Some(VaultConfig::DEFAULT_LOCK_AFTER));
        assert_eq!(bare.cli_gate, Gate::Confirm);

        let full: Config = "[vault]\nkind = \"keepass\"\npath = \"~/keys.kdbx\"\n\
                            key_file = \"~/keys.keyx\"\naccept_weak_kdf = true\n\
                            backups = 0\nlock_after = \"5m\"\n"
            .parse()
            .unwrap();
        let full = full.vaults.into_iter().next().unwrap();
        assert_eq!(
            full.source,
            VaultSource::KeePass {
                path: "~/keys.kdbx".into(),
                key_file: Some("~/keys.keyx".into()),
                accept_weak_kdf: true,
                backups: 0,
            }
        );
        assert_eq!(full.lock_after, Some(Duration::from_secs(300)));
    }

    #[test]
    fn a_vault_setting_of_the_other_kind_is_reported() {
        assert_eq!(
            errors(
                "[vault]\nkind = \"keepass\"\npath = \"~/k.kdbx\"\nserver = \"https://v\"\n\
                 email = \"a@b\"\nsync_interval = \"5m\"\n"
            ),
            [
                "(vault.server): expected it only with kind = \"bitwarden\" | received: kind = \"keepass\"",
                "(vault.email): expected it only with kind = \"bitwarden\" | received: kind = \"keepass\"",
                "(vault.sync_interval): expected it only with kind = \"bitwarden\" | received: kind = \"keepass\"",
            ]
        );
        assert_eq!(
            errors(
                "[vault]\nserver = \"https://v\"\npath = \"~/k.kdbx\"\nkey_file = \"~/k\"\n\
                 accept_weak_kdf = false\nbackups = 3\n"
            ),
            [
                "(vault.path): expected it only with kind = \"keepass\" | received: kind = \"bitwarden\"",
                "(vault.key_file): expected it only with kind = \"keepass\" | received: kind = \"bitwarden\"",
                "(vault.accept_weak_kdf): expected it only with kind = \"keepass\" | received: kind = \"bitwarden\"",
                "(vault.backups): expected it only with kind = \"keepass\" | received: kind = \"bitwarden\"",
            ]
        );
    }

    #[test]
    fn a_keepass_vault_needs_a_path_that_does_not_depend_on_where_the_agent_started() {
        assert_eq!(
            errors("[vault]\nkind = \"keepass\"\n"),
            [
                "(vault.path): expected an absolute path to a .kdbx file, or one starting with ~/ | received: nothing"
            ]
        );
        assert_eq!(
            errors("[vault]\nkind = \"keepass\"\npath = \"keys.kdbx\"\nkey_file = \"k\"\n"),
            [
                "(vault.path): expected an absolute path to a .kdbx file, or one starting with ~/ | received: \"keys.kdbx\"",
                "(vault.key_file): expected an absolute path to a key file, or one starting with ~/ | received: \"k\"",
            ]
        );
    }

    #[test]
    fn more_copies_of_a_database_than_the_most_is_reported() {
        assert_eq!(
            errors("[vault]\nkind = \"keepass\"\npath = \"~/k.kdbx\"\nbackups = 1001\n"),
            ["(vault.backups): expected 0 to 1000 copies | received: 1001"]
        );
    }

    #[test]
    fn an_unknown_vault_kind_is_reported() {
        assert_eq!(
            errors("[vault]\nkind = \"1password\"\nserver = \"https://v\"\n"),
            ["(vault.kind): expected bitwarden | keepass | received: \"1password\""]
        );
    }

    #[test]
    fn expand_home_replaces_only_a_leading_tilde() {
        let home = Path::new("/home/ana");
        assert_eq!(expand_home("~/.ssh/id", home), Path::new("/home/ana/.ssh/id"));
        assert_eq!(expand_home("~", home), home);
        assert_eq!(expand_home("~\\.ssh\\id", home), home.join(".ssh\\id"));
        assert_eq!(expand_home("/etc/ssh/key", home), Path::new("/etc/ssh/key"));
        assert_eq!(expand_home("~other/key", home), Path::new("~other/key"));
        assert_eq!(expand_home("relative/~/key", home), Path::new("relative/~/key"));
    }

    #[test]
    fn errors_display_one_per_line() {
        let error =
            "[agent]\nburst = \"x\"\nprompt_timeout = \"y\"\n".parse::<Config>().unwrap_err();
        assert_eq!(error.to_string().lines().count(), 2);
    }

    #[test]
    fn the_language_follows_the_system_unless_the_agent_table_names_one() {
        let system: Config = "".parse().unwrap();
        assert_eq!(system.agent.language, None, "(no language): expected the system's");

        for (written, expected) in [
            ("pt-BR", Language::BrazilianPortuguese),
            ("pt_BR", Language::BrazilianPortuguese),
            ("en", Language::English),
        ] {
            let config: Config = format!("[agent]\nlanguage = \"{written}\"\n").parse().unwrap();
            assert_eq!(config.agent.language, Some(expected), "(language = {written:?})");
        }
    }

    #[test]
    fn screen_capture_is_refused_unless_the_agent_table_allows_it() {
        let default = Config::default();
        assert!(
            !default.agent.allow_screen_capture,
            "(no allow_screen_capture): expected capture refused"
        );
        for (written, expected) in [("true", true), ("false", false)] {
            let config: Config =
                format!("[agent]\nallow_screen_capture = {written}\n").parse().unwrap();
            assert_eq!(
                config.agent.allow_screen_capture, expected,
                "(allow_screen_capture = {written}): expected {expected}"
            );
        }
        assert!(
            "[agent]\nallow_screen_capture = \"yes\"\n".parse::<Config>().is_err(),
            "(allow_screen_capture = \"yes\"): expected a boolean to be required"
        );
    }

    #[test]
    fn the_openssh_pipe_is_off_unless_asked_for() {
        let default: Config = "".parse().unwrap();
        assert!(!default.agent.openssh_pipe, "(no openssh_pipe): expected it off");
        let set: Config = "[agent]\nopenssh_pipe = true\n".parse().unwrap();
        assert!(set.agent.openssh_pipe, "(openssh_pipe = true): expected it on");
        assert!(
            "[agent]\nopenssh_pipe = \"yes\"\n".parse::<Config>().is_err(),
            "(openssh_pipe = \"yes\"): expected a boolean to be required"
        );
    }

    #[test]
    fn a_language_without_a_catalog_is_reported_with_the_ones_there_are() {
        let reported = errors("[agent]\nlanguage = \"fr\"\n");

        assert_eq!(
            reported,
            ["(agent.language): expected one of \"en\", \"pt-BR\" | received: \"fr\""]
        );
    }

    #[test]
    fn the_window_table_defaults_to_a_tray_and_no_start_with_the_agent() {
        let defaults: Config = "".parse().unwrap();
        assert_eq!(
            defaults.window,
            WindowConfig { tray: true, start_in_tray: false, shortcut: None, auto_type: false },
            "(no [window]): expected the tray on and no start with the agent"
        );

        let configured: Config = "[window]\nstart_in_tray = true\n".parse().unwrap();
        assert_eq!(
            configured.window,
            WindowConfig { tray: true, start_in_tray: true, shortcut: None, auto_type: false }
        );
        let without_tray: Config = "[window]\ntray = false\n".parse().unwrap();
        assert_eq!(
            without_tray.window,
            WindowConfig { tray: false, start_in_tray: false, shortcut: None, auto_type: false }
        );

        let contradiction =
            "[window]\ntray = false\nstart_in_tray = true\n".parse::<Config>().unwrap_err();
        assert_eq!(
            contradiction.to_string(),
            "(window.start_in_tray): expected false while window.tray is false | received: true"
        );
        let typo = "[window]\ntrays = true\n".parse::<Config>().unwrap_err();
        assert!(
            typo.to_string().contains("trays"),
            "(unknown key): expected it named | received: {typo}"
        );
    }

    #[test]
    fn a_version_is_published_on_the_channel_its_suffix_says() {
        for (version, channel) in [
            ("0.1.0", UpdateChannel::Stable),
            ("0.1.0-rc.1", UpdateChannel::Beta),
            ("1.20.300-beta.4", UpdateChannel::Beta),
            ("0.1.0+build-7", UpdateChannel::Stable),
        ] {
            assert_eq!(UpdateChannel::of_version(version), channel, "(channel of {version})");
        }
    }

    #[test]
    fn the_update_table_defaults_to_a_daily_check_on_the_channel_of_the_build_that_asks() {
        let defaults: Config = "".parse().unwrap();
        assert_eq!(
            defaults.update,
            UpdateConfig {
                check: true,
                channel: UpdateChannel::OF_THIS_BUILD,
                install: UpdateInstall::Ask
            },
            "(no [update]): expected the check on, the channel of the build and install = ask"
        );

        let configured: Config =
            "[update]\ncheck = false\nchannel = \"beta\"\ninstall = \"when-locked\"\n"
                .parse()
                .unwrap();
        assert_eq!(
            configured.update,
            UpdateConfig {
                check: false,
                channel: UpdateChannel::Beta,
                install: UpdateInstall::WhenLocked
            }
        );
        let partial: Config = "[update]\nchannel = \"beta\"\n".parse().unwrap();
        assert_eq!(
            partial.update,
            UpdateConfig { channel: UpdateChannel::Beta, ..UpdateConfig::default() }
        );
    }

    #[test]
    fn the_update_table_reports_each_value_it_does_not_know() {
        let reported =
            errors("[update]\nchannel = \"nightly\"\ninstall = \"always\"\ncheck = \"yes\"\n");
        // A wrongly typed `check` fails in TOML before validation, with its own message.
        assert_eq!(reported.len(), 1, "(update): expected one TOML error | received: {reported:?}");
        assert!(reported[0].contains("check"), "{reported:?}");

        let reported = errors("[update]\nchannel = \"nightly\"\ninstall = \"always\"\n");
        assert_eq!(
            reported,
            [
                "(update.channel): expected \"stable\" or \"beta\" | received: \"nightly\"",
                "(update.install): expected \"ask\" or \"when-locked\" | received: \"always\"",
            ]
        );
        let typo = "[update]\nchecks = true\n".parse::<Config>().unwrap_err();
        assert!(
            typo.to_string().contains("checks"),
            "(unknown key): expected it named | received: {typo}"
        );
    }

    #[test]
    fn update_settings_round_trip_through_their_names() {
        for channel in [UpdateChannel::Stable, UpdateChannel::Beta] {
            assert_eq!(channel.as_str().parse(), Ok(channel));
        }
        for install in [UpdateInstall::Ask, UpdateInstall::WhenLocked] {
            assert_eq!(install.as_str().parse(), Ok(install));
        }
    }

    const TWO_VAULTS: &str = "\
[vaults.personal]
server = \"https://vault.example.com\"
email = \"ana@example.com\"

[vaults.work]
kind = \"keepass\"
path = \"~/work.kdbx\"
lock_after = \"5m\"
relock_on = []
";

    /// #208: `[vault]` is one vault called `default`, and the default one.
    #[test]
    fn a_vault_table_is_one_vault_called_default() {
        let config: Config = "[vault]\nserver = \"https://vault.example.com\"\n".parse().unwrap();
        let names: Vec<(&str, &str)> =
            config.vaults.iter().map(|vault| (vault.name.as_str(), vault.table.as_str())).collect();
        assert_eq!(names, [("default", "vault")]);
        assert_eq!(config.default_vault().map(|vault| vault.name.as_str()), Some("default"));
    }

    /// #208: `[vaults.<name>]` tables keep the order of the file, each with its settings.
    #[test]
    fn vaults_tables_are_read_in_the_order_of_the_file() {
        let config: Config =
            format!("{TWO_VAULTS}\n[vaults.archive]\nkind = \"keepass\"\npath = \"~/old.kdbx\"\n")
                .parse()
                .unwrap();
        let names: Vec<(&str, &str)> =
            config.vaults.iter().map(|vault| (vault.name.as_str(), vault.table.as_str())).collect();
        assert_eq!(
            names,
            [
                ("personal", "vaults.personal"),
                ("work", "vaults.work"),
                ("archive", "vaults.archive")
            ]
        );
        let work = config.vault("work").unwrap();
        assert_eq!(work.lock_after, Some(Duration::from_secs(300)));
        assert_eq!(work.relock_on, BTreeSet::new());
        let personal = config.vault("personal").unwrap();
        assert_eq!(personal.relock_on, RelockEvent::defaults());
        // Several vaults and none called `default`: a request must name one.
        assert_eq!(config.default_vault(), None);
        let one: Config = "[vaults.only]\nserver = \"https://v\"\n".parse().unwrap();
        assert_eq!(one.default_vault().map(|vault| vault.name.as_str()), Some("only"));
    }

    /// #208: what is wrong with a vault table is named under that table.
    #[test]
    fn a_problem_in_a_named_vault_is_reported_under_its_table() {
        assert_eq!(
            errors("[vaults.work]\nkind = \"keepass\"\nlock_after = \"soon\"\n"),
            [
                "(vaults.work.path): expected an absolute path to a .kdbx file, or one starting with ~/ | received: nothing",
                "(vaults.work.lock_after): expected never | a duration such as 15m | received: \"soon\"",
            ]
        );
        assert_eq!(
            errors("[vaults.\"my vault\"]\nserver = \"https://v\"\n"),
            [
                "(vaults.my vault): expected a name made of letters, digits, '_', '-' or '.' | received: \"my vault\""
            ]
        );
    }

    /// #208: a vault's name is a directory under the cache directory. `.` and `..` leave
    /// it, Windows drops a trailing dot or space and opens a device for `CON` or `nul.txt`,
    /// and two names one case apart are one directory on Windows and macOS.
    #[test]
    fn a_vault_name_that_is_no_directory_of_its_own_is_refused() {
        let named = |name: &str| format!("[vaults.\"{name}\"]\nserver = \"https://v\"\n");
        for name in [
            ".", "..", ".hidden", "work.", "work ", "CON", "con", "nul.txt", "Aux.x.y", "PRN",
            "COM1", "com9.log", "LPT1", "lpt9", "COM0", "lpt0.txt",
        ] {
            let problems = errors(&named(name));
            assert!(
                problems.iter().any(
                    |problem| problem.starts_with(&format!("(vaults.{name}): expected a name"))
                ),
                "(vault {name:?}): expected its name refused | received: {problems:?}"
            );
        }
        for name in ["console", "com10", "lpt", "nul_", "work.v2", "a.b"] {
            let read = named(name).parse::<Config>();
            assert!(read.is_ok(), "(vault {name:?}): expected it accepted | received: {read:?}");
        }
        assert_eq!(
            errors(
                "[vaults.Work]\nserver = \"https://v\"\nemail = \"a@example.com\"\n\
                 [vaults.work]\nserver = \"https://v\"\nemail = \"b@example.com\"\n"
            ),
            ["(vaults.work): expected a name no other vault has, ignoring case | received: \
              \"work\", beside \"Work\""]
        );
    }

    /// #208: `[vault]` beside `[vaults.<name>]` would leave which vault a request is for
    /// to a guess.
    #[test]
    fn a_vault_table_beside_vaults_tables_is_refused() {
        assert_eq!(
            errors(&format!("[vault]\nserver = \"https://v\"\n\n{TWO_VAULTS}")),
            ["(vaults): expected either one [vault] table or [vaults.<name>] tables | received: \
              both; move the settings of [vault] to [vaults.default]"]
        );
    }

    /// #208: two vaults that read one database, or one named account, would lock and
    /// unlock apart from each other.
    #[test]
    fn two_vaults_of_one_source_are_refused() {
        assert_eq!(
            errors(
                "[vaults.a]\nkind = \"keepass\"\npath = \"~/one.kdbx\"\n\
                 [vaults.b]\nkind = \"keepass\"\npath = \"~/one.kdbx\"\n"
            ),
            ["(vaults.b.path): expected a database no other vault opens | received: the one of \
              vaults.a; each vault keeps its own copy, session and lock, so one source in two \
              would unlock and lock apart from itself"]
        );
        let accounts = errors(
            "[vaults.a]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n\
             [vaults.b]\nserver = \"https://v/\"\nemail = \"Ana@Example.com\"\n",
        );
        assert!(
            accounts.len() == 1 && accounts[0].starts_with("(vaults.b.email): expected an account"),
            "(two vaults of one account): expected one problem on vaults.b.email | received: {accounts:?}"
        );
        // Two accounts on one server are two vaults.
        let config: Config = "[vaults.a]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n\
                              [vaults.b]\nserver = \"https://v\"\nemail = \"rui@example.com\"\n"
            .parse()
            .unwrap();
        assert_eq!(config.vaults.len(), 2);
    }

    /// #208: one database written two ways is one source where the file system reads
    /// both ways as one file: names one case apart on Windows and macOS, and either
    /// separator on Windows. A plain comparison let both open it apart.
    #[test]
    fn one_database_written_two_ways_is_one_source_where_the_system_reads_it_so() {
        let two = |one: &str, other: &str| {
            format!(
                "[vaults.a]\nkind = \"keepass\"\npath = '{one}'\n\
                 [vaults.b]\nkind = \"keepass\"\npath = '{other}'\n"
            )
        };
        let refused = |text: &str| {
            text.parse::<Config>().err().is_some_and(|problems| {
                problems
                    .to_string()
                    .contains("(vaults.b.path): expected a database no other vault opens")
            })
        };
        let ignores_case = cfg!(any(windows, target_os = "macos"));
        assert_eq!(
            refused(&two("~/Work.kdbx", "~/work.kdbx")),
            ignores_case,
            "(names one case apart): expected refused exactly where the file system ignores case"
        );
        assert_eq!(
            refused(&two("~/vaults/work.kdbx", "~\\vaults\\work.kdbx")),
            cfg!(windows),
            "(either separator): expected refused exactly on Windows"
        );
        assert!(refused(&two("~/vaults//work.kdbx", "~/vaults/work.kdbx")), "(doubled separator)");
    }

    /// #208: a vault key names its vault, which it must beside several.
    #[test]
    fn a_vault_key_names_one_of_the_vaults() {
        let config: Config = format!(
            "{TWO_VAULTS}\n[keys.deploy]\nsource = \"vault\"\nvault = \"work\"\nitem = \"deploy\"\n"
        )
        .parse()
        .unwrap();
        let source = &config.keys[0].source;
        assert!(matches!(source, KeySource::Vault { vault: Some(name), .. } if name == "work"));
        assert!(source.is_held_by_vault("work") && !source.is_held_by_vault("personal"));

        assert_eq!(
            errors(&format!(
                "{TWO_VAULTS}\n[keys.deploy]\nsource = \"vault\"\nitem = \"deploy\"\n"
            )),
            ["(keys.deploy.vault): expected the vault that holds the item, one of \"personal\" | \
              \"work\" | received: nothing"]
        );
        assert_eq!(
            errors(&format!(
                "{TWO_VAULTS}\n[keys.deploy]\nsource = \"vault\"\nvault = \"home\"\nitem = \"deploy\"\n"
            )),
            ["(keys.deploy.vault): expected one of \"personal\" | \"work\" | received: \"home\""]
        );
        assert_eq!(
            errors("[keys.deploy]\nsource = \"vault\"\nvault = \"work\"\nitem = \"deploy\"\n"),
            [
                "(keys.deploy.vault): expected the name of a vault of the file | received: \"work\"; \
              the file has no [vault] or [vaults.<name>] table"
            ]
        );
        assert_eq!(
            errors("[keys.work]\npath = \"~/.ssh/id_ed25519\"\nvault = \"work\"\n"),
            ["(keys.work.vault): expected no vault selector on a file key | received: a value"]
        );
        // Beside one vault the name may be left out, and the key is that vault's.
        let single: Config = "[vault]\nserver = \"https://v\"\n\
                              [keys.deploy]\nsource = \"vault\"\nitem = \"deploy\"\n"
            .parse()
            .unwrap();
        assert!(single.keys[0].source.is_held_by_vault(VaultConfig::DEFAULT_NAME));
    }
}

#[cfg(test)]
mod sign_session_tests {
    use super::*;

    #[test]
    fn a_file_key_takes_a_signing_session_only_where_the_gate_is_a_click() {
        let load = |lines: &str| format!("[keys.git]\npath = \"~/k\"\n{lines}\n").parse::<Config>();
        let config = load("sign_session = \"1h\"").unwrap();
        let KeySource::File { policy, .. } = &config.keys[0].source else {
            panic!("(keys.git): expected a file key | received: {:?}", config.keys[0].source);
        };
        assert_eq!(policy.sign_session, Duration::from_secs(3600));
        let errors = load("gate = \"passphrase\"\nsign_session = \"1h\"").unwrap_err().to_string();
        assert!(
            errors.contains("expected off with gate = \"passphrase\""),
            "(passphrase gate): expected a refusal of sign_session | received: {errors}"
        );
    }
}
