// SPDX-License-Identifier: GPL-3.0-or-later

//! The state of the daemon and of its vaults: versions, problems, settings, capabilities and
//! what a vault's source can do.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Explanation;
use crate::request::KNOWN_REQUESTS;
use crate::response::{ControlError, ErrorCode};
use crate::ssh::SignSessionStatus;
use crate::wire::is_false;

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// Answer to [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// The daemon's version.
    pub version: String,
    /// Its process id.
    pub pid: u32,
    /// When it started, RFC 3339 in UTC.
    pub started: String,
    /// Seconds since it started.
    pub uptime_seconds: u64,
    /// The configuration file it reads.
    pub config_file: String,
    /// Where `ssh` reaches it: a socket path or a pipe name.
    pub agent_endpoint: String,
    /// The same endpoint in the form `IdentityAgent` takes.
    pub identity_agent: String,
    /// The endpoint for clients inside WSL. Windows only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_endpoint: Option<String>,
    /// The WSL listeners that connected since the daemon started, one per distribution, with
    /// the version each one reported and how it stands to the daemon's own. Empty when none
    /// connected yet, and from a daemon older than the field. Not
    /// [`problems`](Self::problems): a listener a release apart works.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wsl_listeners: Vec<WslListener>,
    /// The signing sessions in force, empty when none and from a daemon older than the
    /// field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sign_sessions: Vec<SignSessionStatus>,
    /// The program that asks the user.
    pub prompter: String,
    /// Whether that program can be started and has a session to show a dialog in.
    pub prompter_available: bool,
    /// How many SSH keys are served.
    pub keys: u32,
    /// How many of them are unlocked.
    pub unlocked_keys: u32,
    /// The measures that protect the daemon's own process, by name: `not_dumpable`,
    /// `process_access_restricted` and so on. Empty when none is in effect.
    #[serde(default)]
    pub hardening: Vec<String>,
    /// What keeps the key that seals the secrets of an unlocked vault and of retained SSH
    /// keys: a backend of the system (`CryptProtectMemory`), or [`SEALING_IN_PROCESS`] when
    /// that key sits in the daemon's own memory and the secrets are only pinned. Absent from
    /// a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealing: Option<String>,
    /// Whether the user's own programs can read the dialog and the window programs the
    /// daemon starts: `Some(true)` when any of them can, `Some(false)` when none can. On
    /// Linux a program the user cannot read starts non-dumpable from its exec, which one
    /// the user can read does only once it has hardened itself. `None` where the daemon
    /// does not measure it (systems other than Linux), or from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helpers_readable: Option<bool>,
    /// Whether the daemon's own program was replaced on disk after it started: an update
    /// was installed, and it takes effect when the daemon restarts. Not a problem, and not
    /// in [`problems`](Self::problems). Absent when false, and from a daemon older than the
    /// field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub update_installed: bool,
    /// The version of a release newer than the daemon's that the last check of the update
    /// feed found and verified, when `[update] check` is on. Not a problem: the user fetches
    /// it with `chaveiro update stage`. Absent when there is none, and from a daemon older
    /// than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_available: Option<String>,
    /// `[update] install` as the daemon has it in effect, `"ask"` or `"when-locked"`: the
    /// setting held to what the user approved, not what `config.toml` says now. `chaveiro
    /// update apply` reads it here, because a program that can write the file could
    /// otherwise turn the question off. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_install: Option<String>,
    /// `window.shortcut` as the daemon has it in effect: the system-wide shortcut its
    /// window takes. `None` when off, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_shortcut: Option<String>,
    /// `window.auto_type` as the daemon has it in effect: its window may offer to type a
    /// login into the program that was in front. False when off, and from a daemon older
    /// than the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub window_auto_type: bool,
    /// The default vault, else the first the configuration names, when the daemon has
    /// one. Kept beside [`vaults`](Self::vaults) for the clients that read only this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultStatus>,
    /// Every vault the daemon opened, in the order of the configuration. Empty without a
    /// vault, and from a daemon older than the field, which has only
    /// [`vault`](Self::vault).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vaults: Vec<VaultRow>,
    /// Where the vault's tokens, API key and quick unlock key are kept, in words: Credential
    /// Manager, the Keychain, the Secret Service collection, or the files under the state
    /// directory with the reason the Secret Service was not used. Absent when the daemon
    /// has no vault, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_store: Option<String>,
    /// Whether the configuration in force was checked against the baseline of what the user
    /// approved. Absent from a daemon older than the field, which keeps no baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<ConfigurationStatus>,
    /// The machine settings the daemon's protections depend on: disk and swap encryption,
    /// hibernation, Yama, System Integrity Protection, a credential store kept in files,
    /// whether a suspend waits for the lock.
    /// Notes, not problems: the daemon runs the same either way. Empty from a daemon older
    /// than the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machine: Vec<MachineNote>,
    /// What does not work: keys of the configuration that are not served, hardening
    /// measures that did not apply, secrets that could not be kept out of swap.
    pub problems: Vec<Problem>,
    /// What the daemon supports, as [`capabilities`] lists it: the name of every request it
    /// answers, and of each [`capability`] it has. `None` from a daemon older than the
    /// field, which says nothing: a client then tries a request and reads
    /// [`ErrorCode::UnknownRequest`] as "not supported".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
}

/// One WSL listener of [`DaemonStatus::wsl_listeners`], as its last connection described it.
/// The daemon takes the words from a hello, which is a claim: they are for a person to read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslListener {
    /// The distribution it runs in; absent when it did not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    /// The version of `chaveiro-wsl` it reported; absent from a listener older than the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// How that version stands to the daemon's.
    pub compatibility: WslCompatibility,
}

/// How a [`WslListener`]'s version stands to the daemon's: the same release rule decides
/// all of these (see `docs/wsl.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum WslCompatibility {
    /// The same version.
    Same,
    /// Different, within one release: it works.
    Compatible,
    /// Two or more releases apart, or another major: the daemon refuses its connections.
    Refused,
    /// It reported no version that can be read; the daemon serves it.
    Unknown,
    /// A state from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

/// One vault of [`DaemonStatus::vaults`]: its status with its name and how it locks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRow {
    /// The vault's name in the configuration: `default` for a `[vault]` table, `<name>`
    /// for `[vaults.<name>]`. The name a request's `vault` takes.
    pub name: String,
    /// The vault, as [`Request::VaultStatus`] for that name answers.
    #[serde(flatten)]
    pub status: VaultStatus,
    /// `lock_after` of the vault's table as the configuration writes it: `15m`, or
    /// `never`.
    pub lock_after: String,
    /// The session events that lock the vault, as the configuration writes them
    /// (`screen-lock`, `suspend`, `logout`): those of its table and of the keys it
    /// serves.
    pub relock_on: Vec<String>,
    /// Whether quick unlock is turned on. Absent where the source has none, or its record
    /// could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock: Option<bool>,
}

/// One machine setting a protection of the daemon depends on, as [`DaemonStatus::machine`]
/// lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineNote {
    /// Which setting: `disk-encryption`, `swap-encryption`, `hibernation`,
    /// `ptrace-restriction`, `kernel-lockdown`, `integrity-protection`, `credential-store`
    /// or `suspend-wait`.
    pub setting: String,
    /// `on`, `off` or `unknown`: whether the setting is on, or could not be read.
    pub state: String,
    /// Whether this state leaves the protection that depends on the setting without it.
    pub exposes: bool,
    /// What was read, or why nothing could be.
    pub detail: String,
    /// The reason behind [`detail`](Self::detail), for a client that words it in its own
    /// language. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<Explanation>,
}

/// Where the configuration in force stands against the baseline of what the user last
/// approved. A restart loads the file, and only the baseline tells a file the user approved
/// from one a program of theirs wrote while the daemon was down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationStatus {
    /// True when the baseline was authenticated at an unlock since the daemon started, and
    /// the configuration in force is what it allows or what the user approved on top of it.
    pub verified: bool,
    /// Why, in words: what the daemon is waiting for, what it serves meanwhile, or what
    /// was wrong with the baseline.
    pub detail: String,
    /// The reason behind [`detail`](Self::detail), for a client that words it in its own
    /// language. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<Explanation>,
}

/// The settings outside the keys, as [`Request::Settings`] reports them. Durations are
/// written as the configuration writes them: `15m`, `1h30m`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSettings {
    /// The configuration file the settings are written to.
    pub config_file: String,
    /// `[agent]`.
    pub agent: SettingsAgent,
    /// `[window]`.
    pub window: SettingsWindow,
    /// `[update]`. A daemon older than the page's Updates controls says nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<SettingsUpdate>,
    /// Each vault, in the order of the file.
    pub vaults: Vec<SettingsVault>,
}

/// The settings of `[agent]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsAgent {
    /// `prompt_timeout`.
    pub prompt_timeout: String,
    /// `burst`.
    pub burst: String,
    /// `language`, by its tag; `None` follows the system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// `allow_screen_capture`.
    pub allow_screen_capture: bool,
    /// `prompter`, which [`Request::SettingsSet`] does not change; `None` for the bundled
    /// dialog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompter: Option<String>,
}

/// The settings of `[window]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsWindow {
    /// `tray`.
    pub tray: bool,
    /// `start_in_tray`.
    pub start_in_tray: bool,
    /// `shortcut`; `None` is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    /// `auto_type`; `None` from a daemon older than the setting, which would refuse a
    /// change of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_type: Option<bool>,
}

/// The settings of `[update]`, as in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsUpdate {
    /// `check`.
    pub check: bool,
    /// `channel`, `stable` or `beta`; `None` when the file does not write it and the agent
    /// follows `default_channel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The channel of the installed version, which a file without `channel` follows.
    pub default_channel: String,
    /// `install`.
    pub install: String,
}

/// The settings of one vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsVault {
    /// Its name, as [`VaultRow::name`] gives it.
    pub name: String,
    /// The table that holds its settings, `vault` or `vaults.<name>`: a [`SettingEdit`]
    /// names its settings after it.
    pub table: String,
    /// What kind of source it is.
    pub kind: VaultKind,
    /// The server or the database path, which [`Request::SettingsSet`] does not change.
    pub source: String,
    /// The account email the file names, for an account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// `lock_after`, or `never`.
    pub lock_after: String,
    /// `relock_on`.
    pub relock_on: Vec<String>,
    /// `cli_gate`.
    pub cli_gate: String,
    /// `clipboard_clear`.
    pub clipboard_clear: String,
    /// `sync_interval`.
    pub sync_interval: String,
    /// `quick_unlock_max_age`.
    pub quick_unlock_max_age: String,
    /// `quick_unlock_after_restart`.
    pub quick_unlock_after_restart: bool,
    /// `quick_unlock_login_password`. A daemon older than the setting says nothing, which
    /// reads as off.
    #[serde(default)]
    pub quick_unlock_login_password: bool,
}

/// One setting [`Request::SettingsSet`] changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingEdit {
    /// The setting as the file names it, table first: `agent.burst`, `window.tray`,
    /// `vault.lock_after`, `vaults.work.relock_on`.
    pub setting: String,
    /// The new value. Absent takes the setting out of the file, back to its default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<SettingValue>,
}

/// The value of a [`SettingEdit`]: a flag, a string or a list of strings, as the file writes
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SettingValue {
    /// `true` or `false`.
    Flag(bool),
    /// A duration, a gate or a language.
    Text(String),
    /// The events of `relock_on`.
    List(Vec<String>),
}

/// What a daemon can do besides answering a request, by the name
/// [`DaemonStatus::capabilities`] lists it under. A request is listed by its own name.
pub mod capability {
    /// [`VaultCustomField::kind`](crate::VaultCustomField::kind) is read: a client may ask
    /// for a checkbox.
    pub const FIELD_KIND: &str = "vault-field-kind";
    /// [`SshKeyMaterial::ImportFile`](crate::SshKeyMaterial::ImportFile) is read: the
    /// daemon decrypts a key file a client sends.
    pub const IMPORT_KEY_FILE: &str = "vault-import-key-file";
    /// The `field_order` of an edit ([`VaultLoginChanges::field_order`](crate::VaultLoginChanges::field_order)
    /// and its kin) is read. A daemon older than it ignores the order and saves the rest,
    /// so a client sends one only to a daemon that lists this.
    pub const FIELD_ORDER: &str = "vault-field-order";
    /// The `folder` of a new item ([`VaultLogin::folder`](crate::VaultLogin::folder) and
    /// its kin) and of an edit is read. A daemon older than it ignores the folder and saves
    /// the item where it was, or in no folder, so a client sends one only to a daemon that
    /// lists this.
    pub const FOLDER: &str = "vault-folder";
    /// A KeePass database holds cards and identities: the daemon writes them as entries
    /// and lists such entries as cards and identities. A daemon older than it refuses them
    /// there, so a client offers them on a database only to a daemon that lists this.
    pub const DATABASE_CARDS: &str = "vault-database-cards";
    /// The `vault` beside a request's `version` is read: it names the vault a vault
    /// request is for. A daemon older than it ignores the name and answers for its one
    /// vault, so a client names a vault only to a daemon that lists this.
    pub const VAULT_NAMES: &str = "vault-names";
    /// The `folder` of a new SSH key ([`VaultNewSshKey::folder`](crate::VaultNewSshKey::folder))
    /// is read. A daemon older than it saves the key in no folder, so a client sends one
    /// only to a daemon that lists this.
    pub const NEW_KEY_FOLDER: &str = "vault-new-key-folder";
    /// Every capability, in the order [`capabilities`](crate::capabilities) lists them.
    pub const ALL: [&str; 7] = [
        FIELD_KIND,
        IMPORT_KEY_FILE,
        FIELD_ORDER,
        FOLDER,
        DATABASE_CARDS,
        VAULT_NAMES,
        NEW_KEY_FOLDER,
    ];
}

/// What this version of the daemon supports, for [`DaemonStatus::capabilities`]: every
/// request name, then every [`capability`].
#[must_use]
pub fn capabilities() -> Vec<String> {
    KNOWN_REQUESTS.iter().chain(&capability::ALL).map(|name| (*name).to_owned()).collect()
}

/// The vault as the daemon holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    /// Where the vault comes from: the server's URL, or the path of the database file.
    /// Named `server` since before there was a second kind.
    pub server: String,
    /// What kind of source that is. A daemon older than the field has only the first.
    #[serde(default)]
    pub kind: VaultKind,
    /// What the source can do besides being unlocked and read. A client offers a login,
    /// a sync, an edit or quick unlock only where it says so. From a daemon older than
    /// the field it says all of them, which is what such a daemon's only source does.
    #[serde(default)]
    pub supports: VaultSupport,
    /// Logged out, locked or unlocked.
    pub state: VaultState,
    /// The account, usually an email address. Absent while logged out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// True when the server wants a new login before it syncs again. What is on this
    /// device stays usable.
    #[serde(default)]
    pub login_required: bool,
    /// Why the account is logged out, when the daemon knows more than "nobody logged in".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// How many SSH keys of the vault the daemon serves.
    pub ssh_keys: u32,
    /// Seconds since what the daemon holds came from the vault's source: the login or the
    /// latest sync of an account, the latest reading of a file. Absent while logged out,
    /// and for a file while locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_seconds_ago: Option<u64>,
    /// Why the latest sync brought nothing, when it did not. What is on this device
    /// stays usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// The account `email` of `[vault]` names: what a login that names none uses. Absent
    /// when the configuration names none, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_email: Option<String>,
    /// `cli_gate` of `[vault]` as the configuration writes it: what a secret field read
    /// through [`Request::VaultGet`] requires, `none`, `confirm` or `master`. Absent from a
    /// daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_gate: Option<String>,
    /// `clipboard_clear` of `[vault]`, in seconds: how long a client keeps a copied secret
    /// on the clipboard. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard_clear_seconds: Option<u64>,
    /// How the account on this device logged in. Absent while logged out, when the
    /// daemon no longer knows, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_method: Option<VaultLoginMethod>,
    /// What the user should know about the account's key derivation. Empty when there is
    /// nothing, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<VaultWarning>,
    /// Why the keyring was not in use when the daemon started, set only while
    /// [`login_required`](Self::login_required) is true and the daemon keeps its tokens in
    /// files for that reason. The session the account needs may then be in the keyring,
    /// out of reach, and the server asked for nothing: a client says so instead of blaming
    /// the server. Absent otherwise, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring_problem: Option<String>,
    /// A [`Request::VaultTrash`] deletes an item for good in this vault now, so no
    /// `vault-restore` brings it back: a KeePass database with its recycle bin turned off.
    /// A client words the button, the line that waits for the dialog and the question before
    /// it as a delete, as the dialog itself does. Only an unlocked vault knows; it is false
    /// while locked, and from a daemon older than the field, which reads as a move to the
    /// trash.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trash_deletes_for_good: bool,
}

/// The kinds of source a vault comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultKind {
    /// An account on a server that speaks the Bitwarden client API.
    #[default]
    Bitwarden,
    /// A KeePass database file (KDBX).
    Keepass,
    /// A kind from a newer daemon.
    #[serde(other)]
    Other,
}

/// The kind in words that finish "the vault is ...".
impl fmt::Display for VaultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bitwarden => "an account on a Bitwarden server",
            Self::Keepass => "a KeePass database file",
            Self::Other => "of a kind this version of chaveiro does not know",
        })
    }
}

/// Something only some vault sources can do, and the one wording of its refusal: the
/// daemon answers with it, and a client that refuses first, before asking the user for
/// anything, says the same words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceOperation {
    /// `vault-login`, `vault-login-api-key` and `vault-login-sso`.
    LogIn,
    /// `vault-logout`.
    LogOut,
    /// `vault-sync`.
    Sync,
    /// Every request that changes an item.
    Write,
    /// `vault-quick-unlock-enable`.
    TurnQuickUnlockOn,
    /// `vault-keepass-change-key`.
    ChangeKey,
}

impl SourceOperation {
    /// What the operation needs of the vault, and the operation, as the sentence says them.
    const fn words(self) -> (&'static str, &'static str) {
        const ACCOUNT_ON_A_SERVER: &str = "a vault with an account on a server";
        match self {
            Self::LogIn => (ACCOUNT_ON_A_SERVER, "log in"),
            Self::LogOut => (ACCOUNT_ON_A_SERVER, "log out"),
            Self::Sync => ("a vault with a newer copy elsewhere", "sync"),
            Self::Write => ("a vault chaveiro changes", "write to it"),
            Self::TurnQuickUnlockOn => {
                ("a vault that seals its key under a system credential", "turn quick unlock on")
            }
            Self::ChangeKey => ("a KeePass database", "change its master key"),
        }
    }

    /// The [`ControlError::reason`] of the refusal.
    #[must_use]
    pub const fn refusal_reason(self) -> &'static str {
        match self {
            Self::Write => "read-only-vault",
            Self::LogIn | Self::LogOut | Self::Sync | Self::TurnQuickUnlockOn | Self::ChangeKey => {
                "unsupported-by-vault"
            }
        }
    }

    /// The sentence that refuses the operation for the vault at `source`, which is of
    /// `kind`: `(vault <source>): expected <what it needs> to <operation> | received: <kind>`.
    #[must_use]
    pub fn refusal_message(self, source: &str, kind: VaultKind) -> String {
        let (needed, operation) = self.words();
        format!("(vault {source}): expected {needed} to {operation} | received: {kind}")
    }

    /// The refusal itself: [`ErrorCode::NotAllowed`], with the reason and the sentence.
    #[must_use]
    pub fn refusal(self, source: &str, kind: VaultKind) -> ControlError {
        ControlError::new(ErrorCode::NotAllowed, self.refusal_message(source, kind))
            .with_reason(self.refusal_reason())
    }
}

/// What a vault's source can do besides being unlocked and read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultSupport {
    /// It has an account to log in to and out of.
    pub login: bool,
    /// It brings a newer copy on request: a sync with a server.
    pub sync: bool,
    /// Its items can be created, edited, trashed and restored.
    pub write: bool,
    /// It can be unlocked with quick unlock, where the device offers it.
    pub quick_unlock: bool,
}

/// Everything: what the first kind of source does, and what a daemon older than the field
/// means by saying nothing.
impl Default for VaultSupport {
    fn default() -> Self {
        Self { login: true, sync: true, write: true, quick_unlock: true }
    }
}

/// Quick unlock on this device, for the account the daemon's vault holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultQuickUnlock {
    /// Turned on: the device holds an envelope for the account, usable or not.
    pub enabled: bool,
    /// Why the envelope that is there will not unlock, such as the master password not
    /// typed for longer than `max_age_seconds`. The next unlock takes the master
    /// password and deletes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unusable: Option<String>,
    /// Why quick unlock cannot run on this device now: no Windows Hello, a remote
    /// desktop session, a system other than Windows. `None` when it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// Seconds until the master password is needed again. Absent while turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_seconds: Option<u64>,
    /// The agent restarted and `quick_unlock_after_restart` is false: the master password
    /// has to unlock once before quick unlock does.
    #[serde(default, skip_serializing_if = "is_false")]
    pub needs_password_first: bool,
    /// `quick_unlock_max_age` of `[vault]`, in seconds.
    pub max_age_seconds: u64,
    /// `quick_unlock_login_password` in effect: turning quick unlock on makes a key that
    /// also opens with the Mac's login password. Omitted when off.
    #[serde(default, skip_serializing_if = "is_false")]
    pub login_password: bool,
    /// Whether the key quick unlock holds now opens with the Mac's login password; absent
    /// while turned off and where the key has no such choice (Windows Hello). When it
    /// differs from [`VaultQuickUnlock::login_password`], the key was made under the other
    /// setting and turning quick unlock on again replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_login_password: Option<bool>,
    /// What turning it on gives up, one sentence per line, for a client to show before it
    /// asks.
    pub warning: Vec<String>,
}

/// Something about the vault's account the user should know, though nothing failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "warning", rename_all = "kebab-case")]
pub enum VaultWarning {
    /// The account derives its key with PBKDF2 and fewer iterations than recommended.
    /// It holds until the iterations are raised in the web vault.
    KdfBelowRecommended {
        /// The account's iteration count.
        iterations: u32,
    },
    /// The server's key derivation settings changed and this device took them. Reported
    /// until the vault is next locked or logged out.
    KdfChanged,
    /// A database file derives its key with settings weaker than recommended. It holds
    /// until they are raised with the client that writes the file.
    KdfWeak {
        /// The settings in words, such as `AES-KDF with 60000 rounds`.
        settings: String,
    },
    /// A database file derives its key with weaker settings than when this device last
    /// opened it. Reported until the vault is next locked.
    KdfWeakened {
        /// The settings this device saw before, in words.
        before: String,
        /// The settings the file has now, in words.
        now: String,
    },
    /// A warning from a newer daemon.
    #[serde(other)]
    Other,
}

/// The warning in plain words, the same in the command line and the window.
impl fmt::Display for VaultWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KdfBelowRecommended { iterations } => write!(
                f,
                "the master password is stretched with PBKDF2 at {iterations} iterations, fewer \
                 than recommended; raise them in the web vault's security settings"
            ),
            Self::KdfChanged => f.write_str(
                "the server's key derivation settings changed, and this device now uses them",
            ),
            Self::KdfWeak { settings } => write!(
                f,
                "the database's key is derived with {settings}, weaker than recommended; raise \
                 it in the database's security settings with your KeePass client"
            ),
            Self::KdfWeakened { before, now } => write!(
                f,
                "the database's key derivation went from {before} to {now}, which is weaker; \
                 if you did not change it, someone else wrote the file"
            ),
            Self::Other => f.write_str("a warning this version of chaveiro does not know"),
        }
    }
}

/// How the vault's account logged in on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultLoginMethod {
    /// Email and master password, with a second step when the account has one.
    Password,
    /// A personal API key, kept in the credential store to renew the session.
    ApiKey,
    /// A method from a newer daemon.
    #[serde(other)]
    Other,
}

/// What it takes to read the vault's secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultState {
    /// No account on this device: a login comes first.
    LoggedOut,
    /// Nothing more.
    Unlocked,
    /// The master password. A state this build does not know, from a newer daemon, reads as
    /// this one: the client takes nothing for readable, and the daemon says what is missing.
    #[serde(other)]
    Locked,
}

/// Something that does not work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// What kind of thing is wrong, for programs that count or sort problems. `None` from
    /// a daemon older than the field: the [`subject`](Self::subject) is then all there is
    /// to go by, and a key may be named like any other subject. A daemon that has the
    /// field always sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ProblemKind>,
    /// What it is about, for people: a key name, `hardening`, `vault`, or the setting a
    /// reload could not apply. Programs go by [`kind`](Self::kind), because a key can have
    /// any name, including the ones the daemon uses for its own problems.
    pub subject: String,
    /// What is wrong.
    pub message: String,
    /// The reason behind [`message`](Self::message), where the daemon explains it in a
    /// sentence a client can word in its own language. Absent for a diagnostic, and from
    /// a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<Explanation>,
}

/// What a [`Problem`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ProblemKind {
    /// A configured key, from a file or from the vault, or a vault item that is an SSH
    /// key, that the daemon does not serve. The subject is the key's name.
    Key,
    /// The vault the configuration names could not be opened at start, so none of its
    /// keys can be served.
    Vault,
    /// A setting a reload cannot change in a running daemon: the prompter program or the
    /// vault server. The daemon keeps what it started with until it is restarted.
    Agent,
    /// A key's SSH user certificate that the daemon does not offer: expired, not yet valid,
    /// for another key, a host certificate or a file that does not parse. The key itself is
    /// served all the same. The subject is the key's name.
    Certificate,
    /// A protection of the daemon's own process that did not apply.
    Hardening,
    /// A program the daemon starts, the dialog or the window, that it will not start: it
    /// changed since the daemon started. The subject is the program's file name.
    Helper,
    /// The baseline the daemon holds the configuration to cannot be trusted or cannot be
    /// read, or the file loosens it and the user has not approved that. The subject is
    /// `configuration`.
    Configuration,
    /// A kind from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

#[cfg(test)]
mod tests;
