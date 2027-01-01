// SPDX-License-Identifier: GPL-3.0-or-later

//! What the daemon answers and the events it sends: [`Response`], [`Event`] and
//! [`ControlError`].

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::item_writes::VaultWritten;
use crate::items::{
    BrowserLogin, BrowserProfile, VaultCollection, VaultCredential, VaultFieldValue, VaultFolder,
    VaultFolderWritten, VaultHistory, VaultHistoryWritten, VaultItem, VaultTrashEmptied,
};
use crate::keepass::{
    KeepassCreated, KeepassKeyChanged, KeepassSettings, KeepassSettingsChanged, VaultSourceApproved,
};
use crate::ssh::{SshKey, VaultSshKeyCreated};
use crate::status::{ConfigSettings, DaemonStatus, Problem, VaultQuickUnlock, VaultStatus};
use crate::transfer::{VaultExportReport, VaultImportReport, VaultMergePreview, VaultMoved};
use crate::wire::is_false;
use crate::{AuditChainBreak, AuditRecord, SecretText, SshEnclaveAccess};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// The [`ControlError::reason`] of a [`Request::SettingsSet`] refused before any dialog: it
/// would approve a vault source no configuration you approved names, and the only proof
/// the agent could ask for is a click. Unlocking or logging in to the vault first, or a
/// `reload`, approves the source with a stronger proof.
pub const SOURCES_UNAPPROVED_REASON: &str = "sources-unapproved";

/// The start of the [`ControlError::reason`] of a password login refused because the
/// account has to use single sign-on. See [`sso_required_reason`].
const SSO_REQUIRED_REASON: &str = "sso-required";

/// The reason of such a refusal. `argument` is what `vault login --sso` needs after it on
/// this server, if anything.
#[must_use]
pub fn sso_required_reason(argument: Option<&str>) -> String {
    match argument {
        Some(argument) => format!("{SSO_REQUIRED_REASON} {argument}"),
        None => SSO_REQUIRED_REASON.to_owned(),
    }
}

/// The command to run after a refusal with `reason`, when it is one of
/// [`sso_required_reason`].
#[must_use]
pub fn sso_login_command(reason: Option<&str>) -> Option<String> {
    let rest = reason?.strip_prefix(SSO_REQUIRED_REASON)?;
    (rest.is_empty() || rest.starts_with(' ')).then(|| format!("chaveiro vault login --sso{rest}"))
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "kebab-case")]
pub enum Response {
    /// Answer to [`Request::Status`]. Boxed: it is several times the size of the others.
    Status(Box<DaemonStatus>),
    /// Answer to [`Request::SshKeys`].
    SshKeys {
        /// The keys, in the order `ssh` is offered them.
        keys: Vec<SshKey>,
    },
    /// Answer to [`Request::SshLock`].
    SshLocked {
        /// How many keys were unlocked and are now locked.
        locked: u32,
    },
    /// Answer to [`Request::SshUnlock`]: the key is unlocked.
    SshUnlocked {
        /// The configured name of the key.
        key: String,
        /// The key was unlocked already, and nothing was asked.
        #[serde(default, skip_serializing_if = "is_false")]
        already: bool,
        /// Seconds until the key locks itself. Absent when it stays unlocked until a
        /// session event; zero when the dialog chose to keep it for no time.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remaining_seconds: Option<u64>,
    },
    /// Answer to [`Request::SshSetPolicy`]: the file is written and the agent reloaded it.
    SshPolicySet {
        /// The key as the agent serves it now, under its new policy. A vault key that had
        /// no entry may be served under the name of the entry the edit created.
        key: Box<SshKey>,
        /// What changed, one line per setting: `gate confirm → none`.
        changes: Vec<String>,
    },
    /// Answer to [`Request::SshTpmCreate`]: the key is made, the entry written, and the
    /// agent serves the key.
    SshTpmCreated {
        /// The key as the agent serves it now.
        key: Box<SshKey>,
        /// The key wants a PIN for each signature.
        #[serde(default, skip_serializing_if = "is_false")]
        pin: bool,
    },
    /// Answer to [`Request::SshTpmDelete`]: the key is gone from the TPM and the entry from
    /// the file, unless `kept_key_name` says the TPM's key was left alone.
    SshTpmDeleted {
        /// The name the key was served under.
        name: String,
        /// The key's SHA256 fingerprint, for a server's authorized keys.
        fingerprint: String,
        /// The TPM held a key under this name that is not the one the entry listed, so only
        /// the entry was removed and this key, named as the TPM names it, stays.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kept_key_name: Option<String>,
    },
    /// Answer to [`Request::SshEnclaveCreate`]: the key is made, the entry written, and the
    /// agent serves the key.
    SshEnclaveCreated {
        /// The key as the agent serves it now.
        key: Box<SshKey>,
        /// What each signature asks of the person.
        access: SshEnclaveAccess,
    },
    /// Answer to [`Request::SshTpmDelete`] for a Secure Enclave key: the entry is gone from the
    /// file. The wrapped key is not deleted from the chip (it was never stored there, only
    /// wrapped by it), so a copy of the entry's text still gives the key back on this Mac.
    SshEnclaveDeleted {
        /// The name the key was served under.
        name: String,
        /// The key's SHA256 fingerprint, for a server's authorized keys.
        fingerprint: String,
    },
    /// Answer to [`Request::SshAdd`]: the entry is written and the agent serves the key.
    SshKeyAdded {
        /// The key as the agent serves it now.
        key: Box<SshKey>,
        /// The configuration file the entry was written to.
        config_file: String,
    },
    /// Answer to [`Request::SshTpmDelete`] for a key read from a file: the entry is gone
    /// from the configuration and the file stays.
    SshEntryRemoved {
        /// The name the key was served under.
        name: String,
        /// The key file the entry named, which is not touched.
        path: String,
    },
    /// Answer to [`Request::Settings`].
    Settings(Box<ConfigSettings>),
    /// Answer to [`Request::SettingsSet`]: the file is written and the agent loaded it, or
    /// nothing differed.
    SettingsSet {
        /// The settings as the agent holds them now.
        settings: Box<ConfigSettings>,
        /// What changed, one line per setting: `vault.lock_after 15m → 5m`. Empty when the
        /// request asked for what was there already, and nothing was written.
        changes: Vec<String>,
    },
    /// Answer to [`Request::Reload`].
    Reloaded {
        /// How many keys are served now.
        keys: u32,
        /// Keys of the configuration that are not served, and why.
        problems: Vec<Problem>,
    },
    /// Answer to [`Request::AuditTail`].
    AuditTail {
        /// The records, oldest first.
        records: Vec<AuditRecord>,
    },
    /// Answer to [`Request::AuditVerify`].
    AuditChain {
        /// Every place where the chain breaks, oldest first. Empty when it holds.
        breaks: Vec<AuditChainBreak>,
    },
    /// Answer to the vault requests that change or show its state: the vault as the
    /// request left it.
    Vault(VaultStatus),
    /// Answer to [`Request::VaultItems`].
    VaultItems {
        /// The items, by name.
        items: Vec<VaultItem>,
    },
    /// Answer to [`Request::VaultGet`].
    VaultField(VaultFieldValue),
    /// Answer to [`Request::VaultCredential`] and [`Request::BrowserFill`].
    VaultCredential(VaultCredential),
    /// Answer to [`Request::BrowserChallenge`].
    BrowserChallenge {
        /// 32 random bytes, in Base64.
        challenge: String,
    },
    /// Answer to [`Request::BrowserPair`].
    BrowserPaired(BrowserProfile),
    /// Answer to [`Request::BrowserLogins`].
    BrowserLogins {
        /// The logins, by name.
        logins: Vec<BrowserLogin>,
    },
    /// Answer to [`Request::BrowserProfiles`].
    BrowserProfiles {
        /// The profiles, by name.
        profiles: Vec<BrowserProfile>,
        /// Whether the list was checked against the vault's key. False while the vault is
        /// locked: the list then is what the file says.
        verified: bool,
    },
    /// Answer to [`Request::BrowserRevoke`].
    BrowserRevoked(BrowserProfile),
    /// Answer to [`Request::VaultRun`].
    VaultRun {
        /// The values, in the order they were asked for.
        fields: Vec<VaultFieldValue>,
    },
    /// Answer to [`Request::VaultCreateLogin`], [`Request::VaultEditLogin`] and
    /// [`Request::VaultTrash`]: the server took the write.
    VaultWritten(VaultWritten),
    /// Answer to [`Request::VaultCreateSshKey`]: the server took the item.
    VaultSshKeyCreated(VaultSshKeyCreated),
    /// Answer to [`Request::VaultImport`].
    VaultImport(VaultImportReport),
    /// Answer to [`Request::VaultExport`]: the file is written.
    VaultExport(VaultExportReport),
    /// Answer to [`Request::VaultMove`]: the item is in the other vault, and the original
    /// left its own.
    VaultMoved(VaultMoved),
    /// Answer to [`Request::VaultMergePreview`].
    VaultMergePreview(VaultMergePreview),
    /// Answer to [`Request::VaultCollections`].
    VaultCollections {
        /// The collections this member may add items to.
        collections: Vec<VaultCollection>,
    },
    /// Answer to [`Request::VaultFolders`].
    VaultFolders {
        /// The folders: the ones outside the recycle bin in document order, parents before
        /// their subfolders, then the ones in it. The root group and the recycle bin
        /// themselves are not listed.
        folders: Vec<VaultFolder>,
    },
    /// Answer to [`Request::VaultFolderRename`], [`Request::VaultFolderMove`],
    /// [`Request::VaultFolderRemove`] and [`Request::VaultFolderRestore`]: the file holds the
    /// change.
    VaultFolderWritten(VaultFolderWritten),
    /// Answer to [`Request::VaultTrashEmpty`]: the recycle bin is empty in the file.
    VaultTrashEmptied(VaultTrashEmptied),
    /// Answer to [`Request::VaultHistory`].
    VaultHistory(VaultHistory),
    /// Answer to [`Request::VaultHistoryRestore`] and [`Request::VaultHistoryRemove`]: the
    /// file holds the change.
    VaultHistoryWritten(VaultHistoryWritten),
    /// Answer to [`Request::VaultQuickUnlockStatus`], [`Request::VaultQuickUnlockEnable`]
    /// and [`Request::VaultQuickUnlockDisable`].
    VaultQuickUnlock(VaultQuickUnlock),
    /// Answer to [`Request::VaultGeneratePassword`].
    GeneratedPassword {
        /// The password.
        password: SecretText,
    },
    /// Answer to [`Request::VaultKeepassCreate`]: the database is on disk.
    KeepassCreated(KeepassCreated),
    /// Answer to [`Request::VaultSetup`]: the file holds the vault and the daemon opened it.
    VaultSetUp {
        /// The configuration file written.
        config_file: String,
    },
    /// Answer to [`Request::VaultKeepassSettings`].
    VaultKeepassSettings(KeepassSettings),
    /// Answer to [`Request::VaultKeepassSettingsSet`]: the file holds the change.
    VaultKeepassSettingsChanged(KeepassSettingsChanged),
    /// Answer to [`Request::VaultKeepassChangeKey`]: the database is saved under the new
    /// key, and the vault holds it.
    KeepassKeyChanged(KeepassKeyChanged),
    /// Answer to [`Request::VaultApproveSource`]: the sources are trusted from now on.
    VaultSourceApproved(VaultSourceApproved),
    /// Answer to [`Request::Stop`]. The daemon ends after sending it.
    Stopping,
    /// Answer to [`Request::Watch`]: [`Event`] lines follow.
    Watching {
        /// The client is the daemon's own window: the process the daemon started for
        /// [`Request::OpenWindow`], as the kernel names it. It gets [`Event::Raise`].
        #[serde(default, skip_serializing_if = "is_false")]
        window: bool,
    },
    /// Answer to [`Request::OpenWindow`].
    WindowOpened {
        /// The window was open already, and was asked to come to the front.
        #[serde(default, skip_serializing_if = "is_false")]
        already: bool,
    },
    /// Answer to [`Request::ReplaceWindow`]: the new window runs, and the daemon no longer
    /// takes the sender for its window.
    WindowReplaced,
    /// The request was not carried out.
    Error(ControlError),
}

/// Something a client shows changed. Sent on a connection that asked for
/// [`Request::Watch`]. An event says what to read again, not what it now holds: the
/// client asks for that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    /// The vault changed: read [`Request::VaultStatus`] again, and the items after an
    /// unlock or a replacement.
    Vault {
        /// What happened to it.
        change: VaultChange,
        /// The name of the vault that changed, as [`VaultRow::name`] gives it. Absent from a
        /// daemon older than the field: then any of its vaults may have changed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault: Option<String>,
    },
    /// An SSH key was unlocked, locked or ran out, or the key set changed: read
    /// [`Request::SshKeys`] again.
    SshKeys,
    /// The daemon read its configuration again: read [`Request::Status`] and
    /// [`Request::VaultStatus`] again, which carry settings.
    Reloaded,
    /// The daemon is ending. It may end before this line is out: the end of the
    /// connection says the same.
    Stopping,
    /// [`Request::OpenWindow`] found the window open: come to the front. Sent to the
    /// daemon's own window only.
    Raise,
    /// The audit log grew: read [`Request::AuditTail`] again. The event carries no record,
    /// and says nothing of how many were written since the last one: a burst of records
    /// may come as one event or as several.
    Audit,
    /// An event from a newer daemon. Reading everything again is always correct.
    #[serde(other)]
    Other,
}

/// What happened to the vault, in an [`Event::Vault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultChange {
    /// The master password unlocked it.
    Unlocked,
    /// It was locked.
    Locked,
    /// What the device holds was replaced or removed: a login, a logout, a sync.
    Replaced,
    /// A sync brought nothing; [`VaultStatus::sync_problem`] says why.
    SyncFailed,
    /// A change from a newer daemon.
    #[serde(other)]
    Other,
}

/// Why a request was not carried out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    /// The kind of failure, for programs.
    pub code: ErrorCode,
    /// The failure in words, for people. It names the invalid value and what was expected.
    pub message: String,
    /// Why, for programs, as the audit log records it, when the refusal has a record:
    /// for [`ErrorCode::NotApproved`] one of `user-denied`, `timeout`,
    /// `too-many-attempts`, `cancelled`, `no-prompter` and `not-asked`; for a field
    /// `vault-get` did not read, `unknown-item`, `unknown-field`, `field-absent` and the
    /// like; for a [`Request::SettingsSet`] refused before its dialog,
    /// [`SOURCES_UNAPPROVED_REASON`]. A client keeps working with a reason it does not
    /// know, and without one: a daemon older than this field sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ControlError {
    /// An error of kind `code`, without a reason.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), reason: None }
    }

    /// The same error, with `reason` for programs. See [`ControlError::reason`].
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ControlError {}

/// The kinds of failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// The request carries a protocol version the daemon does not speak.
    UnsupportedVersion,
    /// The daemon does not know the request.
    UnknownRequest,
    /// The request is not a JSON object of the expected shape.
    Malformed,
    /// No SSH key has the given name.
    UnknownKey,
    /// The configuration has problems; the daemon keeps the one it had.
    InvalidConfiguration,
    /// The daemon has no vault: the configuration names none, or it could not be opened.
    NoVault,
    /// The vault's account is not logged in on this device.
    VaultLoggedOut,
    /// The request needs an unlocked vault, and the vault is locked.
    VaultLocked,
    /// The user did not approve: the dialog was denied, timed out or could not be shown,
    /// or the secret was wrong too often.
    NotApproved,
    /// The kind or the policy of the key rules out what the request asks: a vault key
    /// or one without a passphrase to unlock, one kept for no time, a `gui-only` one
    /// with only a terminal to ask in.
    NotAllowed,
    /// A login met key derivation settings it refuses unless told to accept the change.
    KdfChanged,
    /// A key file sent to import does not decrypt with the passphrase given, or needs one
    /// and came without. No dialog was shown; the client may ask for it again.
    WrongPassphrase,
    /// The daemon tried and failed.
    Failed,
    /// A code from a newer daemon.
    #[serde(other)]
    Other,
}

#[cfg(test)]
mod tests;
