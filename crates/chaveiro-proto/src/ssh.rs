// SPDX-License-Identifier: GPL-3.0-or-later

//! SSH keys: the ones the agent serves, their policies, certificates and signing sessions, and
//! the keys a vault holds as items.

use chaveiro_prompt_proto::KeySource;
use serde::{Deserialize, Serialize};

use crate::SecretText;
use crate::item_writes::FOLDER_FIELD;
use crate::wire::is_false;

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// An SSH key item to create, for [`Request::VaultCreateSshKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultNewSshKey {
    /// The item's name; not empty.
    pub name: String,
    /// Where the key comes from.
    pub material: SshKeyMaterial,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The policy the item carries in its `chaveiro.*` custom fields. A setting left out
    /// takes the vault default.
    #[serde(default, skip_serializing_if = "VaultSshKeyPolicy::is_empty")]
    pub policy: VaultSshKeyPolicy,
    /// The folder the item goes in: its exact name for an account's folder, its group path
    /// such as `Work/Servers` for a KeePass database. Absent or empty puts it in no folder.
    /// A daemon older than [`capability::NEW_KEY_FOLDER`] ignores it, so a client sends one
    /// only to a daemon that lists that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// Where the key of a [`VaultNewSshKey`] comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshKeyMaterial {
    /// The daemon generates a key, once the user approved: `{"generate":{"algorithm":
    /// "ed25519"}}`. Only `ed25519` is generated.
    Generate {
        /// The key type.
        algorithm: String,
    },
    /// A key the client read: `{"import":{"private_key":"-----BEGIN OPENSSH…"}}`.
    Import {
        /// The private key as an unencrypted OpenSSH PEM. The daemon derives the public
        /// key and the fingerprint from it.
        private_key: SecretText,
    },
    /// A key file the client read and did not decrypt, with its passphrase:
    /// `{"import-file":{"contents":"-----BEGIN OPENSSH…","passphrase":"…"}}`. The daemon
    /// decrypts it before its dialog, so the dialog shows the key's real fingerprint and a
    /// wrong passphrase opens none: it answers [`ErrorCode::WrongPassphrase`]. Both texts
    /// travel on this line, which this crate wipes. Only a daemon that lists
    /// [`capability::IMPORT_KEY_FILE`] knows it.
    ImportFile {
        /// The file as read, at most 64 KiB.
        contents: SecretText,
        /// The passphrase, for a file that has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<SecretText>,
        /// The file's name without its directory and extension: the item's name when the
        /// request gives none and the key has no comment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_name: Option<String>,
    },
}

/// The policy settings of a new vault SSH key, as the configuration writes them: `gate =
/// "none"`, `retain = "8h"`, `origins = ["local", "wsl"]`. Each set one becomes a
/// `chaveiro.<setting>` custom field of the item, lists joined with commas.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultSshKeyPolicy {
    /// `none`, `confirm` or `master`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    /// `never`, `session` or a duration such as `8h`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain: Option<String>,
    /// As `retain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retain: Option<String>,
    /// `screen-lock`, `suspend`, `logout`; empty for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relock_on: Option<Vec<String>>,
    /// `local`, `wsl`, `container`, `unknown`, `forwarded:<host>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origins: Option<Vec<String>>,
    /// `any` or `gui-only`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Whether the dialog offers a burst.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<bool>,
    /// `off` or the longest signing session, such as `1h`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_session: Option<String>,
}

impl VaultSshKeyPolicy {
    /// Whether no setting is given.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The settings given, as (setting, value) in the order the configuration lists them:
    /// `("gate", "none")`, `("origins", "local,wsl")`.
    #[must_use]
    pub fn settings(&self) -> Vec<(&'static str, String)> {
        let list = |items: &Option<Vec<String>>| items.as_ref().map(|items| items.join(","));
        [
            ("gate", self.gate.clone()),
            ("retain", self.retain.clone()),
            ("max_retain", self.max_retain.clone()),
            ("relock_on", list(&self.relock_on)),
            ("origins", list(&self.origins)),
            ("prompt", self.prompt.clone()),
            ("burst", self.burst.map(|burst| burst.to_string())),
            ("sign_session", self.sign_session.clone()),
        ]
        .into_iter()
        .filter_map(|(setting, value)| value.map(|value| (setting, value)))
        .collect()
    }
}

/// What [`Request::VaultEditSshKey`] changes. A field left out keeps its value; empty notes
/// clear them. The key, its public half and anything else the item holds stay as they are.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultSshKeyChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// The policy settings to set, each written to its `chaveiro.<setting>` field as
    /// [`VaultNewSshKey::policy`] writes them. A setting left out keeps what the item has.
    #[serde(default, skip_serializing_if = "VaultSshKeyPolicy::is_empty")]
    pub policy: VaultSshKeyPolicy,
    /// The policy settings to take out of the item, by the names of
    /// [`PolicySetting`](chaveiro_core::policy_change::PolicySetting): the key then takes the vault default for each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reset_policy: Vec<String>,
}

impl VaultSshKeyChanges {
    /// What the changes touch: `name`, `notes`, [`FOLDER_FIELD`], then the `chaveiro.*`
    /// field of each policy setting set or reset. Never a value. Empty when nothing changes.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        let mut touched: Vec<String> = [
            ("name", self.name.is_some()),
            ("notes", self.notes.is_some()),
            (FOLDER_FIELD, self.folder.is_some()),
        ]
        .iter()
        .filter(|(_, set)| *set)
        .map(|(name, _)| (*name).to_owned())
        .collect();
        let settings = self.policy.settings().into_iter().map(|(setting, _)| setting);
        for setting in settings.chain(self.reset_policy.iter().map(String::as_str)) {
            let field = format!("chaveiro.{setting}");
            if !touched.contains(&field) {
                touched.push(field);
            }
        }
        touched
    }
}

/// Answer to [`Request::VaultCreateSshKey`]: the item as the server now holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSshKeyCreated {
    /// The item's name.
    pub item: String,
    /// The new item's id.
    pub item_id: String,
    /// The public key as a line for `authorized_keys`.
    pub public_key: String,
    /// `SHA256:...` fingerprint.
    pub fingerprint: String,
    /// The algorithm in words: `ED25519`, `RSA 3072`.
    pub algorithm: String,
    /// The sync after the write did not go through: the item stands on the server, and
    /// `chaveiro vault sync` brings it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// Whether the agent serves the key now, as it stood once the key list was rebuilt.
    pub served: bool,
    /// Why it does not, when it does not: the sync failed, or another key the agent
    /// serves is the same key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_served: Option<String>,
}

/// One SSH key the daemon serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    /// The configured name.
    pub name: String,
    /// `SHA256:...` fingerprint.
    pub fingerprint: String,
    /// The algorithm in words: `ED25519`, `ECDSA P-256`, `RSA 3072`.
    pub algorithm: String,
    /// The public key as a line for `authorized_keys`.
    pub public_key: String,
    /// Where the private half lives.
    pub source: SshKeySource,
    /// Locked or unlocked.
    #[serde(flatten)]
    pub state: SshKeyState,
    /// Whether a passphrase protects the key file, so that [`Request::SshUnlock`] has
    /// something to unlock. `false` for a file loaded with `allow_unencrypted` and for a
    /// vault key. `None` from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<bool>,
    /// The policy in effect.
    pub policy: SshKeyPolicy,
    /// Whether and how far [`Request::SshSetPolicy`] may change the policy. `None` from a
    /// daemon that cannot edit policies: a client then offers no editing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_edit: Option<SshKeyPolicyEdit>,
    /// The key's SSH user certificate, when it has one or a certificate that cannot be used
    /// was found. Absent for a key with none, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<SshKeyCertificate>,
}

/// How long before a certificate ends a client starts to warn about it, in seconds.
pub const CERTIFICATE_EXPIRY_WARNING_SECONDS: u64 = 24 * 60 * 60;

/// A key's SSH user certificate, as the daemon read it. The daemon does not verify the
/// authority's signature, and the texts are whatever the authority wrote: the daemon removes
/// control and direction-changing characters from them, and a client still shows them as
/// text it did not choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyCertificate {
    /// Whether the daemon offers it.
    pub state: SshKeyCertificateState,
    /// Why the daemon does not offer it, for a state other than
    /// [`SshKeyCertificateState::Offered`]: what was expected and what was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// What the certificate says. Absent when the daemon could not read one
    /// ([`SshKeyCertificateState::Unusable`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<SshKeyCertificateDetails>,
}

/// Whether the daemon offers a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SshKeyCertificateState {
    /// Listed beside the key: it is for the key, for a user, and valid now.
    Offered,
    /// Its validity has ended.
    Expired,
    /// Its validity has not begun.
    NotYetValid,
    /// A certificate was named or found beside the key and cannot be used: it does not
    /// parse, is for a host, is for another key, or the file is missing.
    Unusable,
    /// A state from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

/// What a certificate says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyCertificateDetails {
    /// The key id the authority gave it.
    pub key_id: String,
    /// The serial number.
    pub serial: u64,
    /// The user names it is good for. Empty means any user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
    /// When it becomes valid, in seconds since the Unix epoch.
    pub valid_after: u64,
    /// When it stops being valid, in seconds since the Unix epoch. Absent for a certificate
    /// that does not end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_before: Option<u64>,
    /// `SHA256:...` fingerprint of the authority's public key.
    pub authority: String,
}

impl SshKeyCertificate {
    /// Whether the certificate is offered and ends within `seconds` of `now` (Unix time): the
    /// moment a client starts to warn.
    #[must_use]
    pub fn ends_within(&self, now: u64, seconds: u64) -> bool {
        self.state == SshKeyCertificateState::Offered
            && self
                .details
                .as_ref()
                .and_then(|details| details.valid_before)
                .is_some_and(|end| end.saturating_sub(now) <= seconds)
    }
}

/// What an edit of a key's policy may do.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SshKeyPolicyEdit {
    /// For a vault key, the policy the item carries: the loosest an edit can ask for,
    /// setting by setting. `None` for a key file, which has no ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceiling: Option<SshKeyPolicy>,
    /// Why the policy cannot be edited now, such as a locked vault; `None` when it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
}

/// Where the private half of an SSH key lives.
///
/// The prompt contract's [`KeySource`] with room for one a newer daemon names: a prompter
/// that does not know the source has to deny, and a client has every other key to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshKeySource {
    /// An encrypted file on this device.
    File,
    /// An item in the vault.
    Vault,
    /// A FIDO security key.
    SecurityKey,
    /// The machine's TPM.
    Tpm,
    /// This Mac's Secure Enclave.
    SecureEnclave,
    /// A source from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

impl SshKeySource {
    /// Whether a device signs for the key, so that nothing is unlocked or kept in the
    /// daemon.
    #[must_use]
    pub const fn is_device(self) -> bool {
        matches!(self, Self::SecurityKey | Self::Tpm | Self::SecureEnclave)
    }
}

impl From<KeySource> for SshKeySource {
    fn from(source: KeySource) -> Self {
        match source {
            KeySource::File => Self::File,
            KeySource::Vault => Self::Vault,
            KeySource::SecurityKey => Self::SecurityKey,
            KeySource::Tpm => Self::Tpm,
            KeySource::SecureEnclave => Self::SecureEnclave,
        }
    }
}

/// Whether a key is decrypted in the daemon's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SshKeyState {
    /// The secret has to be typed before the next use.
    Locked,
    /// Decrypted in memory.
    Unlocked {
        /// Seconds until the key locks itself. `None` when only a lock, a session event
        /// or the end of the daemon ends it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remaining_seconds: Option<u64>,
    },
    /// Kept by a device, such as a security key, that signs when asked: nothing is
    /// decrypted, so there is nothing to unlock or lock.
    OnDevice,
    /// A state from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

/// A key's policy, each value written as the configuration file writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyPolicy {
    /// What every signature requires: `none`, `confirm`, `passphrase` or `master`.
    pub gate: String,
    /// The retention selected when the unlock dialog opens: `never`, `8h`, `session`.
    pub retain: String,
    /// The longest retention the dialog offers.
    pub max_retain: String,
    /// Session events that lock the key: `screen-lock`, `suspend`, `logout`.
    pub relock_on: Vec<String>,
    /// Where requests may come from: `local`, `wsl`, `container`, `forwarded:<host>`, `unknown`.
    pub origins: Vec<String>,
    /// Whether only a graphical prompter may approve.
    pub gui_only: bool,
    /// Whether the dialog offers "allow this process for a short time".
    pub burst: bool,
    /// `off`, or the longest signing session the dialog of a file signature offers. A
    /// client that does not send it turns it off.
    #[serde(default = "sign_session_off")]
    pub sign_session: String,
}

fn sign_session_off() -> String {
    "off".to_owned()
}

/// A signing session in force: see `chaveiro status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignSessionStatus {
    /// The key's name.
    pub key: String,
    /// Where the requests it covers come from, as the audit log names it.
    pub origin: String,
    /// The SSHSIG namespace, such as `git`.
    pub namespace: String,
    /// The program it covers, with everything it starts.
    pub program: String,
    /// Its process id, as its own system numbers it.
    pub pid: u32,
    /// Seconds it has left.
    pub remaining_seconds: u64,
}

#[cfg(test)]
mod tests;
