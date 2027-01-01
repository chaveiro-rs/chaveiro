// SPDX-License-Identifier: GPL-3.0-or-later

//! KeePass databases: creating one, its key, its settings, and the approval of a vault source.

use serde::{Deserialize, Serialize};

use crate::wire::is_false;

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// What a [`Request::VaultKeepassSettingsSet`] changes: each field absent leaves the
/// setting as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassSettingsChanges {
    /// The database's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The database's description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The cipher: `aes256`, `chacha20` or `twofish`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// The compression: `gzip` or `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    /// The key derivation function: `argon2id`, `argon2d` or `aes-kdf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<String>,
    /// Argon2 memory in KiB, exactly as the file holds it, so what is shown can be sent back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_kib: Option<u64>,
    /// Argon2 passes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u64>,
    /// Argon2 lanes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
    /// AES-KDF rounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_rounds: Option<u64>,
    /// Take the KeePassXC defaults for the key derivation (Argon2id, 64 MiB, 10 passes, 2
    /// lanes) before the other `kdf` fields apply.
    #[serde(default, skip_serializing_if = "is_false")]
    pub kdf_defaults: bool,
    /// The recycle bin is used when an item is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycle_bin: Option<bool>,
    /// The folder that is the recycle bin from now on, by its path from the top level as
    /// [`KeepassSettings::recycle_bin_group`] shows it (or by its folder id), so what is
    /// shown can be sent back. What the old bin holds stays where it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycle_bin_group: Option<String>,
    /// How many earlier versions an item keeps; -1 for no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_max_items: Option<i64>,
    /// How many bytes of earlier versions an item keeps; -1 for no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_max_size: Option<i64>,
}

/// Answer to [`Request::VaultKeepassSettings`]: the settings of the database, no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassSettings {
    /// The database file.
    pub path: String,
    /// The format, as `KDBX 4.0`.
    pub format: String,
    /// The database's name.
    pub name: String,
    /// The database's description.
    pub description: String,
    /// The cipher, as [`KeepassSettingsChanges::cipher`] names it.
    pub cipher: String,
    /// The compression, as [`KeepassSettingsChanges::compression`] names it.
    pub compression: String,
    /// The key derivation, in words.
    pub key_derivation: String,
    /// The key derivation function, as [`KeepassSettingsChanges::kdf`] names it.
    pub kdf: String,
    /// Argon2 memory in KiB, exactly as the file holds it; absent for AES-KDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_kib: Option<u64>,
    /// Argon2 passes; absent for AES-KDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u64>,
    /// Argon2 lanes; absent for AES-KDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
    /// AES-KDF rounds; absent for Argon2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_rounds: Option<u64>,
    /// The recycle bin is on.
    pub recycle_bin: bool,
    /// The folder the bin is, by its path from the top level (`Archive/Bin`); absent when
    /// the file names none yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycle_bin_group: Option<String>,
    /// How many earlier versions an item keeps; -1 for no limit.
    pub history_max_items: i64,
    /// How many bytes of earlier versions an item keeps; -1 for no limit.
    pub history_max_size: i64,
}

/// Answer to [`Request::VaultKeepassSettingsSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassSettingsChanged {
    /// The settings that changed, by name as the dialog gave them: `key-derivation`,
    /// `cipher`, `history-max-items` and so on.
    pub changed: Vec<String>,
    /// The settings now.
    pub settings: KeepassSettings,
    /// Lowering a history limit deletes the older versions the next time an item is saved.
    #[serde(default, skip_serializing_if = "is_false")]
    pub prunes_history: bool,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// Answer to [`Request::VaultApproveSource`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSourceApproved {
    /// The vaults approved, each with the source it reads now.
    pub approved: Vec<ApprovedVaultSource>,
    /// The baseline on disk names every one of them now, so the next start trusts them
    /// too. False when some vault was not in the baseline: it is trusted for this run only,
    /// and a reload approves the rest.
    #[serde(default, skip_serializing_if = "is_false")]
    pub recorded: bool,
}

/// One vault of a [`VaultSourceApproved`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedVaultSource {
    /// The vault's name in the configuration.
    pub vault: String,
    /// What it reads, whole: the server and account, or the database path.
    pub source: String,
}

/// What the vault of a [`Request::VaultSetup`] reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum NewVaultSource {
    /// An account on a server that speaks the Bitwarden client API.
    Bitwarden {
        /// The server's address.
        server: String,
        /// The account, when the configuration should name it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
    },
    /// A KeePass database that exists.
    Keepass {
        /// Absolute, or under `~/`.
        path: String,
        /// The key file it also needs, written as `path` is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<String>,
    },
}

/// Answer to [`Request::VaultKeepassCreate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassCreated {
    /// The new database file.
    pub path: String,
    /// The key file it also needs, when it takes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    /// The key file was made for it. Without a copy of it the database does not open.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_file_created: bool,
    /// The key derivation it is saved with, in words.
    pub key_derivation: String,
}

/// Answer to [`Request::VaultKeepassChangeKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassKeyChanged {
    /// The database file.
    pub path: String,
    /// The master password changed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub password_changed: bool,
    /// The key file it needs now, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    /// The key file is another than before, or the database needs none any more: the
    /// configuration's `key_file` has to say so before the daemon next starts.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_file_changed: bool,
    /// The key file was made for it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_file_created: bool,
    /// Quick unlock was on and is now off: what it kept opened the old key only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub quick_unlock_turned_off: bool,
    /// The vault is locked now: it was locked or unlocked again while the file was saved,
    /// or another program saved right after. The file holds the new key all the same.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vault_locked: bool,
    /// The directory of the copies the daemon made of the database before, which still open
    /// with the old key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_copies: Option<String>,
}

#[cfg(test)]
mod tests;
