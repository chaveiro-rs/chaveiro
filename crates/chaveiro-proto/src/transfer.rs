// SPDX-License-Identifier: GPL-3.0-or-later

//! Items on the move: export, import, a move to another vault, and a merge of two items.

use serde::{Deserialize, Serialize};

use crate::wire::is_false;
use crate::{TransferCounts, TransferLoss};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// What [`Request::VaultExport`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultExportFormat {
    /// A Bitwarden JSON export, protected with a password unless the request says
    /// otherwise.
    BitwardenJson,
    /// A new KeePass database.
    Keepass,
}

/// Answer to [`Request::VaultExport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultExportReport {
    /// The vault, by its name in the configuration.
    pub vault: String,
    /// The file written.
    pub file: String,
    /// What it holds.
    pub counts: TransferCounts,
    /// What it does not get.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<VaultTransferOmission>,
}

/// How [`Request::VaultImport`] reads its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultImportFormat {
    /// A Bitwarden JSON export, unencrypted or protected with a password.
    BitwardenJson,
    /// Comma separated values with a header row.
    Csv,
}

/// The column of a CSV file one field of the new items comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultImportColumn {
    /// The field: `name`, `username`, `password`, `uri`, `totp`, `notes`, `folder`,
    /// `favorite` or `type`.
    pub field: String,
    /// The header of the column.
    pub header: String,
}

/// The most names one list of a [`VaultImportReport`] holds; the counts are whole.
pub const MAX_TRANSFER_NAMES: usize = 50;

/// What a [`VaultImportReport`] leaves out, with the items or columns it touches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTransferOmission {
    /// What is lost.
    pub what: TransferLoss,
    /// How many items or columns.
    pub count: u32,
    /// Their names, at most [`MAX_TRANSFER_NAMES`]. Never a value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

/// Answer to [`Request::VaultImport`]: what was created, or would be.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultImportReport {
    /// The vault, by its name in the configuration.
    pub vault: String,
    /// What is created.
    #[serde(default)]
    pub counts: TransferCounts,
    /// The folders made, at most [`MAX_TRANSFER_NAMES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
    /// The names of the items the vault has already, at most [`MAX_TRANSFER_NAMES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicates: Vec<String>,
    /// What the vault does not get.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<VaultTransferOmission>,
    /// The items were written.
    #[serde(default, skip_serializing_if = "is_false")]
    pub imported: bool,
    /// The file is protected with a password, which was not asked: nothing is reported.
    #[serde(default, skip_serializing_if = "is_false")]
    pub needs_password: bool,
    /// Why this device does not show the write yet. It stands on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// Answer to [`Request::VaultMove`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMoved {
    /// The item's name.
    pub item: String,
    /// The vault it left, by its name in the configuration.
    pub from: String,
    /// The original's id in `from`, now in its trash.
    pub from_id: String,
    /// The vault it is in now.
    pub to: String,
    /// The new item's id in `to`.
    pub to_id: String,
    /// The original was deleted for good: `from` has no trash (a KeePass database with its
    /// recycle bin off).
    #[serde(default, skip_serializing_if = "is_false")]
    pub deleted_for_good: bool,
    /// Why one of the two vaults on this device does not show its write yet: the sync after
    /// it did not go through. The writes stand on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// The vaults that do not show it, by their names in the configuration: `to`, `from` or
    /// both. Empty with a [`sync_problem`](Self::sync_problem) from a daemon older than the
    /// field, which does not say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_problem_vaults: Vec<String>,
    /// The item was merged into one that was already in `to`: `to_id` is that item's id, not
    /// a new one's. An older daemon never sets it, and never merges.
    #[serde(default, skip_serializing_if = "is_false")]
    pub merged: bool,
}

/// What to keep of one field of a merge that the two items hold differently:
/// [`Request::VaultMove`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMergePick {
    /// The field, as [`VaultMergeField::field`] names it.
    pub field: String,
    /// Which value stays.
    pub keep: VaultMergeKeep,
}

/// Which value of a field the two items hold differently stays in the merged item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultMergeKeep {
    /// The moved item's value replaces the target's. A password the target had goes to its
    /// history.
    Source,
    /// The target keeps its own value. A password of the moved item goes to the target's
    /// history.
    Target,
    /// The target keeps its own value, and the moved item's goes in a custom field named
    /// `<field> (from <vault>)`, the vault being the one the item leaves.
    Both,
}

impl VaultMergeKeep {
    /// The word a client says it by: `source`, `target` or `both`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Target => "target",
            Self::Both => "both",
        }
    }
}

/// Answer to [`Request::VaultMergePreview`]: the fields of two items, never their values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMergePreview {
    /// The name of the item that moves.
    pub item: String,
    /// The name of the item it would merge into.
    pub into: String,
    /// The id of the item it would merge into.
    pub into_id: String,
    /// The fields either item holds, in the order a merge view shows them: the user name,
    /// the password, the TOTP seed, the notes, the fields of a card or an identity, the URIs
    /// and then the custom fields.
    pub fields: Vec<VaultMergeField>,
}

/// One field of two items about to merge, for [`VaultMergePreview`]: where it is and whether
/// the values are equal, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMergeField {
    /// What a [`VaultMergePick`] names the field by: `username`, `password`, `totp`, `notes`,
    /// `uri:<n>` (counted from 1: the target's addresses in its order, then the moved item's
    /// that the target lacks) and `field:<name>` for a custom field. A card has `cardholder`,
    /// `brand`, `number`, `expiry` (month and year together) and `code`; an identity has
    /// `title`, `firstName`, `middleName`, `lastName`, `address1` to `address3`, `city`,
    /// `state`, `postalCode`, `country`, `company`, `email`, `phone`, `ssn`, `passportNumber`
    /// and `licenseNumber`, and its user name is `username`.
    pub field: String,
    /// The moved item holds it.
    pub in_source: bool,
    /// The target holds it.
    pub in_target: bool,
    /// Both hold it and the values are equal. An address is only ever on one side or equal.
    pub same: bool,
}

impl VaultMergeField {
    /// Both items hold the field with different values: a merge needs a pick for it.
    #[must_use]
    pub const fn conflicts(&self) -> bool {
        self.in_source && self.in_target && !self.same
    }
}

#[cfg(test)]
mod tests;
