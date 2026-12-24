// SPDX-License-Identifier: GPL-3.0-or-later

//! Decrypted items, in two steps so secrets are not all in memory at once.
//!
//! - [`Vault`] reads a sync response with an unlocked account. It decrypts each item's
//!   non-secret text into an [`ItemSummary`]: name, username or other subtitle, URIs,
//!   card brand and last four digits, SSH public key and fingerprint, custom field names,
//!   and the policy of SSH key items.
//! - [`Vault::reveal`] decrypts one [`SecretField`] of one item when it is asked for and
//!   returns it in a zeroizing string. [`Vault::totp`] turns a stored TOTP secret into the
//!   current code.
//!
//! Both item formats are read: field-level items, where the name and every field are
//! EncStrings, and sealed-blob items, where everything is in one blob and `name` is null.
//! An item of an unknown type, or whose keys do not open, is listed as
//! [`Readability::Unsupported`]; one whose fields partly fail is
//! [`Readability::Partial`]. Neither fails the sync.
//!
//! The policy of an SSH key item comes from its `chaveiro.gate`, `chaveiro.retain`,
//! `chaveiro.max_retain`, `chaveiro.origins`, `chaveiro.relock_on`, `chaveiro.prompt` and
//! `chaveiro.burst` custom fields, applied over
//! [`chaveiro_core::policy::KeyPolicy::vault_default`]. A value that does not parse, a
//! field that does not decrypt, or contradictory duplicates make the settings concerned
//! stricter than the default, and become warnings on the summary.

use std::fmt;

pub(crate) mod card;
pub(crate) mod identity;
pub(crate) mod login;
pub(crate) mod note;
mod page_match;

pub(crate) mod ssh;
mod summary;
mod vault;
pub(crate) mod wire;

pub use card::CardItem;
pub use chaveiro_core::synced_policy::ssh_key_policy;
pub use identity::IdentityItem;
pub use login::{CustomField, CustomValue, LoginItem, LoginUri, UriMatch};
pub use note::NoteItem;
pub use page_match::PageAddress;
pub use ssh::SshKeyItem;
pub(crate) use vault::{StoredItem, parse_sync};

pub use summary::{
    CardSummary, Collection, FieldKind, FieldSummary, Folder, IdentitySummary, ItemFormat,
    ItemSummary, ItemType, Readability, SecretField, SshKeySummary, TotpCode,
};
pub use vault::{AttachmentSummary, ItemExtras, Vault};

/// Why the vault could not be read, or a secret could not be revealed.
///
/// Never carries plaintext or key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultError {
    /// The sync response is not one.
    Malformed {
        /// What was being read.
        what: &'static str,
        /// What a sync response has.
        expected: &'static str,
        /// What arrived, described.
        received: String,
    },
    /// No item has this id.
    ItemNotFound {
        /// The id asked for.
        id: String,
    },
    /// The item has no such secret.
    FieldAbsent {
        /// The item.
        id: String,
        /// The secret asked for.
        field: SecretField,
        /// The item's type.
        item_type: ItemType,
    },
    /// The item's keys or the field did not decrypt, or the item could not be read.
    Unreadable {
        /// The item.
        id: String,
        /// Why.
        reason: String,
    },
    /// The vault's keys did not seal in memory, or do not open: the sealing backend
    /// failed.
    Sealing(chaveiro_core::seal::SealError),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
            Self::ItemNotFound { id } => {
                write!(f, "(item): expected an item with id {id} | received: none")
            }
            Self::FieldAbsent { id, field, item_type } => write!(
                f,
                "(item {id}): expected a {} | received: a type {} item without one",
                field.label(),
                item_type.wire_number()
            ),
            Self::Unreadable { id, reason } => write!(f, "(item {id}): {reason}"),
            Self::Sealing(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for VaultError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_name_the_item_and_the_field() {
        assert_eq!(
            VaultError::FieldAbsent {
                id: "c1".into(),
                field: SecretField::CardCode,
                item_type: ItemType::Login
            }
            .to_string(),
            "(item c1): expected a card code | received: a type 1 item without one"
        );
        assert_eq!(
            VaultError::ItemNotFound { id: "x".into() }.to_string(),
            "(item): expected an item with id x | received: none"
        );
    }
}
