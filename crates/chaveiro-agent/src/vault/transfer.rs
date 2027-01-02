// SPDX-License-Identifier: GPL-3.0-or-later

//! Items as they travel in and out of a vault as a file (#502).
//!
//! An import is one write of many new items ([`import`]); an export writes a new file
//! ([`export`]). The daemon reads and writes the file
//! itself, so no value crosses the control channel, and every value it holds on the way is
//! wiped when dropped.

pub(crate) mod bitwarden_json;
pub(crate) mod csv;
pub(crate) mod export;
pub(crate) mod import;
#[cfg(test)]
mod tests;

pub(crate) use import::vault_subject;

use std::collections::BTreeMap;
use std::fmt;

use chaveiro_core::secret::scrub_call_stack;
use chaveiro_proto::{TransferCounts, TransferLeft, TransferLoss, VaultTransferOmission};
use chaveiro_vault::model::ItemType;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{EditableItem, PlannedWrite, SshKeyItem, VaultWrite};
use crate::control::count;

/// The content of an item that is created, in the daemon's neutral form. Wiped when
/// dropped, as each item type is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemContent {
    /// A login, secure note, card or identity.
    Item(EditableItem),
    /// An SSH key item, its private key included.
    SshKey(SshKeyItem),
}

impl ItemContent {
    /// The create that writes it.
    pub(crate) fn create(&self) -> VaultWrite<'_> {
        match self {
            Self::Item(EditableItem::Login(item)) => VaultWrite::CreateLogin(item),
            Self::Item(EditableItem::Note(item) | EditableItem::SshKey(item)) => {
                VaultWrite::CreateNote(item)
            }
            Self::Item(EditableItem::Card(item)) => VaultWrite::CreateCard(item),
            Self::Item(EditableItem::Identity(item)) => VaultWrite::CreateIdentity(item),
            Self::SshKey(item) => VaultWrite::CreateSshKey(item),
        }
    }

    /// Its type.
    fn item_type(&self) -> ItemType {
        match self {
            // The parts of an SSH key item without its key are created as a note.
            Self::Item(EditableItem::SshKey(_)) => ItemType::SecureNote,
            Self::Item(item) => item.item_type(),
            Self::SshKey(_) => ItemType::SshKey,
        }
    }

    /// The write that creates it alone.
    pub(crate) fn planned(&self) -> PlannedWrite<'_> {
        match self {
            Self::Item(item) => PlannedWrite::Create(item),
            Self::SshKey(item) => PlannedWrite::CreateSshKey(item),
        }
    }

    /// The item's name.
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Item(EditableItem::Login(item)) => &item.name,
            Self::Item(EditableItem::Note(item) | EditableItem::SshKey(item)) => &item.name,
            Self::Item(EditableItem::Card(item)) => &item.name,
            Self::Item(EditableItem::Identity(item)) => &item.name,
            Self::SshKey(item) => &item.name,
        }
    }

    /// Puts the item in folder `folder_id`, as the vault names it.
    pub(crate) fn set_folder_id(&mut self, folder_id: Option<String>) {
        match self {
            Self::Item(item) => item.set_folder_id(folder_id),
            Self::SshKey(item) => item.folder_id = folder_id,
        }
    }
}

/// One item of an import, as the vault is asked to create it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedItem {
    /// Its content, with no folder id: `folder` names it.
    pub content: ItemContent,
    /// The folder it goes in, by name; a KeePass group path is written with `/`.
    pub folder: Option<String>,
    /// Whether it asks for the master password again before it shows a secret. A vault
    /// that cannot keep it is told so before the user is asked.
    pub reprompt: bool,
    /// Its earlier passwords, oldest first, as an account's password history keeps them.
    pub history: Vec<EarlierPassword>,
}

/// One entry of an item's password history.
#[derive(Clone, PartialEq, Eq)]
pub struct EarlierPassword {
    /// The password, or the `name: value` a changed hidden field leaves.
    pub password: Zeroizing<String>,
    /// When it was replaced, as `2026-12-07T17:09:14.123Z`, when known.
    pub used: Option<String>,
}

impl fmt::Debug for EarlierPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EarlierPassword").field("used", &self.used).finish_non_exhaustive()
    }
}

/// The items a dialog asks about, as they were when it opened: a digest of them under a key
/// made for this one request. The items themselves are not held while it is open.
struct SeenItems {
    key: Zeroizing<[u8; 32]>,
    digest: [u8; 32],
}

impl SeenItems {
    /// Takes the digest of `items` and wipes them.
    ///
    /// # Errors
    /// The system's random source, or an item that does not serialize.
    fn take(items: Vec<ImportedItem>) -> Result<Self, String> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::fill(key.as_mut_slice()).map_err(|error| {
            format!("expected the system's random source to answer | received: {error}")
        })?;
        let digest = digest_of(&items, &key)?;
        drop(items);
        // The hash keeps the end of what it read in a buffer on the stack.
        scrub_call_stack();
        Ok(Self { key, digest })
    }

    /// Whether `items` are the ones seen: every value the same, in the same order.
    ///
    /// # Errors
    /// An item that does not serialize.
    fn are(&self, items: &[ImportedItem]) -> Result<bool, String> {
        Ok(digest_of(items, &self.key)? == self.digest)
    }
}

/// The HMAC-SHA256 of `items` under `key`, over the export that holds them: it has every
/// part of an [`ImportedItem`]. Not inlined, so that [`scrub_call_stack`] reaches its frame.
#[inline(never)]
fn digest_of(items: &[ImportedItem], key: &[u8; 32]) -> Result<[u8; 32], String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|error| format!("(digest of the items): {error}"))?;
    mac.update(&bitwarden_json::write(items)?);
    Ok(mac.finalize().into_bytes().into())
}

/// What a transfer leaves out, and the names of the items or columns each loss touches.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct LeftOut(BTreeMap<TransferLoss, Vec<String>>);

impl LeftOut {
    fn add(&mut self, what: TransferLoss, name: String) {
        self.0.entry(what).or_default().push(name);
    }

    /// How many names each loss touches, for the dialog.
    fn counted(&self) -> Vec<TransferLeft> {
        self.0
            .iter()
            .map(|(what, names)| TransferLeft { what: *what, count: count(names.len()) })
            .collect()
    }

    /// The same for the report, with the names that `shown` picks.
    fn omissions(&self, shown: impl Fn(&[String]) -> Vec<String>) -> Vec<VaultTransferOmission> {
        self.0
            .iter()
            .map(|(what, names)| VaultTransferOmission {
                what: *what,
                count: count(names.len()),
                names: shown(names),
            })
            .collect()
    }
}

/// What `items` in `folders` folders are, counted by kind.
fn counts_of(items: &[ImportedItem], folders: usize) -> TransferCounts {
    let of = |kind: ItemType| {
        count(items.iter().filter(|item| item.content.item_type() == kind).count())
    };
    TransferCounts {
        logins: of(ItemType::Login),
        notes: of(ItemType::SecureNote),
        cards: of(ItemType::Card),
        identities: of(ItemType::Identity),
        ssh_keys: of(ItemType::SshKey),
        new_folders: count(folders),
        duplicates: 0,
    }
}

/// One item read from a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedItem {
    pub(crate) item: ImportedItem,
    /// What of it the file holds and an item here does not.
    pub(crate) losses: Vec<TransferLoss>,
}

/// What a file holds, whichever vault it goes to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ParsedFile {
    pub(crate) items: Vec<ParsedItem>,
    /// Items that are not imported at all, by name.
    pub(crate) skipped: Vec<(String, TransferLoss)>,
    /// CSV columns no field takes, by header.
    pub(crate) columns: Vec<String>,
}
