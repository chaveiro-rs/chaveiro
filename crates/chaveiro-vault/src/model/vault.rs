// SPDX-License-Identifier: GPL-3.0-or-later

//! An unlocked vault: the keys, the item summaries, and one secret at a time on demand.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;

use rand_core::CryptoRng;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::VaultError;
use super::card::CardItem;
use super::identity::IdentityItem;
use super::login::{CustomField, CustomValue, LoginItem, LoginUri, UriMatch};
use super::note::NoteItem;
use super::ssh::{check_fingerprint, check_public_key_line};
use super::summary::{
    CardSummary, Collection, FieldKind, FieldSummary, Folder, IdentitySummary, ItemFormat,
    ItemSummary, ItemType, Readability, SecretField, SshKeySummary, TotpCode,
};
use super::wire::{BlobCipher, CipherWire, FieldText, FieldWire, SyncResponse, TypeFields};
use crate::api::camel_case_keys;
use crate::crypto::CryptoError;
use crate::crypto::cipher::{ItemKey, decrypt_field, item_key, open_sealed_blob, owner_key};
use crate::crypto::keys::SymmetricKey;
use crate::crypto::totp::Totp;
use crate::crypto::unlock::{SealedAccountKeys, UnlockedAccount, decrypt_organization_key};
use chaveiro_core::synced_policy::{
    is_certificate_setting, no_looser_than_default, policy_from_fields, policy_setting,
};

/// An item's fields, wherever they are stored.
struct View<'a, S> {
    name: Option<&'a S>,
    notes: Option<&'a S>,
    data: Option<&'a TypeFields<S>>,
    fields: &'a [FieldWire<S>],
}

/// The readable content of an item: field-level EncStrings, or an opened sealed blob.
enum Content<'a> {
    FieldLevel(View<'a, String>),
    SealedBlob(Box<BlobCipher>),
}

impl BlobCipher {
    fn view(&self) -> View<'_, super::wire::SecretText> {
        View {
            name: self.name.as_ref(),
            notes: self.notes.as_ref(),
            data: self.type_data.as_ref(),
            fields: &self.fields,
        }
    }
}

struct Item {
    summary: ItemSummary,
    /// `None` when the item's JSON did not parse; such an item can only be listed.
    wire: Option<CipherWire>,
    /// The item as the server sent it, keys in camelCase. An update carries over what this
    /// client does not model (passkeys, password history) from here, since the server
    /// replaces them with whatever the request holds.
    raw: Value,
}

/// A file attached to an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentSummary {
    /// The attachment's id on the server.
    pub id: String,
    /// The file's name; the id when it did not decrypt.
    pub name: String,
    /// The size the server states, of the sealed file: a little more than the file.
    pub size: Option<u64>,
}

/// An item as stored, for a write to start from.
pub(crate) struct StoredItem<'a> {
    pub(crate) summary: &'a ItemSummary,
    pub(crate) wire: Option<&'a CipherWire>,
    pub(crate) raw: &'a Value,
}

/// An unlocked vault.
///
/// Holds the user key, the private key and the organization keys sealed in memory (see
/// [`SealedAccountKeys`]), the item summaries, and each item still encrypted. Secrets are
/// decrypted one at a time by [`Vault::reveal`], with the one key they need opened for
/// that call, and returned in a zeroizing string; nothing else of an item's secrets or
/// keys stays in memory. Dropping the vault ends the keys' sealing session.
pub struct Vault {
    keys: SealedAccountKeys,
    items: Vec<Item>,
    /// Where each id is in `items`; of two items with one id, the first. A listing looks
    /// each item up several times over.
    positions: HashMap<String, usize>,
    folders: Vec<Folder>,
    /// Each folder's name as the server holds it, still encrypted, and its id.
    folder_names_as_sent: Vec<(String, String)>,
    collections: Vec<Collection>,
    /// By organization id, as the server sends them: not encrypted.
    organization_names: HashMap<String, String>,
    warnings: Vec<String>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("version", &self.keys.version())
            .field("organizations", &self.keys.organization_count())
            .field("items", &self.items.len())
            .field("folders", &self.folders.len())
            .field("collections", &self.collections.len())
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

/// The keys of an account in the clear, while a sync response is read. Sealed into a
/// [`SealedAccountKeys`] once the vault is built.
struct ReadingKeys {
    account: UnlockedAccount,
    organization_keys: HashMap<String, SymmetricKey>,
}

impl ReadingKeys {
    fn item_key(&self, wire: &CipherWire) -> Result<ItemKey<'_>, CryptoError> {
        let owner = owner_key(self.account.user_key(), wire.organization_id.as_deref(), |id| {
            self.organization_keys.get(id)
        })?;
        item_key(owner, wire.key.as_deref())
    }
}

impl Vault {
    /// Reads a sync response (the JSON as the server sent it) with an unlocked account.
    /// `rng` blinds the RSA operations that open organization keys.
    ///
    /// Items that cannot be read are listed as unsupported with a reason; an organization
    /// key that does not open is a vault warning. Neither fails the call.
    ///
    /// # Errors
    /// [`VaultError::Malformed`] when the body is not a sync response at all;
    /// [`VaultError::Sealing`] when the keys do not seal.
    pub fn from_sync_json(
        sync_json: &[u8],
        account: UnlockedAccount,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, VaultError> {
        Self::from_sync(parse_sync(sync_json)?, account, rng)
    }

    pub(crate) fn from_sync(
        sync: SyncResponse,
        account: UnlockedAccount,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, VaultError> {
        let mut warnings = Vec::new();
        let mut organization_keys = HashMap::new();
        for organization in &sync.profile.organizations {
            let Some(wrapped) = &organization.key else { continue };
            let opened = account
                .private_key()
                .and_then(|private_key| decrypt_organization_key(private_key, wrapped, rng));
            match opened {
                Ok(key) => {
                    organization_keys.insert(organization.id.clone(), key);
                }
                Err(error) => warnings
                    .push(format!("organization {}: key unavailable: {error}", organization.id)),
            }
        }

        let user_key = account.user_key();
        let folders = sync
            .folders
            .iter()
            .map(|folder| Folder {
                id: folder.id.clone(),
                name: decrypt_name(folder.name.as_deref(), user_key, &mut warnings, &folder.id),
            })
            .collect();
        let folder_names_as_sent = sync
            .folders
            .iter()
            .filter_map(|folder| Some((folder.name.clone()?, folder.id.clone())))
            .collect();
        let collections = sync
            .collections
            .iter()
            .map(|collection| {
                let key =
                    collection.organization_id.as_deref().and_then(|id| organization_keys.get(id));
                let name = match (&collection.default_user_collection_email, key) {
                    (Some(email), _) => email.clone(),
                    (None, Some(key)) => {
                        decrypt_name(collection.name.as_deref(), key, &mut warnings, &collection.id)
                    }
                    (None, None) => {
                        warnings.push(format!(
                            "collection {}: name unavailable without its organization key",
                            collection.id
                        ));
                        String::new()
                    }
                };
                Collection {
                    id: collection.id.clone(),
                    organization_id: collection.organization_id.clone(),
                    name,
                    // Unsent counts as not given.
                    writable: collection.read_only == Some(false),
                }
            })
            .collect();

        let reading = ReadingKeys { account, organization_keys };
        let items: Vec<Item> =
            sync.ciphers.into_iter().map(|value| read_item(&reading, value)).collect();
        let mut positions = HashMap::with_capacity(items.len());
        for (position, item) in items.iter().enumerate() {
            positions.entry(item.summary.id.clone()).or_insert(position);
        }
        let keys = SealedAccountKeys::seal(reading.account, reading.organization_keys)
            .map_err(VaultError::Sealing)?;
        let organization_names = sync
            .profile
            .organizations
            .iter()
            .filter_map(|organization| Some((organization.id.clone(), organization.name.clone()?)))
            .collect();
        Ok(Self {
            keys,
            items,
            positions,
            folders,
            folder_names_as_sent,
            collections,
            organization_names,
            warnings,
        })
    }

    /// The item with `id`, as held.
    fn find(&self, id: &str) -> Option<&Item> {
        self.positions.get(id).and_then(|&position| self.items.get(position))
    }

    /// The account's keys, sealed, to open one for a write, a sync or a derived key.
    pub(crate) fn keys(&self) -> &SealedAccountKeys {
        &self.keys
    }

    /// Every item, in sync order.
    pub fn items(&self) -> impl Iterator<Item = &ItemSummary> {
        self.items.iter().map(|item| &item.summary)
    }

    /// The item with `id`.
    #[must_use]
    pub fn item(&self, id: &str) -> Option<&ItemSummary> {
        self.find(id).map(|item| &item.summary)
    }

    /// The folders.
    #[must_use]
    pub fn folders(&self) -> &[Folder] {
        &self.folders
    }

    /// The collections.
    #[must_use]
    pub fn collections(&self) -> &[Collection] {
        &self.collections
    }

    /// The name of organization `id`, which is one of the account's.
    #[must_use]
    pub fn organization_name(&self, id: &str) -> Option<&str> {
        self.organization_names.get(id).map(String::as_str)
    }

    /// Problems that affect more than one item, such as an organization key that did not
    /// open.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Decrypts one secret of item `id`.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`], [`VaultError::FieldAbsent`] when the item has no such
    /// field, [`VaultError::Unreadable`] when its keys or the field do not decrypt.
    pub fn reveal(&self, id: &str, field: SecretField) -> Result<Zeroizing<String>, VaultError> {
        let item = self.find(id).ok_or_else(|| VaultError::ItemNotFound { id: id.to_owned() })?;
        let wire = item.wire.as_ref().ok_or_else(|| VaultError::Unreadable {
            id: id.to_owned(),
            reason: unsupported_reason(&item.summary),
        })?;
        let unreadable = |error: CryptoError| VaultError::Unreadable {
            id: id.to_owned(),
            reason: error.to_string(),
        };
        // Opened for this call, and wiped when it returns.
        let owner = self.owner_key_of(wire).map_err(unreadable)?;
        let key = item_key(&owner, wire.key.as_deref()).map_err(unreadable)?;
        let item_type = item.summary.item_type;
        let text = match open_content(wire, &key).map_err(unreadable)? {
            Content::FieldLevel(view) => select(&view, field).map(|value| value.text(&key)),
            Content::SealedBlob(blob) => select(&blob.view(), field).map(|value| value.text(&key)),
        };
        match text {
            None => Err(VaultError::FieldAbsent { id: id.to_owned(), field, item_type }),
            Some(Ok(text)) => Ok(text),
            Some(Err(error)) => Err(unreadable(error)),
        }
    }

    /// The dates of the earlier secrets the item keeps (`passwordHistory`), oldest first,
    /// so that number 1 of [`Vault::previous_password`] is the oldest. `None` for an entry
    /// without a date. Nothing is decrypted.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`].
    pub fn password_history_dates(&self, id: &str) -> Result<Vec<Option<String>>, VaultError> {
        let item = self.find(id).ok_or_else(|| VaultError::ItemNotFound { id: id.to_owned() })?;
        Ok(history_oldest_first(&item.raw)
            .map(|entry| entry.get("lastUsedDate").and_then(Value::as_str).map(str::to_owned))
            .collect())
    }

    /// Entry `number` of the item's password history, counted from 1 for the oldest. It is
    /// an earlier password, or the earlier value of a hidden custom field, which clients
    /// write as `name: value`.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`]; [`VaultError::Unreadable`] when there is no such
    /// entry, or its value or the item's keys do not decrypt.
    pub fn previous_password(
        &self,
        id: &str,
        number: u32,
    ) -> Result<Zeroizing<String>, VaultError> {
        let item = self.find(id).ok_or_else(|| VaultError::ItemNotFound { id: id.to_owned() })?;
        let unreadable = |reason: String| VaultError::Unreadable { id: id.to_owned(), reason };
        let wire =
            item.wire.as_ref().ok_or_else(|| unreadable(unsupported_reason(&item.summary)))?;
        let sealed = number
            .checked_sub(1)
            .and_then(|index| history_oldest_first(&item.raw).nth(index as usize))
            .and_then(|entry| entry.get("password"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                unreadable(format!(
                    "(password history): expected an entry numbered 1 to {} | received: {number}",
                    history_oldest_first(&item.raw).count()
                ))
            })?;
        let owner = self.owner_key_of(wire).map_err(|error| unreadable(error.to_string()))?;
        let key =
            item_key(&owner, wire.key.as_deref()).map_err(|error| unreadable(error.to_string()))?;
        decrypt_field(&key, sealed).map_err(|error| unreadable(error.to_string()))
    }

    /// The current TOTP code of login `id`, for the Unix time `unix_seconds`.
    ///
    /// # Errors
    /// As [`Vault::reveal`] for [`SecretField::Totp`], and [`VaultError::Unreadable`] when
    /// the stored secret is not a TOTP secret.
    pub fn totp(&self, id: &str, unix_seconds: u64) -> Result<TotpCode, VaultError> {
        let secret = self.reveal(id, SecretField::Totp)?;
        let totp = Totp::parse(&secret).map_err(|error| VaultError::Unreadable {
            id: id.to_owned(),
            reason: error.to_string(),
        })?;
        Ok(TotpCode {
            code: totp.generate(unix_seconds),
            seconds_remaining: totp.seconds_remaining(unix_seconds),
        })
    }

    /// The content of login item `id` as [`crate::account::VaultWrite::UpdateLogin`] takes
    /// it, for an edit to start from: every field this client models, the secrets in
    /// zeroizing strings. Linked custom fields are left out, as an update keeps them by
    /// itself.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`]; [`VaultError::Unreadable`] when the item is not a
    /// login, does not decrypt in full, or holds what an update could not write back: a
    /// custom field or URI match type this client does not know.
    pub fn login_item(&self, id: &str) -> Result<LoginItem, VaultError> {
        self.editable_content(id)
    }

    /// The content of secure note `id` as [`crate::account::VaultWrite::UpdateNote`] takes
    /// it, read back as [`Vault::login_item`] reads a login.
    ///
    /// # Errors
    /// As [`Vault::login_item`], for a secure note.
    pub fn note_item(&self, id: &str) -> Result<NoteItem, VaultError> {
        self.editable_content(id)
    }

    /// The content of card `id` as [`crate::account::VaultWrite::UpdateCard`] takes it,
    /// read back as [`Vault::login_item`] reads a login, the number and code in zeroizing
    /// strings.
    ///
    /// # Errors
    /// As [`Vault::login_item`], for a card.
    pub fn card_item(&self, id: &str) -> Result<CardItem, VaultError> {
        self.editable_content(id)
    }

    /// The content of identity `id` as [`crate::account::VaultWrite::UpdateIdentity`]
    /// takes it, read back as [`Vault::login_item`] reads a login, the social security,
    /// passport and licence numbers in zeroizing strings.
    ///
    /// # Errors
    /// As [`Vault::login_item`], for an identity.
    pub fn identity_item(&self, id: &str) -> Result<IdentityItem, VaultError> {
        self.editable_content(id)
    }

    /// The name, notes, custom fields, favorite flag and folder of SSH key item `id`, as a
    /// [`NoteItem`]: what a move to another vault carries beside the key, which
    /// [`Vault::reveal`] gives with [`SecretField::SshPrivateKey`].
    ///
    /// # Errors
    /// As [`Vault::login_item`], for an SSH key item.
    pub fn ssh_key_parts(&self, id: &str) -> Result<NoteItem, VaultError> {
        self.editable_content::<SshKeyParts>(id).map(|parts| parts.0)
    }

    /// What item `id` holds that [`Vault::login_item`] and the other readers leave out:
    /// attachments, passkeys, the password history and the master password re-prompt. A
    /// move to another vault carries none of them, so it has to know they are there.
    ///
    /// # Errors
    /// [`VaultError::ItemNotFound`].
    pub fn item_extras(&self, id: &str) -> Result<ItemExtras, VaultError> {
        let item = self.find(id).ok_or_else(|| VaultError::ItemNotFound { id: id.to_owned() })?;
        Ok(ItemExtras::of_raw(&item.raw))
    }

    /// Whether item `id` asks for the master password again before its secrets are
    /// shown: the account's `reprompt`. `false` for an item that is not here.
    #[must_use]
    pub fn asks_reprompt(&self, id: &str) -> bool {
        self.find(id).is_some_and(|item| reprompt_of(&item.raw))
    }

    /// The id of the item whose encrypted name is exactly `sent`, the way a create finds
    /// the item it sent when the answer was lost.
    #[must_use]
    pub(crate) fn item_named_as_sent(&self, sent: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|item| item.raw.get("name").and_then(Value::as_str) == Some(sent))
            .map(|item| item.summary.id.as_str())
    }

    /// The id of the folder whose encrypted name is `sent`, as
    /// [`Vault::item_named_as_sent`] finds an item.
    pub(crate) fn folder_named_as_sent(&self, sent: &str) -> Option<&str> {
        self.folder_names_as_sent.iter().find(|(name, _)| name == sent).map(|(_, id)| id.as_str())
    }

    /// Whether the organization that owns item `id` hides its passwords from this member:
    /// the server's `viewPassword: false`, which it computes over every collection the
    /// item is in. The key still opens them, so whoever releases a value has to ask.
    #[must_use]
    pub fn hides_password(&self, id: &str) -> bool {
        self.find(id).is_some_and(|item| item.raw.get("viewPassword") == Some(&Value::Bool(false)))
    }

    /// The files attached to item `id`, in the server's order: empty for an item with none,
    /// or none here. A name that does not decrypt is given as the attachment's id.
    #[must_use]
    pub fn attachments(&self, id: &str) -> Vec<AttachmentSummary> {
        let Some(item) = self.find(id) else { return Vec::new() };
        let entries = attachment_entries(&item.raw);
        if entries.is_empty() {
            return Vec::new();
        }
        let key = item.wire.as_ref().and_then(|wire| {
            let owner = self.owner_key_of(wire).ok()?;
            Some(item_key(&owner, wire.key.as_deref()).ok()?.duplicate())
        });
        entries
            .iter()
            .filter_map(|entry| {
                let id = entry.get("id").and_then(Value::as_str)?.to_owned();
                let name = key
                    .as_ref()
                    .zip(entry.get("fileName").and_then(Value::as_str))
                    .and_then(|(key, sealed)| decrypt_field(key, sealed).ok())
                    .map_or_else(|| id.clone(), |name| name.to_string());
                Some(AttachmentSummary { id, name, size: stated_size(entry) })
            })
            .collect()
    }

    /// The key that opens the file of attachment `attachment_id` of item `id`, and the size
    /// the server states for the sealed file.
    pub(crate) fn attachment_key(
        &self,
        id: &str,
        attachment_id: &str,
    ) -> Result<(SymmetricKey, Option<u64>), VaultError> {
        let item = self.find(id).ok_or_else(|| VaultError::ItemNotFound { id: id.to_owned() })?;
        let unreadable = |reason: String| VaultError::Unreadable { id: id.to_owned(), reason };
        let wire =
            item.wire.as_ref().ok_or_else(|| unreadable(unsupported_reason(&item.summary)))?;
        let entry = attachment_entries(&item.raw)
            .iter()
            .find(|entry| entry.get("id").and_then(Value::as_str) == Some(attachment_id))
            .ok_or_else(|| {
                unreadable(format!(
                    "(attachment): expected one with id {attachment_id} | received: none"
                ))
            })?;
        let failed = |error: CryptoError| unreadable(error.to_string());
        let owner = self.owner_key_of(wire).map_err(failed)?;
        let cipher = item_key(&owner, wire.key.as_deref()).map_err(failed)?;
        // A very old attachment has no key of its own and is under the item's.
        let key = item_key(&cipher, entry.get("key").and_then(Value::as_str)).map_err(failed)?;
        Ok((key.duplicate(), stated_size(entry)))
    }

    /// The content of item `id`, of the type `T` is, as an update takes it.
    fn editable_content<T: EditableContent>(&self, id: &str) -> Result<T, VaultError> {
        let item = self.find(id).ok_or_else(|| VaultError::ItemNotFound { id: id.to_owned() })?;
        let unreadable = |reason: String| VaultError::Unreadable { id: id.to_owned(), reason };
        let wire =
            item.wire.as_ref().ok_or_else(|| unreadable(unsupported_reason(&item.summary)))?;
        if item.summary.item_type != T::ITEM_TYPE {
            return Err(unreadable(format!(
                "(item type): expected {} ({}) | received: type {}",
                T::WORDS,
                T::ITEM_TYPE.wire_number(),
                item.summary.item_type.wire_number()
            )));
        }
        let owner = self.owner_key_of(wire).map_err(|error| unreadable(error.to_string()))?;
        let key =
            item_key(&owner, wire.key.as_deref()).map_err(|error| unreadable(error.to_string()))?;
        let content = open_content(wire, &key).map_err(|error| unreadable(error.to_string()))?;
        let mut read = match content {
            Content::FieldLevel(view) => T::from_view(&view, &key),
            Content::SealedBlob(blob) => T::from_view(&blob.view(), &key),
        }
        .map_err(unreadable)?;
        read.place(wire.favorite, wire.folder_id.clone());
        Ok(read)
    }

    /// Item `id` as stored, for a write.
    pub(crate) fn stored_item(&self, id: &str) -> Option<StoredItem<'_>> {
        self.find(id).map(|item| StoredItem {
            summary: &item.summary,
            wire: item.wire.as_ref(),
            raw: &item.raw,
        })
    }

    /// The owner key of `wire`, opened for one use: the key its item key is wrapped under,
    /// or its fields are encrypted under when it has none.
    pub(crate) fn owner_key_of(&self, wire: &CipherWire) -> Result<SymmetricKey, CryptoError> {
        self.keys.owner_key(wire.organization_id.as_deref())
    }
}

/// Reads one item of a sync response, as [`parse_sync`] left it, with the keys in the clear.
fn read_item(keys: &ReadingKeys, raw: Value) -> Item {
    let wire = match CipherWire::deserialize(&raw) {
        Ok(wire) => wire,
        Err(error) => {
            let id = raw.get("id").and_then(Value::as_str).unwrap_or_default();
            let mut summary = skeleton(id, None);
            summary.readability = Readability::Unsupported {
                reason: format!(
                    "(item JSON): expected the item shape | received: {}",
                    crate::api::sanitize_message(&error.to_string())
                ),
            };
            return Item { summary, wire: None, raw };
        }
    };
    let mut summary = skeleton(&wire.id, Some(&wire));
    match keys.item_key(&wire).and_then(|key| {
        let content = open_content(&wire, &key)?;
        match &content {
            Content::FieldLevel(view) => fill(&mut summary, view, &key),
            Content::SealedBlob(blob) => fill(&mut summary, &blob.view(), &key),
        }
        Ok(())
    }) {
        Ok(()) => {}
        Err(error) => {
            summary.readability = Readability::Unsupported { reason: error.to_string() };
        }
    }
    if let ItemType::Unknown(number) = summary.item_type {
        summary.readability = Readability::Unsupported {
            reason: format!("(item type): expected 1 to 8 | received: {number}"),
        };
    }
    Item { summary, wire: Some(wire), raw }
}

/// Parses a sync response body.
pub(crate) fn parse_sync(sync_json: &[u8]) -> Result<SyncResponse, VaultError> {
    let mut value: Value =
        serde_json::from_slice(sync_json).map_err(|_| VaultError::Malformed {
            what: "sync response",
            expected: "JSON",
            received: format!("{} bytes that are not JSON", sync_json.len()),
        })?;
    camel_case_keys(&mut value);
    serde_json::from_value(value).map_err(|error| VaultError::Malformed {
        what: "sync response",
        expected: "an object with a profile, and lists of folders, collections and ciphers",
        received: crate::api::sanitize_message(&error.to_string()),
    })
}

fn unsupported_reason(summary: &ItemSummary) -> String {
    match &summary.readability {
        Readability::Unsupported { reason } => reason.clone(),
        _ => "the item did not parse".to_owned(),
    }
}

fn decrypt_name(
    name: Option<&str>,
    key: &SymmetricKey,
    warnings: &mut Vec<String>,
    id: &str,
) -> String {
    match name.map(|name| name.to_owned().text(key)) {
        Some(Ok(text)) => String::from(text.as_str()),
        Some(Err(error)) => {
            warnings.push(format!("{id}: name unavailable: {error}"));
            String::new()
        }
        None => String::new(),
    }
}

/// The summary fields that need no decryption.
fn skeleton(id: &str, wire: Option<&CipherWire>) -> ItemSummary {
    ItemSummary {
        id: id.to_owned(),
        organization_id: wire.and_then(|wire| wire.organization_id.clone()),
        folder_id: wire.and_then(|wire| wire.folder_id.clone()),
        collection_ids: wire.map(|wire| wire.collection_ids.clone()).unwrap_or_default(),
        item_type: ItemType::from_wire(wire.and_then(|wire| wire.item_type).unwrap_or(0)),
        name: String::new(),
        subtitle: None,
        uris: Vec::new(),
        uri_matches: Vec::new(),
        favorite: wire.is_some_and(|wire| wire.favorite),
        revision_date: wire.and_then(|wire| wire.revision_date.clone()),
        deleted: wire.is_some_and(|wire| wire.deleted_date.is_some()),
        archived: wire.is_some_and(|wire| wire.archived_date.is_some()),
        has_password: false,
        has_totp: false,
        stored_secrets: Vec::new(),
        card: None,
        identity: None,
        ssh_key: None,
        fields: Vec::new(),
        format: if wire.is_some_and(|wire| wire.sealed_blob().is_some()) {
            ItemFormat::SealedBlob
        } else {
            ItemFormat::FieldLevel
        },
        readability: Readability::Full,
        warnings: Vec::new(),
    }
}

/// Opens an item's content: the sealed blob when `data` holds one, else the field-level
/// object of its type.
fn open_content<'a>(wire: &'a CipherWire, key: &ItemKey<'_>) -> Result<Content<'a>, CryptoError> {
    if let Some(data) = wire.sealed_blob() {
        let content = open_sealed_blob(key, data)?;
        let blob: BlobCipher =
            serde_json::from_str(content.json()).map_err(|error| CryptoError::Malformed {
                what: "sealed blob content",
                expected: "a CipherBlobV1 object",
                received: format!("JSON that does not fit ({:?})", error.classify()),
            })?;
        return Ok(Content::SealedBlob(Box::new(blob)));
    }
    let data = match ItemType::from_wire(wire.item_type.unwrap_or(0)) {
        ItemType::Login => wire.login.as_ref(),
        ItemType::Card => wire.card.as_ref(),
        ItemType::Identity => wire.identity.as_ref(),
        ItemType::SshKey => wire.ssh_key.as_ref(),
        ItemType::BankAccount => wire.bank_account.as_ref(),
        ItemType::DriversLicense => wire.drivers_license.as_ref(),
        ItemType::Passport => wire.passport.as_ref(),
        ItemType::SecureNote | ItemType::Unknown(_) => None,
    };
    Ok(Content::FieldLevel(View {
        name: wire.name.as_ref(),
        notes: wire.notes.as_ref(),
        data,
        fields: &wire.fields,
    }))
}

/// The stored value behind `field`, if the item has one.
fn select<'a, S>(view: &View<'a, S>, field: SecretField) -> Option<&'a S> {
    let data = view.data;
    let pick = |get: fn(&'a TypeFields<S>) -> Option<&'a S>| data.and_then(get);
    match field {
        SecretField::Password => pick(|data| data.password.as_ref()),
        SecretField::Totp => pick(|data| data.totp.as_ref()),
        SecretField::Notes => view.notes,
        SecretField::CardNumber => pick(|data| data.number.as_ref()),
        SecretField::CardCode => pick(|data| data.code.as_ref()),
        SecretField::SshPrivateKey => pick(|data| data.private_key.as_ref()),
        SecretField::CustomField(index) => {
            view.fields.get(index).and_then(|custom| custom.value.as_ref())
        }
        SecretField::Ssn => pick(|data| data.ssn.as_ref()),
        SecretField::PassportNumber => pick(|data| data.passport_number.as_ref()),
        SecretField::LicenseNumber => pick(|data| data.license_number.as_ref()),
        SecretField::AccountNumber => pick(|data| data.account_number.as_ref()),
        SecretField::Pin => pick(|data| data.pin.as_ref()),
    }
}

/// The content of one item type as an update takes it, read back from a stored item.
trait EditableContent: Sized {
    /// The type of item it is read from.
    const ITEM_TYPE: ItemType;
    /// The type in words, for the refusal of an item of another type.
    const WORDS: &'static str;

    /// The content of `view`, decrypted under `key`, without the favorite flag and the
    /// folder, which are not encrypted. Fails, naming the field, on anything that does not
    /// decrypt or that an update could not write back as it is.
    fn from_view<S: FieldText>(view: &View<'_, S>, key: &SymmetricKey) -> Result<Self, String>;

    /// Sets the parts stored outside the encrypted content.
    fn place(&mut self, favorite: bool, folder_id: Option<String>);
}

/// [`EditableContent::place`] for an item type that keeps both parts in fields of its own.
macro_rules! place_in_fields {
    () => {
        fn place(&mut self, favorite: bool, folder_id: Option<String>) {
            self.favorite = favorite;
            self.folder_id = folder_id;
        }
    };
}

/// The text `value` decrypts to under `key`; the error names the field by `label`.
fn read_back<S: FieldText>(
    key: &SymmetricKey,
    label: &str,
    value: Option<&S>,
) -> Result<Option<Zeroizing<String>>, String> {
    value.map(|value| value.text(key)).transpose().map_err(|error| format!("{label}: {error}"))
}

impl EditableContent for LoginItem {
    const ITEM_TYPE: ItemType = ItemType::Login;
    const WORDS: &'static str = "a login";

    fn from_view<S: FieldText>(view: &View<'_, S>, key: &SymmetricKey) -> Result<Self, String> {
        login_from_view(view, key)
    }

    place_in_fields!();
}

impl EditableContent for NoteItem {
    const ITEM_TYPE: ItemType = ItemType::SecureNote;
    const WORDS: &'static str = "a secure note";

    fn from_view<S: FieldText>(view: &View<'_, S>, key: &SymmetricKey) -> Result<Self, String> {
        let common = common_from_view(view, key)?;
        Ok(Self {
            name: common.name,
            notes: common.notes,
            fields: common.fields,
            favorite: false,
            folder_id: None,
        })
    }

    place_in_fields!();
}

/// The parts of an SSH key item a note also has: [`Vault::ssh_key_parts`].
struct SshKeyParts(NoteItem);

impl EditableContent for SshKeyParts {
    const ITEM_TYPE: ItemType = ItemType::SshKey;
    const WORDS: &'static str = "an SSH key";

    fn from_view<S: FieldText>(view: &View<'_, S>, key: &SymmetricKey) -> Result<Self, String> {
        NoteItem::from_view(view, key).map(Self)
    }

    fn place(&mut self, favorite: bool, folder_id: Option<String>) {
        self.0.place(favorite, folder_id);
    }
}

/// The account's master password re-prompt flag of a cipher as the server sent it.
fn reprompt_of(raw: &Value) -> bool {
    raw.get("reprompt").and_then(Value::as_u64).is_some_and(|value| value != 0)
}

/// What an item holds outside the content this client reads and writes: [`Vault::item_extras`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemExtras {
    /// How many files are attached.
    pub attachments: usize,
    /// How many passkeys a login holds.
    pub passkeys: usize,
    /// How many earlier passwords the history keeps.
    pub password_history: usize,
    /// Whether the item asks for the master password again before it shows a secret.
    pub reprompt: bool,
    /// Whether a login fills itself in when its page loads.
    pub autofill_on_page_load: bool,
    /// When the server last saw the item change, as it dates it (`revisionDate`).
    pub revision_date: Option<String>,
    /// Whether a login dates its password's last change (`passwordRevisionDate`). A create
    /// sets no such date, so a new item made from what the client reads goes without it.
    pub password_revision_date: bool,
    /// Keys of the item that hold a value this client neither models nor counts above, as
    /// paths such as `archivedDate` or `login.someNewField`. A new item made from what the
    /// client reads would go without them.
    pub unmodelled: Vec<String>,
}

/// The keys of an item, at its top level, that this client reads, counts or knows as the
/// server's own bookkeeping. The type objects are listed in [`TYPE_KEYS`].
const ITEM_KEYS: [&str; 24] = [
    "id",
    "organizationId",
    "folderId",
    "type",
    "name",
    "notes",
    "favorite",
    "fields",
    "attachments",
    "passwordHistory",
    "reprompt",
    "key",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "collectionIds",
    "edit",
    "viewPassword",
    "organizationUseTotp",
    "permissions",
    "object",
    "data",
    "encryptedFor",
    "userId",
];

/// Each type object, with the keys this client reads or counts in it.
const TYPE_KEYS: [(&str, &[&str]); 5] = [
    (
        "login",
        &[
            "username",
            "password",
            "totp",
            "uris",
            "uri",
            "passwordRevisionDate",
            "fido2Credentials",
            "autofillOnPageLoad",
        ],
    ),
    ("card", &["cardholderName", "brand", "number", "expMonth", "expYear", "code"]),
    (
        "identity",
        &[
            "title",
            "firstName",
            "middleName",
            "lastName",
            "address1",
            "address2",
            "address3",
            "city",
            "state",
            "postalCode",
            "country",
            "company",
            "email",
            "phone",
            "ssn",
            "username",
            "passportNumber",
            "licenseNumber",
        ],
    ),
    ("secureNote", &["type"]),
    ("sshKey", &["privateKey", "publicKey", "keyFingerprint"]),
];

/// The keys of one URI of a login, and of one custom field.
const URI_KEYS: [&str; 3] = ["uri", "match", "uriChecksum"];
const FIELD_KEYS: [&str; 4] = ["name", "value", "type", "linkedId"];

/// Whether `value` holds nothing: null, `false`, an empty string, list or object.
fn holds_nothing(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(text) => text.is_empty(),
        Value::Array(list) => list.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

/// The keys of object `value`, at `path`, that are not in `known` and hold something.
fn unmodelled_keys(value: Option<&Value>, path: &str, known: &[&str], out: &mut Vec<String>) {
    let Some(Value::Object(map)) = value else { return };
    for (key, held) in map {
        if !known.contains(&key.as_str()) && !holds_nothing(held) {
            out.push(if path.is_empty() { key.clone() } else { format!("{path}.{key}") });
        }
    }
}

/// Every key of item `raw` this client does not model: [`ItemExtras::unmodelled`].
fn unmodelled_of(raw: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut top: Vec<&str> = ITEM_KEYS.to_vec();
    top.extend(TYPE_KEYS.iter().map(|(name, _)| *name));
    unmodelled_keys(Some(raw), "", &top, &mut out);
    for (name, known) in TYPE_KEYS {
        unmodelled_keys(raw.get(name), name, known, &mut out);
    }
    let each = |list: Option<&Value>| list.and_then(Value::as_array).cloned().unwrap_or_default();
    for (index, uri) in
        each(raw.get("login").and_then(|login| login.get("uris"))).iter().enumerate()
    {
        unmodelled_keys(Some(uri), &format!("login.uris[{index}]"), &URI_KEYS, &mut out);
    }
    for (index, field) in each(raw.get("fields")).iter().enumerate() {
        unmodelled_keys(Some(field), &format!("fields[{index}]"), &FIELD_KEYS, &mut out);
    }
    out
}

/// The entries of an item's password history as it is stored, oldest first: servers and
/// clients keep the newest one first.
fn history_oldest_first(raw: &Value) -> impl Iterator<Item = &Value> {
    raw.get("passwordHistory").and_then(Value::as_array).into_iter().flatten().rev()
}

/// The attachments of an item as the server sent them.
fn attachment_entries(raw: &Value) -> &[Value] {
    raw.get("attachments").and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

/// The size the server states for an attachment's sealed file, a number it sends as text.
fn stated_size(entry: &Value) -> Option<u64> {
    let size = entry.get("size")?;
    size.as_u64().or_else(|| size.as_str()?.parse().ok())
}

impl ItemExtras {
    /// Read from the item as the server sent it, keys in camelCase. Counted only: nothing
    /// is decrypted.
    #[must_use]
    pub fn of_raw(raw: &Value) -> Self {
        let count = |value: Option<&Value>| value.and_then(Value::as_array).map_or(0, Vec::len);
        Self {
            attachments: count(raw.get("attachments")),
            passkeys: count(raw.get("login").and_then(|login| login.get("fido2Credentials"))),
            password_history: count(raw.get("passwordHistory")),
            reprompt: reprompt_of(raw),
            autofill_on_page_load: raw
                .get("login")
                .and_then(|login| login.get("autofillOnPageLoad"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            revision_date: raw.get("revisionDate").and_then(Value::as_str).map(str::to_owned),
            password_revision_date: raw
                .get("login")
                .and_then(|login| login.get("passwordRevisionDate"))
                .is_some_and(|date| !holds_nothing(date)),
            unmodelled: unmodelled_of(raw),
        }
    }
}

impl EditableContent for CardItem {
    const ITEM_TYPE: ItemType = ItemType::Card;
    const WORDS: &'static str = "a card";

    fn from_view<S: FieldText>(view: &View<'_, S>, key: &SymmetricKey) -> Result<Self, String> {
        let common = common_from_view(view, key)?;
        let empty = TypeFields::default();
        let data = view.data.unwrap_or(&empty);
        let plain = |label: &str, value: Option<&S>| read_back_plain(key, label, value);
        Ok(Self {
            name: common.name,
            notes: common.notes,
            cardholder_name: plain("cardholder name", data.cardholder_name.as_ref())?,
            brand: plain("card brand", data.brand.as_ref())?,
            number: read_back(key, "card number", data.number.as_ref())?,
            exp_month: plain("expiry month", data.exp_month.as_ref())?,
            exp_year: plain("expiry year", data.exp_year.as_ref())?,
            code: read_back(key, "card code", data.code.as_ref())?,
            fields: common.fields,
            favorite: false,
            folder_id: None,
        })
    }

    place_in_fields!();
}

impl EditableContent for IdentityItem {
    const ITEM_TYPE: ItemType = ItemType::Identity;
    const WORDS: &'static str = "an identity";

    fn from_view<S: FieldText>(view: &View<'_, S>, key: &SymmetricKey) -> Result<Self, String> {
        let common = common_from_view(view, key)?;
        let empty = TypeFields::default();
        let data = view.data.unwrap_or(&empty);
        let plain = |label: &str, value: Option<&S>| read_back_plain(key, label, value);
        let secret = |label: &str, value: Option<&S>| read_back(key, label, value);
        Ok(Self {
            name: common.name,
            notes: common.notes,
            title: plain("title", data.title.as_ref())?,
            first_name: plain("first name", data.first_name.as_ref())?,
            middle_name: plain("middle name", data.middle_name.as_ref())?,
            last_name: plain("last name", data.last_name.as_ref())?,
            address1: plain("address 1", data.address1.as_ref())?,
            address2: plain("address 2", data.address2.as_ref())?,
            address3: plain("address 3", data.address3.as_ref())?,
            city: plain("city", data.city.as_ref())?,
            state: plain("state", data.state.as_ref())?,
            postal_code: plain("postal code", data.postal_code.as_ref())?,
            country: plain("country", data.country.as_ref())?,
            company: plain("company", data.company.as_ref())?,
            email: plain("email", data.email.as_ref())?,
            phone: plain("phone", data.phone.as_ref())?,
            ssn: secret("social security number", data.ssn.as_ref())?,
            username: plain("username", data.username.as_ref())?,
            passport_number: secret("passport number", data.passport_number.as_ref())?,
            license_number: secret("licence number", data.license_number.as_ref())?,
            fields: common.fields,
            favorite: false,
            folder_id: None,
        })
    }

    place_in_fields!();
}

/// As [`read_back`], for a text that is no secret.
fn read_back_plain<S: FieldText>(
    key: &SymmetricKey,
    label: &str,
    value: Option<&S>,
) -> Result<Option<String>, String> {
    Ok(read_back(key, label, value)?.map(|text| String::from(text.as_str())))
}

/// The parts every item type has, read back.
struct CommonContent {
    name: String,
    notes: Option<Zeroizing<String>>,
    fields: Vec<CustomField>,
}

/// The login content of `view`, as [`EditableContent::from_view`] reads it.
fn login_from_view<S: FieldText>(
    view: &View<'_, S>,
    key: &SymmetricKey,
) -> Result<LoginItem, String> {
    let text = |label: &str, value: Option<&S>| read_back(key, label, value);
    let plain = |text: Zeroizing<String>| String::from(text.as_str());
    let empty = TypeFields::default();
    let data = view.data.unwrap_or(&empty);

    let mut uris = Vec::with_capacity(data.uris.len());
    // Nulls stay `None` and every entry stays in its place: an update writes back what it
    // read, so whatever it does not change is stored as before.
    for (index, uri) in data.uris.iter().enumerate() {
        let text = text(&format!("uri {index}"), uri.uri.as_ref())?;
        let match_type = match uri.match_type {
            None => None,
            Some(number) => Some(UriMatch::from_wire(number).ok_or_else(|| {
                format!("(uri {index} match): expected 0 to 5 | received: {number}")
            })?),
        };
        uris.push(LoginUri { uri: text.map(plain), match_type });
    }
    let common = common_from_view(view, key)?;
    Ok(LoginItem {
        name: common.name,
        notes: common.notes,
        username: text("username", data.username.as_ref())?.map(plain),
        password: text("password", data.password.as_ref())?,
        totp: text("totp", data.totp.as_ref())?,
        uris,
        fields: common.fields,
        favorite: false,
        folder_id: None,
    })
}

/// The name, notes and custom fields of `view`, read back; nulls stay `None` and linked
/// fields keep their place.
fn common_from_view<S: FieldText>(
    view: &View<'_, S>,
    key: &SymmetricKey,
) -> Result<CommonContent, String> {
    let text = |label: &str, value: Option<&S>| read_back(key, label, value);
    let plain = |text: Zeroizing<String>| String::from(text.as_str());
    let mut fields = Vec::with_capacity(view.fields.len());
    for (index, field) in view.fields.iter().enumerate() {
        let kind = FieldKind::from_wire(field.kind.unwrap_or(0));
        let name = text(&format!("field {index} name"), field.name.as_ref())?.map(plain);
        let value = match kind {
            // A linked field shows another field of the item and carries no value.
            FieldKind::Linked => CustomValue::Linked(match field.linked_id {
                None => None,
                Some(id) => Some(u32::try_from(id).map_err(|_| {
                    format!("(field {index} linked id): expected 0 or more | received: {id}")
                })?),
            }),
            FieldKind::Text => CustomValue::Text(
                text(&format!("field {index} value"), field.value.as_ref())?.map(plain),
            ),
            FieldKind::Hidden => {
                CustomValue::Hidden(text(&format!("field {index} value"), field.value.as_ref())?)
            }
            FieldKind::Boolean => {
                let value = text(&format!("field {index} value"), field.value.as_ref())?;
                CustomValue::Boolean(match value.as_deref().map(String::as_str) {
                    None => None,
                    Some("true") => Some(true),
                    Some("false") => Some(false),
                    // Another text would be written back as "false" or "true".
                    Some(other) => {
                        return Err(format!(
                            "(field {index} value): expected true or false for a checkbox | \
                             received: {other:?}"
                        ));
                    }
                })
            }
            FieldKind::Unknown(_) => {
                return Err(format!(
                    "(field {index} type): expected 0 to 3 | received: {}",
                    field.kind.unwrap_or(0)
                ));
            }
        };
        fields.push(CustomField { name, value });
    }
    Ok(CommonContent {
        name: text("name", view.name)?.map(plain).unwrap_or_default(),
        notes: text("notes", view.notes)?,
        fields,
    })
}

/// Decrypts the non-secret text of an item into `summary`. Fields that do not decrypt are
/// recorded and make the item partially readable.
fn fill<S: FieldText>(summary: &mut ItemSummary, view: &View<'_, S>, key: &SymmetricKey) {
    // Shared by `read` and the card number below, which both record failures.
    let problems = RefCell::new(Vec::new());
    let read =
        |label: &str, value: Option<&S>| read_text(&mut problems.borrow_mut(), key, label, value);
    let present = |value: Option<&S>| value.is_some_and(|value| !value.is_blank());

    summary.name = read("name", view.name).unwrap_or_default();
    let empty = TypeFields::default();
    let data = view.data.unwrap_or(&empty);
    let join = |first: Option<String>, last: Option<String>| {
        let joined: Vec<String> =
            [first, last].into_iter().flatten().filter(|part| !part.is_empty()).collect();
        (!joined.is_empty()).then(|| joined.join(" "))
    };
    match summary.item_type {
        ItemType::Login => {
            summary.subtitle = read("username", data.username.as_ref());
            (summary.uris, summary.uri_matches) = data
                .uris
                .iter()
                .enumerate()
                .filter_map(|(index, uri)| {
                    let text = read(&format!("uri {index}"), uri.uri.as_ref())?;
                    // A setting this client does not know is read as the one that matches
                    // nothing.
                    let setting = uri
                        .match_type
                        .map(|number| UriMatch::from_wire(number).unwrap_or(UriMatch::Never));
                    Some((text, setting))
                })
                .unzip();
            summary.has_password = present(data.password.as_ref());
            summary.has_totp = present(data.totp.as_ref());
        }
        ItemType::Card => {
            let brand = read("card brand", data.brand.as_ref());
            // The number is decrypted only to keep its last four digits.
            let last_four = data.number.as_ref().and_then(|number| match number.text(key) {
                Ok(number) => last_four_digits(&number),
                Err(error) => {
                    problems.borrow_mut().push(format!("card number: {error}"));
                    None
                }
            });
            summary.subtitle = match (&brand, &last_four) {
                (Some(brand), Some(last)) => Some(format!("{brand}, *{last}")),
                (None, Some(last)) => Some(format!("*{last}")),
                (Some(brand), None) => Some(brand.clone()),
                (None, None) => None,
            };
            summary.card = Some(CardSummary {
                brand,
                last_four,
                cardholder_name: read("cardholder name", data.cardholder_name.as_ref()),
                exp_month: read("expiry month", data.exp_month.as_ref()),
                exp_year: read("expiry year", data.exp_year.as_ref()),
            });
        }
        ItemType::Identity => {
            // The three numbers stay out: they are secrets, read only through `reveal`.
            let identity = IdentitySummary {
                title: read("title", data.title.as_ref()),
                first_name: read("first name", data.first_name.as_ref()),
                middle_name: read("middle name", data.middle_name.as_ref()),
                last_name: read("last name", data.last_name.as_ref()),
                username: read("identity username", data.username.as_ref()),
                company: read("company", data.company.as_ref()),
                email: read("email", data.email.as_ref()),
                phone: read("phone", data.phone.as_ref()),
                address1: read("address 1", data.address1.as_ref()),
                address2: read("address 2", data.address2.as_ref()),
                address3: read("address 3", data.address3.as_ref()),
                city: read("city", data.city.as_ref()),
                state: read("state", data.state.as_ref()),
                postal_code: read("postal code", data.postal_code.as_ref()),
                country: read("country", data.country.as_ref()),
            };
            summary.subtitle = join(identity.first_name.clone(), identity.last_name.clone());
            summary.identity = Some(identity);
        }
        ItemType::DriversLicense => {
            summary.subtitle = join(
                read("first name", data.first_name.as_ref()),
                read("last name", data.last_name.as_ref()),
            );
        }
        ItemType::Passport => {
            summary.subtitle = join(
                read("given name", data.given_name.as_ref()),
                read("surname", data.surname.as_ref()),
            );
        }
        ItemType::BankAccount => summary.subtitle = read("bank name", data.bank_name.as_ref()),
        ItemType::SshKey => {
            let public_key = read("SSH public key", data.public_key.as_ref()).and_then(|line| {
                check_public_key_line(&line)
                    .map(str::to_owned)
                    .map_err(|error| summary.warnings.push(error))
                    .ok()
            });
            let fingerprint = read("SSH fingerprint", data.fingerprint.as_ref()).and_then(|text| {
                check_fingerprint(&text)
                    .map(str::to_owned)
                    .map_err(|error| summary.warnings.push(error))
                    .ok()
            });
            if public_key.is_none() && data.public_key.is_none() {
                summary.warnings.push(
                    "(SSH public key): expected a public key line | received: none".to_owned(),
                );
            }
            summary.subtitle = fingerprint.clone();
            summary.ssh_key = Some(SshKeySummary {
                public_key,
                fingerprint,
                policy: chaveiro_core::policy::KeyPolicy::vault_default(),
                policy_fields: Vec::new(),
                certificate: None,
                organization_owned: false,
            });
        }
        ItemType::SecureNote | ItemType::Unknown(_) => {}
    }
    summary.stored_secrets = SecretField::ALL
        .into_iter()
        .chain((0..view.fields.len()).map(SecretField::CustomField))
        .filter(|field| present(select(view, *field)))
        .collect();

    let mut policy_fields = Vec::new();
    let mut certificates = Vec::new();
    // A field whose name or policy value does not decrypt may be a `chaveiro.*` field the
    // server damaged to drop a setting; the policy then takes its strict values.
    let mut damaged_policy = false;
    let failures = || problems.borrow().len();
    for (index, field) in view.fields.iter().enumerate() {
        let before = failures();
        let name = read(&format!("field {index} name"), field.name.as_ref()).unwrap_or_default();
        let kind = FieldKind::from_wire(field.kind.unwrap_or(0));
        if summary.item_type == ItemType::SshKey
            && policy_setting(&name).is_some()
            && kind != FieldKind::Linked
        {
            // Policy values are configuration text, not secrets, and neither is a
            // certificate: it is the public half's signed copy.
            let value = read(&format!("field {index} ({name}) value"), field.value.as_ref());
            if policy_setting(&name).is_some_and(is_certificate_setting) {
                certificates.extend(value.filter(|line| !line.trim().is_empty()));
            } else {
                policy_fields.push((name.clone(), value.unwrap_or_default()));
            }
        }
        damaged_policy |= failures() > before;
        summary.fields.push(FieldSummary { name, kind });
    }
    if let Some(ssh) = &mut summary.ssh_key {
        let (mut policy, warnings) = policy_from_fields(&policy_fields, damaged_policy);
        summary.warnings.extend(warnings);
        if let Some(organization) = &summary.organization_id {
            // Whoever holds the organization key writes these fields, and a hostile server
            // can add the user to an organization whose key it knows.
            let limited = no_looser_than_default(&policy);
            if limited != policy {
                summary.warnings.push(format!(
                    "(policy): expected chaveiro.* fields no looser than the default on an item of \
                     organization {organization} | received: looser ones; the stricter of default \
                     and fields applies"
                ));
            }
            policy = limited;
            ssh.organization_owned = true;
        }
        ssh.policy = policy;
        ssh.policy_fields = policy_fields;
        if certificates.len() > 1 {
            summary.warnings.push(format!(
                "(chaveiro.certificate): expected one field of this name | received: {}; the \
                 first one is used",
                certificates.len()
            ));
        }
        ssh.certificate = certificates.into_iter().next();
        if failures() > 0 && !damaged_policy {
            summary.warnings.push(
                "(policy): expected an item that decrypts completely | received: a partial item; \
                 its policy comes from the fields that decrypted"
                    .to_owned(),
            );
        }
    }

    let problems = problems.into_inner();
    if !problems.is_empty() {
        summary.readability = Readability::Partial { reasons: problems };
    }
}

/// The last four digits of a card number, ignoring spaces and dashes; `None` with fewer.
/// Reads the number backwards and stops after four digits, so no copy of the rest of the
/// number is made; the zeroizing string it comes in is the only one.
fn last_four_digits(number: &str) -> Option<String> {
    // ASCII digits are single bytes in UTF-8 and never part of a longer character.
    let reversed: String =
        number.bytes().rev().filter(u8::is_ascii_digit).take(4).map(char::from).collect();
    (reversed.len() == 4).then(|| reversed.chars().rev().collect())
}

/// Decrypts `value` to plain text for a summary, or records why it did not decrypt.
fn read_text<S: FieldText>(
    problems: &mut Vec<String>,
    key: &SymmetricKey,
    label: &str,
    value: Option<&S>,
) -> Option<String> {
    match value.map(|value| value.text(key)) {
        Some(Ok(text)) => Some(String::from(text.as_str())),
        Some(Err(error)) => {
            problems.push(format!("{label}: {error}"));
            None
        }
        None => None,
    }
}

#[cfg(test)]
mod tests;
