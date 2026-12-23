// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes to the vault: create, update, move to the trash and restore from it for personal
//! login items, secure notes, cards and identities; the same, less the update, for
//! personal SSH key items.
//!
//! A write splits like a sync. [`Account::start_write`] encrypts the request under the
//! unlocked keys and takes a sync ticket; [`WriteTicket::send`] sends the write and then
//! downloads the vault, without the account; [`Account::finish_write`] applies that
//! download as [`Account::finish_sync`] does, refusing it when the account changed since
//! the ticket was taken. The cache is the server's sync answer as received, so a fresh
//! sync, not a patch of the server's write answer, is what keeps it exact.
//!
//! Wire format, after the official clients (`bitwarden/clients`,
//! `libs/common/src/vault/services/cipher.service.ts` and `abstractions/api.service.ts`)
//! and Vaultwarden's `src/api/core/ciphers.rs` (1.37.5):
//!
//! - create is `POST /api/ciphers`, update `PUT /api/ciphers/{id}`, and delete the soft
//!   delete the clients' Delete button sends, `PUT /api/ciphers/{id}/delete`, which moves
//!   the item to the trash; `DELETE /api/ciphers/{id}` and `POST /api/ciphers/{id}/delete`
//!   would erase it for good, and this client sends neither: it has no permanent delete;
//! - restore is `PUT /api/ciphers/{id}/restore` with no body, as Vaultwarden routes it
//!   (`restore_cipher_put`, which clears `deleted_at`), as the official server does
//!   (`CiphersController.cs`, `[HttpPut("{id}/restore")]`) and as the SDK sends it
//!   (`bitwarden-api-api` `ciphers_api.rs`, `put_restore`). Neither server has a POST
//!   route for it;
//! - every create and update carries `encryptedFor`, the user id; Vaultwarden answers 422
//!   without it;
//! - an update carries `lastKnownRevisionDate`, the item's revision date from the last
//!   sync. Both servers refuse the write when the stored item is more than one second
//!   newer. Vaultwarden says "The client copy of this cipher is out of date. Resync the
//!   client and try again."; the official server (`CipherService.cs`) "The item cannot be
//!   saved because it is out of date. To edit this item, first sync your vault, or log
//!   out and back in." Both become [`AccountError::WriteConflict`];
//! - an item deleted elsewhere answers 404 on the official server, which becomes
//!   [`AccountError::WriteItemMissing`];
//! - the server replaces `passwordHistory` and the object of the item's type (`login`,
//!   `secureNote`) with what the request holds: Vaultwarden stores that object as sent
//!   (`set_cipher_content`), the official server copies the fields it knows
//!   (`CipherRequestModel.cs`). So an update starts that object from the item as last
//!   synced and overwrites only the fields this client models: passkeys,
//!   `httpAuthenticationEnabled` and fields added later survive;
//! - an update records the password history as the clients do (`cipher.service.ts`
//!   `updatePasswordHistory`, SDK `login.rs` `detect_password_change`): a changed or
//!   removed non-empty password, and each changed or removed non-empty hidden field as
//!   `name: value`, go to the front of the history, which keeps the 5 newest; a changed
//!   password also sets `passwordRevisionDate`.
//!
//! Item keys: a new item gets a fresh AES-256-CBC-HMAC item key wrapped by the user key,
//! and its fields are encrypted under it, as the SDK's `generate_cipher_key` does
//! (`bitwarden/sdk-internal`, `crates/bitwarden-vault/src/cipher/cipher.rs`). An update
//! keeps the item's key, or its absence. That differs from the SDK, which gives an old
//! keyless item a key on edit: doing so also means re-wrapping the item's attachment keys
//! under the new key, which this client does not handle.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, UNIX_EPOCH};

use chaveiro_core::timestamp::rfc3339_utc;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{
    Account, AccountError, FetchedSync, HttpTransport, RENEW_MARGIN_SECONDS, Report, Session,
    State, SyncFetchOutcome, SyncTicket, TokenStore, fetch_sync, renew_session,
};
use crate::account::Clock;
use crate::api::{ApiClient, ApiError, ApiKey, Method};
use crate::crypto::CryptoError;
use crate::crypto::cipher::{decrypt_field, encrypt_field, item_key};
use crate::crypto::keys::SymmetricKey;
use crate::model::card::encrypt_card;
use crate::model::identity::encrypt_identity;
use crate::model::login::encrypt_login;
use crate::model::note::encrypt_note;
use crate::model::ssh::{check_ssh_key_item, encrypt_ssh_key};
use crate::model::wire::CipherWire;
use crate::model::{
    CardItem, CustomField, CustomValue, IdentityItem, ItemType, LoginItem, NoteItem, SshKeyItem,
    StoredItem, Vault, VaultError,
};

/// The lowest security state version whose accounts write items as sealed blobs.
const SEALED_BLOB_SECURITY_VERSION: u64 = 2;

/// A change to the vault.
#[derive(Debug, Clone, Copy)]
pub enum VaultWrite<'a> {
    /// Create a personal login item.
    CreateLogin(&'a LoginItem),
    /// Replace the content of login item `id` with `item`, linked custom fields included:
    /// start from [`Vault::login_item`] to keep them. Passkeys and login settings this
    /// client does not model are kept; a changed password or hidden field goes to the
    /// password history, as the official clients record it. An item in the trash is
    /// refused.
    UpdateLogin {
        /// The item.
        id: &'a str,
        /// Its new content.
        item: &'a LoginItem,
    },
    /// As [`VaultWrite::UpdateLogin`], and `earlier_password` goes to the front of the
    /// password history as well, as if the item had held it: the password a merge of another
    /// login into this one did not keep. An empty one is not recorded.
    UpdateLoginWithEarlierPassword {
        /// The item.
        id: &'a str,
        /// Its new content.
        item: &'a LoginItem,
        /// The password to put in the history.
        earlier_password: &'a str,
    },
    /// Create a personal secure note.
    CreateNote(&'a NoteItem),
    /// Replace the content of secure note `id` with `item`, as [`VaultWrite::UpdateLogin`]
    /// does for a login: start from [`Vault::note_item`]. What `secureNote` holds besides
    /// its type is kept, and a changed hidden field goes to the password history.
    UpdateNote {
        /// The item.
        id: &'a str,
        /// Its new content.
        item: &'a NoteItem,
    },
    /// Create a personal card.
    CreateCard(&'a CardItem),
    /// Replace the content of card `id` with `item`, as [`VaultWrite::UpdateLogin`] does
    /// for a login: start from [`Vault::card_item`]. Keys of `card` this client does not
    /// model are kept.
    UpdateCard {
        /// The item.
        id: &'a str,
        /// Its new content.
        item: &'a CardItem,
    },
    /// Create a personal identity.
    CreateIdentity(&'a IdentityItem),
    /// Replace the content of identity `id` with `item`, as [`VaultWrite::UpdateLogin`]
    /// does for a login: start from [`Vault::identity_item`]. Keys of `identity` this
    /// client does not model are kept.
    UpdateIdentity {
        /// The item.
        id: &'a str,
        /// Its new content.
        item: &'a IdentityItem,
    },
    /// Create a personal SSH key item, its private key encrypted under a new item key.
    CreateSshKey(&'a SshKeyItem),
    /// Replace the name, notes, custom fields and folder of SSH key item `id` with those of
    /// `item`, keeping its key: the parts a [`NoteItem`] holds are the parts an edit of an
    /// SSH key changes. An account refuses it: the official clients' SSH key item is not
    /// rewritten here. A KeePass database takes it.
    UpdateSshKey {
        /// The item.
        id: &'a str,
        /// Its new name, notes, custom fields and folder.
        item: &'a NoteItem,
    },
    /// Create an item of organization `organization_id` in the collections
    /// `collection_ids`, under a new item key the organization key wraps: `POST
    /// /api/ciphers/create`, as the official clients do. Everybody with access to those
    /// collections gets it. A collection the server did not say this member may write to is
    /// refused.
    CreateShared {
        /// What the item holds; its folder and favorite mark are this member's own.
        content: ItemContent<'a>,
        /// The organization.
        organization_id: &'a str,
        /// Its collections the item goes in, at least one.
        collection_ids: &'a [String],
    },
    /// Create many personal items at once, with the folders they go in: `POST
    /// /api/ciphers/import`, the route the official clients' importer uses. The official
    /// server takes the whole request or none of it. Vaultwarden checks the request first
    /// and then stores item by item.
    Import {
        /// The items, each a create.
        items: &'a [ImportCipher<'a>],
    },
    /// Move item `id` to the trash, as the official clients' Delete does; the web vault
    /// can restore it. Only the item types this client writes go: see [`check_trashable`].
    Trash {
        /// The item.
        id: &'a str,
    },
    /// Bring item `id` back from the trash: `PUT /api/ciphers/{id}/restore`, the route
    /// both servers and the SDK's `put_restore` use. Only an item of a type this client
    /// writes, and only one in the trash: see [`check_restorable`].
    Restore {
        /// The item.
        id: &'a str,
    },
    /// Delete the items `ids`, already in the trash, for good: `DELETE /api/ciphers`, which
    /// both servers take with up to [`MAX_DELETED_AT_ONCE`] ids. Only items
    /// [`check_restorable`] takes: a personal item of a type this client writes.
    Delete {
        /// The items.
        ids: &'a [String],
    },
}

/// The content of an item to write, of any type this client edits.
#[derive(Debug, Clone, Copy)]
pub enum ItemContent<'a> {
    /// A login.
    Login(&'a LoginItem),
    /// A secure note.
    Note(&'a NoteItem),
    /// A card.
    Card(&'a CardItem),
    /// An identity.
    Identity(&'a IdentityItem),
}

/// The most items one [`VaultWrite::Delete`] names, the official server's limit.
pub const MAX_DELETED_AT_ONCE: usize = 500;

/// One item of a [`VaultWrite::Import`].
#[derive(Debug, Clone, Copy)]
pub struct ImportCipher<'a> {
    /// The create of the item, with no folder: `folder` names it.
    pub write: VaultWrite<'a>,
    /// The folder it goes in, by name: one the vault has, or one the import makes.
    pub folder: Option<&'a str>,
    /// Whether the item asks for the master password again before it shows a secret.
    pub reprompt: bool,
    /// Its earlier passwords, oldest first. The newest [`PASSWORD_HISTORY_LIMIT`] are
    /// sent, as many as the clients keep.
    pub history: &'a [PastPassword<'a>],
}

/// An entry of a password history to create.
#[derive(Clone, Copy)]
pub struct PastPassword<'a> {
    /// The password.
    pub password: &'a str,
    /// When it was replaced, as `2026-12-07T17:09:14.123Z`; `None` sends the time of the
    /// write.
    pub used: Option<&'a str>,
}

impl fmt::Debug for PastPassword<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PastPassword").field("used", &self.used).finish_non_exhaustive()
    }
}

/// The largest request body an import may take. Vaultwarden takes 20 MiB of JSON by
/// default.
pub const MAX_IMPORT_BODY: usize = 20 * 1024 * 1024;

/// A change to the folders of the account. A folder is only a name: `Work/Mail` is one
/// folder whose name holds a slash, which clients show as a tree.
///
/// The routes are those the official clients and Vaultwarden (`src/api/core/folders.rs`)
/// share: `POST /api/folders`, `PUT /api/folders/{id}` and `DELETE /api/folders/{id}`, the
/// body being the name encrypted under the user key. Deleting a folder deletes no item: the
/// server takes its items out of the folder.
#[derive(Debug, Clone, Copy)]
pub enum FolderChange<'a> {
    /// Make a folder called `name`.
    Create {
        /// Its name.
        name: &'a str,
    },
    /// Give folder `id` another name.
    Rename {
        /// The folder.
        id: &'a str,
        /// Its new name.
        name: &'a str,
    },
    /// Delete folder `id`; its items stay, in no folder.
    Delete {
        /// The folder.
        id: &'a str,
    },
}

/// What a write did.
#[derive(Debug)]
pub struct WriteOutcome {
    /// The id of the item written: the new item's for a create.
    pub item_id: String,
    /// The sync that followed the write, which refreshes the vault and the cache. The write
    /// itself stands even when this failed; sync again to see it.
    pub synced: Result<Report, AccountError>,
}

/// The encrypted request of a write.
struct PreparedWrite {
    method: Method,
    path: String,
    /// The JSON body: EncStrings, ids and flags, no plaintext.
    body: Zeroizing<Vec<u8>>,
    /// The item, unless the server names it (a create).
    item_id: Option<String>,
}

/// Where new folders are sent.
const FOLDERS_PATH: &str = "/api/folders";

/// What a create makes, by its name as it goes out: an EncString with a random IV, which
/// the server stores as sent, so nothing else ever holds it.
enum Created {
    Item(String),
    Folder(String),
}

impl PreparedWrite {
    /// What this create makes; `None` for any other write.
    fn created(&self) -> Option<Created> {
        if self.item_id.is_some() || self.method != Method::Post {
            return None;
        }
        let body: Value = serde_json::from_slice(&self.body).ok()?;
        // A shared item's create wraps the item beside its collections.
        let item = body.get("cipher").unwrap_or(&body);
        let name = item.get("name")?.as_str()?.to_owned();
        Some(if self.path == FOLDERS_PATH { Created::Folder(name) } else { Created::Item(name) })
    }
}

/// A write ready to send, from [`Account::start_write`]. [`WriteTicket::send`] runs it
/// without the account.
///
/// It holds the session's tokens and the API key, if any, wiped when it is dropped, and
/// the request, which holds no plaintext.
pub struct WriteTicket<T> {
    sync: SyncTicket<T>,
    request: PreparedWrite,
}

impl<T> fmt::Debug for WriteTicket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteTicket")
            .field("method", &self.request.method)
            .field("path", &self.request.path)
            .field("sync", &self.sync)
            .finish_non_exhaustive()
    }
}

/// The result of [`WriteTicket::send`], to hand to [`Account::finish_write`].
pub struct FetchedWrite {
    /// The item id, or why the write failed.
    written: Result<String, AccountError>,
    /// The request went out and no answer says whether the server took it.
    unknown: bool,
    /// For a create: how to find what was made in the sync.
    created: Option<Created>,
    /// The sync after the write; when the write failed, its error and any renewed session.
    sync: FetchedSync,
}

impl fmt::Debug for FetchedWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedWrite")
            .field("written", &self.written)
            .field("sync", &self.sync)
            .finish()
    }
}

impl<T: HttpTransport> WriteTicket<T> {
    /// Sends the write, renewing the access token first when it is about to expire and
    /// once more after a 401, then downloads the vault. Touches neither the account nor
    /// the token store.
    #[must_use]
    pub fn send(self) -> FetchedWrite {
        let Self { sync: SyncTicket { client, mut session, api_key, now, origin }, request } = self;
        let mut renewed = false;
        let created = request.created();
        let mut unknown = false;
        let sent = send_write(&client, &mut session, api_key.as_ref(), now, &mut renewed, request);
        let (written, outcome) = match sent {
            Ok(item_id) => {
                let outcome =
                    fetch_sync(&client, &mut session, api_key.as_ref(), now, &mut renewed);
                (Ok(item_id), outcome)
            }
            // The write may have landed: the sync that says so is fetched all the same.
            Err(WriteFailure::Unknown(error)) => {
                unknown = true;
                let outcome =
                    fetch_sync(&client, &mut session, api_key.as_ref(), now, &mut renewed);
                (Err(error), outcome)
            }
            Err(failure) => {
                let error = match &failure {
                    WriteFailure::SessionEnded(reason) => {
                        AccountError::LoginRequired { reason: (*reason).to_owned() }
                    }
                    WriteFailure::Failed(error) | WriteFailure::Unknown(error) => error.clone(),
                };
                (Err(error), failure.into_outcome())
            }
        };
        FetchedWrite {
            written,
            unknown,
            created,
            sync: FetchedSync { origin, renewed: renewed.then_some(session), outcome },
        }
    }
}

/// Why a write did not go through.
pub(super) enum WriteFailure {
    /// The server refused the session or its renewal.
    SessionEnded(&'static str),
    Failed(AccountError),
    /// The write went out and nothing says whether the server took it.
    Unknown(AccountError),
}

impl WriteFailure {
    /// The same failure as a sync outcome, so [`Account::finish_sync`] handles the session.
    pub(super) fn into_outcome(self) -> SyncFetchOutcome {
        match self {
            Self::SessionEnded(reason) => SyncFetchOutcome::SessionEnded { reason },
            Self::Failed(error) | Self::Unknown(error) => SyncFetchOutcome::Failed(Box::new(error)),
        }
    }
}

impl From<SyncFetchOutcome> for WriteFailure {
    fn from(outcome: SyncFetchOutcome) -> Self {
        match outcome {
            SyncFetchOutcome::SessionEnded { reason } => Self::SessionEnded(reason),
            SyncFetchOutcome::Failed(error) => Self::Failed(*error),
            // Renewing a session never fetches a vault.
            SyncFetchOutcome::Fetched { .. } => Self::Failed(AccountError::Inconsistent {
                what: "session renewal",
                expected: "new tokens".into(),
                received: "a vault".into(),
            }),
        }
    }
}

/// The network part of a write. Sets `renewed` when `session` got a new access token.
fn send_write<T: HttpTransport>(
    client: &ApiClient<T>,
    session: &mut Session,
    api_key: Option<&ApiKey>,
    now: u64,
    renewed: &mut bool,
    request: PreparedWrite,
) -> Result<String, WriteFailure> {
    if session.expires_at <= now.saturating_add(RENEW_MARGIN_SECONDS) {
        renew_session(client, session, api_key, now)?;
        *renewed = true;
    }
    let send = |token: &str| {
        client.write_cipher(token, request.method, &request.path, request.body.clone())
    };
    // A 401 means the server did not take the write, so sending it again is safe.
    let answer = match send(session.access_token.as_str()) {
        Err(ApiError::Unauthorized) => {
            renew_session(client, session, api_key, now)?;
            *renewed = true;
            match send(session.access_token.as_str()) {
                Err(ApiError::Unauthorized) => {
                    return Err(WriteFailure::SessionEnded(
                        "the server refused a fresh access token",
                    ));
                }
                other => other,
            }
        }
        other => other,
    };
    match answer {
        // Updates and trash name their item, so any 2xx is done; only a create needs the
        // id from the answer.
        Ok(answered) => request.item_id.or(answered).ok_or_else(|| {
            WriteFailure::Unknown(AccountError::Inconsistent {
                what: "item write response",
                expected: "the id of the created item".into(),
                received: "none".into(),
            })
        }),
        Err(ApiError::Rejected { status: 400, message }) if is_conflict(&message) => {
            Err(WriteFailure::Failed(AccountError::WriteConflict {
                id: request.item_id.unwrap_or_default(),
            }))
        }
        Err(ApiError::Rejected { status: 404, .. }) if request.item_id.is_some() => {
            Err(WriteFailure::Failed(AccountError::WriteItemMissing {
                id: request.item_id.unwrap_or_default(),
            }))
        }
        Err(error) if leaves_outcome_unknown(&error) => Err(WriteFailure::Unknown(error.into())),
        Err(error) => Err(WriteFailure::Failed(error.into())),
    }
}

/// Whether `error`, met while a write was out, leaves open that the server took it: a lost
/// or late answer, one that cannot be read, or a server error, which a proxy also gives
/// for a request it passed on. A refusal (4xx) says nothing was written.
fn leaves_outcome_unknown(error: &ApiError) -> bool {
    match error {
        ApiError::Timeout | ApiError::Unreachable { .. } | ApiError::Incompatible { .. } => true,
        ApiError::Rejected { status, .. } => *status >= 500,
        _ => false,
    }
}

/// Whether a refusal is the revision check of an update. Vaultwarden says "The client
/// copy of this cipher is out of date", the official server "The item cannot be saved
/// because it is out of date".
fn is_conflict(message: &str) -> bool {
    message.to_ascii_lowercase().contains("out of date")
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: rand_core::CryptoRng,
{
    /// Writes to the vault and syncs: [`Account::start_write`], [`WriteTicket::send`] and
    /// [`Account::finish_write`] in a row, holding the account throughout.
    ///
    /// # Errors
    /// As those three.
    pub fn write(&mut self, write: VaultWrite<'_>) -> Result<WriteOutcome, AccountError> {
        let ticket = self.start_write(write)?;
        let fetched = ticket.send();
        self.finish_write(fetched)
    }

    /// Encrypts `write` under the unlocked keys and takes what sending it needs. Nothing is
    /// sent yet; run [`WriteTicket::send`] without the account, then
    /// [`Account::finish_write`].
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless unlocked; [`AccountError::WriteRefused`] for an
    /// account whose items are sealed blobs (security version 2 or more), an organization
    /// item the account may not change, an item of another type or format, an empty name or an unknown folder;
    /// [`VaultError::ItemNotFound`] for an unknown id; the errors of
    /// [`Account::start_sync`].
    pub fn start_write(&mut self, write: VaultWrite<'_>) -> Result<WriteTicket<T>, AccountError> {
        let State::Unlocked { index, vault, .. } = &self.state else {
            return Err(self.wrong_state("vault write", "unlocked"));
        };
        let now = self.clock.now_unix();
        let request = prepare(vault, &index.user_id, write, now, &mut self.rng)?;
        let sync = self.start_sync()?;
        Ok(WriteTicket { sync, request })
    }

    /// [`Account::start_write`] for a change to a folder; [`WriteOutcome::item_id`] is then
    /// the folder's id.
    ///
    /// # Errors
    /// [`AccountError::WriteRefused`] for an empty name or an unknown folder, and those of
    /// [`Account::start_write`].
    pub fn start_folder_write(
        &mut self,
        change: FolderChange<'_>,
    ) -> Result<WriteTicket<T>, AccountError> {
        let State::Unlocked { vault, .. } = &self.state else {
            return Err(self.wrong_state("folder write", "unlocked"));
        };
        let request = prepare_folder(vault, change, &mut self.rng)?;
        let sync = self.start_sync()?;
        Ok(WriteTicket { sync, request })
    }

    /// Takes the result of [`WriteTicket::send`]. When the write went through, applies the
    /// sync that followed as [`Account::finish_sync`] does, and reports its result in
    /// [`WriteOutcome::synced`]: a lock, logout or other change since
    /// [`Account::start_write`] leaves the vault and the cache as they are, with
    /// [`AccountError::StaleSync`] there.
    ///
    /// # Errors
    /// Why the write failed: [`AccountError::WriteConflict`] when the item changed on the
    /// server since the last sync, [`AccountError::WriteItemMissing`] when it was deleted
    /// there, [`AccountError::LoginRequired`] when the session ended, server errors. A
    /// renewed session is kept as a sync keeps it.
    ///
    /// A transport or server error after the request went out does not prove the write
    /// failed. The sync that follows it is applied, and a create whose item is in it is a
    /// success; a create that is not there, and any other write, fails with the error. When
    /// that sync fails too, or is stale, the error is
    /// [`AccountError::WriteOutcomeUnknown`]: sync before trying again, a create sent
    /// twice makes two items.
    pub fn finish_write(&mut self, fetched: FetchedWrite) -> Result<WriteOutcome, AccountError> {
        let FetchedWrite { written, unknown, created, sync } = fetched;
        match written {
            Ok(item_id) => Ok(WriteOutcome { item_id, synced: self.finish_sync(sync) }),
            Err(error) if unknown => match self.finish_sync(sync) {
                Ok(report) => {
                    let found = created.and_then(|created| {
                        let vault = self.vault()?;
                        match created {
                            Created::Item(name) => vault.item_named_as_sent(&name),
                            Created::Folder(name) => vault.folder_named_as_sent(&name),
                        }
                        .map(str::to_owned)
                    });
                    match found {
                        Some(item_id) => Ok(WriteOutcome { item_id, synced: Ok(report) }),
                        None => Err(error),
                    }
                }
                Err(_) => Err(AccountError::WriteOutcomeUnknown { cause: error.to_string() }),
            },
            // The sync outcome carries the same failure; finishing it keeps or ends the
            // session. When it is stale, the write's own error is still the one to report.
            Err(error) => match self.finish_sync(sync) {
                Err(AccountError::StaleSync { .. }) | Ok(_) => Err(error),
                Err(sync_error) => Err(sync_error),
            },
        }
    }
}

/// The request that deletes `ids` for good, each checked to be a personal item in the trash.
fn prepare_delete(vault: &Vault, ids: &[String]) -> Result<PreparedWrite, AccountError> {
    let Some(first) = ids.first().filter(|_| ids.len() <= MAX_DELETED_AT_ONCE) else {
        return Err(refused(
            format!("from 1 to {MAX_DELETED_AT_ONCE} items to delete"),
            ids.len().to_string(),
        ));
    };
    for id in ids {
        let (_, wire) = writable_item(vault, id, TRASHABLE, Trashed::Yes, SharedChange::Restore)?;
        // Whatever this member may restore: nobody of an organization gets the item back.
        if let Some(organization) = &wire.organization_id {
            return Err(refused(
                "a personal item",
                format!("an item of organization {organization}"),
            ));
        }
    }
    Ok(PreparedWrite {
        method: Method::Delete,
        path: "/api/ciphers".into(),
        body: to_body(&Map::from_iter([("ids".to_owned(), json!(ids))]))?,
        item_id: Some(first.clone()),
    })
}

/// A [`AccountError::WriteRefused`].
fn refused(expected: impl Into<String>, received: impl Into<String>) -> AccountError {
    AccountError::WriteRefused { expected: expected.into(), received: received.into() }
}

/// Refuses writes on an account whose official clients write items as sealed blobs: an
/// item written field by field there would be read, but the SDK expects blobs for new
/// items, and this client does not write that format yet.
fn check_format(vault: &Vault) -> Result<(), AccountError> {
    match vault.keys().security_state() {
        Some(state) if state.version() >= SEALED_BLOB_SECURITY_VERSION => Err(refused(
            "an account whose items are written field by field (security version below 2)",
            format!("security version {}", state.version()),
        )),
        _ => Ok(()),
    }
}

/// Refuses an item id that would not stay one path segment. Ids come from the server's
/// sync, so this guards against a hostile server more than a typo.
fn check_id(id: &str) -> Result<(), AccountError> {
    if !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') {
        Ok(())
    } else {
        Err(refused("an item id of letters, digits and dashes", format!("{id:?}")))
    }
}

/// Refuses content no client would save: an empty name, a folder the vault does not have.
fn check_content(vault: &Vault, name: &str, folder_id: Option<&str>) -> Result<(), AccountError> {
    if name.trim().is_empty() {
        return Err(refused("an item name", "an empty one"));
    }
    if let Some(folder) = folder_id
        && !vault.folders().iter().any(|known| known.id == folder)
    {
        return Err(refused("the id of one of the vault's folders", format!("{folder:?}")));
    }
    Ok(())
}

/// What a new item is, besides its encrypted parts.
struct NewItem<'a> {
    item_type: ItemType,
    folder_id: Option<&'a str>,
    favorite: bool,
}

/// The request of `write`, encrypted.
fn prepare(
    vault: &Vault,
    user_id: &str,
    write: VaultWrite<'_>,
    now: u64,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<PreparedWrite, AccountError> {
    check_format(vault)?;
    match write {
        VaultWrite::CreateLogin(_)
        | VaultWrite::CreateNote(_)
        | VaultWrite::CreateCard(_)
        | VaultWrite::CreateIdentity(_)
        | VaultWrite::CreateSshKey(_) => {
            let body = create_body(vault, user_id, write, rng)?;
            Ok(PreparedWrite {
                method: Method::Post,
                path: "/api/ciphers".into(),
                body: to_body(&body)?,
                item_id: None,
            })
        }
        VaultWrite::CreateShared { content, organization_id, collection_ids } => {
            prepare_shared_create(vault, user_id, content, organization_id, collection_ids, rng)
        }
        VaultWrite::Import { items } => prepare_import(vault, user_id, items, now, rng),
        VaultWrite::UpdateLogin { id, item } => {
            prepare_update(vault, user_id, id, ItemContent::Login(item), None, now, rng)
        }
        VaultWrite::UpdateLoginWithEarlierPassword { id, item, earlier_password } => {
            prepare_update(
                vault,
                user_id,
                id,
                ItemContent::Login(item),
                Some(earlier_password),
                now,
                rng,
            )
        }
        VaultWrite::UpdateNote { id, item } => {
            prepare_update(vault, user_id, id, ItemContent::Note(item), None, now, rng)
        }
        VaultWrite::UpdateCard { id, item } => {
            prepare_update(vault, user_id, id, ItemContent::Card(item), None, now, rng)
        }
        VaultWrite::UpdateIdentity { id, item } => {
            prepare_update(vault, user_id, id, ItemContent::Identity(item), None, now, rng)
        }
        // The same refusal `check_editable` gives an SSH key item, before any dialog.
        VaultWrite::UpdateSshKey { id, .. } => {
            editable_item(vault, id, None)?;
            Err(refused(expected_types(EDITABLE), "an SSH key item"))
        }
        VaultWrite::Trash { id } => {
            writable_item(vault, id, TRASHABLE, Trashed::No, SharedChange::Trash)?;
            // PUT, never POST: on Vaultwarden `POST /api/ciphers/{id}/delete` erases the
            // item for good.
            Ok(PreparedWrite {
                method: Method::Put,
                path: format!("/api/ciphers/{id}/delete"),
                body: Zeroizing::new(Vec::new()),
                item_id: Some(id.to_owned()),
            })
        }
        VaultWrite::Delete { ids } => prepare_delete(vault, ids),
        VaultWrite::Restore { id } => {
            writable_item(vault, id, TRASHABLE, Trashed::Yes, SharedChange::Restore)?;
            // Both servers take PUT with no body, and answer with the item.
            Ok(PreparedWrite {
                method: Method::Put,
                path: format!("/api/ciphers/{id}/restore"),
                body: Zeroizing::new(Vec::new()),
                item_id: Some(id.to_owned()),
            })
        }
    }
}

/// The request of `change`, the name encrypted.
fn prepare_folder(
    vault: &Vault,
    change: FolderChange<'_>,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<PreparedWrite, AccountError> {
    check_format(vault)?;
    let known = |id: &str| {
        check_id(id)?;
        if vault.folders().iter().any(|folder| folder.id == id) {
            Ok(format!("/api/folders/{id}"))
        } else {
            Err(refused("the id of one of the vault's folders", format!("{id:?}")))
        }
    };
    let mut named = |name: &str| {
        if name.trim().is_empty() {
            return Err(refused("a folder name", "an empty one"));
        }
        let mut body = Map::new();
        body.insert("name".into(), json!(encrypt_field(&vault.keys().user_key()?, name, rng)?));
        to_body(&body)
    };
    Ok(match change {
        FolderChange::Create { name } => PreparedWrite {
            method: Method::Post,
            path: FOLDERS_PATH.into(),
            body: named(name)?,
            item_id: None,
        },
        FolderChange::Rename { id, name } => PreparedWrite {
            method: Method::Put,
            path: known(id)?,
            body: named(name)?,
            item_id: Some(id.to_owned()),
        },
        FolderChange::Delete { id } => PreparedWrite {
            method: Method::Delete,
            path: known(id)?,
            body: Zeroizing::new(Vec::new()),
            item_id: Some(id.to_owned()),
        },
    })
}

/// Whether a write wants its item in the trash.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Trashed {
    /// Outside it: every write but a restore.
    No,
    /// In it: a restore.
    Yes,
}

/// Refuses a create an import could not send, without encrypting anything: what an import
/// leaves out before the user is asked.
///
/// # Errors
/// [`AccountError::WriteRefused`] as [`Account::start_write`] refuses it.
pub fn check_new_item(vault: &Vault, write: VaultWrite<'_>) -> Result<(), AccountError> {
    check_format(vault)?;
    let name = match write {
        VaultWrite::CreateLogin(item) => &item.name,
        VaultWrite::CreateNote(item) => &item.name,
        VaultWrite::CreateCard(item) => &item.name,
        VaultWrite::CreateIdentity(item) => &item.name,
        VaultWrite::CreateSshKey(item) => {
            check_ssh_key_item(item).map_err(|reason| {
                refused("an SSH key item as the official clients store one", reason)
            })?;
            &item.name
        }
        _ => return Err(refused("a new item", "another write")),
    };
    check_content(vault, name, None)
}

/// The encrypted body that creates the item of `write`, a create.
fn create_body(
    vault: &Vault,
    user_id: &str,
    write: VaultWrite<'_>,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<Map<String, Value>, AccountError> {
    let content = match write {
        VaultWrite::CreateLogin(item) => ItemContent::Login(item),
        VaultWrite::CreateNote(item) => ItemContent::Note(item),
        VaultWrite::CreateCard(item) => ItemContent::Card(item),
        VaultWrite::CreateIdentity(item) => ItemContent::Identity(item),
        VaultWrite::CreateSshKey(item) => {
            check_content(vault, &item.name, item.folder_id.as_deref())?;
            check_ssh_key_item(item).map_err(|reason| {
                refused("an SSH key item as the official clients store one", reason)
            })?;
            let new = NewItem {
                item_type: ItemType::SshKey,
                folder_id: item.folder_id.as_deref(),
                favorite: item.favorite,
            };
            return prepare_create(&vault.keys().user_key()?, user_id, &new, rng, |key, rng| {
                encrypt_ssh_key(item, key, rng)
            });
        }
        _ => return Err(refused("a new item", "another write")),
    };
    prepare_create_content(vault, user_id, content, rng)
}

/// The request of a [`VaultWrite::Import`]: the ciphers, the folders they go in (those the
/// vault has by id, so the server makes no second one) and which cipher goes in which.
fn prepare_import(
    vault: &Vault,
    user_id: &str,
    items: &[ImportCipher<'_>],
    now: u64,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<PreparedWrite, AccountError> {
    if items.is_empty() {
        return Err(refused("items to import", "none"));
    }
    let user_key = vault.keys().user_key()?;
    let written_at = timestamp(now);
    let mut ciphers = Vec::with_capacity(items.len());
    let mut folders = Vec::new();
    let mut placed = HashMap::new();
    let mut relationships = Vec::new();
    for (index, entry) in items.iter().enumerate() {
        let mut body = create_body(vault, user_id, entry.write, rng)?;
        body.insert("reprompt".into(), json!(u8::from(entry.reprompt)));
        if !entry.history.is_empty() {
            // Under the item's own key, which the body holds wrapped.
            let key = item_key(&user_key, body.get("key").and_then(Value::as_str))?;
            let newest_first = entry.history.iter().rev().take(PASSWORD_HISTORY_LIMIT);
            let history = newest_first
                .map(|past| {
                    let password = encrypt_field(&key, past.password, rng)?;
                    let used = past.used.unwrap_or(&written_at);
                    Ok(json!({"password": password, "lastUsedDate": used}))
                })
                .collect::<Result<Vec<_>, CryptoError>>()?;
            body.insert("passwordHistory".into(), Value::Array(history));
        }
        if let Some(name) = entry.folder {
            let folder = match placed.get(name) {
                Some(folder) => *folder,
                None => {
                    let mut folder = Map::new();
                    folder.insert("name".into(), json!(encrypt_field(&user_key, name, rng)?));
                    if let Some(known) = vault.folders().iter().find(|known| known.name == name) {
                        folder.insert("id".into(), json!(known.id));
                    }
                    folders.push(Value::Object(folder));
                    placed.insert(name, folders.len() - 1);
                    folders.len() - 1
                }
            };
            relationships.push(json!({"key": index, "value": folder}));
        }
        ciphers.push(Value::Object(body));
    }
    let mut request = Map::new();
    request.insert("ciphers".into(), Value::Array(ciphers));
    request.insert("folders".into(), Value::Array(folders));
    request.insert("folderRelationships".into(), Value::Array(relationships));
    let body = to_body(&request)?;
    if body.len() > MAX_IMPORT_BODY {
        return Err(refused(
            format!("an import of at most {MAX_IMPORT_BODY} bytes once encrypted; split the file"),
            format!("{} bytes", body.len()),
        ));
    }
    Ok(PreparedWrite {
        method: Method::Post,
        path: "/api/ciphers/import".into(),
        body,
        // The server answers with nothing: there is no one item to name.
        item_id: Some(String::new()),
    })
}

/// The body that creates `new`, whose parts `encrypt` encrypts under a fresh item key,
/// itself wrapped by `owner`: the user key, or an organization's.
fn prepare_create<R: rand_core::CryptoRng>(
    owner: &SymmetricKey,
    user_id: &str,
    new: &NewItem<'_>,
    rng: &mut R,
    encrypt: impl FnOnce(&SymmetricKey, &mut R) -> Result<Map<String, Value>, CryptoError>,
) -> Result<Map<String, Value>, AccountError> {
    let item_key = SymmetricKey::generate_aes256_cbc_hmac(rng);
    let wrapped_key = item_key.wrap_with(owner, rng)?.to_string();
    let mut body = encrypt(&item_key, rng)?;
    common_fields(&mut body, new, user_id);
    body.insert("key".into(), Value::String(wrapped_key));
    body.insert("reprompt".into(), json!(0));
    body.insert("passwordHistory".into(), Value::Null);
    body.insert("lastKnownRevisionDate".into(), Value::Null);
    Ok(body)
}

impl<'a> ItemContent<'a> {
    fn item_type(self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::Note(_) => ItemType::SecureNote,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
        }
    }

    /// The key of the object that holds the type's own fields.
    fn type_key(self) -> &'static str {
        match self {
            Self::Login(_) => "login",
            Self::Note(_) => "secureNote",
            Self::Card(_) => "card",
            Self::Identity(_) => "identity",
        }
    }

    fn name(self) -> &'a str {
        match self {
            Self::Login(item) => &item.name,
            Self::Note(item) => &item.name,
            Self::Card(item) => &item.name,
            Self::Identity(item) => &item.name,
        }
    }

    fn new_item(self) -> NewItem<'a> {
        let (folder_id, favorite) = match self {
            Self::Login(item) => (item.folder_id.as_deref(), item.favorite),
            Self::Note(item) => (item.folder_id.as_deref(), item.favorite),
            Self::Card(item) => (item.folder_id.as_deref(), item.favorite),
            Self::Identity(item) => (item.folder_id.as_deref(), item.favorite),
        };
        NewItem { item_type: self.item_type(), folder_id, favorite }
    }

    fn fields(self) -> &'a [CustomField] {
        match self {
            Self::Login(item) => &item.fields,
            Self::Note(item) => &item.fields,
            Self::Card(item) => &item.fields,
            Self::Identity(item) => &item.fields,
        }
    }

    /// The encrypted parts of the request, under `key`.
    fn encrypt(
        self,
        key: &SymmetricKey,
        rng: &mut impl rand_core::CryptoRng,
    ) -> Result<Map<String, Value>, CryptoError> {
        match self {
            Self::Login(item) => encrypt_login(item, key, rng),
            Self::Note(item) => encrypt_note(item, key, rng),
            Self::Card(item) => encrypt_card(item, key, rng),
            Self::Identity(item) => encrypt_identity(item, key, rng),
        }
    }
}

/// Refuses a create in these collections of `organization_id` that the server would not
/// take from this member, before anything is encrypted or asked: none named, one the
/// organization does not have, or one the server did not say this member may write to.
///
/// # Errors
/// [`AccountError::WriteRefused`] naming what was expected and what was found.
fn check_collections(
    vault: &Vault,
    organization_id: &str,
    collection_ids: &[String],
) -> Result<(), AccountError> {
    if collection_ids.is_empty() {
        return Err(refused("a collection for the organization's item", "none"));
    }
    for id in collection_ids {
        let collection = vault.collections().iter().find(|collection| {
            collection.id == *id && collection.organization_id.as_deref() == Some(organization_id)
        });
        match collection {
            Some(collection) if collection.writable => {}
            Some(_) => {
                return Err(refused(
                    "a collection this account may add items to",
                    format!("collection {id:?}, which it may only read"),
                ));
            }
            None => {
                return Err(refused(
                    format!("a collection of organization {organization_id}"),
                    format!("{id:?}"),
                ));
            }
        }
    }
    Ok(())
}

/// The request of a [`VaultWrite::CreateShared`].
fn prepare_shared_create(
    vault: &Vault,
    user_id: &str,
    content: ItemContent<'_>,
    organization_id: &str,
    collection_ids: &[String],
    rng: &mut impl rand_core::CryptoRng,
) -> Result<PreparedWrite, AccountError> {
    check_collections(vault, organization_id, collection_ids)?;
    let new = content.new_item();
    check_content(vault, content.name(), new.folder_id)?;
    // Fails without the organization's key, before anything is written.
    let owner = vault.keys().owner_key(Some(organization_id))?;
    let mut item =
        prepare_create(&owner, user_id, &new, rng, |key, rng| content.encrypt(key, rng))?;
    item.insert("organizationId".into(), Value::String(organization_id.to_owned()));
    let mut request = Map::new();
    request.insert("cipher".into(), Value::Object(item));
    request.insert("collectionIds".into(), json!(collection_ids));
    Ok(PreparedWrite {
        method: Method::Post,
        path: "/api/ciphers/create".into(),
        body: to_body(&request)?,
        item_id: None,
    })
}

/// The body that creates `content`, after the checks every new item gets.
fn prepare_create_content(
    vault: &Vault,
    user_id: &str,
    content: ItemContent<'_>,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<Map<String, Value>, AccountError> {
    let new = content.new_item();
    check_content(vault, content.name(), new.folder_id)?;
    let owner = vault.keys().user_key()?;
    prepare_create(&owner, user_id, &new, rng, |key, rng| content.encrypt(key, rng))
}

fn prepare_update(
    vault: &Vault,
    user_id: &str,
    id: &str,
    content: ItemContent<'_>,
    earlier_password: Option<&str>,
    now: u64,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<PreparedWrite, AccountError> {
    let new = content.new_item();
    check_content(vault, content.name(), new.folder_id)?;
    let (stored, wire) = editable_item(vault, id, Some(content.item_type()))?;
    // Opened for this write, and wiped when it is prepared.
    let owner = vault.owner_key_of(wire)?;
    let key = item_key(&owner, wire.key.as_deref())?;
    let mut body = content.encrypt(&key, rng)?;
    common_fields(&mut body, &new, user_id);
    // The item stays its organization's. Its collections are not part of an update, so the
    // server keeps them.
    if let Some(organization) = &wire.organization_id {
        body.insert("organizationId".into(), Value::String(organization.clone()));
    }
    let raw = stored.raw;
    let type_key = content.type_key();
    // The type's object starts from the stored one, so passkeys,
    // `httpAuthenticationEnabled` and anything clients add later survive; only the
    // fields this client models change.
    let mut data = raw.get(type_key).and_then(Value::as_object).cloned().unwrap_or_default();
    if let Some(Value::Object(modelled)) = body.remove(type_key) {
        data.extend(modelled);
    }
    // Older servers mirror the first URI of a login in a flat `uri`; keep it in step when
    // present.
    if let ItemContent::Login(_) = content
        && data.contains_key("uri")
    {
        let first = data.get("uris").and_then(|uris| uris.get(0)).and_then(|uri| uri.get("uri"));
        let first = first.cloned().unwrap_or(Value::Null);
        data.insert("uri".into(), first);
    }
    let new_password = match content {
        ItemContent::Login(item) => Some(item.password.as_deref().map(String::as_str)),
        ItemContent::Note(_) | ItemContent::Card(_) | ItemContent::Identity(_) => None,
    };
    let now = timestamp(now);
    let (history, password_changed) =
        password_history(raw, new_password, earlier_password, content.fields(), &key, &now, rng)?;
    if password_changed {
        data.insert("passwordRevisionDate".into(), Value::String(now));
    }
    body.insert(type_key.into(), Value::Object(data));
    let carried = |name: &str| raw.get(name).cloned().unwrap_or(Value::Null);
    body.insert("key".into(), wire.key.clone().map_or(Value::Null, Value::String));
    body.insert("reprompt".into(), raw.get("reprompt").cloned().unwrap_or(json!(0)));
    body.insert("passwordHistory".into(), history);
    body.insert("archivedDate".into(), carried("archivedDate"));
    body.insert(
        "lastKnownRevisionDate".into(),
        wire.revision_date.clone().map_or(Value::Null, Value::String),
    );
    Ok(PreparedWrite {
        method: Method::Put,
        path: format!("/api/ciphers/{id}"),
        body: to_body(&body)?,
        item_id: Some(id.to_owned()),
    })
}

/// Why [`Account::start_write`] would refuse to move item `id` of `vault` to the trash,
/// checked without the account: the account's format, an organization item the account may
/// not delete, an item in the
/// trash already, another type. For a client that asks the user before writing, so that
/// what is refused anyway is refused before the question.
///
/// # Errors
/// The [`AccountError::WriteRefused`] or [`VaultError::ItemNotFound`] the write would
/// fail with.
pub fn check_trashable(vault: &Vault, id: &str) -> Result<(), AccountError> {
    check_format(vault)?;
    writable_item(vault, id, TRASHABLE, Trashed::No, SharedChange::Trash).map(drop)
}

/// As [`check_trashable`], for bringing item `id` back from the trash: refused unless it
/// is an item of a type this client writes, in the trash, and, for an organization's, one
/// the account may restore.
///
/// # Errors
/// As [`check_trashable`].
pub fn check_restorable(vault: &Vault, id: &str) -> Result<(), AccountError> {
    check_format(vault)?;
    writable_item(vault, id, TRASHABLE, Trashed::Yes, SharedChange::Restore).map(drop)
}

/// The item types this client moves to the trash: the ones it writes. An SSH key item
/// goes like a login: the trash is a soft delete the web vault undoes, and the sync after
/// it takes the key out of the agent's list, as any change made elsewhere would.
const TRASHABLE: &[ItemType] =
    &[ItemType::Login, ItemType::SecureNote, ItemType::Card, ItemType::Identity, ItemType::SshKey];

/// The item types whose content this client rewrites.
const EDITABLE: &[ItemType] =
    &[ItemType::Login, ItemType::SecureNote, ItemType::Card, ItemType::Identity];

/// As [`check_trashable`], for replacing the content of item `id`, which also refuses an
/// item stored as a sealed blob. Whether the content reads back is for
/// [`Vault::login_item`] and its kin to say.
///
/// # Errors
/// As [`check_trashable`].
pub fn check_editable(vault: &Vault, id: &str) -> Result<(), AccountError> {
    check_format(vault)?;
    editable_item(vault, id, None).map(drop)
}

/// Item `id`, refused unless it is a readable item this account may edit, stored field by field, of
/// type `item_type` when one is given, else of one this client edits.
fn editable_item<'a>(
    vault: &'a Vault,
    id: &str,
    item_type: Option<ItemType>,
) -> Result<(StoredItem<'a>, &'a CipherWire), AccountError> {
    let types = item_type.as_ref().map_or(EDITABLE, std::slice::from_ref);
    let (stored, wire) = writable_item(vault, id, types, Trashed::No, SharedChange::Edit)?;
    if wire.sealed_blob().is_some() {
        return Err(refused("an item stored field by field", "a sealed-blob item"));
    }
    Ok((stored, wire))
}

/// What a write does to an item of an organization, which decides the permission it needs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SharedChange {
    /// Replacing its content.
    Edit,
    /// Moving it to the trash.
    Trash,
    /// Bringing it back from there.
    Restore,
}

/// Refuses `change` of an organization item unless what the server sent with it allows it,
/// as the official clients decide: `edit` for the content, `permissions.delete` for the trash
/// and `permissions.restore` for the way back. An edit also wants `viewPassword`: a member who may not see the password must not
/// replace or erase it. A permission the server did not send counts as not given.
fn check_shared(raw: &Value, organization: &str, change: SharedChange) -> Result<(), AccountError> {
    let allows = |pointer: &str| raw.pointer(pointer) == Some(&Value::Bool(true));
    let missing = match change {
        SharedChange::Edit if !allows("/edit") => Some("the right to edit it"),
        SharedChange::Edit if !allows("/viewPassword") => Some("the right to see its password"),
        SharedChange::Trash if !allows("/permissions/delete") => Some("the right to delete it"),
        SharedChange::Restore if !allows("/permissions/restore") => Some("the right to restore it"),
        SharedChange::Edit | SharedChange::Trash | SharedChange::Restore => None,
    };
    match missing {
        Some(right) => Err(refused(
            "an item this account may change",
            format!("an item of organization {organization} without {right}"),
        )),
        None => Ok(()),
    }
}

/// Item `id`, refused unless it is a readable item of one of `types`, in the trash or outside
/// it as `trashed` says: a personal one, or one of an organization that this account may make
/// `change` to.
fn writable_item<'a>(
    vault: &'a Vault,
    id: &str,
    types: &[ItemType],
    trashed: Trashed,
    change: SharedChange,
) -> Result<(StoredItem<'a>, &'a CipherWire), AccountError> {
    check_id(id)?;
    let stored =
        vault.stored_item(id).ok_or_else(|| VaultError::ItemNotFound { id: id.to_owned() })?;
    let wire = stored.wire.ok_or_else(|| {
        refused("an item this client can read", "an item whose JSON did not parse")
    })?;
    if let Some(organization) = &wire.organization_id {
        check_shared(stored.raw, organization, change)?;
    }
    // An edit would bring a trashed item back to life without the user restoring it, and
    // trashing it again changes nothing; restoring an item outside the trash, nothing
    // either.
    match (&wire.deleted_date, trashed) {
        (Some(deleted), Trashed::No) => {
            return Err(refused(
                "an item outside the trash",
                format!("an item moved to the trash on {deleted}; restore it first"),
            ));
        }
        (None, Trashed::Yes) => {
            return Err(refused("an item in the trash", "an item outside it"));
        }
        _ => {}
    }
    if !types.contains(&stored.summary.item_type) {
        return Err(refused(
            expected_types(types),
            format!("a type {} item", stored.summary.item_type.wire_number()),
        ));
    }
    Ok((stored, wire))
}

/// `types` in words, as a refusal expects them: `a login item (type 1)`, `a login, secure
/// note or SSH key item (type 1, 2 or 5)`.
fn expected_types(types: &[ItemType]) -> String {
    let word = |item_type: &ItemType| match item_type {
        ItemType::Login => "login",
        ItemType::SecureNote => "secure note",
        ItemType::Card => "card",
        ItemType::Identity => "identity",
        ItemType::SshKey => "SSH key",
        ItemType::BankAccount => "bank account",
        ItemType::DriversLicense => "driver's licence",
        ItemType::Passport => "passport",
        ItemType::Unknown(_) => "unknown",
    };
    let words: Vec<String> = types.iter().map(|item_type| word(item_type).to_owned()).collect();
    let numbers: Vec<String> =
        types.iter().map(|item_type| item_type.wire_number().to_string()).collect();
    let article =
        if words.first().is_some_and(|first| first.starts_with('i')) { "an" } else { "a" };
    format!("{article} {} item (type {})", join_or(&words), join_or(&numbers))
}

/// `items` joined as a list in words: `a`, `a or b`, `a, b or c`.
fn join_or(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

/// The most entries a password history keeps, as the clients cap it.
pub const PASSWORD_HISTORY_LIMIT: usize = 5;

/// The password history of an update, newest first, as the clients keep it: a changed or
/// removed non-empty password, then each changed or removed non-empty hidden field as
/// `name: value`, each put at the front, the 5 newest kept. The clients record hidden
/// fields for every item type and the password for logins only (`cipher.service.ts`
/// `updateModelfromExistingCipher`): `new_password` is `None` for another type, and
/// `Some` of the login's new password. Also returns whether the password changed, which
/// sets `login.passwordRevisionDate`. Old values are decrypted under `key` into zeroizing
/// strings, and every new entry is encrypted under it. `earlier_password`, a password the item
/// never held that the write wants remembered (a merge), goes in the same way; it is not a
/// change of the password.
fn password_history(
    raw: &Value,
    new_password: Option<Option<&str>>,
    earlier_password: Option<&str>,
    new_fields: &[CustomField],
    key: &SymmetricKey,
    now: &str,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<(Value, bool), AccountError> {
    let mut history: Vec<Value> =
        raw.get("passwordHistory").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut push = |text: &str, history: &mut Vec<Value>| -> Result<(), AccountError> {
        let password = encrypt_field(key, text, rng)?;
        history.insert(0, json!({"password": password, "lastUsedDate": now}));
        Ok(())
    };
    let decrypt = |value: Option<&Value>| -> Result<Option<Zeroizing<String>>, AccountError> {
        match value.and_then(Value::as_str) {
            Some(text) if !text.is_empty() => Ok(Some(decrypt_field(key, text)?)),
            _ => Ok(None),
        }
    };

    if let Some(earlier) = earlier_password.filter(|earlier| !earlier.is_empty()) {
        push(earlier, &mut history)?;
    }
    let mut password_changed = false;
    if let Some(new) = new_password {
        let stored_login = raw.get("login");
        let old_password = decrypt(stored_login.and_then(|login| login.get("password")))?;
        if let Some(old) = old_password.filter(|old| !old.is_empty())
            && new != Some(old.as_str())
        {
            push(&old, &mut history)?;
            password_changed = true;
        }
    }

    let stored_fields = raw.get("fields").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
    for field in stored_fields {
        if field.get("type").and_then(Value::as_i64) != Some(1) {
            continue;
        }
        let (Some(name), Some(old)) = (decrypt(field.get("name"))?, decrypt(field.get("value"))?)
        else {
            continue;
        };
        let kept = new_fields.iter().any(|new| {
            new.is_named(&name)
                && matches!(&new.value, CustomValue::Hidden(Some(value)) if value.as_str() == old.as_str())
        });
        if !kept {
            let mut entry = Zeroizing::new(String::with_capacity(name.len() + 2 + old.len()));
            entry.push_str(&name);
            entry.push_str(": ");
            entry.push_str(&old);
            push(&entry, &mut history)?;
        }
    }
    history.truncate(PASSWORD_HISTORY_LIMIT);
    let history = if history.is_empty() { Value::Null } else { Value::Array(history) };
    Ok((history, password_changed))
}

/// `unix_seconds` as the servers write dates, e.g. `2026-12-09T10:20:30.000Z`.
fn timestamp(unix_seconds: u64) -> String {
    rfc3339_utc(UNIX_EPOCH + Duration::from_secs(unix_seconds))
}

/// The fields every create and update sends besides the encrypted ones.
fn common_fields(body: &mut Map<String, Value>, item: &NewItem<'_>, user_id: &str) {
    body.insert("type".into(), json!(item.item_type.wire_number()));
    body.insert("organizationId".into(), Value::Null);
    body.insert("folderId".into(), item.folder_id.map_or(Value::Null, |id| json!(id)));
    body.insert("favorite".into(), Value::Bool(item.favorite));
    body.insert("encryptedFor".into(), Value::String(user_id.to_owned()));
}

fn to_body(body: &Map<String, Value>) -> Result<Zeroizing<Vec<u8>>, AccountError> {
    // A map of strings, numbers and nulls always serializes; the error is for form's sake.
    serde_json::to_vec(body).map(Zeroizing::new).map_err(|error| AccountError::Inconsistent {
        what: "item write request",
        expected: "a body that serializes as JSON".into(),
        received: error.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_utc_dates_as_the_servers_write_them() {
        let cases = [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400, "2000-02-29T00:00:00.000Z"),
            (1_800_000_000, "2027-01-15T08:00:00.000Z"),
            (4_107_542_399, "2100-02-28T23:59:59.000Z"),
        ];
        for (unix, expected) in cases {
            assert_eq!(timestamp(unix), expected, "(timestamp of {unix}): expected {expected}");
        }
    }

    #[test]
    fn expected_types_read_as_a_list_in_words() {
        assert_eq!(expected_types(&[ItemType::Login]), "a login item (type 1)");
        assert_eq!(expected_types(&[ItemType::Identity]), "an identity item (type 4)");
        assert_eq!(
            expected_types(&[ItemType::Login, ItemType::SecureNote, ItemType::SshKey]),
            "a login, secure note or SSH key item (type 1, 2 or 5)"
        );
        assert_eq!(join_or(&[]), "");
    }

    #[test]
    fn only_out_of_date_refusals_are_conflicts() {
        assert!(is_conflict("The client copy of this cipher is out of date. Resync"));
        assert!(is_conflict("The item cannot be saved because it is out of date."));
        assert!(!is_conflict("Invalid user cipher"));
    }
}
