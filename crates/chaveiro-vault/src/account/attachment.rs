// SPDX-License-Identifier: GPL-3.0-or-later

//! Downloading an attachment. The server hands out an address for the file, which is sealed
//! under a key of its own (wrapped under the item's key) and is opened here, after the
//! download. Nothing is written anywhere and nothing is cached: each download goes to the
//! server.
//!
//! The download runs without the account, like a sync: [`Account::start_attachment`], then
//! [`AttachmentTicket::fetch`], then [`Account::finish_attachment`].

use std::fmt;

use chaveiro_core::seal::SealedValue;
use zeroize::Zeroizing;

use super::{
    Account, AccountError, FetchFailure, HttpTransport, Session, State, SyncTicket, TokenStore,
};
use crate::account::Clock;
use crate::crypto::keys::SymmetricKey;
use crate::crypto::{CryptoError, EncString};
use crate::model::VaultError;

/// The largest file an attachment download hands out. The content travels to the client in
/// one line of the control protocol, base64 encoded, and a line holds 16 MiB.
pub const MAX_ATTACHMENT_SIZE: usize = 10 << 20;

/// The most bytes a sealed file of [`MAX_ATTACHMENT_SIZE`] takes: the type byte, the IV, the
/// MAC, and the padding.
const MAX_SEALED_SIZE: usize = MAX_ATTACHMENT_SIZE + 1 + 16 + 32 + 16;

/// A download ready to run, from [`Account::start_attachment`]. [`AttachmentTicket::fetch`]
/// runs it without the account.
///
/// The key of the file is sealed in the session of the vault's own keys: whatever closes the
/// vault during the download ends it, and the file is then not opened.
pub struct AttachmentTicket<T> {
    sync: SyncTicket<T>,
    item_id: String,
    attachment_id: String,
    key: SealedValue,
    /// The most bytes the answer may hold: the size the server states for the sealed file,
    /// and never more than [`MAX_SEALED_SIZE`].
    limit: usize,
}

impl<T> fmt::Debug for AttachmentTicket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentTicket")
            .field("item_id", &self.item_id)
            .field("attachment_id", &self.attachment_id)
            .finish_non_exhaustive()
    }
}

/// The result of [`AttachmentTicket::fetch`], to hand to [`Account::finish_attachment`].
pub struct FetchedAttachment {
    origin: super::SyncOrigin,
    /// The session with a new access token, to persist.
    renewed: Option<Session>,
    content: Result<Zeroizing<Vec<u8>>, FetchFailure>,
}

impl fmt::Debug for FetchedAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedAttachment")
            .field("downloaded", &self.content.is_ok())
            .finish_non_exhaustive()
    }
}

impl<T: HttpTransport> AttachmentTicket<T> {
    /// Asks for the file's address, downloads it and opens it. Touches neither the account
    /// nor the token store.
    #[must_use]
    pub fn fetch(self) -> FetchedAttachment {
        let Self { mut sync, item_id, attachment_id, key, limit } = self;
        let content = sync
            .call(|client, token| client.attachment_url(token, &item_id, &attachment_id))
            .map_err(FetchFailure::from)
            .and_then(|url| {
                sync.client
                    .download(&url, limit)
                    .map_err(AccountError::from)
                    .and_then(|sealed| open(&sealed, &unsealed(&key)?))
                    .map_err(FetchFailure::Failed)
            });
        let (origin, renewed) = sync.into_session();
        FetchedAttachment { origin, renewed, content }
    }
}

/// The key of a file, opened once the file is here.
fn unsealed(key: &SealedValue) -> Result<SymmetricKey, CryptoError> {
    SymmetricKey::from_bytes(key.unseal()?.expose())
}

/// Opens a sealed file: the type byte 2, the IV, the MAC and the ciphertext, the layout the
/// official clients write. The MAC is checked before anything is decrypted.
fn open(sealed: &[u8], key: &SymmetricKey) -> Result<Zeroizing<Vec<u8>>, AccountError> {
    let parts = sealed.split_first().and_then(|(kind, rest)| {
        let (iv, rest) = rest.split_first_chunk::<16>()?;
        let (mac, data) = rest.split_first_chunk::<32>()?;
        (*kind == 2).then(|| EncString::AesCbc256HmacSha256 {
            iv: *iv,
            mac: *mac,
            data: data.to_vec(),
        })
    });
    let encrypted = parts.ok_or_else(|| AccountError::Inconsistent {
        what: "attachment file",
        expected: "a type 2 file: IV, MAC and ciphertext".into(),
        received: format!(
            "{} bytes of type {}",
            sealed.len(),
            sealed.first().map_or_else(|| "none".to_owned(), ToString::to_string)
        ),
    })?;
    let (_, content) = encrypted.decrypt_raw(key).map_err(AccountError::Crypto)?;
    Ok(content)
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: rand_core::CryptoRng,
{
    /// Takes what downloading attachment `attachment_id` of item `item_id` needs.
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless unlocked; [`VaultError`] for an item or an
    /// attachment that is not there or whose key does not open; an attachment larger than
    /// [`MAX_ATTACHMENT_SIZE`]; the errors of [`Account::start_sync`].
    pub fn start_attachment(
        &mut self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<AttachmentTicket<T>, AccountError> {
        let State::Unlocked { vault, .. } = &self.state else {
            return Err(self.wrong_state("attachment download", "unlocked"));
        };
        let (key, stated) = vault.attachment_key(item_id, attachment_id)?;
        let limit = match stated {
            Some(size) if size > MAX_SEALED_SIZE as u64 => {
                return Err(VaultError::Unreadable {
                    id: item_id.to_owned(),
                    reason: format!(
                        "(attachment download): expected a file of at most {MAX_ATTACHMENT_SIZE} \
                         bytes | received: one of {size} bytes, sealed; get it from the web vault"
                    ),
                }
                .into());
            }
            Some(size) => usize::try_from(size).unwrap_or(MAX_SEALED_SIZE),
            None => MAX_SEALED_SIZE,
        };
        let key = vault.keys().seal_secret(&key.to_bytes()).map_err(CryptoError::from)?;
        Ok(AttachmentTicket {
            sync: self.start_sync()?,
            item_id: item_id.to_owned(),
            attachment_id: attachment_id.to_owned(),
            key,
            limit,
        })
    }

    /// Persists a renewed session and hands out the content, or ends a session the server
    /// ended. A download started before the account last changed is refused; tokens it
    /// renewed are kept as [`Account::finish_sync`] keeps them.
    ///
    /// # Errors
    /// Why the download failed; [`AccountError::StaleSync`]; token store failures.
    pub fn finish_attachment(
        &mut self,
        fetched: FetchedAttachment,
    ) -> Result<Zeroizing<Vec<u8>>, AccountError> {
        let FetchedAttachment { origin, renewed, content } = fetched;
        self.settle_fetch(&origin, renewed, content)
    }
}
