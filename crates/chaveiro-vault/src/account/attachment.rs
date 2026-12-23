// SPDX-License-Identifier: GPL-3.0-or-later

//! Downloading an attachment. The server hands out an address for the file, which is sealed
//! under a key of its own (wrapped under the item's key) and is opened here, after the
//! download. Nothing is written anywhere and nothing is cached: each download goes to the
//! server.
//!
//! The download runs without the account, like a sync: [`Account::start_attachment`], then
//! [`AttachmentTicket::fetch`], then [`Account::finish_attachment`].

use std::fmt;

use zeroize::Zeroizing;

use super::write::WriteFailure;
use super::{
    Account, AccountError, FetchedSync, HttpTransport, RENEW_MARGIN_SECONDS, Session, State,
    SyncTicket, TokenStore, renew_session,
};
use crate::account::Clock;
use crate::api::{ApiClient, ApiError, ApiKey};
use crate::crypto::EncString;
use crate::crypto::keys::SymmetricKey;
use crate::model::VaultError;

/// The largest file an attachment download hands out. The content travels to the client in
/// one line of the control protocol, base64 encoded, and a line holds 16 MiB.
pub const MAX_ATTACHMENT_SIZE: usize = 10 << 20;

/// The most bytes a sealed file of [`MAX_ATTACHMENT_SIZE`] takes: the type byte, the IV, the
/// MAC, and the padding.
const MAX_SEALED_SIZE: usize = MAX_ATTACHMENT_SIZE + 1 + 16 + 32 + 16;

/// A download ready to run, from [`Account::start_attachment`]. [`AttachmentTicket::fetch`]
/// runs it without the account.
pub struct AttachmentTicket<T> {
    sync: SyncTicket<T>,
    item_id: String,
    attachment_id: String,
    key: SymmetricKey,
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
    content: Result<Zeroizing<Vec<u8>>, WriteFailure>,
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
        let Self { sync, item_id, attachment_id, key, limit } = self;
        let SyncTicket { client, mut session, api_key, now, origin } = sync;
        let mut renewed = false;
        let content = download(
            &client,
            &mut session,
            api_key.as_ref(),
            now,
            &mut renewed,
            (&item_id, &attachment_id),
            limit,
        )
        .and_then(|sealed| open(&sealed, &key).map_err(WriteFailure::Failed));
        FetchedAttachment { origin, renewed: renewed.then_some(session), content }
    }
}

/// The network part of a download. Sets `renewed` when `session` got a new access token.
fn download<T: HttpTransport>(
    client: &ApiClient<T>,
    session: &mut Session,
    api_key: Option<&ApiKey>,
    now: u64,
    renewed: &mut bool,
    (item_id, attachment_id): (&str, &str),
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, WriteFailure> {
    let failed = |error: ApiError| WriteFailure::Failed(error.into());
    if session.expires_at <= now.saturating_add(RENEW_MARGIN_SECONDS) {
        renew_session(client, session, api_key, now)?;
        *renewed = true;
    }
    let ask = |token: &str| client.attachment_url(token, item_id, attachment_id);
    let url = match ask(session.access_token.as_str()) {
        Err(ApiError::Unauthorized) => {
            renew_session(client, session, api_key, now)?;
            *renewed = true;
            ask(session.access_token.as_str()).map_err(failed)?
        }
        answer => answer.map_err(failed)?,
    };
    client.download(&url, limit).map_err(failed)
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
    let opened = encrypted.decrypt(key).map_err(AccountError::Crypto)?;
    Ok(Zeroizing::new(opened.bytes.expose().to_vec()))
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
        Ok(AttachmentTicket {
            sync: self.start_sync()?,
            item_id: item_id.to_owned(),
            attachment_id: attachment_id.to_owned(),
            key,
            limit,
        })
    }

    /// Persists a renewed session and hands out the content, or ends a session the server
    /// ended. A download started before the account last changed is refused.
    ///
    /// # Errors
    /// Why the download failed; [`AccountError::StaleSync`]; token store failures.
    pub fn finish_attachment(
        &mut self,
        fetched: FetchedAttachment,
    ) -> Result<Zeroizing<Vec<u8>>, AccountError> {
        let FetchedAttachment { origin, renewed, content } = fetched;
        match content {
            Ok(content) => {
                self.check_sync_origin(&origin)?;
                if let Some(session) = &renewed {
                    self.save_session(session)?;
                }
                Ok(content)
            }
            // A failed download is handled as a failed sync, session and all.
            Err(failure) => {
                let outcome = failure.into_outcome();
                Err(self.finish_sync(FetchedSync { origin, renewed, outcome }).err().unwrap_or(
                    AccountError::Inconsistent {
                        what: "attachment download",
                        expected: "the download's failure".into(),
                        received: "a sync".into(),
                    },
                ))
            }
        }
    }
}
