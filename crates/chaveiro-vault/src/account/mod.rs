// SPDX-License-Identifier: GPL-3.0-or-later

//! One account on one server: login, offline unlock, sync and logout, over an offline
//! cache.
//!
//! An [`Account`] is in one of three states ([`AccountStatus`]):
//!
//! - logged out: no usable cache. A cache that is corrupt, of another format or of
//!   another server also reads as logged out, with the reason;
//! - locked: a cache, no keys in memory. The SSH key list ([`Account::ssh_keys`]) comes
//!   from the cache's cleartext index, which is unauthenticated and carries no policy;
//!   [`Account::unlock`] needs only the master password and no network;
//! - unlocked: the keys and a [`Vault`] in memory. The SSH key list and every key's
//!   policy come from the decrypted vault.
//!
//! Tokens go to a [`TokenStore`]. The master password and the keys derived from it are
//! never stored; the cache holds only what the server sent, plus the index described in
//! the `cache` module documentation, which keeps the **names of SSH key items in
//! cleartext**.
//!
//! Every call blocks. An account is `Send + Sync` and is meant to be owned by one thread
//! or behind a lock. A caller that keeps it behind a lock can sync without holding the
//! lock over the network: [`Account::start_sync`] and [`Account::finish_sync`] are short,
//! and [`SyncTicket::fetch`] between them does not touch the account. Logins split the
//! same way: [`Account::start_login`], then the network calls and the key derivation on
//! the [`LoginTicket`] or the [`DownloadedLogin`], then [`Account::finish_login`]. Writes
//! too: [`Account::start_write`], [`WriteTicket::send`], [`Account::finish_write`].

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod attachment;
mod cache;
mod password;
mod quick_unlock;
mod token_store;
mod write;

use cache::{CacheDir, CacheIndex, CacheProblem, CachedSshKey, FORMAT, uuid_v4};

/// The file an account's cache directory holds from the moment it is opened: the
/// device id, kept across logouts. Anything else in the directory comes from a login.
pub const DEVICE_ID_FILE: &str = cache::DEVICE_ID;
pub use attachment::{AttachmentTicket, FetchedAttachment, MAX_ATTACHMENT_SIZE};
pub use password::{DerivedPasswordCheck, DerivedUnlock, PasswordCheckTicket, UnlockTicket};
pub use quick_unlock::{
    Availability, CHALLENGE_LEN, DEFAULT_MAX_AGE_SECONDS, EnableQuickUnlockTicket,
    EnabledQuickUnlock, FakeQuickUnlockProvider, MIN_SECRET_LEN, OpenedQuickUnlockKey,
    ProviderContext, ProviderError, QuickUnlockAttempt, QuickUnlockEnrolment, QuickUnlockEntries,
    QuickUnlockError, QuickUnlockKeyProvider, QuickUnlockLimits, QuickUnlockOpenFailure,
    QuickUnlockRefusal, QuickUnlockStatus, QuickUnlockTicket, QuickUnlockWording,
    QuickUnlockWriteError, SealedQuickUnlockKey, source_binding, source_credential_id,
    source_sealed_key, source_secret,
};
pub use token_store::{
    Clock, FailingTokenStore, ManualClock, MemoryTokenStore, SystemClock, TokenStore,
    TokenStoreError,
};
pub use write::{
    FetchedWrite, FolderChange, ImportCipher, ItemContent, MAX_DELETED_AT_ONCE, MAX_IMPORT_BODY,
    PASSWORD_HISTORY_LIMIT, PastPassword, VaultWrite, WriteOutcome, WriteTicket, check_editable,
    check_new_item, check_restorable, check_trashable,
};

use crate::api::{
    ApiClient, ApiError, ApiKey, Device, DeviceType, HttpTransport, SecondFactor, ServerUrl,
    SsoAttempt, Tokens,
};
use crate::crypto::CryptoError;
use crate::crypto::kdf::{Kdf, KdfComparison, KdfShortfall, MasterKey};
use crate::crypto::keys::SymmetricKey;
use crate::crypto::signing::SecurityState;
use crate::crypto::unlock::{UnlockedAccount, decrypt_user_key, unlock_with_user_key};
use crate::model::wire::{KdfRecord, SyncResponse};
use crate::model::{Vault, VaultError, parse_sync};

/// Token store entry of the login session.
const SESSION: &str = "session";
/// Token store entry of the two-factor remember token.
const REMEMBER: &str = "remember-device";
/// Token store entry of the personal API key an API key login used. It outlives the
/// session: when the refresh token dies, or the session is gone, it gets a new one.
const API_KEY: &str = "api-key";
/// An access token this close to expiry is renewed before use.
const RENEW_MARGIN_SECONDS: u64 = 60;
/// The device name the server lists.
const DEVICE_NAME: &str = "chaveiro";

/// The operating system RNG, for [`Account::open`].
pub type SystemRng = rand_core::UnwrapErr<getrandom::SysRng>;

/// The operating system RNG.
#[must_use]
pub fn system_rng() -> SystemRng {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// What state an account is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountStatus {
    /// No usable cache.
    LoggedOut {
        /// Why, when a cache was there but could not be used.
        reason: Option<String>,
    },
    /// Cached, keys not in memory.
    Locked {
        /// The account email.
        email: String,
        /// Sync needs a new login first (no session, or the server ended it).
        login_required: bool,
    },
    /// Keys in memory.
    Unlocked {
        /// The account email.
        email: String,
        /// Sync needs a new login first.
        login_required: bool,
    },
}

/// How the account on this device logged in, which is how its session is renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMethod {
    /// Email and master password, with a second step when the account has one.
    Password,
    /// A personal API key, kept in the token store to renew the session with.
    ApiKey,
}

/// Something worth telling the user that did not stop the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountWarning {
    /// PBKDF2 with fewer iterations than recommended; the user should raise them in the
    /// web vault.
    KdfBelowRecommended {
        /// The account's iteration count.
        iterations: u32,
    },
    /// The KDF settings or the salt changed on the server since the last sync: an upgrade,
    /// or a change the caller accepted with [`KdfChange::AcceptAny`]. The cache now has
    /// the new ones, so the next offline unlock uses them.
    KdfChanged,
}

/// What to do when the server's KDF settings or salt differ from the cached ones in a way
/// that is not an upgrade.
///
/// A server that answers prelogin with a cheaper KDF, or another salt, gets a password
/// hash that is cheaper to brute-force. The default refuses before deriving or sending
/// anything; accept only when the user changed the account's KDF on purpose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KdfChange {
    /// Refuse weaker settings, another algorithm, or another salt.
    #[default]
    RefuseWeaker,
    /// Accept whatever the server offers above the minimum, with a
    /// [`AccountWarning::KdfChanged`] warning.
    AcceptAny,
}

/// The outcome of a login, unlock or sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Warnings, possibly none.
    pub warnings: Vec<AccountWarning>,
}

/// An SSH key item to list, available while locked.
///
/// It has no policy on purpose: while locked it comes from an index anyone with access to
/// the cache directory can edit. The policy is in the decrypted vault only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyEntry {
    /// Item id.
    pub id: String,
    /// Item name.
    pub name: String,
    /// The public key line, when the item has a well-formed one.
    pub public_key: Option<String>,
    /// `SHA256:…`, when the item has a well-formed one.
    pub fingerprint: Option<String>,
}

/// Why an account operation failed. Never carries a password, token or key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountError {
    /// The server call failed.
    Api(ApiError),
    /// Key derivation or decryption failed; [`CryptoError::WrongPassword`] for a wrong
    /// master password.
    Crypto(CryptoError),
    /// The sync response could not be read.
    Vault(VaultError),
    /// The cache directory could not be read or written.
    Cache {
        /// What went wrong.
        detail: String,
    },
    /// The token store failed.
    TokenStore(TokenStoreError),
    /// The operation needs another state.
    WrongState {
        /// The operation.
        operation: &'static str,
        /// The state it needs.
        expected: &'static str,
        /// The state the account is in.
        received: &'static str,
    },
    /// The session ended or never existed; log in again. The cache and the unlocked
    /// vault, if any, stay usable.
    LoginRequired {
        /// Why.
        reason: String,
    },
    /// Prelogin offered KDF settings below the accepted minimum; nothing was derived or
    /// sent.
    KdfBelowMinimum(KdfShortfall),
    /// The server's KDF settings or salt are weaker than, or differ from, the cached ones
    /// for this account. Nothing was sent. At login, retry with [`KdfChange::AcceptAny`]
    /// only if the account's KDF was changed on purpose; a sync that meets it also marks
    /// the account as needing a login, the only place the change can be accepted.
    KdfDowngrade {
        /// The settings in the cache.
        known: Kdf,
        /// The settings the server offers.
        offered: Kdf,
        /// The salt differs from the cached one.
        salt_changed: bool,
        /// The change came from a sync rather than a login.
        in_sync: bool,
    },
    /// The server names another KDF algorithm than the cached one, which is neither
    /// stronger nor weaker. Nothing was sent. At login, retry with [`KdfChange::AcceptAny`]
    /// only if the account's KDF was changed on purpose; a sync that meets it also marks
    /// the account as needing a login, the only place the change can be accepted.
    KdfAlgorithmChanged {
        /// The settings in the cache.
        known: Kdf,
        /// The settings the server offers.
        offered: Kdf,
        /// The change came from a sync rather than a login.
        in_sync: bool,
    },
    /// A login for an account this device does not know met KDF settings below the
    /// recommended ones. Nothing was derived or sent: there is nothing to compare them
    /// with, and a server that offers cheap settings gets a hash cheap to guess. Retry
    /// with [`KdfChange::AcceptAny`] only if the account really uses them.
    KdfWeakAtFirstLogin {
        /// The settings the server offers.
        offered: Kdf,
    },
    /// The server's answer does not fit this account.
    Inconsistent {
        /// What.
        what: &'static str,
        /// What was expected.
        expected: String,
        /// What arrived.
        received: String,
    },
    /// A sync result reached [`Account::finish_sync`] after the account changed since its
    /// [`Account::start_sync`]; nothing was applied.
    StaleSync {
        /// The user id the sync was started for.
        user_id: String,
        /// What the account is now.
        received: String,
    },
    /// A login result reached [`Account::finish_login`] after a logout that came since its
    /// [`Account::start_login`]; nothing was applied or stored. The logout, the user's
    /// later action, wins.
    LoggedOutDuringLogin,
    /// A derivation from the master password reached [`Account::finish_unlock`] or
    /// [`Account::finish_password_check`] after the account changed since it started;
    /// nothing was applied or proved.
    PasswordSuperseded {
        /// What the account is now.
        received: String,
    },
    /// A write this client will not make; nothing was sent.
    WriteRefused {
        /// What a write needs.
        expected: String,
        /// What it met.
        received: String,
    },
    /// The server refused an update because the item changed there since the last sync;
    /// nothing was overwritten. Sync, then edit again.
    WriteConflict {
        /// The item.
        id: String,
    },
    /// The server has no such item any more: it was deleted elsewhere. Sync, then try
    /// again.
    WriteItemMissing {
        /// The item.
        id: String,
    },
    /// A write went out, no answer says whether the server took it, and the sync after it
    /// failed too. Sync and look before trying again.
    WriteOutcomeUnknown {
        /// Why the write got no answer.
        cause: String,
    },
    /// A quick unlock did not happen; see [`QuickUnlockError`] for what it means for the
    /// stored envelope.
    QuickUnlock(QuickUnlockError),
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(error) => error.fmt(f),
            Self::Crypto(error) => error.fmt(f),
            Self::Vault(error) => error.fmt(f),
            Self::Cache { detail } => {
                write!(f, "(cache): expected a writable cache directory | received: {detail}")
            }
            Self::TokenStore(error) => error.fmt(f),
            Self::WrongState { operation, expected, received } => {
                write!(f, "({operation}): expected the account {expected} | received: {received}")
            }
            Self::LoginRequired { reason } => {
                write!(f, "(session): expected a valid login | received: {reason}; log in again")
            }
            Self::KdfBelowMinimum(shortfall) => write!(
                f,
                "{shortfall} in the prelogin KDF; refused before deriving or sending the password hash"
            ),
            Self::KdfDowngrade { known, offered, salt_changed, in_sync } => {
                let salt = if *salt_changed { " with another salt" } else { "" };
                // A sync cannot accept the change; only a new login can.
                let remedy =
                    if *in_sync { "log in again to accept it" } else { "accept the change" };
                write!(
                    f,
                    "(server KDF): expected {known} or stronger, with the cached salt | received: \
                     {offered}{salt}; refused, {remedy} only if the account's KDF was changed \
                     on purpose"
                )
            }
            Self::KdfAlgorithmChanged { known, offered, in_sync } => {
                let remedy = if *in_sync {
                    "log in again to accept it"
                } else {
                    "retry the login accepting any KDF change to accept it"
                };
                write!(
                    f,
                    "(server KDF algorithm): expected {known} | received: {offered}; refused, \
                     another algorithm is not comparable; {remedy}, only if the account's KDF \
                     was changed on purpose"
                )
            }
            Self::KdfWeakAtFirstLogin { offered } => write!(
                f,
                "(server KDF): expected the recommended settings at a first login on this \
                 device | received: {offered}; refused before deriving or sending the password \
                 hash, accept them only if the account really uses them"
            ),
            Self::Inconsistent { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
            Self::StaleSync { user_id, received } => write!(
                f,
                "(sync result): expected the account of user id {user_id} unchanged since the \
                 sync started | received: {received}; nothing applied, sync again"
            ),
            Self::LoggedOutDuringLogin => f.write_str(
                "(login): expected the device as the login found it | received: logged out \
                 since the login started; log in again",
            ),
            Self::PasswordSuperseded { received } => write!(
                f,
                "(password result): expected the vault as the password was typed for | \
                 received: {received}; nothing applied, try again"
            ),
            Self::WriteRefused { expected, received } => {
                write!(f, "(vault write): expected {expected} | received: {received}")
            }
            Self::WriteConflict { id } => write!(
                f,
                "(item {id}): expected the revision this device last synced | received: a \
                 newer one on the server; nothing overwritten, sync and edit again"
            ),
            Self::WriteItemMissing { id } => write!(
                f,
                "(vault write): expected item {id} on the server | received: none; it was \
                 deleted elsewhere, sync and try again"
            ),
            Self::WriteOutcomeUnknown { cause } => write!(
                f,
                "(vault write): expected an answer to the write | received: {cause}, and the \
                 sync after it failed, so the change may have been saved"
            ),
            Self::QuickUnlock(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AccountError {}

impl From<QuickUnlockError> for AccountError {
    fn from(error: QuickUnlockError) -> Self {
        Self::QuickUnlock(error)
    }
}

impl From<ApiError> for AccountError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::KdfBelowMinimum(shortfall) => Self::KdfBelowMinimum(shortfall),
            other => Self::Api(other),
        }
    }
}

impl From<CryptoError> for AccountError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<VaultError> for AccountError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<TokenStoreError> for AccountError {
    fn from(error: TokenStoreError) -> Self {
        Self::TokenStore(error)
    }
}

impl From<std::io::Error> for AccountError {
    fn from(error: std::io::Error) -> Self {
        Self::Cache { detail: error.to_string() }
    }
}

/// The login session as kept in the token store. A session stored by an older version
/// may also hold `clientId` and `clientSecret`; they are ignored.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    access_token: PinnedToken,
    expires_at: u64,
    refresh_token: Option<PinnedToken>,
}

/// A token in pinned memory, wiped when dropped. Tokens are pinned but not sealed: one is
/// sent with each request, so it would be opened about as often as it is held, and what it
/// gives (the server's copy of the encrypted vault) the vault's own keys still guard.
struct PinnedToken(chaveiro_core::secret::SecretBytes);

impl PinnedToken {
    fn new(text: &str) -> Self {
        Self(chaveiro_core::secret::SecretBytes::new(text.as_bytes().to_vec()))
    }

    /// The token text.
    fn as_str(&self) -> &str {
        // Built from a `str` only, so the bytes are always UTF-8.
        std::str::from_utf8(self.0.expose()).unwrap_or_default()
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl Clone for PinnedToken {
    fn clone(&self) -> Self {
        Self(self.0.duplicate())
    }
}

impl Serialize for PinnedToken {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PinnedToken {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Zeroizing::<String>::deserialize(deserializer)?;
        Ok(Self::new(&text))
    }
}

impl Session {
    fn new(tokens: Tokens, now: u64) -> Self {
        Self {
            access_token: PinnedToken::new(&tokens.access_token),
            expires_at: now.saturating_add(tokens.expires_in),
            refresh_token: tokens.refresh_token.as_deref().map(|token| PinnedToken::new(token)),
        }
    }

    /// A session with nothing in it, already expired: what a sync starts from when only
    /// the API key is left, so that its first step is to get a new one.
    fn expired() -> Self {
        Self { access_token: PinnedToken::new(""), expires_at: 0, refresh_token: None }
    }

    /// An upper bound on the length of the session's JSON.
    fn json_capacity(&self) -> usize {
        json_capacity(&[
            self.access_token.len(),
            self.refresh_token.as_ref().map_or(0, |token| token.len()),
        ])
    }

    fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, AccountError> {
        zeroizing_json(self, self.json_capacity())
    }
}

/// An upper bound on the length of a stored value's JSON whose texts are `text_lengths`
/// long: JSON writes a byte as at most six (`\u00XX`), and the names, punctuation and
/// numbers take less than 256.
fn json_capacity(text_lengths: &[usize]) -> usize {
    text_lengths.iter().sum::<usize>().saturating_mul(6).saturating_add(256)
}

/// `value` as JSON in a zeroizing buffer of `capacity`, which must be enough: a buffer
/// that grew would leave an unwiped copy of the secrets behind.
fn zeroizing_json<T: Serialize>(
    value: &T,
    capacity: usize,
) -> Result<Zeroizing<Vec<u8>>, AccountError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(&mut *bytes, value)
        .map_err(|error| AccountError::Cache { detail: error.to_string() })?;
    Ok(bytes)
}

/// An API key as kept in the token store.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredApiKey {
    client_id: String,
    client_secret: Zeroizing<String>,
}

impl StoredApiKey {
    fn to_json(key: &ApiKey) -> Result<Zeroizing<Vec<u8>>, AccountError> {
        let stored = Self {
            client_id: key.client_id().to_owned(),
            client_secret: Zeroizing::new(key.client_secret().to_owned()),
        };
        zeroizing_json(&stored, json_capacity(&[key.client_id().len(), key.client_secret().len()]))
    }

    /// The key in `bytes`; `None` for anything that is not a well-formed key, which then
    /// counts as no key.
    fn from_json(bytes: &[u8]) -> Option<ApiKey> {
        let stored: Self = serde_json::from_slice(bytes).ok()?;
        ApiKey::new(&stored.client_id, &stored.client_secret).ok()
    }
}

/// How the tokens in `tokens` say the account logged in: a well-formed API key, else a
/// session, else nothing to log in with.
///
/// # Errors
/// The entry the store failed to read and what it said.
fn stored_login_method(tokens: &impl TokenStore) -> Result<Option<LoginMethod>, String> {
    let read = |name: &str| {
        tokens.get(name).map_err(|error| {
            format!(
                "(token store, {name}): expected the stored login to read back | received: {}",
                error.detail
            )
        })
    };
    let api_key = read(API_KEY)?.and_then(|bytes| StoredApiKey::from_json(&bytes));
    if api_key.is_some() {
        return Ok(Some(LoginMethod::ApiKey));
    }
    Ok(read(SESSION)?.map(|_| LoginMethod::Password))
}

/// The cached account a key is derived from, from [`Account::start_derived_key`].
pub struct DerivedKeyTicket {
    index: CacheIndex,
}

impl DerivedKeyTicket {
    /// The key of [`Account::derived_key_for_password`] for `label`. Costs one KDF run.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`] for a password that does not open the cached user
    /// key.
    pub fn derive(self, password: &str, label: &[u8]) -> Result<Zeroizing<[u8; 32]>, AccountError> {
        let user_key = user_key_from(&self.index, password)?;
        derive_from_user_key(&user_key, label).ok_or(AccountError::Crypto(CryptoError::Malformed {
            what: "derived key",
            expected: "32 bytes of key material",
            received: "none".to_owned(),
        }))
    }
}

impl fmt::Debug for DerivedKeyTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedKeyTicket").finish_non_exhaustive()
    }
}

enum State {
    LoggedOut { reason: Option<String> },
    Locked { index: CacheIndex, login_required: bool },
    Unlocked { index: CacheIndex, vault: Box<Vault>, login_required: bool },
}

/// What an unlock reads from the cache: the index and the sync response it points at.
struct CachedAccount {
    index: CacheIndex,
    sync: Vec<u8>,
    login_required: bool,
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            Self::LoggedOut { .. } => "logged out",
            Self::Locked { .. } => "locked",
            Self::Unlocked { .. } => "unlocked",
        }
    }
}

/// One account on one server, with its cache directory, token store, clock and RNG.
///
/// One process owns a cache directory: in practice the daemon. There is no lock file, so
/// two processes, or two `Account`s in one process, that log in or sync over the same
/// directory race: each replaces the index and removes the sync files the other wrote.
pub struct Account<T, S, C, R> {
    /// Shared with the [`SyncTicket`]s, which use it without the account.
    client: Arc<ApiClient<T>>,
    tokens: S,
    clock: C,
    rng: R,
    cache: CacheDir,
    state: State,
    /// How the account logged in, when the token store still says: an API key is there,
    /// or only a session.
    login_method: Option<LoginMethod>,
    /// Why the token store could not say how the account logged in when it was opened.
    /// Cleared once a sync, login or logout has the store answer.
    token_store_problem: Option<String>,
    /// Changes at each logout, and nothing else: a login started before one is refused.
    /// The session generation would not do, as a sync that renews the token changes it.
    logout_generation: u64,
    /// Changes, to a value unique in the process, whenever the state or the stored session
    /// does. A sync result fetched under another generation is stale.
    generation: u64,
    /// Changes where `generation` does, except at a sync and a token renewal, which can
    /// end while the dialogs of a quick unlock enrolment are open: an enrolment started
    /// before a change is refused.
    enrolment_generation: u64,
    /// Changes whenever the stored session is written or deleted. A stale sync result
    /// whose session is still the stored one may keep the tokens it renewed.
    session_generation: u64,
    /// See [`Account::on_quick_unlock_dropped`].
    quick_unlock_forget: Option<QuickUnlockForget>,
}

/// What deletes a quick unlock credential of the system, given its id: see
/// [`Account::on_quick_unlock_dropped`]. A failure is its own to report.
pub type QuickUnlockForget = Arc<dyn Fn(&str) + Send + Sync>;

/// HKDF-SHA256 of `user_key`, with `label` as its context: see [`Account::derived_key`].
fn derive_from_user_key(user_key: &SymmetricKey, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    // A 32-byte output is far below the HKDF limit, so this cannot fail.
    hkdf::Hkdf::<sha2::Sha256>::new(None, user_key.material())
        .expand(label, key.as_mut_slice())
        .ok()?;
    Some(key)
}

/// A generation no other account state in this process had.
fn next_generation() -> u64 {
    static LAST_GENERATION: AtomicU64 = AtomicU64::new(0);
    LAST_GENERATION.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

impl<T, S, C, R> fmt::Debug for Account<T, S, C, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("client", &self.client)
            .field("state", &self.state.name())
            .finish_non_exhaustive()
    }
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: CryptoRng,
{
    /// Opens the account cached in `cache_dir` (created when missing) for `server`.
    ///
    /// A cache that cannot be used, or that belongs to another server, makes the account
    /// logged out with the reason in [`Account::status`]; it is replaced at the next
    /// login.
    ///
    /// # Errors
    /// [`AccountError::Cache`] when the directory cannot be created, the device id not
    /// written, or a file that is there not read: it may hold a login, so that is no
    /// logged-out account.
    pub fn open(
        transport: T,
        server: ServerUrl,
        cache_dir: &Path,
        tokens: S,
        clock: C,
        mut rng: R,
    ) -> Result<Self, AccountError> {
        let cache = CacheDir::open(cache_dir)?;
        let identifier = cache.device_id(|| {
            let mut bytes = [0u8; 16];
            rng.fill_bytes(&mut bytes);
            uuid_v4(bytes)
        })?;
        let mut login_method = None;
        let mut token_store_problem = None;
        let state = match cache.load() {
            Err(CacheProblem::Empty) => State::LoggedOut { reason: None },
            Err(CacheProblem::Unusable(reason)) => State::LoggedOut { reason: Some(reason) },
            // A login may well be there, so this does not open as logged out.
            Err(CacheProblem::Unreadable(detail)) => return Err(AccountError::Cache { detail }),
            Ok((index, _)) if index.server != server.as_str() => State::LoggedOut {
                reason: Some(format!(
                    "(cache server): expected {} | received: {}",
                    server.as_str(),
                    index.server
                )),
            },
            Ok((index, _)) => match stored_login_method(&tokens) {
                Ok(method) => {
                    login_method = method;
                    // The API key gets a new session by itself.
                    State::Locked { index, login_required: method.is_none() }
                }
                // A store that fails to answer says nothing about how the account logged
                // in: taking it as empty would call an API key login a password one and
                // ask for a login that may not be due (issue #39). The method stays
                // unknown and the error is reported until a sync reads the store again.
                Err(problem) => {
                    token_store_problem = Some(problem);
                    State::Locked { index, login_required: false }
                }
            },
        };
        let device =
            Device { identifier, name: DEVICE_NAME.to_owned(), device_type: DeviceType::current() };
        Ok(Self {
            client: Arc::new(ApiClient::new(transport, server, device)),
            tokens,
            clock,
            rng,
            cache,
            state,
            login_method,
            token_store_problem,
            logout_generation: next_generation(),
            generation: next_generation(),
            enrolment_generation: next_generation(),
            session_generation: next_generation(),
            quick_unlock_forget: None,
        })
    }

    /// The current state.
    #[must_use]
    pub fn status(&self) -> AccountStatus {
        match &self.state {
            State::LoggedOut { reason } => AccountStatus::LoggedOut { reason: reason.clone() },
            State::Locked { index, login_required } => AccountStatus::Locked {
                email: index.email.clone(),
                login_required: *login_required,
            },
            State::Unlocked { index, login_required, .. } => AccountStatus::Unlocked {
                email: index.email.clone(),
                login_required: *login_required,
            },
        }
    }

    /// How the account logged in. `None` when logged out, and when a password login's
    /// session is gone.
    #[must_use]
    pub fn login_method(&self) -> Option<LoginMethod> {
        match self.state {
            State::LoggedOut { .. } => None,
            State::Locked { .. } | State::Unlocked { .. } => self.login_method,
        }
    }

    /// Why the token store could not say, when the account was opened, how it logged in;
    /// [`Account::login_method`] is `None` meanwhile. Reported until the next sync, login
    /// or logout reads or rewrites the store.
    #[must_use]
    pub fn token_store_problem(&self) -> Option<&str> {
        self.token_store_problem.as_deref()
    }

    /// When the offline copy last came from the server, in Unix seconds: the login or the
    /// latest sync. `None` when logged out.
    #[must_use]
    pub fn last_sync(&self) -> Option<u64> {
        self.cached_index().map(|index| index.last_sync)
    }

    /// The device this installation logs in as.
    #[must_use]
    pub fn device(&self) -> &Device {
        self.client.device()
    }

    /// A 32-byte key that only a holder of the account's user key can derive, for whatever
    /// the caller wants to authenticate: HKDF-SHA256 of the user key, with `label` as its
    /// context. A label names one use and no other, so two uses share no key. `None` unless
    /// the account is unlocked and its sealed user key opens.
    ///
    /// The user key itself never leaves the account, and the same account gives the same
    /// key on every unlock, so a record written under it can be checked after a restart.
    #[must_use]
    pub fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        // Opened for this derivation only.
        let user_key = self.vault()?.keys().user_key().ok()?;
        derive_from_user_key(&user_key, label)
    }

    /// The key [`Account::derived_key`] gives for `label`, worked out from `password` and
    /// the cached account instead of from the keys held in memory: the user key the
    /// password opens, as an unlock opens it. For a caller that wants to know whether a
    /// password belongs to the account whose key it holds, without asking the server and
    /// without taking the account's word: the key differs unless the password opens the
    /// same user key.
    ///
    /// It works for a locked and for an unlocked account, changes nothing and costs one KDF
    /// run. The key is the caller's to wipe, which dropping it does. This is
    /// [`Account::start_derived_key`] and [`DerivedKeyTicket::derive`] in a row.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`] for a password that does not open the cached user
    /// key; [`AccountError::WrongState`] when logged out.
    pub fn derived_key_for_password(
        &self,
        password: &str,
        label: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AccountError> {
        self.start_derived_key()?.derive(password, label)
    }

    /// Takes the cached account for [`DerivedKeyTicket::derive`], which runs without the
    /// account.
    ///
    /// # Errors
    /// [`AccountError::WrongState`] when logged out.
    pub fn start_derived_key(&self) -> Result<DerivedKeyTicket, AccountError> {
        let index = self
            .cached_index()
            .ok_or_else(|| self.wrong_state("derive a key", "locked or unlocked"))?;
        Ok(DerivedKeyTicket { index: index.clone() })
    }

    /// The unlocked vault.
    #[must_use]
    pub fn vault(&self) -> Option<&Vault> {
        match &self.state {
            State::Unlocked { vault, .. } => Some(vault),
            _ => None,
        }
    }

    /// The SSH key items to list, empty when logged out.
    ///
    /// While locked they come from the cache's cleartext index, which any process that can
    /// write the cache directory can edit: good for listing public keys, never for
    /// deciding anything. Once unlocked they come from the decrypted vault. The entries
    /// carry no policy either way; the policy of a key is in its
    /// [`crate::model::SshKeySummary`], from [`Account::vault`].
    #[must_use]
    pub fn ssh_keys(&self) -> Vec<SshKeyEntry> {
        self.cached_index()
            .into_iter()
            .flat_map(|index| &index.ssh_keys)
            .map(|key| SshKeyEntry {
                id: key.id.clone(),
                name: key.name.clone(),
                public_key: key.public_key.clone(),
                fingerprint: key.fingerprint.clone(),
            })
            .collect()
    }

    /// Asks the server to email a two-factor code, after a login answered
    /// [`ApiError::TwoFactorRequired`] with the email provider.
    ///
    /// The request carries the password hash, so the prelogin KDF is checked as in
    /// [`Account::login_with_password`] first.
    ///
    /// # Errors
    /// As the prelogin and email calls; [`AccountError::KdfBelowMinimum`],
    /// [`AccountError::KdfDowngrade`] and [`AccountError::KdfAlgorithmChanged`] as for a
    /// login; token store failures.
    ///
    /// This is [`Account::start_login`] and [`LoginTicket::send_two_factor_email`] in a
    /// row, holding the account throughout.
    pub fn send_two_factor_email(
        &self,
        email: &str,
        password: &str,
        kdf_change: KdfChange,
    ) -> Result<(), AccountError> {
        self.start_login()?.send_two_factor_email(email, password, kdf_change)
    }

    /// What the device holds that a login checks the server's answers against.
    fn known_account(&self) -> Option<KnownAccount> {
        self.cached_index().map(|index| KnownAccount {
            user_id: index.user_id.clone(),
            email: index.email.clone(),
            // An index whose KDF does not validate gives no reference to compare with.
            kdf: index.kdf.to_kdf().ok().map(|kdf| (kdf, index.salt.clone())),
        })
    }

    /// The security state this device last verified for `user_id`: the unlocked vault's,
    /// or, when locked, the cached one, verified again with `user_key`. None when the
    /// device holds another account, or cached keys `user_key` does not open (the account
    /// key was rotated), as there is then nothing trustworthy to compare with.
    fn known_security_state(
        &self,
        user_id: &str,
        user_key: &SymmetricKey,
    ) -> Option<SecurityState> {
        match &self.state {
            State::Unlocked { index, vault, .. } if index.user_id == user_id => {
                vault.keys().security_state()
            }
            State::Locked { index, .. } if index.user_id == user_id => {
                unlock_with_user_key(user_key.duplicate(), &index.account_keys.as_wrapped())
                    .ok()
                    .and_then(|cached| cached.security_state())
            }
            _ => None,
        }
    }

    /// Logs in with email and master password, syncs, unlocks and replaces the cache.
    ///
    /// Without `second_factor`, a remember token from an earlier login is sent when there
    /// is one; if the server no longer accepts it, it is deleted and the error is
    /// [`ApiError::TwoFactorRequired`] as usual.
    ///
    /// Before anything is derived or sent, the prelogin KDF is checked: below the minimum
    /// it is refused, and when the cache holds this account, settings weaker than the
    /// cached ones, another algorithm or another salt are refused unless `kdf_change`
    /// accepts them. Stronger settings of the same algorithm with the same salt pass with
    /// [`AccountWarning::KdfChanged`].
    ///
    /// # Errors
    /// [`ApiError::WrongCredentials`], [`ApiError::TwoFactorRequired`] and the other
    /// server errors; [`AccountError::KdfBelowMinimum`], [`AccountError::KdfDowngrade`] and
    /// [`AccountError::KdfAlgorithmChanged`] for a refused KDF; [`AccountError::Inconsistent`] when the sync names another KDF
    /// than prelogin did, or a security state older than the one the device holds for the
    /// account; [`CryptoError::WrongPassword`] if the server accepts the password
    /// but the user key does not decrypt; cache and token store failures.
    ///
    /// This is [`Account::start_login`], [`LoginTicket::login_with_password`] and
    /// [`Account::finish_login`] in a row, holding the account throughout; split them to
    /// keep it free during the network calls and the key derivation.
    pub fn login_with_password(
        &mut self,
        email: &str,
        password: &str,
        second_factor: Option<SecondFactor>,
        kdf_change: KdfChange,
    ) -> Result<Report, AccountError> {
        let fetched =
            self.start_login()?.login_with_password(email, password, second_factor, kdf_change);
        self.finish_login(fetched)
    }

    /// The first half of a login with a personal API key: the token grant and the
    /// download of the encrypted vault. Nothing on the device changes. The result names
    /// the account the key belongs to; [`Account::finish_api_key_login`] unlocks it with
    /// the master password, as many times as it takes.
    ///
    /// # Errors
    /// [`ApiError::WrongCredentials`] for a key the server refuses; the other server
    /// errors; [`AccountError::Vault`] for a sync that cannot be read; token store
    /// failures.
    ///
    /// This is [`Account::start_login`] and [`LoginTicket::start_api_key_login`] in a row,
    /// holding the account throughout.
    pub fn start_api_key_login(&self, key: ApiKey) -> Result<DownloadedLogin, AccountError> {
        self.start_login()?.start_api_key_login(key)
    }

    /// The second half of a login with a personal API key: unlocks the vault `login`
    /// downloaded with the master password and replaces the cache. The key goes to the
    /// token store beside the session, and renews it from then on, also once the refresh
    /// token, if the server gave one, is refused. A wrong password changes nothing, and
    /// `login` can be finished again with another.
    ///
    /// No password hash is sent, but the KDF of the sync is checked against the cache as
    /// in [`Account::login_with_password`]: a weaker one cached now would make the next
    /// password login accept it.
    ///
    /// # Errors
    /// [`AccountError::Inconsistent`] when the device holds another account: a logout
    /// comes first. [`CryptoError::WrongPassword`] for a wrong master password; the KDF
    /// errors of [`Account::login_with_password`]; cache and token store failures.
    ///
    /// This is [`DownloadedLogin::unlock`] and [`Account::finish_login`] in a row, holding the
    /// account throughout.
    pub fn finish_api_key_login(
        &mut self,
        login: &DownloadedLogin,
        password: &str,
        kdf_change: KdfChange,
    ) -> Result<Report, AccountError> {
        self.finish_login(login.unlock(password, kdf_change))
    }

    /// Takes what a login needs from the account: the client, the remember token of an
    /// earlier login, and what the device holds to check the server's answers against.
    /// Run the login on the ticket, without the account, then hand the result to
    /// [`Account::finish_login`].
    ///
    /// # Errors
    /// Token store failures.
    pub fn start_login(&self) -> Result<LoginTicket<T>, AccountError> {
        let remembered = self
            .tokens
            .get(REMEMBER)?
            .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
            .map(Zeroizing::new);
        Ok(LoginTicket {
            client: Arc::clone(&self.client),
            now: self.clock.now_unix(),
            known: self.known_account(),
            remembered,
            logout_generation: self.logout_generation,
        })
    }

    /// Applies a login run on a [`LoginTicket`], or unlocked by [`DownloadedLogin::unlock`]:
    /// replaces the cache, stores the session and unlocks, as
    /// [`Account::login_with_password`] and [`Account::finish_api_key_login`] do.
    ///
    /// A logout since the login started wins: the result is refused and nothing is
    /// stored, the remember token included. Any other change while the login was on the
    /// network (a lock, a sync, another login) does not refuse it; the login is applied
    /// as if it ran now, and every check against what the device holds (the cached KDF,
    /// the security state, the account an API key belongs to) is made again against what
    /// it holds now.
    ///
    /// A remember token the server refused is deleted, unless another login stored a
    /// newer one since; a new one is stored, even when the rest of the login failed.
    ///
    /// # Errors
    /// [`AccountError::LoggedOutDuringLogin`] after such a logout; what the login met on
    /// the network, or the checks against what the device now holds, as
    /// [`Account::login_with_password`] and [`Account::finish_api_key_login`] list them;
    /// cache and token store failures.
    pub fn finish_login(&mut self, fetched: FetchedLogin) -> Result<Report, AccountError> {
        let FetchedLogin { logout_generation, remember, outcome } = fetched;
        if logout_generation != self.logout_generation {
            return Err(AccountError::LoggedOutDuringLogin);
        }
        match remember {
            RememberUpdate::Keep => {}
            RememberUpdate::Forget(refused) => {
                let stored = self.tokens.get(REMEMBER)?;
                if stored.is_some_and(|stored| stored.as_slice() == refused.as_bytes()) {
                    self.tokens.delete(REMEMBER)?;
                }
            }
            RememberUpdate::Store(token) => self.tokens.set(REMEMBER, token.as_bytes())?,
        }
        self.apply_login(*outcome?)
    }

    /// Logs in with a personal API key and unlocks with the master password:
    /// [`Account::start_api_key_login`] and [`Account::finish_api_key_login`] in a row.
    ///
    /// # Errors
    /// As those two.
    pub fn login_with_api_key(
        &mut self,
        key: ApiKey,
        password: &str,
        kdf_change: KdfChange,
    ) -> Result<Report, AccountError> {
        let login = self.start_api_key_login(key)?;
        self.finish_api_key_login(&login, password, kdf_change)
    }

    /// Reads the cache of a locked account for an unlock by `operation`. A cache that is
    /// gone or unusable logs the account out, with the reason; one that only failed to read
    /// leaves it locked, to try again.
    fn load_locked_cache(
        &mut self,
        operation: &'static str,
    ) -> Result<CachedAccount, AccountError> {
        let State::Locked { login_required, .. } = self.state else {
            return Err(self.wrong_state(operation, "locked"));
        };
        match self.cache.load() {
            Ok((index, sync)) => Ok(CachedAccount { index, sync, login_required }),
            Err(CacheProblem::Empty) => {
                // Nothing left for a quick unlock envelope to open. A store that fails to
                // delete it leaves one the account binding refuses after the next login.
                // Dropped while the state still names the account, for its credential.
                let _ = self.drop_quick_unlock();
                self.set_state(State::LoggedOut { reason: None });
                Err(AccountError::Cache { detail: "the cache is gone".into() })
            }
            Err(CacheProblem::Unusable(reason)) => {
                let _ = self.drop_quick_unlock();
                self.set_state(State::LoggedOut { reason: Some(reason.clone()) });
                Err(AccountError::Cache { detail: reason })
            }
            Err(CacheProblem::Unreadable(detail)) => Err(AccountError::Cache { detail }),
        }
    }

    /// Opens the account keys and the vault of `cached` with `user_key`, however the user
    /// key was obtained (the master password, or a quick unlock envelope), and unlocks.
    fn unlock_with_user_key(
        &mut self,
        user_key: SymmetricKey,
        cached: CachedAccount,
    ) -> Result<Report, AccountError> {
        let CachedAccount { mut index, sync, login_required } = cached;
        let kdf = index.kdf.to_kdf()?;
        let account = unlock_with_user_key(user_key, &index.account_keys.as_wrapped())?;
        let vault = Vault::from_sync_json(&sync, account, &mut self.rng)?;
        // The index is cleartext anyone with access to the directory can edit; once the
        // vault is decrypted and authenticated, the key list comes from it instead.
        index.ssh_keys = ssh_index(&vault);
        self.set_state(State::Unlocked { index, vault: Box::new(vault), login_required });
        Ok(Report { warnings: kdf_warnings(kdf, false) })
    }

    /// Drops the keys and the vault. Locking a locked or logged-out account does nothing.
    pub fn lock(&mut self) {
        let state = std::mem::replace(&mut self.state, State::LoggedOut { reason: None });
        self.state = match state {
            State::Unlocked { index, login_required, .. } => {
                self.generation = next_generation();
                self.enrolment_generation = next_generation();
                State::Locked { index, login_required }
            }
            other => other,
        };
    }

    /// Fetches the vault, checks it against the unlocked keys and replaces the cache.
    ///
    /// Renews the access token when it is about to expire, and once more when the server
    /// answers 401. A security stamp change (password change, "log out all sessions")
    /// deletes the session and locks the account. A user key that no longer opens the
    /// account keys locks it too.
    ///
    /// # Errors
    /// [`AccountError::LoginRequired`] when the session cannot be renewed or the server
    /// ended it; [`AccountError::WrongState`] unless unlocked; [`AccountError::Inconsistent`]
    /// when the sync names another user id, another email under the same security
    /// stamp, or a security state older than the unlocked one; [`AccountError::KdfDowngrade`] for a weaker KDF or another salt, and
    /// [`AccountError::KdfAlgorithmChanged`] for another algorithm, both of which also
    /// mark the account as needing a login; server, cache and token store failures. All of these
    /// leave the cache as it was.
    ///
    /// This is [`Account::start_sync`], [`SyncTicket::fetch`] and [`Account::finish_sync`]
    /// in a row, holding the account throughout; split them to keep it free during the
    /// network calls.
    pub fn sync(&mut self) -> Result<Report, AccountError> {
        let fetched = self.start_sync()?.fetch();
        self.finish_sync(fetched)
    }

    /// Takes what a sync needs from the account: the client, the stored session and the
    /// account's generation. Run [`SyncTicket::fetch`] on the ticket, without the account,
    /// then hand the result to [`Account::finish_sync`].
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless unlocked; [`AccountError::LoginRequired`] when
    /// there is neither a stored session nor an API key to get one, which also marks the
    /// account as needing a login; token store failures.
    pub fn start_sync(&mut self) -> Result<SyncTicket<T>, AccountError> {
        let State::Unlocked { index, .. } = &self.state else {
            return Err(self.wrong_state("sync", "unlocked"));
        };
        let user_id = index.user_id.clone();
        let session = match self.tokens.get(SESSION)? {
            Some(bytes) => serde_json::from_slice::<Session>(&bytes).ok(),
            None => None,
        };
        let api_key = self.tokens.get(API_KEY)?.and_then(|bytes| StoredApiKey::from_json(&bytes));
        // The store answered: what it could not say at open is known now.
        if self.token_store_problem.take().is_some() {
            self.login_method = match (&api_key, &session) {
                (Some(_), _) => Some(LoginMethod::ApiKey),
                (None, Some(_)) => Some(LoginMethod::Password),
                (None, None) => None,
            };
        }
        let session = match (session, &api_key) {
            (Some(session), _) => session,
            (None, Some(_)) => Session::expired(),
            (None, None) => return Err(self.require_login("no stored session")),
        };
        Ok(SyncTicket {
            client: Arc::clone(&self.client),
            session,
            renewed: false,
            api_key,
            now: self.clock.now_unix(),
            origin: SyncOrigin {
                generation: self.generation,
                session_generation: self.session_generation,
                user_id,
            },
        })
    }

    /// Applies a sync fetched by [`SyncTicket::fetch`]: persists a renewed session, ends a
    /// session the server ended, or checks the vault against the unlocked keys and
    /// replaces the cache, all as [`Account::sync`] does.
    ///
    /// A result whose ticket was taken before the account last changed (locked, logged
    /// out, logged in again, synced, or anything else) is refused and changes nothing of
    /// the vault; sync again. Tokens it renewed are still kept when the stored session is
    /// the one they renewed, as after a lock: a server that rotates refresh tokens no
    /// longer accepts the stored one, and dropping the new one would cost a login.
    ///
    /// # Errors
    /// [`AccountError::StaleSync`] for such a result; otherwise as [`Account::sync`].
    pub fn finish_sync(&mut self, fetched: FetchedSync) -> Result<Report, AccountError> {
        let FetchedSync { origin, renewed, outcome } = fetched;
        let DownloadedVault { bytes, sync } = self.settle_fetch(&origin, renewed, outcome)?;
        self.apply_sync_response(&bytes, *sync)
    }

    /// Settles the session after network calls made without the account: keeps the session
    /// they renewed while the stored one is the one it replaces, even when the account
    /// changed since (see [`Account::finish_sync`]), and ends one the server ended. Gives
    /// what was fetched only when the account is as it was when the calls started.
    fn settle_fetch<V>(
        &mut self,
        origin: &SyncOrigin,
        renewed: Option<Session>,
        outcome: Result<V, FetchFailure>,
    ) -> Result<V, AccountError> {
        // Before the session is saved, which changes the generation this compares.
        let unchanged = self.check_sync_origin(origin);
        if origin.session_generation == self.session_generation
            && !matches!(outcome, Err(FetchFailure::SessionEnded(_)))
            && let Some(session) = &renewed
        {
            self.save_session(session)?;
        }
        // On a changed account, a session the server ended is not ended here: the next
        // sync finds out.
        unchanged?;
        outcome.map_err(|failure| match failure {
            FetchFailure::SessionEnded(reason) => self.end_session(reason),
            FetchFailure::Failed(error) => error,
        })
    }

    /// Refuses a sync result fetched for another generation of the account.
    fn check_sync_origin(&self, origin: &SyncOrigin) -> Result<(), AccountError> {
        if origin.generation == self.generation {
            return Ok(());
        }
        let received = match &self.state {
            State::LoggedOut { .. } => "the account logged out".to_owned(),
            State::Locked { index, .. } | State::Unlocked { index, .. }
                if index.user_id != origin.user_id =>
            {
                format!("the account of user id {}", index.user_id)
            }
            state => format!("the account {}, changed since", state.name()),
        };
        Err(AccountError::StaleSync { user_id: origin.user_id.clone(), received })
    }

    /// The checks and the cache replacement of a sync, on a fetched and parsed response.
    fn apply_sync_response(
        &mut self,
        bytes: &[u8],
        sync: SyncResponse,
    ) -> Result<Report, AccountError> {
        let State::Unlocked { index, vault, .. } = &self.state else {
            return Err(self.wrong_state("sync", "unlocked"));
        };
        // Opened for this sync: it unlocks the account keys of the response, which the new
        // vault seals again under a session of its own.
        let user_key = vault.keys().user_key()?;
        let known_security_state = vault.keys().security_state();
        let old = index.clone();
        if sync.profile.id != old.user_id {
            return Err(AccountError::Inconsistent {
                what: "sync profile id",
                expected: old.user_id,
                received: sync.profile.id.clone(),
            });
        }
        if old.security_stamp.is_some() && sync.profile.security_stamp != old.security_stamp {
            let error = self.end_session("the security stamp changed");
            self.lock();
            return Err(error);
        }
        // The cached email is the key a later login looks the cached KDF up by; another
        // email cached here would switch the downgrade check off. A real email change
        // rotates the security stamp, handled above, so one under the same stamp is not
        // believed.
        if !same_email(&sync.profile.email, &old.email) {
            return Err(AccountError::Inconsistent {
                what: "sync profile email",
                expected: format!("{} under an unchanged security stamp", old.email),
                received: sync.profile.email.clone(),
            });
        }
        let (kdf_record, salt, wrapped_user_key) = match sync.master_password_unlock() {
            Some(unlock) => unlock,
            None => (
                old.kdf,
                old.salt.clone(),
                sync.profile.key.clone().unwrap_or(old.wrapped_user_key),
            ),
        };
        let kdf = kdf_record.to_kdf()?;
        // A weaker KDF cached now would be the reference the next login compares prelogin
        // with, so it is refused here too; a login that accepts the change replaces it.
        let known = old.kdf.to_kdf().ok().map(|known| (known, old.salt.clone()));
        let kdf_changed = match check_kdf_change(known, kdf, &salt, KdfChange::RefuseWeaker) {
            Ok(changed) => changed,
            // A sync has no way to accept the change; a login does, so it asks for one.
            Err(AccountError::KdfAlgorithmChanged { known, offered, .. }) => {
                self.mark_login_required();
                return Err(AccountError::KdfAlgorithmChanged { known, offered, in_sync: true });
            }
            Err(AccountError::KdfDowngrade { known, offered, salt_changed, .. }) => {
                self.mark_login_required();
                return Err(AccountError::KdfDowngrade {
                    known,
                    offered,
                    salt_changed,
                    in_sync: true,
                });
            }
            Err(error) => return Err(error),
        };
        let account =
            match unlock_with_user_key(user_key, &sync.profile.account_key_record().as_wrapped()) {
                Ok(account) => account,
                Err(error) => {
                    self.lock();
                    return Err(error.into());
                }
            };
        check_security_state(known_security_state, account.security_state())?;
        let (index, vault) =
            self.replace_cache(sync, bytes, account, kdf_record, salt, wrapped_user_key)?;
        // Not `set_state`: the same unlock of the same account, so an enrolment stays good.
        self.state = State::Unlocked { index, vault: Box::new(vault), login_required: false };
        self.generation = next_generation();
        Ok(Report { warnings: kdf_warnings(kdf, kdf_changed) })
    }

    /// Deletes the cache (except the device id) and the stored tokens and API key.
    ///
    /// # Errors
    /// The first cache or token store failure; the rest is still attempted and the
    /// account is logged out either way.
    pub fn logout(&mut self) -> Result<(), AccountError> {
        // First, while the state still names the account whose system credential goes.
        let quick_unlock = self.drop_quick_unlock().map_err(AccountError::from);
        self.set_state(State::LoggedOut { reason: None });
        self.session_generation = next_generation();
        self.logout_generation = next_generation();
        self.login_method = None;
        self.token_store_problem = None;
        let results = [
            self.tokens.delete(SESSION).map_err(AccountError::from),
            self.tokens.delete(API_KEY).map_err(AccountError::from),
            self.tokens.delete(REMEMBER).map_err(AccountError::from),
            quick_unlock,
            self.cache.clear().map_err(AccountError::from),
        ];
        results.into_iter().collect()
    }

    /// Checks a login that came back from the network against what the device holds now,
    /// then replaces the cache, stores the session and unlocks. The key of an API key
    /// login is kept to renew the session; a password login removes any key an earlier
    /// login left.
    fn apply_login(&mut self, ready: ReadyLogin) -> Result<Report, AccountError> {
        let ReadyLogin {
            login:
                UnlockedLogin {
                    session,
                    bytes,
                    sync,
                    kdf_record,
                    kdf,
                    salt,
                    wrapped_user_key,
                    kdf_change,
                    prelogin_email,
                    user_key,
                    api_key,
                },
            account,
        } = ready;
        let known = self.known_account();
        if api_key.is_some() {
            check_downloaded_account(known.as_ref(), &sync.profile.id, &sync.profile.email)?;
        }
        // The ticket checked the same against what the device held when the login started;
        // a login that finished meanwhile may have cached other settings since.
        let known_kdf = match &prelogin_email {
            Some(email) => known_kdf(known.as_ref(), |known| same_email(&known.email, email)),
            None => known_kdf(known.as_ref(), |known| known.user_id == sync.profile.id),
        };
        let changed = check_kdf_change(known_kdf, kdf, &salt, kdf_change)?;
        let known_security_state = self.known_security_state(&sync.profile.id, &user_key);
        check_security_state(known_security_state, account.security_state())?;
        let (index, vault) =
            self.replace_cache(sync, &bytes, account, kdf_record, salt, wrapped_user_key)?;
        self.save_session(&session)?;
        match &api_key {
            Some(key) => self.tokens.set(API_KEY, &StoredApiKey::to_json(key)?)?,
            None => self.tokens.delete(API_KEY)?,
        }
        self.login_method =
            Some(if api_key.is_some() { LoginMethod::ApiKey } else { LoginMethod::Password });
        self.token_store_problem = None;
        self.set_state(State::Unlocked { index, vault: Box::new(vault), login_required: false });
        Ok(Report { warnings: kdf_warnings(kdf, changed) })
    }

    /// Opens the vault of `sync` and replaces the offline copy with `bytes`, the response
    /// `sync` was parsed from. Returns the new index and the vault, for the caller to unlock
    /// with.
    fn replace_cache(
        &mut self,
        sync: SyncResponse,
        bytes: &[u8],
        account: UnlockedAccount,
        kdf_record: KdfRecord,
        salt: String,
        wrapped_user_key: String,
    ) -> Result<(CacheIndex, Vault), AccountError> {
        let mut index = index_from_sync(
            self.client.server(),
            &sync,
            kdf_record,
            salt,
            wrapped_user_key,
            self.clock.now_unix(),
        );
        let vault = Vault::from_sync(sync, account, &mut self.rng)?;
        index.ssh_keys = ssh_index(&vault);
        self.cache.store(&mut index, bytes)?;
        Ok((index, vault))
    }

    /// Replaces the state; any sync fetched or enrolment started before is stale from now
    /// on.
    fn set_state(&mut self, state: State) {
        self.state = state;
        self.generation = next_generation();
        self.enrolment_generation = next_generation();
    }

    fn save_session(&mut self, session: &Session) -> Result<(), AccountError> {
        // Another sync in flight carries the session this one replaces.
        self.generation = next_generation();
        self.session_generation = next_generation();
        Ok(self.tokens.set(SESSION, &session.to_json()?)?)
    }

    /// Deletes the session and marks the account as needing a login.
    fn end_session(&mut self, reason: &str) -> AccountError {
        self.generation = next_generation();
        self.enrolment_generation = next_generation();
        self.session_generation = next_generation();
        // The session is unusable anyway; a store that fails to delete it changes nothing.
        let _ = self.tokens.delete(SESSION);
        // The server ended the session: a changed password, or a "log out all sessions",
        // which is when a stolen device's convenience unlock has to stop working too. A
        // store that fails to delete it leaves an envelope the account binding refuses
        // after a password change, and the age limit refuses after a while.
        let _ = self.drop_quick_unlock();
        self.require_login(reason)
    }

    fn require_login(&mut self, reason: &str) -> AccountError {
        self.mark_login_required();
        AccountError::LoginRequired { reason: reason.to_owned() }
    }

    /// Makes [`Account::status`] report that a login is needed; the session is kept.
    fn mark_login_required(&mut self) {
        if let State::Locked { login_required, .. } | State::Unlocked { login_required, .. } =
            &mut self.state
        {
            *login_required = true;
            self.generation = next_generation();
            self.enrolment_generation = next_generation();
        }
    }

    fn wrong_state(&self, operation: &'static str, expected: &'static str) -> AccountError {
        AccountError::WrongState { operation, expected, received: self.state.name() }
    }

    /// The cached account, which a locked and an unlocked account both hold.
    fn cached_index(&self) -> Option<&CacheIndex> {
        match &self.state {
            State::LoggedOut { .. } => None,
            State::Locked { index, .. } | State::Unlocked { index, .. } => Some(index),
        }
    }
}

/// The user key `password` opens in the cached account `index`, as an unlock opens it. Costs
/// one KDF run.
fn user_key_from(index: &CacheIndex, password: &str) -> Result<SymmetricKey, AccountError> {
    let kdf = index.kdf.to_kdf()?;
    let master_key = MasterKey::derive(password, &index.salt, &kdf)?;
    Ok(decrypt_user_key(&master_key, &index.wrapped_user_key)?)
}

/// Which account, at which point, a sync was started on.
struct SyncOrigin {
    generation: u64,
    /// The generation of the stored session the ticket took its copy of.
    session_generation: u64,
    user_id: String,
}

/// What a sync needs for its network calls, taken from the account by
/// [`Account::start_sync`]. [`SyncTicket::fetch`] runs them without the account.
///
/// It holds the session's tokens and the API key, if any, wiped when it is dropped.
pub struct SyncTicket<T> {
    client: Arc<ApiClient<T>>,
    session: Session,
    /// Whether `session` got a new access token since the ticket was taken.
    renewed: bool,
    /// The key of an API key login, to renew with when there is no refresh token or the
    /// server refuses it.
    api_key: Option<ApiKey>,
    /// The clock when the ticket was taken; the session expiry is checked and renewed
    /// against it.
    now: u64,
    origin: SyncOrigin,
}

impl<T> fmt::Debug for SyncTicket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncTicket")
            .field("client", &self.client)
            .field("user_id", &self.origin.user_id)
            .finish_non_exhaustive()
    }
}

impl<T: HttpTransport> SyncTicket<T> {
    /// Fetches the vault: renews the access token when it is about to expire, calls
    /// `GET /sync`, and after a 401 renews once and calls it again. It parses the answer
    /// but decrypts nothing, and touches neither the account nor the token store; what
    /// happened, a renewed session included, goes to [`Account::finish_sync`].
    #[must_use]
    pub fn fetch(mut self) -> FetchedSync {
        let outcome = self.download_vault();
        self.finished(outcome)
    }

    fn download_vault(&mut self) -> Result<DownloadedVault, FetchFailure> {
        let bytes = self.call(|client, token| client.sync(token))?;
        let sync = parse_sync(&bytes).map_err(|error| FetchFailure::Failed(error.into()))?;
        Ok(DownloadedVault { bytes, sync: Box::new(sync) })
    }

    /// The result to hand to the account, with the session when it was renewed.
    fn finished(self, outcome: Result<DownloadedVault, FetchFailure>) -> FetchedSync {
        let (origin, renewed) = self.into_session();
        FetchedSync { origin, renewed, outcome }
    }

    /// Which account the ticket was taken on, and the session when it was renewed.
    fn into_session(self) -> (SyncOrigin, Option<Session>) {
        (self.origin, self.renewed.then_some(self.session))
    }

    /// Runs `request` with the session's access token: renews it first when it is about to
    /// expire, and after a 401 renews it once and runs `request` again. A 401 means the
    /// server did not act on the request, so a write can be sent again too.
    fn call<V>(
        &mut self,
        request: impl Fn(&ApiClient<T>, &str) -> Result<V, ApiError>,
    ) -> Result<V, CallFailure> {
        if self.session.expires_at <= self.now.saturating_add(RENEW_MARGIN_SECONDS) {
            self.renew()?;
        }
        let mut answer = request(&self.client, self.session.access_token.as_str());
        if matches!(answer, Err(ApiError::Unauthorized)) {
            self.renew()?;
            answer = request(&self.client, self.session.access_token.as_str());
        }
        answer.map_err(|error| match error {
            ApiError::Unauthorized => {
                CallFailure::SessionEnded("the server refused a fresh access token")
            }
            error => CallFailure::Request(error),
        })
    }

    /// Gets the session a new access token with its refresh token, and with the API key
    /// when there is no refresh token or the server refuses it.
    fn renew(&mut self) -> Result<(), CallFailure> {
        let api_key = self.api_key.as_ref();
        let refreshed = match &self.session.refresh_token {
            // A dead refresh token is no reason to give up while the key can log in again.
            Some(refresh) => match self.client.refresh(refresh.as_str()) {
                Err(error) if is_refusal(&error) && api_key.is_some() => None,
                result => Some(result),
            },
            None => None,
        };
        let (result, by_key) = match (refreshed, api_key) {
            (Some(result), _) => (result, false),
            (None, Some(key)) => (self.client.login_with_api_key(key), true),
            (None, None) => {
                return Err(CallFailure::SessionEnded("the session has no way to renew"));
            }
        };
        let tokens = result.map_err(|error| match error {
            error if !is_refusal(&error) => CallFailure::Renewal(error),
            _ if by_key => CallFailure::SessionEnded("the server refused the API key"),
            _ => CallFailure::SessionEnded("the server refused to renew the session"),
        })?;
        self.session.expires_at = self.now.saturating_add(tokens.expires_in);
        self.session.access_token = PinnedToken::new(&tokens.access_token);
        // A key login replaces the session whole, so a refresh token the server no longer
        // takes is not tried again; a refresh keeps the old one unless it got a new one.
        if by_key || tokens.refresh_token.is_some() {
            self.session.refresh_token =
                tokens.refresh_token.as_deref().map(|token| PinnedToken::new(token));
        }
        self.renewed = true;
        Ok(())
    }
}

/// The result of [`SyncTicket::fetch`], to hand to [`Account::finish_sync`].
///
/// It holds the session's tokens when they were renewed, wiped when it is dropped.
pub struct FetchedSync {
    origin: SyncOrigin,
    /// The session with a new access token, to persist.
    renewed: Option<Session>,
    outcome: Result<DownloadedVault, FetchFailure>,
}

impl fmt::Debug for FetchedSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let outcome = match &self.outcome {
            Ok(_) => "fetched",
            Err(FetchFailure::SessionEnded(_)) => "session ended",
            Err(FetchFailure::Failed(_)) => "failed",
        };
        f.debug_struct("FetchedSync")
            .field("user_id", &self.origin.user_id)
            .field("renewed", &self.renewed.is_some())
            .field("outcome", &outcome)
            .finish_non_exhaustive()
    }
}

/// A sync answer: the raw bytes, for the cache, and their parse.
struct DownloadedVault {
    bytes: Zeroizing<Vec<u8>>,
    sync: Box<SyncResponse>,
}

/// Why network calls made on a [`SyncTicket`] got nothing.
#[derive(Clone)]
enum FetchFailure {
    /// The server refused the session or its renewal; the session must be ended.
    SessionEnded(&'static str),
    Failed(AccountError),
}

/// Why [`SyncTicket::call`] got no answer to its request.
enum CallFailure {
    /// As [`FetchFailure::SessionEnded`].
    SessionEnded(&'static str),
    /// The session could not be renewed, so the request was not sent, or was sent and
    /// refused with a 401.
    Renewal(ApiError),
    /// The request itself failed.
    Request(ApiError),
}

impl From<CallFailure> for FetchFailure {
    fn from(failure: CallFailure) -> Self {
        match failure {
            CallFailure::SessionEnded(reason) => Self::SessionEnded(reason),
            CallFailure::Renewal(error) | CallFailure::Request(error) => Self::Failed(error.into()),
        }
    }
}

/// Whether the token endpoint refused the credentials themselves, as opposed to failing.
const fn is_refusal(error: &ApiError) -> bool {
    matches!(error, ApiError::LoginRequired | ApiError::Unauthorized | ApiError::WrongCredentials)
}

/// An API key login halfway: the server took the key and the encrypted vault is
/// downloaded; the master password has yet to open it. From
/// [`Account::start_api_key_login`], for [`Account::finish_api_key_login`].
///
/// It holds the key, the session's tokens and the encrypted vault, all wiped when it is
/// dropped. `Debug` shows only the account.
pub struct DownloadedLogin {
    /// The personal API key that logged in, kept to renew the session; `None` for a
    /// single sign-on, whose refresh token does.
    key: Option<ApiKey>,
    session: Session,
    sync_bytes: Zeroizing<Vec<u8>>,
    email: String,
    user_id: String,
    /// The KDF, salt and master-key-wrapped user key to unlock with, from the sync or,
    /// for a server whose sync has none, from prelogin.
    kdf_record: KdfRecord,
    salt: String,
    wrapped_user_key: String,
    /// What the device held when the login started.
    known: Option<KnownAccount>,
    /// The account's logout generation when the login started.
    logout_generation: u64,
}

impl DownloadedLogin {
    /// The email of the account the key belongs to, as the server's sync names it.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Derives the master key from `password` and unlocks what the key login downloaded,
    /// without the account and without the network. The result goes to
    /// [`Account::finish_login`], which checks it again against what the device holds
    /// then and applies it. `self` stays usable for another try.
    ///
    /// A device that held another account when the login started, and a KDF weaker than
    /// the cached one, are refused here already, before the slow derivation.
    #[must_use]
    pub fn unlock(&self, password: &str, kdf_change: KdfChange) -> FetchedLogin {
        FetchedLogin::of(
            self.logout_generation,
            RememberUpdate::Keep,
            self.unlocked(password, kdf_change),
        )
    }

    fn unlocked(&self, password: &str, kdf_change: KdfChange) -> Result<ReadyLogin, AccountError> {
        check_downloaded_account(self.known.as_ref(), &self.user_id, &self.email)?;
        let kdf = self.kdf_record.to_kdf()?;
        let known = known_kdf(self.known.as_ref(), |known| known.user_id == self.user_id);
        check_kdf_change(known, kdf, &self.salt, kdf_change)?;
        let master_key = MasterKey::derive(password, &self.salt, &kdf)?;
        let user_key = decrypt_user_key(&master_key, &self.wrapped_user_key)?;
        ReadyLogin::unlock(UnlockedLogin {
            session: self.session.clone(),
            bytes: self.sync_bytes.clone(),
            sync: parse_sync(&self.sync_bytes)?,
            kdf_record: self.kdf_record,
            kdf,
            salt: self.salt.clone(),
            wrapped_user_key: self.wrapped_user_key.clone(),
            kdf_change,
            prelogin_email: None,
            user_key,
            api_key: self.key.clone(),
        })
    }
}

impl fmt::Debug for DownloadedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadedLogin").field("email", &self.email).finish_non_exhaustive()
    }
}

/// What the device held when a login started, to check the server's answers against.
#[derive(Clone)]
struct KnownAccount {
    user_id: String,
    email: String,
    /// The cached KDF and salt, when they validate.
    kdf: Option<(Kdf, String)>,
}

/// The cached KDF and salt of `known`, when `matches` says it is the account logging in.
fn known_kdf(
    known: Option<&KnownAccount>,
    matches: impl Fn(&KnownAccount) -> bool,
) -> Option<(Kdf, String)> {
    known.filter(|known| matches(known)).and_then(|known| known.kdf.clone())
}

/// Refuses an API key login of `user_id` (`email`) on a device that holds another
/// account: a logout comes first.
fn check_downloaded_account(
    known: Option<&KnownAccount>,
    user_id: &str,
    email: &str,
) -> Result<(), AccountError> {
    match known {
        Some(known) if known.user_id != user_id => Err(AccountError::Inconsistent {
            what: "downloaded account",
            expected: format!("{}, the account on this device; log out first", known.email),
            received: email.to_owned(),
        }),
        _ => Ok(()),
    }
}

/// What a login needs from the account, taken by [`Account::start_login`]. Its methods
/// make the network calls and derive the keys without the account.
///
/// It holds the remember token of an earlier login, if any, wiped when it is dropped.
pub struct LoginTicket<T> {
    client: Arc<ApiClient<T>>,
    /// The clock when the ticket was taken; a new session expires counting from it.
    now: u64,
    known: Option<KnownAccount>,
    remembered: Option<Zeroizing<String>>,
    /// The account's logout generation when the ticket was taken.
    logout_generation: u64,
}

impl<T> fmt::Debug for LoginTicket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginTicket").field("client", &self.client).finish_non_exhaustive()
    }
}

impl<T: HttpTransport> LoginTicket<T> {
    /// Prelogin, refused when it offers less than the minimum or, against what the device
    /// held for the same email, a downgrade; for an email the device does not know, below
    /// the recommended settings. Returns the KDF and the salt.
    fn checked_prelogin(
        &self,
        email: &str,
        kdf_change: KdfChange,
    ) -> Result<(Kdf, String), AccountError> {
        let prelogin = self.client.prelogin(email)?;
        let salt = prelogin.salt.unwrap_or_else(|| email.to_owned());
        let known = known_kdf(self.known.as_ref(), |known| same_email(&known.email, email));
        check_first_login_kdf(known.is_some(), prelogin.kdf, kdf_change)?;
        check_kdf_change(known, prelogin.kdf, &salt, kdf_change)?;
        // The prelogin KDF is the one that protects the hash on the wire.
        Ok((prelogin.kdf, salt))
    }

    /// Asks the server to email a two-factor code, as [`Account::send_two_factor_email`]
    /// does, without the account.
    ///
    /// # Errors
    /// As [`Account::send_two_factor_email`].
    pub fn send_two_factor_email(
        &self,
        email: &str,
        password: &str,
        kdf_change: KdfChange,
    ) -> Result<(), AccountError> {
        let (kdf, salt) = self.checked_prelogin(email, kdf_change)?;
        let master_key = MasterKey::derive(password, &salt, &kdf)?;
        let hash = master_key.server_password_hash(password);
        Ok(self.client.send_email_login_code(email, &hash)?)
    }

    /// The network half of [`Account::login_with_password`]: prelogin and its checks, the
    /// key derivation, the token grant and the download, then the unlock of what came
    /// down. Nothing on the device changes; hand the result to [`Account::finish_login`],
    /// which reports what went wrong.
    #[must_use]
    pub fn login_with_password(
        self,
        email: &str,
        password: &str,
        second_factor: Option<SecondFactor>,
        kdf_change: KdfChange,
    ) -> FetchedLogin {
        let mut remember = RememberUpdate::Keep;
        let outcome =
            self.fetch_password_login(email, password, second_factor, kdf_change, &mut remember);
        FetchedLogin::of(self.logout_generation, remember, outcome)
    }

    /// [`LoginTicket::login_with_password`], with what the token store should do with the
    /// remember token set in `remember` whatever the outcome.
    fn fetch_password_login(
        &self,
        email: &str,
        password: &str,
        second_factor: Option<SecondFactor>,
        kdf_change: KdfChange,
        remember: &mut RememberUpdate,
    ) -> Result<ReadyLogin, AccountError> {
        let (prelogin_kdf, prelogin_salt) = self.checked_prelogin(email, kdf_change)?;
        let master_key = MasterKey::derive(password, &prelogin_salt, &prelogin_kdf)?;
        let hash = master_key.server_password_hash(password);

        let remembered = self.remembered.clone().filter(|_| second_factor.is_none());
        let factor = second_factor.or_else(|| remembered.clone().map(SecondFactor::RememberToken));
        let tokens = match self.client.login_with_password(email, &hash, factor.as_ref()) {
            Err(error @ ApiError::TwoFactorRequired { .. }) => {
                if let Some(refused) = remembered {
                    *remember = RememberUpdate::Forget(refused);
                }
                return Err(error.into());
            }
            result => result?,
        };
        if let Some(token) = &tokens.remember_token {
            *remember = RememberUpdate::Store(token.clone());
        }
        let session = Session::new(tokens, self.now);
        let bytes = self.client.sync(session.access_token.as_str())?;
        let sync = parse_sync(&bytes)?;
        let (kdf_record, salt, wrapped_user_key) = match sync.master_password_unlock() {
            Some(unlock) => unlock,
            None => (KdfRecord::from_kdf(prelogin_kdf), prelogin_salt.clone(), profile_key(&sync)?),
        };
        let kdf = kdf_record.to_kdf()?;
        // The hash already went out under the prelogin KDF. A sync that names another one
        // means the server told two stories; re-deriving with the second would hide that.
        if prelogin_kdf != kdf || !same_salt(&prelogin_salt, &salt) {
            let salt_note = if same_salt(&prelogin_salt, &salt) { "" } else { ", another salt" };
            return Err(AccountError::Inconsistent {
                what: "sync KDF",
                expected: format!("the KDF and salt prelogin offered ({prelogin_kdf})"),
                received: format!("{kdf}{salt_note}; the server gave two different answers"),
            });
        }
        let user_key = decrypt_user_key(&master_key, &wrapped_user_key)?;
        ReadyLogin::unlock(UnlockedLogin {
            session,
            bytes,
            sync,
            kdf_record,
            kdf,
            salt,
            wrapped_user_key,
            kdf_change,
            prelogin_email: Some(email.to_owned()),
            user_key,
            api_key: None,
        })
    }

    /// The first half of a login with a personal API key, as
    /// [`Account::start_api_key_login`] does, without the account.
    ///
    /// # Errors
    /// As [`Account::start_api_key_login`]; [`AccountError::Inconsistent`] for a sync that
    /// carries no wrapped user key.
    pub fn start_api_key_login(self, key: ApiKey) -> Result<DownloadedLogin, AccountError> {
        let tokens = self.client.login_with_api_key(&key)?;
        self.download(tokens, Some(key))
    }

    /// Starts a single sign-on: asks the server for the address the browser has to
    /// open, which comes back to `redirect_uri`. `organization` is the organization's
    /// SSO identifier; see [`ApiClient::sso_authorize_url`].
    ///
    /// # Errors
    /// The server errors of [`ApiClient::sso_authorize_url`].
    pub fn start_sso_login(
        self,
        organization: Option<&str>,
        redirect_uri: String,
    ) -> Result<SsoSignIn<T>, AccountError> {
        let attempt = SsoAttempt::generate()?;
        let authorize_url = self.client.sso_authorize_url(&attempt, organization, &redirect_uri)?;
        Ok(SsoSignIn { ticket: self, attempt, redirect_uri, authorize_url })
    }

    /// Downloads the encrypted vault of the session `tokens` opened, for the master
    /// password to unlock.
    fn download(
        &self,
        tokens: Tokens,
        key: Option<ApiKey>,
    ) -> Result<DownloadedLogin, AccountError> {
        let session = Session::new(tokens, self.now);
        let sync_bytes = self.client.sync(session.access_token.as_str())?;
        let sync = parse_sync(&sync_bytes)?;
        let (kdf_record, salt, wrapped_user_key) = match sync.master_password_unlock() {
            Some(unlock) => unlock,
            // An older server's sync names no KDF; prelogin does. Asked now, the master
            // password needs no network.
            None => {
                // An account that signs in only through its organization has no
                // master password, so nothing here could open its vault. Vaultwarden
                // sends its key as empty text.
                let key = sync.profile.key.clone().filter(|key| !key.is_empty());
                let wrapped = key.ok_or_else(|| AccountError::Inconsistent {
                    what: "downloaded account",
                    expected: "an account with a master password".into(),
                    received: "one without, as with trusted devices or Key Connector, \
                                   which chaveiro cannot open"
                        .into(),
                })?;
                let answer = self.client.prelogin(&sync.profile.email)?;
                let salt = answer.salt.unwrap_or_else(|| sync.profile.email.clone());
                (KdfRecord::from_kdf(answer.kdf), salt, wrapped)
            }
        };
        let profile = sync.profile;
        Ok(DownloadedLogin {
            key,
            session,
            sync_bytes,
            email: profile.email,
            user_id: profile.id,
            kdf_record,
            salt,
            wrapped_user_key,
            known: self.known.clone(),
            logout_generation: self.logout_generation,
        })
    }
}

/// A single sign-on waiting for the browser. From [`LoginTicket::start_sso_login`].
///
/// It holds the PKCE verifier. `Debug` shows nothing of it.
pub struct SsoSignIn<T> {
    ticket: LoginTicket<T>,
    attempt: SsoAttempt,
    redirect_uri: String,
    authorize_url: String,
}

impl<T: HttpTransport> SsoSignIn<T> {
    /// The address the browser has to open.
    #[must_use]
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    /// The `state` the redirect back must carry.
    #[must_use]
    pub fn state(&self) -> &str {
        self.attempt.state()
    }

    /// Trades the code the browser brought back for a session, and downloads the
    /// encrypted vault. After [`ApiError::TwoFactorRequired`] the same code goes again
    /// with the second factor.
    ///
    /// # Errors
    /// As [`ApiClient::login_with_sso_code`]; [`AccountError::Inconsistent`] for an
    /// account with no master password; a sync that cannot be read.
    pub fn redeem(
        &self,
        code: &str,
        second_factor: Option<&SecondFactor>,
    ) -> Result<DownloadedLogin, AccountError> {
        let tokens = self.ticket.client.login_with_sso_code(
            &self.attempt,
            code,
            &self.redirect_uri,
            second_factor,
        )?;
        self.ticket.download(tokens, None)
    }
}

impl<T> fmt::Debug for SsoSignIn<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsoSignIn").finish_non_exhaustive()
    }
}

/// The master-key-wrapped user key of a sync whose `userDecryption` names none.
fn profile_key(sync: &SyncResponse) -> Result<String, AccountError> {
    sync.profile.key.clone().ok_or_else(|| AccountError::Inconsistent {
        what: "sync profile key",
        expected: "the master-key-wrapped user key".into(),
        received: "none".into(),
    })
}

/// What [`Account::finish_login`] does with the two-factor remember token.
enum RememberUpdate {
    Keep,
    /// The server refused this one: delete it, if it is still the stored one.
    Forget(Zeroizing<String>),
    /// The server issued this one.
    Store(Zeroizing<String>),
}

/// A login back from the network and unlocked, for [`Account::finish_login`]. From
/// [`LoginTicket::login_with_password`] or [`DownloadedLogin::unlock`].
///
/// It holds the session's tokens, the remember token, the API key and the unlocked keys,
/// all wiped when it is dropped. `Debug` shows only whether it got that far.
pub struct FetchedLogin {
    /// The account's logout generation when the login started.
    logout_generation: u64,
    remember: RememberUpdate,
    outcome: Result<Box<ReadyLogin>, AccountError>,
}

impl FetchedLogin {
    fn of(
        logout_generation: u64,
        remember: RememberUpdate,
        outcome: Result<ReadyLogin, AccountError>,
    ) -> Self {
        Self { logout_generation, remember, outcome: outcome.map(Box::new) }
    }
}

impl fmt::Debug for FetchedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedLogin").field("ready", &self.outcome.is_ok()).finish_non_exhaustive()
    }
}

/// A login's download and the user key the master password opened.
struct UnlockedLogin {
    session: Session,
    /// The sync as received, for the cache, and its parse.
    bytes: Zeroizing<Vec<u8>>,
    sync: SyncResponse,
    kdf_record: KdfRecord,
    kdf: Kdf,
    salt: String,
    wrapped_user_key: String,
    kdf_change: KdfChange,
    /// The email a password login sent to prelogin, which the cached KDF is looked up by;
    /// an API key login looks it up by the sync's user id.
    prelogin_email: Option<String>,
    /// Kept to open the keys a locked device cached, for their security state.
    user_key: SymmetricKey,
    api_key: Option<ApiKey>,
}

/// A login with everything done but the checks against what the device holds.
struct ReadyLogin {
    login: UnlockedLogin,
    account: UnlockedAccount,
}

impl ReadyLogin {
    /// Opens the account keys of the sync with the user key, the slow part of an unlock
    /// that needs nothing from the device.
    fn unlock(login: UnlockedLogin) -> Result<Self, AccountError> {
        let account = unlock_with_user_key(
            login.user_key.duplicate(),
            &login.sync.profile.account_key_record().as_wrapped(),
        )?;
        Ok(Self { login, account })
    }
}

/// Salts compare as the KDF uses them: trimmed and lowercased.
fn same_salt(first: &str, second: &str) -> bool {
    first.trim().to_lowercase() == second.trim().to_lowercase()
}

/// Emails compare without case or surrounding blanks.
fn same_email(first: &str, second: &str) -> bool {
    same_salt(first, second)
}

/// Checks `offered` and `salt` against the `known` KDF and salt of the same account.
/// Returns whether they changed in a way that was accepted: an upgrade with the same salt,
/// or anything when `kdf_change` accepts it.
///
/// # Errors
/// Unless accepted: [`AccountError::KdfAlgorithmChanged`] for another algorithm, and
/// [`AccountError::KdfDowngrade`] for weaker settings or another salt. Both say they come
/// from a login; `sync()` marks its own.
fn check_kdf_change(
    known: Option<(Kdf, String)>,
    offered: Kdf,
    salt: &str,
    kdf_change: KdfChange,
) -> Result<bool, AccountError> {
    let Some((known, known_salt)) = known else { return Ok(false) };
    let salt_changed = !same_salt(&known_salt, salt);
    match (offered.compare_with(&known), salt_changed, kdf_change) {
        (KdfComparison::Same, false, _) => Ok(false),
        (KdfComparison::Stronger, false, _) | (_, _, KdfChange::AcceptAny) => Ok(true),
        (KdfComparison::DifferentAlgorithm, _, KdfChange::RefuseWeaker) => {
            Err(AccountError::KdfAlgorithmChanged { known, offered, in_sync: false })
        }
        _ => Err(AccountError::KdfDowngrade { known, offered, salt_changed, in_sync: false }),
    }
}

/// Refuses `offered` below the recommended settings when the device knows no settings for
/// the account, unless `kdf_change` accepts them. A known account that keeps its settings
/// only gets the warning: the user saw it at the first login.
///
/// # Errors
/// [`AccountError::KdfWeakAtFirstLogin`].
fn check_first_login_kdf(
    known: bool,
    offered: Kdf,
    kdf_change: KdfChange,
) -> Result<(), AccountError> {
    if !known && offered.is_below_recommended() && kdf_change == KdfChange::RefuseWeaker {
        return Err(AccountError::KdfWeakAtFirstLogin { offered });
    }
    Ok(())
}

fn kdf_warnings(kdf: Kdf, changed: bool) -> Vec<AccountWarning> {
    let mut warnings = Vec::new();
    if let Kdf::Pbkdf2 { iterations } = kdf
        && kdf.is_below_recommended()
    {
        warnings.push(AccountWarning::KdfBelowRecommended { iterations });
    }
    if changed {
        warnings.push(AccountWarning::KdfChanged);
    }
    warnings
}

/// Refuses a security state older than `known`, the last one this device verified for
/// the account, and none at all where one was verified. The server could otherwise hand
/// back an older state the account did sign, and what the newer version turned on would
/// quietly turn off. No `known` state, nothing to compare: any state passes.
fn check_security_state(
    known: Option<SecurityState>,
    received: Option<SecurityState>,
) -> Result<(), AccountError> {
    let Some(known) = known else {
        return Ok(());
    };
    match received {
        Some(received) if received.version() >= known.version() => Ok(()),
        received => Err(AccountError::Inconsistent {
            what: "security state",
            expected: format!(
                "version {} or later, the last one verified on this device",
                known.version()
            ),
            received: received.map_or_else(
                || "none: an account without signatures".to_owned(),
                |received| format!("version {}", received.version()),
            ),
        }),
    }
}

fn index_from_sync(
    server: &ServerUrl,
    sync: &SyncResponse,
    kdf: KdfRecord,
    salt: String,
    wrapped_user_key: String,
    now: u64,
) -> CacheIndex {
    CacheIndex {
        format: FORMAT,
        server: server.as_str().to_owned(),
        email: sync.profile.email.clone(),
        user_id: sync.profile.id.clone(),
        kdf,
        salt,
        wrapped_user_key,
        account_keys: sync.profile.account_key_record(),
        security_stamp: sync.profile.security_stamp.clone(),
        last_sync: now,
        sync_file: String::new(),
        sync_sha256: String::new(),
        ssh_keys: Vec::new(),
    }
}

/// The SSH key items of `vault` as the index keeps them. Deleted items are left out.
fn ssh_index(vault: &Vault) -> Vec<CachedSshKey> {
    vault
        .items()
        .filter(|item| !item.deleted)
        .filter_map(|item| {
            let ssh = item.ssh_key.as_ref()?;
            Some(CachedSshKey {
                id: item.id.clone(),
                name: item.name.clone(),
                public_key: ssh.public_key.clone(),
                fingerprint: ssh.fingerprint.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
