// SPDX-License-Identifier: GPL-3.0-or-later

//! The real vault behind [`VaultAccount`]: the client of `chaveiro-vault`, its offline copy
//! in the cache directory and its tokens in the system's credential store.

use std::collections::BTreeMap;
use std::path::Path;

use chaveiro_core::policy::{Gate, KeyPolicy, PolicyOverride};
use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::credentials::{CredentialStore, MAX_SECRET_LENGTH};
use chaveiro_vault::account::{
    Account, AccountError, AccountStatus, AccountWarning, DerivedPasswordCheck, DerivedUnlock,
    DownloadedLogin, EnabledQuickUnlock, FetchedAttachment, FetchedSync, FetchedWrite,
    FolderChange, ImportCipher, KdfChange, LoginMethod, PastPassword, QuickUnlockAttempt,
    QuickUnlockError, QuickUnlockForget, QuickUnlockKeyProvider, QuickUnlockLimits,
    QuickUnlockStatus, Report, SsoSignIn, SystemClock, SystemRng, TokenStore, TokenStoreError,
    VaultWrite, check_editable, check_new_item, check_restorable, check_trashable, system_rng,
};
use chaveiro_vault::api::{
    ApiError, ApiKey, SecondFactor, SecurityKeyChallenge, ServerUrl, TwoFactorProvider,
    UreqTransport,
};
use chaveiro_vault::crypto::CryptoError;
use chaveiro_vault::model::{
    CardSummary, Folder, IdentitySummary, ItemSummary, ItemType, SecretField, Vault,
    VaultError as ModelError,
};
use zeroize::Zeroizing;

use super::transfer::ImportedItem;
use super::{
    BrowserSignIn, ChosenFolder, ClosedVault, CodeRequest, CollectionListing, DerivedPassword,
    DownloadUnlock, EditableItem, FetchedLogin, FetchedVault, FolderListing, FolderWrite,
    ItemExtras, KeyDerive, LoginCode, LoginError, LoginStep, PasswordDerive, PasswordFinishError,
    PendingLogin, QuickUnlockEnrolment, QuickUnlockFailure, QuickUnlockHandoff, QuickUnlockPrompt,
    RevealedSecret, SentWrite, SsoStart, SyncError, VaultAccount, VaultError, VaultFetch,
    VaultItem, VaultLogin, VaultQuickUnlocking, VaultSshKey, VaultState, VaultSync, VaultWarning,
    VaultWriting, WriteDone, WriteError, WriteSend, foreign_derivation,
};

/// Most parts one token is stored in: 40 KiB, several times the largest session a server
/// issues.
const MAX_TOKEN_PARTS: usize = 16;

/// Writes of one token before one that does not read back whole is an error.
const TOKEN_WRITE_ATTEMPTS: usize = 3;

/// The vault client's tokens in the system's credential store.
///
/// A credential holds at most [`MAX_SECRET_LENGTH`] bytes, the limit of Windows Credential
/// Manager, and a session with a long access token is larger. So a token is stored in
/// numbered parts, `vault.<copy>.<name>.0`, `vault.<copy>.<name>.1` and so on, behind a
/// first line that says how long the whole is. A token whose parts do not add up to that
/// length was written halfway; it reads as absent, which costs the user a login and
/// nothing else.
///
/// `<copy>` names the offline copy the tokens were issued for, after the directory that
/// holds it. Credential Manager is one store per user, so without it two daemons that
/// run with directories of their own would share a session and log each other out.
pub struct CredentialTokenStore {
    credentials: Box<dyn CredentialStore>,
    copy: String,
}

/// A name for `directory` that is the same on every run and fits a credential name:
/// 64-bit FNV-1a over the path as it was given, in hexadecimal. It tells directories
/// apart; it protects nothing.
fn copy_name(directory: &Path) -> String {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let hash = directory
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .fold(OFFSET_BASIS, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(PRIME));
    format!("{hash:016x}")
}

impl std::fmt::Debug for CredentialTokenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialTokenStore").finish_non_exhaustive()
    }
}

impl CredentialTokenStore {
    /// Keeps in `credentials` the tokens of the offline copy in `cache_directory`.
    #[must_use]
    pub fn new(credentials: Box<dyn CredentialStore>, cache_directory: &Path) -> Self {
        Self { credentials, copy: copy_name(cache_directory) }
    }

    fn part_name(&self, name: &str, part: usize) -> String {
        format!("vault.{}.{name}.{part}", self.copy)
    }
}

fn store_error(error: &std::io::Error) -> TokenStoreError {
    TokenStoreError { detail: error.to_string() }
}

impl TokenStore for CredentialTokenStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
        // Sized for the longest token: a buffer that grew would free the parts it held
        // unwiped.
        let mut stored = Zeroizing::new(Vec::with_capacity(MAX_TOKEN_PARTS * MAX_SECRET_LENGTH));
        for part in 0..MAX_TOKEN_PARTS {
            let found = self
                .credentials
                .get(&self.part_name(name, part))
                .map_err(|error| store_error(&error))?;
            let Some(bytes) = found else { break };
            stored.extend_from_slice(bytes.expose());
        }
        // The first line is the length of what follows it.
        let mut lines = stored.splitn(2, |&byte| byte == b'\n');
        let (Some(length_line), Some(value)) = (lines.next(), lines.next()) else {
            return Ok(None);
        };
        let declared =
            std::str::from_utf8(length_line).ok().and_then(|digits| digits.parse::<usize>().ok());
        if declared != Some(value.len()) {
            return Ok(None);
        }
        Ok(Some(Zeroizing::new(value.to_vec())))
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        let mut framed = Zeroizing::new(format!("{}\n", value.len()).into_bytes());
        framed.extend_from_slice(value);
        let parts: Vec<&[u8]> = framed.chunks(MAX_SECRET_LENGTH).collect();
        if parts.len() > MAX_TOKEN_PARTS {
            return Err(TokenStoreError {
                detail: format!(
                    "(token {name}): expected at most {} bytes | received: {} bytes",
                    MAX_TOKEN_PARTS * MAX_SECRET_LENGTH,
                    framed.len()
                ),
            });
        }
        let mut found = String::new();
        for _ in 0..TOKEN_WRITE_ATTEMPTS {
            self.write_parts(name, &parts)?;
            // The store reads back each part as it writes it, but a part written first can
            // still be lost to another process while the later ones go in: read back the
            // token as a whole, every part of it.
            match self.get(name)? {
                Some(stored) if stored.as_slice() == value => return Ok(()),
                Some(stored) => found = format!("{} other bytes", stored.len()),
                None => found = "no complete token".to_owned(),
            }
        }
        Err(TokenStoreError {
            detail: format!(
                "(token {name}): expected its {} bytes in {} parts to read back | received: \
                 {found} after {TOKEN_WRITE_ATTEMPTS} writes",
                value.len(),
                parts.len()
            ),
        })
    }

    fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
        // Every part is tried, not only up to the first gap: a write that stopped halfway
        // may have left one.
        for part in 0..MAX_TOKEN_PARTS {
            self.credentials
                .delete(&self.part_name(name, part))
                .map_err(|error| store_error(&error))?;
        }
        Ok(())
    }
}

impl CredentialTokenStore {
    /// Writes `parts` as token `name`, and removes the parts a longer token left behind.
    fn write_parts(&self, name: &str, parts: &[&[u8]]) -> Result<(), TokenStoreError> {
        for (part, bytes) in parts.iter().enumerate() {
            self.credentials
                .set(&self.part_name(name, part), bytes)
                .map_err(|error| store_error(&error))?;
        }
        // A shorter token than the one before leaves parts behind.
        for part in parts.len()..MAX_TOKEN_PARTS {
            let removed = self
                .credentials
                .delete(&self.part_name(name, part))
                .map_err(|error| store_error(&error))?;
            if !removed {
                break;
            }
        }
        Ok(())
    }
}

/// The state of the client's account, in the daemon's terms.
fn vault_state(status: AccountStatus) -> VaultState {
    match status {
        AccountStatus::LoggedOut { reason } => VaultState::LoggedOut { reason },
        AccountStatus::Locked { email, login_required } => {
            VaultState::Locked { email, login_required }
        }
        AccountStatus::Unlocked { email, login_required } => {
            VaultState::Unlocked { email, login_required }
        }
    }
}

/// The warnings of a client's report, in the daemon's terms. One the daemon does not know
/// yet is left out rather than shown as something vague.
fn vault_warnings(report: Report) -> Vec<VaultWarning> {
    report
        .warnings
        .into_iter()
        .filter_map(|warning| match warning {
            AccountWarning::KdfBelowRecommended { iterations } => {
                Some(VaultWarning::KdfBelowRecommended { iterations })
            }
            AccountWarning::KdfChanged => Some(VaultWarning::KdfChanged),
            _ => None,
        })
        .collect()
}

/// A client error, in the daemon's terms. The client's errors never carry a secret, so
/// their text can be shown and logged.
fn vault_error(error: &AccountError) -> VaultError {
    match error {
        AccountError::Crypto(CryptoError::WrongPassword) => VaultError::WrongPassword,
        other => VaultError::Unavailable(other.to_string()),
    }
}

/// Why the finish of a password derivation applied nothing, in the daemon's terms.
fn password_finish_error(error: &AccountError) -> PasswordFinishError {
    match error {
        AccountError::PasswordSuperseded { received } => {
            PasswordFinishError::Superseded(received.clone())
        }
        other => PasswordFinishError::Refused(vault_error(other)),
    }
}

/// A quick unlock error, in the daemon's terms: what happened to the envelope decides
/// what the user is told to do next.
fn quick_unlock_failure(error: &AccountError) -> QuickUnlockFailure {
    match error {
        AccountError::Crypto(CryptoError::WrongPassword) => QuickUnlockFailure::WrongPassword,
        AccountError::QuickUnlock(QuickUnlockError::Cancelled) => QuickUnlockFailure::Cancelled,
        AccountError::QuickUnlock(QuickUnlockError::NotEnrolled) => QuickUnlockFailure::NotEnrolled,
        AccountError::QuickUnlock(QuickUnlockError::Invalidated { .. }) => {
            QuickUnlockFailure::Invalidated(error.to_string())
        }
        AccountError::QuickUnlock(QuickUnlockError::Superseded { .. }) => {
            QuickUnlockFailure::Superseded(error.to_string())
        }
        AccountError::QuickUnlock(QuickUnlockError::Expired { max_age_seconds }) => {
            QuickUnlockFailure::Expired { max_age_seconds: *max_age_seconds }
        }
        other => QuickUnlockFailure::Unavailable(other.to_string()),
    }
}

/// A half of a quick unlock handed to the other half of another account. The service
/// pairs them, so this does not happen; it is refused rather than guessed at.
fn foreign_handoff() -> QuickUnlockFailure {
    QuickUnlockFailure::Unavailable(
        "(quick unlock result): expected the result of this account's own prompt | received: \
         one from another kind of account"
            .to_owned(),
    )
}

/// What a request that needs an unlocked vault gets from a locked one.
fn locked(what: &str) -> VaultError {
    VaultError::Unavailable(format!("({what}): expected an unlocked vault | received: locked"))
}

/// The name of folder `folder_id` among `folders`. A folder that is gone, or whose name
/// did not decrypt, is no folder rather than an empty one.
fn folder_name(folder_id: Option<&str>, folders: &[Folder]) -> Option<String> {
    folders
        .iter()
        .find(|folder| Some(folder.id.as_str()) == folder_id)
        .map(|folder| folder.name.clone())
        .filter(|name| !name.is_empty())
}

/// The folder of `folders` called `name`, as a write names one. The account has no way to
/// make a folder here, so a name none has is refused with the names there are. Bitwarden
/// lets several folders share a name and the server's order decides which comes first, so
/// a name more than one has is refused too, with how many.
fn folder_named(name: &str, folders: &[Folder]) -> Result<ChosenFolder, WriteError> {
    let mut named = folders.iter().filter(|folder| folder.name == name);
    if let Some(folder) = named.next() {
        let others = named.count();
        if others > 0 {
            return Err(WriteError::AmbiguousFolder(format!(
                "(folder {name:?}): expected a name that one folder has | received: {} folders \
                 with it; rename all but one in the web vault first",
                others + 1
            )));
        }
        return Ok(ChosenFolder { id: folder.id.clone(), name: folder.name.clone() });
    }
    let known: Vec<String> = folders
        .iter()
        .filter(|folder| !folder.name.is_empty())
        .map(|folder| format!("{:?}", folder.name))
        .collect();
    Err(WriteError::Refused(format!(
        "(folder {name:?}): expected one of the vault's folders, {} | received: a name none \
         has; make the folder in the web vault first",
        if known.is_empty() { "none so far".to_owned() } else { known.join(" | ") }
    )))
}

/// The policy an SSH key item is served under: the one it carries, and for an item with
/// the master password re-prompt the master password for every signature, with no burst.
fn served_policy(carried: &KeyPolicy, reprompt: bool) -> KeyPolicy {
    if !reprompt {
        return carried.clone();
    }
    carried.tightened_by(&PolicyOverride {
        gate: Some(Gate::Master),
        burst: Some(false),
        ..PolicyOverride::default()
    })
}

/// The policy SSH key `item` of `vault` is served under, in the trash or not. `None` for an
/// item that is no SSH key.
fn item_policy(vault: &Vault, item: &ItemSummary) -> Option<KeyPolicy> {
    let ssh_key = item.ssh_key.as_ref()?;
    Some(served_policy(&ssh_key.policy, vault.asks_reprompt(&item.id)))
}

/// SSH key item `item_id` in the trash of `vault`, with the policy a restore would serve it
/// under. `None` for an item outside the trash and for one that is no SSH key.
fn trashed_key(vault: &Vault, item_id: &str) -> Option<VaultSshKey> {
    let item = vault.item(item_id).filter(|item| item.deleted)?;
    Some(VaultSshKey {
        id: item.id.clone(),
        name: item.name.clone(),
        public_key: item.ssh_key.as_ref()?.public_key.clone(),
        policy: item_policy(vault, item),
    })
}

/// An item of the client's vault, in the daemon's terms: what a list shows. `folders` are
/// the vault's folders, to name the item's own.
fn vault_item(vault: &Vault, summary: &ItemSummary, folders: &[Folder]) -> VaultItem {
    let ssh_key = summary.ssh_key.as_ref();
    let folder = folder_name(summary.folder_id.as_deref(), folders);
    // The checks the account makes when a write starts, so a write it would refuse is
    // refused before the user is asked about it.
    let refusal = |checked: Result<(), AccountError>| checked.err().map(|error| error.to_string());
    VaultItem {
        id: summary.id.clone(),
        name: summary.name.clone(),
        item_type: summary.item_type,
        subtitle: summary.subtitle.clone(),
        // A login's subtitle is its user name; other kinds put something else there.
        username: summary.subtitle.clone().filter(|_| summary.item_type == ItemType::Login),
        uris: summary.uris.clone(),
        uri_matches: summary.uri_matches.clone(),
        public_key: ssh_key.and_then(|key| key.public_key.clone()),
        fingerprint: ssh_key.and_then(|key| key.fingerprint.clone()),
        custom_fields: summary.fields.clone(),
        favorite: summary.favorite,
        folder,
        stored_secrets: summary.stored_secrets.clone(),
        organization_id: summary.organization_id.clone(),
        organization: summary
            .organization_id
            .as_deref()
            .map(|id| vault.organization_name(id).unwrap_or(id).to_owned()),
        edit_refusal: refusal(check_editable(vault, &summary.id)),
        trash_refusal: refusal(check_trashable(vault, &summary.id)),
        restore_refusal: refusal(check_restorable(vault, &summary.id)),
        card: summary.card.as_ref().map(listed_card),
        identity: summary.identity.as_ref().map(listed_identity),
        reprompt: vault.asks_reprompt(&summary.id),
        password_hidden: vault.hides_password(&summary.id),
        unreadable: None,
        attachments: vault
            .attachments(&summary.id)
            .into_iter()
            .map(|held| chaveiro_proto::VaultAttachment {
                id: held.id,
                name: held.name,
                size: held.size,
            })
            .collect(),
    }
}

/// What a listing says of a card: its plain fields, never the number or the code. The
/// last four digits stay in the subtitle.
fn listed_card(card: &CardSummary) -> chaveiro_proto::VaultListedCard {
    chaveiro_proto::VaultListedCard {
        cardholder_name: card.cardholder_name.clone(),
        brand: card.brand.clone(),
        exp_month: card.exp_month.clone(),
        exp_year: card.exp_year.clone(),
    }
}

/// What a listing says of an identity: its plain fields. The summary holds no number.
fn listed_identity(identity: &IdentitySummary) -> chaveiro_proto::VaultListedIdentity {
    chaveiro_proto::VaultListedIdentity {
        title: identity.title.clone(),
        first_name: identity.first_name.clone(),
        middle_name: identity.middle_name.clone(),
        last_name: identity.last_name.clone(),
        username: identity.username.clone(),
        company: identity.company.clone(),
        email: identity.email.clone(),
        phone: identity.phone.clone(),
        address1: identity.address1.clone(),
        address2: identity.address2.clone(),
        address3: identity.address3.clone(),
        city: identity.city.clone(),
        state: identity.state.clone(),
        postal_code: identity.postal_code.clone(),
        country: identity.country.clone(),
    }
}

/// The content of item `item_id` of `vault` as an edit starts from it, by the item's type.
fn editable_content(vault: &Vault, item_id: &str) -> Result<EditableItem, ModelError> {
    let item_type = vault.item(item_id).map(|item| item.item_type);
    Ok(match item_type {
        Some(ItemType::SecureNote) => EditableItem::Note(vault.note_item(item_id)?),
        Some(ItemType::Card) => EditableItem::Card(vault.card_item(item_id)?),
        Some(ItemType::Identity) => EditableItem::Identity(Box::new(vault.identity_item(item_id)?)),
        // What a move carries beside the key. An edit of it is refused before this is read.
        Some(ItemType::SshKey) => EditableItem::SshKey(vault.ssh_key_parts(item_id)?),
        // A login, and anything else, whose refusal reading it as a login names.
        _ => EditableItem::Login(vault.login_item(item_id)?),
    })
}

/// One account on one server, through the vault client.
pub struct ClientAccount {
    account: Account<UreqTransport, CredentialTokenStore, SystemClock, SystemRng>,
}

impl std::fmt::Debug for ClientAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAccount").field("state", &self.state()).finish_non_exhaustive()
    }
}

impl ClientAccount {
    /// Opens the account of `server` whose offline copy lives in `cache_directory`
    /// (created when missing), with its tokens in `credentials`. Nothing is sent: an
    /// account that was logged in before opens locked.
    ///
    /// # Errors
    ///
    /// [`VaultError::Unavailable`] for a server URL the client refuses, such as plain
    /// HTTP to another machine, and for a cache directory that cannot be created.
    pub fn open(
        server: &str,
        cache_directory: &Path,
        credentials: Box<dyn CredentialStore>,
    ) -> Result<Self, VaultError> {
        let server =
            ServerUrl::parse(server).map_err(|error| VaultError::Unavailable(error.to_string()))?;
        let account = Account::open(
            UreqTransport::new(),
            server,
            cache_directory,
            CredentialTokenStore::new(credentials, cache_directory),
            SystemClock,
            system_rng(),
        )
        .map_err(|error| vault_error(&error))?;
        Ok(Self { account })
    }

    /// Has `forget` called with the credential id whenever the account drops a quick
    /// unlock envelope it held: at logout, at the end of the server session, and when the
    /// envelope stops opening.
    pub fn on_quick_unlock_dropped(&mut self, forget: QuickUnlockForget) {
        self.account.on_quick_unlock_dropped(forget);
    }
}

impl VaultAccount for ClientAccount {
    fn state(&self) -> VaultState {
        vault_state(self.account.status())
    }

    fn ssh_keys(&self) -> Vec<VaultSshKey> {
        // The list is the cleartext index while locked and the decrypted vault after; the
        // policy exists in the decrypted vault only.
        let vault = self.account.vault();
        self.account
            .ssh_keys()
            .into_iter()
            .map(|key| {
                let policy = vault.and_then(|vault| item_policy(vault, vault.item(&key.id)?));
                VaultSshKey { id: key.id, name: key.name, public_key: key.public_key, policy }
            })
            .collect()
    }

    fn ssh_key_policy(&self, item_id: &str) -> Option<KeyPolicy> {
        // Listed are the SSH key items outside the trash; a locked vault knows no policy.
        let vault = self.account.vault()?;
        item_policy(vault, vault.item(item_id).filter(|item| !item.deleted)?)
    }

    fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        let Some(vault) = self.account.vault() else {
            return BTreeMap::new();
        };
        self.account
            .ssh_keys()
            .into_iter()
            .filter_map(|key| {
                let line = vault.item(&key.id)?.ssh_key.as_ref()?.certificate.clone()?;
                Some((key.id, line))
            })
            .collect()
    }

    fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError> {
        let ticket = self.account.start_unlock().map_err(|error| vault_error(&error))?;
        Ok(Box::new(move |password| DerivedPassword::new(ticket.derive(password))))
    }

    fn finish_unlock(
        &mut self,
        derived: DerivedPassword,
    ) -> Result<Vec<VaultWarning>, PasswordFinishError> {
        let derived: DerivedUnlock = derived.into_inner().ok_or_else(foreign_derivation)?;
        let finished = self.account.finish_unlock(derived).map(vault_warnings);
        finished.map_err(|error| password_finish_error(&error))
    }

    fn verify_password(&self, password: &str) -> Result<(), VaultError> {
        self.account.check_password(password).map_err(|error| vault_error(&error))
    }

    fn start_password_check(&self) -> Option<Result<PasswordDerive, VaultError>> {
        let started = self.account.start_password_check().map_err(|error| vault_error(&error));
        Some(started.map(|ticket| -> PasswordDerive {
            Box::new(move |password| DerivedPassword::new(ticket.derive(password)))
        }))
    }

    fn finish_password_check(&self, derived: DerivedPassword) -> Result<(), PasswordFinishError> {
        let derived: DerivedPasswordCheck = derived.into_inner().ok_or_else(foreign_derivation)?;
        let finished = self.account.finish_password_check(derived);
        finished.map_err(|error| password_finish_error(&error))
    }

    fn lock(&mut self) {
        self.account.lock();
    }

    fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        self.account.derived_key(label)
    }

    fn start_derived_key(&self, label: &[u8]) -> Result<KeyDerive, VaultError> {
        let ticket = self.account.start_derived_key().map_err(|error| vault_error(&error))?;
        let label = label.to_vec();
        Ok(Box::new(move |password| {
            ticket.derive(password, &label).map_err(|error| vault_error(&error))
        }))
    }

    fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        let vault = self.account.vault().ok_or_else(|| locked("private key"))?;
        let text = vault
            .reveal(item_id, SecretField::SshPrivateKey)
            .map_err(|error| VaultError::Unavailable(error.to_string()))?;
        Ok(SecretBytes::new(text.as_bytes().to_vec()))
    }

    fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.items_matching(false, &|_, _| true)
    }

    fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.items_matching(true, &|_, _| true)
    }

    fn items_matching(
        &self,
        trashed: bool,
        wanted: &dyn Fn(&str, &str) -> bool,
    ) -> Result<Vec<VaultItem>, VaultError> {
        let what = if trashed { "vault trash" } else { "vault items" };
        let vault = self.account.vault().ok_or_else(|| locked(what))?;
        let folders = vault.folders();
        Ok(vault
            .items()
            .filter(|item| item.deleted == trashed && wanted(&item.id, &item.name))
            .map(|item| vault_item(vault, item, folders))
            .collect())
    }

    fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
        let vault = self.account.vault().ok_or_else(|| locked("vault trash"))?;
        Ok(trashed_key(vault, item_id))
    }

    fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        let vault = self.account.vault().ok_or_else(|| locked("vault field"))?;
        let revealed = if field == SecretField::Totp {
            vault.totp(item_id, unix_seconds).map(|code| RevealedSecret {
                value: code.code,
                seconds_remaining: Some(code.seconds_remaining),
            })
        } else {
            vault
                .reveal(item_id, field)
                .map(|value| RevealedSecret { value, seconds_remaining: None })
        };
        match revealed {
            Ok(revealed) => Ok(Some(revealed)),
            Err(ModelError::FieldAbsent { .. }) => Ok(None),
            Err(other) => Err(VaultError::Unavailable(other.to_string())),
        }
    }

    fn start_attachment(
        &mut self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<VaultFetch, VaultError> {
        let ticket = self
            .account
            .start_attachment(item_id, attachment_id)
            .map_err(|error| vault_error(&error))?;
        Ok(Box::new(move || FetchedVault::new(ticket.fetch())))
    }

    fn finish_attachment(
        &mut self,
        fetched: FetchedVault,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let fetched: FetchedAttachment = fetched.into_inner().ok_or_else(|| {
            VaultError::Unavailable(
                "(attachment): expected what this account's own download fetched | received: \
                 something else"
                    .to_owned(),
            )
        })?;
        self.account.finish_attachment(fetched).map_err(|error| vault_error(&error))
    }

    fn password_history(&self, item_id: &str) -> Result<Vec<Option<String>>, VaultError> {
        let vault = self.account.vault().ok_or_else(|| locked("password history"))?;
        vault
            .password_history_dates(item_id)
            .map_err(|error| VaultError::Unavailable(error.to_string()))
    }

    fn previous_password(&self, item_id: &str, number: u32) -> Result<RevealedSecret, VaultError> {
        let vault = self.account.vault().ok_or_else(|| locked("password history"))?;
        vault
            .previous_password(item_id, number)
            .map(|value| RevealedSecret { value, seconds_remaining: None })
            .map_err(|error| VaultError::Unavailable(error.to_string()))
    }

    fn login_capability(&mut self) -> Option<&mut dyn VaultLogin> {
        Some(self)
    }

    fn sync_capability(&mut self) -> Option<&mut dyn VaultSync> {
        Some(self)
    }

    fn write_capability(&mut self) -> Option<&mut dyn VaultWriting> {
        Some(self)
    }

    fn quick_unlock_capability(&mut self) -> Option<&mut dyn VaultQuickUnlocking> {
        Some(self)
    }
}

impl VaultLogin for ClientAccount {
    fn start_login(
        &self,
        email: &str,
        password: &str,
        code: Option<&LoginCode>,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<FetchedLogin>, LoginError> {
        let ticket = self.account.start_login().map_err(|error| login_error(&error))?;
        let (email, password) = (email.to_owned(), Zeroizing::new(password.to_owned()));
        let factor = code.map(second_factor);
        Ok(Box::new(move || {
            let fetched = ticket.login_with_password(
                &email,
                &password,
                factor,
                kdf_change(accept_kdf_change),
            );
            FetchedLogin::new(ClientLogin { password_after_server: false, fetched })
        }))
    }

    fn finish_login(&mut self, fetched: FetchedLogin) -> Result<Vec<VaultWarning>, LoginError> {
        let ClientLogin { password_after_server, fetched } =
            fetched.into_inner().ok_or_else(|| {
                LoginError::Unavailable(
                    "(login result): expected what this account's own login fetched | received: \
                 something else"
                        .to_owned(),
                )
            })?;
        self.account.finish_login(fetched).map(vault_warnings).map_err(|error| match error {
            // The server took the key or the sign-on already: what is wrong now is the
            // master password.
            AccountError::Crypto(CryptoError::WrongPassword) if password_after_server => {
                LoginError::WrongCredentials
            }
            other => login_error(&other),
        })
    }

    fn start_login_email(
        &self,
        email: &str,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<Result<(), LoginError>>, LoginError> {
        let ticket = self.account.start_login().map_err(|error| login_error(&error))?;
        let (email, password) = (email.to_owned(), Zeroizing::new(password.to_owned()));
        Ok(Box::new(move || {
            ticket
                .send_two_factor_email(&email, &password, kdf_change(accept_kdf_change))
                .map_err(|error| login_error(&error))
        }))
    }

    fn start_api_key_login(
        &self,
        key: ApiKey,
    ) -> Result<LoginStep<Result<PendingLogin, LoginError>>, LoginError> {
        let ticket = self.account.start_login().map_err(|error| login_error(&error))?;
        Ok(Box::new(move || {
            let login = ticket.start_api_key_login(key).map_err(|error| login_error(&error))?;
            Ok(PendingLogin::new(login.email().to_owned(), login))
        }))
    }

    fn start_sso_login(
        &self,
        organization: Option<String>,
        redirect_uri: String,
    ) -> Result<SsoStart, LoginError> {
        let ticket = self.account.start_login().map_err(|error| login_error(&error))?;
        Ok(Box::new(move || {
            let sign_in = ticket
                .start_sso_login(organization.as_deref(), redirect_uri)
                .map_err(|error| login_error(&error))?;
            Ok(Box::new(ClientSignIn(sign_in)) as Box<dyn BrowserSignIn>)
        }))
    }

    fn login_method(&self) -> Option<LoginMethod> {
        self.account.login_method()
    }

    fn token_store_problem(&self) -> Option<String> {
        self.account.token_store_problem().map(str::to_owned)
    }

    fn logout(&mut self) -> Result<(), VaultError> {
        self.account.logout().map_err(|error| vault_error(&error))
    }
}

impl VaultSync for ClientAccount {
    fn last_sync(&self) -> Option<u64> {
        self.account.last_sync()
    }

    fn start_sync(&mut self) -> Result<VaultFetch, SyncError> {
        let ticket = self.account.start_sync().map_err(|error| sync_error(&error))?;
        Ok(Box::new(move || FetchedVault::new(ticket.fetch())))
    }

    fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError> {
        let fetched: FetchedSync = fetched.into_inner().ok_or_else(|| {
            SyncError::Unavailable(
                "(sync result): expected what this account's own sync fetched | received: \
                 something else"
                    .to_owned(),
            )
        })?;
        self.account.finish_sync(fetched).map(vault_warnings).map_err(|error| sync_error(&error))
    }
}

/// What a move needs to know of an item beyond its content, from what the vault model
/// counts: a key the model does not read is not carried, and a dated password stays with
/// the original, since a create dates none.
fn move_extras(extras: chaveiro_vault::model::ItemExtras) -> ItemExtras {
    let settings = if extras.password_revision_date {
        vec![chaveiro_prompt_proto::LeftBehind::PasswordDate]
    } else {
        vec![]
    };
    ItemExtras {
        attachments: extras.attachments,
        passkeys: extras.passkeys,
        reprompt: extras.reprompt,
        history: extras.password_history,
        autofill_on_page_load: extras.autofill_on_page_load,
        revision: extras.revision_date,
        uncarried: extras.unmodelled.iter().map(|key| format!("the key {key}")).collect(),
        settings,
        ..ItemExtras::default()
    }
}

impl VaultWriting for ClientAccount {
    fn folders(&self) -> Result<Vec<FolderListing>, WriteError> {
        let vault = self
            .account
            .vault()
            .ok_or_else(|| WriteError::not_unlocked("vault folders", &self.state()))?;
        let mut listings: Vec<FolderListing> = vault
            .folders()
            .iter()
            // One whose name did not open can be named by neither a person nor a command.
            .filter(|folder| !folder.name.is_empty())
            .map(|folder| FolderListing {
                id: folder.id.clone(),
                parent: None,
                name: folder.name.clone(),
                path: vec![folder.name.clone()],
                items: vault
                    .items()
                    .filter(|item| !item.deleted)
                    .filter(|item| item.folder_id.as_deref() == Some(folder.id.as_str()))
                    .count(),
                trashed: false,
                change_refusal: None,
            })
            .collect();
        listings.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(listings)
    }

    fn start_folder_write(&mut self, write: FolderWrite<'_>) -> Result<WriteSend, WriteError> {
        let change = match write {
            FolderWrite::Create { name, parent: None } => FolderChange::Create { name },
            FolderWrite::Rename { id, name } => FolderChange::Rename { id, name },
            FolderWrite::Remove { id } => FolderChange::Delete { id },
            FolderWrite::Create { .. } | FolderWrite::Move { .. } | FolderWrite::Restore { .. } => {
                return Err(WriteError::Refused(
                    "(vault folders): expected a create, rename or remove | received: a change \
                     an account's folders, which are only names, do not take"
                        .to_owned(),
                ));
            }
        };
        let ticket =
            self.account.start_folder_write(change).map_err(|error| write_error(&error))?;
        Ok(Box::new(move || SentWrite::new(ticket.send())))
    }

    fn editable_item(&self, item_id: &str) -> Result<EditableItem, VaultError> {
        let vault = self.account.vault().ok_or_else(|| locked("vault item"))?;
        editable_content(vault, item_id).map_err(|error| VaultError::Unavailable(error.to_string()))
    }

    fn item_extras(&self, item_id: &str) -> Result<ItemExtras, VaultError> {
        let vault = self.account.vault().ok_or_else(|| locked("vault item"))?;
        let extras = vault
            .item_extras(item_id)
            .map_err(|error| VaultError::Unavailable(error.to_string()))?;
        Ok(move_extras(extras))
    }

    fn collections(&self) -> Result<Vec<CollectionListing>, WriteError> {
        let vault = self
            .account
            .vault()
            .ok_or_else(|| WriteError::not_unlocked("collections", &self.state()))?;
        Ok(vault
            .collections()
            .iter()
            .filter_map(|collection| {
                let organization_id = collection.organization_id.clone()?;
                let organization =
                    vault.organization_name(&organization_id).unwrap_or_default().to_owned();
                Some(CollectionListing {
                    id: collection.id.clone(),
                    name: collection.name.clone(),
                    organization_id,
                    organization,
                    writable: collection.writable,
                })
            })
            .collect())
    }

    fn folder(&self, name: &str) -> Result<ChosenFolder, WriteError> {
        let vault = self
            .account
            .vault()
            .ok_or_else(|| WriteError::not_unlocked("folder", &self.state()))?;
        folder_named(name, vault.folders())
    }

    fn check_import(&self, item: &ImportedItem) -> Result<(), WriteError> {
        let vault = self
            .account
            .vault()
            .ok_or_else(|| WriteError::not_unlocked("vault import", &self.state()))?;
        check_new_item(vault, item.content.create()).map_err(|error| write_error(&error))
    }

    fn has_folder(&self, name: &str) -> bool {
        self.account.vault().is_some_and(|vault| vault.folders().iter().any(|f| f.name == name))
    }

    fn start_import(&mut self, items: &[ImportedItem]) -> Result<WriteSend, WriteError> {
        let histories: Vec<Vec<PastPassword<'_>>> = items
            .iter()
            .map(|item| {
                item.history
                    .iter()
                    .map(|past| PastPassword {
                        password: &past.password,
                        used: past.used.as_deref(),
                    })
                    .collect()
            })
            .collect();
        let ciphers: Vec<ImportCipher<'_>> = items
            .iter()
            .zip(&histories)
            .map(|(item, history)| ImportCipher {
                write: item.content.create(),
                folder: item.folder.as_deref(),
                reprompt: item.reprompt,
                history,
            })
            .collect();
        self.start_write(VaultWrite::Import { items: &ciphers })
    }

    fn start_write(&mut self, write: VaultWrite<'_>) -> Result<WriteSend, WriteError> {
        let ticket = self.account.start_write(write).map_err(|error| write_error(&error))?;
        Ok(Box::new(move || SentWrite::new(ticket.send())))
    }

    fn finish_write(&mut self, sent: SentWrite) -> Result<WriteDone, WriteError> {
        let fetched: FetchedWrite = sent.into_inner().ok_or_else(|| {
            WriteError::Unavailable(
                "(write result): expected what this account's own write sent | received: \
                 something else"
                    .to_owned(),
            )
        })?;
        let outcome = self.account.finish_write(fetched).map_err(|error| write_error(&error))?;
        Ok(WriteDone {
            item_id: outcome.item_id,
            synced: outcome.synced.map(vault_warnings).map_err(|error| sync_error(&error)),
        })
    }
}

impl VaultQuickUnlocking for ClientAccount {
    fn start_quick_unlock(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockPrompt, QuickUnlockFailure> {
        let ticket = self
            .account
            .start_quick_unlock(limits)
            .map_err(|error| quick_unlock_failure(&error))?;
        Ok(QuickUnlockPrompt {
            challenge: *ticket.challenge(),
            derive: Box::new(move |provider, context| {
                QuickUnlockHandoff::new(ticket.derive(provider, context))
            }),
        })
    }

    fn finish_quick_unlock(
        &mut self,
        answer: QuickUnlockHandoff,
    ) -> Result<Vec<VaultWarning>, QuickUnlockFailure> {
        let attempt: QuickUnlockAttempt = answer.into_inner().ok_or_else(foreign_handoff)?;
        self.account
            .finish_quick_unlock(attempt)
            .map(vault_warnings)
            .map_err(|error| quick_unlock_failure(&error))
    }

    fn start_enable_quick_unlock(&mut self) -> Result<QuickUnlockEnrolment, QuickUnlockFailure> {
        let ticket = self
            .account
            .start_enable_quick_unlock()
            .map_err(|error| quick_unlock_failure(&error))?;
        Ok(QuickUnlockEnrolment {
            challenge: *ticket.challenge(),
            enrol: Box::new(move |password, provider, context| {
                ticket
                    .enrol(password, provider, context)
                    .map(QuickUnlockHandoff::new)
                    .map_err(|error| quick_unlock_failure(&error))
            }),
        })
    }

    fn finish_enable_quick_unlock(
        &mut self,
        enrolled: QuickUnlockHandoff,
    ) -> Result<(), QuickUnlockFailure> {
        let enabled: EnabledQuickUnlock = enrolled.into_inner().ok_or_else(foreign_handoff)?;
        self.account
            .finish_enable_quick_unlock(enabled)
            .map_err(|error| quick_unlock_failure(&error))
    }

    fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), VaultError> {
        self.account.disable_quick_unlock(provider).map_err(|error| vault_error(&error))
    }

    fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, VaultError> {
        self.account.quick_unlock_status(limits).map_err(|error| vault_error(&error))
    }

    fn quick_unlock_credential_id(&self) -> Option<String> {
        self.account.quick_unlock_credential_id()
    }
}

/// A client error at a write, in the daemon's terms. The client's own words already say
/// what to do next.
fn write_error(error: &AccountError) -> WriteError {
    match error {
        AccountError::WriteConflict { .. } => WriteError::Conflict(error.to_string()),
        AccountError::WriteItemMissing { .. }
        | AccountError::Vault(ModelError::ItemNotFound { .. }) => {
            WriteError::ItemMissing(error.to_string())
        }
        AccountError::WrongState { received, .. } => WriteError::NotUnlocked(
            // The name `AccountState` gives the state.
            if *received == "logged out" { ClosedVault::LoggedOut } else { ClosedVault::Locked },
            error.to_string(),
        ),
        AccountError::WriteRefused { .. } => WriteError::Refused(error.to_string()),
        AccountError::LoginRequired { .. }
        | AccountError::KdfDowngrade { .. }
        | AccountError::KdfAlgorithmChanged { .. } => WriteError::LoginRequired(error.to_string()),
        AccountError::WriteOutcomeUnknown { .. } => WriteError::OutcomeUnknown(error.to_string()),
        other => WriteError::Unavailable(other.to_string()),
    }
}

/// What a [`ClientAccount`] login brings back from the network, for its `finish_login`.
struct ClientLogin {
    /// An API key login: the key was taken already, so a wrong password is the user's
    /// credential that is wrong.
    password_after_server: bool,
    fetched: chaveiro_vault::account::FetchedLogin,
}

/// A single sign-on of a server account.
struct ClientSignIn(SsoSignIn<UreqTransport>);

impl BrowserSignIn for ClientSignIn {
    fn authorize_url(&self) -> &str {
        self.0.authorize_url()
    }

    fn state(&self) -> &str {
        self.0.state()
    }

    fn redeem(
        &self,
        code: &str,
        second_step: Option<&LoginCode>,
    ) -> Result<PendingLogin, LoginError> {
        let factor = second_step.map(second_factor);
        let login = self.0.redeem(code, factor.as_ref()).map_err(|error| login_error(&error))?;
        Ok(PendingLogin::new(login.email().to_owned(), login))
    }
}

impl DownloadUnlock for DownloadedLogin {
    fn unlock_vault(&self, password: &str, accept_kdf_change: bool) -> FetchedLogin {
        let fetched = self.unlock(password, kdf_change(accept_kdf_change));
        FetchedLogin::new(ClientLogin { password_after_server: true, fetched })
    }
}

/// A client error at sync, in the daemon's terms.
fn sync_error(error: &AccountError) -> SyncError {
    match error {
        // The client marks the account as needing a login for each of these.
        AccountError::LoginRequired { .. }
        | AccountError::KdfDowngrade { .. }
        | AccountError::KdfAlgorithmChanged { .. } => SyncError::LoginRequired(error.to_string()),
        AccountError::StaleSync { .. } => SyncError::Superseded(error.to_string()),
        other => SyncError::Unavailable(other.to_string()),
    }
}

const fn kdf_change(accept: bool) -> KdfChange {
    if accept { KdfChange::AcceptAny } else { KdfChange::RefuseWeaker }
}

/// A typed code, as the client sends it. No remember token is asked for: the device then
/// keeps nothing that stands in for the second factor.
fn second_factor(code: &LoginCode) -> SecondFactor {
    let text = Zeroizing::new(code.code.clone());
    let from = |provider| SecondFactor::Code { provider, code: text.clone(), remember: false };
    match code.request {
        CodeRequest::Authenticator => from(TwoFactorProvider::Authenticator),
        CodeRequest::Email { .. } => from(TwoFactorProvider::Email),
        CodeRequest::YubiKey => from(TwoFactorProvider::YubiKey),
        // The code is the key's signed answer.
        CodeRequest::SecurityKey(_) => from(TwoFactorProvider::WebAuthn),
        CodeRequest::NewDevice => SecondFactor::NewDeviceCode(text.clone()),
    }
}

/// The second step the daemon can ask the user for, out of the ones the server offers. An
/// authenticator app comes first: its code is at hand, an email has to arrive. A YubiKey
/// comes after those two, because nothing here tells whether the key is at hand, and an
/// account that also has one of them would otherwise be stuck without it. A security key
/// comes last for the same reason.
fn code_request(
    providers: &[TwoFactorProvider],
    email_hint: Option<&String>,
    security_key: Option<&SecurityKeyChallenge>,
) -> Result<CodeRequest, LoginError> {
    if providers.contains(&TwoFactorProvider::Authenticator) {
        Ok(CodeRequest::Authenticator)
    } else if providers.contains(&TwoFactorProvider::Email) {
        Ok(CodeRequest::Email { address: email_hint.cloned() })
    } else if providers.contains(&TwoFactorProvider::YubiKey) {
        Ok(CodeRequest::YubiKey)
    } else if let Some(challenge) = security_key {
        Ok(CodeRequest::SecurityKey(Box::new(challenge.clone())))
    } else {
        let offered: Vec<String> =
            providers.iter().map(|provider| format!("{provider:?}")).collect();
        Err(LoginError::Unavailable(format!(
            "(second factor): expected an authenticator app, an email code, a YubiKey code or a \
             security key | received: only {}; add one of them to the account, or log in with an \
             API key",
            offered.join(", ")
        )))
    }
}

/// A client error at login, in the daemon's terms.
fn login_error(error: &AccountError) -> LoginError {
    match error {
        AccountError::Api(ApiError::WrongCredentials) => LoginError::WrongCredentials,
        AccountError::Api(ApiError::TwoFactorRequired { providers, email_hint, security_key }) => {
            match code_request(providers, email_hint.as_ref(), security_key.as_deref()) {
                Ok(request) => LoginError::CodeRequired(request),
                Err(unsupported) => unsupported,
            }
        }
        AccountError::Api(ApiError::NewDeviceVerificationRequired) => {
            LoginError::CodeRequired(CodeRequest::NewDevice)
        }
        AccountError::Api(ApiError::TwoFactorCodeRejected) => LoginError::WrongCode,
        AccountError::Api(ApiError::SsoRequired { argument, .. }) => {
            LoginError::SsoRequired { reason: error.to_string(), argument: argument.clone() }
        }
        // All three are answered the same way: a login that accepts the server's settings.
        AccountError::KdfDowngrade { .. }
        | AccountError::KdfAlgorithmChanged { .. }
        | AccountError::KdfWeakAtFirstLogin { .. } => LoginError::KdfChanged(error.to_string()),
        other => LoginError::Unavailable(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chaveiro_platform::credentials::FileCredentialStore;
    use chaveiro_vault::crypto::cipher::encrypt_field;
    use chaveiro_vault::crypto::keys::SymmetricKey;
    use chaveiro_vault::crypto::unlock::{WrappedAccountKeys, unlock_with_user_key};

    use super::*;
    use crate::test_support::ScratchDirectory;
    use crate::test_support::freed_memory::unwiped_copies_freed;

    #[test]
    fn a_protected_ssh_key_signs_only_with_the_master_password() {
        let carried = KeyPolicy { gate: Gate::None, burst: true, ..KeyPolicy::vault_default() };

        let served = served_policy(&carried, true);

        assert_eq!(
            (served.gate, served.burst),
            (Gate::Master, false),
            "(a key with the re-prompt): expected the master password and no burst | received: \
             {served:?}"
        );
        assert_eq!(served_policy(&carried, false), carried, "(without): expected its own");
    }

    /// A vault of one trashed SSH key item, `item-1`, that asks for the master password
    /// again, as the server sends it.
    fn vault_with_a_protected_key_in_the_trash() -> Vault {
        let mut rng = system_rng();
        let user_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let name = encrypt_field(&user_key, "deploy", &mut rng).unwrap();
        let sync = serde_json::json!({
            "object": "sync",
            "profile": {"id": "user-1"},
            "ciphers": [{
                "id": "item-1",
                "type": 5,
                "name": name,
                "reprompt": 1,
                "deletedDate": "2026-11-30T10:00:00Z",
                "sshKey": {},
            }],
        });
        let account = unlock_with_user_key(user_key, &WrappedAccountKeys::default()).unwrap();
        Vault::from_sync_json(sync.to_string().as_bytes(), account, &mut rng).unwrap()
    }

    /// Regression: the restore dialog showed the policy the item carries, without the
    /// master password its re-prompt asks for.
    #[test]
    fn a_trashed_key_has_the_policy_a_restore_would_serve_it_under() {
        let vault = vault_with_a_protected_key_in_the_trash();

        let policy = trashed_key(&vault, "item-1").and_then(|key| key.policy);

        assert_eq!(
            policy.as_ref().map(|policy| (policy.gate, policy.burst)),
            Some((Gate::Master, false)),
            "(trashed key with the re-prompt): expected the master password and no burst | \
             received: {policy:?}"
        );
    }

    #[test]
    fn a_listing_carries_the_plain_fields_of_a_card_and_an_identity_as_read() {
        let card = CardSummary {
            brand: Some("Visa".into()),
            last_four: Some("1234".into()),
            cardholder_name: Some("Ana Souza".into()),
            exp_month: Some("7".into()),
            exp_year: Some("2031".into()),
        };
        assert_eq!(
            listed_card(&card),
            chaveiro_proto::VaultListedCard {
                cardholder_name: Some("Ana Souza".into()),
                brand: Some("Visa".into()),
                exp_month: Some("7".into()),
                exp_year: Some("2031".into()),
            }
        );
        let identity = IdentitySummary {
            title: Some("Dr".into()),
            address3: Some("Bloco B".into()),
            country: Some("BR".into()),
            ..IdentitySummary::default()
        };
        let listed = listed_identity(&identity);
        let set: Vec<(&str, &str)> = listed
            .named()
            .into_iter()
            .filter_map(|(name, value)| value.map(|value| (name, value)))
            .collect();
        assert_eq!(set, [("title", "Dr"), ("address3", "Bloco B"), ("country", "BR")]);
    }

    /// A private directory for one test, removed on drop.
    struct Scratch(ScratchDirectory);

    impl Scratch {
        fn new(label: &str) -> Self {
            Self(ScratchDirectory::created(&format!("agent-vault-{label}")))
        }

        fn credentials(&self) -> Box<dyn CredentialStore> {
            Box::new(FileCredentialStore::new(self.0.path()))
        }

        fn tokens(&self) -> CredentialTokenStore {
            CredentialTokenStore::new(self.credentials(), &self.cache_directory())
        }

        /// Where the offline copy of this scratch would live.
        fn cache_directory(&self) -> PathBuf {
            self.0.path().join("vault")
        }

        /// The credential that holds part `part` of the session of this scratch's copy.
        fn session_part(&self, part: usize) -> String {
            format!("vault.{}.session.{part}", copy_name(&self.cache_directory()))
        }
    }

    fn stored(tokens: &CredentialTokenStore, name: &str) -> Option<Vec<u8>> {
        tokens.get(name).unwrap().map(|value| value.to_vec())
    }

    #[test]
    fn a_key_the_model_does_not_read_is_not_carried_and_a_dated_password_stays_behind() {
        // The item as the server sends it, read by the vault model as the client's own
        // `item_extras` reads it.
        let raw = serde_json::json!({
            "id": "login",
            "type": 1,
            "name": "2.name|iv|mac",
            "login": {
                "username": "2.user|iv|mac",
                "passwordRevisionDate": "2026-11-01T10:00:00.000Z",
                "someNewField": "kept by a newer client",
            },
        });
        let extras = move_extras(chaveiro_vault::model::ItemExtras::of_raw(&raw));
        assert_eq!(
            extras.uncarried,
            ["the key login.someNewField"],
            "(login with a key the model does not read): expected it named as not carried"
        );
        assert_eq!(
            extras.settings,
            [chaveiro_prompt_proto::LeftBehind::PasswordDate],
            "(login with a passwordRevisionDate): expected the date left behind"
        );
        let plain = move_extras(chaveiro_vault::model::ItemExtras::of_raw(
            &serde_json::json!({"id": "note", "type": 2, "secureNote": {"type": 0}}),
        ));
        assert!(
            plain.uncarried.is_empty() && plain.settings.is_empty(),
            "(a plain note): expected nothing uncarried or left behind | received: {plain:?}"
        );
    }

    #[test]
    fn an_item_names_its_folder_only_when_the_folder_has_a_readable_name() {
        let folders = [
            Folder { id: "folder-1".into(), name: "Work".into() },
            Folder { id: "folder-2".into(), name: String::new() },
        ];
        assert_eq!(folder_name(Some("folder-1"), &folders).as_deref(), Some("Work"));
        assert_eq!(folder_name(Some("folder-2"), &folders), None, "(undecrypted name)");
        assert_eq!(folder_name(Some("folder-9"), &folders), None, "(folder that is gone)");
        assert_eq!(folder_name(None, &folders), None, "(item in no folder)");
    }

    #[test]
    fn a_write_names_an_account_folder_by_its_exact_name_and_a_missing_one_is_refused() {
        let folders = [
            Folder { id: "folder-1".into(), name: "Work".into() },
            Folder { id: "folder-2".into(), name: String::new() },
            Folder { id: "folder-3".into(), name: "Home".into() },
        ];
        assert_eq!(
            folder_named("Work", &folders).unwrap(),
            ChosenFolder { id: "folder-1".into(), name: "Work".into() },
        );
        match folder_named("work", &folders) {
            Err(WriteError::Refused(reason)) => assert!(
                reason.contains(r#"expected one of the vault's folders, "Work" | "Home""#)
                    && reason.contains("make the folder in the web vault"),
                "(folder \"work\"): received {reason}"
            ),
            other => panic!("(folder \"work\"): expected a refusal | received: {other:?}"),
        }
        match folder_named("Home", &[]) {
            Err(WriteError::Refused(reason)) => {
                assert!(reason.contains("none so far"), "(no folders): received {reason}");
            }
            other => panic!("(no folders): expected a refusal | received: {other:?}"),
        }
    }

    /// Bitwarden folders as the server lists them when two share the name "Work" and a
    /// third, whose name did not decrypt, has none (#385).
    fn folders_two_of_which_share_a_name() -> [Folder; 4] {
        [
            Folder { id: "folder-1".into(), name: "Work".into() },
            Folder { id: "folder-2".into(), name: String::new() },
            Folder { id: "folder-3".into(), name: "Work".into() },
            Folder { id: "folder-4".into(), name: "Home".into() },
        ]
    }

    #[test]
    fn a_name_two_folders_share_is_refused_with_how_many_have_it() {
        let folders = folders_two_of_which_share_a_name();
        match folder_named("Work", &folders) {
            Err(WriteError::AmbiguousFolder(reason)) => assert_eq!(
                reason,
                "(folder \"Work\"): expected a name that one folder has | received: 2 folders \
                 with it; rename all but one in the web vault first"
            ),
            other => panic!(
                "(folder \"Work\"): expected an ambiguous-folder refusal naming 2 | received: \
                 {other:?}"
            ),
        }
        // The order the server lists them in does not decide: a reversed list refuses too.
        let mut reversed = folders;
        reversed.reverse();
        assert!(
            matches!(folder_named("Work", &reversed), Err(WriteError::AmbiguousFolder(_))),
            "(reversed list): expected an ambiguous-folder refusal"
        );
    }

    #[test]
    fn a_name_three_folders_share_is_refused_with_three() {
        let mut folders = folders_two_of_which_share_a_name().to_vec();
        folders.push(Folder { id: "folder-5".into(), name: "Work".into() });
        match folder_named("Work", &folders) {
            Err(WriteError::AmbiguousFolder(reason)) => {
                assert!(reason.contains("received: 3 folders with it"), "(three): {reason}");
            }
            other => panic!("(three): expected an ambiguous-folder refusal | received: {other:?}"),
        }
    }

    #[test]
    fn a_name_one_folder_has_is_taken_beside_folders_that_share_another() {
        let folders = folders_two_of_which_share_a_name();
        assert_eq!(
            folder_named("Home", &folders).unwrap(),
            ChosenFolder { id: "folder-4".into(), name: "Home".into() },
        );
    }

    #[test]
    fn a_token_comes_back_as_it_was_stored_whatever_its_size() {
        let scratch = Scratch::new("token-sizes");
        let tokens = scratch.tokens();
        assert_eq!(stored(&tokens, "session"), None);

        for length in [0, 1, MAX_SECRET_LENGTH - 5, MAX_SECRET_LENGTH, 3 * MAX_SECRET_LENGTH + 17] {
            let value: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
            tokens.set("session", &value).unwrap();
            assert_eq!(
                stored(&tokens, "session").as_deref(),
                Some(value.as_slice()),
                "(token of {length} bytes): expected it back unchanged"
            );
        }
    }

    /// Regression: the buffer grew with each part and freed the ones before it unwiped.
    #[test]
    fn reading_a_token_of_several_parts_leaves_no_unwiped_copy() {
        let scratch = Scratch::new("token-wiped");
        let credentials = Box::new(InMemoryCredentialStore::default());
        let tokens = CredentialTokenStore::new(credentials, &scratch.cache_directory());
        let secret = b"the start of a session token";
        let mut value = secret.to_vec();
        value.resize(3 * MAX_SECRET_LENGTH, b'.');
        tokens.set("session", &value).unwrap();

        let freed = unwiped_copies_freed(secret, || {
            assert!(tokens.get("session").unwrap().is_some(), "(session): expected it stored");
        });

        assert_eq!(freed, 0, "(token read): expected no unwiped copy freed | received: {freed}");
    }

    /// A credential store in memory, whose own reads leave no copy behind.
    #[derive(Default)]
    struct InMemoryCredentialStore(std::sync::Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>);

    impl CredentialStore for InMemoryCredentialStore {
        fn get(&self, name: &str) -> std::io::Result<Option<SecretBytes>> {
            let held = self.0.lock().unwrap();
            Ok(held.get(name).map(|secret| SecretBytes::new(secret.to_vec())))
        }

        fn set(&self, name: &str, secret: &[u8]) -> std::io::Result<()> {
            self.0.lock().unwrap().insert(name.to_owned(), Zeroizing::new(secret.to_vec()));
            Ok(())
        }

        fn delete(&self, name: &str) -> std::io::Result<bool> {
            Ok(self.0.lock().unwrap().remove(name).is_some())
        }
    }

    #[test]
    fn a_shorter_token_leaves_no_part_of_the_longer_one_behind() {
        let scratch = Scratch::new("token-shrinks");
        let tokens = scratch.tokens();
        tokens.set("session", &vec![b'a'; 3 * MAX_SECRET_LENGTH]).unwrap();
        tokens.set("session", b"short").unwrap();

        assert_eq!(stored(&tokens, "session").as_deref(), Some(b"short".as_slice()));
        let credentials = scratch.credentials();
        assert!(credentials.get(&scratch.session_part(0)).unwrap().is_some());
        for part in 1..4 {
            let name = scratch.session_part(part);
            assert!(
                credentials.get(&name).unwrap().is_none(),
                "({name}): expected it removed | received: still stored"
            );
        }
    }

    #[test]
    fn a_token_written_halfway_reads_as_absent() {
        let scratch = Scratch::new("token-torn");
        let tokens = scratch.tokens();
        tokens.set("session", &vec![b'a'; 2 * MAX_SECRET_LENGTH]).unwrap();
        let credentials = scratch.credentials();

        // The last part never made it.
        assert!(credentials.delete(&scratch.session_part(2)).unwrap());
        assert_eq!(stored(&tokens, "session"), None);

        // Something that is not a token at all.
        credentials.set(&scratch.session_part(0), b"no length line").unwrap();
        assert_eq!(stored(&tokens, "session"), None);
        credentials.set(&scratch.session_part(0), b"many\nbytes").unwrap();
        assert_eq!(stored(&tokens, "session"), None);
    }

    /// Regression: on Windows every daemon of a user kept its session under one name, so
    /// a second daemon with directories of its own took over the session of the first.
    #[test]
    fn the_tokens_of_two_offline_copies_do_not_meet_in_one_credential_store() {
        let scratch = Scratch::new("token-copies");
        let first =
            CredentialTokenStore::new(scratch.credentials(), &scratch.0.path().join("first"));
        let second =
            CredentialTokenStore::new(scratch.credentials(), &scratch.0.path().join("second"));

        first.set("session", b"session of the first").unwrap();
        assert_eq!(stored(&second, "session"), None);
        second.set("session", b"session of the second").unwrap();
        second.delete("session").unwrap();

        assert_eq!(stored(&first, "session").as_deref(), Some(b"session of the first".as_slice()));
        // The same directory finds its tokens again on the next start.
        let again =
            CredentialTokenStore::new(scratch.credentials(), &scratch.0.path().join("first"));
        assert_eq!(stored(&again, "session").as_deref(), Some(b"session of the first".as_slice()));
    }

    #[test]
    fn a_copy_is_named_the_same_on_every_run_and_fits_a_credential_name() {
        // The published FNV-1a test vectors.
        assert_eq!(copy_name(Path::new("")), "cbf29ce484222325");
        assert_eq!(copy_name(Path::new("a")), "af63dc4c8601ec8c");
        assert_eq!(copy_name(Path::new("foobar")), "85944171f73967e8");
        assert_ne!(copy_name(Path::new("/cache/one")), copy_name(Path::new("/cache/two")));

        let longest = format!("vault.{}.remember-device.{}", copy_name(Path::new("x")), 15);
        assert!(
            longest.len() <= chaveiro_platform::credentials::MAX_NAME_LENGTH,
            "(credential name): expected at most 64 bytes | received: {} in {longest}",
            longest.len()
        );
    }

    /// A credential store over files that loses the first part of a token while the
    /// second goes in, `losses` times, as Credential Manager can when another process
    /// changes it at the same time. Every single write still reads back on its own.
    struct FirstPartLosingStore {
        inner: FileCredentialStore,
        losses: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CredentialStore for FirstPartLosingStore {
        fn get(&self, name: &str) -> std::io::Result<Option<SecretBytes>> {
            self.inner.get(name)
        }

        fn set(&self, name: &str, secret: &[u8]) -> std::io::Result<()> {
            self.inner.set(name, secret)?;
            let lose = |left: usize| left.checked_sub(1);
            let ordering = std::sync::atomic::Ordering::SeqCst;
            if let Some(first) = name.strip_suffix(".1").map(|token| format!("{token}.0"))
                && self.losses.try_update(ordering, ordering, lose).is_ok()
            {
                self.inner.delete(&first)?;
            }
            Ok(())
        }

        fn delete(&self, name: &str) -> std::io::Result<bool> {
            self.inner.delete(name)
        }
    }

    fn first_part_losing_tokens(scratch: &Scratch, losses: usize) -> CredentialTokenStore {
        let store = FirstPartLosingStore {
            inner: FileCredentialStore::new(scratch.0.path()),
            losses: std::sync::Arc::new(losses.into()),
        };
        CredentialTokenStore::new(Box::new(store), &scratch.cache_directory())
    }

    #[test]
    fn a_token_whose_first_part_is_lost_is_written_again() {
        let scratch = Scratch::new("token-part-lost");
        let tokens = first_part_losing_tokens(&scratch, 2);
        let value = vec![b's'; 2 * MAX_SECRET_LENGTH];
        tokens.set("session", &value).unwrap();
        assert_eq!(stored(&tokens, "session").as_deref(), Some(value.as_slice()));
    }

    #[test]
    fn a_token_that_never_reads_back_whole_is_an_error_naming_it() {
        let scratch = Scratch::new("token-part-always-lost");
        let tokens = first_part_losing_tokens(&scratch, usize::MAX);
        let error = tokens.set("session", &vec![b's'; 2 * MAX_SECRET_LENGTH]).unwrap_err();
        assert_eq!(
            error.detail,
            "(token session): expected its 5120 bytes in 3 parts to read back | received: no \
             complete token after 3 writes"
        );
    }

    #[test]
    fn deleting_a_token_removes_every_part_and_tokens_do_not_mix() {
        let scratch = Scratch::new("token-delete");
        let tokens = scratch.tokens();
        tokens.set("session", &vec![b'a'; 2 * MAX_SECRET_LENGTH]).unwrap();
        tokens.set("remember-device", b"device-token").unwrap();

        tokens.delete("session").unwrap();
        tokens.delete("session").unwrap();

        assert_eq!(stored(&tokens, "session"), None);
        assert_eq!(stored(&tokens, "remember-device").as_deref(), Some(b"device-token".as_slice()));
        assert!(scratch.credentials().get(&scratch.session_part(1)).unwrap().is_none());
    }

    #[test]
    fn a_token_too_large_for_the_store_is_refused_by_name() {
        let scratch = Scratch::new("token-huge");
        let error = scratch
            .tokens()
            .set("session", &vec![0; MAX_TOKEN_PARTS * MAX_SECRET_LENGTH])
            .unwrap_err();
        assert!(
            error.detail.starts_with("(token session): expected at most 40960 bytes | received: "),
            "received: {}",
            error.detail
        );
    }

    #[test]
    fn client_states_and_errors_keep_their_meaning() {
        assert_eq!(
            vault_state(AccountStatus::LoggedOut { reason: Some("why".into()) }),
            VaultState::LoggedOut { reason: Some("why".into()) }
        );
        assert_eq!(
            vault_state(AccountStatus::Locked { email: "a@b.c".into(), login_required: true }),
            VaultState::Locked { email: "a@b.c".into(), login_required: true }
        );
        assert_eq!(
            vault_state(AccountStatus::Unlocked { email: "a@b.c".into(), login_required: false }),
            VaultState::Unlocked { email: "a@b.c".into(), login_required: false }
        );

        assert_eq!(
            vault_error(&AccountError::Crypto(CryptoError::WrongPassword)),
            VaultError::WrongPassword
        );
        let other = vault_error(&AccountError::Cache { detail: "the cache is gone".into() });
        assert!(
            matches!(&other, VaultError::Unavailable(reason) if reason.contains("the cache is gone")),
            "received: {other:?}"
        );
    }

    #[test]
    fn quick_unlock_errors_keep_what_happened_to_the_envelope() {
        use chaveiro_vault::account::QuickUnlockError;

        assert_eq!(
            quick_unlock_failure(&AccountError::Crypto(CryptoError::WrongPassword)),
            QuickUnlockFailure::WrongPassword
        );
        assert_eq!(
            quick_unlock_failure(&QuickUnlockError::Cancelled.into()),
            QuickUnlockFailure::Cancelled
        );
        assert_eq!(
            quick_unlock_failure(&QuickUnlockError::NotEnrolled.into()),
            QuickUnlockFailure::NotEnrolled
        );
        let deleted = quick_unlock_failure(
            &QuickUnlockError::Invalidated { reason: "it expired".into() }.into(),
        );
        assert!(
            matches!(&deleted, QuickUnlockFailure::Invalidated(text) if text.contains("it expired") && text.contains("it was deleted")),
            "(invalidated envelope): expected the reason and the deletion | received: {deleted:?}"
        );
        assert_eq!(
            quick_unlock_failure(&QuickUnlockError::Expired { max_age_seconds: 3600 }.into()),
            QuickUnlockFailure::Expired { max_age_seconds: 3600 }
        );
        for kept in [
            AccountError::from(QuickUnlockError::ProviderUnavailable { reason: "no Hello".into() }),
            AccountError::from(QuickUnlockError::ProviderFailed { reason: "boom".into() }),
            AccountError::Cache { detail: "the cache is gone".into() },
        ] {
            let failure = quick_unlock_failure(&kept);
            assert_eq!(failure, QuickUnlockFailure::Unavailable(kept.to_string()), "{kept}");
        }
    }

    #[test]
    fn a_logged_out_client_refuses_quick_unlock_and_has_none_to_report() {
        use chaveiro_vault::account::FakeQuickUnlockProvider;

        let scratch = Scratch::new("client-quick-unlock");
        let mut account = ClientAccount::open(
            "https://vault.example.com",
            &scratch.0.path().join("vault"),
            scratch.credentials(),
        )
        .unwrap();
        let provider = FakeQuickUnlockProvider::new();
        let limits = QuickUnlockLimits::default();

        assert_eq!(account.quick_unlock_status(&limits), Ok(QuickUnlockStatus::NotEnrolled));
        assert_eq!(
            account.start_quick_unlock(&limits).err(),
            Some(QuickUnlockFailure::Unavailable(
                "(quick unlock): expected the account locked | received: logged out".into()
            ))
        );
        assert_eq!(
            account.start_enable_quick_unlock().err(),
            Some(QuickUnlockFailure::Unavailable(
                "(enable quick unlock): expected the account locked or unlocked | received: \
                 logged out"
                    .into()
            ))
        );
        assert_eq!(account.disable_quick_unlock(&provider), Ok(()));
        assert_eq!((provider.enrols(), provider.derives(), provider.forgets()), (0, 0, 1));
    }

    #[test]
    fn a_logged_out_client_names_no_credential_and_its_logout_forgets_none() {
        use std::sync::{Arc, Mutex};

        let scratch = Scratch::new("client-quick-unlock-forget");
        let mut account = ClientAccount::open(
            "https://vault.example.com",
            &scratch.0.path().join("vault"),
            scratch.credentials(),
        )
        .unwrap();
        let forgotten = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorder = Arc::clone(&forgotten);
        account.on_quick_unlock_dropped(Arc::new(move |id: &str| {
            recorder.lock().unwrap().push(id.to_owned());
        }));
        assert_eq!(account.quick_unlock_credential_id(), None);
        account.logout().unwrap();
        // The hook fires only for an envelope the account held; the vault crate's tests
        // cover that side.
        assert!(
            forgotten.lock().unwrap().is_empty(),
            "(logout without an envelope): expected nothing forgotten"
        );
    }

    #[test]
    fn client_warnings_keep_their_meaning() {
        let report = Report {
            warnings: vec![
                AccountWarning::KdfBelowRecommended { iterations: 5000 },
                AccountWarning::KdfChanged,
            ],
        };
        assert_eq!(
            vault_warnings(report),
            [VaultWarning::KdfBelowRecommended { iterations: 5000 }, VaultWarning::KdfChanged]
        );
        assert_eq!(vault_warnings(Report::default()), []);
    }

    #[test]
    fn login_errors_say_what_the_user_can_do_next() {
        let api = |error| login_error(&AccountError::Api(error));
        assert_eq!(api(ApiError::WrongCredentials), LoginError::WrongCredentials);
        assert_eq!(api(ApiError::TwoFactorCodeRejected), LoginError::WrongCode);
        assert_eq!(
            api(ApiError::SsoRequired {
                status: 400,
                message: "SSO sign-in is required".into(),
                argument: None,
            }),
            LoginError::SsoRequired {
                reason: "(server): expected success | received: HTTP 400: SSO sign-in is required"
                    .into(),
                argument: None,
            }
        );
        assert_eq!(
            api(ApiError::NewDeviceVerificationRequired),
            LoginError::CodeRequired(CodeRequest::NewDevice)
        );
        let both = ApiError::TwoFactorRequired {
            providers: vec![TwoFactorProvider::Email, TwoFactorProvider::Authenticator],
            email_hint: Some("a***@example.com".into()),
            security_key: None,
        };
        assert_eq!(api(both), LoginError::CodeRequired(CodeRequest::Authenticator));
        let email_only = ApiError::TwoFactorRequired {
            providers: vec![TwoFactorProvider::Email],
            email_hint: Some("a***@example.com".into()),
            security_key: None,
        };
        assert_eq!(
            api(email_only),
            LoginError::CodeRequired(CodeRequest::Email {
                address: Some("a***@example.com".into())
            })
        );
        let offered = |providers: &[TwoFactorProvider]| {
            api(ApiError::TwoFactorRequired {
                providers: providers.to_vec(),
                email_hint: None,
                security_key: None,
            })
        };
        assert_eq!(
            offered(&[TwoFactorProvider::Duo, TwoFactorProvider::YubiKey]),
            LoginError::CodeRequired(CodeRequest::YubiKey)
        );
        assert_eq!(
            offered(&[TwoFactorProvider::YubiKey, TwoFactorProvider::Email]),
            LoginError::CodeRequired(CodeRequest::Email { address: None }),
            "(YubiKey and email): expected the one that needs no device"
        );
        assert_eq!(
            offered(&[TwoFactorProvider::Duo, TwoFactorProvider::WebAuthn]),
            LoginError::Unavailable(
                "(second factor): expected an authenticator app, an email code, a YubiKey code \
                 or a security key | received: only Duo, WebAuthn; add one of them to the \
                 account, or log in with an API key"
                    .into()
            ),
            "(WebAuthn without a challenge): expected it refused"
        );
        let details = serde_json::json!({
            "rpId": "a.example", "challenge": "c", "allowCredentials": [{"id": "a2V5"}],
        });
        let server = ServerUrl::parse("https://a.example").unwrap();
        let challenge = SecurityKeyChallenge::from_details(&details, &server).unwrap();
        let both_kinds = |providers: &[TwoFactorProvider]| {
            api(ApiError::TwoFactorRequired {
                providers: providers.to_vec(),
                email_hint: None,
                security_key: Some(Box::new(challenge.clone())),
            })
        };
        assert_eq!(
            both_kinds(&[TwoFactorProvider::WebAuthn]),
            LoginError::CodeRequired(CodeRequest::SecurityKey(Box::new(challenge.clone())))
        );
        assert_eq!(
            both_kinds(&[TwoFactorProvider::WebAuthn, TwoFactorProvider::YubiKey]),
            LoginError::CodeRequired(CodeRequest::YubiKey),
            "(WebAuthn and a code): expected the code"
        );
        // Weak settings at a first login are accepted the way a downgrade is (#87).
        let weak = AccountError::KdfWeakAtFirstLogin {
            offered: chaveiro_vault::crypto::kdf::Kdf::Pbkdf2 { iterations: 5000 },
        };
        assert_eq!(login_error(&weak), LoginError::KdfChanged(weak.to_string()));
        // Anything the user cannot answer in a dialog is passed on in the client's words.
        let other = api(ApiError::Timeout);
        assert!(
            matches!(&other, LoginError::Unavailable(reason) if reason.contains("expected")),
            "received: {other:?}"
        );
    }

    #[test]
    fn a_typed_code_goes_to_the_server_as_what_it_answers_and_is_never_remembered() {
        let code = |request| second_factor(&LoginCode { request, code: "246813".into() });
        for (request, expected) in [
            (CodeRequest::Authenticator, TwoFactorProvider::Authenticator),
            (CodeRequest::Email { address: None }, TwoFactorProvider::Email),
            (CodeRequest::YubiKey, TwoFactorProvider::YubiKey),
        ] {
            match code(request) {
                SecondFactor::Code { provider, code, remember } => {
                    assert_eq!((provider, code.as_str(), remember), (expected, "246813", false));
                }
                other => panic!("expected a code of {expected:?} | received: {other:?}"),
            }
        }
        assert!(
            matches!(code(CodeRequest::NewDevice), SecondFactor::NewDeviceCode(code) if code.as_str() == "246813")
        );
        assert_eq!(kdf_change(false), KdfChange::RefuseWeaker);
        assert_eq!(kdf_change(true), KdfChange::AcceptAny);
    }

    #[test]
    fn sync_errors_tell_a_login_that_is_due_from_a_result_that_came_too_late() {
        let ended = sync_error(&AccountError::LoginRequired { reason: "no stored session".into() });
        assert!(
            matches!(&ended, SyncError::LoginRequired(reason) if reason.contains("no stored session")),
            "received: {ended:?}"
        );
        let late = sync_error(&AccountError::StaleSync {
            user_id: "user-1".into(),
            received: "the account logged out".into(),
        });
        assert!(
            matches!(&late, SyncError::Superseded(reason) if reason.contains("the account logged out")),
            "received: {late:?}"
        );
        let offline = sync_error(&AccountError::Api(ApiError::Timeout));
        assert!(matches!(offline, SyncError::Unavailable(_)), "received: {offline:?}");
    }

    #[test]
    fn write_errors_keep_the_clients_advice_and_their_kind() {
        let cases = [
            (AccountError::WriteConflict { id: "item-1".into() }, "sync and edit again"),
            (AccountError::WriteItemMissing { id: "item-1".into() }, "deleted elsewhere"),
            (
                AccountError::WriteRefused {
                    expected: "an item name".into(),
                    received: "an empty one".into(),
                },
                "an item name",
            ),
            (AccountError::LoginRequired { reason: "no stored session".into() }, "no stored"),
            (AccountError::Api(ApiError::Timeout), ""),
            (
                AccountError::WriteOutcomeUnknown { cause: "a timeout".into() },
                "may have been saved",
            ),
            (AccountError::Vault(ModelError::ItemNotFound { id: "item-2".into() }), "item-2"),
            (
                AccountError::WrongState {
                    operation: "vault write",
                    expected: "unlocked",
                    received: "locked",
                },
                "locked",
            ),
        ];
        let kinds: Vec<String> = cases
            .iter()
            .map(|(error, advice)| {
                let mapped = write_error(error);
                assert!(
                    mapped.to_string().contains(advice),
                    "(advice {advice:?}) received: {mapped}"
                );
                format!("{mapped:?}").split('(').next().unwrap_or_default().to_owned()
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "Conflict",
                "ItemMissing",
                "Refused",
                "LoginRequired",
                "Unavailable",
                "OutcomeUnknown",
                "ItemMissing",
                "NotUnlocked"
            ]
        );
    }

    #[test]
    fn an_account_refuses_to_write_while_logged_out_and_to_finish_a_write_that_is_not_its_own() {
        let scratch = Scratch::new("client-write-refused");
        let mut account = ClientAccount::open(
            "https://vault.example.com",
            &scratch.0.path().join("vault"),
            scratch.credentials(),
        )
        .unwrap();
        let refused =
            account.start_write(VaultWrite::Trash { id: "item-1" }).map(drop).unwrap_err();
        assert!(
            matches!(refused, WriteError::NotUnlocked(ClosedVault::LoggedOut, _)),
            "(write to a logged-out account): received: {refused:?}"
        );
        let refused = account.folders().unwrap_err();
        assert!(
            matches!(refused, WriteError::NotUnlocked(ClosedVault::LoggedOut, _)),
            "(folders of a logged-out account): received: {refused:?}"
        );
        let refused = account.editable_item("item-1").unwrap_err();
        assert!(refused.to_string().contains("locked"), "received: {refused}");
        let refused = account.trashed_items().unwrap_err();
        assert!(refused.to_string().contains("locked"), "received: {refused}");
        assert_eq!(
            account.finish_write(SentWrite::new("not a write")).map(drop),
            Err(WriteError::Unavailable(
                "(write result): expected what this account's own write sent | received: \
                 something else"
                    .into()
            ))
        );
    }

    #[test]
    fn an_account_refuses_to_sync_while_logged_out_and_to_finish_a_sync_that_is_not_its_own() {
        let scratch = Scratch::new("client-sync-refused");
        let mut account = ClientAccount::open(
            "https://vault.example.com",
            &scratch.0.path().join("vault"),
            scratch.credentials(),
        )
        .unwrap();

        assert_eq!(account.last_sync(), None);
        let refused = account.start_sync().map(drop).unwrap_err();
        assert_eq!(
            refused,
            SyncError::Unavailable(
                "(sync): expected the account unlocked | received: logged out".into()
            )
        );
        assert_eq!(
            account.finish_sync(FetchedVault::new("not a sync")),
            Err(SyncError::Unavailable(
                "(sync result): expected what this account's own sync fetched | received: \
                 something else"
                    .into()
            ))
        );
    }

    #[test]
    fn a_superseded_derivation_is_told_apart_from_a_wrong_password_by_type() {
        let superseded = AccountError::PasswordSuperseded { received: "what happened".into() };
        let error = password_finish_error(&superseded);
        assert_eq!(error, PasswordFinishError::Superseded("what happened".into()));
        // The daemon's words for it are the account's own.
        assert_eq!(VaultError::from(error).to_string(), superseded.to_string());
        let wrong = AccountError::Crypto(CryptoError::WrongPassword);
        assert_eq!(
            password_finish_error(&wrong),
            PasswordFinishError::Refused(VaultError::WrongPassword)
        );
    }

    #[test]
    fn an_account_that_never_logged_in_opens_logged_out_and_serves_nothing() {
        let scratch = Scratch::new("client-logged-out");
        let mut account = ClientAccount::open(
            "https://vault.example.com",
            &scratch.0.path().join("vault"),
            scratch.credentials(),
        )
        .unwrap();

        assert_eq!(account.state(), VaultState::LoggedOut { reason: None });
        assert!(account.ssh_keys().is_empty());
        assert_eq!(
            account.unlock("anything"),
            Err(VaultError::Unavailable(
                "(unlock): expected the account locked | received: logged out".into()
            ))
        );
        assert_eq!(
            account.verify_password("anything"),
            Err(VaultError::Unavailable(
                "(check password): expected the account locked or unlocked | received: logged out"
                    .into()
            ))
        );
        // The split halves refuse as the whole calls do, and take no other account's work.
        assert_eq!(
            account.start_password_check().map(|started| started.map(drop)),
            Some(Err(VaultError::Unavailable(
                "(check password): expected the account locked or unlocked | received: logged out"
                    .into()
            )))
        );
        let foreign = account.finish_password_check(DerivedPassword::new(()));
        assert_eq!(foreign, Err(foreign_derivation().into()));
        let foreign = account.finish_unlock(DerivedPassword::new(()));
        assert_eq!(foreign, Err(foreign_derivation().into()));
        let no_key = account.ssh_private_key("item-1").map(|_| ());
        assert_eq!(
            no_key,
            Err(VaultError::Unavailable(
                "(private key): expected an unlocked vault | received: locked".into()
            ))
        );
        assert_eq!(
            account.items(),
            Err(VaultError::Unavailable(
                "(vault items): expected an unlocked vault | received: locked".into()
            ))
        );
        let no_secret = account.reveal("item-1", SecretField::Totp, 0).map(|_| ());
        assert_eq!(
            no_secret,
            Err(VaultError::Unavailable(
                "(vault field): expected an unlocked vault | received: locked".into()
            ))
        );
        account.lock();
        assert_eq!(account.state(), VaultState::LoggedOut { reason: None });
        assert!(format!("{account:?}").starts_with("ClientAccount { state: LoggedOut"));
        assert_eq!(account.login_method(), None);
        assert_eq!(
            account.finish_login(FetchedLogin::new("not a login")),
            Err(LoginError::Unavailable(
                "(login result): expected what this account's own login fetched | received: \
                 something else"
                    .into()
            ))
        );
    }

    #[test]
    fn a_server_the_client_refuses_is_named_in_the_error() {
        let scratch = Scratch::new("client-bad-server");
        let error = ClientAccount::open(
            "http://vault.example.com",
            &scratch.0.path().join("vault"),
            scratch.credentials(),
        )
        .unwrap_err();
        assert!(
            matches!(&error, VaultError::Unavailable(reason) if reason.contains("vault.example.com")),
            "(plain http to another machine): expected a refusal naming the server | received: {error:?}"
        );
    }
}
