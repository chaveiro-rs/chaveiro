// SPDX-License-Identifier: GPL-3.0-or-later

//! What the daemon asks of any vault: [`VaultAccount`], the items and errors it answers
//! with, and the capabilities one source has and another lacks.

use std::collections::BTreeMap;
use std::fmt;

use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::secret::SecretBytes;
use chaveiro_vault::account::ItemContent;
use chaveiro_vault::model::{FieldSummary, ItemType, SecretField, UriMatch};
use zeroize::Zeroizing;

use super::password_proof::foreign_derivation;
use super::{
    CardItem, DerivedPassword, FetchedVault, IdentityItem, KeyDerive, LoginItem, NoteItem,
    PasswordDerive, PasswordFinishError, VaultDatabaseWriting, VaultFetch, VaultKeyChanging,
    VaultLogin, VaultQuickUnlocking, VaultSync, VaultWarning, VaultWrite, VaultWriting, WriteError,
};

/// Declares a type that one half of an operation hands to the other: the account's own
/// types, which this module does not know. What is inside is never printed.
macro_rules! account_handoff {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(Box<dyn Any + Send>);

        impl $name {
            /// Wraps what an account's own half returned.
            #[must_use]
            pub fn new<T: Any + Send>(inner: T) -> Self {
                Self(Box::new(inner))
            }

            /// What is inside, when it is a `T`.
            #[must_use]
            pub fn into_inner<T: Any>(self) -> Option<T> {
                self.0.downcast().ok().map(|inner| *inner)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}
pub(super) use account_handoff;

/// What state the account is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultState {
    /// No copy of the vault on this device.
    LoggedOut {
        /// Why, when a copy was there and could not be used.
        reason: Option<String>,
    },
    /// A copy on this device, its keys not in memory.
    Locked {
        /// The account.
        email: String,
        /// The session with the server ended: syncing needs a new login.
        login_required: bool,
    },
    /// The keys are in memory.
    Unlocked {
        /// The account.
        email: String,
        /// The session with the server ended: syncing needs a new login.
        login_required: bool,
    },
}

impl VaultState {
    /// True when the vault's secrets can be read without the master password.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked { .. })
    }
}

impl fmt::Display for VaultState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (state, account, login_required) = match self {
            Self::LoggedOut { reason: None } => return f.write_str("logged out"),
            Self::LoggedOut { reason: Some(reason) } => {
                return write!(f, "logged out ({reason})");
            }
            Self::Locked { email, login_required } => ("locked", email, *login_required),
            Self::Unlocked { email, login_required } => ("unlocked", email, *login_required),
        };
        write!(f, "{state}, {account}")?;
        if login_required {
            f.write_str(", needs a new login to sync")?;
        }
        Ok(())
    }
}

/// One SSH key item of the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSshKey {
    /// The item's id.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// The public key line, when the item has a well-formed one.
    pub public_key: Option<String>,
    /// The policy the item carries. `None` while the vault is locked: the list then comes
    /// from a copy nothing authenticates, which may say who the keys are and never what
    /// they may do.
    pub policy: Option<KeyPolicy>,
}

/// One item of an unlocked vault, as much of it as a list shows: never a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultItem {
    /// The item's id.
    pub id: String,
    /// The item's name; empty when it did not decrypt.
    pub name: String,
    /// What kind of item it is.
    pub item_type: ItemType,
    /// A second line for lists: a login's user name, a card's brand and last digits.
    pub subtitle: Option<String>,
    /// A login's user name.
    pub username: Option<String>,
    /// A login's URIs.
    pub uris: Vec<String>,
    /// The match setting of each of [`VaultItem::uris`], in the same order; `None` for the
    /// default. Empty when the source has no such setting.
    pub uri_matches: Vec<Option<UriMatch>>,
    /// An SSH key item's public key line.
    pub public_key: Option<String>,
    /// An SSH key item's `SHA256:` fingerprint.
    pub fingerprint: Option<String>,
    /// The custom fields, in order: [`SecretField::CustomField`] takes the index.
    pub custom_fields: Vec<FieldSummary>,
    /// Marked as a favorite.
    pub favorite: bool,
    /// The name of the folder it is in, when it is in one whose name decrypted.
    pub folder: Option<String>,
    /// The secrets that hold a value, custom fields included. Never the values.
    pub stored_secrets: Vec<SecretField>,
    /// The organization that owns the item; `None` for a personal item.
    pub organization_id: Option<String>,
    /// That organization's name, for the dialog that asks before a change to the item.
    pub organization: Option<String>,
    /// Why the account would refuse to change the item's content, in `expected |
    /// received` words; `None` when it would not. Whether the content reads back is
    /// [`VaultWriting::editable_item`]'s to say.
    pub edit_refusal: Option<String>,
    /// Why the account would refuse to move the item to the trash; `None` when it would
    /// not.
    pub trash_refusal: Option<String>,
    /// Why the account would refuse to bring the item back from the trash; `None` when it
    /// would not. Every item outside the trash has one.
    pub restore_refusal: Option<String>,
    /// A card's fields that are not secrets; `None` for another kind.
    pub card: Option<chaveiro_proto::VaultListedCard>,
    /// An identity's fields that are not secrets; `None` for another kind.
    pub identity: Option<chaveiro_proto::VaultListedIdentity>,
    /// Asks for the master password again before a secret of it is shown, copied or
    /// changed, whatever `cli_gate` says. Only an account item can.
    pub reprompt: bool,
    /// The organization hides the password, the hidden fields and the password history
    /// from this member: they are not released.
    pub password_hidden: bool,
    /// Why nothing of the item but what the list shows can be read or changed, in
    /// `expected | received` words: another entry of the database has its id. `None` for
    /// every other item.
    pub unreadable: Option<String>,
    /// The files attached to the item, without their content.
    pub attachments: Vec<chaveiro_proto::VaultAttachment>,
}

/// The content of an item of a type the daemon edits, secrets included: what a create
/// writes and what an edit starts from. Wiped when dropped, as each item type is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditableItem {
    /// A login.
    Login(LoginItem),
    /// A secure note.
    Note(NoteItem),
    /// A card.
    Card(CardItem),
    /// An identity, boxed: its 18 fields make it the largest by far.
    Identity(Box<IdentityItem>),
    /// The parts of an SSH key item an edit changes: its name, notes, custom fields (the
    /// `chaveiro.*` policy fields among them) and folder. The key is no part of it and stays
    /// as stored. Never created this way: a new key goes through
    /// [`PlannedWrite::CreateSshKey`](super::PlannedWrite::CreateSshKey).
    SshKey(NoteItem),
}

impl EditableItem {
    /// The item's type.
    #[must_use]
    pub const fn item_type(&self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::Note(_) => ItemType::SecureNote,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
            Self::SshKey(_) => ItemType::SshKey,
        }
    }

    /// Its content, to create it in an organization.
    ///
    /// # Errors
    /// [`WriteError::Refused`] for an SSH key.
    pub(super) fn shared_content(&self) -> Result<ItemContent<'_>, WriteError> {
        Ok(match self {
            Self::Login(item) => ItemContent::Login(item),
            Self::Note(item) => ItemContent::Note(item),
            Self::Card(item) => ItemContent::Card(item),
            Self::Identity(item) => ItemContent::Identity(item),
            Self::SshKey(_) => {
                return Err(WriteError::Refused(
                    "(vault write): expected a new login, secure note, card or identity | \
                     received: an SSH key"
                        .to_owned(),
                ));
            }
        })
    }

    /// The write that creates it.
    ///
    /// # Errors
    /// [`WriteError::Refused`] for an SSH key, which has a write of its own.
    pub(super) fn create(&self) -> Result<VaultWrite<'_>, WriteError> {
        Ok(match self {
            Self::Login(item) => VaultWrite::CreateLogin(item),
            Self::Note(item) => VaultWrite::CreateNote(item),
            Self::Card(item) => VaultWrite::CreateCard(item),
            Self::Identity(item) => VaultWrite::CreateIdentity(item),
            Self::SshKey(_) => {
                return Err(WriteError::Refused(
                    "(vault write): expected a new login, secure note, card or identity | \
                     received: an SSH key without its key; `chaveiro ssh new` makes one"
                        .to_owned(),
                ));
            }
        })
    }

    /// The write that makes item `id` hold it.
    pub(super) fn update<'a>(&'a self, id: &'a str) -> VaultWrite<'a> {
        match self {
            Self::Login(item) => VaultWrite::UpdateLogin { id, item },
            Self::Note(item) => VaultWrite::UpdateNote { id, item },
            Self::Card(item) => VaultWrite::UpdateCard { id, item },
            Self::Identity(item) => VaultWrite::UpdateIdentity { id, item },
            Self::SshKey(item) => VaultWrite::UpdateSshKey { id, item },
        }
    }

    /// The folder the item is in, by the id the vault gives it; `None` for no folder.
    #[must_use]
    pub fn folder_id(&self) -> Option<&str> {
        match self {
            Self::Login(item) => item.folder_id.as_deref(),
            Self::Note(item) | Self::SshKey(item) => item.folder_id.as_deref(),
            Self::Card(item) => item.folder_id.as_deref(),
            Self::Identity(item) => item.folder_id.as_deref(),
        }
    }

    /// Puts the item in folder `folder_id`, an id [`VaultWriting::folder`] gave, or in
    /// no folder for `None`.
    pub fn set_folder_id(&mut self, folder_id: Option<String>) {
        match self {
            Self::Login(item) => item.folder_id = folder_id,
            Self::Note(item) | Self::SshKey(item) => item.folder_id = folder_id,
            Self::Card(item) => item.folder_id = folder_id,
            Self::Identity(item) => item.folder_id = folder_id,
        }
    }
}

/// One secret of an item, decrypted for [`VaultAccount::reveal`].
pub struct RevealedSecret {
    /// The value; for a TOTP field, the current code. Wiped when dropped.
    pub value: Zeroizing<String>,
    /// For a TOTP field: how many seconds the code stays valid.
    pub seconds_remaining: Option<u32>,
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("seconds_remaining", &self.seconds_remaining)
            .finish_non_exhaustive()
    }
}

/// Why a vault operation failed. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// The master password is wrong.
    WrongPassword,
    /// Anything else, in words that name what was expected and what was found.
    Unavailable(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("wrong master password"),
            Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for VaultError {}

/// The answer of a source that keeps no password history for [`VaultAccount`] to read.
fn no_password_history(item_id: &str) -> VaultError {
    VaultError::Unavailable(format!(
        "(password history of item {item_id}): expected an account on a server | received: a \
         source that keeps none"
    ))
}

/// The answer of a source that hands out no attachment.
fn no_attachments(item_id: &str) -> VaultError {
    VaultError::Unavailable(format!(
        "(attachment of item {item_id}): expected a vault that keeps files | received: one \
         that does not"
    ))
}

/// One vault, as much of it as the daemon needs whatever its source: its state, its SSH
/// keys, its items and one secret at a time.
///
/// What only some sources do is a capability the source hands out or does not: logging in
/// to a server ([`VaultLogin`]), bringing a newer copy ([`VaultSync`]), changing items
/// ([`VaultWriting`]) and unlocking with a system credential ([`VaultQuickUnlocking`]). A
/// source has a capability for as long as it lives or never: [`VaultService`](super::VaultService)
/// asks once.
pub trait VaultAccount: Send {
    /// The state the account is in.
    fn state(&self) -> VaultState;

    /// The SSH key items, empty when logged out.
    fn ssh_keys(&self) -> Vec<VaultSshKey>;

    /// The policy of SSH key item `item_id` as [`VaultAccount::ssh_keys`] gives it now,
    /// `None` when it is not listed or the listing carries none. Read for every key at
    /// every look at the served keys and at every signature, so a source that finds one
    /// item by itself does, without building the list.
    fn ssh_key_policy(&self, item_id: &str) -> Option<KeyPolicy> {
        self.ssh_keys().into_iter().find(|item| item.id == item_id)?.policy
    }

    /// The certificate line of each SSH key item that has a `chaveiro.certificate` field,
    /// by item id. Custom fields are readable only while unlocked: empty otherwise. An
    /// account with no such field says nothing, which is the default.
    fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    /// Why each SSH key item that [`VaultAccount::ssh_keys`] lists without a public key
    /// has none, by item id, when the source knows more than that it is missing: a key in
    /// a format the agent does not read, a key kept outside the vault. In `expected |
    /// received` words. An account that only ever misses the key itself says nothing,
    /// which is the default.
    fn ssh_key_problems(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    /// Starts an unlock of a locked vault with the master password, without the network.
    /// The step it returns derives the key from the password without the account; what it
    /// makes goes to [`VaultAccount::finish_unlock`].
    fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError>;

    /// Unlocks with what the step of [`VaultAccount::start_unlock`] derived. An account
    /// that changed since the start refuses it as [`PasswordFinishError::Superseded`] and
    /// stays as it is. Returns what the account's key derivation warrants a warning for.
    fn finish_unlock(
        &mut self,
        derived: DerivedPassword,
    ) -> Result<Vec<VaultWarning>, PasswordFinishError>;

    /// [`VaultAccount::start_unlock`], its step and [`VaultAccount::finish_unlock`] in a
    /// row, for a caller that has the account to itself.
    fn unlock(&mut self, password: &str) -> Result<Vec<VaultWarning>, VaultError> {
        let derive = self.start_unlock()?;
        Ok(self.finish_unlock(derive(password))?)
    }

    /// Checks the master password against an unlocked vault and changes nothing.
    fn verify_password(&self, password: &str) -> Result<(), VaultError>;

    /// The same check for a source whose check derives a key, split so the account is free
    /// meanwhile; what the step makes goes to [`VaultAccount::finish_password_check`].
    /// `None`, the default, for a source whose check derives nothing:
    /// [`VaultAccount::verify_password`] answers it under the account.
    fn start_password_check(&self) -> Option<Result<PasswordDerive, VaultError>> {
        None
    }

    /// Judges what the step of [`VaultAccount::start_password_check`] derived. An account
    /// that changed since the start refuses it as [`PasswordFinishError::Superseded`]: the
    /// password proves nothing about it.
    fn finish_password_check(&self, derived: DerivedPassword) -> Result<(), PasswordFinishError> {
        drop(derived);
        Err(foreign_derivation().into())
    }

    /// Drops the keys. Locking a vault that is not unlocked does nothing.
    fn lock(&mut self);

    /// A value sealed in the session the unlocked vault's secrets are sealed in, for a test
    /// to see that session end. `None` while locked, and for an account that seals nothing.
    #[cfg(test)]
    fn sealing_probe(&self) -> Option<chaveiro_core::seal::SealedValue> {
        None
    }

    /// Why the memory sealer of the unlocked vault fails, when it does: the vault then
    /// looks unlocked and nothing it sealed opens, so [`VaultService`](super::VaultService) locks
    /// it. `None` while it works, while locked, and for an account that seals nothing.
    fn sealer_failure(&self) -> Option<String> {
        None
    }

    /// A 32-byte key for authenticating a record of the agent's own, which only whoever
    /// can unlock this vault can derive: a one-way function of the account's secret key
    /// with `label` as its context. `None` while locked, and for a source whose secrets a
    /// program of the user's can read for itself (a database opened by a key file alone).
    /// The same unlocked account gives the same key on every unlock.
    fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let _ = label;
        None
    }

    /// [`VaultAccount::start_derived_key`] and its step in a row, for the tests.
    #[cfg(test)]
    fn derived_key_for_password(
        &self,
        password: &str,
        label: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        self.start_derived_key(label)?(password)
    }

    /// Starts working out from `password` the key [`VaultAccount::derived_key`] gives for
    /// `label`, from what the account keeps on this device: the step gives the same bytes
    /// when the password is the one that opens the vault this account holds, and different
    /// ones for a password that opens another vault of the same shape. Never taken from the
    /// source's say-so, so a server that accepts any password gives no key for it. It works
    /// locked or unlocked and changes nothing. A source that derives no key (see
    /// [`VaultAccount::derived_key`]) says so. The step runs without the account.
    fn start_derived_key(&self, label: &[u8]) -> Result<KeyDerive, VaultError> {
        let _ = label;
        Err(VaultError::Unavailable(
            "(derived key): expected a source whose master password makes a key | received: a \
             source that makes none"
                .to_owned(),
        ))
    }

    /// The private key of the SSH key item `item_id`, as the OpenSSH text the item stores.
    /// Needs an unlocked vault.
    fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError>;

    /// The items of an unlocked vault, without the ones in the trash.
    fn items(&self) -> Result<Vec<VaultItem>, VaultError>;

    /// The items of an unlocked vault that are in the trash.
    fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError>;

    /// The items of [`VaultAccount::items`], or of [`VaultAccount::trashed_items`] with
    /// `trashed`, whose id and name `wanted` takes, in their order. A source that builds
    /// each item on demand builds only those.
    fn items_matching(
        &self,
        trashed: bool,
        wanted: &dyn Fn(&str, &str) -> bool,
    ) -> Result<Vec<VaultItem>, VaultError> {
        let mut items = if trashed { self.trashed_items()? } else { self.items()? };
        items.retain(|item| wanted(&item.id, &item.name));
        Ok(items)
    }

    /// SSH key item `item_id` of an unlocked vault, when it is in the trash, as
    /// [`VaultAccount::ssh_keys`] would give it once restored: its policy included.
    fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError>;

    /// One secret of item `item_id`, `None` when the item holds no such value. For
    /// [`SecretField::Totp`] it is the code current at `unix_seconds`, never the seed.
    /// Needs an unlocked vault.
    fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError>;

    /// Starts reading the content of attachment `attachment_id` of item `item_id` of an
    /// unlocked vault, and returns what has to run without the account: a download for a
    /// server. Hand what it returns to [`VaultAccount::finish_attachment`].
    fn start_attachment(
        &mut self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<VaultFetch, VaultError> {
        let _ = attachment_id;
        Err(no_attachments(item_id))
    }

    /// The content [`VaultAccount::start_attachment`] set out to read.
    fn finish_attachment(
        &mut self,
        fetched: FetchedVault,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let _ = fetched;
        Err(no_attachments("(fetched)"))
    }

    /// The dates of item `item_id`'s password history, oldest first, for an account on a
    /// server. A KeePass database keeps whole versions, which
    /// [`VaultDatabaseWriting::history`] lists. Needs an unlocked vault.
    fn password_history(&self, item_id: &str) -> Result<Vec<Option<String>>, VaultError> {
        Err(no_password_history(item_id))
    }

    /// Entry `number` of that history, 1 for the oldest.
    fn previous_password(&self, item_id: &str, number: u32) -> Result<RevealedSecret, VaultError> {
        let _ = number;
        Err(no_password_history(item_id))
    }

    /// The login to a server, for a source that has an account on one. None is the
    /// default: a source that is a file has nobody to log in to.
    fn login_capability(&mut self) -> Option<&mut dyn VaultLogin> {
        None
    }

    /// The way to a newer copy of the vault, for a source that has one elsewhere.
    fn sync_capability(&mut self) -> Option<&mut dyn VaultSync> {
        None
    }

    /// The changes to items, for a source that writes. A source that writes but cannot
    /// right now (a database file the user made read-only) hands none out, and says why in
    /// [`write_unavailable`](Self::write_unavailable).
    fn write_capability(&mut self) -> Option<&mut dyn VaultWriting> {
        None
    }

    /// The changes only a KeePass database takes, beside those of
    /// [`write_capability`](Self::write_capability): none for any other source.
    fn database_capability(&mut self) -> Option<&mut dyn VaultDatabaseWriting> {
        None
    }

    /// Why a source that writes does not now, in `expected | received` words; `None` for a
    /// source that only reads, or that writes.
    fn write_unavailable(&self) -> Option<String> {
        None
    }

    /// Quick unlock, for a source that can seal its key under a system credential.
    fn quick_unlock_capability(&mut self) -> Option<&mut dyn VaultQuickUnlocking> {
        None
    }

    /// A change of master key, for a source that is a file under one: a KeePass database.
    /// None as for [`write_capability`](Self::write_capability) while the file cannot be
    /// written.
    fn key_change_capability(&mut self) -> Option<&mut dyn VaultKeyChanging> {
        None
    }
}

/// Which capabilities a vault's source has, asked once when the service takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultCapabilities {
    /// It logs in to a server and out of it: [`VaultLogin`].
    pub login: bool,
    /// It brings a newer copy when asked: [`VaultSync`] without a
    /// [`VaultSync::newer_copy_watch`], which syncs by itself and takes no requests.
    pub sync: bool,
    /// It changes items: [`VaultWriting`].
    pub write: bool,
    /// It unlocks with a system credential: [`VaultQuickUnlocking`].
    pub quick_unlock: bool,
    /// Its master key can be changed: [`VaultKeyChanging`].
    pub key_change: bool,
}

impl VaultCapabilities {
    /// What `account` hands out.
    pub(super) fn of(account: &mut dyn VaultAccount) -> Self {
        Self {
            login: account.login_capability().is_some(),
            sync: account.sync_capability().is_some_and(|sync| sync.newer_copy_watch().is_none()),
            write: account.write_capability().is_some(),
            quick_unlock: account.quick_unlock_capability().is_some(),
            key_change: account.key_change_capability().is_some(),
        }
    }
}
