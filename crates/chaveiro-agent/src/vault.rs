// SPDX-License-Identifier: GPL-3.0-or-later

//! The vault, as the daemon uses it: one account behind a lock, and its SSH keys served
//! beside the key files.
//!
//! [`VaultAccount`] is the boundary to the vault client, so everything here can be tested
//! without a server. [`VaultService`] owns the account, and [`VaultKeySource`] is how the
//! agent reaches the private key of one item: the key is at hand while the vault is
//! unlocked, and the master password unlocks the whole vault otherwise.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read as _};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError, mpsc};
use std::time::{Duration, Instant};

use chaveiro_core::audit::AuditEvent;
use chaveiro_core::config::{Config, KeySource as ConfiguredSource, VaultKeySelector};
use chaveiro_core::engine::Protection;
use chaveiro_core::policy::{KeyPolicy, OriginRule, PolicyOverride};
use chaveiro_core::secret::SecretBytes;
use chaveiro_prompt_proto as proto;
pub use chaveiro_proto::VaultWarning;
use chaveiro_ssh::agent::KeyEntry;
use chaveiro_ssh::certificate::{CertificateReading, CertificateSource};
use chaveiro_ssh::key::{
    KeyBacking, KeySource, PublicKeyInfo, QuickUnlockOffer, QuickUnlockRefusal, StartedQuickUnlock,
    UnlockError, private_key_from_openssh_text,
};
use chaveiro_vault::account::ItemContent;
pub use chaveiro_vault::account::LoginMethod;
pub use chaveiro_vault::account::VaultWrite;
pub use chaveiro_vault::account::{
    Availability, CHALLENGE_LEN, ProviderContext, ProviderError, QuickUnlockKeyProvider,
    QuickUnlockLimits, QuickUnlockStatus,
};
pub use chaveiro_vault::api::ApiKey;
pub use chaveiro_vault::api::SecurityKeyChallenge;
pub use chaveiro_vault::model::{CardItem, IdentityItem, LoginItem, NoteItem, SshKeyItem};
use chaveiro_vault::model::{FieldSummary, ItemType, SecretField, UriMatch};
use zeroize::Zeroizing;

use crate::keys::{KeyProblem, LoadedKeys};

pub(crate) mod approve_source;
pub mod client;
pub(crate) mod collections;
pub(crate) mod commands;
pub(crate) mod empty_trash;
pub(crate) mod folders;
pub(crate) mod history;
pub(crate) mod items;
pub mod keepass;
pub(crate) mod keepass_commands;
pub(crate) mod keepass_settings;
pub(crate) mod login;
pub(crate) mod move_item;
pub mod quick_unlock;
pub mod sso_callback;
pub mod touch_id;
pub mod tpm_pin;
pub(crate) mod transfer;
pub(crate) mod write;

pub use quick_unlock::{QuickUnlockSystem, VaultKeyQuickUnlock, WindowsHelloSystem};
pub use touch_id::TouchIdSystem;
pub use tpm_pin::TpmPinSystem;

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

/// Why the private key of an SSH key item is never read out of the vault.
pub(crate) const PRIVATE_KEY_REFUSAL: &str = "(vault field): expected a field other than the \
    SSH private key | received: the private key; it stays in the agent and is used through \
    ssh, under the key's own gate";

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
    /// as stored. Never created this way: a new key goes through [`PlannedWrite::CreateSshKey`].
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
    fn shared_content(&self) -> Result<ItemContent<'_>, WriteError> {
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
    fn create(&self) -> Result<VaultWrite<'_>, WriteError> {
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
    fn update<'a>(&'a self, id: &'a str) -> VaultWrite<'a> {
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

/// What an item's history keeps of the values an edit overwrites:
/// [`VaultWriting::old_values_kept`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldValuesKept {
    /// Every one: a KeePass database whose history limits have room for the entry.
    Every,
    /// A login's password, and no other value.
    Passwords,
    /// None: a KeePass database whose history limits drop the old version at once.
    Nothing,
}

/// What an item holds beyond the content [`EditableItem`] carries, counted, never read:
/// [`VaultWriting::item_extras`]. Each source fills what it has; the rest stays zero.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemExtras {
    /// Attached files. The key of a KeePass SSH key entry and its `KeeAgent.settings` are
    /// not counted: they are the key.
    pub attachments: usize,
    /// Passkeys of a login.
    pub passkeys: usize,
    /// Whether the item asks for the master password again before it shows a secret.
    pub reprompt: bool,
    /// Earlier versions kept: an account's password history, a KeePass entry's history.
    pub history: usize,
    /// Tags of a KeePass entry.
    pub tags: usize,
    /// Whether a KeePass entry expires on a date.
    pub expires: bool,
    /// Whether a KeePass entry has auto-type settings of its own.
    pub auto_type: bool,
    /// Whether a Bitwarden login fills itself in on page load.
    pub autofill_on_page_load: bool,
    /// When the item last changed, as an account dates it. A move reads it again before it
    /// trashes the original.
    pub revision: Option<String>,
    /// Parts of a KeePass entry the read for an edit does not take, named. A move refuses
    /// while one is there.
    pub uncarried: Vec<String>,
    /// Settings of a KeePass entry a new entry goes without: an icon, colours, plugin
    /// data. A move names them as left behind.
    pub settings: Vec<proto::LeftBehind>,
    /// Other KeePass entries whose field references point at this one.
    pub referenced_by: usize,
}

/// Why [`VaultService::trash_if_unchanged`] trashed nothing, or failed to.
#[derive(Debug)]
pub(crate) enum CheckedTrashError {
    /// The item is not as it was copied, or could not be checked; nothing was written.
    Changed(String),
    /// The item is no longer in the vault: another move or a trash took it.
    Gone(String),
    /// The trash itself failed.
    Write(WriteError),
}

/// Why [`VaultService::write_if_unchanged`] wrote nothing, or failed to.
#[derive(Debug)]
pub(crate) enum CheckedWriteError {
    /// What the user was asked about is not what the vault holds now, or could not be
    /// checked; nothing was written.
    Changed(String),
    /// The write itself failed.
    Write(WriteError),
}

/// A folder a write names, as the vault knows it: [`VaultWriting::folder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenFolder {
    /// What an item's `folder_id` holds for it: an account's folder id, or a KeePass group
    /// path.
    pub id: String,
    /// The name the dialog and the item list show, as [`VaultItem::folder`] gives it.
    pub name: String,
}

/// A collection of an organization the account sees: [`VaultWriting::collections`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionListing {
    /// Its id.
    pub id: String,
    /// Its name; empty when it did not decrypt.
    pub name: String,
    /// Its organization's id.
    pub organization_id: String,
    /// Its organization's name, as the server sends it; empty when it sent none.
    pub organization: String,
    /// Whether this member may add items to it.
    pub writable: bool,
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

/// Why quick unlock did not happen or could not be turned on. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockFailure {
    /// The master password given to turn quick unlock on is wrong.
    WrongPassword,
    /// The user cancelled the system prompt. Nothing changed.
    Cancelled,
    /// Quick unlock is not turned on, or an earlier failure removed it.
    NotEnrolled,
    /// The stored envelope cannot be used and was deleted, with the reason: the master
    /// password unlocks, and quick unlock has to be turned on again.
    Invalidated(String),
    /// Anything else, in words that name what was expected and what was found. The
    /// envelope is kept.
    Unavailable(String),
    /// The vault was locked, logged out or unlocked by another way while the system prompt
    /// was open, so the answer was thrown away, with the reason. Nothing was applied.
    Superseded(String),
    /// The master password was last typed longer ago than the age limit, in seconds: the
    /// envelope was deleted, and quick unlock is off until it is turned on again.
    Expired {
        /// The age limit, in seconds.
        max_age_seconds: u64,
    },
}

account_handoff! {
    /// What a quick unlock or an enrolment hands from its first half to its last, as
    /// [`FetchedVault`] does for a sync. Holds secrets and is wiped when dropped.
    QuickUnlockHandoff
}

/// The half of a quick unlock that asks the provider for the key and opens the envelope
/// with it. Runs without the account.
pub struct QuickUnlockPrompt {
    /// What the provider is asked to sign. The dialog that runs Windows Hello needs it
    /// before the provider is called.
    pub challenge: [u8; CHALLENGE_LEN],
    /// Asks the provider and opens the envelope.
    pub derive: QuickUnlockDerive,
}

/// What [`QuickUnlockPrompt::derive`] is.
pub type QuickUnlockDerive =
    Box<dyn FnOnce(&dyn QuickUnlockKeyProvider, &ProviderContext) -> QuickUnlockHandoff + Send>;

impl fmt::Debug for QuickUnlockPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickUnlockPrompt").finish_non_exhaustive()
    }
}

/// The half of an enrolment that proves the master password and asks the provider for a
/// new credential. Runs without the account, as often as the user needs to type the
/// password right.
pub struct QuickUnlockEnrolment {
    /// What the provider is asked to sign, as for [`QuickUnlockPrompt::challenge`].
    pub challenge: [u8; CHALLENGE_LEN],
    /// Proves the password, then asks the provider.
    pub enrol: QuickUnlockEnrol,
}

/// What [`QuickUnlockEnrolment::enrol`] is.
pub type QuickUnlockEnrol = Box<
    dyn Fn(
            &str,
            &dyn QuickUnlockKeyProvider,
            &ProviderContext,
        ) -> Result<QuickUnlockHandoff, QuickUnlockFailure>
        + Send,
>;

impl fmt::Debug for QuickUnlockEnrolment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickUnlockEnrolment").finish_non_exhaustive()
    }
}

/// The half of an unlock, or of a password check, that derives a key from the master
/// password. Runs without the account.
pub type PasswordDerive = Box<dyn FnOnce(&str) -> DerivedPassword + Send>;

account_handoff! {
    /// What a [`PasswordDerive`] made, on its way back to the account it came from. It holds
    /// key material, wiped when this is dropped, applied or not.
    DerivedPassword
}

/// The half of [`VaultAccount::start_derived_key`] that derives from the master
/// password. Runs without the account.
pub type KeyDerive = Box<dyn FnOnce(&str) -> Result<Zeroizing<[u8; 32]>, VaultError> + Send>;

/// The answer of a source that keeps no password history for [`VaultAccount`] to read.
fn no_password_history(item_id: &str) -> VaultError {
    VaultError::Unavailable(format!(
        "(password history of item {item_id}): expected an account on a server | received: a \
         source that keeps none"
    ))
}

pub(crate) use chaveiro_vault::account::MAX_ATTACHMENT_SIZE;

/// The answer of a source that hands out no attachment.
fn no_attachments(item_id: &str) -> VaultError {
    VaultError::Unavailable(format!(
        "(attachment of item {item_id}): expected a vault that keeps files | received: one \
         that does not"
    ))
}

/// A half of a password derivation handed to another account than the one that started it.
/// The service pairs them, so this does not happen; it is refused rather than guessed at.
fn foreign_derivation() -> VaultError {
    VaultError::Unavailable(
        "(password result): expected what this account's own derivation made | received: one \
         from another kind of vault"
            .to_owned(),
    )
}

/// Why the finish of a password derivation applied nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordFinishError {
    /// The account changed since the start, as the text says, so the password was not
    /// judged. Starting again derives against the account as it is now.
    Superseded(String),
    /// The account was as the start found it, and this is its answer.
    Refused(VaultError),
}

impl From<VaultError> for PasswordFinishError {
    fn from(error: VaultError) -> Self {
        Self::Refused(error)
    }
}

impl From<PasswordFinishError> for VaultError {
    fn from(error: PasswordFinishError) -> Self {
        match error {
            PasswordFinishError::Superseded(changed) => password_superseded(&changed),
            PasswordFinishError::Refused(error) => error,
        }
    }
}

/// What a derivation from the master password gets when the vault is not as it was at the
/// start: `changed` says what happened.
fn password_superseded(changed: &str) -> VaultError {
    VaultError::Unavailable(format!(
        "(password result): expected the vault as the password was typed for | received: \
         {changed}; nothing applied, try again"
    ))
}

/// The failure of an account that has no quick unlock.
fn quick_unlock_unsupported() -> QuickUnlockFailure {
    QuickUnlockFailure::Unavailable(
        "(quick unlock): expected a vault that supports it | received: this vault".to_owned(),
    )
}

/// The quick unlock of `account`, or why it has none.
fn quick_unlocking(
    account: &mut dyn VaultAccount,
) -> Result<&mut dyn VaultQuickUnlocking, QuickUnlockFailure> {
    account.quick_unlock_capability().ok_or_else(quick_unlock_unsupported)
}

/// The login of `account`, or why it has none.
fn logging_in(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultLogin, LoginError> {
    account.login_capability().ok_or_else(|| {
        LoginError::Unavailable(
            "(vault login): expected a vault with an account on a server | received: one \
             that has none, such as a database file; unlock it instead"
                .to_owned(),
        )
    })
}

/// The sync of `account`, or why it has none.
fn syncing(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultSync, SyncError> {
    account.sync_capability().ok_or_else(|| {
        SyncError::Unavailable(
            "(vault sync): expected a vault with a newer copy to bring | received: one that \
             has no other copy"
                .to_owned(),
        )
    })
}

/// The writing of `account`, or why it has none.
fn writing(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultWriting, WriteError> {
    if let Some(reason) = account.write_unavailable() {
        return Err(WriteError::Refused(reason));
    }
    account.write_capability().ok_or_else(|| {
        WriteError::Refused(
            "(vault write): expected a vault chaveiro changes | received: one it only reads; \
             change it with the program that owns it"
                .to_owned(),
        )
    })
}

/// The database changes of `account`, or why it has none: what [`writing`] says of a vault
/// that is not written, else that `change` takes a KeePass database.
fn database_writing<'account>(
    account: &'account mut dyn VaultAccount,
    change: &DatabaseOnly,
) -> Result<&'account mut dyn VaultDatabaseWriting, WriteError> {
    writing(account)?;
    account.database_capability().ok_or_else(|| change.unsupported())
}

/// A change only a KeePass database takes, in the words any other vault is refused it.
struct DatabaseOnly {
    /// What a write that reaches such a vault is refused under.
    operation: &'static str,
    /// Why a KeePass database is expected.
    expected: &'static str,
    /// What the vault is, to that write.
    received: &'static str,
    /// Where the account of a server makes the change.
    instead: &'static str,
}

impl DatabaseOnly {
    /// The refusal of a write that reached a vault with no such change to make.
    fn unsupported(&self) -> WriteError {
        WriteError::Refused(format!(
            "({}): expected a KeePass database, {} | received: a vault whose {}",
            self.operation, self.expected, self.received
        ))
    }
}

const FOLDER_CHANGES: DatabaseOnly = DatabaseOnly {
    operation: "vault folders",
    expected: "whose folders are groups in a tree, with a recycle bin",
    received: "an account's folders are only names",
    instead: "rename one to `parent/name` to show it under another",
};

fn no_folder_changes() -> WriteError {
    WriteError::Refused(
        "(vault folders): expected a vault whose folders can be changed | received: one whose \
         cannot"
            .to_owned(),
    )
}

const TRASH_EMPTYING: DatabaseOnly = DatabaseOnly {
    operation: "vault trash",
    expected: "whose recycle bin is emptied from here",
    received: "trash is not emptied from here",
    instead: "its trash is emptied in the web vault",
};

const ITEM_HISTORY: DatabaseOnly = DatabaseOnly {
    operation: "vault history",
    expected: "whose entries keep earlier versions",
    received: "item history is not read or changed from here",
    instead: "its item history is read in the web vault",
};

const DELETING_FOR_GOOD: DatabaseOnly = DatabaseOnly {
    operation: "vault delete",
    expected: "which is deleted from for good here",
    received: "content is not deleted for good from here",
    instead: "its content is deleted in the web vault",
};

const DATABASE_SETTINGS: DatabaseOnly = DatabaseOnly {
    operation: "database settings",
    expected: "whose key derivation, cipher and limits are set here",
    received: "settings are not changed from here",
    instead: "its settings are changed in the web vault",
};

/// The key change of `account`, or why it has none.
fn key_changing(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultKeyChanging, WriteError> {
    if let Some(reason) = account.write_unavailable() {
        return Err(WriteError::Refused(reason));
    }
    account.key_change_capability().ok_or_else(|| {
        WriteError::Refused(
            "(master key): expected a KeePass database | received: a vault whose key chaveiro \
             does not change"
                .to_owned(),
        )
    })
}

/// The most derivations one proof of the master password runs: a vault whose account
/// changes under each of them is reported instead of chased.
const PASSWORD_ROUNDS: u32 = 3;

/// How often a quick unlock waiting for the turn asks whether its caller gave up.
pub const QUICK_TURN_POLL: Duration = Duration::from_millis(50);

/// What a quick unlock did to the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickUnlockOutcome {
    /// The vault was locked and is unlocked now.
    Unlocked,
    /// Another unlock got there first, while the prompt was open or before it started: the
    /// vault is unlocked, and nothing here did it.
    AlreadyUnlocked,
}

/// A quick unlock started by [`VaultService::start_quick_unlock`]: the challenge is known,
/// the provider not asked yet. Holds the quick unlock turn until finished or dropped.
pub struct PendingQuickUnlock<'service> {
    service: &'service VaultService,
    _turn: MutexGuard<'service, ()>,
    prompt: QuickUnlockPrompt,
    /// The lock requests counted at the start: one more by the finish throws the answer
    /// away.
    lock_requests: u64,
}

impl fmt::Debug for PendingQuickUnlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingQuickUnlock").finish_non_exhaustive()
    }
}

impl PendingQuickUnlock<'_> {
    /// What the provider is asked to sign.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.prompt.challenge
    }

    /// Asks `provider` for the key, without the account, then unlocks and announces it, as
    /// [`VaultService::quick_unlock`] does.
    pub fn finish(
        self,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<QuickUnlockOutcome, QuickUnlockFailure> {
        let Self { service, _turn, prompt, lock_requests } = self;
        let answer = (prompt.derive)(provider, context);
        {
            let mut account = service.account();
            if service.lock_requests().count != lock_requests {
                return Err(QuickUnlockFailure::Superseded(
                    "(quick unlock result): expected no lock request while the prompt was open | \
                     received: one; the answer was thrown away and the vault stays locked"
                        .to_owned(),
                ));
            }
            let finished = quick_unlocking(account.as_mut())
                .and_then(|quick_unlock| quick_unlock.finish_quick_unlock(answer));
            match finished {
                Ok(reported) => service.kept_warnings().take(reported),
                // Another unlock won: nothing to apply and nothing to announce.
                Err(QuickUnlockFailure::Superseded(_)) if account.state().is_unlocked() => {
                    return Ok(QuickUnlockOutcome::AlreadyUnlocked);
                }
                Err(failure) => return Err(failure),
            }
        }
        service.mark_used();
        service.announce(VaultChange::Unlocked);
        Ok(QuickUnlockOutcome::Unlocked)
    }
}

/// An enrolment started by [`VaultService::start_enable_quick_unlock`]. Holds the quick
/// unlock turn until finished or dropped.
pub struct PendingQuickUnlockEnrolment<'service> {
    service: &'service VaultService,
    _turn: MutexGuard<'service, ()>,
    enrolment: QuickUnlockEnrolment,
}

impl fmt::Debug for PendingQuickUnlockEnrolment<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingQuickUnlockEnrolment").finish_non_exhaustive()
    }
}

impl PendingQuickUnlockEnrolment<'_> {
    /// What the provider is asked to sign.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.enrolment.challenge
    }

    /// Proves `password` and asks `provider` for the credential, without the account, then
    /// stores the envelope, as [`VaultService::enable_quick_unlock`] does.
    ///
    /// A wrong password ([`QuickUnlockFailure::WrongPassword`]) leaves the enrolment to
    /// try again, with the provider not asked. The password is proved here only, so the
    /// key derivation runs once per try. Nothing here unlocks a locked vault.
    pub fn finish(
        &mut self,
        password: &str,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<(), QuickUnlockFailure> {
        let enrolled = (self.enrolment.enrol)(password, provider, context)?;
        quick_unlocking(self.service.account().as_mut())?.finish_enable_quick_unlock(enrolled)?;
        self.service.password_proved();
        Ok(())
    }
}

impl fmt::Display for QuickUnlockFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("wrong master password"),
            Self::Cancelled => f.write_str(
                "(quick unlock): expected the user to pass the system prompt | received: \
                 cancelled",
            ),
            Self::NotEnrolled => f.write_str(
                "(quick unlock): expected quick unlock turned on | received: no envelope; \
                 unlock with the master password",
            ),
            Self::Invalidated(reason) | Self::Unavailable(reason) | Self::Superseded(reason) => {
                f.write_str(reason)
            }
            Self::Expired { max_age_seconds } => write!(
                f,
                "(quick unlock): expected the master password typed within the last \
                 {max_age_seconds} seconds | received: longer ago; quick unlock turned off, \
                 unlock with the master password and turn it on again"
            ),
        }
    }
}

impl std::error::Error for QuickUnlockFailure {}

/// The code a server asks for as the second step of a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeRequest {
    /// From an authenticator app.
    Authenticator,
    /// From an email that [`VaultService::send_login_email`] asks the server to send.
    Email {
        /// Where it goes, as far as the server reveals it: `j***@example.com`.
        address: Option<String>,
    },
    /// From an email the server already sent, because it has not seen this device before.
    NewDevice,
    /// The one-time password a YubiKey types when touched.
    YubiKey,
    /// A security key's signature over the server's challenge. The code of the answer is
    /// [`SecurityKeyChallenge::answer`].
    SecurityKey(Box<SecurityKeyChallenge>),
}

/// A code the user typed for a [`CodeRequest`].
#[derive(Clone, PartialEq, Eq)]
pub struct LoginCode {
    /// What the code answers.
    pub request: CodeRequest,
    /// The code. Short-lived, and still not for logs.
    pub code: String,
}

impl fmt::Debug for LoginCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginCode").field("request", &self.request).finish_non_exhaustive()
    }
}

/// Why a login did not go through. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    /// The server does not know this email with this master password.
    WrongCredentials,
    /// The password was right; the server wants this code as well.
    CodeRequired(CodeRequest),
    /// The code was refused.
    WrongCode,
    /// The server offers weaker key derivation settings than the ones this device knows
    /// for the account, or other ones. Nothing was sent. The text says which; a login
    /// told to accept the change goes through.
    KdfChanged(String),
    /// The account takes no password login: it has to use single sign-on.
    SsoRequired {
        /// The refusal, with the server's words.
        reason: String,
        /// What `vault login --sso` needs after it here, if anything.
        argument: Option<String>,
    },
    /// Anything else, in words that name what was expected and what was found.
    Unavailable(String),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongCredentials => f.write_str("wrong email or master password"),
            Self::CodeRequired(request) => write!(f, "a code is required: {request:?}"),
            Self::WrongCode => f.write_str("the code was refused"),
            Self::KdfChanged(reason)
            | Self::SsoRequired { reason, .. }
            | Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for LoginError {}

/// Why a sync brought nothing. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// The server ended the session: a login comes first. What is on the device stays
    /// usable.
    LoginRequired(String),
    /// The account was locked or logged out before the sync started, or locked, logged
    /// out or synced by someone else while the server answered. Nothing was applied, and
    /// nothing is wrong.
    Superseded(String),
    /// Anything else, in words that name what was expected and what was found.
    Unavailable(String),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoginRequired(reason) | Self::Superseded(reason) | Self::Unavailable(reason) => {
                f.write_str(reason)
            }
        }
    }
}

impl std::error::Error for SyncError {}

account_handoff! {
    /// What the network half of a sync brought back. Only the account that started the sync
    /// knows what is inside.
    FetchedVault
}

account_handoff! {
    /// What the network half of a login brought back, unlocked with the master password but
    /// not applied. Only the account that started the login knows what is inside.
    FetchedLogin
}

/// The part of a login that runs without the account: the network calls and the key
/// derivation. From the `start_` methods of [`VaultAccount`].
pub type LoginStep<T> = Box<dyn FnOnce() -> T + Send>;

/// How an API key login, halfway, unlocks what it downloaded: without the account and
/// without the network. Implemented by what each account's own start hands over.
pub trait DownloadUnlock: Send {
    /// Derives the master key from `password` and opens the download with it, for
    /// [`VaultLogin::finish_login`]. `accept_kdf_change` goes past
    /// [`LoginError::KdfChanged`].
    fn unlock_vault(&self, password: &str, accept_kdf_change: bool) -> FetchedLogin;
}

/// An API key login halfway, from [`VaultLogin::start_api_key_login`]: the server took
/// the key; the master password has yet to open the vault. What is inside holds the key
/// and is wiped when dropped.
pub struct PendingLogin {
    email: String,
    inner: Box<dyn DownloadUnlock>,
    /// The items [`VaultService`] kept out of its lists as trashed when the download began:
    /// the ones the download says the truth about.
    trashed_before: BTreeSet<String>,
}

impl PendingLogin {
    /// Wraps what an account's own start returned, for the account of `email`.
    #[must_use]
    pub fn new(email: String, inner: impl DownloadUnlock + 'static) -> Self {
        Self { email, inner: Box::new(inner), trashed_before: BTreeSet::new() }
    }

    /// The account the key belongs to, as the server names it.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Unlocks the download with the master password, as [`DownloadUnlock::unlock_vault`].
    /// It can be tried again with another password.
    #[must_use]
    pub fn unlock(&self, password: &str, accept_kdf_change: bool) -> FetchedLogin {
        self.inner.unlock_vault(password, accept_kdf_change)
    }
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin").field("email", &self.email).finish_non_exhaustive()
    }
}

/// The network half that starts a single sign-on, run without the account.
pub type SsoStart = LoginStep<Result<Box<dyn BrowserSignIn>, LoginError>>;

/// A single sign-on waiting for the browser, from [`VaultLogin::start_sso_login`].
/// Implemented by what each account's own start hands over.
pub trait BrowserSignIn: Send {
    /// The address the browser has to open.
    fn authorize_url(&self) -> &str;

    /// The `state` the redirect back must carry.
    fn state(&self) -> &str;

    /// Trades the code the browser brought back for the encrypted vault, without the
    /// account. `second_step` answers an earlier [`LoginError::CodeRequired`], with the
    /// same code of the browser. What it returns is unlocked with the master password.
    fn redeem(
        &self,
        code: &str,
        second_step: Option<&LoginCode>,
    ) -> Result<PendingLogin, LoginError>;
}

/// The network half of a sync, from [`VaultSync::start_sync`]. It runs without the
/// account, so the account is free while the server answers.
pub type VaultFetch = Box<dyn FnOnce() -> FetchedVault + Send>;

/// Why a write to the vault did not go through. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// The item changed on the server since this device last synced. Nothing was
    /// overwritten.
    Conflict(String),
    /// The item is gone from the server, or from the device since the write was asked
    /// for: trashed, or removed by a sync.
    ItemMissing(String),
    /// The vault is not unlocked: it was locked or logged out since the write was asked
    /// for.
    NotUnlocked(ClosedVault, String),
    /// The client does not write this: an organization item, another kind of item, an
    /// account whose items are sealed blobs, an empty name.
    Refused(String),
    /// More than one folder has the name a write asked for, so which one is meant is not
    /// known. Nothing is written until the user renames one of them.
    AmbiguousFolder(String),
    /// The server ended the session: a login comes first.
    LoginRequired(String),
    /// The write went out, no answer says whether the server took it, and the vault
    /// could not be synced to look: the change may have been saved.
    OutcomeUnknown(String),
    /// Anything else, in words that name what was expected and what was found. A
    /// transport error after the request went out does not prove the write failed.
    Unavailable(String),
}

/// Which way a vault is not unlocked. The two are opened by different commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedVault {
    /// An unlock opens it.
    Locked,
    /// No account is on this device, which a login changes; or, for a database file, the file
    /// cannot be read.
    LoggedOut,
}

impl WriteError {
    /// What a write, or a question about one, gets from a vault in `state`, which is not
    /// unlocked. `what` was asked for.
    fn not_unlocked(what: &str, state: &VaultState) -> Self {
        let (closed, received) = match state {
            VaultState::LoggedOut { reason: Some(reason) } => {
                (ClosedVault::LoggedOut, format!("logged out, {reason}"))
            }
            VaultState::LoggedOut { reason: None } => {
                (ClosedVault::LoggedOut, "logged out".to_owned())
            }
            VaultState::Locked { .. } | VaultState::Unlocked { .. } => {
                (ClosedVault::Locked, "locked".to_owned())
            }
        };
        Self::NotUnlocked(
            closed,
            format!("({what}): expected an unlocked vault | received: {received}"),
        )
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(reason)
            | Self::ItemMissing(reason)
            | Self::NotUnlocked(_, reason)
            | Self::Refused(reason)
            | Self::AmbiguousFolder(reason)
            | Self::LoginRequired(reason)
            | Self::OutcomeUnknown(reason)
            | Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for WriteError {}

account_handoff! {
    /// What the network half of a write brought back: the server's answer and the sync after
    /// it. Only the account that started the write knows what is inside.
    SentWrite
}

/// The network half of a write, from [`VaultWriting::start_write`]. It runs without the
/// account, so signatures go on while the server answers.
pub type WriteSend = Box<dyn FnOnce() -> SentWrite + Send>;

/// A write the server took, from [`VaultWriting::finish_write`].
#[derive(Debug)]
pub struct WriteDone {
    /// The item's id: the new one, for a create.
    pub item_id: String,
    /// The sync that followed, with warnings as [`VaultSync::finish_sync`] returns
    /// them. The write stands even when the sync failed.
    pub synced: Result<Vec<VaultWarning>, SyncError>,
}

/// What [`VaultService::write`] is asked to do. An edit is a function of the item as the
/// account holds it when the write starts, so it never works from an older copy.
pub enum PlannedWrite<'a> {
    /// Create this item.
    Create(&'a EditableItem),
    /// Replace item `id` with what `change` makes of its content. The change returns an
    /// item of the same type: the account refuses another.
    Edit {
        /// The item.
        id: &'a str,
        /// The change, applied to the item's content.
        change: &'a dyn Fn(EditableItem) -> Result<EditableItem, WriteError>,
    },
    /// As [`PlannedWrite::Edit`] for a login, and the history of item `id` gets
    /// `earlier_password` as a password the item once held: the one a merge of another login
    /// into it did not keep.
    EditWithEarlierPassword {
        /// The item.
        id: &'a str,
        /// The change, applied to the item's content; it returns a login.
        change: &'a dyn Fn(EditableItem) -> Result<EditableItem, WriteError>,
        /// The password to put in the history.
        earlier_password: &'a str,
    },
    /// Create this SSH key item.
    CreateSshKey(&'a SshKeyItem),
    /// Create this item of an organization in these collections of it.
    CreateShared {
        /// The item; not an SSH key.
        item: &'a EditableItem,
        /// The organization.
        organization_id: &'a str,
        /// Its collections, at least one.
        collection_ids: &'a [String],
    },
    /// Move item `id` to the trash.
    Trash {
        /// The item.
        id: &'a str,
    },
    /// Bring item `id` back from the trash.
    Restore {
        /// The item.
        id: &'a str,
    },
    /// Delete these items of a server account, already in the trash, for good.
    Delete {
        /// The items.
        ids: &'a [String],
    },
    /// Change a folder.
    Folder(FolderWrite<'a>),
    /// Delete everything in the trash for good.
    EmptyTrash,
    /// Change the earlier versions of an item.
    History(HistoryWrite<'a>),
    /// Change the settings of the database.
    Settings(SettingsWrite<'a>),
    /// Create all these items, and the folders they name, in one write.
    Import(&'a [transfer::ImportedItem]),
}

/// The settings of a database as [`VaultDatabaseWriting::database_settings`] reads them: nothing
/// secret, no seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseSettings {
    /// The format, as `KDBX 4.0`.
    pub format: String,
    /// The database's name.
    pub name: String,
    /// The database's description.
    pub description: String,
    /// The cipher: `aes256`, `chacha20` or `twofish`.
    pub cipher: String,
    /// The compression: `gzip` or `none`.
    pub compression: String,
    /// The key derivation.
    pub kdf: chaveiro_core::kdf::KdfCost,
    /// The recycle bin is used when an item is deleted.
    pub recycle_bin: bool,
    /// The folder the bin is; `None` when the file names none.
    pub recycle_bin_group: Option<BinFolder>,
    /// How many earlier versions an item keeps; -1 for no limit.
    pub history_max_items: i64,
    /// How many bytes of earlier versions an item keeps; -1 for no limit.
    pub history_max_size: i64,
}

/// The folder the recycle bin of a database is. The folder list leaves the bin out, so this
/// is how a settings request finds out which folder it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinFolder {
    /// The id a [`SettingsWrite::recycle_bin_group`] and a folder write name it by.
    pub id: String,
    /// Its path from the root, as `vault folder list` writes one: `Archive/Bin`.
    pub path: String,
}

/// The settings a [`PlannedWrite::Settings`] changes: each `None` is left as the file has it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettingsWrite<'a> {
    /// The database's name.
    pub name: Option<&'a str>,
    /// The database's description.
    pub description: Option<&'a str>,
    /// The cipher, as [`DatabaseSettings::cipher`] names it.
    pub cipher: Option<&'a str>,
    /// The compression, as [`DatabaseSettings::compression`] names it.
    pub compression: Option<&'a str>,
    /// The key derivation. The write is refused when the file's format cannot hold it.
    pub kdf: Option<chaveiro_core::kdf::KdfCost>,
    /// Whether the recycle bin is used.
    pub recycle_bin: Option<bool>,
    /// The id of the folder that is the recycle bin from now on, as a folder listing gives
    /// it. What the old bin holds stays where it is.
    pub recycle_bin_group: Option<&'a str>,
    /// How many earlier versions an item keeps; -1 for no limit.
    pub history_max_items: Option<i64>,
    /// How many bytes of earlier versions an item keeps; -1 for no limit.
    pub history_max_size: Option<i64>,
}

/// One earlier version of an item, as [`VaultDatabaseWriting::history`] lists it: what it differs in,
/// never what that held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryVersion {
    /// When it was saved, in seconds since the Unix epoch; `None` when the file does not say.
    pub saved: Option<i64>,
    /// What it differs from the item as it is now in, in the item's order.
    pub differs: Vec<chaveiro_proto::VaultHistoryField>,
}

/// A change to the earlier versions of an item. A version is named by its place in the list
/// [`VaultDatabaseWriting::history`] gives, counted from 0 for the oldest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryWrite<'a> {
    /// Give item `id` the fields of version `index`; the item as it is now becomes the
    /// newest version.
    Restore {
        /// The item.
        id: &'a str,
        /// The version.
        index: usize,
    },
    /// Delete version `index` of item `id`, or every version for `None`.
    Remove {
        /// The item.
        id: &'a str,
        /// The version; `None` for all of them.
        index: Option<usize>,
    },
}

/// A folder of a vault that keeps its items in folders, as [`VaultWriting::folders`] lists
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderListing {
    /// The folder's id, as a [`FolderWrite`] names it.
    pub id: String,
    /// The id of the folder it is in; `None` for the top level.
    pub parent: Option<String>,
    /// Its name.
    pub name: String,
    /// The names from the top level to this folder, itself last. For a folder in the
    /// trash, from just below the trash, which is not named.
    pub path: Vec<String>,
    /// How many items are in it, those of its subfolders not counted.
    pub items: usize,
    /// It is in the trash, or is the trash.
    pub trashed: bool,
    /// Why it is not changed and receives nothing, in `expected | received` words.
    pub change_refusal: Option<String>,
}

/// What a removal would take, by the ids the vault gave: see
/// [`VaultDatabaseWriting::deletion_digest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion<'a> {
    /// The item of this id.
    Item(&'a str),
    /// The folder of this id, with everything in it.
    Folder(&'a str),
    /// Everything in the trash.
    RecycleBin,
}

/// A change to a folder, by the id [`VaultWriting::folders`] gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderWrite<'a> {
    /// Make a folder called `name`, in folder `parent` or at the top level.
    Create {
        /// Its name.
        name: &'a str,
        /// The folder it goes into; `None` for the top level. An account has no nesting.
        parent: Option<&'a str>,
    },
    /// Give folder `id` another name.
    Rename {
        /// The folder.
        id: &'a str,
        /// Its new name.
        name: &'a str,
    },
    /// Put folder `id`, with everything in it, in folder `parent`, or at the top level.
    Move {
        /// The folder.
        id: &'a str,
        /// The folder it goes into; `None` for the top level.
        parent: Option<&'a str>,
    },
    /// Move folder `id` and what is in it to the trash, or delete them for good when the
    /// vault has no trash.
    Remove {
        /// The folder.
        id: &'a str,
    },
    /// Bring folder `id` and what is in it back from the trash.
    Restore {
        /// The folder.
        id: &'a str,
    },
}

/// A write the server took, as [`VaultService::write`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The item's id: the new one, for a create.
    pub item_id: String,
    /// Why this device does not show the write yet, when the sync after it did not go
    /// through.
    pub sync_problem: Option<String>,
}

/// What changed about the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultChange {
    /// The master password unlocked it.
    Unlocked,
    /// It was locked.
    Locked,
    /// What the device holds was replaced or removed: a login, a logout, a sync.
    Replaced,
    /// A sync brought nothing; [`VaultService::sync_problem`] says why. What the device
    /// holds did not change.
    SyncFailed,
}

impl VaultChange {
    /// The change as an event of the control channel names it.
    #[must_use]
    pub const fn on_the_wire(self) -> chaveiro_proto::VaultChange {
        match self {
            Self::Unlocked => chaveiro_proto::VaultChange::Unlocked,
            Self::Locked => chaveiro_proto::VaultChange::Locked,
            Self::Replaced => chaveiro_proto::VaultChange::Replaced,
            Self::SyncFailed => chaveiro_proto::VaultChange::SyncFailed,
        }
    }
}

/// One vault, as much of it as the daemon needs whatever its source: its state, its SSH
/// keys, its items and one secret at a time.
///
/// What only some sources do is a capability the source hands out or does not: logging in
/// to a server ([`VaultLogin`]), bringing a newer copy ([`VaultSync`]), changing items
/// ([`VaultWriting`]) and unlocking with a system credential ([`VaultQuickUnlocking`]). A
/// source has a capability for as long as it lives or never: [`VaultService`] asks once.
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
    /// looks unlocked and nothing it sealed opens, so [`VaultService`] locks it. `None`
    /// while it works, while locked, and for an account that seals nothing.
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

/// What a vault with an account on a server adds: the login and the logout.
pub trait VaultLogin {
    /// Starts a login with email and master password and returns its network half, which
    /// logs in to the server, downloads the vault and unlocks it. Run that without the
    /// account, then hand what it returns to [`VaultLogin::finish_login`]. `code`
    /// answers an earlier [`LoginError::CodeRequired`]. `accept_kdf_change` goes past
    /// [`LoginError::KdfChanged`].
    fn start_login(
        &self,
        email: &str,
        password: &str,
        code: Option<&LoginCode>,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<FetchedLogin>, LoginError>;

    /// Applies a login back from the network, replacing what this device held, checked
    /// again against what it holds now. Returns warnings as [`VaultAccount::unlock`]
    /// does. For an API key login, [`LoginError::WrongCredentials`] means a wrong master
    /// password; its [`PendingLogin`] can be unlocked again.
    fn finish_login(&mut self, fetched: FetchedLogin) -> Result<Vec<VaultWarning>, LoginError>;

    /// Starts asking the server to email the code for [`CodeRequest::Email`]; the step it
    /// returns does it, without the account.
    fn start_login_email(
        &self,
        email: &str,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<Result<(), LoginError>>, LoginError>;

    /// Starts an API key login; the step it returns sends the key and downloads the
    /// encrypted vault, without the account. Nothing on the device changes.
    /// [`LoginError::WrongCredentials`] means the server refused the key. The master
    /// password then goes to [`PendingLogin::unlock`], and what that returns to
    /// [`VaultLogin::finish_login`], which keeps the key to renew the session with.
    fn start_api_key_login(
        &self,
        key: ApiKey,
    ) -> Result<LoginStep<Result<PendingLogin, LoginError>>, LoginError>;

    /// Starts a single sign-on; the step it returns asks the server for the address the
    /// browser has to open, which comes back to `redirect_uri`. `organization` is the
    /// organization's SSO identifier. Nothing on the device changes.
    fn start_sso_login(
        &self,
        organization: Option<String>,
        redirect_uri: String,
    ) -> Result<SsoStart, LoginError>;

    /// How the account on this device logged in, when it is known.
    fn login_method(&self) -> Option<LoginMethod>;

    /// Why the token store could not say, at open, how the account logged in; reported
    /// as the sync problem until a sync reads the store again.
    fn token_store_problem(&self) -> Option<String> {
        None
    }

    /// Removes the account from this device: its offline copy and its session. The
    /// account is logged out afterwards even when something could not be removed.
    fn logout(&mut self) -> Result<(), VaultError>;
}

/// What a vault with a newer copy elsewhere adds: when its copy came, and how to bring
/// another.
pub trait VaultSync {
    /// When the offline copy last came from the server, in Unix seconds. `None` when
    /// logged out.
    fn last_sync(&self) -> Option<u64>;

    /// Starts a sync of an unlocked vault and returns its network half. Run that without
    /// the account, then hand what it returns to [`VaultSync::finish_sync`].
    fn start_sync(&mut self) -> Result<VaultFetch, SyncError>;

    /// Checks what the network half of a sync brought back and makes it the vault.
    /// Returns warnings as [`VaultAccount::unlock`] does.
    fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError>;

    /// The look at whether there is a newer copy, for a source where looking costs next
    /// to nothing: a file. The daemon then looks every [`WATCHED_SOURCE_LOOK_INTERVAL`]
    /// and syncs when there is one, and nobody is offered a sync to ask for. `None` is
    /// the default: only a sync can tell, as with a server, so one runs every
    /// `sync_interval` and when someone asks.
    fn newer_copy_watch(&self) -> Option<Arc<dyn NewerCopyWatch>> {
        None
    }
}

/// How often the daemon asks a [`NewerCopyWatch`]. Reading a file's metadata is cheap,
/// and a key added with another program should be served within a breath.
pub const WATCHED_SOURCE_LOOK_INTERVAL: Duration = Duration::from_secs(2);

/// A look at whether a vault's source holds a newer copy than the one in memory. It runs
/// without the account, so a file on a share that stopped answering holds nothing up.
pub trait NewerCopyWatch: Send + Sync {
    /// Whether the source changed since the account last read it, or since this last
    /// said so. One change is reported once: a copy that cannot be read is not read again
    /// every few seconds, only when it changes again.
    fn has_newer_copy(&self) -> bool;
}

/// What a vault that changes its items adds.
pub trait VaultWriting {
    /// The content of item `item_id`, secrets included, as an edit starts from it: a
    /// login, secure note, card or identity. Needs an unlocked vault.
    fn editable_item(&self, item_id: &str) -> Result<EditableItem, VaultError>;

    /// What item `item_id` holds beyond what [`VaultWriting::editable_item`] reads:
    /// attachments, passkeys, a history, tags. A move to another vault carries none of it,
    /// so it refuses or names it before the user approves. Needs an unlocked vault.
    fn item_extras(&self, item_id: &str) -> Result<ItemExtras, VaultError>;

    /// The attachments, passkeys, earlier versions and re-prompt of each of `item_ids`, in
    /// that order: what an export reports. A source that reads its file for
    /// [`VaultWriting::item_extras`] reads it once here.
    fn extras_of(&self, item_ids: &[&str]) -> Result<Vec<ItemExtras>, VaultError> {
        item_ids.iter().map(|id| self.item_extras(id)).collect()
    }

    /// Refuses, without writing anything, a create or an update this vault would refuse or
    /// would store less of than it was given: what a move or a merge checks before the user
    /// is asked. The default takes everything, for a vault that stores every part of an
    /// [`EditableItem`].
    ///
    /// # Errors
    /// [`WriteError::Refused`] in `expected | received` words.
    fn check_create(&self, write: VaultWrite<'_>) -> Result<(), WriteError> {
        let _ = write;
        Ok(())
    }

    /// The strings of a create, or of an update the write changes, by name, that this vault
    /// would read as field references and resolve, so the item would show another entry's
    /// values in their place: what a move into a KeePass database refuses. The default is
    /// none, for a vault that keeps text as it is given.
    ///
    /// # Errors
    /// [`WriteError::Refused`] for a create this vault cannot plan.
    fn field_references_in(&self, write: VaultWrite<'_>) -> Result<Vec<String>, WriteError> {
        let _ = write;
        Ok(Vec::new())
    }

    /// Whether a [`VaultWrite::Trash`] deletes an item for good in this vault now, so that
    /// no restore brings it back: a KeePass database with its recycle bin turned off. The
    /// dialog says so before the user approves. `false` is the default, for a vault whose
    /// trash holds what it takes.
    fn trash_deletes_for_good(&self) -> bool {
        false
    }

    /// Which of the values an edit of item `id` overwrites stay in the item's history, so
    /// that the dialog of a merge can name the ones that are lost. With `earlier_password`,
    /// the password [`VaultWrite::UpdateLoginWithEarlierPassword`] hands over has to stay
    /// there too. The default is for a vault that keeps a login's password history alone.
    fn old_values_kept(&self, _id: &str, _earlier_password: Option<&str>) -> OldValuesKept {
        OldValuesKept::Passwords
    }

    /// The folder a write's `folder` names (see [`chaveiro_proto::FOLDER_FIELD`]), not
    /// empty: what an item's `folder_id` is to hold, and the name to show. Asked before the
    /// dialog, so a folder the vault cannot take is refused before the user is asked.
    ///
    /// # Errors
    /// [`WriteError::Refused`] for a folder this vault has no place for, in `expected |
    /// received` words. The default refuses every folder.
    /// [`WriteError::AmbiguousFolder`] for a name that more than one folder has: which of
    /// them is meant is not for the vault to guess.
    fn folder(&self, name: &str) -> Result<ChosenFolder, WriteError> {
        Err(WriteError::Refused(format!(
            "(folder {name:?}): expected a vault that keeps items in folders | received: one \
             that does not"
        )))
    }

    /// Refuses, without writing anything, an imported item this vault would not take.
    ///
    /// # Errors
    /// [`WriteError::Refused`] in `expected | received` words.
    fn check_import(&self, item: &transfer::ImportedItem) -> Result<(), WriteError>;

    /// Whether the vault has a folder of this name, so that an import makes none.
    fn has_folder(&self, name: &str) -> bool;

    /// As [`VaultWriting::start_write`], for every item of `items` in one write: all of
    /// them are stored or none is, but for a server that stores them one by one.
    ///
    /// # Errors
    /// Those of [`VaultWriting::start_write`].
    fn start_import(&mut self, items: &[transfer::ImportedItem]) -> Result<WriteSend, WriteError>;

    /// The folders of the vault, empty ones and those in the trash included: the top level
    /// is no folder. Parents come before the folders in them. An account's folders are only
    /// names, with no parent and no trash.
    ///
    /// # Errors
    /// [`WriteError::Refused`] for a vault that cannot be read for a change, which is the
    /// default.
    fn folders(&self) -> Result<Vec<FolderListing>, WriteError> {
        Err(no_folder_changes())
    }

    /// The collections of the account's organizations, those it may only read included.
    /// The default has none.
    ///
    /// # Errors
    /// [`WriteError::NotUnlocked`] for a locked account.
    fn collections(&self) -> Result<Vec<CollectionListing>, WriteError> {
        Ok(Vec::new())
    }

    /// Like [`VaultWriting::start_write`], for a change to a folder. A write that the file
    /// changed under is refused by the rule of [`VaultWriting::start_write`], and so is one
    /// the vault would refuse for the folder it names. An account takes no move and no
    /// restore.
    ///
    /// # Errors
    /// Those of [`VaultWriting::start_write`]; the default refuses every change.
    fn start_folder_write(&mut self, _write: FolderWrite<'_>) -> Result<WriteSend, WriteError> {
        Err(no_folder_changes())
    }

    /// Encrypts `write` under the unlocked keys and returns its network half, which sends
    /// it and syncs. Run that without the account, then hand what it returns to
    /// [`VaultWriting::finish_write`].
    fn start_write(&mut self, write: VaultWrite<'_>) -> Result<WriteSend, WriteError>;

    /// Takes what the network half of a write brought back and applies the sync after it
    /// as [`VaultSync::finish_sync`] does.
    fn finish_write(&mut self, sent: SentWrite) -> Result<WriteDone, WriteError>;
}

/// What a KeePass database adds to [`VaultWriting`]: its recycle bin, the
/// earlier versions of its items and its settings. What the half returned by each start
/// brings back goes to [`VaultWriting::finish_write`].
pub trait VaultDatabaseWriting {
    /// Like [`VaultWriting::start_write`], for deleting everything in the trash for good,
    /// recording each deletion so that another client of the file does not bring it back.
    /// The trash as the file holds it when the write lands is what goes, unless another
    /// program changed it since it was read, which refuses the write by the rule of
    /// [`VaultWriting::start_write`].
    ///
    /// # Errors
    /// Those of [`VaultWriting::start_write`].
    fn start_empty_trash(&mut self) -> Result<WriteSend, WriteError>;

    /// A digest, under `key`, of the content `deletion` would take, for a caller that asks
    /// the user first to tell whether it changed meanwhile: two reads of the same content
    /// under one key give one digest.
    ///
    /// # Errors
    /// [`WriteError::ItemMissing`] when there is no such item or folder;
    /// [`WriteError::NotUnlocked`] otherwise when it is locked.
    fn deletion_digest(
        &self,
        deletion: Deletion<'_>,
        key: &[u8; 32],
    ) -> Result<[u8; 32], WriteError>;

    /// The earlier versions of item `item_id`, oldest first, by what each differs in.
    ///
    /// # Errors
    /// [`WriteError::NotUnlocked`] and [`WriteError::ItemMissing`].
    fn history(&self, item_id: &str) -> Result<Vec<HistoryVersion>, WriteError>;

    /// Like [`VaultWriting::start_write`], for a change to the earlier versions of an item.
    ///
    /// # Errors
    /// Those of [`VaultWriting::start_write`].
    fn start_history_write(&mut self, write: HistoryWrite<'_>) -> Result<WriteSend, WriteError>;

    /// The settings of the unlocked database, as the file holds them.
    ///
    /// # Errors
    /// [`WriteError::NotUnlocked`] when it is locked.
    fn database_settings(&self) -> Result<DatabaseSettings, WriteError>;

    /// Like [`VaultWriting::start_write`], for changing the settings of the database. A
    /// setting the file already has is left as it is, and a request that changes nothing
    /// writes nothing.
    ///
    /// # Errors
    /// [`WriteError::Refused`] for a value the file's format cannot hold, and those of
    /// [`VaultWriting::start_write`].
    fn start_settings_write(&mut self, write: SettingsWrite<'_>) -> Result<WriteSend, WriteError>;
}

/// The new master key of a [`VaultKeyChanging::start_key_change`]. The password and the key
/// file are each kept, replaced or, for the key file, dropped. `Debug` prints neither
/// password.
#[derive(Clone, Copy)]
pub struct MasterKeyChange<'a> {
    /// The master password as the user typed it to approve the change: it must make the key
    /// the vault is unlocked with.
    pub current_password: &'a str,
    /// The new password; `None` keeps the current one, or no password where there is none.
    pub new_password: Option<&'a str>,
    /// What becomes of the key file.
    pub key_file: KeyFileChange<'a>,
}

impl fmt::Debug for MasterKeyChange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeyChange")
            .field("current_password", &"<redacted>")
            .field("new_password", &self.new_password.map(|_| "<redacted>"))
            .field("key_file", &self.key_file)
            .finish()
    }
}

/// What a [`MasterKeyChange`] does to the key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileChange<'a> {
    /// The database keeps the key file it has, or keeps having none.
    Keep,
    /// The database needs no key file any more.
    Remove,
    /// The database needs this key file from now on. It exists by the time the change
    /// starts.
    Use(&'a Path),
}

/// What a master key change left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChanged {
    /// The key file the database needs now.
    pub key_file: Option<PathBuf>,
    /// The key file is another than the one the configuration named, or none now.
    pub key_file_changed: bool,
    /// The vault is locked now, though the file holds the new key: it was locked or
    /// unlocked again while the file was saved, or another program saved right after.
    /// The next unlock takes the new key.
    pub locked: bool,
    /// Where the copies of the database from before are, which open with the old key.
    pub old_copies: Option<PathBuf>,
}

/// Why a master key change failed, and whether that proves the database file was left
/// as it was. A key file made for the new key can go only when it was: a file that may
/// hold the new key needs it.
#[derive(Debug)]
pub struct KeyChangeError {
    /// What went wrong.
    pub error: WriteError,
    /// The database file is the one the change started from, read again after the
    /// failure: nothing under the new key took its place.
    pub nothing_written: bool,
}

impl KeyChangeError {
    /// A failure before anything was written.
    #[must_use]
    pub fn before_writing(error: WriteError) -> Self {
        Self { error, nothing_written: true }
    }
}

/// What a vault whose master key the user can change adds: a KeePass database.
pub trait VaultKeyChanging {
    /// Checks `change.current_password` against the key the vault is unlocked with, makes
    /// the new key and returns the half that saves the file under it, which derives the key
    /// and so runs without the account. Hand what that returns to
    /// [`VaultKeyChanging::finish_key_change`].
    fn start_key_change(&mut self, change: &MasterKeyChange<'_>) -> Result<WriteSend, WriteError>;

    /// Takes what the save brought back: from now on the account opens the file with the
    /// new key, and quick unlock, which sealed the old one, is off (its envelope and its
    /// system credential deleted).
    ///
    /// # Errors
    /// [`KeyChangeError`], which says whether the file is proved untouched.
    fn finish_key_change(&mut self, sent: SentWrite) -> Result<KeyChanged, KeyChangeError>;
}

/// What a vault that seals its key under a system credential adds.
pub trait VaultQuickUnlocking {
    /// Starts a quick unlock of a locked vault: reads what the account holds and returns
    /// the half that asks a provider for the key, which runs without the account and for as
    /// long as the user takes. Hand what that returns to
    /// [`VaultQuickUnlocking::finish_quick_unlock`]. Without the network, as
    /// [`VaultAccount::unlock`].
    fn start_quick_unlock(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockPrompt, QuickUnlockFailure>;

    /// Applies what the prompt of [`VaultQuickUnlocking::start_quick_unlock`] brought back and
    /// unlocks, with the warnings of [`VaultAccount::unlock`]. A result for an account that
    /// changed since the start is [`QuickUnlockFailure::Superseded`], with nothing applied.
    fn finish_quick_unlock(
        &mut self,
        answer: QuickUnlockHandoff,
    ) -> Result<Vec<VaultWarning>, QuickUnlockFailure>;

    /// Starts turning quick unlock on, or replacing the envelope: returns the half that
    /// proves the password and asks a provider for a new credential, which runs without the
    /// account. Works locked or unlocked. Hand what that returns to
    /// [`VaultQuickUnlocking::finish_enable_quick_unlock`].
    fn start_enable_quick_unlock(&mut self) -> Result<QuickUnlockEnrolment, QuickUnlockFailure>;

    /// Stores what the enrolment of [`VaultQuickUnlocking::start_enable_quick_unlock`] made. An
    /// account that was locked, unlocked or logged in or out since the start is
    /// [`QuickUnlockFailure::Superseded`], with nothing stored. A sync in between is not
    /// such a change: one ends while the dialogs are open.
    fn finish_enable_quick_unlock(
        &mut self,
        enrolled: QuickUnlockHandoff,
    ) -> Result<(), QuickUnlockFailure>;

    /// Turns quick unlock off: deletes the envelope and the credential of `provider`. A
    /// quick unlock or enrolment started before is discarded when it comes back.
    fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), VaultError>;

    /// What the account holds for quick unlock, judged by `limits` now.
    fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, VaultError>;

    /// What names the account's system credential: stable for one account on one server,
    /// absent while logged out.
    fn quick_unlock_credential_id(&self) -> Option<String>;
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
    fn of(account: &mut dyn VaultAccount) -> Self {
        Self {
            login: account.login_capability().is_some(),
            sync: account.sync_capability().is_some_and(|sync| sync.newer_copy_watch().is_none()),
            write: account.write_capability().is_some(),
            quick_unlock: account.quick_unlock_capability().is_some(),
            key_change: account.key_change_capability().is_some(),
        }
    }
}

/// The warnings that hold for the account, out of what its logins, unlocks and syncs
/// reported. Weak key derivation settings are reported by each of them, so the latest
/// report is the truth about them. A change of key derivation is reported once, by the
/// sync, login or unlock that met it, so it is kept until the vault is next locked: by
/// then the user has had the unlocked session to see it.
#[derive(Debug, Default)]
struct KeptWarnings {
    /// What the latest report said holds.
    standing: Vec<VaultWarning>,
    /// What some report since the last lock said happened.
    until_locked: Vec<VaultWarning>,
}

impl KeptWarnings {
    /// Takes in what one login, unlock or sync reported.
    fn take(&mut self, reported: Vec<VaultWarning>) {
        self.standing.clear();
        for warning in reported {
            let happened =
                matches!(warning, VaultWarning::KdfChanged | VaultWarning::KdfWeakened { .. });
            if !happened {
                self.standing.push(warning);
            } else if !self.until_locked.contains(&warning) {
                self.until_locked.push(warning);
            }
        }
    }

    /// Drops what has been seen: the change notices. Weak settings still hold.
    fn locked(&mut self) {
        self.until_locked.clear();
    }

    /// The warnings, the ones that last first.
    fn list(&self) -> Vec<VaultWarning> {
        self.standing.iter().chain(&self.until_locked).cloned().collect()
    }
}

/// The requests to lock the vault, counted so a login that comes back after one locks
/// what it applies, and named so that lock can be recorded with its cause.
#[derive(Debug, Default)]
struct LockRequests {
    count: u64,
    /// Why the latest request was made.
    latest_reason: Option<String>,
    /// The reason of the request a login gave way to when it came back, until taken by
    /// [`VaultService::take_lock_applied_by_login`].
    applied_by_login: Option<String>,
}

/// The times the vault was closed or its account replaced: a lock asked for, a logout, a
/// login, or a lock the account did by itself. A password proof that sees one more than
/// when it was asked for is over.
#[derive(Debug, Default)]
struct Closings {
    count: u64,
    /// What the latest one was, for the error of the proof it ends.
    latest: &'static str,
}

impl Closings {
    fn note(&mut self, latest: &'static str) {
        self.count += 1;
        self.latest = latest;
    }
}

/// The account, held. Every hold is watched, so no operation of an account has to report a
/// lock of its own: one that finds the vault unlocked and leaves it otherwise, with nothing
/// noted by the service meanwhile, notes that the vault locked itself.
struct HeldAccount<'a> {
    service: &'a VaultService,
    account: MutexGuard<'a, Box<dyn VaultAccount>>,
    found_unlocked: bool,
    /// [`Closings::count`] as the hold began.
    closings: u64,
}

impl Deref for HeldAccount<'_> {
    type Target = Box<dyn VaultAccount>;

    fn deref(&self) -> &Self::Target {
        &self.account
    }
}

impl DerefMut for HeldAccount<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.account
    }
}

impl Drop for HeldAccount<'_> {
    fn drop(&mut self) {
        if self.found_unlocked && !self.account.state().is_unlocked() {
            let mut closings = self.service.closings();
            // A lock or a logout asked of the service noted itself already.
            if closings.count == self.closings {
                closings.note("the vault locked itself");
            }
        }
    }
}

/// The account, shared by the control channel and the keys the agent serves.
///
/// Lock order: `login_turn`, `sync_turn`, `quick_turn` or `password_turn` first, then
/// `account`, then the small locks (`lock_requests`, `closings`, `warnings`,
/// `sync_problem`, `last_used`, `source_approval`). A turn is never taken while the account
/// is held. One pair of turns is held together: a dialog that offers Windows Hello beside
/// the password keeps `quick_turn` while the typed password takes `password_turn`. So
/// whoever holds `password_turn` takes no other turn.
///
/// An unlock and a password check derive their key with the account free, as a quick
/// unlock does: each starts under it, derives without it and finishes under it, where a
/// result is thrown away when the account changed or the vault was closed meanwhile
/// (`Closings`). A password proof whose account merely changed then starts again, see
/// [`VaultService::prove_password`].
/// [`VaultService::derived_key_for_password`] does the same, with nothing to apply.
///
/// A write takes `sync_turn`, as a sync does, because a write ends with a sync. Two of
/// them on the network at once would each start from the same account; the first to
/// finish changes it, and the other's sync is then refused as stale, so the device would
/// not show a write the server took. Both would also renew the session from the same
/// refresh token, which the server may rotate. No dialog is open while the turn is held:
/// the handlers ask first, then write.
pub struct VaultService {
    /// What the quick unlock credential's name starts with: `Paths::credential_namespace`.
    credential_namespace: String,
    account: Mutex<Box<dyn VaultAccount>>,
    /// Told after every change of state. Whoever listens rebuilds the key list, which
    /// carries the policy: it differs between a locked and an unlocked vault.
    changed: mpsc::Sender<VaultChange>,
    /// Held for a whole sync: a second one would fetch what the first is about to store.
    sync_turn: Mutex<()>,
    /// Held for each login step that reaches the network, start to finish: a login checks
    /// the server's KDF against what the device holds before it sends a hash, and another
    /// login finishing meanwhile could cache stronger settings than the ones it saw.
    login_turn: Mutex<()>,
    /// Held for a whole quick unlock or enrolment, system prompt included: a second prompt
    /// would open over the first, and an enrolment finishing meanwhile would replace the
    /// envelope an unlock is about to count a use on. The account is free throughout.
    quick_turn: Mutex<()>,
    /// Held for each key derivation from a typed master password, with its start and
    /// finish: repeated requests wait in line instead of piling up memory-hard work.
    password_turn: Mutex<()>,
    /// The callers that came for `password_turn`, so a test can tell one is waiting.
    #[cfg(test)]
    password_turn_arrivals: std::sync::atomic::AtomicU32,
    /// The requests to lock, whatever state they found. Changed and read under the
    /// account: a login that comes back after one locks the vault it applies, and a quick
    /// unlock that does is thrown away.
    lock_requests: Mutex<LockRequests>,
    /// What ends a password proof, see [`Closings`].
    closings: Mutex<Closings>,
    /// Why the latest sync brought nothing. A sync that works, a login and a logout
    /// clear it.
    sync_problem: Mutex<Option<String>>,
    /// Why a login is wanted that the server did not ask for: the tokens may be in a
    /// keyring this run could not use. See [`VaultService::note_keyring_problem`]. A login
    /// and a logout clear it.
    keyring_problem: Mutex<Option<String>>,
    /// What the account's key derivation warrants a warning for. A logout clears it.
    warnings: Mutex<KeptWarnings>,
    /// When the vault's secrets were last asked for with success: an unlock, a login, a
    /// password check, a private key to sign with. An unlocked vault nobody used for
    /// long enough is locked.
    last_used: Mutex<Instant>,
    /// Items the server moved to the trash whose sync did not come back, by id. The copy on
    /// the device still holds them; their keys are not served until a sync applies and
    /// says what the server holds.
    trashed: Mutex<BTreeSet<String>>,
    /// The certificate line of each SSH key item, by id, as the vault showed it when it was
    /// last unlocked. A locked vault lists its keys from a cleartext index that has no
    /// custom fields, and a key that was offered with its certificate keeps being offered
    /// after the vault locks. A logout clears it.
    certificates: Mutex<BTreeMap<String, String>>,
    /// Whether the master password opened or proved the account since the agent started:
    /// `quick_unlock_after_restart = false` offers quick unlock only once it did.
    password_since_start: std::sync::atomic::AtomicBool,
    /// What the account's source can do besides being unlocked and read.
    capabilities: VaultCapabilities,
    /// The source's look at whether it holds a newer copy, asked for once as the
    /// capabilities are.
    newer_copy_watch: Option<Arc<dyn NewerCopyWatch>>,
    /// Whether the configuration the user last approved names the vault's source, as the
    /// daemon last found. A small lock, taken after the account.
    source_approval: Mutex<SourceApproval>,
    /// Told of the first sync or write refused in a run for an unapproved source, as it
    /// is refused: the daemon writes it to the audit log.
    refusal_auditor: Mutex<Option<RefusalAuditor>>,
}

/// What [`VaultService::on_network_refusal`] is told: what was refused, and the source.
pub(crate) type RefusalAuditor = Box<dyn Fn(NetworkUse, &str) + Send + Sync>;

/// What a vault sends its server, as [`VaultService::network_refusal`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkUse {
    /// A sync, with its token refresh.
    Sync,
    /// A write of an item, and the sync after it.
    Write,
}

/// What [`VaultService::unapproved_source`] reads.
#[derive(Debug, Default)]
struct SourceApproval {
    /// What the dialogs show while the source is not approved.
    notice: Option<proto::UnapprovedVaultSource>,
    /// The audit log has the first unlock of the unapproved source.
    unlock_recorded: bool,
    /// The vault was seen locked while its source was unapproved, so an unlock since then
    /// went through the warning. A source that becomes unapproved while the vault is open,
    /// as when a baseline fails its MAC, was unlocked without one: that is no first unlock.
    seen_locked: bool,
    /// The unlock of this vault checks the baseline read at start, which names its source,
    /// so the dialog of a local unlock does not warn (see
    /// [`VaultService::unapproved_source_for_unlock`]).
    unlock_checks_the_floor: bool,
    /// A sync or a write was refused for the unapproved source, and none was tried since:
    /// one is due once the source is approved.
    network_refused: bool,
    /// The audit log has the first refusal of the run.
    network_refusal_recorded: bool,
}

impl fmt::Debug for VaultService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultService").finish_non_exhaustive()
    }
}

impl VaultService {
    /// Wraps `account`. What changed is sent on `changed` after each change of state.
    #[must_use]
    pub fn new(account: Box<dyn VaultAccount>, changed: mpsc::Sender<VaultChange>) -> Arc<Self> {
        Self::in_credential_namespace(
            account,
            changed,
            chaveiro_core::quick_unlock::LEGACY_NAMESPACE,
        )
    }

    /// As [`VaultService::new`], with the quick unlock credential named in `namespace`
    /// (`Paths::credential_namespace`) so an instance with directories of its own never
    /// meets the Windows Hello key of the real one.
    #[must_use]
    pub fn in_credential_namespace(
        mut account: Box<dyn VaultAccount>,
        changed: mpsc::Sender<VaultChange>,
        namespace: &str,
    ) -> Arc<Self> {
        let capabilities = VaultCapabilities::of(account.as_mut());
        let newer_copy_watch = account.sync_capability().and_then(|sync| sync.newer_copy_watch());
        // A store that failed at open is the first thing a sync would run into.
        let sync_problem = account.login_capability().and_then(|login| login.token_store_problem());
        Arc::new(Self {
            credential_namespace: namespace.to_owned(),
            account: Mutex::new(account),
            changed,
            sync_turn: Mutex::new(()),
            login_turn: Mutex::new(()),
            quick_turn: Mutex::new(()),
            password_turn: Mutex::new(()),
            #[cfg(test)]
            password_turn_arrivals: std::sync::atomic::AtomicU32::new(0),
            lock_requests: Mutex::new(LockRequests::default()),
            closings: Mutex::new(Closings::default()),
            sync_problem: Mutex::new(sync_problem),
            keyring_problem: Mutex::new(None),
            warnings: Mutex::new(KeptWarnings::default()),
            last_used: Mutex::new(Instant::now()),
            trashed: Mutex::new(BTreeSet::new()),
            certificates: Mutex::new(BTreeMap::new()),
            password_since_start: std::sync::atomic::AtomicBool::new(false),
            capabilities,
            newer_copy_watch,
            source_approval: Mutex::new(SourceApproval::default()),
            refusal_auditor: Mutex::new(None),
        })
    }

    /// The source's own look at whether it holds a newer copy, when it has one; see
    /// [`VaultSync::newer_copy_watch`].
    #[must_use]
    pub fn newer_copy_watch(&self) -> Option<&dyn NewerCopyWatch> {
        self.newer_copy_watch.as_deref()
    }

    /// What the vault's source can do besides being unlocked and read: what the clients
    /// offer, and what a request for the rest is refused with.
    #[must_use]
    pub const fn capabilities(&self) -> VaultCapabilities {
        self.capabilities
    }

    fn trashed(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.trashed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn kept_warnings(&self) -> MutexGuard<'_, KeptWarnings> {
        self.warnings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the user should know about the account's key derivation.
    #[must_use]
    pub fn warnings(&self) -> Vec<VaultWarning> {
        self.kept_warnings().list()
    }

    fn mark_used(&self) {
        *self.last_used.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// When the vault's secrets were last asked for with success.
    #[must_use]
    pub fn last_used(&self) -> Instant {
        *self.last_used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn account(&self) -> HeldAccount<'_> {
        let account = self.account.lock().unwrap_or_else(PoisonError::into_inner);
        HeldAccount {
            found_unlocked: account.state().is_unlocked(),
            closings: self.closings().count,
            service: self,
            account,
        }
    }

    fn closings(&self) -> MutexGuard<'_, Closings> {
        self.closings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many times the vault was closed or its account replaced so far. An approval
    /// remembered at one count is over at the next.
    pub(crate) fn times_closed(&self) -> u64 {
        self.closings().count
    }

    /// Refuses to go on with a password proof once the vault was closed since it had seen
    /// `seen` closings. Asked under the account.
    fn check_open_since(&self, seen: u64) -> Result<(), VaultError> {
        let closings = self.closings();
        if closings.count == seen {
            return Ok(());
        }
        Err(password_superseded(&format!("{} since the password was submitted", closings.latest)))
    }

    fn announce(&self, change: VaultChange) {
        // Nobody listening means the daemon is going down.
        let _ = self.changed.send(change);
    }

    fn set_sync_problem(&self, problem: Option<String>) {
        *self.sync_problem.lock().unwrap_or_else(PoisonError::into_inner) = problem;
    }

    /// Why the latest sync brought nothing, if it did not.
    #[must_use]
    pub fn sync_problem(&self) -> Option<String> {
        self.sync_problem.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Records why the keyring was passed over for files when the account's token store
    /// was chosen, if that can be why the account has no session: it was found needing a
    /// login as the agent started, which an empty file store explains as well as a server
    /// that ended the session. An account that found its tokens keeps nothing: the files
    /// hold what it uses, and a login the server wants later is the server's. Until the
    /// next login or logout, [`VaultService::keyring_problem`] says it.
    pub fn note_keyring_problem(&self, problem: Option<String>) {
        let login_wanted = matches!(
            self.state(),
            VaultState::Locked { login_required: true, .. }
                | VaultState::Unlocked { login_required: true, .. }
        );
        *self.keyring_problem.lock().unwrap_or_else(PoisonError::into_inner) =
            problem.filter(|_| login_wanted);
    }

    /// Why the keyring may hold the session this account lacks, if
    /// [`VaultService::note_keyring_problem`] was given a reason and no login or logout
    /// came since.
    #[must_use]
    pub fn keyring_problem(&self) -> Option<String> {
        self.keyring_problem.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// When the offline copy last came from the server, in Unix seconds.
    #[must_use]
    pub fn last_sync(&self) -> Option<u64> {
        self.account().sync_capability().and_then(|sync| sync.last_sync())
    }

    /// Brings the vault from the server. The account is held only to start and to finish:
    /// signatures go on while the server answers. One sync runs at a time; another waits
    /// for it and then runs.
    pub fn sync(&self) -> Result<(), SyncError> {
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.sync_in_turn()
    }

    /// [`VaultService::sync`], for a caller that holds the sync turn.
    fn sync_in_turn(&self) -> Result<(), SyncError> {
        let result = self.sync_once();
        let result = self.sealer_checked(result);
        match &result {
            Ok(()) => {
                // The copy is the server's now, trash included.
                self.trashed().clear();
                self.set_sync_problem(None);
                self.announce(VaultChange::Replaced);
            }
            // Nothing failed: the vault this sync was for is no longer there.
            Err(SyncError::Superseded(_)) => {}
            Err(error) => {
                self.set_sync_problem(Some(error.to_string()));
                self.announce(VaultChange::SyncFailed);
            }
        }
        result
    }

    fn sync_once(&self) -> Result<(), SyncError> {
        if let Some(refusal) = self.network_refusal(NetworkUse::Sync) {
            return Err(SyncError::Unavailable(refusal));
        }
        // Each guard is dropped at the end of its statement or block, so the fetch runs
        // unlocked.
        let fetch = {
            let mut account = self.account();
            // Whoever asked saw the vault unlocked; a lock or logout may have come since.
            // There is then no vault to sync, which is not a sync that failed.
            let state = account.state();
            if !state.is_unlocked() {
                return Err(SyncError::Superseded(not_unlocked_for_sync(&state)));
            }
            syncing(account.as_mut())?.start_sync()?
        };
        let fetched = fetch();
        let mut account = self.account();
        let reported = syncing(account.as_mut())?.finish_sync(fetched)?;
        // Kept under the account, as `lock` clears the change notice: a lock coming in
        // between would otherwise be undone by this sync's report.
        self.kept_warnings().take(reported);
        drop(account);
        Ok(())
    }

    /// Writes to the vault, then syncs. The account is held only to start and to finish,
    /// as in [`VaultService::sync`], and the write waits for a sync on the network and
    /// takes its turn (see the lock order on [`VaultService`]).
    ///
    /// The vault has to be unlocked when the write starts. An edit reads the item's
    /// content then, under the account. A sync after the write that does not go through
    /// leaves the write standing; [`Written::sync_problem`] says why, and
    /// [`VaultService::sync_problem`] too unless a lock or other change came first.
    pub fn write(&self, plan: &PlannedWrite<'_>) -> Result<Written, WriteError> {
        let written = self.write_once(plan);
        self.sealer_checked(written)
    }

    /// Trashes item `id` once `unchanged` finds it as it was copied, for a move. The sync
    /// turn is held from the check to the end of the trash, so no write or sync of this
    /// vault comes between them; a vault that syncs is synced first, so the check reads
    /// what the server holds now.
    ///
    /// # Errors
    /// [`CheckedTrashError::Changed`] when the sync fails, and what `unchanged` returns,
    /// with nothing written; [`CheckedTrashError::Gone`] for an item the trash finds gone;
    /// [`CheckedTrashError::Write`] for the trash's other failures.
    pub(crate) fn trash_if_unchanged(
        &self,
        id: &str,
        unchanged: &dyn Fn() -> Result<(), CheckedTrashError>,
    ) -> Result<Written, CheckedTrashError> {
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.sync_in_turn().map_err(|error| {
            CheckedTrashError::Changed(format!("the vault did not sync before the check: {error}"))
        })?;
        unchanged()?;
        let written = self.write_in_turn(&PlannedWrite::Trash { id });
        self.sealer_checked(written).map_err(|error| match error {
            WriteError::ItemMissing(reason) => CheckedTrashError::Gone(reason),
            other => CheckedTrashError::Write(other),
        })
    }

    /// Writes `plan` once `unchanged` finds the vault as the dialog described it. The sync
    /// turn is held from the check to the end of the write, so no other write or sync of
    /// this vault comes between them; a vault that syncs is synced first, so the check
    /// reads what the vault holds now, not what it held when the user was asked.
    ///
    /// # Errors
    /// [`CheckedWriteError::Changed`] when the sync fails, and what `unchanged` returns,
    /// with nothing written; [`CheckedWriteError::Write`] for the write's own failures.
    pub(crate) fn write_if_unchanged(
        &self,
        plan: &PlannedWrite<'_>,
        unchanged: &dyn Fn() -> Result<(), String>,
    ) -> Result<Written, CheckedWriteError> {
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.sync_in_turn().map_err(|error| {
            CheckedWriteError::Changed(format!("the vault did not sync before the check: {error}"))
        })?;
        unchanged().map_err(CheckedWriteError::Changed)?;
        let written = self.write_in_turn(plan);
        self.sealer_checked(written).map_err(CheckedWriteError::Write)
    }

    /// [`VaultService::write`], before a failure is looked into.
    fn write_once(&self, plan: &PlannedWrite<'_>) -> Result<Written, WriteError> {
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.write_in_turn(plan)
    }

    /// [`VaultService::write_once`], for a caller that holds the sync turn.
    fn write_in_turn(&self, plan: &PlannedWrite<'_>) -> Result<Written, WriteError> {
        if let Some(refusal) = self.network_refusal(NetworkUse::Write) {
            return Err(WriteError::Refused(refusal));
        }
        let send = {
            let mut account = self.account();
            // Before the state: a source that never writes says so locked or unlocked.
            writing(account.as_mut())?;
            let state = account.state();
            if !state.is_unlocked() {
                return Err(WriteError::not_unlocked("vault write", &state));
            }
            // The user approved a write to an item the device listed; a trash or a sync
            // since may have taken it away.
            if let PlannedWrite::Edit { id, .. }
            | PlannedWrite::EditWithEarlierPassword { id, .. }
            | PlannedWrite::Trash { id } = plan
                && !account
                    .items_matching(false, &|listed, _| listed == *id)
                    .is_ok_and(|items| !items.is_empty())
            {
                return Err(WriteError::ItemMissing(format!(
                    "(vault item {id}): expected it in the vault | received: none; it went to \
                     the trash or a sync removed it since the write was asked for"
                )));
            }
            // As above, for an item a restore expects in the trash.
            if let PlannedWrite::Restore { id } = plan
                && !account
                    .items_matching(true, &|listed, _| listed == *id)
                    .is_ok_and(|items| !items.is_empty())
            {
                return Err(WriteError::ItemMissing(format!(
                    "(vault item {id}): expected it in the trash | received: none; it was \
                     restored or a sync removed it since the write was asked for"
                )));
            }
            let writer = writing(account.as_mut())?;
            match plan {
                PlannedWrite::Create(item) => writer.start_write(item.create()?)?,
                PlannedWrite::CreateSshKey(item) => {
                    writer.start_write(VaultWrite::CreateSshKey(item))?
                }
                PlannedWrite::CreateShared { item, organization_id, collection_ids } => writer
                    .start_write(VaultWrite::CreateShared {
                        content: item.shared_content()?,
                        organization_id,
                        collection_ids,
                    })?,
                PlannedWrite::Edit { id, change } => {
                    let current = writer.editable_item(id).map_err(|error| match error {
                        VaultError::WrongPassword => WriteError::Unavailable(error.to_string()),
                        VaultError::Unavailable(reason) => WriteError::Refused(reason),
                    })?;
                    // Wiped when dropped, at the end of this block: the encrypted request
                    // is all the network half takes.
                    let edited = change(current)?;
                    writer.start_write(edited.update(id))?
                }
                PlannedWrite::EditWithEarlierPassword { id, change, earlier_password } => {
                    let current = writer.editable_item(id).map_err(|error| match error {
                        VaultError::WrongPassword => WriteError::Unavailable(error.to_string()),
                        VaultError::Unavailable(reason) => WriteError::Refused(reason),
                    })?;
                    let edited = change(current)?;
                    let EditableItem::Login(login) = &edited else {
                        return Err(WriteError::Refused(format!(
                            "(vault item {id}): expected a login to record a password in | \
                             received: a {:?}",
                            edited.item_type()
                        )));
                    };
                    writer.start_write(VaultWrite::UpdateLoginWithEarlierPassword {
                        id,
                        item: login,
                        earlier_password,
                    })?
                }
                PlannedWrite::Trash { id } => writer.start_write(VaultWrite::Trash { id })?,
                PlannedWrite::Restore { id } => writer.start_write(VaultWrite::Restore { id })?,
                PlannedWrite::Delete { ids } => writer.start_write(VaultWrite::Delete { ids })?,
                PlannedWrite::Folder(folder) => writer.start_folder_write(*folder)?,
                PlannedWrite::EmptyTrash => {
                    database_writing(account.as_mut(), &TRASH_EMPTYING)?.start_empty_trash()?
                }
                PlannedWrite::History(history) => {
                    database_writing(account.as_mut(), &ITEM_HISTORY)?
                        .start_history_write(*history)?
                }
                PlannedWrite::Settings(settings) => {
                    database_writing(account.as_mut(), &DATABASE_SETTINGS)?
                        .start_settings_write(*settings)?
                }
                PlannedWrite::Import(items) => writer.start_import(items)?,
            }
        };
        let sent = send();
        let done = {
            let mut account = self.account();
            let done = writing(account.as_mut()).and_then(|writer| writer.finish_write(sent));
            // Kept under the account, as in `sync_once`.
            if let Ok(WriteDone { synced: Ok(reported), .. }) = &done {
                self.kept_warnings().take(reported.clone());
            }
            done
        };
        let done = match done {
            Ok(done) => done,
            Err(WriteError::LoginRequired(reason)) => {
                // The account now needs a login to sync, as after a sync the server refused.
                self.set_sync_problem(Some(reason.clone()));
                self.announce(VaultChange::SyncFailed);
                return Err(WriteError::LoginRequired(reason));
            }
            Err(error) => {
                // The sync after a write with no answer may have brought changes even
                // though the write failed.
                if matches!(error, WriteError::Unavailable(_) | WriteError::OutcomeUnknown(_)) {
                    self.announce(VaultChange::Replaced);
                }
                return Err(error);
            }
        };
        self.mark_used();
        // The server took the trash; until a sync says so, the device still lists the item.
        // Set before the announcement below, which rebuilds the key list.
        if let PlannedWrite::Trash { id } = plan
            && done.synced.is_err()
        {
            self.trashed().insert((*id).to_owned());
        }
        let sync_problem = match done.synced {
            Ok(_) => {
                self.trashed().clear();
                self.set_sync_problem(None);
                self.announce(VaultChange::Replaced);
                None
            }
            // Nothing failed: a lock or another change came first, and the next sync
            // brings the write.
            Err(SyncError::Superseded(reason)) => Some(reason),
            Err(error) => {
                let reason = error.to_string();
                self.set_sync_problem(Some(reason.clone()));
                self.announce(VaultChange::SyncFailed);
                Some(reason)
            }
        };
        Ok(Written { item_id: done.item_id, sync_problem })
    }

    /// Changes the master key of the vault's file, as [`VaultKeyChanging`] does: the
    /// account is held only to start and to finish, and the change takes the turn of a
    /// write, so no write saves the file under the old key meanwhile. The vault has to be
    /// unlocked when it starts.
    pub fn change_master_key(
        &self,
        change: &MasterKeyChange<'_>,
    ) -> Result<KeyChanged, KeyChangeError> {
        let changed = self.change_master_key_once(change);
        self.sealer_checked(changed)
    }

    /// [`VaultService::change_master_key`], before a failure is looked into.
    fn change_master_key_once(
        &self,
        change: &MasterKeyChange<'_>,
    ) -> Result<KeyChanged, KeyChangeError> {
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        let send = {
            let mut account = self.account();
            key_changing(account.as_mut()).map_err(KeyChangeError::before_writing)?;
            let state = account.state();
            if !state.is_unlocked() {
                return Err(KeyChangeError::before_writing(WriteError::not_unlocked(
                    "vault write",
                    &state,
                )));
            }
            key_changing(account.as_mut())
                .and_then(|account| account.start_key_change(change))
                .map_err(KeyChangeError::before_writing)?
        };
        let sent = send();
        // Without the read-only check of the start: the file may hold the new key already,
        // and the account must learn it whatever happened to the file since.
        let changed = {
            let mut account = self.account();
            let finishing = account.key_change_capability().ok_or_else(|| KeyChangeError {
                error: WriteError::Unavailable(
                    "(master key): expected the vault that started the change | received: \
                     one that no longer changes its key"
                        .to_owned(),
                ),
                // The file may hold the new key: nothing says otherwise.
                nothing_written: false,
            })?;
            finishing.finish_key_change(sent)?
        };
        self.mark_used();
        // An unlocked vault lists the same keys, but a client shows what quick unlock does
        // now.
        self.announce(if changed.locked { VaultChange::Locked } else { VaultChange::Replaced });
        Ok(changed)
    }

    /// The state the account is in.
    #[must_use]
    pub fn state(&self) -> VaultState {
        self.account().state()
    }

    /// The key of [`VaultAccount::derived_key`] for `label`, when the vault is unlocked and
    /// its source has one. A key missing because the memory sealer failed locks the vault.
    #[must_use]
    pub fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let key = self.account().derived_key(label);
        if key.is_none() {
            self.lock_if_sealer_failed();
        }
        key
    }

    /// The key [`VaultAccount::derived_key`] gives for `label`, as `password` derives it
    /// from the account on this device, locked or unlocked, see
    /// [`VaultAccount::start_derived_key`]. A wrong password is
    /// [`VaultError::WrongPassword`]; the password and the key stay in this call.
    ///
    /// The account is held only to start and to finish, as for
    /// [`VaultService::prove_password`]. A lock, a logout or a login during the derivation
    /// throws the key away.
    pub fn derived_key_for_password(
        &self,
        password: &str,
        label: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let closings = self.closings().count;
        let _turn = self.password_turn();
        let derive = {
            let account = self.account();
            self.check_open_since(closings)?;
            account.start_derived_key(label)?
        };
        let key = derive(password);
        let _account = self.account();
        // Before the result is looked at: the key is then dropped, wiped, unused.
        self.check_open_since(closings)?;
        key
    }

    fn password_turn(&self) -> MutexGuard<'_, ()> {
        #[cfg(test)]
        self.password_turn_arrivals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.password_turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The SSH key items, less the ones moved to the trash since the latest sync, in the
    /// order their keys are served in: a key that several hold is served from the first.
    #[must_use]
    pub fn ssh_keys(&self) -> Vec<VaultSshKey> {
        let mut keys = self.account().ssh_keys();
        let trashed = self.trashed();
        keys.retain(|key| !trashed.contains(&key.id));
        // The server lists items in an order of its own, which changes from one sync to the
        // next. `ssh` offers keys in the order it gets them and servers count each offer, so
        // the order has to be one the user can predict: by name, then by id.
        keys.sort_by_cached_key(|item| (item.name.to_lowercase(), item.id.clone()));
        keys
    }

    /// The item each public key is served from, by fingerprint, with the policy that all the
    /// items holding the key ask for together.
    pub(crate) fn serving_items(&self) -> BTreeMap<String, VaultSshKey> {
        let mut serving: BTreeMap<String, VaultSshKey> = BTreeMap::new();
        for item in self.ssh_keys() {
            let Some(fingerprint) = fingerprint_of(&item) else { continue };
            if let Some(first) = serving.get_mut(&fingerprint) {
                let carried = first.policy.take();
                first.policy =
                    carried.map(|carried| carried_by_all(carried, item.policy.into_iter()));
            } else {
                serving.insert(fingerprint, item);
            }
        }
        serving
    }

    /// Whether one of its SSH key items has the public key with `fingerprint`
    /// (`SHA256:...`): what tells which vault a served vault key comes from.
    #[must_use]
    pub fn holds_public_key(&self, fingerprint: &str) -> bool {
        self.ssh_keys()
            .iter()
            .any(|item| fingerprint_of(item).is_some_and(|held| held == fingerprint))
    }

    /// The fingerprints [`VaultService::holds_public_key`] answers to, for a caller that
    /// has several keys to look for.
    pub(crate) fn public_key_fingerprints(&self) -> BTreeSet<String> {
        self.ssh_keys().iter().filter_map(fingerprint_of).collect()
    }

    /// Why each SSH key item listed without a public key has none, when the source says;
    /// see [`VaultAccount::ssh_key_problems`].
    #[must_use]
    pub fn ssh_key_problems(&self) -> BTreeMap<String, String> {
        self.account().ssh_key_problems()
    }

    /// The certificate line of each SSH key item that has one, by item id: what the vault
    /// holds while unlocked, and what it held when it was last unlocked while it is locked.
    /// Nothing once logged out.
    #[must_use]
    pub fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        let account = self.account();
        let mut remembered = self.certificates.lock().unwrap_or_else(PoisonError::into_inner);
        match account.state() {
            VaultState::Unlocked { .. } => *remembered = account.ssh_key_certificates(),
            VaultState::LoggedOut { .. } => remembered.clear(),
            VaultState::Locked { .. } => {}
        }
        remembered.clone()
    }

    /// Proves the master password: unlocks a locked vault, and checks the password against
    /// an unlocked one without changing it.
    ///
    /// The account is held only to start and to finish: the key is derived without it, so
    /// the state, the key list, signatures and `lock` go on meanwhile. One derivation runs
    /// at a time; another waits for it and then looks at the vault as it is.
    ///
    /// A change of the account during the derivation (a sync, another unlock) throws the
    /// result away and derives again from the account as it now is, as a caller that had
    /// waited would have found it, up to three derivations in all. It does not go on once
    /// the vault was closed after the call: a lock asked for, a logout or a login, or the
    /// vault locking itself. The call then fails and nothing is proved. Only a derivation
    /// whose account did not change judges the password.
    pub fn prove_password(&self, password: &str) -> Result<(), VaultError> {
        let proved = self.derive_and_apply(password);
        let unlocked_now = self.sealer_checked(proved)?;
        self.password_proved();
        self.mark_used();
        if unlocked_now {
            self.announce(VaultChange::Unlocked);
        }
        Ok(())
    }

    /// The unlock or the check of [`VaultService::prove_password`]; `true` when it
    /// unlocked the vault.
    fn derive_and_apply(&self, password: &str) -> Result<bool, VaultError> {
        // Read before anything is waited for: whatever closes the vault from here on ends
        // the proof, also while it queues for the turn.
        let closings = self.closings().count;
        let _turn = self.password_turn();
        let mut account = self.account();
        let mut changed = String::new();
        for _ in 0..PASSWORD_ROUNDS {
            self.check_open_since(closings)?;
            let unlocking = !account.state().is_unlocked();
            let derive = if unlocking {
                account.start_unlock()?
            } else {
                match account.start_password_check() {
                    Some(derive) => derive?,
                    // Nothing to derive: answered here.
                    None => return account.verify_password(password).map(|()| false),
                }
            };
            drop(account);
            let derived = derive(password);
            account = self.account();
            // Before the result is looked at: `derived` is then dropped, its key wiped,
            // unused.
            self.check_open_since(closings)?;
            let finished = if unlocking {
                account.finish_unlock(derived).map(|reported| {
                    // Kept under the account, as in `sync_once`.
                    self.kept_warnings().take(reported);
                })
            } else {
                account.finish_password_check(derived)
            };
            match finished {
                Ok(()) => return Ok(unlocking),
                Err(PasswordFinishError::Superseded(how)) => changed = how,
                Err(PasswordFinishError::Refused(error)) => return Err(error),
            }
        }
        Err(password_superseded(&changed))
    }

    /// Unlocks a locked vault with quick unlock, as [`VaultQuickUnlocking::start_quick_unlock`]
    /// and [`VaultQuickUnlocking::finish_quick_unlock`], and announces the unlock.
    ///
    /// The account is held only to start and to finish: the system prompt can stay open
    /// as long as the user likes while the state, the key list and `lock` go on. One quick
    /// unlock or enrolment runs at a time; another waits for it.
    ///
    /// The answer is thrown away, and the vault stays locked, when a lock was asked for
    /// while the prompt was open ([`QuickUnlockFailure::Superseded`]): the user who locked
    /// it did not mean it to unlock a moment later. A vault that another unlock opened
    /// meanwhile is [`QuickUnlockOutcome::AlreadyUnlocked`], not a failure.
    pub fn quick_unlock(
        &self,
        provider: &dyn QuickUnlockKeyProvider,
        limits: &QuickUnlockLimits,
        context: &ProviderContext,
    ) -> Result<QuickUnlockOutcome, QuickUnlockFailure> {
        match self.start_quick_unlock(limits)? {
            Some(pending) => pending.finish(provider, context),
            None => Ok(QuickUnlockOutcome::AlreadyUnlocked),
        }
    }

    /// The first half of [`VaultService::quick_unlock`], for a caller that needs the
    /// challenge before the provider answers: the dialog that runs Windows Hello gets it in
    /// its request. `None` when the vault is unlocked already.
    ///
    /// The pending unlock holds the quick unlock turn until it is finished or dropped.
    pub fn start_quick_unlock(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<Option<PendingQuickUnlock<'_>>, QuickUnlockFailure> {
        self.start_quick_unlock_unless(limits, &|| false)
    }

    /// [`VaultService::start_quick_unlock`] for a caller that may go away while another
    /// quick unlock holds the turn, with its dialog open for as long as the user takes:
    /// `give_up` is asked every [`QUICK_TURN_POLL`] while it waits, and `None` comes back
    /// once it says so.
    pub fn start_quick_unlock_unless(
        &self,
        limits: &QuickUnlockLimits,
        give_up: &dyn Fn() -> bool,
    ) -> Result<Option<PendingQuickUnlock<'_>>, QuickUnlockFailure> {
        let turn = loop {
            match self.quick_turn.try_lock() {
                Ok(turn) => break turn,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    if give_up() {
                        return Ok(None);
                    }
                    std::thread::sleep(QUICK_TURN_POLL);
                }
            }
        };
        let mut account = self.account();
        if account.state().is_unlocked() {
            return Ok(None);
        }
        let prompt = quick_unlocking(account.as_mut())?.start_quick_unlock(limits)?;
        let lock_requests = self.lock_requests().count;
        drop(account);
        Ok(Some(PendingQuickUnlock { service: self, _turn: turn, prompt, lock_requests }))
    }

    /// Turns quick unlock on, as [`VaultQuickUnlocking::start_enable_quick_unlock`] and
    /// [`VaultQuickUnlocking::finish_enable_quick_unlock`]. The account is held only to start and
    /// to finish: the key derivation and the system prompt run without it, and a lock,
    /// logout or unlock in between discards the result ([`QuickUnlockFailure::Superseded`]).
    pub fn enable_quick_unlock(
        &self,
        password: &str,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<(), QuickUnlockFailure> {
        self.start_enable_quick_unlock()?.finish(password, provider, context)
    }

    /// The first half of [`VaultService::enable_quick_unlock`], for a caller that needs
    /// the challenge first, as [`VaultService::start_quick_unlock`].
    pub fn start_enable_quick_unlock(
        &self,
    ) -> Result<PendingQuickUnlockEnrolment<'_>, QuickUnlockFailure> {
        let turn = self.quick_turn.lock().unwrap_or_else(PoisonError::into_inner);
        let enrolment = quick_unlocking(self.account().as_mut())?.start_enable_quick_unlock()?;
        Ok(PendingQuickUnlockEnrolment { service: self, _turn: turn, enrolment })
    }

    /// The name of the system credential of the account on this device, such as
    /// `chaveiro-quick-unlock-1f2e3d4c5b6a7980`. `None` while logged out.
    #[must_use]
    pub fn quick_unlock_credential(&self) -> Option<String> {
        self.account()
            .quick_unlock_capability()
            .and_then(|quick_unlock| quick_unlock.quick_unlock_credential_id())
            .map(|id| chaveiro_core::quick_unlock::credential_name(&self.credential_namespace, &id))
    }

    /// Whether the master password opened or proved the account since this service
    /// started: an unlock, a login, a password check.
    #[must_use]
    pub fn password_proved_since_start(&self) -> bool {
        self.password_since_start.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn password_proved(&self) {
        self.password_since_start.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// The vault's source, while the configuration the user last approved does not name
    /// it: every dialog that takes its master password, a key or a new password says so.
    #[must_use]
    pub fn unapproved_source(&self) -> Option<proto::UnapprovedVaultSource> {
        self.source_approval().notice.clone()
    }

    /// As [`VaultService::unapproved_source`], for a dialog whose password unlocks the
    /// vault from what the device holds and goes nowhere else. `None` while that unlock
    /// checks the baseline read at start that names this source: a forged one is caught
    /// before any secret leaves the device. A login, a database written or created, never
    /// take this: their secret leaves first.
    #[must_use]
    pub fn unapproved_source_for_unlock(&self) -> Option<proto::UnapprovedVaultSource> {
        let approval = self.source_approval();
        approval.notice.clone().filter(|_| !approval.unlock_checks_the_floor)
    }

    fn source_approval(&self) -> MutexGuard<'_, SourceApproval> {
        self.source_approval.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets what [`VaultService::unapproved_source`] says: the daemon follows the baseline
    /// of the configuration. `None` once the user approved the source.
    pub(crate) fn set_unapproved_source(
        &self,
        notice: Option<proto::UnapprovedVaultSource>,
        unlock_checks_the_floor: bool,
    ) {
        // Read first: the state takes the account's lock, which comes before this one.
        let locked = !self.state().is_unlocked();
        let mut approval = self.source_approval();
        if notice.is_none() {
            // A source that becomes unapproved again is another first unlock.
            approval.unlock_recorded = false;
            approval.seen_locked = false;
        } else if locked {
            approval.seen_locked = true;
        }
        approval.notice = notice;
        approval.unlock_checks_the_floor = unlock_checks_the_floor;
    }

    /// Why nothing may go to the server now: the source is not approved. Unchecked, the
    /// cache index that names the server is a file any program running as the user can
    /// edit, and the session it holds would go wherever the file points: so no sync, no
    /// token refresh and no write until the baseline is verified or the user approves the
    /// source in a dialog. `None` when the source is approved.
    fn network_refusal(&self, refused: NetworkUse) -> Option<String> {
        // Only a source that talks to a server has a session to keep: a KeePass database
        // is read and written on the device.
        if !self.capabilities.login {
            return None;
        }
        let (refusal, first) = {
            let mut approval = self.source_approval();
            let source = approval.notice.as_ref()?.source.clone();
            approval.network_refused = true;
            let first = !approval.network_refusal_recorded;
            approval.network_refusal_recorded = true;
            (source, first)
        };
        if first
            && let Some(audit) =
                &*self.refusal_auditor.lock().unwrap_or_else(PoisonError::into_inner)
        {
            audit(refused, &refusal);
        }
        Some(format!(
            "(vault server): expected a source the configuration you approved names before \
             the session goes to it | received: {refusal}, not approved yet; nothing was sent \
             until an unlock verifies the configuration baseline or you approve the source in \
             the agent's dialog; a terminal cannot approve it"
        ))
    }

    /// Whether a sync or a write would be refused now, for an unapproved source.
    pub(crate) fn refuses_network(&self) -> bool {
        self.capabilities.login && self.source_approval().notice.is_some()
    }

    /// Sets what is told of the first sync or write refused in a run.
    pub(crate) fn on_network_refusal(&self, audit: RefusalAuditor) {
        *self.refusal_auditor.lock().unwrap_or_else(PoisonError::into_inner) = Some(audit);
    }

    /// True when a sync was refused for the unapproved source and the source is approved
    /// now: the sync it held back is due. Clears the note.
    pub(crate) fn take_held_back_sync(&self) -> bool {
        let mut approval = self.source_approval();
        let due = approval.network_refused && approval.notice.is_none();
        if due {
            approval.network_refused = false;
        }
        due
    }

    /// The unapproved source of an unlocked vault, the first time it is asked for since
    /// the source became unapproved: the audit log records that unlock once. `None` for an
    /// approved source, a locked vault, and every later time.
    pub(crate) fn first_unapproved_unlock(&self) -> Option<proto::UnapprovedVaultSource> {
        if !self.state().is_unlocked() {
            return None;
        }
        let mut approval = self.source_approval();
        // An unlock whose dialog did not warn is no unlock past the warning.
        if approval.unlock_recorded || !approval.seen_locked || approval.unlock_checks_the_floor {
            return None;
        }
        let notice = approval.notice.clone()?;
        approval.unlock_recorded = true;
        Some(notice)
    }

    /// Turns quick unlock off, as [`VaultQuickUnlocking::disable_quick_unlock`].
    pub fn disable_quick_unlock(
        &self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), VaultError> {
        // Nothing to turn off where there is no quick unlock.
        match self.account().quick_unlock_capability() {
            Some(quick_unlock) => quick_unlock.disable_quick_unlock(provider),
            None => Ok(()),
        }
    }

    /// What the account holds for quick unlock, as [`VaultQuickUnlocking::quick_unlock_status`].
    pub fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, VaultError> {
        match self.account().quick_unlock_capability() {
            Some(quick_unlock) => quick_unlock.quick_unlock_status(limits),
            None => Ok(QuickUnlockStatus::NotEnrolled),
        }
    }

    /// Locks the vault for `reason` (the audit log's word for the cause). Returns whether
    /// it was unlocked.
    ///
    /// The request counts even when the vault is not unlocked: a login on the network
    /// then locks the vault it comes back with, as it would have had it held the account,
    /// and keeps `reason` for [`VaultService::take_lock_applied_by_login`]. A quick unlock
    /// or a password derivation under way then unlocks and proves nothing.
    pub fn lock(&self, reason: &str) -> bool {
        let was_unlocked = {
            let mut account = self.account();
            let mut requests = self.lock_requests();
            requests.count += 1;
            requests.latest_reason = Some(reason.to_owned());
            drop(requests);
            // Also of a vault already locked: a proof under way must not unlock it.
            self.closings().note("a lock request");
            let was_unlocked = account.state().is_unlocked();
            if was_unlocked {
                // The last chance to read the custom fields.
                *self.certificates.lock().unwrap_or_else(PoisonError::into_inner) =
                    account.ssh_key_certificates();
            }
            account.lock();
            self.kept_warnings().locked();
            was_unlocked
        };
        if was_unlocked {
            self.announce(VaultChange::Locked);
        }
        was_unlocked
    }

    /// Locks the vault when its memory sealer fails ([`VaultAccount::sealer_failure`]), and
    /// logs why: it would look unlocked while every request fails, and a derived key would
    /// be missing with nothing said. Asked after a request that failed or came back empty,
    /// so a working vault pays nothing for it. Must not be called with the account held.
    fn lock_if_sealer_failed(&self) {
        let failure = self.account().sealer_failure();
        if let Some(reason) = failure {
            crate::diagnostics::error(format_args!(
                "vault: (memory sealing): expected the unlocked vault's values to open | \
                 received: {reason}; locking it, unlock it again"
            ));
            self.lock(&format!("its memory sealer failed: {reason}"));
        }
    }

    /// `result`, after locking the vault if it failed because the memory sealer did.
    fn sealer_checked<T, E>(&self, result: Result<T, E>) -> Result<T, E> {
        if result.is_err() {
            self.lock_if_sealer_failed();
        }
        result
    }

    fn login_turn(&self) -> MutexGuard<'_, ()> {
        self.login_turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lock requests so far. Taken under the account, as [`VaultService::lock`]
    /// counts them under it.
    fn lock_requests(&self) -> MutexGuard<'_, LockRequests> {
        self.lock_requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The reason of the lock the latest login applied when it came back, because a lock
    /// was asked for while it was on the network; `None` when it applied no lock. Taken
    /// once, by whoever records the login.
    pub fn take_lock_applied_by_login(&self) -> Option<String> {
        self.lock_requests().applied_by_login.take()
    }

    /// Logs in, as [`VaultLogin::start_login`] and [`VaultLogin::finish_login`]. The
    /// account is held only to start and to finish: the key list, the status and
    /// signatures go on while the server answers and the master key is derived. One
    /// login runs at a time; another waits for it.
    pub fn login(
        &self,
        email: &str,
        password: &str,
        code: Option<&LoginCode>,
        accept_kdf_change: bool,
    ) -> Result<(), LoginError> {
        let _turn = self.login_turn();
        let (step, lock_requests, trashed_before) = {
            let mut account = self.account();
            let step = logging_in(account.as_mut())
                .and_then(|login| login.start_login(email, password, code, accept_kdf_change));
            (step, self.lock_requests().count, self.trashed().clone())
        };
        self.logged_in(step.map(|step| step()), lock_requests, &trashed_before)
    }

    /// Applies a login back from the network, password or API key, and what it leaves
    /// behind. A lock asked for since `lock_requests` were counted wins: the login is
    /// applied, then the vault locked before anyone sees it unlocked. The items
    /// `trashed_before` the login was sent are listed again when its copy holds them.
    fn logged_in(
        &self,
        fetched: Result<FetchedLogin, LoginError>,
        lock_requests: u64,
        trashed_before: &BTreeSet<String>,
    ) -> Result<(), LoginError> {
        let mut locked_since = false;
        let result = fetched.and_then(|fetched| {
            let mut account = self.account();
            // Noted first: a login that fails late may still have changed the account.
            self.closings().note("a logout or a login");
            let reported = logging_in(account.as_mut())?.finish_login(fetched)?;
            // Another account, or the same one anew: nothing kept from before applies.
            let mut kept = KeptWarnings::default();
            kept.take(reported);
            // Kept under the account, as `lock` clears the change notice: a lock coming
            // in between would otherwise be undone by this login's report.
            *self.kept_warnings() = kept;
            // The copy is the server's, trash included, as after a sync. It may be older than
            // an item trashed since the login was sent, which stays out.
            self.trashed().retain(|id| !trashed_before.contains(id));
            let mut requests = self.lock_requests();
            requests.applied_by_login = None;
            if requests.count != lock_requests {
                // As in `lock`: the login unlocked the account, and this is the last
                // chance to read the custom fields before the lock hides them.
                if account.state().is_unlocked() {
                    *self.certificates.lock().unwrap_or_else(PoisonError::into_inner) =
                        account.ssh_key_certificates();
                }
                account.lock();
                requests.applied_by_login = requests.latest_reason.clone();
                drop(requests);
                self.kept_warnings().locked();
                locked_since = true;
            }
            drop(account);
            Ok(())
        });
        if result.is_ok() {
            self.set_sync_problem(None);
            // The login's tokens are in the store this run uses.
            self.note_keyring_problem(None);
            self.password_proved();
            self.mark_used();
        }
        // A login that fails late may still have changed what the device holds.
        self.announce(VaultChange::Replaced);
        if locked_since {
            self.announce(VaultChange::Locked);
        }
        result
    }

    /// Asks the server to email a login code, as [`VaultLogin::start_login_email`],
    /// without holding the account while the server answers. It waits for a login under
    /// way, whose KDF the hash it sends must be checked against.
    pub fn send_login_email(
        &self,
        email: &str,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<(), LoginError> {
        let _turn = self.login_turn();
        let send = logging_in(self.account().as_mut())?.start_login_email(
            email,
            password,
            accept_kdf_change,
        )?;
        send()
    }

    /// Sends an API key, as [`VaultLogin::start_api_key_login`], without holding the
    /// account while the server answers.
    pub fn start_api_key_login(&self, key: ApiKey) -> Result<PendingLogin, LoginError> {
        let _turn = self.login_turn();
        let start = logging_in(self.account().as_mut())?.start_api_key_login(key)?;
        self.downloading(start)
    }

    /// Ends the browser's part of a single sign-on, as [`BrowserSignIn::redeem`].
    pub fn redeem_sign_in(
        &self,
        sign_in: &dyn BrowserSignIn,
        code: &str,
        second_step: Option<&LoginCode>,
    ) -> Result<PendingLogin, LoginError> {
        self.downloading(|| sign_in.redeem(code, second_step))
    }

    /// Runs `download`, noting which items were kept out as trashed before it.
    fn downloading(
        &self,
        download: impl FnOnce() -> Result<PendingLogin, LoginError>,
    ) -> Result<PendingLogin, LoginError> {
        let trashed_before = self.trashed().clone();
        Ok(PendingLogin { trashed_before, ..download()? })
    }

    /// Starts a single sign-on, as [`VaultLogin::start_sso_login`], without holding the
    /// account while the server answers. What it returns ends with
    /// [`VaultService::finish_downloaded_login`].
    pub fn start_sso_login(
        &self,
        organization: Option<String>,
        redirect_uri: String,
    ) -> Result<Box<dyn BrowserSignIn>, LoginError> {
        let _turn = self.login_turn();
        let start =
            logging_in(self.account().as_mut())?.start_sso_login(organization, redirect_uri)?;
        start()
    }

    /// Finishes an API key login or a single sign-on: unlocks what `pending` downloaded with the master
    /// password without the account, then applies it as [`VaultLogin::finish_login`].
    /// After [`LoginError::WrongCredentials`], a wrong master password, `pending` can be
    /// finished again. A lock asked for while the key is derived wins, as for
    /// [`VaultService::login`].
    pub fn finish_downloaded_login(
        &self,
        pending: &PendingLogin,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<(), LoginError> {
        let _turn = self.login_turn();
        let lock_requests = {
            let _account = self.account();
            self.lock_requests().count
        };
        let fetched = Ok(pending.unlock(password, accept_kdf_change));
        self.logged_in(fetched, lock_requests, &pending.trashed_before)
    }

    /// How the account logged in, as [`VaultLogin::login_method`].
    #[must_use]
    pub fn login_method(&self) -> Option<LoginMethod> {
        self.account().login_capability().and_then(|login| login.login_method())
    }

    /// Removes the account from this device, as [`VaultLogin::logout`].
    pub fn logout(&self) -> Result<(), VaultError> {
        let result = {
            let mut account = self.account();
            self.closings().note("a logout or a login");
            logging_in(account.as_mut())
                .map_err(|error| VaultError::Unavailable(error.to_string()))
                .and_then(|login| login.logout())
        };
        self.certificates.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.set_sync_problem(None);
        self.note_keyring_problem(None);
        *self.kept_warnings() = KeptWarnings::default();
        self.announce(VaultChange::Replaced);
        result
    }

    /// The items of the unlocked vault, as [`VaultAccount::items`].
    pub fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
        let started = Instant::now();
        let items = self.account().items()?;
        crate::diagnostics::debug(format_args!(
            "timing: listed {} items in {} µs",
            items.len(),
            started.elapsed().as_micros()
        ));
        Ok(items)
    }

    /// The items of the unlocked vault `wanted` takes, those in its trash with `trashed`,
    /// as [`VaultAccount::items_matching`].
    pub(crate) fn items_matching(
        &self,
        trashed: bool,
        wanted: &dyn Fn(&str, &str) -> bool,
    ) -> Result<Vec<VaultItem>, VaultError> {
        self.account().items_matching(trashed, wanted)
    }

    /// The items of the unlocked vault in the trash, as [`VaultAccount::trashed_items`].
    pub fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.account().trashed_items()
    }

    /// SSH key item `item_id` in the trash of the unlocked vault, with its policy, as
    /// [`VaultAccount::trashed_ssh_key`]: what a restore would serve again.
    ///
    /// # Errors
    /// A vault that is not unlocked.
    pub fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
        self.account().trashed_ssh_key(item_id)
    }

    /// The content of item `item_id` as an edit starts from it, as
    /// [`VaultWriting::editable_item`]: read before the user is asked, so an edit it would
    /// refuse is refused first, and so the dialog can show what an edit leaves as it is.
    /// Wiped when dropped.
    ///
    /// # Errors
    /// Why it does not read back.
    pub fn editable_item(&self, item_id: &str) -> Result<EditableItem, VaultError> {
        writing(self.account().as_mut())
            .map_err(|error| VaultError::Unavailable(error.to_string()))?
            .editable_item(item_id)
    }

    /// What item `item_id` holds beyond its content, as [`VaultWriting::item_extras`]: what
    /// a move to another vault cannot carry.
    ///
    /// # Errors
    /// A vault that is not written, and the source's own errors.
    pub fn item_extras(&self, item_id: &str) -> Result<ItemExtras, VaultError> {
        writing(self.account().as_mut())
            .map_err(|error| VaultError::Unavailable(error.to_string()))?
            .item_extras(item_id)
    }

    /// What each of `item_ids` holds beyond its content, as [`VaultWriting::extras_of`].
    ///
    /// # Errors
    /// A vault that is not written, and the source's own errors.
    pub(crate) fn extras_of(&self, item_ids: &[&str]) -> Result<Vec<ItemExtras>, VaultError> {
        writing(self.account().as_mut())
            .map_err(|error| VaultError::Unavailable(error.to_string()))?
            .extras_of(item_ids)
    }

    /// Refuses a create of `write` this vault would refuse or store less of, as
    /// [`VaultWriting::check_create`]. Nothing is written.
    ///
    /// # Errors
    /// The refusal of a vault that is not written, and those of the source.
    pub fn check_create(&self, write: VaultWrite<'_>) -> Result<(), WriteError> {
        writing(self.account().as_mut())?.check_create(write)
    }

    /// The strings of a create this vault would resolve as field references, as
    /// [`VaultWriting::field_references_in`]. Nothing is written.
    ///
    /// # Errors
    /// The refusal of a vault that is not written, and those of the source.
    pub fn field_references_in(&self, write: VaultWrite<'_>) -> Result<Vec<String>, WriteError> {
        writing(self.account().as_mut())?.field_references_in(write)
    }

    /// The private key of SSH key item `item_id` as unencrypted OpenSSH text, for a move
    /// that writes it into another vault, and only for that: the agent's own signing reads
    /// it through [`VaultService::private_key`]. Wiped when dropped.
    ///
    /// # Errors
    /// A vault that is not unlocked, an item that holds no key, and a sealer that fails.
    pub(crate) fn private_key_for_move(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        let text = self.account().ssh_private_key(item_id);
        self.sealer_checked(text)
    }

    /// Whether trashing an item of the unlocked vault deletes it for good, as
    /// [`VaultWriting::trash_deletes_for_good`]: asked before the user is, so the dialog
    /// does not promise a trash that is not there. `false` for a vault that is not written.
    pub fn trash_deletes_for_good(&self) -> bool {
        writing(self.account().as_mut()).is_ok_and(|writer| writer.trash_deletes_for_good())
    }

    /// The digest of what `deletion` would take from the unlocked vault, as
    /// [`VaultDatabaseWriting::deletion_digest`].
    ///
    /// # Errors
    /// The refusal of a vault that is not written, and those of
    /// [`VaultDatabaseWriting::deletion_digest`].
    pub(crate) fn deletion_digest(
        &self,
        deletion: Deletion<'_>,
        key: &[u8; 32],
    ) -> Result<[u8; 32], WriteError> {
        database_writing(self.account().as_mut(), &DELETING_FOR_GOOD)?
            .deletion_digest(deletion, key)
    }

    /// What the history of item `id` keeps of an edit, as [`VaultWriting::old_values_kept`];
    /// nothing for a vault that is not written.
    pub fn old_values_kept(&self, id: &str, earlier_password: Option<&str>) -> OldValuesKept {
        writing(self.account().as_mut())
            .map_or(OldValuesKept::Nothing, |writer| writer.old_values_kept(id, earlier_password))
    }

    /// The folders of the unlocked vault, as [`VaultWriting::folders`].
    ///
    /// # Errors
    /// The refusal of a vault that is not written or is no KeePass database, and those of
    /// [`VaultWriting::folders`].
    pub fn folders(&self) -> Result<Vec<FolderListing>, WriteError> {
        writing(self.account().as_mut())?.folders()
    }

    /// The collections of the unlocked vault, as [`VaultWriting::collections`].
    ///
    /// # Errors
    /// The refusal of a vault that is not written, and those of
    /// [`VaultWriting::collections`].
    pub fn collections(&self) -> Result<Vec<CollectionListing>, WriteError> {
        writing(self.account().as_mut())?.collections()
    }

    /// The earlier versions of item `item_id` of the unlocked vault, as
    /// [`VaultDatabaseWriting::history`].
    ///
    /// # Errors
    /// The refusal of a vault that is not written or is no KeePass database, and those of
    /// [`VaultDatabaseWriting::history`].
    pub fn history(&self, item_id: &str) -> Result<Vec<HistoryVersion>, WriteError> {
        database_writing(self.account().as_mut(), &ITEM_HISTORY)?.history(item_id)
    }

    /// The settings of the unlocked database, as
    /// [`VaultDatabaseWriting::database_settings`].
    ///
    /// # Errors
    /// The refusal of a vault that is not written or is no KeePass database, and those of
    /// [`VaultDatabaseWriting::database_settings`].
    pub fn database_settings(&self) -> Result<DatabaseSettings, WriteError> {
        database_writing(self.account().as_mut(), &DATABASE_SETTINGS)?.database_settings()
    }

    /// The folder a write's `folder` names, as [`VaultWriting::folder`].
    ///
    /// # Errors
    /// The refusal of a vault that is not written, and those of [`VaultWriting::folder`].
    pub fn folder(&self, name: &str) -> Result<ChosenFolder, WriteError> {
        writing(self.account().as_mut())?.folder(name)
    }

    /// Refuses an imported item the vault would not take, as
    /// [`VaultWriting::check_import`]. Nothing is written.
    ///
    /// # Errors
    /// The refusal of a vault that is not written, and those of the source.
    pub(crate) fn check_import(&self, item: &transfer::ImportedItem) -> Result<(), WriteError> {
        writing(self.account().as_mut())?.check_import(item)
    }

    /// Whether the vault has a folder called `name`.
    pub(crate) fn has_folder(&self, name: &str) -> bool {
        writing(self.account().as_mut()).is_ok_and(|writer| writer.has_folder(name))
    }

    /// One secret of item `item_id`, as [`VaultAccount::reveal`]; an empty value counts
    /// as none. Never the private key of an SSH key item: that one is used through the
    /// agent, under the key's own gate, and reading it would go around that gate.
    pub fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        if field == SecretField::SshPrivateKey {
            return Err(VaultError::Unavailable(PRIVATE_KEY_REFUSAL.to_owned()));
        }
        let started = Instant::now();
        // Bound first: the account is released before a failure is looked into.
        let revealed = self.account().reveal(item_id, field, unix_seconds);
        let revealed = self.sealer_checked(revealed)?.filter(|revealed| !revealed.value.is_empty());
        // What opening the sealed owner key and decrypting one field costs.
        crate::diagnostics::debug(format_args!(
            "timing: item {item_id}: revealed one field in {} µs",
            started.elapsed().as_micros()
        ));
        if revealed.is_some() {
            self.mark_used();
        }
        Ok(revealed)
    }

    /// The content of attachment `attachment_id` of item `item_id`, as
    /// [`VaultAccount::start_attachment`].
    pub(crate) fn attachment(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        // A download may renew the session, which a sync does too: one at a time.
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(refusal) = self.network_refusal(NetworkUse::Sync) {
            return Err(VaultError::Unavailable(refusal));
        }
        let fetch = self.account().start_attachment(item_id, attachment_id);
        let fetched = self.sealer_checked(fetch)?();
        let content = self.account().finish_attachment(fetched);
        let content = self.sealer_checked(content)?;
        self.mark_used();
        Ok(content)
    }

    /// The dates of the password history of item `item_id`, as
    /// [`VaultAccount::password_history`].
    pub(crate) fn password_history(
        &self,
        item_id: &str,
    ) -> Result<Vec<Option<String>>, VaultError> {
        let dates = self.account().password_history(item_id);
        // No use of the vault, as a list of its items is none: a release asks for the
        // dates before its gate, and a refused one must not put off the idle lock.
        self.sealer_checked(dates)
    }

    /// One entry of that history, as [`VaultAccount::previous_password`].
    pub(crate) fn previous_password(
        &self,
        item_id: &str,
        number: u32,
    ) -> Result<RevealedSecret, VaultError> {
        // Bound first: the account is released before a failure is looked into.
        let revealed = self.account().previous_password(item_id, number);
        let revealed = self.sealer_checked(revealed)?;
        self.mark_used();
        Ok(revealed)
    }

    /// The policy the SSH key item `item_id` carries, made stricter by what the items
    /// `also_in`, which hold the same key, carry. `None` while the vault is locked, and for
    /// an item that is gone.
    fn carried_policy(&self, item_id: &str, also_in: &[String]) -> Option<KeyPolicy> {
        // One hold of the account for all: a lock in between would leave the others out.
        let account = self.account();
        let carried = account.ssh_key_policy(item_id)?;
        Some(carried_by_all(carried, also_in.iter().filter_map(|id| account.ssh_key_policy(id))))
    }

    /// The private key of `item_id`, ready to sign with, after checking it belongs to the
    /// public key that was listed.
    fn private_key(
        &self,
        item_id: &str,
        listed_public_blob: &[u8],
    ) -> Result<SecretBytes, UnlockError> {
        let text = self.account().ssh_private_key(item_id);
        let text = self.sealer_checked(text).map_err(|error| match error {
            VaultError::WrongPassword => UnlockError::WrongSecret,
            VaultError::Unavailable(reason) => UnlockError::Unavailable(reason),
        })?;
        let text = std::str::from_utf8(text.expose()).map_err(|_| {
            UnlockError::Unavailable(
                "(stored private key): expected text | received: bytes that are not UTF-8"
                    .to_owned(),
            )
        })?;
        let key = private_key_from_openssh_text(text, listed_public_blob)?;
        self.mark_used();
        Ok(key)
    }
}

/// What a sync says of an account that is not unlocked when it starts. The email stays
/// out: the text goes to the log.
fn not_unlocked_for_sync(state: &VaultState) -> String {
    let received = match state {
        VaultState::LoggedOut { .. } => "logged out",
        VaultState::Locked { .. } => "locked",
        VaultState::Unlocked { .. } => "unlocked",
    };
    format!("(sync): expected the account unlocked | received: {received}")
}

/// The subject of a dialog about the KeePass database at `path`, in the words the source
/// warnings use: cleaned, and cut in the folders above the one holding the file.
pub(crate) fn database_subject(path: &str) -> proto::Subject {
    proto::Subject::Database {
        path: chaveiro_core::source_words::database_words(
            path,
            chaveiro_core::source_words::Fit::Cut,
        ),
    }
}

/// Reads `file`, whose size was `length` when it was checked against a limit, into one
/// buffer wiped when dropped: one that grew would free what it held unwiped.
///
/// # Errors
/// The read's own, and `InvalidData` for a file that grew since.
fn read_wiped(file: fs::File, length: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let invalid = |received| io::Error::new(io::ErrorKind::InvalidData, received);
    // One byte more shows a file that grew.
    let capacity = usize::try_from(length)
        .ok()
        .and_then(|length| length.checked_add(1))
        .ok_or_else(|| invalid("a file larger than memory"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(capacity as u64).read_to_end(&mut bytes)?;
    if bytes.len() == capacity {
        return Err(invalid("a file that is still being written"));
    }
    Ok(bytes)
}

/// The fingerprint of `item`'s public key, when it has one that reads.
fn fingerprint_of(item: &VaultSshKey) -> Option<String> {
    let line = item.public_key.as_deref()?;
    PublicKeyInfo::from_openssh_line(line).ok().map(|public| public.fingerprint)
}

/// The policy `item` would be served with if it were in the key list: what it carries,
/// tightened by every entry of `config` that names it, as [`load_scoped_vault_keys`]
/// tightens a key an entry claims or names among others.
#[must_use]
pub(crate) fn served_policy(
    item: &VaultSshKey,
    config: &Config,
    scope: VaultScope<'_>,
) -> KeyPolicy {
    let tighten: Vec<PolicyOverride> = config
        .keys
        .iter()
        .filter(|key| scope.holds(&key.source))
        .filter_map(|key| match &key.source {
            ConfiguredSource::Vault { selector, tighten, .. } if selects(selector, item) => {
                Some(tighten.clone())
            }
            _ => None,
        })
        .collect();
    effective_policy(item.policy.clone(), &tighten)
}

/// The policy of a vault key: what the item carries, or the default of a vault key while
/// nothing vouches for the item (`None`), made stricter by the local entries.
fn effective_policy(carried: Option<KeyPolicy>, tighten: &[PolicyOverride]) -> KeyPolicy {
    tighten.iter().fold(carried.unwrap_or_else(KeyPolicy::vault_default), |policy, entry| {
        policy.tightened_by(entry)
    })
}

/// The policy of a key whose item carries `carried`, made stricter by what the `others`,
/// the policies of more items of the vault with the same key, ask for.
fn carried_by_all(carried: KeyPolicy, others: impl Iterator<Item = KeyPolicy>) -> KeyPolicy {
    others.fold(carried, |policy, other| policy.tightened_by(&other.into()))
}

/// The private key of one vault item.
#[derive(Debug)]
pub struct VaultKeySource {
    service: Arc<VaultService>,
    item_id: String,
    /// The other items of the vault that hold this key, by id.
    also_in: Vec<String>,
    public_blob: Vec<u8>,
    /// What the local entries naming an item with this key restrict, each in turn. None
    /// without an entry.
    tighten: Vec<PolicyOverride>,
    /// What the key's dialog needs to offer Windows Hello for a locked vault. `None`
    /// offers the master password alone.
    quick_unlock: Option<Arc<VaultKeyQuickUnlock>>,
    /// The vault's name for the key's dialog, beside several vaults.
    dialog_vault: Option<String>,
}

impl KeySource for VaultKeySource {
    fn protection(&self) -> Protection {
        Protection::MasterPassword
    }

    fn vault_name(&self) -> Option<String> {
        self.dialog_vault.clone()
    }

    /// The item's own policy, from the moment the vault is unlocked: the key was listed
    /// with the default one if the vault was locked then.
    fn policy_now(&self) -> Option<KeyPolicy> {
        self.service
            .carried_policy(&self.item_id, &self.also_in)
            .map(|carried| effective_policy(Some(carried), &self.tighten))
    }

    /// The `origins` the local entries for this item name, all of them: an origin one
    /// entry leaves out is not named. Without an entry, or with one that leaves `origins`
    /// to the item, none: a locked vault cannot say what the item allows.
    fn origins_named_locally(&self) -> Vec<OriginRule> {
        let mut named: Option<Vec<OriginRule>> = None;
        for entry in &self.tighten {
            let Some(origins) = &entry.origins else { return Vec::new() };
            named = Some(match named {
                None => origins.clone(),
                Some(so_far) => so_far.into_iter().filter(|rule| origins.contains(rule)).collect(),
            });
        }
        named.unwrap_or_default()
    }

    fn ready(&self) -> Option<SecretBytes> {
        if !self.is_ready() {
            return None;
        }
        // An item that changed since it was listed is not ready: the agent then asks for
        // the master password and reports the change instead of signing.
        self.service.private_key(&self.item_id, &self.public_blob).ok()
    }

    fn is_ready(&self) -> bool {
        self.service.state().is_unlocked()
    }

    fn unapproved_source(&self) -> Option<chaveiro_prompt_proto::UnapprovedVaultSource> {
        // Asked only by the dialog that unlocks the vault for a key.
        self.service.unapproved_source_for_unlock()
    }

    fn unlock(&self, secret: Option<&str>) -> Result<SecretBytes, UnlockError> {
        let password = secret.ok_or(UnlockError::SecretRequired)?;
        self.service.prove_password(password).map_err(|error| match error {
            VaultError::WrongPassword => UnlockError::WrongSecret,
            VaultError::Unavailable(reason) => UnlockError::Unavailable(reason),
        })?;
        self.service.private_key(&self.item_id, &self.public_blob)
    }

    /// Windows Hello beside the master password, for a locked vault whose quick unlock is
    /// on and can run here, by the same rules as `chaveiro vault unlock`.
    fn quick_unlock(&self, give_up: &dyn Fn() -> bool) -> QuickUnlockOffer<'_> {
        let Some(support) = &self.quick_unlock else { return QuickUnlockOffer::default() };
        // Named in the unlock record; read now, as the control channel's unlock does.
        let VaultState::Locked { email: account, .. } = self.service.state() else {
            return QuickUnlockOffer::default();
        };
        // The dialog of a signature has no way to ask for a PIN: it takes the master
        // password.
        if support.system.asks_pin() {
            return QuickUnlockOffer { check: None, notice: None };
        }
        let offered = quick_unlock::offer_quick_unlock(
            &self.service,
            &*support.system,
            &support.settings,
            &support.server,
            give_up,
        );
        QuickUnlockOffer {
            check: offered.check.map(|(mut check, pending)| {
                // A system the daemon asks itself (Touch ID) has the dialog show a button
                // and nothing else: the sheet is asked once the button is pressed.
                let daemon_credential = support.system.runs_in_daemon().then(|| {
                    check.mode = proto::QuickUnlockMode::UnlockInDaemon;
                    check.credential.clone()
                });
                let started: Box<dyn StartedQuickUnlock + '_> = Box::new(VaultKeyStartedUnlock {
                    source: self,
                    support,
                    account,
                    pending,
                    daemon_credential,
                });
                (check, started)
            }),
            notice: offered.notice,
        }
    }
}

/// The quick unlock of a [`VaultKeySource`]'s dialog, waiting for the check's answer.
/// Holds the quick unlock turn until finished or dropped.
struct VaultKeyStartedUnlock<'source> {
    source: &'source VaultKeySource,
    support: &'source VaultKeyQuickUnlock,
    /// The account the unlock record names.
    account: String,
    pending: PendingQuickUnlock<'source>,
    /// The credential the daemon asks the system for itself when the dialog's button is
    /// pressed (Touch ID); `None` when the dialog runs the check (Windows Hello).
    daemon_credential: Option<String>,
}

impl StartedQuickUnlock for VaultKeyStartedUnlock<'_> {
    /// Unlocks the vault with the check's signature, or with what the system gives the
    /// daemon when the answer is the press of a Touch ID button, records it as
    /// `vault-unlock` does (`approval: quick-unlock`), and reads the key. A lock that came
    /// while the check was open throws the answer away, and the vault stays locked.
    fn finish(
        self: Box<Self>,
        answer: &proto::QuickUnlockAnswer,
        record: AuditEvent,
    ) -> Result<SecretBytes, QuickUnlockRefusal> {
        let Self { source, support, account, pending, daemon_credential } = *self;
        let record = AuditEvent { subject: Some(account), vault: support.vault.clone(), ..record };
        // What an answer that does not fit the check is worth: nothing, said as a failure.
        let misfit = |reason: String| {
            quick_unlock::CheckAnswer::new(&proto::QuickUnlockAnswer::Failed { reason })
        };
        let provider: Box<dyn QuickUnlockKeyProvider + '_> = match (&daemon_credential, answer) {
            (Some(credential), proto::QuickUnlockAnswer::Pressed) => {
                match support.system.local_provider(credential) {
                    Some(provider) => provider,
                    None => Box::new(misfit(format!(
                        "(Touch ID): expected the system to ask the daemon | received: no provider for {credential}"
                    ))),
                }
            }
            (Some(_), other) => Box::new(misfit(format!(
                "(dialog answer): expected a press of the Touch ID button | received: {other:?}"
            ))),
            (None, answer) => Box::new(quick_unlock::CheckAnswer::new(answer)),
        };
        match commands::finish_quick_unlock(
            &*support.audit,
            record,
            pending,
            &*provider,
            support.settings.login_password,
        ) {
            Ok(_) => source
                .service
                .private_key(&source.item_id, &source.public_blob)
                .map_err(QuickUnlockRefusal::Key),
            Err(failure) => Err(QuickUnlockRefusal::Fallback(quick_unlock::fallback_line_for(
                support.system.mechanism(),
                &failure,
            ))),
        }
    }
}

/// Which `[keys.<name>]` entries with `source = "vault"` a vault serves, when the file
/// names several vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultScope<'a> {
    /// The vault's name: an entry that names another vault is not its own. `None` takes
    /// the entries of every vault.
    pub name: Option<&'a str>,
    /// Whether an entry that names no vault is its own: the default vault's.
    pub takes_unnamed: bool,
}

impl VaultScope<'_> {
    /// Every vault entry of the file, for a daemon with one vault.
    pub const EVERY_ENTRY: Self = VaultScope { name: None, takes_unnamed: true };

    /// Whether the entry with `source` is one of this vault's.
    #[must_use]
    pub fn holds(&self, source: &ConfiguredSource) -> bool {
        match source {
            ConfiguredSource::Vault { vault: None, .. } => self.takes_unnamed,
            ConfiguredSource::Vault { vault: Some(named), .. } => {
                self.name.is_none_or(|name| name == named)
            }
            ConfiguredSource::File { .. }
            | ConfiguredSource::SecurityKey { .. }
            | ConfiguredSource::Tpm { .. }
            | ConfiguredSource::SecureEnclave { .. } => false,
        }
    }
}

/// The fingerprints of the SSH key items of `service` that an entry of `scope` selects.
/// Of several vaults that hold one key, the one whose entry selects it serves it.
#[must_use]
pub fn claimed_fingerprints(
    service: &VaultService,
    config: &Config,
    scope: VaultScope<'_>,
) -> BTreeSet<String> {
    let selectors: Vec<&VaultKeySelector> = config
        .keys
        .iter()
        .filter(|key| scope.holds(&key.source))
        .filter_map(|key| match &key.source {
            ConfiguredSource::Vault { selector, .. } => Some(selector),
            ConfiguredSource::File { .. }
            | ConfiguredSource::SecurityKey { .. }
            | ConfiguredSource::Tpm { .. }
            | ConfiguredSource::SecureEnclave { .. } => None,
        })
        .collect();
    service
        .ssh_keys()
        .iter()
        .filter(|item| selectors.iter().any(|selector| selects(selector, item)))
        .filter_map(fingerprint_of)
        .collect()
}

/// Turns the vault's SSH key items into keys the agent serves.
///
/// An item the configuration names (`source = "vault"`) is served under the entry's name,
/// with the item's policy tightened by the entry. Any other item is served under its own
/// name with its own policy. While the vault is locked nothing vouches for the items'
/// policies, so each key gets the default one (one click, local requests only), tightened
/// by its entry; the real policy applies from the unlock on.
///
/// `served` are the keys already taken from files: a vault key equal to one of them, or
/// to another item, is reported and left out, because `ssh` names a key by its public
/// half and could never reach the second one. Of two items of this vault, the one left out
/// still restricts the key, by the policy it carries and by the entries that name it.
///
/// With `quick_unlock`, a key's dialog offers Windows Hello while the vault is locked.
///
/// `scope` names the vault among several: the entries of another vault are left for it,
/// and so are the keys with a fingerprint in `left_to_others` that no entry of `scope`
/// selects: another vault holds them too, and its entry selects them. `dialog_vault` is
/// the vault's name for the keys' dialogs, beside several vaults.
#[must_use]
pub fn load_scoped_vault_keys(
    service: &Arc<VaultService>,
    config: &Config,
    scope: VaultScope<'_>,
    left_to_others: &BTreeSet<String>,
    served: &[KeyEntry],
    quick_unlock: Option<&Arc<VaultKeyQuickUnlock>>,
    dialog_vault: Option<&str>,
) -> LoadedKeys {
    let items = service.ssh_keys();
    let certificates = service.ssh_key_certificates();
    let key_problems = service.ssh_key_problems();
    let mut loaded = LoadedKeys::default();
    // Which entry of the configuration claims each item, by item id.
    let mut claimed: BTreeMap<String, &chaveiro_core::config::KeyConfig> = BTreeMap::new();
    // What every entry that names an item restricts, by item id. An entry that names several
    // items claims none of them, but its restrictions hold for each: an item that takes
    // another's name, say through `ssh new deploy`, must not free the key the entry meant
    // from them. So do those of a second entry for a claimed item.
    let mut restrictions: BTreeMap<&str, Vec<PolicyOverride>> = BTreeMap::new();

    for key in config.keys.iter().filter(|key| scope.holds(&key.source)) {
        let ConfiguredSource::Vault { selector, tighten, .. } = &key.source else { continue };
        let problem = |message: String| KeyProblem::key(key.name.clone(), message);
        let matches: Vec<&VaultSshKey> =
            items.iter().filter(|item| selects(selector, item)).collect();
        for item in &matches {
            restrictions.entry(&item.id).or_default().push(tighten.clone());
        }
        match matches.as_slice() {
            [] => loaded.problems.push(problem(format!(
                "(vault item): expected {} | received: {}",
                describe_selector(selector),
                if items.is_empty() {
                    "no SSH key in the vault, or no vault on this device"
                } else {
                    "no such SSH key in the vault"
                },
            ))),
            [item] => {
                if let Some(earlier) = claimed.get(&item.id) {
                    loaded.problems.push(problem(format!(
                        "(vault item \"{}\"): expected one entry per item | received: also named \
                         by \"{}\", whose name it keeps; the restrictions of both apply",
                        item.name, earlier.name
                    )));
                } else {
                    claimed.insert(item.id.clone(), key);
                }
            }
            several => {
                loaded.problems.push(problem(format!(
                    "(vault item): expected {} to name one SSH key | received: {} of them, each \
                     served under this entry's restrictions; use item_id or fingerprint",
                    describe_selector(selector),
                    several.len()
                )));
            }
        }
    }

    let fingerprints: Vec<Option<String>> = items.iter().map(fingerprint_of).collect();
    for item in &items {
        let entry = claimed.get(&item.id).copied();
        let name = entry.map_or_else(|| item.name.clone(), |entry| entry.name.clone());
        let problem = |message: String| KeyProblem::key(name.clone(), message);
        let public = match item.public_key.as_deref().map(PublicKeyInfo::from_openssh_line) {
            Some(Ok(public)) => public,
            Some(Err(error)) => {
                loaded.problems.push(problem(format!("(vault item \"{}\"): {error}", item.name)));
                continue;
            }
            None => {
                let reason = key_problems
                    .get(&item.id)
                    .map_or("expected a public key | received: none", String::as_str);
                loaded.problems.push(problem(format!("(vault item \"{}\"): {reason}", item.name)));
                continue;
            }
        };
        if entry.is_none()
            && !restrictions.contains_key(item.id.as_str())
            && left_to_others.contains(&public.fingerprint)
        {
            continue;
        }
        let same_key = |other: &&KeyEntry| other.public.blob == public.blob;
        // Within this vault the item left out still restricts the key, as below.
        let earlier = served.iter().find(same_key).map(|other| (other, "")).or_else(|| {
            let of_this_vault = loaded.entries.iter().find(same_key)?;
            Some((of_this_vault, ", which the restrictions of this item apply to as well"))
        });
        if let Some((earlier, restricted)) = earlier {
            let reported = problem(format!(
                "(vault item \"{}\"): expected a key no other entry uses | received: the key of \
                 \"{}\"{restricted}",
                item.name, earlier.name
            ));
            loaded.problems.push(reported);
            continue;
        }

        // Another item may hold the same key, and is left out below as a second one: what it
        // carries and what the entries that name it restrict hold for the key all the same.
        let others: Vec<&VaultSshKey> = items
            .iter()
            .zip(&fingerprints)
            .filter(|(other, held)| {
                other.id != item.id && held.as_ref() == Some(&public.fingerprint)
            })
            .map(|(other, _)| other)
            .collect();
        let tighten: Vec<PolicyOverride> = std::iter::once(item)
            .chain(others.iter().copied())
            .filter_map(|holder| restrictions.get(holder.id.as_str()))
            .flatten()
            .cloned()
            .collect();
        // All the items have a policy, or none while the vault is locked.
        let carried = item.policy.clone().map(|carried| {
            carried_by_all(carried, others.iter().filter_map(|other| other.policy.clone()))
        });
        let policy = effective_policy(carried, &tighten);
        let taken = |candidate: &str| {
            served.iter().chain(&loaded.entries).any(|other| other.name == candidate)
                || config.keys.iter().any(|key| key.name == candidate && entry.is_none())
        };
        let name = unique_name(&name, &item.id, taken);
        loaded.entries.push(KeyEntry {
            name,
            policy,
            kind: proto::KeySource::Vault,
            source: KeyBacking::PrivateKey(Box::new(VaultKeySource {
                service: Arc::clone(service),
                item_id: item.id.clone(),
                also_in: others.iter().map(|other| other.id.clone()).collect(),
                public_blob: public.blob.clone(),
                tighten,
                quick_unlock: quick_unlock.cloned(),
                dialog_vault: dialog_vault.map(str::to_owned),
            })),
            // Read once: every change of the vault rebuilds the keys, so a certificate
            // renewed in the item is picked up by the sync that brings it.
            certificate: certificates.get(&item.id).map(|line| {
                Box::new(CertificateReading::from_openssh_line(line, &public.blob))
                    as Box<dyn CertificateSource>
            }),
            public,
        });
    }
    loaded
}

/// Whether `selector` names `item`.
pub(crate) fn selects(selector: &VaultKeySelector, item: &VaultSshKey) -> bool {
    match selector {
        VaultKeySelector::ItemId(id) => item.id.eq_ignore_ascii_case(id),
        VaultKeySelector::Fingerprint(fingerprint) => item
            .public_key
            .as_deref()
            .and_then(|line| PublicKeyInfo::from_openssh_line(line).ok())
            .is_some_and(|public| public.fingerprint == *fingerprint),
        VaultKeySelector::ItemName(name) => item.name == *name,
    }
}

fn describe_selector(selector: &VaultKeySelector) -> String {
    match selector {
        VaultKeySelector::ItemId(id) => format!("an SSH key item with id {id}"),
        VaultKeySelector::Fingerprint(fingerprint) => {
            format!("an SSH key item with fingerprint {fingerprint}")
        }
        VaultKeySelector::ItemName(name) => format!("an SSH key item named \"{name}\""),
    }
}

/// `name`, or `name` with something added when `taken` says another key has it: the
/// command line and the audit log tell keys apart by name.
fn unique_name(name: &str, item_id: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_owned();
    }
    let marked = format!("{name} (vault)");
    if !taken(&marked) {
        return marked;
    }
    let short_id: String = item_id.chars().take(8).collect();
    format!("{name} (vault {short_id})")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use chaveiro_core::policy::{Gate, OriginRule, Retention};
    use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};
    use chaveiro_vault::model::{CustomField, CustomValue, FieldKind, LoginUri};

    use super::items::{find_item, may_be_named};
    use super::*;

    /// The keys of the only vault of a configuration, which every vault entry is for.
    fn load_vault_keys(
        service: &Arc<VaultService>,
        config: &Config,
        served: &[KeyEntry],
        quick_unlock: Option<&Arc<VaultKeyQuickUnlock>>,
    ) -> LoadedKeys {
        let none_left = BTreeSet::new();
        load_scoped_vault_keys(
            service,
            config,
            VaultScope::EVERY_ENTRY,
            &none_left,
            served,
            quick_unlock,
            None,
        )
    }

    /// The master password of [`FakeVaultAccount`].
    pub(crate) const MASTER_PASSWORD: &str = "open sesame";

    /// The code [`FakeVaultAccount`]'s server accepts as the second step of a login.
    pub(crate) const LOGIN_CODE: &str = "246813";

    /// The TOTP code [`FakeVaultAccount`] gives for any item with a TOTP seed, at any time.
    pub(crate) const FAKE_TOTP_CODE: &str = "135790";

    /// What [`FakeVaultAccount`] refuses a login with after a logout since it started, in
    /// the real account's words.
    const LOGGED_OUT_DURING_LOGIN: &str = "(login): expected the device as the login found \
                                           it | received: logged out since the login started; \
                                           log in again";

    /// The personal API key [`FakeVaultAccount`]'s server accepts.
    pub(crate) const FAKE_API_CLIENT_ID: &str = "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f";
    pub(crate) const FAKE_API_CLIENT_SECRET: &str = "fakeApiKeySecret0123456789abcd";

    /// What [`FakeVaultAccount`]'s server knows of the account, which its login steps take
    /// along to answer without the account.
    #[derive(Clone)]
    struct FakeCredentials {
        email: String,
        /// The code the server wants after the password, if any.
        second_step: Option<CodeRequest>,
        /// The server offers other key derivation settings than the device knows.
        kdf_changed: bool,
        /// The server takes no password login for this account.
        requires_sso: bool,
        /// How many logouts the account had when the login started.
        logouts: u32,
    }

    impl FakeCredentials {
        /// What the server makes of the email, the password and its key derivation.
        fn check(
            &self,
            email: &str,
            password: &str,
            accept_kdf_change: bool,
        ) -> Result<(), LoginError> {
            if self.kdf_changed && !accept_kdf_change {
                return Err(LoginError::KdfChanged(
                    "(server KDF): expected the cached settings or stronger | received: weaker ones"
                        .into(),
                ));
            }
            if email != self.email || password != MASTER_PASSWORD {
                return Err(LoginError::WrongCredentials);
            }
            if self.requires_sso {
                return Err(LoginError::SsoRequired {
                    reason: "(server): expected success | received: HTTP 400: Sso authentication \
                             is required."
                        .to_owned(),
                    argument: Some("acme".to_owned()),
                });
            }
            Ok(())
        }

        /// What the server makes of the code of the second step, or of its absence.
        fn check_code(&self, code: Option<&LoginCode>) -> Result<(), LoginError> {
            match (&self.second_step, code) {
                (Some(request), None) => Err(LoginError::CodeRequired(request.clone())),
                // A security key's answer is a signature, not a code to compare.
                (Some(request @ CodeRequest::SecurityKey(_)), Some(code))
                    if code.request != *request || !code.code.contains("\"signature\"") =>
                {
                    Err(LoginError::WrongCode)
                }
                (Some(CodeRequest::SecurityKey(_)), Some(_)) => Ok(()),
                (Some(request), Some(code))
                    if code.request != *request || code.code != LOGIN_CODE =>
                {
                    Err(LoginError::WrongCode)
                }
                _ => Ok(()),
            }
        }
    }

    /// What [`FakeVaultLogin::start_api_key_login`] hands over: the account the key
    /// belongs to and what the server knows of it.
    struct FakePendingLogin {
        /// How the account logged in to the server.
        method: LoginMethod,
        email: String,
        credentials: FakeCredentials,
    }

    /// Where the fake's single sign-on sends the browser.
    pub(crate) const FAKE_SSO_ADDRESS: &str = "https://sso.test.invalid/authorize";
    pub(crate) const FAKE_SSO_STATE: &str = "state-of-this-sign-in";
    /// The code the fake server takes back from the browser.
    pub(crate) const FAKE_SSO_CODE: &str = "code-from-the-browser";
    pub(crate) const FAKE_ORGANIZATION_WITHOUT_SSO: &str = "no-sso";

    struct FakeSignIn {
        authorize_url: String,
        email: String,
        credentials: FakeCredentials,
    }

    impl BrowserSignIn for FakeSignIn {
        fn authorize_url(&self) -> &str {
            &self.authorize_url
        }

        fn state(&self) -> &str {
            FAKE_SSO_STATE
        }

        fn redeem(
            &self,
            code: &str,
            second_step: Option<&LoginCode>,
        ) -> Result<PendingLogin, LoginError> {
            if code != FAKE_SSO_CODE {
                return Err(LoginError::Unavailable("(server): unknown code".to_owned()));
            }
            self.credentials.check_code(second_step)?;
            let pending = FakePendingLogin {
                method: LoginMethod::Password,
                email: self.email.clone(),
                credentials: self.credentials.clone(),
            };
            Ok(PendingLogin::new(self.email.clone(), pending))
        }
    }

    impl DownloadUnlock for FakePendingLogin {
        fn unlock_vault(&self, password: &str, accept_kdf_change: bool) -> FetchedLogin {
            let outcome = self.credentials.check(&self.email, password, accept_kdf_change);
            FetchedLogin::new(FakeFetchedLogin {
                method: self.method,
                logouts: self.credentials.logouts,
                outcome,
            })
        }
    }

    /// The fake account's key derivation, which runs until the test lets it go: for what
    /// must happen while a password is derived.
    #[derive(Debug, Default)]
    pub(crate) struct BlockingKdf {
        counts: Mutex<KdfCounts>,
        changed: Condvar,
    }

    #[derive(Debug, Default)]
    struct KdfCounts {
        started: u32,
        /// How many of the derivations, in the order they started, may finish.
        allowed: u32,
        running: u32,
        most_at_once: u32,
        /// The derived keys not yet dropped.
        keys_held: u32,
    }

    /// A key a [`BlockingKdf`] derived, counted until it is dropped.
    pub(crate) struct FakeDerivedKey(Arc<BlockingKdf>);

    impl Drop for FakeDerivedKey {
        fn drop(&mut self) {
            self.0.counts().keys_held -= 1;
        }
    }

    impl BlockingKdf {
        /// Ends a test that never lets a derivation go, instead of hanging the run.
        const HANG_GUARD: Duration = Duration::from_secs(30);

        fn counts(&self) -> MutexGuard<'_, KdfCounts> {
            self.counts.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Waits until `done` of the counts, or the hang guard ran out.
        fn wait_until(&self, expected: &str, done: impl Fn(&KdfCounts) -> bool) {
            let (counts, waited) = self
                .changed
                .wait_timeout_while(self.counts(), Self::HANG_GUARD, |counts| !done(counts))
                .unwrap_or_else(PoisonError::into_inner);
            let received = format!("{counts:?}");
            drop(counts);
            assert!(!waited.timed_out(), "(kdf): expected {expected} | received: {received}");
        }

        /// One derivation: returns once the test let it go.
        pub(crate) fn derive(self: &Arc<Self>) -> FakeDerivedKey {
            let turn = {
                let mut counts = self.counts();
                counts.started += 1;
                counts.running += 1;
                counts.most_at_once = counts.most_at_once.max(counts.running);
                counts.started
            };
            self.changed.notify_all();
            self.wait_until("the test to let it go", |counts| counts.allowed >= turn);
            let mut counts = self.counts();
            counts.running -= 1;
            counts.keys_held += 1;
            FakeDerivedKey(Arc::clone(self))
        }

        /// Waits until `count` derivations started.
        pub(crate) fn wait_for_start(&self, count: u32) {
            self.wait_until(&format!("{count} derivations started"), |counts| {
                counts.started >= count
            });
        }

        /// Lets the next derivation finish.
        fn let_one_finish(&self) {
            self.counts().allowed += 1;
            self.changed.notify_all();
        }

        /// Lets every derivation finish, also one nobody expects, which then shows in
        /// [`BlockingKdf::started`] instead of waiting out the hang guard.
        pub(crate) fn let_all_finish(&self) {
            self.counts().allowed = u32::MAX;
            self.changed.notify_all();
        }

        fn started(&self) -> u32 {
            self.counts().started
        }

        fn keys_held(&self) -> u32 {
            self.counts().keys_held
        }

        fn most_at_once(&self) -> u32 {
            self.counts().most_at_once
        }
    }

    /// What the fake's password derivation brings back.
    struct FakeDerived {
        /// The account's generation when the derivation started.
        generation: u32,
        right: bool,
        _key: Option<FakeDerivedKey>,
    }

    /// What the network half of the fake's login brings back.
    struct FakeFetchedLogin {
        method: LoginMethod,
        /// The account's logouts when the login started; another count refuses it.
        logouts: u32,
        outcome: Result<(), LoginError>,
    }

    /// A vault account in memory: a fixed set of items behind one password, on a server
    /// that knows one email.
    pub(crate) struct FakeVaultAccount {
        email: String,
        unlocked: bool,
        logged_in: bool,
        items: Vec<FakeItem>,
        /// Items of other kinds than SSH keys, with their secrets.
        other_items: Vec<FakeSecretItem>,
        /// The earlier passwords of items, by id, oldest first.
        password_histories: std::collections::HashMap<String, Vec<String>>,
        /// The files of items: item id, file name, content. The name is the id.
        attachments: Vec<(String, String, Vec<u8>)>,
        /// The code the server wants after the password, if any.
        second_step: Option<CodeRequest>,
        /// The server offers other key derivation settings than the device knows.
        kdf_changed: bool,
        requires_sso: bool,
        /// The account's PBKDF2 iterations, when below the recommended count: every
        /// unlock, login and sync then warns of it.
        weak_kdf: Option<u32>,
        /// How many login emails the server was asked for.
        emails_sent: Arc<AtomicU32>,
        /// The session with the server ended.
        login_required: bool,
        /// How the account logged in, as the token store would say.
        login_method: Option<LoginMethod>,
        /// The account the server's API key belongs to; `None` is this account.
        api_key_account: Option<String>,
        /// What the token store said at open when it failed to answer.
        token_store_problem: Option<String>,
        /// Counts what happened to the vault on the device: a sync started before the
        /// latest of them comes too late.
        generation: u32,
        /// The syncs among those: an enrolment outlives a sync, as on the real account.
        syncs_applied: u32,
        /// Counts logouts: a login started before the latest one is refused.
        logouts: u32,
        /// What a typed password is derived with; without one the derivation ends at once.
        kdf: Option<Arc<BlockingKdf>>,
        /// Quick unlock is turned on. The fake keeps no envelope: it asks the provider for
        /// a secret and unlocks on any answer, as the real account does on a good one.
        quick_unlock_enrolled: bool,
        /// The age limit the enrolled quick unlock ran past: the next start finds it
        /// expired and turns it off.
        quick_unlock_expired: Option<u64>,
        /// Writing the envelope of an enrolment fails after the provider made its key.
        envelope_writes_fail: bool,
        /// The `chaveiro.certificate` field of items, by id.
        certificates: BTreeMap<String, String>,
        /// The folders a write may name. The fake gives each the id of its name, so the
        /// list names an item's folder by the id it was written with.
        folders: Vec<String>,
        /// Folders with ids of their own, `(id, name)`, as an account keeps them; a write
        /// that names one of two of one name is refused as ambiguous, as the real account does.
        identified_folders: Vec<(String, String)>,
        /// The collections of the account's organizations.
        collections: Vec<CollectionListing>,
        /// What items hold beyond their content, by id: none when not set.
        extras: BTreeMap<String, ItemExtras>,
        server: Arc<FakeVaultServer>,
        /// No login: see [`FakeVaultAccount::on_the_device`].
        on_the_device: bool,
        /// See [`FakeVaultAccount::accepting_any_password`].
        accepts_any_password: bool,
        /// See [`FakeVaultAccount::rewrapped_under`].
        rewrapped_under: Option<String>,
        /// See [`FakeVaultAccount::with_rotated_user_key`].
        user_key_rotations: u8,
    }

    #[derive(Clone)]
    struct FakeItem {
        key: VaultSshKey,
        private_key: String,
        /// In the trash: not served, listed by `trashed_items` only.
        trashed: bool,
        /// The name, notes, custom fields and favorite an SSH key item written through the
        /// fake holds; `None` for one added by a test, which has its name and nothing else.
        parts: Option<NoteItem>,
    }

    impl FakeItem {
        /// The key item as a list shows it, its refusals set as the real account sets them.
        fn listed(&self) -> VaultItem {
            let in_trash = "(vault write): expected an item outside the trash | received: an \
                            item in the trash; restore it first";
            VaultItem {
                uri_matches: Vec::new(),
                id: self.key.id.clone(),
                name: self.key.name.clone(),
                item_type: ItemType::SshKey,
                subtitle: None,
                username: None,
                uris: Vec::new(),
                public_key: self.key.public_key.clone(),
                fingerprint: self
                    .key
                    .public_key
                    .as_deref()
                    .and_then(|line| PublicKeyInfo::from_openssh_line(line).ok())
                    .map(|public| public.fingerprint),
                custom_fields: Vec::new(),
                favorite: false,
                folder: None,
                stored_secrets: vec![SecretField::SshPrivateKey],
                organization_id: None,
                organization: None,
                // An account rewrites no SSH key item: it refuses the edit, in or out of the
                // trash.
                edit_refusal: Some(
                    if self.trashed {
                        in_trash
                    } else {
                        "(vault write): expected a login, secure note, card or identity item \
                         (type 1, 2, 3 or 4) | received: a type 5 item"
                    }
                    .to_owned(),
                ),
                trash_refusal: self.trashed.then(|| in_trash.to_owned()),
                restore_refusal: (!self.trashed).then(|| {
                    "(vault write): expected an item in the trash | received: an item outside it"
                        .to_owned()
                }),
                card: None,
                identity: None,
                reprompt: false,
                password_hidden: false,
                unreadable: None,
                attachments: Vec::new(),
            }
        }
    }

    /// A secret a [`FakeVaultAccount`] holds and fails to decrypt.
    pub(crate) const UNREADABLE_SECRET: &str = "(unreadable)";

    /// An item of [`FakeVaultAccount`] that is not an SSH key, and the secrets it holds.
    struct FakeSecretItem {
        item: VaultItem,
        secrets: Vec<(SecretField, String)>,
        /// The content of a secure note, card or identity, as an edit starts from it. A
        /// login's is made from `item` and `secrets`.
        content: Option<EditableItem>,
        /// In the trash: listed by `trashed_items` only.
        trashed: bool,
    }

    impl FakeSecretItem {
        /// The item as a list shows it, its refusals set as the real account sets them.
        fn listed(&self) -> VaultItem {
            let in_trash = "(vault write): expected an item outside the trash | received: an \
                            item in the trash; restore it first";
            // A refusal the test gave the item stands; the trash adds its own.
            let item = self.item.clone();
            VaultItem {
                stored_secrets: self.secrets.iter().map(|(field, _)| *field).collect(),
                edit_refusal: item
                    .edit_refusal
                    .or_else(|| self.trashed.then(|| in_trash.to_owned())),
                trash_refusal: item
                    .trash_refusal
                    .or_else(|| self.trashed.then(|| in_trash.to_owned())),
                restore_refusal: item.restore_refusal.or_else(|| {
                    (!self.trashed).then(|| {
                        "(vault write): expected an item in the trash | received: an item outside \
                         it"
                        .to_owned()
                    })
                }),
                ..item
            }
        }
    }

    /// A login item as [`FakeVaultAccount::with_item_of`] takes it: user name `ana`, one
    /// URI, no custom field.
    pub(crate) fn login_item(id: &str, name: &str) -> VaultItem {
        VaultItem {
            uri_matches: Vec::new(),
            id: id.into(),
            name: name.into(),
            item_type: ItemType::Login,
            subtitle: Some("ana".into()),
            username: Some("ana".into()),
            uris: vec![format!("https://{}.example.com", name.to_lowercase())],
            public_key: None,
            fingerprint: None,
            custom_fields: Vec::new(),
            favorite: false,
            folder: None,
            // The fake fills it in from the secrets the item is given.
            stored_secrets: Vec::new(),
            organization_id: None,
            organization: None,
            edit_refusal: None,
            trash_refusal: None,
            restore_refusal: None,
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            unreadable: None,
            attachments: Vec::new(),
        }
    }

    /// What a sync finds on [`FakeVaultAccount`]'s server. A test keeps it to change the
    /// server after the account went into a service.
    #[derive(Default)]
    pub(crate) struct FakeVaultServer {
        /// The items a sync brings. `None` brings the ones the device has.
        items: Mutex<Option<Vec<FakeItem>>>,
        /// What the next syncs fail with.
        failure: Mutex<Option<SyncError>>,
        /// What the sync that follows each write fails with; the other syncs go through.
        failure_after_writes: Mutex<Option<SyncError>>,
        started: AtomicU32,
        fetches: AtomicU32,
        /// How many logins, login emails and API key grants reached the network.
        logins_started: AtomicU32,
        /// Held by a test to keep a sync or a login on the network.
        network: Mutex<()>,
        /// Held by a test to keep a login on the network, while syncs and writes go on.
        logins: Mutex<()>,
        /// The next sync finds new key derivation settings and takes them.
        kdf_change_at_sync: AtomicBool,
        /// The next sync brings account keys the user key does not open.
        account_keys_change_at_sync: AtomicBool,
        /// What the next writes fail with; `None` takes them.
        write_failure: Mutex<Option<WriteError>>,
        /// What the server changes in each new item before it stores it, as a broken server
        /// or a bug in the write would: what a move's read-back has to catch.
        alters_new_items: Mutex<Option<fn(&mut EditableItem)>>,
        /// How many times an item was read for an edit.
        edit_reads: AtomicU32,
        /// From the read of this number on, an item read for an edit reads as this content:
        /// the item changed elsewhere meanwhile.
        content_from_read: Mutex<Option<(u32, EditableItem)>>,
        /// From this fetch on (counting from 1), every item's revision is `r2`; before it,
        /// `r1`. `None` dates no item: the item changed on the server without a change the
        /// device reads.
        revision_changes_at_fetch: Mutex<Option<u32>>,
        /// From this fetch on, every item has these extras: what stays with an item
        /// changed on the server.
        extras_from_fetch: Mutex<Option<(u32, ItemExtras)>>,
        /// Reading the extras of any item fails.
        extras_unreadable: AtomicBool,
        /// From this fetch on, the device no longer lists the item of this id: another
        /// device trashed it.
        gone_from_fetch: Mutex<Option<(u32, String)>>,
        /// What a sync brought of items another device changed, in place of what the
        /// account was made with. The secrets stay.
        changed_items: Mutex<Vec<VaultItem>>,
        /// From this fetch on, a trash deletes for good: a KeePass database whose recycle
        /// bin was turned off.
        deletes_for_good_from_fetch: Mutex<Option<u32>>,
        /// The writes the server took, as `create <name>`, `update <id>`, `trash <id>`.
        writes: Mutex<Vec<String>>,
        /// The contents of the items the server took, by id, secrets included, so a test
        /// can see what was sent.
        written_items: Mutex<BTreeMap<String, EditableItem>>,
        /// The passwords the writes asked to remember in the history of an item, by id, in
        /// the order they were sent.
        earlier_passwords: Mutex<BTreeMap<String, Vec<String>>>,
        /// The SSH key items the server took, by id, private keys included.
        written_ssh_keys: Mutex<BTreeMap<String, SshKeyItem>>,
        /// The organization and collections each new item of an organization went in, in
        /// the order they were sent.
        placed: Mutex<Vec<(String, Vec<String>)>>,
        /// How many times the account listed every item of the vault, or of its trash.
        full_listings: AtomicU32,
        /// How many times the account built its list of SSH keys.
        key_lists: AtomicU32,
    }

    impl FakeVaultServer {
        /// From now on, the device lists the item of `changed`'s id as `changed`.
        pub(crate) fn sync_brings(&self, changed: VaultItem) {
            self.changed_items.lock().unwrap().push(changed);
        }

        pub(crate) fn full_listings(&self) -> u32 {
            self.full_listings.load(Ordering::Relaxed)
        }

        pub(crate) fn key_lists(&self) -> u32 {
            self.key_lists.load(Ordering::Relaxed)
        }

        /// Makes the server hold one SSH key item, the RSA fixture key, instead of what
        /// the device has.
        pub(crate) fn hold_only_the_rsa_key(&self, id: &str, name: &str, policy: KeyPolicy) {
            let item = FakeItem {
                key: VaultSshKey {
                    id: id.into(),
                    name: name.into(),
                    public_key: Some(fixture("id_rsa.pub")),
                    policy: Some(policy),
                },
                private_key: fixture("id_rsa"),
                trashed: false,
                parts: None,
            };
            *self.items.lock().unwrap() = Some(vec![item]);
        }

        /// Makes every sync from now on fail with `failure`; `None` lets them through.
        pub(crate) fn fail_syncs_with(&self, failure: Option<SyncError>) {
            *self.failure.lock().unwrap() = failure;
        }

        /// Makes the sync that follows each write fail with `failure`, and no other.
        pub(crate) fn fail_syncs_after_writes_with(&self, failure: SyncError) {
            *self.failure_after_writes.lock().unwrap() = Some(failure);
        }

        /// How many syncs the account started, whether or not they reached the server yet.
        pub(crate) fn syncs_started(&self) -> u32 {
            self.started.load(Ordering::Relaxed)
        }

        /// How many syncs the server answered.
        pub(crate) fn fetches(&self) -> u32 {
            self.fetches.load(Ordering::Relaxed)
        }

        /// Makes the next sync take new key derivation settings, as a change made in the
        /// web vault would.
        pub(crate) fn change_kdf_at_next_sync(&self) {
            self.kdf_change_at_sync.store(true, Ordering::Relaxed);
        }

        /// Makes the next sync bring account keys the user key does not open, which locks
        /// the account without asking for a login.
        pub(crate) fn change_account_keys_at_next_sync(&self) {
            self.account_keys_change_at_sync.store(true, Ordering::Relaxed);
        }

        /// Keeps every sync and login on the network until the guard is dropped.
        pub(crate) fn hold_the_network(&self) -> MutexGuard<'_, ()> {
            self.network.lock().unwrap()
        }

        /// How many logins, login emails and API key grants reached the network.
        pub(crate) fn logins_started(&self) -> u32 {
            self.logins_started.load(Ordering::Relaxed)
        }

        /// Makes the next writes fail as the server answers an update of an item that
        /// changed since the device last synced.
        pub(crate) fn answer_writes_with_a_conflict(&self) {
            *self.write_failure.lock().unwrap() = Some(WriteError::Conflict(
                "(item login-1): expected the revision this device last synced | received: a \
                 newer one on the server; nothing overwritten, sync and edit again"
                    .into(),
            ));
        }

        /// Makes the next writes fail as for an item deleted on the server.
        pub(crate) fn answer_writes_as_item_missing(&self) {
            *self.write_failure.lock().unwrap() = Some(WriteError::ItemMissing(
                "(vault write): expected item login-1 on the server | received: none; it was \
                 deleted elsewhere, sync and try again"
                    .into(),
            ));
        }

        /// Makes the next writes fail as the client refuses an account whose items are
        /// sealed blobs.
        pub(crate) fn refuse_writes(&self) {
            *self.write_failure.lock().unwrap() = Some(WriteError::Refused(
                "(vault write): expected an account whose items are written field by field \
                 (security version below 2) | received: security version 2"
                    .into(),
            ));
        }

        /// Makes every read for an edit from the `read`-th on (counting from 1) give
        /// `content`, as if the item changed elsewhere after the reads before it.
        pub(crate) fn change_content_from_read(&self, read: u32, content: EditableItem) {
            *self.content_from_read.lock().unwrap() = Some((read, content));
        }

        /// Dates every item `r1` until fetch number `fetch`, and `r2` from it on, as if an
        /// item changed on the server in a way the device does not read.
        pub(crate) fn change_revision_at_fetch(&self, fetch: u32) {
            *self.revision_changes_at_fetch.lock().unwrap() = Some(fetch);
        }

        /// Gives every item `extras` from fetch number `fetch` on.
        pub(crate) fn change_extras_at_fetch(&self, fetch: u32, extras: ItemExtras) {
            *self.extras_from_fetch.lock().unwrap() = Some((fetch, extras));
        }

        /// From now on, fails every read of an item's extras.
        pub(crate) fn make_extras_unreadable(&self) {
            self.extras_unreadable.store(true, Ordering::SeqCst);
        }

        /// Takes item `id` off the list, the trash's too, from fetch number `fetch` on, as
        /// a trash or a restore on another device would.
        pub(crate) fn remove_at_fetch(&self, fetch: u32, id: &str) {
            *self.gone_from_fetch.lock().unwrap() = Some((fetch, id.to_owned()));
        }

        /// Makes a trash delete for good from fetch number `fetch` on, as a KeePass database
        /// whose recycle bin was turned off elsewhere would.
        pub(crate) fn delete_for_good_from_fetch(&self, fetch: u32) {
            *self.deletes_for_good_from_fetch.lock().unwrap() = Some(fetch);
        }

        /// Makes the server store each new item under another name than it was sent with.
        pub(crate) fn rename_new_items(&self) {
            self.alter_new_items(|item| match item {
                EditableItem::Login(item) => item.name.push_str(" (renamed)"),
                EditableItem::Note(item) | EditableItem::SshKey(item) => {
                    item.name.push_str(" (renamed)");
                }
                EditableItem::Card(item) => item.name.push_str(" (renamed)"),
                EditableItem::Identity(item) => item.name.push_str(" (renamed)"),
            });
        }

        /// Makes the server store each new item as `alter` leaves it.
        pub(crate) fn alter_new_items(&self, alter: fn(&mut EditableItem)) {
            *self.alters_new_items.lock().unwrap() = Some(alter);
        }

        /// Makes the next writes fail as for a server that does not answer; `None` takes
        /// them again.
        pub(crate) fn fail_writes_with(&self, failure: Option<WriteError>) {
            *self.write_failure.lock().unwrap() = failure;
        }

        /// Where each new item of an organization went.
        pub(crate) fn placed(&self) -> Vec<(String, Vec<String>)> {
            self.placed.lock().unwrap().clone()
        }

        /// The writes the server took, as `create <name>`, `update <id>`, `trash <id>`.
        pub(crate) fn writes(&self) -> Vec<String> {
            self.writes.lock().unwrap().clone()
        }

        /// The content of login `id` as the latest write sent it.
        pub(crate) fn written_login(&self, id: &str) -> Option<LoginItem> {
            match self.written_item(id) {
                Some(EditableItem::Login(login)) => Some(login),
                _ => None,
            }
        }

        /// The passwords the writes asked to remember in the history of item `id`.
        pub(crate) fn earlier_passwords_of(&self, id: &str) -> Vec<String> {
            self.earlier_passwords.lock().unwrap().get(id).cloned().unwrap_or_default()
        }

        /// The content of item `id` as the latest write sent it.
        pub(crate) fn written_item(&self, id: &str) -> Option<EditableItem> {
            self.written_items.lock().unwrap().get(id).cloned()
        }

        /// The SSH key item `id` as the latest write sent it.
        pub(crate) fn written_ssh_key(&self, id: &str) -> Option<SshKeyItem> {
            self.written_ssh_keys.lock().unwrap().get(id).cloned()
        }

        /// What a login's network calls take: counted, then held while a test holds the
        /// network.
        fn answer_login(&self) {
            self.logins_started.fetch_add(1, Ordering::Relaxed);
            drop(self.network.lock().unwrap());
            drop(self.logins.lock().unwrap());
        }
    }

    /// What the fake's quick unlock asks the provider to sign.
    pub(crate) const FAKE_CHALLENGE: [u8; CHALLENGE_LEN] = [7; 32];

    /// What names the fake account's system credential.
    pub(crate) const FAKE_CREDENTIAL_ID: &str = "0123456789abcdef";

    /// What the prompt half of the fake's quick unlock brings back.
    struct FakePrompted {
        generation: u32,
        derived: Result<(), ProviderError>,
    }

    /// What the enrolment half of the fake's quick unlock brings back.
    struct FakeEnrolment {
        generation: u32,
    }

    /// What the network half of the fake's sync brings back.
    struct FakeFetched {
        generation: u32,
        outcome: Result<Option<Vec<FakeItem>>, SyncError>,
        kdf_changed: bool,
    }

    /// A write the fake's server is asked for.
    enum FakeWriteRequest {
        Save { id: Option<String>, item: EditableItem },
        SaveSshKey { item: SshKeyItem },
        Import { items: Vec<transfer::ImportedItem> },
        Trash { id: String },
        Restore { id: String },
        Delete { ids: Vec<String> },
    }

    /// What the network half of the fake's write brings back.
    struct FakeSentWrite {
        request: FakeWriteRequest,
        written: Result<String, WriteError>,
        /// The sync after a write the server took.
        fetched: Option<FakeFetched>,
    }

    /// A login as the fake keeps it: what a list shows, and its secrets.
    fn fake_login(id: &str, login: &LoginItem) -> FakeSecretItem {
        let mut secrets = Vec::new();
        let mut keep = |field, value: Option<&str>| {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                secrets.push((field, value.to_owned()));
            }
        };
        keep(SecretField::Password, login.password.as_deref().map(String::as_str));
        keep(SecretField::Totp, login.totp.as_deref().map(String::as_str));
        keep(SecretField::Notes, login.notes.as_deref().map(String::as_str));
        let mut custom_fields = Vec::new();
        for (index, field) in login.fields.iter().enumerate() {
            let (kind, value) = match &field.value {
                CustomValue::Text(text) => (FieldKind::Text, text.clone().unwrap_or_default()),
                CustomValue::Hidden(text) => (
                    FieldKind::Hidden,
                    text.as_ref().map(|text| String::from(text.as_str())).unwrap_or_default(),
                ),
                CustomValue::Boolean(flag) => {
                    (FieldKind::Boolean, flag.map(|flag| flag.to_string()).unwrap_or_default())
                }
                CustomValue::Linked(_) => (FieldKind::Linked, String::new()),
            };
            custom_fields.push(FieldSummary { name: field.name.clone().unwrap_or_default(), kind });
            secrets.push((SecretField::CustomField(index), value));
        }
        FakeSecretItem {
            item: VaultItem {
                uri_matches: Vec::new(),
                id: id.to_owned(),
                name: login.name.clone(),
                item_type: ItemType::Login,
                subtitle: login.username.clone(),
                username: login.username.clone(),
                uris: login.uris.iter().filter_map(|uri| uri.uri.clone()).collect(),
                public_key: None,
                fingerprint: None,
                custom_fields,
                favorite: login.favorite,
                folder: login.folder_id.clone(),
                stored_secrets: Vec::new(),
                organization_id: None,
                organization: None,
                edit_refusal: None,
                trash_refusal: None,
                restore_refusal: None,
                card: None,
                identity: None,
                reprompt: false,
                password_hidden: false,
                unreadable: None,
                attachments: Vec::new(),
            },
            secrets,
            content: None,
            trashed: false,
        }
    }

    /// An item the fake keeps: a login as [`fake_login`] keeps it, any other type with its
    /// content as written and its name, notes and favorite for the list.
    fn fake_item(id: &str, item: &EditableItem) -> FakeSecretItem {
        let (name, notes, favorite, subtitle, fields) = match item {
            EditableItem::Login(login) => return fake_login(id, login),
            EditableItem::Note(note) | EditableItem::SshKey(note) => {
                (&note.name, &note.notes, note.favorite, None, &note.fields)
            }
            EditableItem::Card(card) => {
                (&card.name, &card.notes, card.favorite, card.brand.clone(), &card.fields)
            }
            EditableItem::Identity(identity) => (
                &identity.name,
                &identity.notes,
                identity.favorite,
                identity.email.clone(),
                &identity.fields,
            ),
        };
        // Listed as the vault lists them, by name and kind; an edit reads the values from
        // the content.
        let custom_fields = fields
            .iter()
            .map(|field| FieldSummary {
                name: field.name.clone().unwrap_or_default(),
                kind: match field.value {
                    CustomValue::Text(_) => FieldKind::Text,
                    CustomValue::Hidden(_) => FieldKind::Hidden,
                    CustomValue::Boolean(_) => FieldKind::Boolean,
                    CustomValue::Linked(_) => FieldKind::Linked,
                },
            })
            .collect();
        let secrets = notes
            .as_ref()
            .map(|notes| (SecretField::Notes, String::from(notes.as_str())))
            .into_iter()
            .collect();
        FakeSecretItem {
            item: VaultItem {
                name: name.clone(),
                item_type: item.item_type(),
                subtitle,
                username: None,
                uris: Vec::new(),
                custom_fields,
                favorite,
                folder: item.folder_id().map(str::to_owned),
                ..login_item(id, name)
            },
            secrets,
            content: Some(item.clone()),
            trashed: false,
        }
    }

    /// The content of a login the fake keeps, as an edit starts from it.
    fn login_content(kept: &FakeSecretItem) -> LoginItem {
        let secret = |field| {
            kept.secrets
                .iter()
                .find(|(stored, _)| *stored == field)
                .map(|(_, value)| Zeroizing::new(value.clone()))
        };
        let fields = kept
            .item
            .custom_fields
            .iter()
            .enumerate()
            .map(|(index, field)| {
                let value = secret(SecretField::CustomField(index));
                let value = match field.kind {
                    FieldKind::Hidden => CustomValue::Hidden(value),
                    FieldKind::Boolean => {
                        CustomValue::Boolean(value.map(|value| value.as_str() == "true"))
                    }
                    FieldKind::Linked => CustomValue::Linked(None),
                    _ => CustomValue::Text(value.map(|value| String::from(value.as_str()))),
                };
                CustomField { name: Some(field.name.clone()), value }
            })
            .collect();
        LoginItem {
            name: kept.item.name.clone(),
            notes: secret(SecretField::Notes),
            username: kept.item.username.clone(),
            password: secret(SecretField::Password),
            totp: secret(SecretField::Totp),
            uris: kept.item.uris.iter().map(LoginUri::new).collect(),
            fields,
            favorite: kept.item.favorite,
            // The fake gives each folder the id of its name.
            folder_id: kept.item.folder.clone(),
        }
    }

    pub(crate) fn fixture(name: &str) -> String {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures").join(name);
        fs::read_to_string(path).unwrap()
    }

    impl FakeVaultAccount {
        /// A locked account with no items.
        pub(crate) fn locked() -> Self {
            Self {
                email: "ana@example.com".into(),
                unlocked: false,
                logged_in: true,
                items: Vec::new(),
                other_items: Vec::new(),
                second_step: None,
                password_histories: std::collections::HashMap::new(),
                attachments: Vec::new(),
                kdf_changed: false,
                requires_sso: false,
                weak_kdf: None,
                emails_sent: Arc::new(AtomicU32::new(0)),
                login_required: false,
                login_method: Some(LoginMethod::Password),
                api_key_account: None,
                token_store_problem: None,
                generation: 0,
                syncs_applied: 0,
                logouts: 0,
                kdf: None,
                quick_unlock_enrolled: false,
                quick_unlock_expired: None,
                envelope_writes_fail: false,
                certificates: BTreeMap::new(),
                folders: Vec::new(),
                identified_folders: Vec::new(),
                collections: Vec::new(),
                extras: BTreeMap::new(),
                server: Arc::new(FakeVaultServer::default()),
                on_the_device: false,
                accepts_any_password: false,
                rewrapped_under: None,
                user_key_rotations: 0,
            }
        }

        /// The same account, whose password derivations run through `kdf`.
        pub(crate) fn with_blocking_kdf(mut self, kdf: &Arc<BlockingKdf>) -> Self {
            self.kdf = Some(Arc::clone(kdf));
            self
        }

        /// The derivation of a typed password, against the account as it is now.
        fn password_derivation(&self) -> PasswordDerive {
            let (generation, accepts_any) = (self.generation, self.accepts_any_password);
            let kdf = self.kdf.clone();
            Box::new(move |password| {
                let right = password == MASTER_PASSWORD || accepts_any;
                let key = kdf.as_ref().map(BlockingKdf::derive);
                DerivedPassword::new(FakeDerived { generation, right, _key: key })
            })
        }

        /// What a finish makes of a derivation, refused when the account changed since.
        fn judge_derived(&self, derived: DerivedPassword) -> Result<(), PasswordFinishError> {
            let derived: FakeDerived = derived.into_inner().ok_or_else(foreign_derivation)?;
            if derived.generation != self.generation {
                let changed = "the account changed since".to_owned();
                return Err(PasswordFinishError::Superseded(changed));
            }
            if derived.right { Ok(()) } else { Err(VaultError::WrongPassword.into()) }
        }

        /// The same account on the server under another email, as one that the file does not
        /// name.
        pub(crate) fn with_email(mut self, email: &str) -> Self {
            self.email = email.to_owned();
            self
        }

        /// The cached account after the master password changed elsewhere and a sync
        /// brought it: the same user key, now wrapped under `password`.
        pub(crate) fn rewrapped_under(mut self, password: &str) -> Self {
            self.rewrapped_under = Some(password.to_owned());
            self
        }

        /// The cached account after the user key was rotated and a sync brought it: a
        /// new user key, so every key derived from it differs.
        pub(crate) fn with_rotated_user_key(mut self) -> Self {
            self.user_key_rotations += 1;
            self
        }

        /// The same account as one whose source accepts any password, as a server or a
        /// database an attacker made does: a password it was not made with still unlocks it,
        /// and works out a key of its own from that password.
        pub(crate) fn accepting_any_password(mut self) -> Self {
            self.accepts_any_password = true;
            self
        }

        /// The same account as a database on the device, as a KeePass one is: it has no
        /// login, so no server to keep a session from.
        pub(crate) fn on_the_device(mut self) -> Self {
            self.on_the_device = true;
            self
        }

        /// The same account with item `id` holding `extras` beyond its content.
        pub(crate) fn with_extras(mut self, id: &str, extras: ItemExtras) -> Self {
            self.extras.insert(id.to_owned(), extras);
            self
        }

        /// The same account with folders `names`, which a write may name.
        /// Gives the account these collections.
        pub(crate) fn with_collections(mut self, collections: &[CollectionListing]) -> Self {
            self.collections.extend_from_slice(collections);
            self
        }

        pub(crate) fn with_folders(mut self, names: &[&str]) -> Self {
            self.folders.extend(names.iter().map(|name| (*name).to_owned()));
            self
        }

        /// The same account with folders `(id, name)`, which may share a name.
        pub(crate) fn with_folder_ids(mut self, folders: &[(&str, &str)]) -> Self {
            self.identified_folders
                .extend(folders.iter().map(|(id, name)| ((*id).to_owned(), (*name).to_owned())));
            self
        }

        /// The same account with `chaveiro.certificate` field `line` on item `id`, which
        /// is only readable while the vault is unlocked.
        pub(crate) fn with_certificate(mut self, id: &str, line: &str) -> Self {
            self.certificates.insert(id.into(), line.into());
            self
        }

        /// The server, to change what a sync finds after the account went into a service.
        pub(crate) fn server(&self) -> Arc<FakeVaultServer> {
            Arc::clone(&self.server)
        }

        /// An account that was never logged in.
        pub(crate) fn logged_out() -> Self {
            Self { logged_in: false, login_method: None, ..Self::locked() }
        }

        /// The same account, whose session the server ended.
        pub(crate) fn with_login_required(mut self) -> Self {
            self.login_required = true;
            self
        }

        /// The same account, opened while its token store failed to answer: the method
        /// is unknown and `problem` is what the store said.
        pub(crate) fn with_token_store_problem(mut self, problem: &str) -> Self {
            self.login_method = None;
            self.token_store_problem = Some(problem.to_owned());
            self
        }

        /// Makes the server's API key log in as `email`, another account than this one.
        pub(crate) fn with_api_key_of(mut self, email: &str) -> Self {
            self.api_key_account = Some(email.to_owned());
            self
        }

        /// The same account, unlocked from the start.
        pub(crate) fn already_unlocked(mut self) -> Self {
            self.unlocked = true;
            self
        }

        /// The same account, with quick unlock turned on.
        pub(crate) fn with_quick_unlock(mut self) -> Self {
            self.quick_unlock_enrolled = true;
            self
        }

        /// The same account, whose disk refuses the envelope of a new enrolment once the
        /// provider has made its key.
        pub(crate) fn with_envelope_writes_failing(mut self) -> Self {
            self.envelope_writes_fail = true;
            self
        }

        /// Quick unlock on, with the master password typed longer ago than
        /// `max_age_seconds`.
        pub(crate) fn with_expired_quick_unlock(mut self, max_age_seconds: u64) -> Self {
            self.quick_unlock_enrolled = true;
            self.quick_unlock_expired = Some(max_age_seconds);
            self
        }

        /// Makes the server ask for `request` after the password.
        pub(crate) fn asking_for(mut self, request: CodeRequest) -> Self {
            self.second_step = Some(request);
            self
        }

        /// Makes the server refuse the password because the account uses single sign-on.
        pub(crate) fn requiring_sso(mut self) -> Self {
            self.requires_sso = true;
            self
        }

        /// Makes the server offer key derivation settings the device refuses by default.
        pub(crate) fn with_changed_kdf(mut self) -> Self {
            self.kdf_changed = true;
            self
        }

        /// Makes the account derive its key with PBKDF2 and `iterations`, fewer than
        /// recommended.
        pub(crate) fn with_weak_kdf(mut self, iterations: u32) -> Self {
            self.weak_kdf = Some(iterations);
            self
        }

        /// What an unlock, login or sync warns of, `kdf_changed` when it took new settings.
        fn warnings(&self, kdf_changed: bool) -> Vec<VaultWarning> {
            let weak =
                self.weak_kdf.map(|iterations| VaultWarning::KdfBelowRecommended { iterations });
            weak.into_iter().chain(kdf_changed.then_some(VaultWarning::KdfChanged)).collect()
        }

        /// A counter of the login emails the server was asked for, to read after the
        /// account went into a service.
        pub(crate) fn emails_sent(&self) -> Arc<AtomicU32> {
            Arc::clone(&self.emails_sent)
        }

        /// What the server knows of the account, for a login step to take along.
        fn credentials(&self) -> FakeCredentials {
            FakeCredentials {
                email: self.email.clone(),
                second_step: self.second_step.clone(),
                kdf_changed: self.kdf_changed,
                requires_sso: self.requires_sso,
                logouts: self.logouts,
            }
        }

        /// Adds an SSH key item holding the unencrypted fixture key, with `policy`.
        pub(crate) fn with_key(mut self, id: &str, name: &str, policy: KeyPolicy) -> Self {
            self.items.push(FakeItem {
                key: VaultSshKey {
                    id: id.into(),
                    name: name.into(),
                    public_key: Some(fixture("id_ed25519_plain.pub")),
                    policy: Some(policy),
                },
                private_key: fixture("id_ed25519_plain"),
                trashed: false,
                parts: None,
            });
            self
        }

        /// Adds an item as it is, with `private_key` as its stored text.
        pub(crate) fn with_item(mut self, key: VaultSshKey, private_key: &str) -> Self {
            self.items.push(FakeItem {
                key,
                private_key: private_key.into(),
                trashed: false,
                parts: None,
            });
            self
        }

        /// Adds an item that is not an SSH key, holding `secrets`.
        pub(crate) fn with_item_of(
            mut self,
            item: VaultItem,
            secrets: &[(SecretField, &str)],
        ) -> Self {
            let secrets =
                secrets.iter().map(|(field, value)| (*field, (*value).to_owned())).collect();
            self.other_items.push(FakeSecretItem { item, secrets, content: None, trashed: false });
            self
        }

        /// Attaches the file `name` holding `content` to item `id`.
        pub(crate) fn with_attachment(mut self, id: &str, name: &str, content: &[u8]) -> Self {
            self.attachments.push((id.to_owned(), name.to_owned(), content.to_vec()));
            self
        }

        /// What a listing says of the files of item `id`.
        fn files_of(&self, id: &str) -> Vec<chaveiro_proto::VaultAttachment> {
            self.attachments
                .iter()
                .filter(|(item, ..)| item == id)
                .map(|(_, name, content)| chaveiro_proto::VaultAttachment {
                    id: name.clone(),
                    name: name.clone(),
                    size: u64::try_from(content.len()).ok(),
                })
                .collect()
        }

        /// Gives item `id` these earlier passwords, oldest first.
        pub(crate) fn with_password_history(mut self, id: &str, entries: &[&str]) -> Self {
            let entries = entries.iter().map(|entry| (*entry).to_owned()).collect();
            self.password_histories.insert(id.to_owned(), entries);
            self
        }

        /// Adds item `id` holding `content`, a secure note, card or identity.
        pub(crate) fn with_content(mut self, id: &str, content: &EditableItem) -> Self {
            self.other_items.push(fake_item(id, content));
            self
        }

        /// Gives item `id`, added before and not an SSH key, to an organization.
        pub(crate) fn with_organization(mut self, id: &str) -> Self {
            for kept in self.other_items.iter_mut().filter(|kept| kept.item.id == id) {
                kept.item.organization_id = Some("acme".to_owned());
                kept.item.organization = Some("Acme".to_owned());
            }
            self
        }

        /// Moves item `id`, added before, to the trash: an SSH key item too.
        pub(crate) fn with_trashed(mut self, id: &str) -> Self {
            for kept in self.other_items.iter_mut().filter(|kept| kept.item.id == id) {
                kept.trashed = true;
            }
            for kept in self.items.iter_mut().filter(|kept| kept.key.id == id) {
                kept.trashed = true;
            }
            self
        }

        fn locked_error() -> VaultError {
            VaultError::Unavailable(
                "(vault items): expected an unlocked vault | received: locked".into(),
            )
        }

        /// The items of the unlocked vault, or of its trash.
        fn listed_items(&self, trashed: bool) -> Result<Vec<VaultItem>, VaultError> {
            if !self.unlocked {
                return Err(Self::locked_error());
            }
            let ssh_keys =
                self.items.iter().filter(|item| item.trashed == trashed).map(FakeItem::listed);
            // As the real vault does, an item says which of its secrets hold a value.
            let others = self
                .other_items
                .iter()
                .filter(|other| other.trashed == trashed)
                .map(FakeSecretItem::listed);
            let gone = self.server.gone_from_fetch.lock().unwrap().clone();
            let gone = gone.filter(|(fetch, _)| self.server.fetches() >= *fetch).map(|(_, id)| id);
            Ok(ssh_keys
                .chain(others)
                .filter(|item| gone.as_deref() != Some(item.id.as_str()))
                .map(|mut item| {
                    let changed = self.server.changed_items.lock().unwrap();
                    if let Some(changed) = changed.iter().rfind(|other| other.id == item.id) {
                        let stored_secrets = std::mem::take(&mut item.stored_secrets);
                        item = VaultItem { stored_secrets, ..changed.clone() };
                    }
                    item.attachments = self.files_of(&item.id);
                    item
                })
                .collect())
        }
    }

    impl VaultAccount for FakeVaultAccount {
        /// A key that depends on the label only, while the fake is unlocked: a real account
        /// derives it from its user key.
        fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
            if !self.unlocked {
                return None;
            }
            let mut key = Zeroizing::new([0x5a_u8; 32]);
            for (slot, byte) in key.iter_mut().zip(label) {
                *slot ^= byte;
            }
            Some(key)
        }

        /// The key of `derived_key` for the master password, and another one for any other
        /// password an account that accepts any password takes: it opens a user key of its
        /// own then, which a real account does not share with the genuine one.
        fn start_derived_key(&self, label: &[u8]) -> Result<KeyDerive, VaultError> {
            if !self.logged_in {
                return Err(VaultError::Unavailable(
                    "(derive a key): expected the account locked or unlocked | received: logged \
                     out"
                    .into(),
                ));
            }
            let (kdf, accepts_any) = (self.kdf.clone(), self.accepts_any_password);
            // Wiped as the real account's secrets are: the tests count what is freed.
            let wrapping_password = Zeroizing::new(
                self.rewrapped_under.clone().unwrap_or_else(|| MASTER_PASSWORD.to_owned()),
            );
            let (label, rotations) = (label.to_vec(), self.user_key_rotations);
            Ok(Box::new(move |password| {
                drop(kdf.as_ref().map(BlockingKdf::derive));
                if password != wrapping_password.as_str() && !accepts_any {
                    return Err(VaultError::WrongPassword);
                }
                let mut key = Zeroizing::new([0x5a_u8; 32]);
                for (slot, byte) in key.iter_mut().zip(label) {
                    *slot ^= byte;
                }
                // A rotated user key makes every derived key another one.
                for slot in key.iter_mut() {
                    *slot = slot.wrapping_add(rotations);
                }
                if password != wrapping_password.as_str() {
                    for (slot, byte) in key.iter_mut().zip(password.bytes()) {
                        *slot = slot.wrapping_add(byte | 1);
                    }
                }
                Ok(key)
            }))
        }

        fn state(&self) -> VaultState {
            match (self.logged_in, self.unlocked) {
                (false, _) => VaultState::LoggedOut { reason: None },
                (true, false) => VaultState::Locked {
                    email: self.email.clone(),
                    login_required: self.login_required,
                },
                (true, true) => VaultState::Unlocked {
                    email: self.email.clone(),
                    login_required: self.login_required,
                },
            }
        }

        fn ssh_keys(&self) -> Vec<VaultSshKey> {
            self.server.key_lists.fetch_add(1, Ordering::Relaxed);
            if !self.logged_in {
                return Vec::new();
            }
            self.items
                .iter()
                .filter(|item| !item.trashed)
                .map(|item| VaultSshKey {
                    // As the real account does: no policy from a locked vault.
                    policy: item.key.policy.clone().filter(|_| self.unlocked),
                    ..item.key.clone()
                })
                .collect()
        }

        fn ssh_key_policy(&self, item_id: &str) -> Option<KeyPolicy> {
            if !self.logged_in || !self.unlocked {
                return None;
            }
            let item = self.items.iter().find(|item| !item.trashed && item.key.id == item_id)?;
            item.key.policy.clone()
        }

        fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
            if self.logged_in && self.unlocked {
                self.certificates.clone()
            } else {
                BTreeMap::new()
            }
        }

        fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError> {
            if !self.logged_in {
                return Err(VaultError::Unavailable(
                    "(unlock): expected a locked vault | received: logged out".into(),
                ));
            }
            Ok(self.password_derivation())
        }

        fn finish_unlock(
            &mut self,
            derived: DerivedPassword,
        ) -> Result<Vec<VaultWarning>, PasswordFinishError> {
            self.judge_derived(derived)?;
            self.unlocked = true;
            self.generation += 1;
            Ok(self.warnings(false))
        }

        fn start_password_check(&self) -> Option<Result<PasswordDerive, VaultError>> {
            Some(Ok(self.password_derivation()))
        }

        fn finish_password_check(
            &self,
            derived: DerivedPassword,
        ) -> Result<(), PasswordFinishError> {
            self.judge_derived(derived)
        }

        fn verify_password(&self, password: &str) -> Result<(), VaultError> {
            if password == MASTER_PASSWORD || self.accepts_any_password {
                Ok(())
            } else {
                Err(VaultError::WrongPassword)
            }
        }

        fn lock(&mut self) {
            // As a real account: a lock of a locked vault changes nothing of it.
            if std::mem::take(&mut self.unlocked) {
                self.generation += 1;
            }
        }

        fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
            if !self.unlocked {
                return Err(VaultError::Unavailable(
                    "(private key): expected an unlocked vault | received: locked".into(),
                ));
            }
            self.items
                .iter()
                .find(|item| item.key.id == item_id)
                .map(|item| SecretBytes::new(item.private_key.clone().into_bytes()))
                .ok_or_else(|| {
                    VaultError::Unavailable(format!(
                        "(vault item): expected {item_id} | received: no such item"
                    ))
                })
        }

        fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
            self.server.full_listings.fetch_add(1, Ordering::Relaxed);
            self.listed_items(false)
        }

        fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
            self.server.full_listings.fetch_add(1, Ordering::Relaxed);
            self.listed_items(true)
        }

        fn items_matching(
            &self,
            trashed: bool,
            wanted: &dyn Fn(&str, &str) -> bool,
        ) -> Result<Vec<VaultItem>, VaultError> {
            let mut items = self.listed_items(trashed)?;
            items.retain(|item| wanted(&item.id, &item.name));
            Ok(items)
        }

        fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
            if !self.unlocked {
                return Err(Self::locked_error());
            }
            Ok(self
                .items
                .iter()
                .find(|item| item.trashed && item.key.id == item_id)
                .map(|item| item.key.clone()))
        }

        fn start_attachment(
            &mut self,
            item_id: &str,
            attachment_id: &str,
        ) -> Result<VaultFetch, VaultError> {
            let content = self
                .attachments
                .iter()
                .find(|(item, name, _)| item == item_id && name == attachment_id)
                .map(|(.., content)| Zeroizing::new(content.clone()))
                .ok_or_else(|| VaultError::Unavailable("(fake attachment): none".to_owned()))?;
            Ok(Box::new(move || FetchedVault::new(content)))
        }

        fn finish_attachment(
            &mut self,
            fetched: FetchedVault,
        ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            fetched
                .into_inner()
                .ok_or_else(|| VaultError::Unavailable("(fake attachment): foreign".to_owned()))
        }

        fn password_history(&self, item_id: &str) -> Result<Vec<Option<String>>, VaultError> {
            let entries = self.password_histories.get(item_id).map_or(0, Vec::len);
            Ok(vec![Some("2026-12-01T10:00:00.000Z".to_owned()); entries])
        }

        fn previous_password(
            &self,
            item_id: &str,
            number: u32,
        ) -> Result<RevealedSecret, VaultError> {
            self.password_histories
                .get(item_id)
                .and_then(|entries| entries.get(number.checked_sub(1)? as usize))
                .map(|entry| RevealedSecret {
                    value: Zeroizing::new(entry.clone()),
                    seconds_remaining: None,
                })
                .ok_or_else(|| VaultError::Unavailable("(fake history): no entry".into()))
        }

        fn reveal(
            &self,
            item_id: &str,
            field: SecretField,
            unix_seconds: u64,
        ) -> Result<Option<RevealedSecret>, VaultError> {
            if !self.unlocked {
                return Err(Self::locked_error());
            }
            if field == SecretField::SshPrivateKey {
                return self.ssh_private_key(item_id).map(|key| {
                    let text = String::from_utf8_lossy(key.expose()).into_owned();
                    Some(RevealedSecret { value: Zeroizing::new(text), seconds_remaining: None })
                });
            }
            let item = self.other_items.iter().find(|other| other.item.id == item_id).ok_or_else(
                || {
                    VaultError::Unavailable(format!(
                        "(item): expected an item with id {item_id} | received: none"
                    ))
                },
            )?;
            let stored = item.secrets.iter().find(|(stored, _)| *stored == field);
            if stored.is_some_and(|(_, value)| value == UNREADABLE_SECRET) {
                return Err(VaultError::Unavailable(format!(
                    "(item {item_id}): expected a value that decrypts | received: a damaged one"
                )));
            }
            Ok(stored.map(|(_, value)| match field {
                // The fake's TOTP code is the same at any time; how long it lasts is not.
                SecretField::Totp => RevealedSecret {
                    value: Zeroizing::new(FAKE_TOTP_CODE.to_owned()),
                    seconds_remaining: Some(30 - u32::try_from(unix_seconds % 30).unwrap()),
                },
                _ => {
                    RevealedSecret { value: Zeroizing::new(value.clone()), seconds_remaining: None }
                }
            }))
        }

        fn login_capability(&mut self) -> Option<&mut dyn VaultLogin> {
            if self.on_the_device { None } else { Some(self) }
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

    impl VaultLogin for FakeVaultAccount {
        fn start_login(
            &self,
            email: &str,
            password: &str,
            code: Option<&LoginCode>,
            accept_kdf_change: bool,
        ) -> Result<LoginStep<FetchedLogin>, LoginError> {
            let (server, credentials) = (Arc::clone(&self.server), self.credentials());
            let (email, password, code) = (email.to_owned(), password.to_owned(), code.cloned());
            Ok(Box::new(move || {
                server.answer_login();
                let outcome = credentials
                    .check(&email, &password, accept_kdf_change)
                    .and_then(|()| credentials.check_code(code.as_ref()));
                FetchedLogin::new(FakeFetchedLogin {
                    method: LoginMethod::Password,
                    logouts: credentials.logouts,
                    outcome,
                })
            }))
        }

        fn finish_login(&mut self, fetched: FetchedLogin) -> Result<Vec<VaultWarning>, LoginError> {
            let fetched: FakeFetchedLogin = fetched.into_inner().expect("the fake's own login");
            // As the real account does: a logout since the login started wins.
            if fetched.logouts != self.logouts {
                return Err(LoginError::Unavailable(LOGGED_OUT_DURING_LOGIN.to_owned()));
            }
            fetched.outcome?;
            self.logged_in = true;
            self.unlocked = true;
            self.login_required = false;
            self.login_method = Some(fetched.method);
            self.generation += 1;
            // Past the check, a change the server offered was accepted and taken.
            Ok(self.warnings(self.kdf_changed))
        }

        fn start_api_key_login(
            &self,
            key: ApiKey,
        ) -> Result<LoginStep<Result<PendingLogin, LoginError>>, LoginError> {
            let (server, credentials) = (Arc::clone(&self.server), self.credentials());
            let email = self.api_key_account.clone().unwrap_or_else(|| self.email.clone());
            Ok(Box::new(move || {
                server.answer_login();
                if key.client_id() != FAKE_API_CLIENT_ID
                    || key.client_secret() != FAKE_API_CLIENT_SECRET
                {
                    return Err(LoginError::WrongCredentials);
                }
                let method = LoginMethod::ApiKey;
                let pending = FakePendingLogin { method, email: email.clone(), credentials };
                Ok(PendingLogin::new(email, pending))
            }))
        }

        fn start_sso_login(
            &self,
            organization: Option<String>,
            redirect_uri: String,
        ) -> Result<SsoStart, LoginError> {
            let (server, credentials) = (Arc::clone(&self.server), self.credentials());
            let email = self.email.clone();
            Ok(Box::new(move || {
                server.answer_login();
                if organization.as_deref() == Some(FAKE_ORGANIZATION_WITHOUT_SSO) {
                    return Err(LoginError::Unavailable(
                        "(server): no single sign-on for this identifier".to_owned(),
                    ));
                }
                let authorize_url = format!(
                    "{FAKE_SSO_ADDRESS}?state={FAKE_SSO_STATE}&redirect_uri={redirect_uri}"
                );
                let sign_in = FakeSignIn { authorize_url, email, credentials };
                Ok(Box::new(sign_in) as Box<dyn BrowserSignIn>)
            }))
        }

        fn login_method(&self) -> Option<LoginMethod> {
            self.login_method.filter(|_| self.logged_in)
        }

        fn token_store_problem(&self) -> Option<String> {
            self.token_store_problem.clone()
        }

        fn start_login_email(
            &self,
            email: &str,
            password: &str,
            accept_kdf_change: bool,
        ) -> Result<LoginStep<Result<(), LoginError>>, LoginError> {
            let (server, credentials) = (Arc::clone(&self.server), self.credentials());
            let emails_sent = Arc::clone(&self.emails_sent);
            let (email, password) = (email.to_owned(), password.to_owned());
            Ok(Box::new(move || {
                server.answer_login();
                credentials.check(&email, &password, accept_kdf_change)?;
                emails_sent.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }))
        }

        fn logout(&mut self) -> Result<(), VaultError> {
            self.logged_in = false;
            self.unlocked = false;
            // As the real account does: a logout takes the envelope with it.
            self.quick_unlock_enrolled = false;
            self.generation += 1;
            self.logouts += 1;
            Ok(())
        }
    }

    impl VaultSync for FakeVaultAccount {
        fn last_sync(&self) -> Option<u64> {
            // The year 2100, later than any test run: the daemon then reports a copy zero
            // seconds old, whenever the test runs. Each sync the server answered moves
            // the time by a minute.
            self.logged_in.then(|| 4_102_444_800 + 60 * u64::from(self.server.fetches()))
        }

        fn start_sync(&mut self) -> Result<VaultFetch, SyncError> {
            if !self.unlocked {
                return Err(SyncError::Unavailable(
                    "(sync): expected the account unlocked | received: locked".into(),
                ));
            }
            let generation = self.generation;
            let server = Arc::clone(&self.server);
            server.started.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(move || {
                let _on_the_network = server.network.lock().unwrap();
                let outcome = match server.failure.lock().unwrap().clone() {
                    Some(failure) => Err(failure),
                    None => {
                        server.fetches.fetch_add(1, Ordering::Relaxed);
                        Ok(server.items.lock().unwrap().clone())
                    }
                };
                let kdf_changed = server.kdf_change_at_sync.swap(false, Ordering::Relaxed);
                FetchedVault::new(FakeFetched { generation, outcome, kdf_changed })
            }))
        }

        fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError> {
            let fetched: FakeFetched = fetched.into_inner().expect("the fake's own fetch");
            if fetched.generation != self.generation {
                return Err(SyncError::Superseded(
                    "(sync result): expected the account unchanged since the sync started | \
                     received: changed; nothing applied, sync again"
                        .into(),
                ));
            }
            if self.server.account_keys_change_at_sync.swap(false, Ordering::Relaxed) {
                self.lock();
                return Err(SyncError::Unavailable(
                    "(sync): expected account keys the user key opens | received: others; locked"
                        .into(),
                ));
            }
            match fetched.outcome {
                Ok(items) => {
                    if let Some(items) = items {
                        self.items = items;
                    }
                    self.generation += 1;
                    self.syncs_applied += 1;
                    Ok(self.warnings(fetched.kdf_changed))
                }
                Err(failure) => {
                    self.login_required = matches!(failure, SyncError::LoginRequired(_));
                    Err(failure)
                }
            }
        }
    }

    impl FakeVaultAccount {
        /// The network half of a write of `request`.
        fn send_write(
            &self,
            request: FakeWriteRequest,
            earlier_password: Option<(String, String)>,
        ) -> WriteSend {
            let generation = self.generation;
            let server = Arc::clone(&self.server);
            server.started.fetch_add(1, Ordering::Relaxed);
            Box::new(move || {
                let _on_the_network = server.network.lock().unwrap();
                if let Some(failure) = server.write_failure.lock().unwrap().clone() {
                    return SentWrite::new(FakeSentWrite {
                        request,
                        written: Err(failure),
                        fetched: None,
                    });
                }
                if let Some((id, earlier)) = earlier_password {
                    server.earlier_passwords.lock().unwrap().entry(id).or_default().push(earlier);
                }
                let mut writes = server.writes.lock().unwrap();
                let item_id = match &request {
                    FakeWriteRequest::Save { id: Some(id), .. } => {
                        writes.push(format!("update {id}"));
                        id.clone()
                    }
                    FakeWriteRequest::Save { id: None, item } => {
                        let (name, kind) = match item {
                            EditableItem::Login(item) => (&item.name, "login"),
                            EditableItem::Note(item) | EditableItem::SshKey(item) => {
                                (&item.name, "note")
                            }
                            EditableItem::Card(item) => (&item.name, "card"),
                            EditableItem::Identity(item) => (&item.name, "identity"),
                        };
                        writes.push(format!("create {name}"));
                        format!("new-{kind}-{}", writes.len())
                    }
                    FakeWriteRequest::SaveSshKey { item } => {
                        writes.push(format!("create ssh key {}", item.name));
                        format!("new-ssh-key-{}", writes.len())
                    }
                    FakeWriteRequest::Trash { id } => {
                        writes.push(format!("trash {id}"));
                        id.clone()
                    }
                    FakeWriteRequest::Restore { id } => {
                        writes.push(format!("restore {id}"));
                        id.clone()
                    }
                    FakeWriteRequest::Delete { ids } => {
                        writes.push(format!("delete {}", ids.join(" ")));
                        ids[0].clone()
                    }
                    FakeWriteRequest::Import { items } => {
                        let names: Vec<&str> =
                            items.iter().map(|item| item.content.name()).collect();
                        writes.push(format!("import {}", names.join(", ")));
                        String::new()
                    }
                };
                drop(writes);
                let mut request = request;
                if let Some(alter) = *server.alters_new_items.lock().unwrap()
                    && let FakeWriteRequest::Save { id: None, item } = &mut request
                {
                    alter(item);
                }
                match &request {
                    FakeWriteRequest::Save { item, .. } => {
                        server.written_items.lock().unwrap().insert(item_id.clone(), item.clone());
                    }
                    FakeWriteRequest::SaveSshKey { item } => {
                        server
                            .written_ssh_keys
                            .lock()
                            .unwrap()
                            .insert(item_id.clone(), item.clone());
                    }
                    FakeWriteRequest::Trash { .. }
                    | FakeWriteRequest::Restore { .. }
                    | FakeWriteRequest::Delete { .. }
                    | FakeWriteRequest::Import { .. } => {}
                }
                server.fetches.fetch_add(1, Ordering::Relaxed);
                let failure = server.failure.lock().unwrap().clone();
                let after_writes = server.failure_after_writes.lock().unwrap().clone();
                let outcome = match failure.or(after_writes) {
                    Some(failure) => Err(failure),
                    None => Ok(server.items.lock().unwrap().clone()),
                };
                SentWrite::new(FakeSentWrite {
                    request,
                    written: Ok(item_id),
                    fetched: Some(FakeFetched { generation, outcome, kdf_changed: false }),
                })
            })
        }
    }

    impl VaultWriting for FakeVaultAccount {
        fn check_import(&self, item: &transfer::ImportedItem) -> Result<(), WriteError> {
            if item.content.name() == "Unwanted" {
                return Err(WriteError::Refused("(fake): an item it does not take".to_owned()));
            }
            Ok(())
        }

        fn has_folder(&self, name: &str) -> bool {
            self.folder(name).is_ok()
        }

        fn start_import(
            &mut self,
            items: &[transfer::ImportedItem],
        ) -> Result<WriteSend, WriteError> {
            if !self.unlocked {
                return Err(WriteError::NotUnlocked(
                    ClosedVault::Locked,
                    "(vault import): expected the account unlocked | received: locked".into(),
                ));
            }
            Ok(self.send_write(FakeWriteRequest::Import { items: items.to_vec() }, None))
        }

        fn collections(&self) -> Result<Vec<CollectionListing>, WriteError> {
            if !self.unlocked {
                return Err(WriteError::NotUnlocked(
                    ClosedVault::Locked,
                    "(collections): expected the account unlocked | received: locked".into(),
                ));
            }
            Ok(self.collections.clone())
        }

        fn folders(&self) -> Result<Vec<FolderListing>, WriteError> {
            let items = self
                .listed_items(false)
                .map_err(|error| WriteError::NotUnlocked(ClosedVault::Locked, error.to_string()))?;
            let named = self.folders.iter().map(|name| (name, name));
            let identified = self.identified_folders.iter().map(|(id, name)| (id, name));
            Ok(named
                .chain(identified)
                .map(|(id, name)| FolderListing {
                    id: id.clone(),
                    parent: None,
                    name: name.clone(),
                    path: vec![name.clone()],
                    items: items.iter().filter(|item| item.folder.as_ref() == Some(name)).count(),
                    trashed: false,
                    change_refusal: None,
                })
                .collect())
        }

        fn start_folder_write(&mut self, write: FolderWrite<'_>) -> Result<WriteSend, WriteError> {
            let id = match write {
                FolderWrite::Create { name, parent: None } => {
                    self.identified_folders.push((format!("id-{name}"), name.to_owned()));
                    format!("id-{name}")
                }
                FolderWrite::Rename { id, name } => {
                    // A folder given by name alone is its own id.
                    self.folders.retain(|folder| folder != id);
                    self.identified_folders.retain(|folder| folder.0 != id);
                    self.identified_folders.push((id.to_owned(), name.to_owned()));
                    id.to_owned()
                }
                FolderWrite::Remove { id } => {
                    self.folders.retain(|folder| folder != id);
                    self.identified_folders.retain(|folder| folder.0 != id);
                    id.to_owned()
                }
                other => panic!("(fake folder write): expected an account's | received: {other:?}"),
            };
            let generation = self.generation;
            let server = Arc::clone(&self.server);
            Ok(Box::new(move || {
                let fetched = server.items.lock().unwrap().clone();
                SentWrite::new(FakeSentWrite {
                    request: FakeWriteRequest::Trash { id: id.clone() },
                    written: Ok(id),
                    fetched: Some(FakeFetched {
                        generation,
                        outcome: Ok(fetched),
                        kdf_changed: false,
                    }),
                })
            }))
        }

        fn folder(&self, name: &str) -> Result<ChosenFolder, WriteError> {
            // Bitwarden lets folders share a name; the real account refuses such a name, and
            // so does this fake, whichever way the folders were given.
            let mut identified = self.identified_folders.iter().filter(|(_, held)| held == name);
            let sharing = identified.clone().count()
                + self.folders.iter().filter(|folder| *folder == name).count();
            if sharing > 1 {
                return Err(WriteError::AmbiguousFolder(format!(
                    "(folder {name:?}): expected a name that one folder has | received: \
                     {sharing} folders with it"
                )));
            }
            // At most one is left here: two or more were refused above.
            if let Some((id, _)) = identified.next() {
                return Ok(ChosenFolder { id: id.clone(), name: name.to_owned() });
            }
            if sharing == 1 {
                return Ok(ChosenFolder { id: name.to_owned(), name: name.to_owned() });
            }
            Err(WriteError::Refused(format!(
                "(folder {name:?}): expected one of the vault's folders | received: a name none has"
            )))
        }

        fn editable_item(&self, item_id: &str) -> Result<EditableItem, VaultError> {
            if !self.unlocked {
                return Err(Self::locked_error());
            }
            let read = self.server.edit_reads.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some((from, content)) = &*self.server.content_from_read.lock().unwrap()
                && read >= *from
            {
                return Ok(content.clone());
            }
            let kept =
                self.other_items.iter().find(|kept| kept.item.id == item_id && !kept.trashed);
            match kept {
                Some(kept) if kept.content.is_some() => Ok(kept.content.clone().unwrap()),
                Some(kept) if kept.item.item_type == ItemType::Login => {
                    Ok(EditableItem::Login(login_content(kept)))
                }
                // An SSH key item's parts, as a move reads them.
                _ if let Some(key) =
                    self.items.iter().find(|key| key.key.id == item_id && !key.trashed) =>
                {
                    Ok(EditableItem::SshKey(key.parts.clone().unwrap_or_else(|| NoteItem {
                        name: key.key.name.clone(),
                        ..NoteItem::default()
                    })))
                }
                _ => Err(VaultError::Unavailable(format!(
                    "(vault item): expected a login, secure note, card or identity with id \
                     {item_id} | received: none"
                ))),
            }
        }

        fn item_extras(&self, item_id: &str) -> Result<ItemExtras, VaultError> {
            if !self.unlocked {
                return Err(Self::locked_error());
            }
            if self.server.extras_unreadable.load(Ordering::SeqCst) {
                return Err(VaultError::Unavailable("(fake extras): unreadable".to_owned()));
            }
            let mut extras = self.extras.get(item_id).cloned().unwrap_or_default();
            if let Some((fetch, changed)) = &*self.server.extras_from_fetch.lock().unwrap()
                && self.server.fetches() >= *fetch
            {
                extras = changed.clone();
            }
            if let Some(fetch) = *self.server.revision_changes_at_fetch.lock().unwrap() {
                let revision = if self.server.fetches() >= fetch { "r2" } else { "r1" };
                extras.revision = Some(revision.to_owned());
            }
            Ok(extras)
        }

        fn trash_deletes_for_good(&self) -> bool {
            self.server
                .deletes_for_good_from_fetch
                .lock()
                .unwrap()
                .is_some_and(|fetch| self.server.fetches() >= fetch)
        }

        fn start_write(&mut self, write: VaultWrite<'_>) -> Result<WriteSend, WriteError> {
            if !self.unlocked {
                return Err(WriteError::NotUnlocked(
                    ClosedVault::Locked,
                    "(vault write): expected the account unlocked | received: locked".into(),
                ));
            }
            // As the real account does: an update keeps the item's type.
            let known = |id: &str, item_type: ItemType| {
                self.other_items.iter().any(|kept| {
                    kept.item.id == id && kept.item.item_type == item_type && !kept.trashed
                })
            };
            let editable = |id: &str| {
                [ItemType::Login, ItemType::SecureNote, ItemType::Card, ItemType::Identity]
                    .into_iter()
                    .any(|item_type| known(id, item_type))
            };
            // As the real account does, an SSH key item goes to the trash but is not edited.
            let trashable = |id: &str| {
                editable(id) || self.items.iter().any(|kept| kept.key.id == id && !kept.trashed)
            };
            let in_trash = |id: &str| {
                self.other_items.iter().any(|kept| kept.item.id == id && kept.trashed)
                    || self.items.iter().any(|kept| kept.key.id == id && kept.trashed)
            };
            let save = |id: Option<&str>, item: EditableItem| FakeWriteRequest::Save {
                id: id.map(str::to_owned),
                item,
            };
            let request = match write {
                VaultWrite::CreateLogin(item) => save(None, EditableItem::Login(item.clone())),
                VaultWrite::CreateNote(item) => save(None, EditableItem::Note(item.clone())),
                VaultWrite::CreateCard(item) => save(None, EditableItem::Card(item.clone())),
                VaultWrite::CreateIdentity(item) => {
                    save(None, EditableItem::Identity(Box::new(item.clone())))
                }
                VaultWrite::CreateSshKey(item) => {
                    FakeWriteRequest::SaveSshKey { item: item.clone() }
                }
                // Kept as any new item, with where it went beside it.
                VaultWrite::CreateShared { content, organization_id, collection_ids } => {
                    let placed = (organization_id.to_owned(), collection_ids.to_vec());
                    self.server.placed.lock().unwrap().push(placed);
                    save(
                        None,
                        match content {
                            ItemContent::Login(item) => EditableItem::Login(item.clone()),
                            ItemContent::Note(item) => EditableItem::Note(item.clone()),
                            ItemContent::Card(item) => EditableItem::Card(item.clone()),
                            ItemContent::Identity(item) => {
                                EditableItem::Identity(Box::new(item.clone()))
                            }
                        },
                    )
                }
                VaultWrite::UpdateLogin { id, item } if known(id, ItemType::Login) => {
                    save(Some(id), EditableItem::Login(item.clone()))
                }
                VaultWrite::UpdateLoginWithEarlierPassword { id, item, .. }
                    if known(id, ItemType::Login) =>
                {
                    save(Some(id), EditableItem::Login(item.clone()))
                }
                VaultWrite::UpdateNote { id, item } if known(id, ItemType::SecureNote) => {
                    save(Some(id), EditableItem::Note(item.clone()))
                }
                VaultWrite::UpdateCard { id, item } if known(id, ItemType::Card) => {
                    save(Some(id), EditableItem::Card(item.clone()))
                }
                VaultWrite::UpdateIdentity { id, item } if known(id, ItemType::Identity) => {
                    save(Some(id), EditableItem::Identity(Box::new(item.clone())))
                }
                VaultWrite::Trash { id } if trashable(id) => {
                    FakeWriteRequest::Trash { id: id.to_owned() }
                }
                VaultWrite::Restore { id } if in_trash(id) => {
                    FakeWriteRequest::Restore { id: id.to_owned() }
                }
                VaultWrite::Delete { ids } if ids.iter().all(|id| in_trash(id)) => {
                    FakeWriteRequest::Delete { ids: ids.to_vec() }
                }
                VaultWrite::Delete { ids } => {
                    return Err(WriteError::Refused(format!(
                        "(vault write): expected items in the trash | received: {ids:?}"
                    )));
                }
                // As the real account does, an SSH key item edit is refused.
                VaultWrite::UpdateLogin { id, .. }
                | VaultWrite::UpdateLoginWithEarlierPassword { id, .. }
                | VaultWrite::UpdateNote { id, .. }
                | VaultWrite::UpdateCard { id, .. }
                | VaultWrite::UpdateIdentity { id, .. }
                | VaultWrite::UpdateSshKey { id, .. }
                | VaultWrite::Trash { id }
                | VaultWrite::Restore { id } => {
                    return Err(WriteError::Refused(format!(
                        "(vault write): expected an item of the type the write is for | \
                         received: {id}"
                    )));
                }
                VaultWrite::Import { .. } => {
                    return Err(WriteError::Refused("(fake): an import as one write".to_owned()));
                }
            };
            let earlier_password = match write {
                VaultWrite::UpdateLoginWithEarlierPassword { id, earlier_password, .. } => {
                    Some((id.to_owned(), earlier_password.to_owned()))
                }
                _ => None,
            };
            Ok(self.send_write(request, earlier_password))
        }

        fn finish_write(&mut self, sent: SentWrite) -> Result<WriteDone, WriteError> {
            let sent: FakeSentWrite = sent.into_inner().expect("the fake's own write");
            let item_id = sent.written.inspect_err(|failure| {
                if matches!(failure, WriteError::LoginRequired(_)) {
                    self.login_required = true;
                }
            })?;
            let fetched = sent.fetched.expect("a sync after a write the server took");
            let applies = fetched.generation == self.generation && fetched.outcome.is_ok();
            // As the real account does: the device sees the write through the sync after
            // it, so a sync that does not apply leaves the device as it was.
            if applies {
                match sent.request {
                    FakeWriteRequest::Save { item, .. } => {
                        let kept = fake_item(&item_id, &item);
                        match self.other_items.iter_mut().find(|other| other.item.id == item_id) {
                            Some(other) => *other = kept,
                            None => self.other_items.push(kept),
                        }
                    }
                    // The policy comes from the item's fields, read as a sync reads them.
                    FakeWriteRequest::SaveSshKey { item } => {
                        let fields: Vec<(String, String)> = item
                            .fields
                            .iter()
                            .filter_map(|field| match &field.value {
                                CustomValue::Text(Some(value)) => {
                                    Some((field.name.clone().unwrap_or_default(), value.clone()))
                                }
                                _ => None,
                            })
                            .collect();
                        let (policy, _) = chaveiro_vault::model::ssh_key_policy(&fields);
                        self.items.push(FakeItem {
                            key: VaultSshKey {
                                id: item_id.clone(),
                                name: item.name.clone(),
                                public_key: Some(item.public_key.clone()),
                                policy: Some(policy),
                            },
                            private_key: item.private_key.to_string(),
                            trashed: false,
                            parts: Some(NoteItem {
                                name: item.name.clone(),
                                notes: item.notes.clone(),
                                fields: item.fields.clone(),
                                favorite: item.favorite,
                                folder_id: None,
                            }),
                        });
                    }
                    FakeWriteRequest::Import { items } => {
                        for (index, imported) in items.iter().enumerate() {
                            if let transfer::ItemContent::Item(item) = &imported.content {
                                let id = format!("imported-{}-{index}", self.other_items.len());
                                self.other_items.push(fake_item(&id, item));
                            }
                        }
                    }
                    FakeWriteRequest::Trash { id } => {
                        for other in self.other_items.iter_mut().filter(|other| other.item.id == id)
                        {
                            other.trashed = true;
                        }
                        for kept in self.items.iter_mut().filter(|kept| kept.key.id == id) {
                            kept.trashed = true;
                        }
                    }
                    FakeWriteRequest::Delete { ids } => {
                        self.other_items.retain(|other| !ids.contains(&other.item.id));
                        self.items.retain(|kept| !ids.contains(&kept.key.id));
                    }
                    FakeWriteRequest::Restore { id } => {
                        for other in self.other_items.iter_mut().filter(|other| other.item.id == id)
                        {
                            other.trashed = false;
                        }
                        for kept in self.items.iter_mut().filter(|kept| kept.key.id == id) {
                            kept.trashed = false;
                        }
                    }
                }
            }
            let synced = self.finish_sync(FetchedVault::new(fetched));
            Ok(WriteDone { item_id, synced })
        }
    }

    impl VaultQuickUnlocking for FakeVaultAccount {
        fn start_quick_unlock(
            &mut self,
            _limits: &QuickUnlockLimits,
        ) -> Result<QuickUnlockPrompt, QuickUnlockFailure> {
            if !self.logged_in || self.unlocked {
                return Err(QuickUnlockFailure::Unavailable(
                    "(quick unlock): expected a locked vault | received: not locked".into(),
                ));
            }
            if !self.quick_unlock_enrolled {
                return Err(QuickUnlockFailure::NotEnrolled);
            }
            if let Some(max_age_seconds) = self.quick_unlock_expired.take() {
                self.quick_unlock_enrolled = false;
                return Err(QuickUnlockFailure::Expired { max_age_seconds });
            }
            let generation = self.generation;
            Ok(QuickUnlockPrompt {
                challenge: FAKE_CHALLENGE,
                derive: Box::new(move |provider, context| {
                    let derived = provider.derive(&FAKE_CHALLENGE, context);
                    QuickUnlockHandoff::new(FakePrompted { generation, derived: derived.map(drop) })
                }),
            })
        }

        fn finish_quick_unlock(
            &mut self,
            answer: QuickUnlockHandoff,
        ) -> Result<Vec<VaultWarning>, QuickUnlockFailure> {
            let FakePrompted { generation, derived } =
                answer.into_inner().expect("the fake's own prompt");
            if generation != self.generation {
                return Err(QuickUnlockFailure::Superseded(
                    "(quick unlock result): expected the account unchanged since the prompt \
                     | received: changed; nothing applied"
                        .into(),
                ));
            }
            match derived {
                Ok(()) => {}
                Err(ProviderError::Cancelled) => {
                    return Err(QuickUnlockFailure::Cancelled);
                }
                Err(ProviderError::CredentialGone { reason }) => {
                    self.quick_unlock_enrolled = false;
                    return Err(QuickUnlockFailure::Invalidated(reason));
                }
                Err(other) => return Err(QuickUnlockFailure::Unavailable(other.to_string())),
            }
            self.unlocked = true;
            self.generation += 1;
            Ok(self.warnings(false))
        }

        fn start_enable_quick_unlock(
            &mut self,
        ) -> Result<QuickUnlockEnrolment, QuickUnlockFailure> {
            if !self.logged_in {
                return Err(QuickUnlockFailure::Unavailable(
                    "(enable quick unlock): expected a locked or unlocked vault | received: \
                     logged out"
                        .into(),
                ));
            }
            let generation = self.generation - self.syncs_applied;
            Ok(QuickUnlockEnrolment {
                challenge: FAKE_CHALLENGE,
                enrol: Box::new(move |password, provider, context| {
                    if password != MASTER_PASSWORD {
                        return Err(QuickUnlockFailure::WrongPassword);
                    }
                    provider
                        .enrol(&FAKE_CHALLENGE, context)
                        .map_err(|error| QuickUnlockFailure::Unavailable(error.to_string()))?;
                    Ok(QuickUnlockHandoff::new(FakeEnrolment { generation }))
                }),
            })
        }

        fn finish_enable_quick_unlock(
            &mut self,
            enrolled: QuickUnlockHandoff,
        ) -> Result<(), QuickUnlockFailure> {
            let FakeEnrolment { generation } =
                enrolled.into_inner().expect("the fake's own enrolment");
            if generation != self.generation - self.syncs_applied {
                return Err(QuickUnlockFailure::Superseded(
                    "(enable quick unlock result): expected the account unchanged since the \
                     prompt | received: changed; nothing stored"
                        .into(),
                ));
            }
            if self.envelope_writes_fail {
                return Err(QuickUnlockFailure::Unavailable(
                    "(quick unlock envelope): expected it written | received: no space left on \
                     the disk"
                        .into(),
                ));
            }
            self.quick_unlock_enrolled = true;
            Ok(())
        }

        fn disable_quick_unlock(
            &mut self,
            provider: &dyn QuickUnlockKeyProvider,
        ) -> Result<(), VaultError> {
            self.quick_unlock_enrolled = false;
            // As the real account does: what a prompt brings back after this is stale.
            self.generation += 1;
            provider.forget();
            Ok(())
        }

        fn quick_unlock_status(
            &self,
            _limits: &QuickUnlockLimits,
        ) -> Result<QuickUnlockStatus, VaultError> {
            Ok(if self.quick_unlock_enrolled {
                QuickUnlockStatus::Enrolled { created_at: 0, unlocks: 0, password_proved_at: 0 }
            } else {
                QuickUnlockStatus::NotEnrolled
            })
        }

        fn quick_unlock_credential_id(&self) -> Option<String> {
            self.logged_in.then(|| FAKE_CREDENTIAL_ID.to_owned())
        }
    }

    pub(crate) fn service(
        account: FakeVaultAccount,
    ) -> (Arc<VaultService>, mpsc::Receiver<VaultChange>) {
        let (changed, changes) = mpsc::channel();
        (VaultService::new(Box::new(account), changed), changes)
    }

    fn strict_policy() -> KeyPolicy {
        KeyPolicy {
            gate: Gate::Master,
            retain: Retention::Never,
            max_retain: Retention::Never,
            origins: vec![OriginRule::Local, OriginRule::Wsl],
            burst: false,
            ..KeyPolicy::vault_default()
        }
    }

    fn config(text: &str) -> Config {
        text.parse().unwrap()
    }

    const SERVER: &str = "[vault]\nserver = \"https://vault.example.com\"\n";

    /// #323: a database's dialog names it as the source warnings do: cleaned, and cut in
    /// the folders above the one holding the file when long.
    #[test]
    fn a_database_dialog_names_the_file_as_the_warnings_do() {
        assert_eq!(
            database_subject("~/vault\u{202e}.kdbx"),
            proto::Subject::Database { path: "~/vault.kdbx".into() }
        );
        let long = format!("/home/ana/{}team/vault.kdbx", "folder/".repeat(20));
        let proto::Subject::Database { path } = database_subject(&long) else {
            panic!("(long path): expected a database subject");
        };
        assert_eq!(
            path,
            chaveiro_core::source_words::database_words(
                &long,
                chaveiro_core::source_words::Fit::Cut
            )
        );
        let plain = path.replace(['\u{2068}', '\u{2069}'], "");
        assert!(
            plain.contains('\u{2026}') && plain.ends_with("/team/vault.kdbx"),
            "(long path): expected its folder and file whole | received: {plain}"
        );
    }

    /// Sixth review of #310, P3-e: a sync refused while the source is unapproved is due,
    /// once, after the source is approved.
    #[test]
    fn a_sync_refused_for_an_unapproved_source_is_due_once_it_is_approved() {
        let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
        let notice = proto::UnapprovedVaultSource {
            source: "https://evil".into(),
            approved: None,
            identity: String::new(),
            audit_words: None,
            unverified: false,
        };
        service.set_unapproved_source(Some(notice), false);
        assert!(!service.take_held_back_sync(), "(nothing refused yet)");
        let refused = service.sync();
        assert!(
            matches!(&refused, Err(SyncError::Unavailable(why)) if why.contains("(vault server)")),
            "(sync while unapproved): expected refused | received: {refused:?}"
        );
        assert!(!service.take_held_back_sync(), "(still unapproved): expected nothing due");
        service.set_unapproved_source(None, false);
        assert!(service.take_held_back_sync(), "(approved): expected the held-back sync due");
        assert!(!service.take_held_back_sync(), "(taken): expected it due once");
    }

    /// Sixth review of #310, P3-b: a source with no server, as a KeePass database, has no
    /// session to keep: its syncs and writes go on while its source is unapproved.
    #[test]
    fn a_source_on_the_device_syncs_while_unapproved() {
        let account = FakeVaultAccount::locked().already_unlocked().on_the_device();
        let server = account.server();
        let (service, _changes) = service(account);
        let notice = proto::UnapprovedVaultSource {
            source: "~/work.kdbx".into(),
            approved: None,
            identity: String::new(),
            audit_words: None,
            unverified: false,
        };
        service.set_unapproved_source(Some(notice), false);
        assert!(!service.refuses_network(), "(on the device): expected no refusal");
        service.sync().unwrap();
        assert_eq!(server.syncs_started(), 1, "(on the device): expected the sync made");
    }

    #[test]
    fn a_source_unapproved_while_the_vault_is_open_waits_for_an_unlock_to_record() {
        // Review of #310, P3-6: the vault was opened before its source became unapproved,
        // so no unlock went through the warning yet.
        let (service, _changes) = service(FakeVaultAccount::locked());
        service.prove_password(MASTER_PASSWORD).unwrap();
        let notice = proto::UnapprovedVaultSource {
            source: "https://evil".into(),
            approved: None,
            identity: String::new(),
            audit_words: None,
            unverified: false,
        };
        service.set_unapproved_source(Some(notice.clone()), false);
        assert_eq!(service.first_unapproved_unlock(), None, "(open before the warning)");

        service.lock("user");
        service.set_unapproved_source(Some(notice.clone()), false);
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert_eq!(service.first_unapproved_unlock(), Some(notice), "(unlocked through it)");
        assert_eq!(service.first_unapproved_unlock(), None, "(recorded once)");
    }

    #[test]
    fn password_unlocks_a_locked_vault_and_is_only_checked_against_an_unlocked_one() {
        let (service, changes) = service(FakeVaultAccount::locked());
        assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
        assert!(!service.state().is_unlocked());
        assert!(changes.try_recv().is_err(), "(wrong password): expected no change announced");

        service.prove_password(MASTER_PASSWORD).unwrap();
        assert!(service.state().is_unlocked());
        assert_eq!(changes.try_recv(), Ok(VaultChange::Unlocked));

        // Unlocked already: the password is checked, nothing changes.
        assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert!(service.state().is_unlocked());
        assert!(changes.try_recv().is_err(), "(check only): expected no change announced");
    }

    fn quick_context() -> ProviderContext {
        ProviderContext::default()
    }

    /// A service whose account turned quick unlock on, then locked.
    fn enrolled_service(
        account: FakeVaultAccount,
        provider: &chaveiro_vault::account::FakeQuickUnlockProvider,
    ) -> (Arc<VaultService>, mpsc::Receiver<VaultChange>) {
        let (service, changes) = service(account);
        service.enable_quick_unlock(MASTER_PASSWORD, provider, &quick_context()).unwrap();
        (service, changes)
    }

    #[test]
    fn a_started_quick_unlock_names_its_challenge_and_holds_the_turn_until_finished() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let (service, _changes) = enrolled_service(FakeVaultAccount::locked(), &provider);
        let limits = QuickUnlockLimits::default();
        let pending = service.start_quick_unlock(&limits).unwrap().expect("a locked vault");
        assert_eq!(pending.challenge(), &FAKE_CHALLENGE);
        assert!(service.quick_turn.try_lock().is_err(), "(pending): expected the turn held");
        assert_eq!(pending.finish(&provider, &quick_context()), Ok(QuickUnlockOutcome::Unlocked));
        assert!(service.quick_turn.try_lock().is_ok(), "(finished): expected the turn free");
        assert!(service.state().is_unlocked());
        assert!(
            service.start_quick_unlock(&limits).unwrap().is_none(),
            "(unlocked): expected nothing to start"
        );
    }

    #[test]
    fn a_sync_while_an_enrolment_is_pending_leaves_it_to_be_stored() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
        let mut pending = service.start_enable_quick_unlock().unwrap();
        // The daemon's sync after an unlock ends while the dialogs are open.
        service.sync().unwrap();
        let finished = pending.finish(MASTER_PASSWORD, &provider, &quick_context());
        assert_eq!(finished, Ok(()), "(after a sync): expected the enrolment stored");
    }

    #[test]
    fn a_started_enrolment_names_its_challenge_and_counts_as_the_password() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
        let mut pending = service.start_enable_quick_unlock().unwrap();
        assert_eq!(pending.challenge(), &FAKE_CHALLENGE);
        assert_eq!(
            pending.finish("wrong", &provider, &quick_context()),
            Err(QuickUnlockFailure::WrongPassword)
        );
        assert!(!service.password_proved_since_start(), "(wrong password): expected none proved");
        // The same enrolment takes the right password next.
        pending.finish(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
        assert!(service.password_proved_since_start());
        assert!(matches!(
            service.quick_unlock_status(&QuickUnlockLimits::default()),
            Ok(QuickUnlockStatus::Enrolled { .. })
        ));
    }

    #[test]
    fn the_credential_is_named_per_account_and_the_password_is_counted_once_typed() {
        let (logged_out, _changes) = service(FakeVaultAccount::logged_out());
        assert_eq!(logged_out.quick_unlock_credential(), None);

        let (service, _changes) = service(FakeVaultAccount::locked());
        assert_eq!(
            service.quick_unlock_credential().as_deref(),
            Some("chaveiro-quick-unlock-0123456789abcdef")
        );
        assert!(!service.password_proved_since_start(), "(at start): expected not yet");
        assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
        assert!(!service.password_proved_since_start(), "(wrong password): expected not yet");
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert!(service.password_proved_since_start());
    }

    #[test]
    fn a_sandbox_names_the_credential_in_its_own_namespace() {
        let (changed, _changes) = mpsc::channel();
        let service = VaultService::in_credential_namespace(
            Box::new(FakeVaultAccount::locked()),
            changed,
            "chaveiro-0123456789abcdef",
        );
        let name = service.quick_unlock_credential().unwrap();
        assert_eq!(name, "chaveiro-0123456789abcdef-quick-unlock-0123456789abcdef");
        assert!(
            chaveiro_core::quick_unlock::is_credential_name(&name),
            "(name {name}): expected the dialog to accept it"
        );
    }

    #[test]
    fn quick_unlock_unlocks_a_locked_vault_with_the_accounts_warnings_and_announces_it() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let (service, changes) =
            enrolled_service(FakeVaultAccount::locked().with_weak_kdf(5000), &provider);
        let limits = QuickUnlockLimits::default();
        assert!(matches!(
            service.quick_unlock_status(&limits),
            Ok(QuickUnlockStatus::Enrolled { .. })
        ));
        assert!(changes.try_recv().is_err(), "(enabling): expected no change announced");

        assert_eq!(
            service.quick_unlock(&provider, &limits, &quick_context()),
            Ok(QuickUnlockOutcome::Unlocked)
        );
        assert!(service.state().is_unlocked());
        assert_eq!(changes.try_recv(), Ok(VaultChange::Unlocked));
        assert_eq!(service.warnings(), [VaultWarning::KdfBelowRecommended { iterations: 5000 }]);

        // Unlocked already: nothing to do, and the user is not asked.
        let derived = provider.derives();
        let again = service.quick_unlock(&provider, &limits, &quick_context());
        assert_eq!(again, Ok(QuickUnlockOutcome::AlreadyUnlocked));
        assert_eq!(provider.derives(), derived);
        assert!(changes.try_recv().is_err(), "(left alone): expected no change announced");
    }

    #[test]
    fn a_quick_unlock_that_fails_leaves_the_vault_locked_and_says_why() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let (service, changes) = enrolled_service(FakeVaultAccount::locked(), &provider);
        let limits = QuickUnlockLimits::default();

        provider.fail_next_derive(ProviderError::Cancelled);
        assert_eq!(
            service.quick_unlock(&provider, &limits, &quick_context()),
            Err(QuickUnlockFailure::Cancelled)
        );
        provider.fail_next_derive(ProviderError::Unavailable { reason: "no Hello".into() });
        let busy = service.quick_unlock(&provider, &limits, &quick_context());
        assert!(
            matches!(&busy, Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains("no Hello")),
            "(unavailable prompt): expected the reason | received: {busy:?}"
        );
        provider.lose_credential();
        let gone = service.quick_unlock(&provider, &limits, &quick_context());
        assert!(matches!(gone, Err(QuickUnlockFailure::Invalidated(_))), "{gone:?}");
        assert_eq!(
            service.quick_unlock(&provider, &limits, &quick_context()),
            Err(QuickUnlockFailure::NotEnrolled),
            "an invalidated envelope is gone"
        );
        assert!(!service.state().is_unlocked());
        assert!(changes.try_recv().is_err(), "(failures): expected no change announced");
        // The password still works.
        service.prove_password(MASTER_PASSWORD).unwrap();
    }

    /// A provider that stops inside `derive` until the test lets it go, standing for a
    /// Hello prompt the user has not answered. `entered` says the prompt is open.
    struct GatedProvider {
        inner: chaveiro_vault::account::FakeQuickUnlockProvider,
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl GatedProvider {
        /// The provider, a receiver that hears when the prompt opens, and the sender that
        /// answers it.
        fn new() -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>) {
            let (entered, opened) = mpsc::channel();
            let (answer, release) = mpsc::channel();
            let provider = Self {
                inner: chaveiro_vault::account::FakeQuickUnlockProvider::new(),
                entered,
                release: Mutex::new(release),
            };
            (provider, opened, answer)
        }
    }

    impl QuickUnlockKeyProvider for GatedProvider {
        fn availability(&self) -> Availability {
            self.inner.availability()
        }
        fn enrol(
            &self,
            challenge: &[u8; CHALLENGE_LEN],
            context: &ProviderContext,
        ) -> Result<SecretBytes, ProviderError> {
            self.inner.enrol(challenge, context)
        }
        fn derive(
            &self,
            challenge: &[u8; CHALLENGE_LEN],
            context: &ProviderContext,
        ) -> Result<SecretBytes, ProviderError> {
            let _ = self.entered.send(());
            // A test that never answers fails by timeout, not by hanging the run.
            let _ = self.release.lock().unwrap().recv_timeout(Duration::from_secs(30));
            self.inner.derive(challenge, context)
        }
        fn forget(&self) {
            self.inner.forget();
        }
    }

    /// A service whose account has quick unlock on, behind a [`GatedProvider`].
    struct Gated {
        service: Arc<VaultService>,
        changes: mpsc::Receiver<VaultChange>,
        provider: Arc<GatedProvider>,
        opened: mpsc::Receiver<()>,
        answer: mpsc::Sender<()>,
    }

    impl Gated {
        fn new() -> Self {
            let (provider, opened, answer) = GatedProvider::new();
            let provider = Arc::new(provider);
            let (service, changes) = service(FakeVaultAccount::locked());
            service.enable_quick_unlock(MASTER_PASSWORD, &*provider, &quick_context()).unwrap();
            Self { service, changes, provider, opened, answer }
        }

        /// Runs `quick_unlock` on another thread, waits until the prompt is open, lets
        /// `during` act on the service, then answers the prompt.
        fn quick_unlock_during(
            &self,
            during: impl FnOnce(&VaultService),
        ) -> Result<QuickUnlockOutcome, QuickUnlockFailure> {
            let worker = {
                let (service, provider) = (Arc::clone(&self.service), Arc::clone(&self.provider));
                std::thread::spawn(move || {
                    service.quick_unlock(
                        &*provider,
                        &QuickUnlockLimits::default(),
                        &quick_context(),
                    )
                })
            };
            self.opened
                .recv_timeout(Duration::from_secs(30))
                .expect("(prompt): expected the provider to be asked | received: nothing");
            during(&self.service);
            self.answer.send(()).unwrap();
            worker.join().unwrap()
        }
    }

    /// An open system prompt does not freeze the vault: the state, the key list and a lock
    /// request answer while it waits.
    #[test]
    fn an_open_quick_unlock_prompt_does_not_hold_the_account() {
        let gated = Gated::new();
        let outcome = gated.quick_unlock_during(|service| {
            assert!(!service.state().is_unlocked());
            assert!(service.ssh_keys().is_empty());
            assert!(!service.lock("test"), "(lock request): expected the vault locked already");
        });
        // The lock request came while the prompt was open: the answer is thrown away.
        assert!(
            matches!(&outcome, Err(QuickUnlockFailure::Superseded(reason)) if reason.contains("lock request")),
            "(unlock after a lock request): expected the answer discarded | received: {outcome:?}"
        );
        assert!(!gated.service.state().is_unlocked());
        assert!(gated.changes.try_recv().is_err(), "(discarded): expected no change announced");
    }

    #[test]
    fn a_quick_unlock_is_applied_when_nothing_happened_during_the_prompt() {
        let gated = Gated::new();
        let outcome = gated.quick_unlock_during(|service| {
            // Reads only: the vault is still locked and the account answers.
            assert!(!service.state().is_unlocked());
        });
        assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
        assert!(gated.service.state().is_unlocked());
        assert_eq!(gated.changes.try_recv(), Ok(VaultChange::Unlocked));
    }

    #[test]
    fn a_logout_during_the_prompt_discards_the_answer() {
        let gated = Gated::new();
        let outcome = gated.quick_unlock_during(|service| {
            service.logout().unwrap();
        });
        assert!(matches!(outcome, Err(QuickUnlockFailure::Superseded(_))), "{outcome:?}");
        assert!(!gated.service.state().is_unlocked());
        assert!(
            !gated.changes.try_iter().any(|change| change == VaultChange::Unlocked),
            "(discarded): expected no unlock announced"
        );
    }

    /// Regression: another unlock got there while the prompt was open. That is not a
    /// failure, and not announced twice.
    #[test]
    fn a_vault_unlocked_by_the_password_during_the_prompt_is_not_a_failure() {
        let gated = Gated::new();
        let outcome = gated.quick_unlock_during(|service| {
            service.prove_password(MASTER_PASSWORD).unwrap();
        });
        assert_eq!(outcome, Ok(QuickUnlockOutcome::AlreadyUnlocked));
        assert!(gated.service.state().is_unlocked());
        let announced: Vec<_> = gated.changes.try_iter().collect();
        assert_eq!(announced, [VaultChange::Unlocked], "(announcements): expected exactly one");
    }

    #[test]
    fn disabling_during_the_prompt_discards_the_answer() {
        let gated = Gated::new();
        let outcome = gated.quick_unlock_during(|service| {
            service.disable_quick_unlock(&*gated.provider).unwrap();
        });
        assert!(matches!(outcome, Err(QuickUnlockFailure::Superseded(_))), "{outcome:?}");
        assert!(!gated.service.state().is_unlocked());
    }

    #[test]
    fn an_enrolment_does_not_hold_the_account_and_a_lock_during_it_discards_it() {
        let (provider, _opened, _answer) = GatedProvider::new();
        let provider = Arc::new(provider);
        let (service, _changes) = service(FakeVaultAccount::locked());
        service.prove_password(MASTER_PASSWORD).unwrap();
        // The enrolment's prompt is the provider's `enrol`, which the gate does not hold;
        // the account's own start and finish are what the lock lands between.
        let enrol = quick_unlocking(service.account().as_mut())
            .unwrap()
            .start_enable_quick_unlock()
            .unwrap();
        // The account is free while the enrolment runs.
        assert!(service.state().is_unlocked());
        let enrolled = (enrol.enrol)(MASTER_PASSWORD, &*provider, &quick_context()).unwrap();
        service.lock("test");
        let finished = quick_unlocking(service.account().as_mut())
            .unwrap()
            .finish_enable_quick_unlock(enrolled);
        assert!(matches!(finished, Err(QuickUnlockFailure::Superseded(_))), "{finished:?}");
        assert_eq!(
            service.quick_unlock_status(&QuickUnlockLimits::default()),
            Ok(QuickUnlockStatus::NotEnrolled)
        );
    }

    #[test]
    fn a_quick_unlock_of_an_unlocked_vault_is_left_alone() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let (service, changes) = enrolled_service(FakeVaultAccount::locked(), &provider);
        service.prove_password(MASTER_PASSWORD).unwrap();
        let _ = changes.try_recv();
        let derived = provider.derives();
        assert_eq!(
            service.quick_unlock(&provider, &QuickUnlockLimits::default(), &quick_context()),
            Ok(QuickUnlockOutcome::AlreadyUnlocked)
        );
        assert_eq!(provider.derives(), derived, "(prompt): expected none for an unlocked vault");
        assert!(changes.try_recv().is_err());
    }
    #[test]
    fn quick_unlock_is_turned_on_with_the_password_and_off_by_itself() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let (service, _changes) = service(FakeVaultAccount::locked());
        let limits = QuickUnlockLimits::default();
        assert_eq!(service.quick_unlock_status(&limits), Ok(QuickUnlockStatus::NotEnrolled));
        assert_eq!(
            service.enable_quick_unlock("wrong", &provider, &quick_context()),
            Err(QuickUnlockFailure::WrongPassword)
        );
        assert_eq!(provider.enrols(), 0, "(wrong password): expected the provider not asked");
        service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
        service.disable_quick_unlock(&provider).unwrap();
        assert_eq!(provider.forgets(), 1);
        assert_eq!(service.quick_unlock_status(&limits), Ok(QuickUnlockStatus::NotEnrolled));
    }

    /// A service whose account derives typed passwords through a [`BlockingKdf`].
    struct Deriving {
        service: Arc<VaultService>,
        changes: mpsc::Receiver<VaultChange>,
        kdf: Arc<BlockingKdf>,
    }

    impl Deriving {
        fn of(account: FakeVaultAccount) -> Self {
            let kdf = Arc::new(BlockingKdf::default());
            let (service, changes) = service(account.with_blocking_kdf(&kdf));
            Self { service, changes, kdf }
        }

        /// A vault with one key: locked, where a password unlocks, or `unlocked`, where it
        /// is checked.
        fn with_a_key(unlocked: bool) -> Self {
            let account = FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy());
            Self::of(if unlocked { account.already_unlocked() } else { account })
        }

        /// Proves `password` on another thread, lets `during` act on the service while the
        /// key is being derived, then lets the derivation finish.
        fn prove_during(
            &self,
            password: &str,
            during: impl Fn(&VaultService),
        ) -> Result<(), VaultError> {
            self.prove_through(password, &[&during])
        }

        /// As [`Deriving::prove_during`], with one of `rounds` for each derivation the
        /// proof is expected to run. Any beyond them runs through.
        fn prove_through(
            &self,
            password: &str,
            rounds: &[&dyn Fn(&VaultService)],
        ) -> Result<(), VaultError> {
            let service = &self.service;
            std::thread::scope(|scope| {
                let proving = scope.spawn(move || service.prove_password(password));
                for (round, during) in (1..).zip(rounds) {
                    self.kdf.wait_for_start(round);
                    during(service);
                    if round as usize == rounds.len() {
                        self.kdf.let_all_finish();
                    } else {
                        self.kdf.let_one_finish();
                    }
                }
                proving.join().unwrap()
            })
        }

        /// What a proof that went through leaves behind: the password proved, the vault
        /// marked used since `last_used`, and no derived key kept.
        fn assert_proved(&self, last_used: Instant) {
            assert_eq!(self.kdf.keys_held(), 0, "(proved): expected every derived key dropped");
            assert!(self.service.password_proved_since_start(), "(proved): expected a proof");
            assert!(self.service.last_used() > last_used, "(proved): expected the vault used");
        }

        /// How often the unlock was announced since last asked.
        fn unlocks_announced(&self) -> usize {
            self.changes.try_iter().filter(|change| *change == VaultChange::Unlocked).count()
        }

        /// Signs with the key of [`Deriving::with_a_key`], as far as the vault goes.
        fn key_for_signing(service: &VaultService) -> Result<(), UnlockError> {
            let public =
                PublicKeyInfo::from_openssh_line(&fixture("id_ed25519_plain.pub")).unwrap();
            service.private_key("item-1", &public.blob).map(drop)
        }

        /// What a proof that was thrown away leaves behind: no key, nothing recorded as
        /// proved or used since `last_used`, no unlock announced.
        fn assert_nothing_proved(&self, last_used: Instant) {
            assert_eq!(self.kdf.keys_held(), 0, "(thrown away): expected the derived key dropped");
            assert!(
                !self.service.password_proved_since_start(),
                "(thrown away): expected no password proved | received: one"
            );
            assert_eq!(self.service.last_used(), last_used, "(thrown away): expected no use");
            let announced: Vec<_> = self.changes.try_iter().collect();
            assert!(
                !announced.contains(&VaultChange::Unlocked),
                "(thrown away): expected no unlock announced | received: {announced:?}"
            );
        }
    }

    /// The refusal of a derivation whose vault was not left as it was, naming `because`.
    #[track_caller]
    fn assert_superseded(proved: Result<(), VaultError>, because: &str) {
        assert!(
            matches!(&proved, Err(VaultError::Unavailable(reason))
                if reason.starts_with("(password result)") && reason.contains(because)),
            "(password result): expected it refused for {because:?} | received: {proved:?}"
        );
    }

    #[test]
    fn the_state_the_keys_and_signatures_answer_while_a_password_is_derived() {
        for unlocked in [false, true] {
            let deriving = Deriving::with_a_key(unlocked);
            let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
                // Asked first: a derivation that held the account would hang what follows.
                assert!(
                    service.account.try_lock().is_ok(),
                    "(unlocked: {unlocked}): expected the account free during the KDF | \
                     received: held"
                );
                assert_eq!(service.state().is_unlocked(), unlocked);
                assert_eq!(service.ssh_keys().len(), 1);
                if unlocked {
                    let signed = Deriving::key_for_signing(service);
                    assert!(signed.is_ok(), "(signature during a check): received: {signed:?}");
                }
            });
            assert_eq!(proved, Ok(()), "(unlocked: {unlocked})");
            assert!(deriving.service.state().is_unlocked());
        }
    }

    #[test]
    fn a_lock_asked_for_while_a_password_is_derived_wins() {
        for unlocked in [false, true] {
            let deriving = Deriving::with_a_key(unlocked);
            let last_used = deriving.service.last_used();
            let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
                assert_eq!(service.lock("test"), unlocked, "(lock during the KDF)");
            });
            assert_superseded(proved, "a lock request");
            assert!(!deriving.service.state().is_unlocked(), "(unlocked: {unlocked})");
            assert!(Deriving::key_for_signing(&deriving.service).is_err(), "no key is served");
            deriving.assert_nothing_proved(last_used);
        }
    }

    #[test]
    fn a_logout_asked_for_while_a_password_is_derived_wins() {
        for unlocked in [false, true] {
            let deriving = Deriving::with_a_key(unlocked);
            let last_used = deriving.service.last_used();
            let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
                service.logout().unwrap();
            });
            assert_superseded(proved, "a logout or a login");
            assert_eq!(deriving.service.state(), VaultState::LoggedOut { reason: None });
            assert!(deriving.service.ssh_keys().is_empty(), "(logged out): expected no key");
            assert!(Deriving::key_for_signing(&deriving.service).is_err(), "no key is served");
            assert_eq!(deriving.kdf.started(), 1, "(logged out): expected no further derivation");
            deriving.assert_nothing_proved(last_used);
        }
    }

    #[test]
    fn a_password_checked_across_a_sync_is_derived_again_and_proved_once() {
        let deriving = Deriving::with_a_key(true);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_through(
            MASTER_PASSWORD,
            &[&|service| service.sync().unwrap(), &|service| {
                assert!(service.account.try_lock().is_ok(), "(again): expected the account free");
                assert!(!service.password_proved_since_start(), "(again): expected no proof yet");
            }],
        );
        assert_eq!(proved, Ok(()));
        assert_eq!(deriving.kdf.started(), 2, "(derivations)");
        deriving.assert_proved(last_used);
        assert_eq!(deriving.unlocks_announced(), 0, "a check unlocks nothing");
    }

    /// Turning quick unlock off changes a locked account.
    #[test]
    fn an_unlock_across_a_change_that_leaves_the_vault_locked_is_derived_again() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let deriving = Deriving::with_a_key(false);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_through(
            MASTER_PASSWORD,
            &[&|service| service.disable_quick_unlock(&provider).unwrap(), &|service| {
                assert!(!service.state().is_unlocked(), "(again): expected it still locked");
            }],
        );
        assert_eq!(proved, Ok(()));
        assert_eq!(deriving.kdf.started(), 2, "(derivations)");
        assert!(deriving.service.state().is_unlocked());
        deriving.assert_proved(last_used);
        assert_eq!(deriving.unlocks_announced(), 1, "(announcements)");
    }

    #[test]
    fn an_unlock_that_another_unlock_beat_ends_as_a_check() {
        for synced_too in [false, true] {
            let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
            let deriving = Deriving::with_a_key(false);
            let service = &deriving.service;
            service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
            let used_by_quick_unlock = std::cell::Cell::new(service.last_used());
            let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
                // Asked for the first derivation only: the check after it finds nothing
                // to do.
                if service.state().is_unlocked() {
                    return;
                }
                let limits = QuickUnlockLimits::default();
                let outcome = service.quick_unlock(&provider, &limits, &quick_context());
                assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
                if synced_too {
                    service.sync().unwrap();
                }
                used_by_quick_unlock.set(service.last_used());
            });
            assert_eq!(proved, Ok(()), "(synced too: {synced_too})");
            assert_eq!(deriving.kdf.started(), 2, "(synced too: {synced_too}): derivations");
            assert!(deriving.service.state().is_unlocked());
            deriving.assert_proved(used_by_quick_unlock.get());
            assert_eq!(deriving.unlocks_announced(), 1, "(announcements): the quick unlock's");
        }
    }

    #[test]
    fn a_wrong_password_is_judged_by_the_derivation_whose_account_did_not_change() {
        let deriving = Deriving::with_a_key(true);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_through("wrong", &[&|service| service.sync().unwrap()]);
        assert_eq!(proved, Err(VaultError::WrongPassword));
        assert_eq!(deriving.kdf.started(), 2, "(derivations)");
        deriving.assert_nothing_proved(last_used);
    }

    #[test]
    fn a_vault_that_changes_under_every_derivation_is_reported_after_the_last() {
        let sync = |service: &VaultService| service.sync().unwrap();
        let deriving = Deriving::with_a_key(true);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_through(MASTER_PASSWORD, &[&sync, &sync, &sync]);
        assert_eq!(proved, Err(password_superseded("the account changed since")));
        assert_eq!(deriving.kdf.started(), PASSWORD_ROUNDS, "(derivations)");
        assert!(deriving.service.state().is_unlocked(), "a refused check locks nothing");
        deriving.assert_nothing_proved(last_used);

        // The last derivation still counts.
        let deriving = Deriving::with_a_key(true);
        let proved = deriving.prove_through(MASTER_PASSWORD, &[&sync, &sync, &|_| {}]);
        assert_eq!(proved, Ok(()));
    }

    #[test]
    fn a_lock_or_a_logout_during_a_later_derivation_still_wins() {
        for (unlocked, logout) in [(false, false), (false, true), (true, false), (true, true)] {
            let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
            let deriving = Deriving::with_a_key(unlocked);
            let last_used = deriving.service.last_used();
            let proved = deriving.prove_through(
                MASTER_PASSWORD,
                &[
                    &|service| {
                        if unlocked {
                            service.sync().unwrap();
                        } else {
                            service.disable_quick_unlock(&provider).unwrap();
                        }
                    },
                    &|service| {
                        if logout {
                            service.logout().unwrap();
                        } else {
                            service.lock("test");
                        }
                    },
                ],
            );
            assert_superseded(
                proved,
                if logout { "a logout or a login" } else { "a lock request" },
            );
            assert_eq!(deriving.kdf.started(), 2, "(unlocked: {unlocked}, logout: {logout})");
            assert!(!deriving.service.state().is_unlocked());
            assert!(Deriving::key_for_signing(&deriving.service).is_err(), "no key is served");
            deriving.assert_nothing_proved(last_used);
        }
    }

    #[test]
    fn a_password_is_never_derived_against_the_account_of_a_later_login() {
        for (unlocked, later) in [(false, false), (false, true), (true, false), (true, true)] {
            let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
            let deriving = Deriving::with_a_key(unlocked);
            let change = |service: &VaultService| {
                if unlocked {
                    service.sync().unwrap();
                } else {
                    service.disable_quick_unlock(&provider).unwrap();
                }
            };
            let relogin = |service: &VaultService| {
                service.logout().unwrap();
                service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
            };
            let rounds: &[&dyn Fn(&VaultService)] =
                if later { &[&change, &relogin] } else { &[&relogin] };
            let proved = deriving.prove_through(MASTER_PASSWORD, rounds);
            assert_superseded(proved, "a logout or a login");
            assert_eq!(
                deriving.kdf.started(),
                1 + u32::from(later),
                "(unlocked: {unlocked}): expected no derivation against the new account"
            );
            assert!(deriving.service.state().is_unlocked(), "the login's unlock stands");
            assert_eq!(deriving.kdf.keys_held(), 0);
        }
    }

    /// Without a logout first: the login of an account whose session the server ended.
    #[test]
    fn a_login_during_a_derivation_ends_the_proof() {
        for unlocked in [false, true] {
            let account = FakeVaultAccount::locked().with_login_required();
            let deriving =
                Deriving::of(if unlocked { account.already_unlocked() } else { account });
            let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
                service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
            });
            assert_superseded(proved, "a logout or a login");
            assert_eq!(deriving.kdf.started(), 1, "(unlocked: {unlocked}): derivations");
        }
    }

    /// The account's own lock, as after a sync that found the server ended the session:
    /// nobody asked for it, and the proof does not undo it.
    #[test]
    fn a_vault_that_locked_itself_is_not_unlocked_by_the_proof() {
        let deriving = Deriving::with_a_key(true);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| service.account().lock());
        assert_superseded(proved, "locked itself");
        assert!(!deriving.service.state().is_unlocked());
        assert_eq!(deriving.kdf.started(), 1, "(check): derivations");
        deriving.assert_nothing_proved(last_used);

        // An unlock that another unlock beat, before that sync.
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let deriving = Deriving::of(account);
        deriving.service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
        let used_by_quick_unlock = std::cell::Cell::new(deriving.service.last_used());
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
            let limits = QuickUnlockLimits::default();
            let outcome = service.quick_unlock(&provider, &limits, &quick_context());
            assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
            used_by_quick_unlock.set(service.last_used());
            server.fail_syncs_with(Some(SyncError::LoginRequired("session ended".into())));
            assert!(service.sync().is_err());
            service.account().lock();
        });
        assert_superseded(proved, "locked itself");
        assert!(!deriving.service.state().is_unlocked());
        assert_eq!(deriving.kdf.started(), 1, "(unlock): derivations");
        assert_eq!(deriving.service.last_used(), used_by_quick_unlock.get(), "(refused): use");

        // The same with a sync that locks without asking for a login.
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let deriving = Deriving::of(account);
        deriving.service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
            let limits = QuickUnlockLimits::default();
            let outcome = service.quick_unlock(&provider, &limits, &quick_context());
            assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
            server.change_account_keys_at_next_sync();
            assert!(service.sync().is_err());
        });
        assert_superseded(proved, "locked itself");
        assert_eq!(
            deriving.service.state(),
            VaultState::Locked { email: "ana@example.com".into(), login_required: false }
        );
        assert_eq!(deriving.kdf.started(), 1, "(no login required): derivations");
    }

    #[test]
    fn a_lock_asked_for_while_a_proof_waits_for_the_turn_ends_it() {
        let deriving = Deriving::with_a_key(false);
        let (service, kdf) = (&deriving.service, &deriving.kdf);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| service.prove_password(MASTER_PASSWORD));
            kdf.wait_for_start(1);
            let queued = scope.spawn(|| service.prove_password(MASTER_PASSWORD));
            let deadline = Instant::now() + BlockingKdf::HANG_GUARD;
            while service.password_turn_arrivals.load(Ordering::Relaxed) < 2 {
                assert!(Instant::now() < deadline, "(queued proof): expected it at the turn");
                std::thread::yield_now();
            }
            service.lock("test");
            kdf.let_all_finish();
            assert_superseded(first.join().unwrap(), "a lock request");
            assert_superseded(queued.join().unwrap(), "a lock request");
        });
        assert!(!service.state().is_unlocked());
        assert_eq!(kdf.started(), 1, "(queued proof): expected no derivation of its own");
    }

    #[test]
    fn a_password_is_proved_and_announced_only_once_its_derivation_is_applied() {
        let deriving = Deriving::with_a_key(false);
        let last_used = deriving.service.last_used();
        let wrong = deriving.prove_during("wrong", |_| {});
        assert_eq!(wrong, Err(VaultError::WrongPassword));
        deriving.assert_nothing_proved(last_used);

        let deriving = Deriving::with_a_key(false);
        let last_used = deriving.service.last_used();
        let right = deriving.prove_during(MASTER_PASSWORD, |service| {
            assert!(!service.password_proved_since_start());
            assert_eq!(service.last_used(), last_used);
        });
        assert_eq!(right, Ok(()));
        assert!(deriving.service.password_proved_since_start());
        assert!(deriving.service.last_used() > last_used, "expected the vault marked used");
        assert_eq!(deriving.changes.try_recv(), Ok(VaultChange::Unlocked));
        assert_eq!(deriving.kdf.keys_held(), 0);
    }

    #[test]
    fn one_password_is_derived_at_a_time() {
        let deriving = Deriving::with_a_key(false);
        let (service, kdf) = (&deriving.service, &deriving.kdf);
        let turn_is_held = || service.password_turn.try_lock().is_err();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| service.prove_password(MASTER_PASSWORD));
            kdf.wait_for_start(1);
            assert!(turn_is_held(), "(first): expected the turn held during its KDF");
            // It waits for the first, then finds the vault unlocked and checks.
            let second = scope.spawn(|| service.prove_password("wrong"));
            kdf.let_one_finish();
            assert_eq!(first.join().unwrap(), Ok(()));
            kdf.wait_for_start(2);
            assert!(turn_is_held(), "(second): expected the turn held during its KDF");
            kdf.let_one_finish();
            assert_eq!(second.join().unwrap(), Err(VaultError::WrongPassword));
        });
        assert_eq!(kdf.most_at_once(), 1, "(derivations at once)");
    }

    #[test]
    fn a_key_is_derived_from_the_password_with_the_account_free() {
        let deriving = Deriving::with_a_key(true);
        let (service, kdf) = (&deriving.service, &deriving.kdf);
        std::thread::scope(|scope| {
            let derived = scope.spawn(|| service.derived_key_for_password(MASTER_PASSWORD, b"l"));
            kdf.wait_for_start(1);
            assert!(
                service.password_turn.try_lock().is_err(),
                "(derived key): expected the turn held during its KDF"
            );
            assert!(
                service.account.try_lock().is_ok(),
                "(derived key): expected the account free during its KDF"
            );
            kdf.let_one_finish();
            assert!(derived.join().unwrap().is_ok());
        });
    }

    #[test]
    fn a_lock_during_the_derivation_of_a_key_throws_the_key_away() {
        let deriving = Deriving::with_a_key(true);
        let (service, kdf) = (&deriving.service, &deriving.kdf);
        std::thread::scope(|scope| {
            let derived = scope.spawn(|| service.derived_key_for_password(MASTER_PASSWORD, b"l"));
            kdf.wait_for_start(1);
            assert!(service.lock("test"));
            kdf.let_one_finish();
            let received = derived.join().unwrap().map(|_| "a key");
            assert!(
                matches!(&received, Err(VaultError::Unavailable(reason))
                    if reason.contains("try again")),
                "(lock during the KDF): expected the key thrown away | received: {received:?}"
            );
        });
    }

    #[test]
    fn a_source_that_derives_nothing_for_a_check_answers_it_under_the_account() {
        let service = read_only_service();
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert!(service.account().start_password_check().is_none());
        assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
        service.prove_password(MASTER_PASSWORD).unwrap();
        // It started no derivation, so none is its own to finish.
        let foreign = service.account().finish_password_check(DerivedPassword::new(()));
        assert_eq!(foreign, Err(foreign_derivation().into()));
    }

    #[test]
    fn a_derivation_of_another_kind_of_account_is_not_applied() {
        let mut account = FakeVaultAccount::locked();
        let foreign = account.finish_unlock(DerivedPassword::new(()));
        assert_eq!(foreign, Err(foreign_derivation().into()));
        assert!(!account.state().is_unlocked());
    }

    #[test]
    fn a_finish_error_keeps_its_text_as_a_vault_error() {
        let superseded = PasswordFinishError::Superseded("what happened".to_owned());
        assert_eq!(VaultError::from(superseded), password_superseded("what happened"));
        let refused = PasswordFinishError::from(VaultError::WrongPassword);
        assert_eq!(VaultError::from(refused), VaultError::WrongPassword);
    }

    /// A vault that is only unlocked and read, as a database file is: every answer comes
    /// from the fake account inside, and no capability is handed out.
    pub(crate) struct ReadOnlyFakeAccount {
        account: FakeVaultAccount,
        /// With one, the account syncs by itself as a watched file does.
        watch: Option<Arc<FakeNewerCopyWatch>>,
    }

    impl ReadOnlyFakeAccount {
        pub(crate) fn new(account: FakeVaultAccount) -> Self {
            Self { account, watch: None }
        }

        /// The same vault, which `watch` says when to read again.
        pub(crate) fn watched_by(mut self, watch: &Arc<FakeNewerCopyWatch>) -> Self {
            self.watch = Some(Arc::clone(watch));
            self
        }
    }

    /// A [`NewerCopyWatch`] a test sets: it reports a newer copy once each time one is
    /// announced, and counts how often it was asked.
    #[derive(Debug, Default)]
    pub(crate) struct FakeNewerCopyWatch {
        newer: AtomicBool,
        looks: AtomicU32,
    }

    impl FakeNewerCopyWatch {
        pub(crate) fn announce_a_newer_copy(&self) {
            self.newer.store(true, Ordering::Relaxed);
        }

        pub(crate) fn looks(&self) -> u32 {
            self.looks.load(Ordering::Relaxed)
        }
    }

    impl NewerCopyWatch for FakeNewerCopyWatch {
        fn has_newer_copy(&self) -> bool {
            self.looks.fetch_add(1, Ordering::Relaxed);
            self.newer.swap(false, Ordering::Relaxed)
        }
    }

    impl VaultSync for ReadOnlyFakeAccount {
        fn last_sync(&self) -> Option<u64> {
            self.account.last_sync()
        }

        fn start_sync(&mut self) -> Result<VaultFetch, SyncError> {
            self.account.start_sync()
        }

        fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError> {
            self.account.finish_sync(fetched)
        }

        fn newer_copy_watch(&self) -> Option<Arc<dyn NewerCopyWatch>> {
            self.watch.clone().map(|watch| watch as Arc<dyn NewerCopyWatch>)
        }
    }

    impl VaultAccount for ReadOnlyFakeAccount {
        fn state(&self) -> VaultState {
            self.account.state()
        }

        fn ssh_keys(&self) -> Vec<VaultSshKey> {
            self.account.ssh_keys()
        }

        fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError> {
            self.account.start_unlock()
        }

        fn finish_unlock(
            &mut self,
            derived: DerivedPassword,
        ) -> Result<Vec<VaultWarning>, PasswordFinishError> {
            self.account.finish_unlock(derived)
        }

        fn verify_password(&self, password: &str) -> Result<(), VaultError> {
            self.account.verify_password(password)
        }

        fn lock(&mut self) {
            self.account.lock();
        }

        fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
            self.account.ssh_private_key(item_id)
        }

        fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
            self.account.items()
        }

        fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
            self.account.trashed_items()
        }

        fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
            self.account.trashed_ssh_key(item_id)
        }

        fn reveal(
            &self,
            item_id: &str,
            field: SecretField,
            unix_seconds: u64,
        ) -> Result<Option<RevealedSecret>, VaultError> {
            self.account.reveal(item_id, field, unix_seconds)
        }

        fn sync_capability(&mut self) -> Option<&mut dyn VaultSync> {
            self.watch.is_some().then_some(self as &mut dyn VaultSync)
        }
    }

    fn read_only_service() -> Arc<VaultService> {
        let (changed, _changes) = mpsc::channel();
        VaultService::new(Box::new(ReadOnlyFakeAccount::new(FakeVaultAccount::locked())), changed)
    }

    #[test]
    fn warnings_that_hold_follow_the_latest_report_and_notices_last_until_a_lock() {
        let weak = VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() };
        let weakened = VaultWarning::KdfWeakened { before: "a".into(), now: "b".into() };
        let mut kept = KeptWarnings::default();
        kept.take(vec![weak.clone(), weakened.clone(), VaultWarning::KdfChanged]);
        assert_eq!(kept.list(), [weak.clone(), weakened.clone(), VaultWarning::KdfChanged]);
        // A report that repeats a notice does not double it; one without the weakness
        // says the weakness is gone.
        kept.take(vec![VaultWarning::KdfChanged]);
        assert_eq!(kept.list(), [weakened, VaultWarning::KdfChanged]);
        kept.take(vec![weak.clone()]);
        kept.locked();
        assert_eq!(kept.list(), [weak]);
    }

    #[test]
    fn a_source_that_is_watched_syncs_by_itself_and_offers_no_sync() {
        let watch = Arc::new(FakeNewerCopyWatch::default());
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let (changed, _changes) = mpsc::channel();
        let service = VaultService::new(
            Box::new(ReadOnlyFakeAccount::new(account).watched_by(&watch)),
            changed,
        );

        assert!(!service.capabilities().sync, "(capabilities): expected no sync to ask for");
        let held = service.newer_copy_watch().expect("the watch of the account");
        assert!(!held.has_newer_copy());
        watch.announce_a_newer_copy();
        assert!(held.has_newer_copy());
        assert!(!held.has_newer_copy(), "(watch): expected one change reported once");

        // The sync itself is the account's, as for any source.
        service.prove_password(MASTER_PASSWORD).unwrap();
        service.sync().unwrap();
        assert_eq!(server.fetches(), 1);
        assert!(read_only_service().newer_copy_watch().is_none());
    }

    #[test]
    fn a_service_reports_the_capabilities_of_its_account() {
        let (changed, _changes) = mpsc::channel();
        let full = VaultService::new(Box::new(FakeVaultAccount::locked()), changed);
        assert_eq!(
            full.capabilities(),
            VaultCapabilities {
                login: true,
                sync: true,
                write: true,
                quick_unlock: true,
                key_change: false
            }
        );
        assert_eq!(
            read_only_service().capabilities(),
            VaultCapabilities {
                login: false,
                sync: false,
                write: false,
                quick_unlock: false,
                key_change: false
            }
        );
    }

    #[test]
    fn an_account_without_quick_unlock_refuses_it() {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let service = read_only_service();
        let refused =
            service.quick_unlock(&provider, &QuickUnlockLimits::default(), &quick_context());
        assert_eq!(
            refused,
            Err(QuickUnlockFailure::Unavailable(
                "(quick unlock): expected a vault that supports it | received: this vault".into()
            ))
        );
        assert_eq!(provider.derives(), 0);
        assert_eq!(
            service.start_enable_quick_unlock().map(|_| ()),
            Err(QuickUnlockFailure::Unavailable(
                "(quick unlock): expected a vault that supports it | received: this vault".into()
            ))
        );
        assert_eq!(
            service.quick_unlock_status(&QuickUnlockLimits::default()),
            Ok(QuickUnlockStatus::NotEnrolled)
        );
        assert!(service.disable_quick_unlock(&provider).is_ok());
        assert_eq!(service.quick_unlock_credential(), None);
    }

    #[test]
    fn an_account_without_a_login_refuses_to_log_in_and_out() {
        let service = read_only_service();
        let no_login = "(vault login): expected a vault with an account on a server | received: \
                        one that has none, such as a database file; unlock it instead";
        assert_eq!(
            service.login("ana@example.com", MASTER_PASSWORD, None, false),
            Err(LoginError::Unavailable(no_login.into()))
        );
        assert_eq!(
            service.send_login_email("ana@example.com", MASTER_PASSWORD, false),
            Err(LoginError::Unavailable(no_login.into()))
        );
        assert_eq!(service.logout(), Err(VaultError::Unavailable(no_login.into())));
        assert_eq!(service.login_method(), None);
        // The password still opens it: unlocking is not a login.
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert!(service.state().is_unlocked());
    }

    #[test]
    fn a_vault_that_is_written_but_is_no_database_refuses_what_only_a_database_takes() {
        let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
        let refused = |text: &str| WriteError::Refused(text.to_owned());
        let trash = refused(
            "(vault trash): expected a KeePass database, whose recycle bin is emptied from here \
             | received: a vault whose trash is not emptied from here",
        );
        let history = refused(
            "(vault history): expected a KeePass database, whose entries keep earlier versions \
             | received: a vault whose item history is not read or changed from here",
        );
        let settings = refused(
            "(database settings): expected a KeePass database, whose key derivation, cipher and \
             limits are set here | received: a vault whose settings are not changed from here",
        );
        assert_eq!(service.write(&PlannedWrite::EmptyTrash).map(|_| ()), Err(trash));
        assert_eq!(service.history("item-1").map(|_| ()), Err(history));
        let deletion = refused(
            "(vault delete): expected a KeePass database, which is deleted from for good here | \
             received: a vault whose content is not deleted for good from here",
        );
        assert_eq!(service.deletion_digest(Deletion::RecycleBin, &[0; 32]), Err(deletion));
        assert_eq!(service.database_settings().map(|_| ()), Err(settings));
    }

    #[test]
    fn an_account_without_a_sync_or_writes_refuses_them() {
        let service = read_only_service();
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert_eq!(
            service.sync(),
            Err(SyncError::Unavailable(
                "(vault sync): expected a vault with a newer copy to bring | received: one that \
                 has no other copy"
                    .into()
            ))
        );
        assert_eq!(service.last_sync(), None);
        let read_only = "(vault write): expected a vault chaveiro changes | received: one it \
                         only reads; change it with the program that owns it";
        assert_eq!(
            service.write(&PlannedWrite::Trash { id: "item-1" }),
            Err(WriteError::Refused(read_only.into()))
        );
        assert_eq!(
            service.editable_item("item-1").map(|_| ()),
            Err(VaultError::Unavailable(read_only.into()))
        );
        // Refused locked too, before anything says "unlock first".
        service.lock("user");
        assert_eq!(
            service.write(&PlannedWrite::Trash { id: "item-1" }),
            Err(WriteError::Refused(read_only.into()))
        );
    }

    #[test]
    fn failures_of_quick_unlock_read_as_the_house_form() {
        for failure in [
            QuickUnlockFailure::WrongPassword,
            QuickUnlockFailure::Cancelled,
            QuickUnlockFailure::NotEnrolled,
        ] {
            let text = failure.to_string();
            assert!(!text.is_empty(), "{failure:?}");
        }
        assert_eq!(QuickUnlockFailure::Invalidated("why".into()).to_string(), "why");
        assert_eq!(QuickUnlockFailure::Unavailable("why".into()).to_string(), "why");
        assert_eq!(QuickUnlockFailure::Superseded("why".into()).to_string(), "why");
        assert!(QuickUnlockFailure::NotEnrolled.to_string().contains("): expected "));
        assert!(QuickUnlockFailure::Cancelled.to_string().contains(" | received: cancelled"));
    }

    #[test]
    fn states_read_as_a_line_for_the_log() {
        let cases = [
            (VaultState::LoggedOut { reason: None }, "logged out"),
            (
                VaultState::LoggedOut { reason: Some("the cache is gone".into()) },
                "logged out (the cache is gone)",
            ),
            (
                VaultState::Locked { email: "ana@example.com".into(), login_required: false },
                "locked, ana@example.com",
            ),
            (
                VaultState::Unlocked { email: "ana@example.com".into(), login_required: true },
                "unlocked, ana@example.com, needs a new login to sync",
            ),
        ];
        for (state, line) in cases {
            assert_eq!(state.to_string(), line);
        }
    }

    #[test]
    fn lock_announces_a_change_only_when_the_vault_was_unlocked() {
        let (service, changes) = service(FakeVaultAccount::locked());
        assert!(!service.lock("test"));
        assert!(changes.try_recv().is_err());

        service.prove_password(MASTER_PASSWORD).unwrap();
        let _ = changes.try_recv();
        assert!(service.lock("test"));
        assert_eq!(changes.try_recv(), Ok(VaultChange::Locked));
        assert!(!service.state().is_unlocked());
    }

    #[test]
    fn only_a_use_of_the_secrets_that_worked_counts_as_use() {
        let (service, _changes) =
            service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
        let loaded = load_vault_keys(&service, &config(SERVER), &[], None);
        let source = loaded.entries[0].source.private_key_source().unwrap();
        // Lets the clock move, so a later use reads as later.
        let used_after = |what: &str, since: Instant, uses: &dyn Fn()| {
            std::thread::sleep(Duration::from_millis(2));
            uses();
            let used = service.last_used();
            assert!(used > since, "({what}): expected it to count as use | received: not");
            used
        };
        let started = service.last_used();

        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
        assert!(source.ready().is_none());
        let _ = (service.state(), service.ssh_keys(), service.last_sync());
        assert_eq!(service.last_used(), started, "(nothing worked): expected no use counted");

        let unlocked = used_after("unlock", started, &|| {
            service.prove_password(MASTER_PASSWORD).unwrap();
        });
        let checked = used_after("password check", unlocked, &|| {
            service.prove_password(MASTER_PASSWORD).unwrap();
        });
        let signed = used_after("a key to sign with", checked, &|| {
            assert!(source.ready().is_some());
        });
        // A sync is the daemon's own doing.
        service.sync().unwrap();
        assert_eq!(service.last_used(), signed);
    }

    #[test]
    fn a_sync_brings_what_the_server_holds_and_announces_it() {
        let account = FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy());
        let server = account.server();
        let (service, changes) = service(account);
        service.prove_password(MASTER_PASSWORD).unwrap();
        let before = service.last_sync();
        server.hold_only_the_rsa_key("item-2", "backup", KeyPolicy::vault_default());
        while changes.try_recv().is_ok() {}

        service.sync().unwrap();

        let names: Vec<String> = service.ssh_keys().into_iter().map(|key| key.name).collect();
        assert_eq!(names, ["backup"]);
        assert_eq!(changes.try_recv(), Ok(VaultChange::Replaced));
        assert_eq!(service.sync_problem(), None);
        assert_eq!(service.last_sync(), before.map(|time| time + 60));
    }

    #[test]
    fn a_token_store_that_failed_at_open_is_the_sync_problem_until_a_sync_succeeds() {
        let problem = "(token store, api-key): expected the stored login to read back | \
                       received: busy";
        let account = FakeVaultAccount::locked()
            .with_key("item-1", "deploy", strict_policy())
            .with_token_store_problem(problem);
        let (service, _changes) = service(account);
        assert_eq!(
            service.sync_problem().as_deref(),
            Some(problem),
            "(sync problem at start): expected the store's error"
        );
        assert_eq!(service.login_method(), None, "(login method): expected unknown, not a guess");
        service.prove_password(MASTER_PASSWORD).unwrap();
        service.sync().unwrap();
        assert_eq!(service.sync_problem(), None, "(after a sync): expected no problem");
    }

    const KEYRING_PROBLEM: &str = "(secret service collection \"Login\"): expected it unlocked | \
                                   received: locked, and the provider would unlock it only \
                                   with a prompt";

    /// The tokens may be in a keyring this run could not use: an account that finds no
    /// session says so, until a login puts one in the store this run uses.
    #[test]
    fn a_login_wanted_while_the_keyring_was_passed_over_is_blamed_on_the_keyring_until_a_login() {
        let account = FakeVaultAccount::locked().with_login_required();
        let (service, _changes) = service(account);
        assert_eq!(service.keyring_problem(), None, "(before it is noted): expected none");

        service.note_keyring_problem(Some(KEYRING_PROBLEM.to_owned()));
        assert_eq!(
            service.keyring_problem().as_deref(),
            Some(KEYRING_PROBLEM),
            "(keyring problem of an account that needs a login)"
        );

        service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
        assert_eq!(service.keyring_problem(), None, "(after a login): expected none");
    }

    #[test]
    fn a_logout_forgets_the_keyring_problem() {
        let account = FakeVaultAccount::locked().with_login_required();
        let (service, _changes) = service(account);
        service.note_keyring_problem(Some(KEYRING_PROBLEM.to_owned()));
        service.logout().unwrap();
        assert_eq!(service.keyring_problem(), None, "(after a logout): expected none");
    }

    /// An account that found its tokens in the files has them: a login it wants later is
    /// the server's doing, whatever the keyring was at start.
    #[test]
    fn an_account_that_found_its_tokens_is_never_blamed_on_the_keyring() {
        let (service, _changes) = service(FakeVaultAccount::locked());
        service.note_keyring_problem(Some(KEYRING_PROBLEM.to_owned()));
        assert_eq!(
            service.keyring_problem(),
            None,
            "(keyring problem of an account that needs no login): expected none"
        );
    }

    #[test]
    fn the_account_is_free_while_a_sync_is_on_the_network() {
        let account = FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy());
        let server = account.server();
        let (service, changes) = service(account);
        service.prove_password(MASTER_PASSWORD).unwrap();
        while changes.try_recv().is_ok() {}

        let network = server.hold_the_network();
        let syncing = {
            let service = Arc::clone(&service);
            std::thread::spawn(move || service.sync())
        };
        while server.syncs_started() == 0 {
            std::thread::yield_now();
        }
        // A sync that kept the account would block these two until the server answered,
        // which it does not before the guard is dropped.
        assert!(service.state().is_unlocked());
        assert!(service.lock("test"));
        drop(network);

        // The vault it was for is locked now: nothing is applied, and nothing is wrong.
        let outcome = syncing.join().unwrap();
        assert!(matches!(outcome, Err(SyncError::Superseded(_))), "received: {outcome:?}");
        assert_eq!(service.sync_problem(), None);
        assert_eq!(changes.try_recv(), Ok(VaultChange::Locked));
        assert!(changes.try_recv().is_err(), "(late sync): expected no change announced");
    }

    /// An unlocked account holding login `login-1`, GitHub, with password `hunter2`, and
    /// the service around it with its announcements drained.
    fn service_with_a_login()
    -> (Arc<VaultService>, mpsc::Receiver<VaultChange>, Arc<FakeVaultServer>) {
        let account = FakeVaultAccount::locked()
            .already_unlocked()
            .with_item_of(login_item("login-1", "GitHub"), &[(SecretField::Password, "hunter2")]);
        let server = account.server();
        let (service, changes) = service(account);
        (service, changes, server)
    }

    fn new_login(name: &str) -> LoginItem {
        LoginItem {
            name: name.into(),
            password: Some(Zeroizing::new("correct horse".into())),
            ..LoginItem::default()
        }
    }

    #[test]
    fn a_created_login_is_listed_once_the_write_syncs() {
        let (service, changes, server) = service_with_a_login();
        let login = new_login("Mail");

        let written = service.write(&PlannedWrite::Create(&EditableItem::Login(login))).unwrap();

        assert_eq!(written, Written { item_id: "new-login-1".into(), sync_problem: None });
        assert_eq!(server.writes(), ["create Mail"]);
        let names: Vec<String> =
            service.items().unwrap().into_iter().map(|item| item.name).collect();
        assert_eq!(names, ["GitHub", "Mail"]);
        assert_eq!(changes.try_recv(), Ok(VaultChange::Replaced));
    }

    #[test]
    fn an_edit_starts_from_the_item_as_the_account_holds_it() {
        let (service, _changes, server) = service_with_a_login();
        let change = |item: EditableItem| match item {
            EditableItem::Login(mut item) => {
                item.username = Some("ana.new".into());
                Ok(EditableItem::Login(item))
            }
            other => Ok(other),
        };

        service.write(&PlannedWrite::Edit { id: "login-1", change: &change }).unwrap();

        let sent = server.written_login("login-1").unwrap();
        assert_eq!(sent.username.as_deref(), Some("ana.new"));
        assert_eq!(
            sent.password.as_deref().map(String::as_str),
            Some("hunter2"),
            "(edit of the user name): expected the password kept"
        );
    }

    #[test]
    fn a_failed_write_changes_nothing_on_the_device_and_says_why() {
        type FailWrites = fn(&FakeVaultServer);
        let cases: [(FailWrites, &str); 3] = [
            (FakeVaultServer::answer_writes_with_a_conflict, "Conflict"),
            (FakeVaultServer::answer_writes_as_item_missing, "ItemMissing"),
            (FakeVaultServer::refuse_writes, "Refused"),
        ];
        for (fail, kind) in cases {
            let (service, changes, server) = service_with_a_login();
            fail(&server);

            let error = service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap_err();

            assert!(
                format!("{error:?}").starts_with(kind),
                "(expected {kind}) received: {error:?}"
            );
            assert_eq!(server.writes(), Vec::<String>::new());
            assert_eq!(service.items().unwrap().len(), 1, "({kind}): expected the item kept");
            assert_eq!(service.sync_problem(), None);
            assert!(changes.try_recv().is_err(), "({kind}): expected no change announced");
        }
    }

    #[test]
    fn a_checked_trash_syncs_first_and_keeps_other_writes_out_until_it_is_done() {
        let (service, _changes, server) = service_with_a_login();
        let syncs_before = server.syncs_started();
        let (done, finished) = mpsc::channel();
        std::thread::scope(|scope| {
            let unchanged = || {
                assert_eq!(
                    server.syncs_started(),
                    syncs_before + 1,
                    "(checked trash): expected a sync before the check"
                );
                // A write of the same vault, started during the check, waits for the turn.
                let done = done.clone();
                let service = &service;
                scope.spawn(move || {
                    let keep = |item: EditableItem| Ok(item);
                    let edit = service.write(&PlannedWrite::Edit { id: "login-1", change: &keep });
                    done.send(edit.map(|_| ())).unwrap();
                });
                assert!(
                    finished.recv_timeout(Duration::from_millis(300)).is_err(),
                    "(checked trash): expected the other write to wait for the trash"
                );
                Ok(())
            };
            let trashed = service.trash_if_unchanged("login-1", &unchanged);
            assert!(trashed.is_ok(), "(checked trash): received: {trashed:?}");
        });
        // The edit came after: the item it edits is gone by then.
        let edit = finished.recv().unwrap();
        assert!(
            matches!(&edit, Err(WriteError::ItemMissing(_))),
            "(edit after the trash): expected ItemMissing | received: {edit:?}"
        );
        assert_eq!(server.writes(), ["trash login-1"]);
    }

    #[test]
    fn a_checked_trash_that_finds_a_change_writes_nothing() {
        let (service, _changes, server) = service_with_a_login();
        let changed =
            || Err(CheckedTrashError::Changed("its content differs from what was copied".into()));
        let trashed = service.trash_if_unchanged("login-1", &changed);
        assert!(
            matches!(&trashed, Err(CheckedTrashError::Changed(reason)) if reason.contains("differs")),
            "(changed): expected Changed with the check's words | received: {trashed:?}"
        );
        assert!(server.writes().is_empty(), "(changed): expected nothing written");
    }

    #[test]
    fn a_checked_write_syncs_first_and_writes_nothing_when_the_check_finds_a_change() {
        let (service, _changes, server) = service_with_a_login();
        let syncs_before = server.syncs_started();
        let changed = || Err("the bin holds 4 items now, not the 3 shown".to_owned());
        let written = service.write_if_unchanged(&PlannedWrite::Trash { id: "login-1" }, &changed);
        assert!(
            matches!(&written, Err(CheckedWriteError::Changed(reason)) if reason.contains("not the 3")),
            "(changed): expected Changed with the check's words | received: {written:?}"
        );
        assert_eq!(server.syncs_started(), syncs_before + 1, "(changed): expected a sync first");
        assert!(server.writes().is_empty(), "(changed): expected nothing written");

        let unchanged = || Ok(());
        let written =
            service.write_if_unchanged(&PlannedWrite::Trash { id: "login-1" }, &unchanged);
        assert!(written.is_ok(), "(unchanged): received: {written:?}");
        assert_eq!(server.writes(), ["trash login-1"]);
    }

    #[test]
    fn a_locked_vault_is_not_written() {
        let (service, _changes, server) = service_with_a_login();
        assert!(service.lock("test"));
        let error = service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap_err();
        assert_eq!(
            error,
            WriteError::NotUnlocked(
                ClosedVault::Locked,
                "(vault write): expected an unlocked vault | received: locked".into()
            )
        );
        assert_eq!(server.syncs_started(), 0);
    }

    #[test]
    fn a_write_says_whether_the_vault_was_locked_or_logged_out() {
        let state = |state: &VaultState| match WriteError::not_unlocked("vault write", state) {
            WriteError::NotUnlocked(closed, reason) => (closed, reason),
            other => panic!("(not unlocked): received: {other:?}"),
        };
        let words = |received: &str| {
            format!("(vault write): expected an unlocked vault | received: {received}")
        };
        let locked = VaultState::Locked { email: "ana@example.com".into(), login_required: false };
        assert_eq!(state(&locked), (ClosedVault::Locked, words("locked")));
        let logged_out = VaultState::LoggedOut { reason: None };
        assert_eq!(state(&logged_out), (ClosedVault::LoggedOut, words("logged out")));
        let unreadable = VaultState::LoggedOut { reason: Some("no such file".into()) };
        assert_eq!(state(&unreadable), (ClosedVault::LoggedOut, words("logged out, no such file")));
    }

    #[test]
    fn an_item_gone_since_the_write_was_asked_for_is_missing_not_refused() {
        let (service, _changes, server) = service_with_a_login();
        let keep = |item: EditableItem| Ok(item);

        let edit = service.write(&PlannedWrite::Edit { id: "login-9", change: &keep });
        let trash = service.write(&PlannedWrite::Trash { id: "login-9" });
        let restore = service.write(&PlannedWrite::Restore { id: "login-9" });

        for error in [edit.unwrap_err(), trash.unwrap_err(), restore.unwrap_err()] {
            assert!(
                matches!(&error, WriteError::ItemMissing(reason) if reason.contains("login-9")),
                "(item gone): expected ItemMissing naming it | received: {error:?}"
            );
        }
        assert_eq!(server.syncs_started(), 0);
    }

    /// Regression: the check that a write's item is still there built every item of the
    /// vault to find one id.
    #[test]
    fn a_write_looks_for_its_item_without_listing_the_vault() {
        let (service, _changes, server) = service_with_a_login();
        let keep = |item: EditableItem| Ok(item);

        service.write(&PlannedWrite::Edit { id: "login-1", change: &keep }).unwrap();
        service.write(&PlannedWrite::Restore { id: "login-9" }).unwrap_err();
        service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap();

        assert_eq!(server.writes().len(), 2, "received: {:?}", server.writes());
        assert_eq!(server.full_listings(), 0, "(full listings): expected none for a write");
    }

    #[test]
    fn a_name_looked_up_in_either_half_of_the_vault_answers_as_its_whole_list_does() {
        let account = FakeVaultAccount::locked()
            .already_unlocked()
            .with_item_of(login_item("0b9c1a6e-0000-4000-8000-000000000001", "GitHub"), &[])
            .with_item_of(login_item("0b9c1a6e-0000-4000-8000-000000000002", "github"), &[])
            .with_item_of(login_item("7f1e2d3c-0000-4000-8000-000000000003", "Mail"), &[])
            .with_item_of(login_item("7f1e2d3c-0000-4000-8000-000000000004", "GitHub"), &[])
            .with_trashed("0b9c1a6e-0000-4000-8000-000000000002")
            .with_trashed("7f1e2d3c-0000-4000-8000-000000000003")
            .with_trashed("7f1e2d3c-0000-4000-8000-000000000004");
        let server = account.server();
        let (service, _changes) = service(account);
        let outcome = |items: &[VaultItem], asked: &str| {
            find_item(items, asked, &|command| crate::daemon::vault_command(None, command))
                .map(|item| item.id.clone())
                .map_err(|refusal| (refusal.reason, refusal.error.message))
        };

        for trashed in [false, true] {
            for asked in [
                "GITHUB",
                "mail",
                "0B9C1A6E",
                "7f1e2d3c",
                "7f1e2d3c-0000-4000-8000-000000000004",
                "nothing",
            ] {
                let listed = server.full_listings();
                let named = service.items_matching(trashed, &may_be_named(asked)).unwrap();
                assert_eq!(server.full_listings(), listed, "(full listings): expected none");
                let all = if trashed { service.trashed_items() } else { service.items() };
                assert_eq!(
                    outcome(&named, asked),
                    outcome(&all.unwrap(), asked),
                    "(asked {asked:?}, trashed {trashed})"
                );
            }
        }
    }

    #[test]
    fn a_write_whose_sync_fails_stands_and_reports_the_sync_problem() {
        let (service, changes, server) = service_with_a_login();
        server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));

        let written = service.write(&PlannedWrite::Trash { id: "login-1" }).unwrap();

        assert_eq!(written.sync_problem.as_deref(), Some("(sync): offline"));
        assert_eq!(server.writes(), ["trash login-1"]);
        assert_eq!(service.sync_problem().as_deref(), Some("(sync): offline"));
        assert_eq!(changes.try_recv(), Ok(VaultChange::SyncFailed));
    }

    #[test]
    fn the_account_is_free_while_a_write_is_on_the_network() {
        let (service, changes, server) = service_with_a_login();
        let network = server.hold_the_network();
        let writing = {
            let service = Arc::clone(&service);
            std::thread::spawn(move || service.write(&PlannedWrite::Trash { id: "login-1" }))
        };
        while server.syncs_started() == 0 {
            std::thread::yield_now();
        }
        // A write that kept the account would block these until the server answered.
        assert!(service.state().is_unlocked());
        assert_eq!(service.items().unwrap().len(), 1);
        // A sync waits for the write's turn: it would otherwise make the write's own
        // sync stale.
        let syncing = {
            let service = Arc::clone(&service);
            std::thread::spawn(move || service.sync())
        };
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(server.syncs_started(), 1, "(sync during a write): expected it to wait");
        drop(network);

        let written = writing.join().unwrap().unwrap();
        assert_eq!(written.sync_problem, None);
        syncing.join().unwrap().unwrap();
        assert!(service.items().unwrap().is_empty(), "(trashed item): expected it gone");
        assert_eq!(changes.try_recv(), Ok(VaultChange::Replaced));
    }

    /// How long a test waits for something another thread should do at once.
    const PROMPTLY: Duration = Duration::from_secs(2);

    /// Waits up to [`PROMPTLY`] for `server` to count more than `before` logins on the
    /// network. Returns whether it did.
    fn wait_for_a_login_on_the_network(server: &FakeVaultServer, before: u32) -> bool {
        let deadline = Instant::now() + PROMPTLY;
        while server.logins_started() == before && Instant::now() < deadline {
            std::thread::yield_now();
        }
        server.logins_started() > before
    }

    /// Runs `network_step` on its own thread while `server` holds the network, and checks
    /// from a third thread that the account answers meanwhile. A step that kept the
    /// account fails the check after [`PROMPTLY`] instead of hanging the test.
    fn assert_account_free_during<R: Send + 'static>(
        what: &str,
        service: &Arc<VaultService>,
        server: &FakeVaultServer,
        network_step: impl FnOnce(&VaultService) -> R + Send + 'static,
    ) -> R {
        let network = server.hold_the_network();
        let before = server.logins_started();
        let stepping = {
            let service = Arc::clone(service);
            std::thread::spawn(move || network_step(&service))
        };
        let reached = wait_for_a_login_on_the_network(server, before);
        let (answered, answer) = mpsc::channel();
        {
            let service = Arc::clone(service);
            // Both read the account: the key list an `ssh` request asks for, and the
            // state `vault status` and the window show.
            std::thread::spawn(move || answered.send((service.state(), service.ssh_keys())));
        }
        let answer = answer.recv_timeout(PROMPTLY);
        // Let the step finish whatever the outcome, so a failure does not leave it hanging.
        drop(network);
        let result = stepping.join().unwrap();
        assert!(reached, "({what}): expected it to reach the network | received: it never did");
        assert!(
            answer.is_ok(),
            "(account during {what}): expected free | received: held for {}s",
            PROMPTLY.as_secs()
        );
        result
    }

    /// Regression (#33): a login held the account through its network calls, so the key
    /// list for an `ssh` request, `vault status` and the window waited for the server.
    #[test]
    fn the_account_is_free_while_a_login_is_on_the_network() {
        let account = FakeVaultAccount::locked()
            .with_login_required()
            .with_key("item-1", "deploy", strict_policy())
            .asking_for(CodeRequest::Email { address: None });
        let server = account.server();
        let (service, _changes) = service(account);

        let asked = assert_account_free_during("password login", &service, &server, |service| {
            service.login("ana@example.com", MASTER_PASSWORD, None, false)
        });
        assert_eq!(asked, Err(LoginError::CodeRequired(CodeRequest::Email { address: None })));
        assert_account_free_during("login email", &service, &server, |service| {
            service.send_login_email("ana@example.com", MASTER_PASSWORD, false)
        })
        .unwrap();
        let code = LoginCode {
            request: CodeRequest::Email { address: None },
            code: LOGIN_CODE.to_owned(),
        };
        assert_account_free_during("login with a code", &service, &server, move |service| {
            service.login("ana@example.com", MASTER_PASSWORD, Some(&code), false)
        })
        .unwrap();
        assert!(service.state().is_unlocked());
    }

    /// Regression (#33): the API key grant and the download held the account too.
    #[test]
    fn the_account_is_free_while_an_api_key_login_is_on_the_network() {
        let account = FakeVaultAccount::logged_out();
        let server = account.server();
        let (service, _changes) = service(account);
        let key = ApiKey::new(FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET).unwrap();

        let pending = assert_account_free_during("API key login", &service, &server, |service| {
            service.start_api_key_login(key)
        })
        .unwrap();
        assert_eq!(
            service.finish_downloaded_login(&pending, "wrong", false),
            Err(LoginError::WrongCredentials)
        );
        assert!(!service.state().is_unlocked(), "(wrong password): expected nothing applied");
        service.finish_downloaded_login(&pending, MASTER_PASSWORD, false).unwrap();
        assert!(service.state().is_unlocked());
        assert_eq!(service.login_method(), Some(LoginMethod::ApiKey));
    }

    /// Runs a password login on its own thread, held on the network until `meanwhile` has
    /// run on this one, and returns how it ended.
    pub(crate) fn login_with_meanwhile(
        service: &Arc<VaultService>,
        server: &FakeVaultServer,
        meanwhile: impl FnOnce(),
    ) -> Result<(), LoginError> {
        let held = server.logins.lock().unwrap();
        let before = server.logins_started();
        let logging_in = {
            let service = Arc::clone(service);
            std::thread::spawn(move || {
                service.login("ana@example.com", MASTER_PASSWORD, None, true)
            })
        };
        let reached = wait_for_a_login_on_the_network(server, before);
        if reached {
            meanwhile();
        }
        drop(held);
        let login = logging_in.join().unwrap();
        assert!(reached, "(login): expected it to reach the network | received: it never did");
        login
    }

    /// Regression: a login brings the server's copy as a sync does, but an item trashed
    /// before it, and restored on the server since, stayed out of the key list.
    #[test]
    fn a_login_lists_a_key_restored_since_it_was_trashed_and_a_failed_one_does_not() {
        let account =
            FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
        let server = account.server();
        let (service, _changes) = service(account);
        service.prove_password(MASTER_PASSWORD).unwrap();
        server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));
        service.write(&PlannedWrite::Trash { id: "item-1" }).unwrap();
        let listed = || service.ssh_keys().into_iter().map(|key| key.name).collect::<Vec<_>>();
        assert!(
            listed().is_empty(),
            "(after the trash): expected no key | received: {:?}",
            listed()
        );

        service.login("ana@example.com", "wrong", None, false).unwrap_err();
        assert!(listed().is_empty(), "(failed login): expected no key | received: {:?}", listed());

        // The fake's copy still holds the item, as the server's does once it is restored.
        service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
        assert_eq!(listed(), ["deploy"], "(keys after the login)");
    }

    /// A key trashed while a login is on the network, its sync failing: the copy the login
    /// brings may be older than the trash, so the key stays out of the list.
    #[test]
    fn a_login_does_not_list_a_key_trashed_while_it_was_on_the_network() {
        let account =
            || FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
        let trash = |service: &VaultService, server: &FakeVaultServer| {
            server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));
            service.write(&PlannedWrite::Trash { id: "item-1" }).unwrap();
        };
        let listed = |service: &VaultService| {
            service.ssh_keys().into_iter().map(|key| key.name).collect::<Vec<_>>()
        };
        let none: Vec<String> = Vec::new();

        let by_password = account();
        let server = by_password.server();
        let (service, _changes) = service(by_password);
        service.prove_password(MASTER_PASSWORD).unwrap();
        login_with_meanwhile(&service, &server, || trash(&service, &server)).unwrap();
        assert_eq!(none, listed(&service), "(keys after a password login)");

        // Downloaded before the trash, finished with the master password after it.
        let by_api_key = account();
        let server = by_api_key.server();
        let (service, _changes) = self::service(by_api_key);
        service.prove_password(MASTER_PASSWORD).unwrap();
        let key = ApiKey::new(FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET).unwrap();
        let pending = service.start_api_key_login(key).unwrap();
        trash(&service, &server);
        service.finish_downloaded_login(&pending, MASTER_PASSWORD, false).unwrap();
        assert_eq!(none, listed(&service), "(keys after an API key login)");

        // A login started after the trash brings what the server holds now.
        let sign_in = service.start_sso_login(None, "http://localhost:8065".into()).unwrap();
        let pending = service.redeem_sign_in(&*sign_in, FAKE_SSO_CODE, None).unwrap();
        service.finish_downloaded_login(&pending, MASTER_PASSWORD, false).unwrap();
        assert_eq!(vec!["deploy".to_owned()], listed(&service), "(keys after a later login)");
    }

    /// Regression (review of #33): a lock while a login was on the network found the vault
    /// locked, did nothing, and the login then unlocked it behind a locked screen. The
    /// lock now wins: the login is applied, and the vault locked.
    #[test]
    fn a_login_that_comes_back_after_a_lock_is_applied_locked() {
        let account = FakeVaultAccount::locked().with_login_required().with_changed_kdf();
        let server = account.server();
        let (service, changes) = service(account);

        let login = login_with_meanwhile(&service, &server, || {
            assert!(
                !service.lock("screen-lock"),
                "(lock during the login): expected the vault locked already"
            );
        });

        login.unwrap();
        assert_eq!(service.take_lock_applied_by_login().as_deref(), Some("screen-lock"));
        assert_eq!(service.take_lock_applied_by_login(), None, "(taken twice): expected once");
        assert_eq!(
            service.state(),
            VaultState::Locked { email: "ana@example.com".into(), login_required: false },
            "(after the login): expected its session applied and the vault locked"
        );
        assert_eq!(service.login_method(), Some(LoginMethod::Password));
        assert_eq!(service.warnings(), [], "(locked): expected the change notice seen");
        assert_eq!(
            changes.try_iter().collect::<Vec<_>>(),
            [VaultChange::Replaced, VaultChange::Locked],
            "(the login, then the lock it owed): expected both announced"
        );
        // A later login, with no lock in between, leaves the vault unlocked.
        login_with_meanwhile(&service, &server, || {}).unwrap();
        assert!(service.state().is_unlocked());
        assert_eq!(
            service.take_lock_applied_by_login(),
            None,
            "(no lock): expected none to record"
        );
    }

    /// Regression (review of #111): the lock a login applies when one came in meanwhile
    /// took the custom fields with it, and the certificates of the vault's keys were lost
    /// until the next unlock.
    #[test]
    fn a_login_that_is_applied_locked_keeps_the_certificates_of_the_vault() {
        let line = fixture_key_certificate(&CertificateSpec::default());
        let account = FakeVaultAccount::locked()
            .with_login_required()
            .with_changed_kdf()
            .with_key("item-1", "deploy", strict_policy())
            .with_certificate("item-1", &line);
        let server = account.server();
        let (service, _changes) = service(account);

        login_with_meanwhile(&service, &server, || {
            service.lock("screen-lock");
        })
        .unwrap();

        assert_eq!(
            service.state(),
            VaultState::Locked { email: "ana@example.com".into(), login_required: false },
            "(after the login): expected the vault locked"
        );
        assert_eq!(
            service.ssh_key_certificates().get("item-1"),
            Some(&line),
            "(locked by the login): expected the certificate of item-1 kept"
        );
    }

    /// A lock asked for while nothing was logging in is not one a later login applied.
    #[test]
    fn a_lock_of_a_locked_vault_before_a_login_is_not_one_the_login_applied() {
        let account = FakeVaultAccount::locked().with_login_required();
        let server = account.server();
        let (service, _changes) = service(account);
        assert!(!service.lock("idle"));
        login_with_meanwhile(&service, &server, || {}).unwrap();
        assert!(service.state().is_unlocked());
        assert_eq!(service.take_lock_applied_by_login(), None);
    }

    #[test]
    fn a_second_login_waits_for_the_first_to_finish() {
        let account = FakeVaultAccount::locked().with_login_required();
        let server = account.server();
        let (service, _changes) = service(account);

        let login = login_with_meanwhile(&service, &server, || {
            let second = {
                let service = Arc::clone(&service);
                std::thread::spawn(move || {
                    service.send_login_email("ana@example.com", MASTER_PASSWORD, false)
                })
            };
            // Started, the second would reach the network at once: it never does while
            // the first holds its turn.
            assert!(
                !wait_for_a_login_on_the_network(&server, 1),
                "(second login while the first is on the network): expected it to wait | \
                 received: it reached the network"
            );
            // Joined on its own thread: it runs once the first finishes, after this returns.
            std::thread::spawn(move || second.join().unwrap().unwrap());
        });

        login.unwrap();
        let deadline = Instant::now() + PROMPTLY;
        while server.logins_started() < 2 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(server.logins_started(), 2, "(second login): expected it to run after");
    }

    /// A logout while a login is on the network wins: it is the user's later action, and
    /// the login must not bring back what it removed.
    #[test]
    fn a_login_that_comes_back_after_a_logout_is_refused_and_still_announced() {
        let account = FakeVaultAccount::locked().with_login_required();
        let server = account.server();
        let (service, changes) = service(account);

        let login = login_with_meanwhile(&service, &server, || service.logout().unwrap());

        assert_eq!(login, Err(LoginError::Unavailable(LOGGED_OUT_DURING_LOGIN.to_owned())));
        assert_eq!(service.state(), VaultState::LoggedOut { reason: None });
        assert_eq!(service.warnings(), [], "(refused login): expected nothing kept");
        assert_eq!(
            changes.try_iter().collect::<Vec<_>>(),
            [VaultChange::Replaced, VaultChange::Replaced],
            "(logout, then the refused login): expected both announced"
        );
    }

    #[test]
    fn what_a_login_brought_back_opens_only_as_what_it_is() {
        assert_eq!(FetchedLogin::new(7_u32).into_inner::<u32>(), Some(7));
        assert_eq!(FetchedLogin::new(7_u32).into_inner::<String>(), None);
        assert_eq!(format!("{:?}", FetchedLogin::new("secret")), "FetchedLogin { .. }");
    }

    /// The sync after an unlock runs on its own thread: a lock can land between its look
    /// at the state and its start.
    #[test]
    fn a_sync_of_a_vault_locked_before_it_starts_is_not_a_failure() {
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let (service, changes) = service(account);
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert!(service.lock("test"));
        while changes.try_recv().is_ok() {}

        assert_eq!(
            service.sync(),
            Err(SyncError::Superseded(
                "(sync): expected the account unlocked | received: locked".into()
            ))
        );

        assert_eq!(service.sync_problem(), None);
        assert!(changes.try_recv().is_err(), "(refused sync): expected no change announced");
        assert_eq!(server.syncs_started(), 0, "(refused sync): expected the server not asked");
    }

    #[test]
    fn not_unlocked_for_sync_names_the_state_and_no_account() {
        let locked = VaultState::Locked { email: "ana@example.com".into(), login_required: false };
        assert_eq!(
            not_unlocked_for_sync(&locked),
            "(sync): expected the account unlocked | received: locked"
        );
        assert_eq!(
            not_unlocked_for_sync(&VaultState::LoggedOut { reason: Some("a reason".into()) }),
            "(sync): expected the account unlocked | received: logged out"
        );
    }

    #[test]
    fn a_sync_that_fails_is_remembered_until_one_works() {
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let (service, changes) = service(account);
        service.prove_password(MASTER_PASSWORD).unwrap();
        while changes.try_recv().is_ok() {}

        let offline =
            SyncError::Unavailable("(server): expected an answer | received: none".into());
        server.fail_syncs_with(Some(offline.clone()));
        assert_eq!(service.sync(), Err(offline));
        assert_eq!(
            service.sync_problem().as_deref(),
            Some("(server): expected an answer | received: none")
        );
        assert_eq!(
            changes.try_iter().collect::<Vec<_>>(),
            [VaultChange::SyncFailed],
            "(failed sync): expected the failure announced, and nothing replaced"
        );

        let ended = SyncError::LoginRequired("the server refused to renew the session".into());
        server.fail_syncs_with(Some(ended.clone()));
        assert_eq!(service.sync(), Err(ended));
        assert_eq!(
            service.state(),
            VaultState::Unlocked { email: "ana@example.com".into(), login_required: true }
        );

        server.fail_syncs_with(None);
        service.sync().unwrap();
        assert_eq!(service.sync_problem(), None);
    }

    #[test]
    fn kept_warnings_follow_the_latest_report_and_keep_a_change_until_a_lock() {
        let weak = VaultWarning::KdfBelowRecommended { iterations: 5000 };
        let mut kept = KeptWarnings::default();
        assert_eq!(kept.list(), []);

        kept.take(vec![weak.clone(), VaultWarning::KdfChanged]);
        assert_eq!(kept.list(), [weak.clone(), VaultWarning::KdfChanged]);
        // The next report no longer finds the KDF weak; the change notice stays.
        kept.take(Vec::new());
        assert_eq!(kept.list(), [VaultWarning::KdfChanged]);

        kept.take(vec![weak.clone()]);
        kept.locked();
        assert_eq!(kept.list(), [weak], "(after a lock): expected the weak KDF only");
    }

    #[test]
    fn a_weak_kdf_is_reported_while_it_holds_and_a_logout_clears_it() {
        let (service, _changes) = service(FakeVaultAccount::locked().with_weak_kdf(5000));
        assert_eq!(service.warnings(), [], "(locked, never unlocked): expected no warning");

        service.prove_password(MASTER_PASSWORD).unwrap();
        let weak = [VaultWarning::KdfBelowRecommended { iterations: 5000 }];
        assert_eq!(service.warnings(), weak);
        service.sync().unwrap();
        assert!(service.lock("test"));
        assert_eq!(service.warnings(), weak, "(locked): expected the weak KDF still reported");

        service.logout().unwrap();
        assert_eq!(service.warnings(), [], "(logged out): expected no warning");
    }

    #[test]
    fn a_kdf_change_a_sync_took_is_reported_until_the_vault_is_locked() {
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let (service, _changes) = service(account);
        service.prove_password(MASTER_PASSWORD).unwrap();

        server.change_kdf_at_next_sync();
        service.sync().unwrap();
        assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);
        // A later sync without a change does not take the notice back.
        service.sync().unwrap();
        assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);

        assert!(service.lock("test"));
        assert_eq!(service.warnings(), [], "(after a lock): expected the notice gone");
    }

    #[test]
    fn a_login_that_accepts_a_kdf_change_reports_it() {
        let (service, _changes) = service(FakeVaultAccount::logged_out().with_changed_kdf());
        service.login("ana@example.com", MASTER_PASSWORD, None, true).unwrap();
        assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);

        // A failed login leaves what was kept alone.
        assert_eq!(
            service.login("ana@example.com", "wrong", None, true),
            Err(LoginError::WrongCredentials)
        );
        assert_eq!(service.warnings(), [VaultWarning::KdfChanged]);
    }

    #[test]
    fn what_a_fetch_brought_back_opens_only_as_what_it_is() {
        assert_eq!(FetchedVault::new(7_u32).into_inner::<u32>(), Some(7));
        assert_eq!(FetchedVault::new(7_u32).into_inner::<String>(), None);
        assert_eq!(format!("{:?}", FetchedVault::new("secret")), "FetchedVault { .. }");
    }

    #[test]
    fn a_locked_vault_key_gets_the_default_policy_and_its_own_after_the_unlock() {
        let (service, _changes) =
            service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
        let config = config(SERVER);

        let locked = load_vault_keys(&service, &config, &[], None);
        assert!(locked.problems.is_empty(), "received: {:?}", locked.problems);
        assert_eq!(locked.entries.len(), 1);
        assert_eq!(locked.entries[0].name, "deploy");
        assert_eq!(locked.entries[0].kind, proto::KeySource::Vault);
        assert_eq!(locked.entries[0].policy, KeyPolicy::vault_default());
        assert!(!locked.entries[0].source.is_ready());

        service.prove_password(MASTER_PASSWORD).unwrap();
        let unlocked = load_vault_keys(&service, &config, &[], None);
        assert_eq!(unlocked.entries[0].policy, strict_policy());
        assert!(unlocked.entries[0].source.is_ready());
    }

    /// A certificate line for the fixture key of `FakeVaultAccount::with_key`.
    fn fixture_key_certificate(spec: &CertificateSpec) -> String {
        let public = PublicKeyInfo::from_openssh_line(&fixture("id_ed25519_plain.pub")).unwrap();
        certificate_line_for_blob(&public.blob, spec)
    }

    #[test]
    fn the_certificate_of_a_vault_key_is_offered_and_outlives_a_lock() {
        let line = fixture_key_certificate(&CertificateSpec {
            key_id: "deploy cert".into(),
            ..CertificateSpec::default()
        });
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", strict_policy())
                .with_certificate("item-1", &line),
        );
        let config = config(SERVER);

        // Locked since the start: the custom fields cannot be read, so there is none yet.
        let locked = load_vault_keys(&service, &config, &[], None);
        assert!(locked.entries[0].certificate.is_none(), "(vault never unlocked)");

        service.prove_password(MASTER_PASSWORD).unwrap();
        let unlocked = load_vault_keys(&service, &config, &[], None);
        let reading = unlocked.entries[0].certificate.as_ref().unwrap().current();
        assert!(
            matches!(&reading, CertificateReading::Found(found) if found.key_id == "deploy cert"),
            "(unlocked vault): expected the certificate | received: {reading:?}"
        );

        // The key list is rebuilt from the cleartext index at each lock: the certificate
        // read while unlocked stays with the key.
        assert!(service.lock("test"));
        let relocked = load_vault_keys(&service, &config, &[], None);
        assert_eq!(
            relocked.entries[0].certificate.as_ref().unwrap().current(),
            reading,
            "(locked again)"
        );
    }

    #[test]
    fn a_logout_forgets_the_certificates_of_the_vault() {
        let line = fixture_key_certificate(&CertificateSpec::default());
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", strict_policy())
                .with_certificate("item-1", &line),
        );
        service.prove_password(MASTER_PASSWORD).unwrap();
        assert_eq!(service.ssh_key_certificates().len(), 1);

        service.logout().unwrap();

        assert!(
            service.ssh_key_certificates().is_empty(),
            "(after a logout): expected no certificate"
        );
    }

    #[test]
    fn a_vault_certificate_for_another_key_is_kept_as_unusable_and_the_key_is_served() {
        let other = {
            let public = PublicKeyInfo::from_openssh_line(&fixture("id_ecdsa_p256.pub")).unwrap();
            certificate_line_for_blob(&public.blob, &CertificateSpec::default())
        };
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", strict_policy())
                .with_certificate("item-1", &other),
        );
        service.prove_password(MASTER_PASSWORD).unwrap();

        let loaded = load_vault_keys(&service, &config(SERVER), &[], None);

        assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
        let reading = loaded.entries[0].certificate.as_ref().unwrap().current();
        assert!(
            matches!(&reading, CertificateReading::Unusable(reason) if reason.contains("SHA256:")),
            "(certificate of another key): expected Unusable | received: {reading:?}"
        );
    }

    #[test]
    fn a_configured_entry_renames_the_key_and_only_tightens_its_policy() {
        let (service, _changes) = service(FakeVaultAccount::locked().with_key(
            "item-1",
            "deploy",
            KeyPolicy::vault_default(),
        ));
        let config = config(&format!(
            "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\ngate = \"master\"\norigins = [\"local\", \"wsl\"]\n"
        ));
        service.prove_password(MASTER_PASSWORD).unwrap();

        let loaded = load_vault_keys(&service, &config, &[], None);

        assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
        assert_eq!(loaded.entries[0].name, "infra");
        assert_eq!(loaded.entries[0].policy.gate, Gate::Master, "the stricter gate wins");
        // `wsl` is not in the item's origins, so the entry cannot add it.
        assert_eq!(loaded.entries[0].policy.origins, vec![OriginRule::Local]);
    }

    /// #208: an entry that names another vault is left to it, and one that names none is
    /// the default vault's.
    #[test]
    fn a_vault_serves_only_the_entries_of_its_scope() {
        let (service, _changes) = service(FakeVaultAccount::locked().with_key(
            "item-1",
            "deploy",
            KeyPolicy::vault_default(),
        ));
        let config = config(
            "[vaults.home]\nserver = \"https://vault.example.com\"\n\
             [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
             [keys.infra]\nsource = \"vault\"\nvault = \"work\"\nitem = \"deploy\"\n",
        );
        service.prove_password(MASTER_PASSWORD).unwrap();

        let home = VaultScope { name: Some("home"), takes_unnamed: false };
        let at_home =
            load_scoped_vault_keys(&service, &config, home, &BTreeSet::new(), &[], None, None);
        assert!(at_home.problems.is_empty(), "(home): received: {:?}", at_home.problems);
        assert_eq!(at_home.entries[0].name, "deploy", "(home): expected work's entry left out");

        let work = VaultScope { name: Some("work"), takes_unnamed: false };
        let at_work =
            load_scoped_vault_keys(&service, &config, work, &BTreeSet::new(), &[], None, None);
        assert_eq!(at_work.entries[0].name, "infra", "(work): expected its entry's name");

        let unnamed = ConfiguredSource::Vault {
            vault: None,
            selector: VaultKeySelector::ItemName("deploy".into()),
            tighten: PolicyOverride::default(),
        };
        assert!(VaultScope::EVERY_ENTRY.holds(&unnamed));
        assert!(!home.holds(&unnamed), "(unnamed entry, not the default vault): expected not held");
        assert!(VaultScope { takes_unnamed: true, ..home }.holds(&unnamed));
    }

    #[test]
    fn an_entry_that_names_no_item_or_several_is_a_problem() {
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", KeyPolicy::vault_default())
                .with_item(
                    VaultSshKey {
                        id: "item-2".into(),
                        name: "deploy".into(),
                        public_key: Some(fixture("id_rsa.pub")),
                        policy: None,
                    },
                    "",
                ),
        );
        let config = config(&format!(
            "{SERVER}[keys.gone]\nsource = \"vault\"\nitem = \"no such\"\n[keys.twice]\nsource = \"vault\"\nitem = \"deploy\"\n"
        ));

        let loaded = load_vault_keys(&service, &config, &[], None);

        let problems: Vec<(&str, &str)> = loaded
            .problems
            .iter()
            .map(|problem| (problem.name.as_str(), problem.message.as_str()))
            .collect();
        assert_eq!(
            problems,
            [
                (
                    "gone",
                    "(vault item): expected an SSH key item named \"no such\" | received: no such SSH key in the vault"
                ),
                (
                    "twice",
                    "(vault item): expected an SSH key item named \"deploy\" to name one SSH key | received: 2 of them, each served under this entry's restrictions; use item_id or fingerprint"
                ),
            ]
        );
        // Both items are still served, under their own names made distinct.
        let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["deploy", "deploy (vault)"]);
    }

    #[test]
    fn a_file_is_read_whole_and_one_that_grew_since_it_was_measured_is_refused() {
        let scratch = crate::test_support::ScratchDirectory::created("read-wiped");
        let path = scratch.path().join("secret");
        fs::write(&path, b"eight by").unwrap();
        let open = || fs::File::open(&path).unwrap();

        assert_eq!(read_wiped(open(), 8).unwrap().as_slice(), b"eight by");
        let grown = read_wiped(open(), 5).unwrap_err();
        assert_eq!(grown.to_string(), "a file that is still being written", "(5 bytes measured)");
    }

    /// Regression: the restrictions of the second entry were dropped with a warning, while
    /// the restore dialog showed them as applied.
    #[test]
    fn a_second_entry_for_the_same_item_still_restricts_its_key() {
        let carried = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
        let (service, _changes) =
            service(FakeVaultAccount::locked().with_key("item-1", "deploy", carried));
        let config = config(&format!(
            "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\norigins = [\"local\"]\n\
             [keys.strict]\nsource = \"vault\"\nitem_id = \"item-1\"\ngate = \"master\"\n"
        ));
        service.prove_password(MASTER_PASSWORD).unwrap();

        let loaded = load_vault_keys(&service, &config, &[], None);

        let [entry] = loaded.entries.as_slice() else {
            panic!("(served keys): expected one | received: {}", loaded.entries.len());
        };
        let shown = served_policy(&service.ssh_keys()[0], &config, VaultScope::EVERY_ENTRY);
        assert_eq!(shown.gate, Gate::Master, "(policy a dialog shows): received {shown:?}");
        assert_eq!(entry.policy, shown, "(listed policy): expected the one a dialog shows");
        assert_eq!(entry.source.policy_now(), Some(shown), "(policy of a signature)");
        assert_eq!(entry.name, "infra", "(key name): expected the first entry's");
        assert_eq!(
            loaded.problems.iter().map(|problem| problem.message.as_str()).collect::<Vec<_>>(),
            ["(vault item \"deploy\"): expected one entry per item | received: also named by \
              \"infra\", whose name it keeps; the restrictions of both apply"]
        );
    }

    /// Regression: of two items with one key the first is served, and what the other one
    /// or its entry restricts was dropped with it.
    #[test]
    fn a_key_two_items_hold_is_served_under_the_restrictions_of_both() {
        let loose = KeyPolicy {
            gate: Gate::None,
            origins: vec![OriginRule::Local, OriginRule::Wsl],
            ..KeyPolicy::vault_default()
        };
        let strict = KeyPolicy { origins: vec![OriginRule::Local], ..strict_policy() };
        // Served is the first by name, "a", whichever is the strict one.
        for strict_item in ["a", "b"] {
            for strict_in_entry in [true, false] {
                let case = format!("strict: {strict_item}, by its entry: {strict_in_entry}");
                let policy_of = |name: &str| {
                    if name == strict_item && !strict_in_entry {
                        strict.clone()
                    } else {
                        loose.clone()
                    }
                };
                let (service, _changes) =
                    service(
                        FakeVaultAccount::locked()
                            .with_key("item-a", "a", policy_of("a"))
                            .with_key("item-b", "b", policy_of("b")),
                    );
                let entry = format!(
                    "[keys.strict]\nsource = \"vault\"\nitem_id = \"item-{strict_item}\"\n\
                     gate = \"master\"\norigins = [\"local\"]\n"
                );
                let config =
                    config(&format!("{SERVER}{}", if strict_in_entry { &entry } else { "" }));
                let listed_locked = load_vault_keys(&service, &config, &[], None);
                service.prove_password(MASTER_PASSWORD).unwrap();
                let listed_unlocked = load_vault_keys(&service, &config, &[], None);

                // The key listed while the vault was locked signs once it is unlocked.
                for (listed, loaded) in [("locked", listed_locked), ("unlocked", listed_unlocked)] {
                    let [key] = loaded.entries.as_slice() else {
                        panic!("({case}): expected one key | received: {}", loaded.entries.len());
                    };
                    let now = key.source.policy_now().expect("the policy of an unlocked vault");
                    assert_eq!(
                        (now.gate, now.origins.as_slice()),
                        (Gate::Master, [OriginRule::Local].as_slice()),
                        "({case}; policy of a signature, listed {listed})"
                    );
                    if listed == "unlocked" {
                        assert_eq!(key.policy, now, "({case}; listed policy)");
                    }
                }
            }
        }
    }

    #[test]
    fn an_item_that_takes_a_configured_name_frees_neither_key_from_the_entry() {
        // The configured key asks for the master password; a second item named alike,
        // as `ssh new deploy` would have made, carries no policy at all.
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", KeyPolicy::vault_default())
                .with_item(
                    VaultSshKey {
                        id: "item-2".into(),
                        name: "deploy".into(),
                        public_key: Some(fixture("id_rsa.pub")),
                        policy: Some(KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() }),
                    },
                    "",
                ),
        );
        let config = config(&format!(
            "{SERVER}[keys.deploy]\nsource = \"vault\"\nitem = \"deploy\"\ngate = \"master\"\norigins = [\"local\"]\n"
        ));
        service.prove_password(MASTER_PASSWORD).unwrap();

        let loaded = load_vault_keys(&service, &config, &[], None);

        assert_eq!(loaded.problems.len(), 1, "received: {:?}", loaded.problems);
        for entry in &loaded.entries {
            assert_eq!(
                (entry.policy.gate, entry.source.policy_now().map(|policy| policy.gate)),
                (Gate::Master, Some(Gate::Master)),
                "({}): expected the entry's gate on each candidate",
                entry.name
            );
            assert_eq!(entry.source.origins_named_locally(), [OriginRule::Local]);
        }
        assert_eq!(loaded.entries.len(), 2);
    }

    #[test]
    fn an_item_without_a_usable_public_key_or_with_a_served_key_is_left_out() {
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "first", KeyPolicy::vault_default())
                .with_key("item-2", "same key again", KeyPolicy::vault_default())
                .with_item(
                    VaultSshKey {
                        id: "item-3".into(),
                        name: "no public".into(),
                        public_key: None,
                        policy: None,
                    },
                    "",
                )
                .with_item(
                    VaultSshKey {
                        id: "item-4".into(),
                        name: "garbage".into(),
                        public_key: Some("ssh-ed25519 not-base64".into()),
                        policy: None,
                    },
                    "",
                ),
        );

        let loaded = load_vault_keys(&service, &config(SERVER), &[], None);

        let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["first"]);
        let problems: Vec<&str> =
            loaded.problems.iter().map(|problem| problem.name.as_str()).collect();
        assert_eq!(problems, ["garbage", "no public", "same key again"]);
        assert_eq!(
            loaded.problems[2].message,
            "(vault item \"same key again\"): expected a key no other entry uses | received: the \
             key of \"first\", which the restrictions of this item apply to as well"
        );
        // A key served from elsewhere follows its own source alone.
        let elsewhere = load_vault_keys(&service, &config(SERVER), &loaded.entries, None);
        assert_eq!(
            elsewhere.problems.iter().map(|problem| problem.message.as_str()).next(),
            Some(
                "(vault item \"first\"): expected a key no other entry uses | received: the key \
                 of \"first\""
            )
        );
        assert_eq!(
            loaded.problems[1].message,
            "(vault item \"no public\"): expected a public key | received: none"
        );
    }

    #[test]
    fn every_problem_of_a_vault_key_is_a_key_problem_whatever_the_key_is_named() {
        use chaveiro_proto::ProblemKind;
        // A configured entry that selects nothing, and an item without a public key; each
        // named like a subject the daemon uses for a problem of its own.
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "first", KeyPolicy::vault_default())
                .with_item(
                    VaultSshKey {
                        id: "item-3".into(),
                        name: "hardening".into(),
                        public_key: None,
                        policy: None,
                    },
                    "",
                ),
        );
        let config =
            config(&format!("{SERVER}[keys.vault]\nsource = \"vault\"\nitem = \"no such\"\n"));

        let loaded = load_vault_keys(&service, &config, &[], None);

        let problems: Vec<(ProblemKind, &str)> =
            loaded.problems.iter().map(|problem| (problem.kind, problem.name.as_str())).collect();
        assert_eq!(
            problems,
            [(ProblemKind::Key, "vault"), (ProblemKind::Key, "hardening")],
            "received: {:?}",
            loaded.problems
        );
    }

    /// Regression: the keys came in the server's order, which a sync could reverse.
    #[test]
    fn vault_keys_are_listed_by_name_whatever_order_the_server_has_them_in() {
        let item = |id: &str, name: &str, key_fixture: &str| VaultSshKey {
            id: id.into(),
            name: name.into(),
            public_key: Some(fixture(key_fixture)),
            policy: None,
        };
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_item(item("item-9", "work", "id_rsa.pub"), "")
                .with_item(item("item-5", "Backup", "id_ed25519.pub"), "")
                .with_item(item("item-7", "archive", "id_ecdsa_p256.pub"), ""),
        );

        let loaded = load_vault_keys(&service, &config(SERVER), &[], None);

        let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["archive", "Backup", "work"]);
    }

    #[test]
    fn a_logged_out_vault_serves_nothing_and_says_so_for_a_configured_key() {
        let (service, _changes) = service(FakeVaultAccount::logged_out().with_key(
            "item-1",
            "deploy",
            KeyPolicy::vault_default(),
        ));
        let config =
            config(&format!("{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\n"));

        let loaded = load_vault_keys(&service, &config, &[], None);

        assert!(loaded.entries.is_empty());
        assert_eq!(
            loaded.problems[0].message,
            "(vault item): expected an SSH key item named \"deploy\" | received: no SSH key in the vault, or no vault on this device"
        );
    }

    #[test]
    fn the_key_source_signs_only_through_an_unlocked_vault() {
        let (service, _changes) =
            service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
        let loaded = load_vault_keys(&service, &config(SERVER), &[], None);
        let source = loaded.entries[0].source.private_key_source().unwrap();

        assert_eq!(source.protection(), Protection::MasterPassword);
        assert!(source.ready().is_none(), "(locked vault): expected no key at hand");
        assert!(matches!(source.unlock(None), Err(UnlockError::SecretRequired)));
        assert!(matches!(source.unlock(Some("wrong")), Err(UnlockError::WrongSecret)));
        assert!(!service.state().is_unlocked());

        // The master password unlocks the whole vault, not this key alone.
        let material = source.unlock(Some(MASTER_PASSWORD)).unwrap();
        assert!(service.state().is_unlocked());
        assert_eq!(
            source.ready().map(|ready| ready.expose().to_vec()),
            Some(material.expose().to_vec())
        );

        service.lock("test");
        assert!(source.ready().is_none(), "(locked again): expected no key at hand");
    }

    /// An audit sink that keeps the records of a key's quick unlock.
    #[derive(Default)]
    struct KeptUnlockRecords(Mutex<Vec<AuditEvent>>);

    impl chaveiro_core::audit::AuditSink for KeptUnlockRecords {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn a_vault_key_offers_windows_hello_only_with_support_and_while_locked() {
        use base64::Engine as _;
        use chaveiro_core::audit::{AuditAction, AuditOutcome};
        use quick_unlock::QuickUnlockSettings;
        use quick_unlock::fake::FakeQuickUnlockSystem;

        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", strict_policy())
                .with_quick_unlock(),
        );
        let config = config(SERVER);
        let without = load_vault_keys(&service, &config, &[], None);
        let offer = without.entries[0].source.quick_unlock(&|| true);
        assert!(offer.check.is_none(), "(no support): expected no check | received: {offer:?}");

        let records = Arc::new(KeptUnlockRecords::default());
        let support = Arc::new(VaultKeyQuickUnlock {
            system: Arc::new(FakeQuickUnlockSystem::default()),
            settings: QuickUnlockSettings::of(&config, "default"),
            audit: Arc::clone(&records) as Arc<dyn chaveiro_core::audit::AuditSink>,
            server: "https://vault.example.com".into(),
            vault: None,
        });
        let with = load_vault_keys(&service, &config, &[], Some(&support));
        let source = with.entries[0].source.private_key_source().unwrap();
        let template = || AuditEvent {
            origin: Some("local".into()),
            ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
        };

        // A cancelled check leaves the vault locked and says so.
        let (_, started) = source.quick_unlock(&|| true).check.expect("(locked): expected a check");
        let refused = started.finish(&proto::QuickUnlockAnswer::Cancelled, template());
        assert!(
            matches!(&refused, Err(QuickUnlockRefusal::Fallback(line)) if line == "Windows Hello was cancelled."),
            "(cancelled): expected the fallback line | received: {refused:?}"
        );
        assert!(
            !service.state().is_unlocked(),
            "(vault after a cancelled check): expected locked | received: unlocked"
        );

        // A signed one unlocks the vault and hands over this key.
        let (_, started) = source.quick_unlock(&|| true).check.expect("(locked): expected a check");
        let signature =
            proto::Secret::new(base64::engine::general_purpose::STANDARD.encode([5_u8; 256]));
        let material = started
            .finish(&proto::QuickUnlockAnswer::Signed { signature }, template())
            .expect("(signed): expected the key");
        assert!(
            service.state().is_unlocked(),
            "(vault after a signed check): expected unlocked | received: locked"
        );
        assert_eq!(
            Some(material.expose().to_vec()),
            source.ready().map(|ready| ready.expose().to_vec())
        );

        let kept: Vec<_> = records
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|event| {
                (event.outcome, event.subject.clone(), event.origin.clone(), event.approval.clone())
            })
            .collect();
        let subject = Some("ana@example.com".to_owned());
        let origin = Some("local".to_owned());
        assert_eq!(
            kept,
            [
                (AuditOutcome::Denied, subject.clone(), origin.clone(), None),
                (AuditOutcome::Allowed, subject, origin, Some("quick-unlock".to_owned())),
            ]
        );

        // Nothing left to unlock.
        assert!(source.quick_unlock(&|| true).check.is_none(), "(unlocked): expected no check");
    }

    /// The keys of a locked vault whose quick unlock is Touch ID, asked by the daemon
    /// through `provider`.
    fn touch_id_keys(
        provider: &Arc<chaveiro_vault::account::FakeQuickUnlockProvider>,
        records: &Arc<KeptUnlockRecords>,
    ) -> (Arc<VaultService>, LoadedKeys, mpsc::Receiver<VaultChange>) {
        use quick_unlock::QuickUnlockSettings;
        use quick_unlock::fake::FakeQuickUnlockSystem;

        let (service, changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", strict_policy())
                .with_quick_unlock(),
        );
        provider.enrol(&FAKE_CHALLENGE, &ProviderContext::default()).unwrap();
        let config = config(SERVER);
        let support = Arc::new(VaultKeyQuickUnlock {
            system: Arc::new(FakeQuickUnlockSystem::in_the_daemon(Arc::clone(provider))),
            settings: QuickUnlockSettings::of(&config, "default"),
            audit: Arc::clone(records) as Arc<dyn chaveiro_core::audit::AuditSink>,
            server: "https://vault.example.com".into(),
            vault: None,
        });
        let loaded = load_vault_keys(&service, &config, &[], Some(&support));
        (service, loaded, changes)
    }

    #[test]
    fn a_touch_id_key_dialog_asks_the_system_for_a_press_and_for_nothing_else() {
        use chaveiro_core::audit::{AuditAction, AuditOutcome};

        let provider = Arc::new(chaveiro_vault::account::FakeQuickUnlockProvider::new());
        let records = Arc::new(KeptUnlockRecords::default());
        let (service, loaded, _changes) = touch_id_keys(&provider, &records);
        let source = loaded.entries[0].source.private_key_source().unwrap();
        let template = || AuditEvent {
            origin: Some("local".into()),
            ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
        };
        let offered = || source.quick_unlock(&|| true).check.expect("(locked): expected a check");

        // The check is a button for the daemon, and carries no challenge to sign.
        let (check, started) = offered();
        assert_eq!(check.mode, proto::QuickUnlockMode::UnlockInDaemon);
        // Anything but a press is no proof: nothing is asked of the system.
        let refused = started.finish(&proto::QuickUnlockAnswer::Cancelled, template());
        assert!(
            matches!(&refused, Err(QuickUnlockRefusal::Fallback(line)) if line.starts_with("Touch ID did not unlock: ")),
            "(an answer that is no press): expected the Touch ID failure line | received: {refused:?}"
        );
        assert_eq!(provider.derives(), 0, "(Touch ID prompts after a non-press): expected none");

        // A cancelled sheet falls back with its own line and leaves the vault locked.
        provider.fail_next_derive(ProviderError::Cancelled);
        let (_, started) = offered();
        let cancelled = started.finish(&proto::QuickUnlockAnswer::Pressed, template());
        assert!(
            matches!(&cancelled, Err(QuickUnlockRefusal::Fallback(line)) if line == proto::Rejection::TouchIdCancelled.english()),
            "(cancelled sheet): expected the fallback line | received: {cancelled:?}"
        );
        assert!(!service.state().is_unlocked(), "(cancelled sheet): expected a locked vault");

        // A press the system honours unlocks the vault and hands over the key.
        let (_, started) = offered();
        let material = started
            .finish(&proto::QuickUnlockAnswer::Pressed, template())
            .expect("(press): expected the key");
        assert!(service.state().is_unlocked(), "(after a press): expected an unlocked vault");
        assert_eq!(
            Some(material.expose().to_vec()),
            source.ready().map(|ready| ready.expose().to_vec())
        );
        assert_eq!(provider.derives(), 2, "(Touch ID prompts): expected one per press");

        let kept: Vec<_> = records
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|event| (event.outcome, event.approval.clone(), event.reason.clone()))
            .collect();
        assert_eq!(
            kept,
            [
                (AuditOutcome::Failed, None, Some("unavailable".to_owned())),
                (AuditOutcome::Denied, None, Some("cancelled".to_owned())),
                (AuditOutcome::Allowed, Some("quick-unlock".to_owned()), None),
            ]
        );
    }

    #[test]
    fn a_key_dialog_of_a_vault_whose_check_the_dialog_runs_refuses_a_press() {
        use chaveiro_core::audit::{AuditAction, AuditOutcome};
        use quick_unlock::QuickUnlockSettings;
        use quick_unlock::fake::FakeQuickUnlockSystem;

        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", strict_policy())
                .with_quick_unlock(),
        );
        let config = config(SERVER);
        let support = Arc::new(VaultKeyQuickUnlock {
            system: Arc::new(FakeQuickUnlockSystem::default()),
            settings: QuickUnlockSettings::of(&config, "default"),
            audit: Arc::new(KeptUnlockRecords::default()),
            server: "https://vault.example.com".into(),
            vault: None,
        });
        let loaded = load_vault_keys(&service, &config, &[], Some(&support));
        let source = loaded.entries[0].source.private_key_source().unwrap();
        let template = AuditEvent {
            origin: Some("local".into()),
            ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
        };

        let (check, started) = source.quick_unlock(&|| true).check.expect("(locked): a check");
        assert_eq!(check.mode, proto::QuickUnlockMode::Unlock);
        let refused = started.finish(&proto::QuickUnlockAnswer::Pressed, template);

        assert!(
            matches!(&refused, Err(QuickUnlockRefusal::Fallback(line)) if line.starts_with("Windows Hello did not unlock: ")),
            "(press for a Windows Hello check): expected a refusal | received: {refused:?}"
        );
        assert!(!service.state().is_unlocked(), "(refused press): expected a locked vault");
    }

    #[test]
    fn a_key_listed_from_a_locked_vault_reveals_its_policy_once_unlocked() {
        let (service, _changes) =
            service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
        let config = config(&format!(
            "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\norigins = [\"local\"]\n"
        ));
        let loaded = load_vault_keys(&service, &config, &[], None);
        let entry = &loaded.entries[0];

        assert_eq!(entry.source.policy_now(), None, "(locked vault): expected no policy revealed");
        service.prove_password(MASTER_PASSWORD).unwrap();

        // The item's own policy, still tightened by the local entry: `wsl` is cut.
        let revealed = entry.source.policy_now().unwrap();
        assert_eq!(revealed.gate, Gate::Master);
        assert_eq!(revealed.origins, vec![OriginRule::Local]);
        assert_ne!(revealed, entry.policy, "the key was listed with the default policy");

        service.lock("test");
        assert_eq!(entry.source.policy_now(), None);
    }

    #[test]
    fn a_vault_key_names_the_origins_of_its_local_entry_and_none_without_them() {
        let (service, _changes) = service(
            FakeVaultAccount::locked()
                .with_key("item-1", "deploy", KeyPolicy::vault_default())
                .with_item(
                    VaultSshKey {
                        id: "item-2".into(),
                        name: "backup".into(),
                        public_key: Some(fixture("id_rsa.pub")),
                        policy: None,
                    },
                    "",
                ),
        );
        let config = config(&format!(
            "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\norigins = [\"forwarded:hop.example.com\"]\n"
        ));
        let loaded = load_vault_keys(&service, &config, &[], None);
        let named: Vec<(&str, Vec<OriginRule>)> = loaded
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.source.origins_named_locally()))
            .collect();
        assert_eq!(
            named,
            [
                ("backup", Vec::new()),
                ("infra", vec![OriginRule::ForwardedHost("hop.example.com".into())]),
            ]
        );
    }

    #[test]
    fn an_item_whose_private_key_is_not_the_listed_one_is_refused_as_changed() {
        let item = VaultSshKey {
            id: "item-1".into(),
            name: "swapped".into(),
            public_key: Some(fixture("id_rsa.pub")),
            policy: None,
        };
        let (service, _changes) =
            service(FakeVaultAccount::locked().with_item(item, &fixture("id_ed25519_plain")));
        let loaded = load_vault_keys(&service, &config(SERVER), &[], None);
        let source = loaded.entries[0].source.private_key_source().unwrap();

        let error = source.unlock(Some(MASTER_PASSWORD)).unwrap_err();

        assert!(matches!(error, UnlockError::KeyChanged), "received: {error}");
        assert!(source.ready().is_none(), "(changed item): expected it never at hand");
    }

    fn account_with_a_login() -> FakeVaultAccount {
        FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()).with_item_of(
            login_item("item-2", "GitHub"),
            &[
                (SecretField::Password, "hunter2"),
                (SecretField::Totp, "JBSWY3DPEHPK3PXP"),
                (SecretField::Notes, ""),
            ],
        )
    }

    #[test]
    fn items_and_their_secrets_are_read_from_an_unlocked_vault_only() {
        let (service, _changes) = service(account_with_a_login());
        let locked = "(vault items): expected an unlocked vault | received: locked";
        assert_eq!(service.items(), Err(VaultError::Unavailable(locked.into())));
        let refused = service.reveal("item-2", SecretField::Password, 0).map(|_| ()).unwrap_err();
        assert_eq!(refused, VaultError::Unavailable(locked.into()));

        service.prove_password(MASTER_PASSWORD).unwrap();

        let items = service.items().unwrap();
        let listed: Vec<(&str, ItemType)> =
            items.iter().map(|item| (item.name.as_str(), item.item_type)).collect();
        assert_eq!(listed, [("deploy", ItemType::SshKey), ("GitHub", ItemType::Login)]);
        let password = service.reveal("item-2", SecretField::Password, 0).unwrap().unwrap();
        assert_eq!(password.value.as_str(), "hunter2");
        assert_eq!(format!("{password:?}"), "RevealedSecret { seconds_remaining: None, .. }");
    }

    #[test]
    fn a_totp_field_reveals_the_current_code_and_how_long_it_lasts() {
        let (service, _changes) = service(account_with_a_login());
        service.prove_password(MASTER_PASSWORD).unwrap();

        let code = service.reveal("item-2", SecretField::Totp, 1_000_000_007).unwrap().unwrap();

        assert_eq!(code.value.as_str(), FAKE_TOTP_CODE);
        // 17 seconds into a 30-second step.
        assert_eq!(code.seconds_remaining, Some(13));
    }

    #[test]
    fn a_revealed_secret_counts_as_use_and_an_absent_or_empty_one_does_not() {
        let (service, _changes) = service(account_with_a_login());
        service.prove_password(MASTER_PASSWORD).unwrap();
        let unlocked = service.last_used();
        std::thread::sleep(Duration::from_millis(2));

        // Notes stored empty, and no card number at all.
        assert!(service.reveal("item-2", SecretField::Notes, 0).unwrap().is_none());
        assert!(service.reveal("item-2", SecretField::CardNumber, 0).unwrap().is_none());
        assert_eq!(service.last_used(), unlocked, "(nothing revealed): expected no use counted");

        assert!(service.reveal("item-2", SecretField::Password, 0).unwrap().is_some());
        assert!(service.last_used() > unlocked, "(password revealed): expected a use counted");
    }

    #[test]
    fn the_private_key_of_an_ssh_key_item_is_never_revealed() {
        let (service, _changes) = service(account_with_a_login());
        service.prove_password(MASTER_PASSWORD).unwrap();

        // The account would hand it over; the service does not ask.
        let refused =
            service.reveal("item-1", SecretField::SshPrivateKey, 0).map(|_| ()).unwrap_err();

        assert_eq!(refused, VaultError::Unavailable(PRIVATE_KEY_REFUSAL.into()));
    }

    #[test]
    fn names_are_made_unique_against_the_keys_already_served() {
        let taken = |name: &str| matches!(name, "work" | "work (vault)");
        assert_eq!(unique_name("git", "0123456789", taken), "git");
        assert_eq!(unique_name("work", "0123456789", |name| name == "work"), "work (vault)");
        assert_eq!(unique_name("work", "0123456789", taken), "work (vault 01234567)");
    }

    #[test]
    fn a_master_key_change_prints_no_password() {
        let change = MasterKeyChange {
            current_password: "current secret",
            new_password: Some("new secret"),
            key_file: KeyFileChange::Keep,
        };
        let printed = format!("{change:?}");
        assert!(
            !printed.contains("current secret") && !printed.contains("new secret"),
            "(MasterKeyChange debug): expected the passwords redacted | received: {printed}"
        );
        assert!(printed.contains("Keep"), "(MasterKeyChange debug): expected the key file change");
    }
}
