// SPDX-License-Identifier: GPL-3.0-or-later

//! What a vault takes as a write, and how the service carries one out: the write, then the
//! sync after it, in one turn. The commands that ask for a write are in
//! [`write`](super::write).

use std::any::Any;
use std::cell::Cell;
use std::fmt;
use std::sync::PoisonError;

use chaveiro_core::secret::scrub_stack;
use chaveiro_prompt_proto as proto;

use super::account::account_handoff;
use super::{
    EditableItem, NetworkUse, SshKeyItem, SyncError, VaultAccount, VaultChange, VaultError,
    VaultService, VaultState, VaultWarning, VaultWrite, transfer,
};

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
    /// The name the dialog and the item list show, as
    /// [`VaultItem::folder`](super::VaultItem::folder) gives it.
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

/// The writing of `account`, or why it has none.
pub(super) fn writing(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultWriting, WriteError> {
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
pub(super) struct DatabaseOnly {
    /// What a write that reaches such a vault is refused under.
    pub(super) operation: &'static str,
    /// Why a KeePass database is expected.
    pub(super) expected: &'static str,
    /// What the vault is, to that write.
    pub(super) received: &'static str,
    /// Where the account of a server makes the change.
    pub(super) instead: &'static str,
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

pub(super) const FOLDER_CHANGES: DatabaseOnly = DatabaseOnly {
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

pub(super) const ITEM_HISTORY: DatabaseOnly = DatabaseOnly {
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

pub(super) const DATABASE_SETTINGS: DatabaseOnly = DatabaseOnly {
    operation: "database settings",
    expected: "whose key derivation, cipher and limits are set here",
    received: "settings are not changed from here",
    instead: "its settings are changed in the web vault",
};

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
    pub(super) fn not_unlocked(what: &str, state: &VaultState) -> Self {
        let (closed, received) = closed_vault(state);
        Self::closed(what, closed, &received)
    }

    fn closed(what: &str, closed: ClosedVault, received: &str) -> Self {
        Self::NotUnlocked(
            closed,
            format!("({what}): expected an unlocked vault | received: {received}"),
        )
    }
}

/// Which way a vault in `state` is not unlocked, and the words for it.
fn closed_vault(state: &VaultState) -> (ClosedVault, String) {
    match state {
        VaultState::LoggedOut { reason: Some(reason) } => {
            (ClosedVault::LoggedOut, format!("logged out, {reason}"))
        }
        VaultState::LoggedOut { reason: None } => (ClosedVault::LoggedOut, "logged out".to_owned()),
        VaultState::Locked { .. } | VaultState::Unlocked { .. } => {
            (ClosedVault::Locked, "locked".to_owned())
        }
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
    /// The sync that followed, with warnings as
    /// [`VaultSync::finish_sync`](super::VaultSync::finish_sync) returns them. The write stands
    /// even when the sync failed.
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
    /// Create all these items, and the folders they name, in one write. They are taken out
    /// when the write starts, and wiped before its network half runs.
    Import(&'a Cell<Vec<transfer::ImportedItem>>),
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
    /// as [`VaultSync::finish_sync`](super::VaultSync::finish_sync) does.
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

impl VaultService {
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
    /// [`CheckedTrashError::Write`] for the trash's other failures, and for a vault that was
    /// closed before the check was over, as in [`VaultService::write_if_unchanged`].
    pub(crate) fn trash_if_unchanged(
        &self,
        id: &str,
        unchanged: &dyn Fn() -> Result<(), CheckedTrashError>,
    ) -> Result<Written, CheckedTrashError> {
        let times_closed = self.times_closed();
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = self.sync_in_turn() {
            return Err(match self.closed_since(times_closed, Some(&error)) {
                Some(closed) => CheckedTrashError::Write(closed),
                None => CheckedTrashError::Changed(format!(
                    "the vault did not sync before the check: {error}"
                )),
            });
        }
        unchanged().map_err(|error| match (error, self.closed_since(times_closed, None)) {
            (CheckedTrashError::Changed(_), Some(closed)) => CheckedTrashError::Write(closed),
            (error, _) => error,
        })?;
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
    /// with nothing written; [`CheckedWriteError::Write`] for the write's own failures, and
    /// for a vault that was closed before the check was over, by a lock or by what the sync
    /// brought: what the check then says is about that, not about a change.
    pub(crate) fn write_if_unchanged(
        &self,
        plan: &PlannedWrite<'_>,
        unchanged: &dyn Fn() -> Result<(), String>,
    ) -> Result<Written, CheckedWriteError> {
        let times_closed = self.times_closed();
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = self.sync_in_turn() {
            return Err(match self.closed_since(times_closed, Some(&error)) {
                Some(closed) => CheckedWriteError::Write(closed),
                None => CheckedWriteError::Changed(format!(
                    "the vault did not sync before the check: {error}"
                )),
            });
        }
        unchanged().map_err(|reason| match self.closed_since(times_closed, None) {
            Some(closed) => CheckedWriteError::Write(closed),
            None => CheckedWriteError::Changed(reason),
        })?;
        let written = self.write_in_turn(plan);
        self.sealer_checked(written).map_err(CheckedWriteError::Write)
    }

    /// The failure of a write whose vault was closed since it had been closed `times_closed`
    /// times ([`VaultService::times_closed`]), even if it is unlocked again; `None` for one
    /// that stayed open. `failed_sync` is how the sync before the write's check failed: one
    /// that closed the vault itself says why, and one that only came after a lock does not.
    pub(crate) fn closed_since(
        &self,
        times_closed: u64,
        failed_sync: Option<&SyncError>,
    ) -> Option<WriteError> {
        let state = self.state();
        if state.is_unlocked() && self.times_closed() == times_closed {
            return None;
        }
        let (closed, mut received) = closed_vault(&state);
        if let Some(error) = failed_sync
            && !matches!(error, SyncError::Superseded(_))
        {
            received = format!("{received}, {error}");
        }
        // An unlock does not get a write through to a server that ended the session.
        Some(if matches!(state, VaultState::Locked { login_required: true, .. }) {
            WriteError::LoginRequired(received)
        } else {
            WriteError::closed("vault write", closed, &received)
        })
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
                PlannedWrite::Import(items) => writer.start_import(&items.take())?,
            }
        };
        // The request opened the user key to get here, and the server may take minutes.
        scrub_stack();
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
}

#[cfg(test)]
mod tests;
