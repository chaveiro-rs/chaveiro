// SPDX-License-Identifier: GPL-3.0-or-later

//! Talking to the daemon off the window's thread.
//!
//! The window never waits on the daemon. A [`Watcher`] thread holds a subscription to the
//! daemon's events, and a [`Poller`] thread asks how the daemon is doing when an event says
//! something changed, or at a cadence the window sets when the daemon sends no events.
//! Every action the user takes runs as a [`Job`] on a thread of its own: an unlock or a field behind a confirmation can take as long as the
//! user takes to answer the daemon's dialog. Results come back as [`Event`]s through a
//! sink, which the executable points at the window's event loop and tests at a channel.
//! Plain threads and channels: there is no async runtime in the workspace.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread;
use std::time::Duration;

use crate::vault_setup::NewDatabase;
use chaveiro_autotype::{Desktop, Pace, TargetWindow, TypedText, TypingError};
use chaveiro_core::shortcut::Shortcut;
use chaveiro_proto::{
    DaemonStatus, ErrorCode, Event as DaemonEvent, NewVaultSource, PasswordRules,
    QUICK_ANSWER_WAIT, Request, RequestScope, Response, SecretText, SettingEdit, SshKey,
    SshKeyMaterial, SshKeyPolicy, VaultCard, VaultCardChanges, VaultIdentity, VaultIdentityChanges,
    VaultLogin, VaultLoginChanges, VaultMergePick, VaultNewItem, VaultNewSshKey, VaultNote,
    VaultNoteChanges, VaultSshKeyChanges, VaultSshKeyPolicy,
};

use crate::activity::REQUESTED_RECORDS;
use crate::daemon::{Daemon, DaemonError, Withdrawal};
use crate::global_shortcut::ShortcutError;

/// Where results go. Called from worker threads.
pub type EventSink = Arc<dyn Fn(Event) + Send + Sync>;

/// Why a field is fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldPurpose {
    /// To put it on the clipboard.
    Copy,
    /// To show it in the window.
    Reveal,
    /// To type it into another program.
    Type,
}

/// Something the user asked of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// The items of the vault.
    FetchItems,
    /// The items in the vault's trash.
    FetchTrash,
    /// A search of notes and text fields, which the daemon asks about as it asks for a
    /// secret.
    SearchContent {
        /// The words searched for.
        search: String,
    },
    /// A login; the daemon asks for the master password in its dialog.
    Login {
        /// The account; `None` takes the configured one.
        email: Option<String>,
    },
    /// An unlock; the daemon asks for the master password in its dialog.
    Unlock,
    /// Makes a new KeePass database for the first vault; the daemon asks for its master
    /// password.
    CreateDatabase {
        /// The file to make.
        database: NewDatabase,
        /// The vault to set up once it is made.
        then: NewVaultSource,
    },
    /// Sets up the first vault; the daemon asks in its dialog.
    SetUpVault {
        /// What it reads.
        source: NewVaultSource,
        /// Whether its database was just made for it.
        created: bool,
    },
    /// Locks the vault.
    Lock,
    /// Locks every vault of an agent that serves several: a lock that names none.
    LockVaults,
    /// Brings the vault from the server.
    Sync,
    /// What quick unlock is doing on this device; the daemon asks nothing.
    FetchQuickUnlock,
    /// Turns quick unlock on, in the daemon's dialog, or off, without one.
    SetQuickUnlock {
        /// On rather than off.
        on: bool,
    },
    /// One field of one item.
    GetField {
        /// The item's full id.
        item_id: String,
        /// The field, as `vault-get` names it.
        field: String,
        /// What the value is for.
        purpose: FieldPurpose,
        /// Whether the daemon may open its dialog for it. False for a fetch the user did not
        /// ask for, a one-time code refreshing by itself: what would need a dialog is
        /// refused instead.
        prompt: bool,
    },
    /// Locks one SSH key, or all of them.
    LockKeys {
        /// The key's name; `None` for every key.
        key: Option<String>,
    },
    /// Unlocks one SSH key for the time its policy keeps it; the daemon asks for its
    /// secret in its dialog.
    UnlockKey {
        /// The key's name.
        key: String,
    },
    /// Gives a key a new policy; the daemon asks in its dialog and writes its
    /// configuration.
    SetPolicy {
        /// The key's name.
        key: String,
        /// The whole policy, boxed to keep every job small.
        policy: Box<SshKeyPolicy>,
    },
    /// The newest records of the audit log.
    FetchActivity,
    /// The settings outside the keys, for the Settings page.
    FetchSettings,
    /// Settings changed on the Settings page; the agent asks about what loosens.
    SetSettings {
        /// Each setting and its new value.
        edits: Vec<SettingEdit>,
    },
    /// A random password made to `rules`; the daemon asks nothing.
    GeneratePassword {
        /// What it is made of.
        rules: PasswordRules,
        /// Which request of the window this is, so that only the latest answer counts;
        /// 0 for the check of whether the daemon writes at all.
        asked: u64,
    },
    /// A write to the vault; the daemon asks in its dialog first.
    WriteItem {
        /// Which write of the window this is, to withdraw it and to match its answer.
        write: u64,
        /// What it writes.
        what: ItemWrite,
    },
    /// A new SSH key item; the daemon asks in its dialog first.
    CreateSshKey {
        /// Which write of the window this is, as for [`Job::WriteItem`].
        write: u64,
        /// The key, boxed to keep every job small.
        key: Box<NewKeyJob>,
    },
    /// The folders of the vault, empty ones and those in a recycle bin included.
    /// Group names and counts only: no secret.
    FetchFolders,
    /// The collections a new item may go in, for the new item form. Names only.
    FetchCollections,
    /// A write to a folder; the daemon asks in its dialog first.
    WriteFolder {
        /// Which write of the window this is, as for [`Job::WriteItem`].
        write: u64,
        /// What it does.
        what: FolderWrite,
    },
    /// The earlier versions of a KeePass entry: which fields each differs in, never a value.
    FetchHistory {
        /// The item's full id.
        item_id: String,
    },
    /// The fields of an item and of an item of another vault it would merge into, and where
    /// they differ, never a value. The agent opens no dialog for it.
    FetchMergePreview {
        /// The item that moves, by its full id, in the vault the job is for.
        item_id: String,
        /// The vault the item would go to, by its name in the configuration.
        to: String,
        /// The full id of the item of `to` it would merge into.
        into: String,
    },
    /// One entry of the password history of an item of a server vault, to put on the
    /// clipboard. The agent asks as for a password.
    CopyHistoryPassword {
        /// The item's full id.
        item_id: String,
        /// The entry of its password history, 1 for the oldest.
        number: u32,
    },
    /// Brings an earlier version of a KeePass entry back; the daemon asks in its dialog
    /// first.
    WriteHistory {
        /// Which write of the window this is, as for [`Job::WriteItem`].
        write: u64,
        /// The item's full id.
        item_id: String,
        /// The version to bring back, 1 for the oldest, as the list numbers them.
        number: u32,
    },
    /// Deletes everything in the recycle bin of a KeePass database for good; the daemon
    /// asks in its dialog first, saying how much goes.
    EmptyTrash {
        /// Which write of the window this is, as for [`Job::WriteItem`].
        write: u64,
    },
    /// A new window in place of this one, which then ends: see
    /// [`crate::model::AppModel::replacement_if_due`].
    ReplaceWindow,
    /// Whether the daemon still takes this process for its window, after the answer to
    /// [`Job::ReplaceWindow`] was lost: a `watch` that is closed once answered, which
    /// answers [`Response::Watching`].
    CheckStanding,
}

/// What a [`Job::CreateSshKey`] makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKeyJob {
    /// The item's name; empty for an import, which then takes the key's comment or the
    /// file's name, as `chaveiro ssh import` does.
    pub name: String,
    /// Where the key comes from.
    pub source: NewKeySource,
    /// The policy settings that differ from the vault default.
    pub policy: VaultSshKeyPolicy,
    /// The folder the item goes in; `None` for no folder, and always `None` for an agent
    /// that does not list the feature, whose form does not offer the input.
    pub folder: Option<String>,
}

/// Where the key of a [`NewKeyJob`] comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewKeySource {
    /// The agent generates an Ed25519 key once the user approved.
    Generate,
    /// A private key file this process reads on the job's thread and sends as read, with its
    /// passphrase, for the agent to decrypt.
    Import {
        /// The file's path.
        path: String,
        /// Its passphrase, when one was typed; wiped when the job goes.
        passphrase: Option<SecretText>,
    },
}

/// What a [`Job::WriteItem`] writes. The secrets of a new login or of an edit travel in
/// [`chaveiro_proto::SecretText`], wiped when the job goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemWrite {
    /// A new login.
    Create(Box<VaultLogin>),
    /// Changes to the login of this id.
    Edit {
        /// The item's full id.
        item_id: String,
        /// What changes.
        changes: Box<VaultLoginChanges>,
    },
    /// A new note, card or identity.
    CreateTyped(Box<TypedItem>),
    /// A new item of an organization, in some of its collections.
    CreateShared {
        /// The organization's id.
        organization: String,
        /// The collections' ids.
        collections: Vec<String>,
        /// The item.
        item: Box<VaultNewItem>,
    },
    /// Changes to the note, card or identity of this id.
    EditTyped {
        /// The item's full id.
        item_id: String,
        /// What changes.
        changes: Box<TypedChanges>,
    },
    /// Moves the item of this id to the trash.
    Trash {
        /// The item's full id.
        item_id: String,
    },
    /// Brings the trashed item of this id back.
    Restore {
        /// The item's full id.
        item_id: String,
    },
    /// Deletes the trashed item of this id for good.
    Delete {
        /// The item's full id.
        item_id: String,
    },
    /// Moves the item of this id to the vault `to`, as a new item there: the agent reads
    /// and writes its secrets, and the window sees none of them.
    MoveTo {
        /// The item's full id.
        item_id: String,
        /// The vault it goes to, by its name in the configuration.
        to: String,
    },
    /// Moves the item of this id into the item `into` of the vault `to`, as `picks` decide
    /// the fields the two hold differently. Like [`ItemWrite::MoveTo`], the agent reads and
    /// writes the secrets: a pick names a field and a side, never a value.
    MergeInto {
        /// The item's full id.
        item_id: String,
        /// The vault it goes to, by its name in the configuration.
        to: String,
        /// The full id of the item of `to` it merges into.
        into: String,
        /// One pick for each field of the comparison that differs, no more and no fewer.
        picks: Vec<VaultMergePick>,
    },
}

/// What a [`Job::WriteFolder`] does to a folder. A folder is named by its path, as
/// [`chaveiro_proto::VaultFolder::path`] gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderWrite {
    /// Makes a folder at the top level.
    Create {
        /// Its name.
        name: String,
    },
    /// Gives the folder a new name: one name, not a path.
    Rename {
        /// The folder's path.
        folder: String,
        /// Its new name.
        name: String,
    },
    /// Moves the folder, with all it holds, into another folder or to the top level.
    Move {
        /// The folder's path.
        folder: String,
        /// The folder it goes into; `None` for the top level.
        parent: Option<String>,
    },
    /// Removes the folder with all it holds: to the recycle bin, or for good where the
    /// database has none.
    Remove {
        /// The folder's path.
        folder: String,
    },
    /// Brings a folder back out of the recycle bin.
    Restore {
        /// The folder's path below the recycle bin.
        folder: String,
    },
}

impl FolderWrite {
    /// The request that carries the write out.
    pub(crate) fn request(&self) -> Request {
        match self {
            Self::Create { name } => {
                Request::VaultFolderCreate { name: name.clone(), parent: None }
            }
            Self::Rename { folder, name } => {
                Request::VaultFolderRename { folder: folder.clone(), name: name.clone() }
            }
            Self::Move { folder, parent } => {
                Request::VaultFolderMove { folder: folder.clone(), parent: parent.clone() }
            }
            Self::Remove { folder } => Request::VaultFolderRemove { folder: folder.clone() },
            Self::Restore { folder } => Request::VaultFolderRestore { folder: folder.clone() },
        }
    }

    /// The path of the folder the write is about.
    #[must_use]
    pub fn folder(&self) -> &str {
        match self {
            Self::Create { name } => name,
            Self::Rename { folder, .. }
            | Self::Move { folder, .. }
            | Self::Remove { folder }
            | Self::Restore { folder } => folder,
        }
    }
}

/// A new item of a type other than a login, as [`ItemWrite::CreateTyped`] sends it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "ItemWrite boxes it whole, so the identity's size costs one allocation"
)]
pub enum TypedItem {
    /// A secure note.
    Note(VaultNote),
    /// A payment card.
    Card(VaultCard),
    /// An identity.
    Identity(VaultIdentity),
}

/// The changes of [`ItemWrite::EditTyped`], by the item's type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "ItemWrite boxes it whole, so the identity's size costs one allocation"
)]
pub enum TypedChanges {
    /// To a secure note.
    Note(VaultNoteChanges),
    /// To a card.
    Card(VaultCardChanges),
    /// To an identity.
    Identity(VaultIdentityChanges),
    /// To the name, notes, folder and policy of an SSH key item.
    SshKey(VaultSshKeyChanges),
}

impl TypedChanges {
    /// What the changes touch, as each type's `touched` names it; empty when nothing.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        match self {
            Self::Note(changes) => changes.touched(),
            Self::Card(changes) => changes.touched(),
            Self::Identity(changes) => changes.touched(),
            Self::SshKey(changes) => changes.touched(),
        }
    }
}

impl ItemWrite {
    /// The request that carries the write out.
    pub(crate) fn request(&self) -> Request {
        match self {
            Self::Create(login) => Request::VaultCreateLogin { login: (**login).clone() },
            Self::Edit { item_id, changes } => {
                Request::VaultEditLogin { item: item_id.clone(), changes: (**changes).clone() }
            }
            Self::CreateTyped(new) => match &**new {
                TypedItem::Note(note) => Request::VaultCreateNote { note: note.clone() },
                TypedItem::Card(card) => Request::VaultCreateCard { card: card.clone() },
                TypedItem::Identity(identity) => {
                    Request::VaultCreateIdentity { identity: identity.clone() }
                }
            },
            Self::CreateShared { organization, collections, item } => {
                Request::VaultCreateInCollections {
                    organization: organization.clone(),
                    collections: collections.clone(),
                    item: (**item).clone(),
                }
            }
            Self::EditTyped { item_id, changes } => {
                let item = item_id.clone();
                match &**changes {
                    TypedChanges::Note(changes) => {
                        Request::VaultEditNote { item, changes: changes.clone() }
                    }
                    TypedChanges::Card(changes) => {
                        Request::VaultEditCard { item, changes: changes.clone() }
                    }
                    TypedChanges::Identity(changes) => {
                        Request::VaultEditIdentity { item, changes: changes.clone() }
                    }
                    TypedChanges::SshKey(changes) => {
                        Request::VaultEditSshKey { item, changes: changes.clone() }
                    }
                }
            }
            Self::Trash { item_id } => Request::VaultTrash { item: item_id.clone() },
            Self::Restore { item_id } => Request::VaultRestore { item: item_id.clone() },
            Self::Delete { item_id } => Request::VaultDelete { item: item_id.clone() },
            Self::MoveTo { item_id, to } => Request::VaultMove {
                item: item_id.clone(),
                to: to.clone(),
                into: None,
                picks: Vec::new(),
            },
            Self::MergeInto { item_id, to, into, picks } => Request::VaultMove {
                item: item_id.clone(),
                to: to.clone(),
                into: Some(into.clone()),
                picks: picks.clone(),
            },
        }
    }

    /// A new item saved in `collections` of `organization` instead of the user's own
    /// vault; any other write stays as it is.
    pub(crate) fn placed_in(self, organization: String, collections: Vec<String>) -> Self {
        let item = match self {
            Self::Create(login) => VaultNewItem::Login(*login),
            Self::CreateTyped(new) => match *new {
                TypedItem::Note(note) => VaultNewItem::Note(note),
                TypedItem::Card(card) => VaultNewItem::Card(card),
                TypedItem::Identity(identity) => VaultNewItem::Identity(identity),
            },
            other => return other,
        };
        Self::CreateShared { organization, collections, item: Box::new(item) }
    }

    /// The id of the item the write is about; `None` for a create.
    #[must_use]
    pub fn item_id(&self) -> Option<&str> {
        match self {
            Self::Create(_) | Self::CreateTyped(_) | Self::CreateShared { .. } => None,
            Self::Edit { item_id, .. }
            | Self::EditTyped { item_id, .. }
            | Self::Trash { item_id }
            | Self::Restore { item_id }
            | Self::Delete { item_id }
            | Self::MoveTo { item_id, .. }
            | Self::MergeInto { item_id, .. } => Some(item_id),
        }
    }
}

impl Job {
    /// The request that carries the job out. An import reads its key file here, so call it
    /// on a worker thread.
    ///
    /// # Errors
    ///
    /// [`DaemonError::Failed`] for a key file that cannot be read; the message names the
    /// file, never its content.
    pub fn request(&self) -> Result<Request, DaemonError> {
        if let Self::CreateSshKey { key, .. } = self {
            return new_key_request(key);
        }
        Ok(self.plain_request())
    }

    /// The request of a job that reads nothing first.
    fn plain_request(&self) -> Request {
        match self {
            // In the background, after an unlock or a change: a vault locked meanwhile is
            // refused rather than asking for the master password out of the blue.
            Self::FetchItems => Request::VaultItems { search: None, prompt: false },
            Self::Login { email } => {
                Request::VaultLogin { email: email.clone(), accept_kdf_change: false }
            }
            Self::Unlock => Request::VaultUnlock,
            Self::CreateDatabase { database, .. } => Request::VaultKeepassCreate {
                path: database.path.clone(),
                key_file: database.key_file.clone(),
            },
            Self::SetUpVault { source, .. } => Request::VaultSetup { source: source.clone() },
            Self::Lock | Self::LockVaults => Request::VaultLock,
            Self::Sync => Request::VaultSync,
            Self::FetchQuickUnlock => Request::VaultQuickUnlockStatus,
            Self::SetQuickUnlock { on: true } => Request::VaultQuickUnlockEnable,
            Self::SetQuickUnlock { on: false } => Request::VaultQuickUnlockDisable,
            Self::GetField { item_id, field, prompt, .. } => {
                Request::VaultGet { item: item_id.clone(), field: field.clone(), prompt: *prompt }
            }
            Self::LockKeys { key } => Request::SshLock { key: key.clone() },
            Self::UnlockKey { key } => Request::SshUnlock { key: key.clone(), keep_for: None },
            Self::SetPolicy { key, policy } => {
                Request::SshSetPolicy { key: key.clone(), policy: (**policy).clone() }
            }
            // One more than the window keeps, to know whether the log holds older ones.
            Self::FetchActivity => Request::AuditTail { limit: REQUESTED_RECORDS },
            Self::FetchSettings => Request::Settings,
            Self::SetSettings { edits } => Request::SettingsSet { settings: edits.clone() },
            Self::GeneratePassword { rules, .. } => {
                Request::VaultGeneratePassword { rules: *rules }
            }
            Self::WriteItem { what, .. } => what.request(),
            Self::FetchTrash => Request::VaultTrashed { search: None, prompt: false },
            Self::SearchContent { search } => {
                Request::VaultSearch { search: search.clone(), prompt: true }
            }
            // Like the items: in the background, never asking for the master password.
            Self::FetchFolders => Request::VaultFolders { prompt: false },
            Self::FetchCollections => Request::VaultCollections { prompt: false },
            Self::WriteFolder { what, .. } => what.request(),
            Self::FetchHistory { item_id } => {
                Request::VaultHistory { item: item_id.clone(), prompt: false }
            }
            Self::FetchMergePreview { item_id, to, into } => Request::VaultMergePreview {
                item: item_id.clone(),
                to: to.clone(),
                into: into.clone(),
            },
            Self::CopyHistoryPassword { item_id, number } => Request::VaultHistoryPassword {
                item: item_id.clone(),
                number: *number,
                prompt: true,
            },
            Self::WriteHistory { item_id, number, .. } => {
                Request::VaultHistoryRestore { item: item_id.clone(), number: *number }
            }
            Self::EmptyTrash { .. } => Request::VaultTrashEmpty,
            Self::ReplaceWindow => Request::ReplaceWindow,
            // A subscription dropped once its first answer says whether the daemon took this
            // process for its window. Sent as any request, that answer has a time limit, which
            // `Daemon::watch` has not: a raise waits for it.
            Self::CheckStanding => Request::Watch,
            // Not reached: `request` reads an import first.
            Self::CreateSshKey { key, .. } => generated_key_request(key),
        }
    }

    /// Whether the job's request is about one vault, and so names it beside several.
    #[must_use]
    pub fn is_vault_scoped(&self) -> bool {
        match self {
            // Its `vault-lock` names none, which locks every vault.
            Self::LockVaults => false,
            // Its request holds what was typed: not built just to be asked.
            Self::WriteItem { .. } => true,
            job => job.plain_request().scope() == RequestScope::Vault,
        }
    }

    /// The number of a write, which the user may withdraw while its dialog is up.
    #[must_use]
    pub const fn write_number(&self) -> Option<u64> {
        match self {
            Self::WriteItem { write, .. }
            | Self::CreateSshKey { write, .. }
            | Self::WriteFolder { write, .. }
            | Self::WriteHistory { write, .. }
            | Self::EmptyTrash { write } => Some(*write),
            _ => None,
        }
    }
}

/// The request of a key the agent generates.
fn generated_key_request(key: &NewKeyJob) -> Request {
    Request::VaultCreateSshKey {
        key: VaultNewSshKey {
            name: key.name.trim().to_owned(),
            material: SshKeyMaterial::Generate { algorithm: "ed25519".to_owned() },
            notes: None,
            favorite: false,
            policy: key.policy.clone(),
            folder: key.folder.clone(),
        },
    }
}

/// The request of a new key: generated by the agent, or a key file read here and sent as
/// read, with its passphrase, for the agent to decrypt. An empty name lets the agent name
/// the key after its comment, else the file.
fn new_key_request(key: &NewKeyJob) -> Result<Request, DaemonError> {
    let NewKeySource::Import { path, passphrase } = &key.source else {
        return Ok(generated_key_request(key));
    };
    let contents = crate::key_creator::read_key_file(path).map_err(DaemonError::Failed)?;
    Ok(Request::VaultCreateSshKey {
        key: VaultNewSshKey {
            name: key.name.trim().to_owned(),
            material: SshKeyMaterial::ImportFile {
                contents,
                passphrase: passphrase.clone(),
                file_name: crate::key_creator::key_file_name(path),
            },
            notes: None,
            favorite: false,
            policy: key.policy.clone(),
            folder: key.folder.clone(),
        },
    })
}

/// Types `text` into `target` on a thread of its own, which waits for the target to get
/// the keyboard; [`Event::Typed`] says how it went.
pub fn start_typing(
    desktop: Arc<dyn Desktop>,
    target: TargetWindow,
    text: TypedText,
    pace: Pace,
    sink: &EventSink,
) {
    let sink = Arc::clone(sink);
    thread::spawn(move || {
        let outcome = chaveiro_autotype::type_into(&*desktop, &target, &text, &pace);
        // Wiped before the window hears of the end, which may end this process.
        drop(text);
        sink(Event::Typed { outcome });
    });
}

/// What the workers report.
#[derive(Debug)]
pub enum Event {
    /// The system could not open the address of a login.
    AddressNotOpened {
        /// What it said.
        message: String,
    },
    /// The system-wide shortcut was pressed.
    ShortcutPressed {
        /// The window that was in front then, where the system says.
        front: Option<TargetWindow>,
    },
    /// Typing into another program ended.
    Typed {
        /// Why not all of it was typed, when it was not.
        outcome: Result<(), TypingError>,
    },
    /// Whether the system gave the window the shortcut it asked for.
    ShortcutHeld {
        /// What was asked for.
        shortcut: Shortcut,
        /// Why not, when it did not.
        outcome: Result<(), ShortcutError>,
    },
    /// The daemon answered a poll. `keys` is `None` when the key list could not be read.
    Polled {
        /// The answer to `status`.
        status: Box<DaemonStatus>,
        /// The answer to `ssh-keys`.
        keys: Option<Vec<SshKey>>,
        /// The answer to `vault-items`, asked for along with the keys when this poll found
        /// the vault unlocked after one that did not; `None` when it was not asked.
        items: Option<Result<Response, DaemonError>>,
    },
    /// A poll found no daemon, or one that failed to answer.
    Unreachable {
        /// Why.
        error: DaemonError,
    },
    /// A job ended.
    Finished {
        /// The vault the job's request named, as [`start_job`] was given it; `None` for a
        /// request that named none.
        vault: Option<String>,
        /// The job.
        job: Job,
        /// The daemon's answer.
        outcome: Result<Response, DaemonError>,
    },
    /// A subscription to the daemon's events is open.
    Watching {
        /// The daemon took this process for the window it started.
        window: bool,
    },
    /// The daemon sent an event.
    Changed(DaemonEvent),
    /// The subscription ended: the daemon stopped, or dropped this subscriber. The
    /// [`Watcher`] subscribes again shortly.
    WatchEnded,
    /// Subscribing failed; the [`Watcher`] tries again later.
    WatchFailed {
        /// Why.
        error: DaemonError,
    },
    /// The daemon is older than events. The [`Watcher`] has ended; polling is all there is.
    WatchUnsupported,
}

/// Asks the daemon how it is doing, and returns the event that says so.
pub fn poll_once(daemon: &dyn Daemon) -> Event {
    event_of_status(daemon, daemon.call(&Request::Status), false)
}

/// The keys in the daemon's answer to `ssh-keys`, if it gave one.
fn keys_of(answer: Result<Response, DaemonError>) -> Option<Vec<SshKey>> {
    match answer {
        Ok(Response::SshKeys { keys }) => Some(keys),
        _ => None,
    }
}

/// The event that says how the daemon is doing, from its answer to `status`; the keys are
/// asked for next.
///
/// With `prefetch_items`, a status that says the vault is unlocked also asks for the items,
/// at the same time as the keys: the window would ask for them as soon as it read the
/// status, and the list shows one round trip sooner this way.
fn event_of_status(
    daemon: &dyn Daemon,
    status: Result<Response, DaemonError>,
    prefetch_items: bool,
) -> Event {
    match status {
        Ok(Response::Status(status)) => {
            let unlocked = status
                .vault
                .as_ref()
                .is_some_and(|vault| vault.state == chaveiro_proto::VaultState::Unlocked);
            // Beside several vaults the window lists the one chosen in its sidebar, which
            // the poll does not know: it asks for that one's items itself.
            let one_vault = status.vaults.len() <= 1;
            if !(prefetch_items && unlocked && one_vault) {
                let keys = keys_of(daemon.call(&Request::SshKeys));
                return Event::Polled { status, keys, items: None };
            }
            let (keys, items) = thread::scope(|scope| {
                let items = scope.spawn(|| daemon.call(&Job::FetchItems.plain_request()));
                let keys = keys_of(daemon.call(&Request::SshKeys));
                let items = items.join().unwrap_or_else(|_| {
                    Err(DaemonError::Failed(
                        "(items thread): expected an answer | received: the thread panicked"
                            .to_owned(),
                    ))
                });
                (keys, items)
            });
            Event::Polled { status, keys, items: Some(items) }
        }
        Ok(_) => Event::Unreachable {
            error: DaemonError::Failed(
                "(control response): expected the answer to \"status\" | received: an answer of another kind".to_owned(),
            ),
        },
        Err(error) => Event::Unreachable { error },
    }
}

/// Runs `job` against `daemon` on a thread of its own and reports through `sink`. With
/// `vault`, its request names that vault of a daemon that serves several.
pub fn start_job(daemon: &Arc<dyn Daemon>, vault: Option<String>, job: Job, sink: &EventSink) {
    start_on_thread(daemon, vault, job, None, sink);
}

/// As [`start_job`], for a job the user may withdraw with `withdrawal` while the daemon's
/// dialog is up.
pub fn start_withdrawable_job(
    daemon: &Arc<dyn Daemon>,
    vault: Option<String>,
    job: Job,
    withdrawal: Withdrawal,
    sink: &EventSink,
) {
    start_on_thread(daemon, vault, job, Some(withdrawal), sink);
}

/// Sends `job`'s request, for `vault` when there is one, and waits for the answer.
fn run_job(
    daemon: &dyn Daemon,
    vault: Option<&str>,
    job: &Job,
    withdrawal: Option<&Withdrawal>,
) -> Result<Response, DaemonError> {
    job.request().and_then(|request| match (withdrawal, vault) {
        (Some(withdrawal), vault) => daemon.call_withdrawable(vault, &request, withdrawal),
        (None, Some(vault)) => daemon.call_in_vault(vault, &request),
        (None, None) => daemon.call(&request),
    })
}

fn start_on_thread(
    daemon: &Arc<dyn Daemon>,
    vault: Option<String>,
    job: Job,
    withdrawal: Option<Withdrawal>,
    sink: &EventSink,
) {
    let daemon = Arc::clone(daemon);
    let thread_sink = Arc::clone(sink);
    let job_for_thread = job.clone();
    let vault_for_thread = vault.clone();
    let spawned = thread::Builder::new().name("chaveiro-gui-job".to_owned()).spawn(move || {
        let outcome = run_job(
            daemon.as_ref(),
            vault_for_thread.as_deref(),
            &job_for_thread,
            withdrawal.as_ref(),
        );
        thread_sink(Event::Finished { vault: vault_for_thread, job: job_for_thread, outcome });
    });
    if let Err(error) = spawned {
        sink(Event::Finished {
            vault,
            outcome: Err(DaemonError::Failed(format!(
                "(job thread): expected it to start | received: {error}"
            ))),
            job,
        });
    }
}

enum PollerControl {
    Now,
    Cadence(Option<Duration>),
}

/// How long a poll waits for the agent's answer before the window says the agent does not
/// answer: as long as a `chaveiro` command waits.
pub const NO_ANSWER_AFTER: Duration = QUICK_ANSWER_WAIT;

/// How long the window waits before it tries again when the agent took no connection in
/// time: its pipe instances or its queue were all taken.
pub const POLL_NO_CONNECTION: Duration = Duration::from_secs(60);

/// How often a poll that waits for a late answer looks at what the window asked meanwhile.
const LATE_ANSWER_CHECK: Duration = Duration::from_millis(250);

/// A thread that polls the daemon. It polls once at start, then every cadence, and at once
/// when asked. Without a cadence it polls only when asked, and sleeps meanwhile. It ends
/// when the `Poller` is dropped.
///
/// A poll whose answer is [`NO_ANSWER_AFTER`] late reports [`DaemonError::NoAnswer`] and
/// keeps waiting on the same connection, asking nothing more until the answer comes: on
/// Windows every connection to an agent that hangs keeps one of its four pipe instances
/// taken, which a poll every few seconds would use up. A poll that got no connection at all
/// is tried again after [`POLL_NO_CONNECTION`].
pub struct Poller {
    control: Sender<PollerControl>,
}

impl Poller {
    /// Starts polling `daemon` every `cadence`, or only when asked if it is `None`.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(
        daemon: Arc<dyn Daemon>,
        sink: EventSink,
        cadence: Option<Duration>,
    ) -> Result<Self, String> {
        Self::start_patient(daemon, sink, cadence, NO_ANSWER_AFTER)
    }

    /// As [`Poller::start`], saying the agent does not answer after `patience`.
    fn start_patient(
        daemon: Arc<dyn Daemon>,
        sink: EventSink,
        cadence: Option<Duration>,
        patience: Duration,
    ) -> Result<Self, String> {
        let (control, requests) = mpsc::channel();
        let poll_loop = PollLoop { daemon, sink, requests, cadence, patience, saw_unlocked: false };
        thread::Builder::new()
            .name("chaveiro-gui-poll".to_owned())
            .spawn(move || poll_loop.run())
            .map_err(|error| format!("(poll thread): expected it to start | received: {error}"))?;
        Ok(Self { control })
    }

    /// Polls now, without waiting for the cadence.
    pub fn poll_now(&self) {
        let _ = self.control.send(PollerControl::Now);
    }

    /// Polls every `cadence` from now on, or only when asked; the change itself polls once.
    pub fn set_cadence(&self, cadence: Option<Duration>) {
        let _ = self.control.send(PollerControl::Cadence(cadence));
    }
}

/// The poll thread of a [`Poller`].
struct PollLoop {
    daemon: Arc<dyn Daemon>,
    sink: EventSink,
    requests: Receiver<PollerControl>,
    cadence: Option<Duration>,
    patience: Duration,
    /// Whether the last poll found the vault unlocked.
    saw_unlocked: bool,
}

impl PollLoop {
    fn run(mut self) {
        loop {
            let Some(event) = self.poll() else { return };
            let no_connection =
                matches!(&event, Event::Unreachable { error: DaemonError::NoAnswer(_) });
            (self.sink)(event);
            let wait = if no_connection { Some(POLL_NO_CONNECTION) } else { self.cadence };
            let request = match wait {
                Some(wait) => self.requests.recv_timeout(wait),
                None => self.requests.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match request {
                Ok(PollerControl::Now) | Err(RecvTimeoutError::Timeout) => {}
                Ok(PollerControl::Cadence(new)) => self.cadence = new,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// One poll; `None` when the [`Poller`] was dropped while it waited.
    fn poll(&mut self) -> Option<Event> {
        let status = self.status_waiting_for_a_late_answer()?;
        // The first poll, and the first after the vault was out of reach, carry the items
        // when the vault is unlocked: that is when the window asks for them.
        let event = event_of_status(self.daemon.as_ref(), status, !self.saw_unlocked);
        self.saw_unlocked = match &event {
            Event::Polled { status, .. } => status
                .vault
                .as_ref()
                .is_some_and(|vault| vault.state == chaveiro_proto::VaultState::Unlocked),
            _ => false,
        };
        Some(event)
    }

    /// Asks for the status on a connection of its own, on a thread of its own. An answer
    /// [`PollLoop::patience`] late is reported as [`DaemonError::NoAnswer`], and waited for
    /// on the same connection; whatever the window asks meanwhile, a poll now or a new
    /// cadence, opens no other one.
    fn status_waiting_for_a_late_answer(&mut self) -> Option<Result<Response, DaemonError>> {
        let (answered, answer) = mpsc::channel();
        let daemon = Arc::clone(&self.daemon);
        let asked =
            thread::Builder::new().name("chaveiro-gui-status".to_owned()).spawn(move || {
                let _ = answered.send(daemon.call_unbounded(&Request::Status));
            });
        if let Err(error) = asked {
            return Some(Err(DaemonError::Failed(format!(
                "(status thread): expected it to start | received: {error}"
            ))));
        }
        let ended_unanswered = || {
            Err(DaemonError::Failed(
                "(status thread): expected an answer | received: the thread ended without one"
                    .to_owned(),
            ))
        };
        match answer.recv_timeout(self.patience) {
            Ok(status) => return Some(status),
            Err(RecvTimeoutError::Disconnected) => return Some(ended_unanswered()),
            Err(RecvTimeoutError::Timeout) => {}
        }
        (self.sink)(Event::Unreachable { error: late_answer_error(self.patience) });
        // The window forgot the vault on that: the poll that follows brings the items again.
        self.saw_unlocked = false;
        loop {
            match answer.recv_timeout(LATE_ANSWER_CHECK) {
                Ok(status) => return Some(status),
                Err(RecvTimeoutError::Disconnected) => return Some(ended_unanswered()),
                Err(RecvTimeoutError::Timeout) => {}
            }
            loop {
                match self.requests.try_recv() {
                    Ok(PollerControl::Cadence(new)) => self.cadence = new,
                    Ok(PollerControl::Now) => {}
                    Err(TryRecvError::Empty) => break,
                    // The status thread ends with the answer or with the connection.
                    Err(TryRecvError::Disconnected) => return None,
                }
            }
        }
    }
}

/// What the window says of an agent that has not answered `status` within `waited`.
fn late_answer_error(waited: Duration) -> DaemonError {
    DaemonError::NoAnswer(format!(
        "(agent): expected an answer within {}s | received: none yet; if it hangs, \
         `chaveiro stop --force` ends it",
        waited.as_secs_f32()
    ))
}

/// How long the [`Watcher`] waits before it subscribes again after a failure; it doubles
/// up to [`RESUBSCRIBE_AT_MOST`] while the daemon stays away.
pub const RESUBSCRIBE_AFTER: Duration = Duration::from_secs(1);

/// The longest wait between two subscriptions.
pub const RESUBSCRIBE_AT_MOST: Duration = Duration::from_secs(30);

/// A thread that holds a subscription to the daemon's events and reports each one. It
/// subscribes again when the subscription ends or fails, and ends for good on a daemon
/// that does not know events.
///
/// Dropping the `Watcher` ends the thread at its next wait. A thread waiting for the next
/// event stays until the daemon sends one or closes the connection; it holds nothing but
/// the connection.
pub struct Watcher {
    _stop: Sender<()>,
}

impl Watcher {
    /// Starts watching `daemon`.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(daemon: Arc<dyn Daemon>, sink: EventSink) -> Result<Self, String> {
        let (stop, stopped) = mpsc::channel::<()>();
        thread::Builder::new()
            .name("chaveiro-gui-watch".to_owned())
            .spawn(move || {
                let mut wait = RESUBSCRIBE_AFTER;
                loop {
                    match watch_once(daemon.as_ref(), sink.as_ref()) {
                        WatchOutcome::Ended => wait = RESUBSCRIBE_AFTER,
                        WatchOutcome::Failed => {}
                        WatchOutcome::Unsupported => return,
                    }
                    if stopped.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                        return;
                    }
                    wait = wait.saturating_mul(2).min(RESUBSCRIBE_AT_MOST);
                }
            })
            .map_err(|error| format!("(watch thread): expected it to start | received: {error}"))?;
        Ok(Self { _stop: stop })
    }
}

/// How one subscription went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchOutcome {
    /// It was open, and has ended.
    Ended,
    /// It could not be opened.
    Failed,
    /// The daemon does not know events.
    Unsupported,
}

/// Subscribes once and reports every event until the subscription ends.
fn watch_once(daemon: &dyn Daemon, sink: &(dyn Fn(Event) + Send + Sync)) -> WatchOutcome {
    match daemon.watch() {
        Ok(mut feed) => {
            sink(Event::Watching { window: feed.is_window() });
            while let Ok(Some(event)) = feed.next_event() {
                sink(Event::Changed(event));
            }
            sink(Event::WatchEnded);
            WatchOutcome::Ended
        }
        Err(DaemonError::Refused(refusal)) if refusal.code == ErrorCode::UnknownRequest => {
            sink(Event::WatchUnsupported);
            WatchOutcome::Unsupported
        }
        Err(error) => {
            sink(Event::WatchFailed { error });
            WatchOutcome::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::Receiver;

    use chaveiro_proto::{ControlError, ErrorCode};

    use super::*;
    use crate::fixture::FixtureDaemon;

    /// A daemon that answers each request with what a closure says and counts calls.
    struct ScriptedDaemon {
        calls: Mutex<Vec<String>>,
        answer: fn(&Request) -> Result<Response, DaemonError>,
    }

    impl Daemon for ScriptedDaemon {
        fn call(&self, request: &Request) -> Result<Response, DaemonError> {
            self.calls.lock().unwrap().push(request.name().to_owned());
            (self.answer)(request)
        }

        /// As a daemon older than events.
        fn watch(&self) -> Result<Box<dyn crate::daemon::EventFeed>, DaemonError> {
            self.calls.lock().unwrap().push("watch".to_owned());
            Err(DaemonError::Refused(ControlError::new(ErrorCode::UnknownRequest, "watch")))
        }
    }

    fn fixture(name: &str) -> Arc<FixtureDaemon> {
        let directory =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
        Arc::new(FixtureDaemon::open(&directory).unwrap())
    }

    fn next(events: &Receiver<Event>) -> Event {
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(event) => event,
            Err(error) => panic!("(watcher): expected an event within 5 s | received: {error}"),
        }
    }

    #[test]
    fn the_watcher_reports_events_and_subscribes_again_after_the_daemon_stops() {
        let daemon = fixture("vault");
        let (sink, events) = channel_sink();
        let _watcher = Watcher::start(Arc::clone(&daemon) as Arc<dyn Daemon>, sink).unwrap();
        assert!(matches!(next(&events), Event::Watching { window: false }));
        daemon.call(&Request::SshLock { key: None }).unwrap();
        assert!(matches!(next(&events), Event::Changed(DaemonEvent::SshKeys)));
        // The lock is in the audit log.
        assert!(matches!(next(&events), Event::Changed(DaemonEvent::Audit)));
        daemon.call(&Request::Stop).unwrap();
        assert!(matches!(next(&events), Event::Changed(DaemonEvent::Stopping)));
        assert!(matches!(next(&events), Event::WatchEnded));
        // The fixture is still there after its stop: the next subscription opens.
        assert!(matches!(next(&events), Event::Watching { window: false }));
    }

    #[test]
    fn the_watcher_ends_on_an_old_daemon_and_retries_an_absent_one() {
        let (sink, events) = channel_sink();
        let _old = Watcher::start(fixture("old-agent"), Arc::clone(&sink)).unwrap();
        assert!(matches!(next(&events), Event::WatchUnsupported));

        let (sink, events) = channel_sink();
        let _absent = Watcher::start(fixture("absent"), sink).unwrap();
        assert!(matches!(
            next(&events),
            Event::WatchFailed { error: DaemonError::NotRunning { .. } }
        ));
        assert!(matches!(
            next(&events),
            Event::WatchFailed { error: DaemonError::NotRunning { .. } }
        ));
    }

    #[test]
    fn one_subscription_reports_unsupported_for_an_unknown_request_only() {
        let old = ScriptedDaemon { calls: Mutex::default(), answer: |_| Ok(Response::Stopping) };
        let (sink, events) = channel_sink();
        assert_eq!(watch_once(&old, sink.as_ref()), WatchOutcome::Unsupported);
        assert!(matches!(next(&events), Event::WatchUnsupported));
        assert_eq!(*old.calls.lock().unwrap(), ["watch"]);
    }

    /// An agent that hangs as a request given up on meets it: a subscription, which has no
    /// bound, waits for good.
    struct SilentDaemon;

    impl Daemon for SilentDaemon {
        fn call(&self, _request: &Request) -> Result<Response, DaemonError> {
            Err(DaemonError::NoAnswer("given up on".to_owned()))
        }

        fn watch(&self) -> Result<Box<dyn crate::daemon::EventFeed>, DaemonError> {
            loop {
                thread::park();
            }
        }
    }

    /// A raise waits for this answer, so a hung agent must not hold it back.
    #[test]
    fn asking_where_the_window_stands_gives_up_on_a_hung_agent() {
        let daemon: Arc<dyn Daemon> = Arc::new(SilentDaemon);
        let (sink, events) = channel_sink();
        start_job(&daemon, None, Job::CheckStanding, &sink);
        let event = next(&events);
        assert!(
            matches!(
                event,
                Event::Finished {
                    job: Job::CheckStanding,
                    outcome: Err(DaemonError::NoAnswer(_)),
                    ..
                }
            ),
            "(check standing): expected no answer reported | received: {event:?}"
        );
    }

    fn channel_sink() -> (EventSink, Receiver<Event>) {
        let (sender, receiver) = mpsc::channel();
        let sender = Mutex::new(sender);
        (Arc::new(move |event| drop(sender.lock().unwrap().send(event))), receiver)
    }

    fn standard_fixture() -> Arc<dyn Daemon> {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
        Arc::new(FixtureDaemon::open(&directory).unwrap())
    }

    #[test]
    fn a_poll_reads_the_status_and_the_keys() {
        let Event::Polled { status, keys, .. } = poll_once(standard_fixture().as_ref()) else {
            panic!("expected a poll result");
        };
        assert!(status.vault.is_some());
        assert!(keys.is_some_and(|keys| !keys.is_empty()));
    }

    #[test]
    fn a_poll_asked_to_prefetch_carries_the_items_of_an_unlocked_vault_only() {
        let unlocked = fixture("vault");
        let Event::Polled { items, .. } =
            event_of_status(unlocked.as_ref(), unlocked.call(&Request::Status), true)
        else {
            panic!("(unlocked vault): expected a poll result");
        };
        let Some(Ok(Response::VaultItems { items })) = items else {
            panic!(
                "(unlocked vault, prefetch on): expected the answer to vault-items | received: {items:?}"
            );
        };
        assert!(!items.is_empty(), "(unlocked vault): expected the fixture's items");

        // Not asked for: no items, as for `poll_once`.
        let Event::Polled { items, .. } =
            event_of_status(unlocked.as_ref(), unlocked.call(&Request::Status), false)
        else {
            panic!("(unlocked vault): expected a poll result");
        };
        assert!(items.is_none(), "(prefetch off): expected no items | received: {items:?}");

        // A vault that is not unlocked has none to give, and is not asked.
        let locked = fixture("logged-out");
        let Event::Polled { items, .. } =
            event_of_status(locked.as_ref(), locked.call(&Request::Status), true)
        else {
            panic!("(logged-out vault): expected a poll result");
        };
        assert!(items.is_none(), "(logged-out vault): expected no items | received: {items:?}");
    }

    #[test]
    fn only_the_first_poll_of_an_unlocked_vault_carries_the_items() {
        let (sink, events) = channel_sink();
        let poller =
            Poller::start(standard_fixture(), sink, Some(Duration::from_secs(3600))).unwrap();
        let carried = |event: Event| match event {
            Event::Polled { items, .. } => items.is_some(),
            other => panic!("(poller): expected a poll result | received: {other:?}"),
        };
        assert!(
            carried(next(&events)),
            "(first poll, vault unlocked): expected the items along with the keys"
        );
        poller.poll_now();
        assert!(
            !carried(next(&events)),
            "(second poll, vault still unlocked): expected no items again"
        );
    }

    #[test]
    fn a_poll_that_finds_the_agent_gone_asks_for_the_items_again_when_it_is_back() {
        // Answers `status` as a locked vault, then an unlocked one, then not at all, then
        // an unlocked one again, and counts the `vault-items` asked for.
        struct ComingAndGoing {
            fixture: Arc<FixtureDaemon>,
            statuses: Mutex<usize>,
            item_requests: Mutex<usize>,
        }
        impl Daemon for ComingAndGoing {
            fn call(&self, request: &Request) -> Result<Response, DaemonError> {
                match request {
                    Request::Status => {
                        let mut statuses = self.statuses.lock().unwrap();
                        *statuses += 1;
                        if *statuses == 3 {
                            return Err(DaemonError::NotRunning { endpoint: "e".into() });
                        }
                        let answer = self.fixture.call(request);
                        if *statuses == 1
                            && let Ok(Response::Status(mut status)) = answer
                        {
                            if let Some(vault) = &mut status.vault {
                                vault.state = chaveiro_proto::VaultState::Locked;
                            }
                            return Ok(Response::Status(status));
                        }
                        answer
                    }
                    Request::VaultItems { .. } => {
                        *self.item_requests.lock().unwrap() += 1;
                        self.fixture.call(request)
                    }
                    other => self.fixture.call(other),
                }
            }

            fn watch(&self) -> Result<Box<dyn crate::daemon::EventFeed>, DaemonError> {
                self.fixture.watch()
            }
        }
        let daemon = ComingAndGoing {
            fixture: fixture("vault"),
            statuses: Mutex::new(0),
            item_requests: Mutex::new(0),
        };
        let mut poll_loop = PollLoop {
            daemon: Arc::new(daemon),
            sink: channel_sink().0,
            requests: mpsc::channel().1,
            cadence: None,
            patience: Duration::from_secs(5),
            saw_unlocked: false,
        };
        let mut carried = Vec::new();
        for _ in 0..5 {
            let event = poll_loop.poll().expect("(poll): expected an event");
            carried.push(match event {
                Event::Polled { items, .. } => Some(items.is_some()),
                _ => None,
            });
        }
        // locked, unlocked (items), unreachable, unlocked (items), unlocked (none).
        assert_eq!(
            carried,
            [Some(false), Some(true), None, Some(true), Some(false)],
            "(polls: locked, unlocked, gone, unlocked, unlocked): expected the items on the first \
             poll after the vault was locked or out of reach, and no other"
        );
    }

    #[test]
    fn a_poll_without_a_daemon_or_with_a_strange_answer_is_unreachable() {
        let absent = ScriptedDaemon {
            calls: Mutex::default(),
            answer: |_| Err(DaemonError::NotRunning { endpoint: "e".into() }),
        };
        assert!(matches!(
            poll_once(&absent),
            Event::Unreachable { error: DaemonError::NotRunning { .. } }
        ));
        assert_eq!(
            *absent.calls.lock().unwrap(),
            ["status"],
            "(poll): expected no key request after a failed status"
        );

        let strange =
            ScriptedDaemon { calls: Mutex::default(), answer: |_| Ok(Response::Stopping) };
        let Event::Unreachable { error } = poll_once(&strange) else {
            panic!("expected unreachable")
        };
        assert!(error.to_string().contains("expected the answer to \"status\""), "{error}");
    }

    #[test]
    fn a_job_reports_its_outcome() {
        let daemon: Arc<dyn Daemon> = Arc::new(ScriptedDaemon {
            calls: Mutex::default(),
            answer: |_| {
                Err(DaemonError::Refused(ControlError::new(ErrorCode::NotApproved, "denied")))
            },
        });
        let (sink, events) = channel_sink();
        start_job(&daemon, None, Job::Unlock, &sink);
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(Event::Finished {
                vault: None,
                job: Job::Unlock,
                outcome: Err(DaemonError::Refused(error)),
            }) => {
                assert_eq!(error.code, ErrorCode::NotApproved);
            }
            other => panic!("expected the unlock to finish refused | received: {other:?}"),
        }
    }

    /// A daemon of several vaults that records the vault each request named, and answers
    /// every one as stopping.
    struct NamingDaemon {
        named: Mutex<Vec<(Option<String>, String)>>,
    }

    impl Daemon for NamingDaemon {
        fn call(&self, request: &Request) -> Result<Response, DaemonError> {
            self.named.lock().unwrap().push((None, request.name().to_owned()));
            Ok(Response::Stopping)
        }

        fn call_in_vault(&self, vault: &str, request: &Request) -> Result<Response, DaemonError> {
            self.named.lock().unwrap().push((Some(vault.to_owned()), request.name().to_owned()));
            Ok(Response::Stopping)
        }

        fn watch(&self) -> Result<Box<dyn crate::daemon::EventFeed>, DaemonError> {
            Err(DaemonError::Failed("no events".to_owned()))
        }
    }

    #[test]
    fn a_job_for_a_vault_names_it_and_its_answer_says_which() {
        let daemon = Arc::new(NamingDaemon { named: Mutex::default() });
        let (sink, events) = channel_sink();
        let as_daemon = Arc::clone(&daemon) as Arc<dyn Daemon>;
        start_job(&as_daemon, Some("work".into()), Job::Unlock, &sink);
        match next(&events) {
            Event::Finished { vault, job: Job::Unlock, .. } => assert_eq!(
                vault.as_deref(),
                Some("work"),
                "(unlock of work): expected the answer to name work"
            ),
            other => panic!("(unlock of work): expected it finished | received: {other:?}"),
        }
        let trash = Job::WriteItem { write: 1, what: ItemWrite::Trash { item_id: "1".into() } };
        start_withdrawable_job(
            &as_daemon,
            Some("home".into()),
            trash,
            Withdrawal::default(),
            &sink,
        );
        assert!(
            matches!(next(&events), Event::Finished { vault: Some(name), .. } if name == "home")
        );
        start_job(&as_daemon, None, Job::Lock, &sink);
        assert!(matches!(next(&events), Event::Finished { vault: None, .. }));
        assert_eq!(
            *daemon.named.lock().unwrap(),
            [
                (Some("work".to_owned()), "vault-unlock".to_owned()),
                (Some("home".to_owned()), "vault-trash".to_owned()),
                (None, "vault-lock".to_owned()),
            ],
            "(requests): expected each to name the vault its job was for, the lock of every \
             vault none"
        );
    }

    #[test]
    fn only_the_jobs_about_a_vault_name_one() {
        assert!(Job::FetchItems.is_vault_scoped() && Job::Unlock.is_vault_scoped());
        let write = Job::WriteItem { write: 1, what: ItemWrite::Restore { item_id: "1".into() } };
        assert!(write.is_vault_scoped(), "(restore): expected it for the item's vault");
        let folders =
            Job::WriteFolder { write: 2, what: FolderWrite::Remove { folder: "Work".into() } };
        assert!(
            Job::FetchFolders.is_vault_scoped() && folders.is_vault_scoped(),
            "(folders): expected the folder jobs for the folder's vault"
        );
        for job in [
            Job::FetchHistory { item_id: "1".into() },
            Job::CopyHistoryPassword { item_id: "1".into(), number: 1 },
            Job::FetchMergePreview { item_id: "1".into(), to: "home".into(), into: "2".into() },
            Job::WriteHistory { write: 3, item_id: "1".into(), number: 1 },
            Job::EmptyTrash { write: 4 },
        ] {
            assert!(job.is_vault_scoped(), "(job {job:?}): expected the item's own vault");
        }
        for agent_wide in [
            Job::LockVaults,
            Job::LockKeys { key: None },
            Job::FetchActivity,
            Job::FetchSettings,
            Job::SetSettings { edits: Vec::new() },
            Job::GeneratePassword { rules: PasswordRules::default(), asked: 1 },
            Job::ReplaceWindow,
        ] {
            assert!(!agent_wide.is_vault_scoped(), "(job {agent_wide:?}): expected no vault");
        }
    }

    /// The `keepass` fixture, its dialogs as slow as `dialog_ms` says.
    fn keepass_fixture(dialog_ms: u64) -> Arc<FixtureDaemon> {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/keepass");
        Arc::new(
            FixtureDaemon::with_scenario(&directory, |scenario| scenario.dialog_ms = dialog_ms)
                .unwrap(),
        )
    }

    #[test]
    fn a_folder_write_finishes_with_the_new_path_and_a_withdrawn_one_changes_nothing() {
        let fixture = keepass_fixture(0);
        let daemon: Arc<dyn Daemon> = Arc::clone(&fixture) as Arc<dyn Daemon>;
        let (sink, events) = channel_sink();
        let job = Job::WriteFolder {
            write: 3,
            what: FolderWrite::Rename { folder: "Work".into(), name: "Job".into() },
        };
        start_withdrawable_job(&daemon, None, job, Withdrawal::default(), &sink);
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(Event::Finished {
                outcome: Ok(Response::VaultFolderWritten(written)), job, ..
            }) => {
                assert_eq!(job.write_number(), Some(3));
                assert_eq!(written.now_at.as_deref(), Some("Job"), "(rename): the new path");
            }
            other => panic!("(rename Work): expected the written folder | received: {other:?}"),
        }

        // A dialog nobody answers for a minute, withdrawn after the window gave up on it.
        let slow = keepass_fixture(60_000);
        let daemon: Arc<dyn Daemon> = Arc::clone(&slow) as Arc<dyn Daemon>;
        let withdrawal = Withdrawal::default();
        let job =
            Job::WriteFolder { write: 4, what: FolderWrite::Remove { folder: "Work".into() } };
        start_withdrawable_job(&daemon, None, job, withdrawal.clone(), &sink);
        thread::sleep(Duration::from_millis(100));
        withdrawal.withdraw();
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(Event::Finished { outcome: Err(DaemonError::Refused(refusal)), job, .. }) => {
                assert_eq!(job.write_number(), Some(4));
                assert_eq!(refusal.reason.as_deref(), Some("cancelled"));
            }
            other => panic!("(withdrawn remove): expected it cancelled | received: {other:?}"),
        }
        let Ok(Response::VaultFolders { folders }) =
            slow.call(&Request::VaultFolders { prompt: false })
        else {
            panic!("(vault-folders): expected the folders");
        };
        assert!(
            folders.iter().any(|folder| folder.path == "Work" && !folder.trashed),
            "(withdrawn remove): expected Work still outside the bin | received: {folders:?}"
        );
    }

    #[test]
    fn a_folder_write_names_its_folder_and_its_action() {
        use crate::folder_panel::FolderAction;
        let writes = [
            (FolderWrite::Rename { folder: "A".into(), name: "B".into() }, FolderAction::Rename),
            (FolderWrite::Move { folder: "A".into(), parent: None }, FolderAction::Move),
            (FolderWrite::Remove { folder: "A".into() }, FolderAction::Remove),
            (FolderWrite::Restore { folder: "A".into() }, FolderAction::Restore),
        ];
        for (write, action) in writes {
            assert_eq!(write.folder(), "A", "(folder of {write:?})");
            assert_eq!(write.action(), action, "(action of {write:?})");
        }
    }

    #[test]
    fn a_poll_beside_several_vaults_leaves_the_items_to_the_window() {
        let daemon = fixture("vault");
        let Ok(Response::Status(mut status)) = daemon.call(&Request::Status) else {
            panic!("(fixture status): expected a status");
        };
        let row = |name: &str| chaveiro_proto::VaultRow {
            name: name.to_owned(),
            status: status.vault.clone().unwrap(),
            lock_after: "15m".to_owned(),
            relock_on: Vec::new(),
            quick_unlock: None,
        };
        status.vaults = vec![row("home"), row("work")];
        let Event::Polled { items, .. } =
            event_of_status(daemon.as_ref(), Ok(Response::Status(status)), true)
        else {
            panic!("(two vaults): expected a poll result");
        };
        assert!(
            items.is_none(),
            "(two vaults, prefetch on): expected no items of the default vault | received: \
             {items:?}"
        );
    }

    #[test]
    fn a_withdrawn_write_ends_while_its_dialog_is_up_and_writes_nothing() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
        // A dialog nobody answers for a minute.
        let fixture = Arc::new(
            FixtureDaemon::with_scenario(&directory, |scenario| scenario.dialog_ms = 60_000)
                .unwrap(),
        );
        let daemon: Arc<dyn Daemon> = Arc::clone(&fixture) as Arc<dyn Daemon>;
        let (sink, events) = channel_sink();
        let withdrawal = Withdrawal::default();
        let job = Job::WriteItem {
            write: 7,
            what: ItemWrite::Trash { item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into() },
        };
        start_withdrawable_job(&daemon, None, job, withdrawal.clone(), &sink);
        thread::sleep(Duration::from_millis(100));
        withdrawal.withdraw();
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(Event::Finished {
                vault: None,
                job,
                outcome: Err(DaemonError::Refused(refusal)),
            }) => {
                assert_eq!(job.write_number(), Some(7));
                assert_eq!(refusal.reason.as_deref(), Some("cancelled"));
            }
            other => {
                panic!("(withdrawn trash): expected it cancelled at once | received: {other:?}")
            }
        }
        let Ok(Response::VaultItems { items }) =
            fixture.call(&Request::VaultItems { search: None, prompt: false })
        else {
            panic!("(vault-items): expected items");
        };
        assert!(
            items.iter().any(|item| item.id.starts_with("0b9c1a6e")),
            "(trash): expected nothing trashed"
        );
    }

    #[test]
    fn the_poller_polls_at_start_and_when_asked() {
        let (sink, events) = channel_sink();
        let poller =
            Poller::start(standard_fixture(), sink, Some(Duration::from_secs(3600))).unwrap();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        poller.poll_now();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        poller.set_cadence(None);
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        // Without a cadence it polls only when asked.
        assert!(events.recv_timeout(Duration::from_millis(200)).is_err());
        poller.poll_now();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        drop(poller);
    }

    /// The `vault` fixture as an agent that hangs: it takes each connection, and holds every
    /// `status` without an answer until [`HungDaemon::recover`]. It counts the `status`
    /// requests, each of which would be a connection of its own.
    struct HungDaemon {
        fixture: Arc<FixtureDaemon>,
        recovered: Mutex<bool>,
        recovery: std::sync::Condvar,
        status_requests: std::sync::atomic::AtomicUsize,
    }

    impl HungDaemon {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                fixture: fixture("vault"),
                recovered: Mutex::new(false),
                recovery: std::sync::Condvar::new(),
                status_requests: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        /// The agent runs again and answers what it holds.
        fn recover(&self) {
            *self.recovered.lock().unwrap() = true;
            self.recovery.notify_all();
        }

        fn status_requests(&self) -> usize {
            self.status_requests.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Daemon for HungDaemon {
        fn call(&self, request: &Request) -> Result<Response, DaemonError> {
            if *request == Request::Status {
                self.status_requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut recovered = self.recovered.lock().unwrap();
                while !*recovered {
                    recovered = self.recovery.wait(recovered).unwrap();
                }
            }
            self.fixture.call(request)
        }

        fn watch(&self) -> Result<Box<dyn crate::daemon::EventFeed>, DaemonError> {
            self.fixture.watch()
        }
    }

    /// An agent whose every connection times out, as when all its pipe instances are
    /// taken. It counts the attempts.
    struct UnreachableDaemon {
        attempts: std::sync::atomic::AtomicUsize,
    }

    impl Daemon for UnreachableDaemon {
        fn call(&self, _request: &Request) -> Result<Response, DaemonError> {
            self.attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(DaemonError::NoAnswer("every pipe instance busy".to_owned()))
        }

        fn watch(&self) -> Result<Box<dyn crate::daemon::EventFeed>, DaemonError> {
            Err(DaemonError::NoAnswer("every pipe instance busy".to_owned()))
        }
    }

    #[test]
    fn a_poll_of_an_agent_that_hangs_says_so_and_waits_on_its_one_connection() {
        let daemon = HungDaemon::new();
        let (sink, events) = channel_sink();
        let poller = Poller::start_patient(
            Arc::clone(&daemon) as Arc<dyn Daemon>,
            sink,
            Some(Duration::from_millis(20)),
            Duration::from_millis(100),
        )
        .unwrap();

        match next(&events) {
            Event::Unreachable { error: DaemonError::NoAnswer(message) } => assert_eq!(
                message,
                "(agent): expected an answer within 0.1s | received: none yet; if it hangs, \
                 `chaveiro stop --force` ends it"
            ),
            other => panic!("(late status): expected NoAnswer | received: {other:?}"),
        }
        // Neither the cadence nor a request opens another connection meanwhile.
        poller.poll_now();
        poller.set_cadence(Some(Duration::from_millis(10)));
        poller.poll_now();
        thread::sleep(Duration::from_millis(400));
        assert_eq!(
            daemon.status_requests(),
            1,
            "(agent that hangs): expected one status request kept waiting"
        );

        daemon.recover();
        assert!(
            matches!(next(&events), Event::Polled { .. }),
            "(late answer): expected the poll to report it"
        );
        // Answering again, it is polled at the cadence the window set meanwhile.
        assert!(matches!(next(&events), Event::Polled { .. }));
        assert!(daemon.status_requests() >= 2, "(after the answer): expected polls to resume");
    }

    #[test]
    fn a_poll_that_got_no_connection_is_tried_again_after_the_long_interval() {
        let daemon =
            Arc::new(UnreachableDaemon { attempts: std::sync::atomic::AtomicUsize::new(0) });
        let (sink, events) = channel_sink();
        let poller = Poller::start(
            Arc::clone(&daemon) as Arc<dyn Daemon>,
            sink,
            Some(Duration::from_millis(20)),
        )
        .unwrap();

        assert!(matches!(next(&events), Event::Unreachable { error: DaemonError::NoAnswer(_) }));
        assert!(
            events.recv_timeout(Duration::from_millis(300)).is_err(),
            "(no connection): expected no poll at the 20 ms cadence"
        );
        assert_eq!(daemon.attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Asked by the window, it tries at once.
        poller.poll_now();
        assert!(matches!(next(&events), Event::Unreachable { error: DaemonError::NoAnswer(_) }));
    }

    #[test]
    fn a_late_answer_names_the_wait_and_the_way_out() {
        assert_eq!(
            late_answer_error(Duration::from_secs(10)).to_string(),
            "(agent): expected an answer within 10s | received: none yet; if it hangs, \
             `chaveiro stop --force` ends it"
        );
    }

    #[test]
    fn a_typed_write_names_its_item_and_what_it_touches() {
        let card = TypedChanges::Card(VaultCardChanges {
            exp_year: Some("2031".into()),
            ..VaultCardChanges::default()
        });
        assert_eq!(card.touched(), ["exp_year"]);
        assert!(TypedChanges::Note(VaultNoteChanges::default()).touched().is_empty());
        let edit = ItemWrite::EditTyped { item_id: "card-1".into(), changes: Box::new(card) };
        assert_eq!(edit.item_id(), Some("card-1"));
        assert_eq!(ItemWrite::Restore { item_id: "note-1".into() }.item_id(), Some("note-1"));
        let created = ItemWrite::CreateTyped(Box::new(TypedItem::Note(VaultNote::default())));
        assert_eq!(created.item_id(), None, "(create): expected no item id yet");
    }

    #[test]
    fn each_job_sends_its_request() {
        let cases = [
            (Job::FetchItems, "vault-items"),
            (Job::Login { email: None }, "vault-login"),
            (Job::Unlock, "vault-unlock"),
            (Job::Lock, "vault-lock"),
            (Job::LockVaults, "vault-lock"),
            (Job::Sync, "vault-sync"),
            (Job::FetchQuickUnlock, "vault-quick-unlock-status"),
            (Job::SetQuickUnlock { on: true }, "vault-quick-unlock-enable"),
            (Job::SetQuickUnlock { on: false }, "vault-quick-unlock-disable"),
            (
                Job::GetField {
                    item_id: "1".into(),
                    field: "password".into(),
                    purpose: FieldPurpose::Copy,
                    prompt: true,
                },
                "vault-get",
            ),
            (Job::LockKeys { key: None }, "ssh-lock"),
            (Job::UnlockKey { key: "deploy".into() }, "ssh-unlock"),
            (Job::ReplaceWindow, "replace-window"),
            (
                Job::SetPolicy {
                    key: "deploy".into(),
                    policy: Box::new(SshKeyPolicy {
                        gate: "confirm".into(),
                        retain: "8h".into(),
                        max_retain: "8h".into(),
                        relock_on: Vec::new(),
                        origins: vec!["local".into()],
                        gui_only: false,
                        burst: true,
                        sign_session: "off".to_owned(),
                    }),
                },
                "ssh-set-policy",
            ),
            (Job::FetchActivity, "audit-tail"),
            (Job::FetchSettings, "settings"),
            (Job::SetSettings { edits: Vec::new() }, "settings-set"),
            (
                Job::GeneratePassword { rules: PasswordRules::default(), asked: 1 },
                "vault-generate-password",
            ),
            (
                Job::WriteItem {
                    write: 1,
                    what: ItemWrite::Create(Box::new(VaultLogin {
                        name: "Mail".into(),
                        ..VaultLogin::default()
                    })),
                },
                "vault-create-login",
            ),
            (
                Job::WriteItem {
                    write: 2,
                    what: ItemWrite::Edit {
                        item_id: "1".into(),
                        changes: Box::new(VaultLoginChanges::default()),
                    },
                },
                "vault-edit-login",
            ),
            (
                Job::WriteItem { write: 3, what: ItemWrite::Trash { item_id: "1".into() } },
                "vault-trash",
            ),
            (
                Job::CreateSshKey { write: 4, key: Box::new(generated("deploy")) },
                "vault-create-ssh-key",
            ),
            (Job::FetchTrash, "vault-trashed"),
            (
                Job::WriteItem { write: 5, what: ItemWrite::Restore { item_id: "1".into() } },
                "vault-restore",
            ),
            (Job::FetchFolders, "vault-folders"),
            (Job::FetchCollections, "vault-collections"),
            (Job::FetchHistory { item_id: "1".into() }, "vault-history"),
            (Job::CopyHistoryPassword { item_id: "1".into(), number: 2 }, "vault-history-password"),
            (
                Job::FetchMergePreview { item_id: "1".into(), to: "home".into(), into: "2".into() },
                "vault-merge-preview",
            ),
            (
                Job::WriteItem {
                    write: 11,
                    what: ItemWrite::MergeInto {
                        item_id: "1".into(),
                        to: "home".into(),
                        into: "2".into(),
                        picks: Vec::new(),
                    },
                },
                "vault-move",
            ),
            (
                Job::WriteHistory { write: 9, item_id: "1".into(), number: 2 },
                "vault-history-restore",
            ),
            (Job::EmptyTrash { write: 10 }, "vault-trash-empty"),
            (
                Job::WriteFolder {
                    write: 8,
                    what: FolderWrite::Rename { folder: "Work".into(), name: "Job".into() },
                },
                "vault-folder-rename",
            ),
            (
                Job::WriteFolder {
                    write: 8,
                    what: FolderWrite::Move { folder: "Work".into(), parent: None },
                },
                "vault-folder-move",
            ),
            (
                Job::WriteFolder { write: 8, what: FolderWrite::Remove { folder: "Work".into() } },
                "vault-folder-remove",
            ),
            (
                Job::WriteFolder { write: 8, what: FolderWrite::Restore { folder: "Old".into() } },
                "vault-folder-restore",
            ),
        ];
        let typed = [
            (TypedItem::Note(VaultNote::default()), "vault-create-note"),
            (TypedItem::Card(VaultCard::default()), "vault-create-card"),
            (TypedItem::Identity(VaultIdentity::default()), "vault-create-identity"),
        ]
        .map(|(new, name)| {
            (Job::WriteItem { write: 6, what: ItemWrite::CreateTyped(Box::new(new)) }, name)
        });
        let edited = [
            (TypedChanges::Note(VaultNoteChanges::default()), "vault-edit-note"),
            (TypedChanges::Card(VaultCardChanges::default()), "vault-edit-card"),
            (TypedChanges::Identity(VaultIdentityChanges::default()), "vault-edit-identity"),
            (TypedChanges::SshKey(VaultSshKeyChanges::default()), "vault-edit-ssh-key"),
        ]
        .map(|(changes, name)| {
            let what = ItemWrite::EditTyped { item_id: "1".into(), changes: Box::new(changes) };
            (Job::WriteItem { write: 7, what }, name)
        });
        let cases = cases.into_iter().chain(typed).chain(edited);
        for (job, name) in cases {
            let request = job.request().unwrap_or_else(|error| panic!("(job {job:?}): {error}"));
            assert_eq!(request.name(), name, "job {job:?}");
            assert_eq!(
                job.write_number().is_some(),
                name.starts_with("vault-create")
                    || name.starts_with("vault-edit")
                    || name == "vault-trash"
                    || name == "vault-restore"
                    || name.starts_with("vault-folder-")
                    || name == "vault-history-restore"
                    || name == "vault-move"
                    || name == "vault-trash-empty",
                "(job {name}): expected only writes to be withdrawable"
            );
        }
        // Only what the user asked for may open the daemon's dialog.
        assert_eq!(
            Job::FetchItems.request().ok(),
            Some(Request::VaultItems { search: None, prompt: false })
        );
        let refresh = Job::GetField {
            item_id: "1".into(),
            field: "totp".into(),
            purpose: FieldPurpose::Reveal,
            prompt: false,
        };
        assert_eq!(
            refresh.request().ok(),
            Some(Request::VaultGet { item: "1".into(), field: "totp".into(), prompt: false })
        );
        assert_eq!(
            Job::FetchActivity.request().ok(),
            Some(Request::AuditTail { limit: 501 }),
            "(activity fetch): expected one record past the 500 the window keeps"
        );
        assert_eq!(
            Job::Login { email: Some("ana@example.com".into()) }.request().ok(),
            Some(Request::VaultLogin {
                email: Some("ana@example.com".into()),
                accept_kdf_change: false
            })
        );
    }

    use crate::key_creator::owner_only_keys::OwnerOnlyKeys;

    fn generated(name: &str) -> NewKeyJob {
        NewKeyJob {
            name: name.into(),
            source: NewKeySource::Generate,
            policy: VaultSshKeyPolicy { gate: Some("none".into()), ..VaultSshKeyPolicy::default() },
            folder: None,
        }
    }

    #[test]
    fn a_new_key_carries_its_folder_into_the_request_for_either_source() {
        let keys = OwnerOnlyKeys::new("worker-folder");
        let filed_import = NewKeyJob {
            name: String::new(),
            source: NewKeySource::Import { path: keys.fixture("id_ed25519"), passphrase: None },
            policy: VaultSshKeyPolicy::default(),
            folder: Some("Work/Servers".into()),
        };
        let filed_generate = NewKeyJob { folder: Some("Work/Servers".into()), ..generated("a") };
        for (label, job) in [("generate", filed_generate), ("import", filed_import)] {
            let Ok(Request::VaultCreateSshKey { key }) =
                (Job::CreateSshKey { write: 1, key: Box::new(job) }).request()
            else {
                panic!("({label}): expected a new key request");
            };
            assert_eq!(key.folder.as_deref(), Some("Work/Servers"), "({label}): folder");
        }
        let Ok(Request::VaultCreateSshKey { key }) =
            (Job::CreateSshKey { write: 2, key: Box::new(generated("b")) }).request()
        else {
            panic!("(no folder): expected a new key request");
        };
        assert_eq!(key.folder, None, "(no folder typed)");
    }

    #[test]
    fn a_new_key_asks_the_agent_to_generate_or_sends_the_file_as_read_with_its_passphrase() {
        let job = Job::CreateSshKey { write: 1, key: Box::new(generated(" deploy ")) };
        let Ok(Request::VaultCreateSshKey { key }) = job.request() else {
            panic!("(generate): expected a new key request");
        };
        assert_eq!(key.name, "deploy");
        assert_eq!(key.material, SshKeyMaterial::Generate { algorithm: "ed25519".into() });
        assert_eq!(key.policy.gate.as_deref(), Some("none"));

        let keys = OwnerOnlyKeys::new("worker-import");
        let path = keys.fixture("id_ed25519");
        let job = Job::CreateSshKey {
            write: 2,
            key: Box::new(NewKeyJob {
                name: String::new(),
                source: NewKeySource::Import {
                    path: path.clone(),
                    passphrase: Some(SecretText::new("words".into())),
                },
                policy: VaultSshKeyPolicy::default(),
                folder: None,
            }),
        };
        let Ok(Request::VaultCreateSshKey { key }) = job.request() else {
            panic!("(import): expected a new key request");
        };
        assert_eq!(key.name, "", "(no name typed): expected the agent to name it");
        let SshKeyMaterial::ImportFile { contents, passphrase, file_name } = &key.material else {
            panic!("(import): expected the file sent to decrypt | received: {:?}", key.material);
        };
        assert_eq!(contents.expose(), std::fs::read_to_string(&path).unwrap(), "(file as read)");
        assert_eq!(passphrase.as_ref().map(SecretText::expose), Some("words"));
        assert_eq!(file_name.as_deref(), Some("id_ed25519"));
    }

    #[test]
    fn a_key_file_that_cannot_be_read_ends_the_job_without_calling_the_daemon() {
        let daemon = Arc::new(ScriptedDaemon {
            calls: Mutex::default(),
            answer: |_| Ok(Response::Stopping),
        });
        let (sink, events) = channel_sink();
        let keys = OwnerOnlyKeys::new("worker-unread");
        let job = Job::CreateSshKey {
            write: 5,
            key: Box::new(NewKeyJob {
                name: "laptop".into(),
                source: NewKeySource::Import {
                    path: keys.fixture("id_ed25519") + "-absent",
                    passphrase: None,
                },
                policy: VaultSshKeyPolicy::default(),
                folder: None,
            }),
        };
        start_job(&(Arc::clone(&daemon) as Arc<dyn Daemon>), None, job, &sink);
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(Event::Finished { outcome: Err(DaemonError::Failed(message)), .. }) => {
                assert!(message.contains("expected a readable private key file"), "{message}");
            }
            other => panic!("(absent file): expected the job failed | received: {other:?}"),
        }
        assert!(daemon.calls.lock().unwrap().is_empty(), "(unread file): expected no request");
    }
}
