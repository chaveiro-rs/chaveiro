// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window knows and what each event, click and key does to it.
//!
//! [`AppModel`] holds the state: the daemon's latest status, the vault's items, the search,
//! the selected item and the state of each of its fields, the clipboard bookkeeping. Every
//! input is a method that takes the current time; what has to happen next on the daemon
//! comes back as [`Effect`]s, and [`AppModel::view`] turns the state into the words and
//! flags the window shows. No Slint type appears here, so all of it runs in plain tests.
//!
//! Auto-type: after the global shortcut, a login may be typed into the program that was in
//! front ([`AppModel::type_into`]). The password is asked of the daemon as for a copy, and
//! typed once it arrives, through [`Effect::Type`].
//!
//! Secrets: a field's value is fetched when the user asks for it and held only while it
//! is shown. It hides again after [`REVEAL_FOR`], when the window loses the keyboard, when
//! another item is selected and when the vault locks; the buffer is wiped when it goes.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chaveiro_autotype::{TargetWindow, TypedText, TypingError, Unavailable};
use chaveiro_core::shortcut::Shortcut;
use chaveiro_i18n::{tr, trn};
use chaveiro_platform::web_address::WebAddress;
use chaveiro_proto::{
    DaemonStatus, ErrorCode, Event as DaemonEvent, NewVaultSource, PasswordRules, Response,
    SecretText, SshKey, SshKeySource, SshKeyState, VaultAttachment, VaultChange, VaultFieldValue,
    VaultFolderWritten, VaultHistoryWritten, VaultItem, VaultItemType, VaultMergeKeep, VaultMoved,
    VaultQuickUnlock, VaultRow, VaultState, VaultStatus, VaultTrashEmptied, VaultWritten,
    capability,
};

use crate::activity::{ActivityFilter, ActivityLog};
use crate::auto_type::{self, AutoType, PendingTyping, TypeOffer};
use crate::catalog::{Catalog, FolderFilter};
use crate::custom_fields::CustomEdit;
use crate::daemon::DaemonError;
use crate::explanation::worded;
use crate::fields::{FieldLook, FieldSource, FieldSpec, fields_of, item_type_words};
use crate::folder_panel::{FolderAction, FolderGates, FolderPanel, FolderWriting};
use crate::form_shell::{FormOffers, FormShell};
use crate::global_shortcut::ShortcutError;
use crate::history_panel::{HistoryGates, HistoryPanel, HistoryWriting};
use crate::item_editor::{ItemEdit, ItemEditor, ItemKind};
use crate::key_creator::{KeyCreator, NewKeyEdit};
use crate::login_editor::{LoginEdit, LoginEditor};
use crate::merge_panel::{MergeCandidate, MergeGates, MergePanel, MergeSource, candidates_for};
use crate::offers::{VaultOffers, source_line};
use crate::policy_editor::{EditorPhase, PolicyEdit, PolicyEditor};
use crate::settings_page::{SettingsInput, SettingsPage};
use crate::vault_setup::{self, SetupKind};
use crate::view::{
    ActivityRowView, ConnectionView, ContentSearchView, DetailView, FieldView, FooterLine,
    FooterView, KeyView, KeysView, MergeView, QuickUnlockView, Tone, TrayView, VaultEntryView,
    VaultScreen, VaultView, View, WritesView,
};
use crate::words::{self, WriteKind};
use crate::worker::{Event, FieldPurpose, FolderWrite, ItemWrite, Job, NewKeySource};
use chaveiro_clipboard::{CLEAR_AFTER, ClearOutcome, ClipboardWatch, SecretClipboard};
use zeroize::Zeroizing;

/// How long a revealed secret stays visible.
pub const REVEAL_FOR: Duration = Duration::from_secs(20);

/// How long one-time codes keep refreshing by themselves after the user asked for one.
pub const TOTP_REFRESH_FOR: Duration = Duration::from_secs(300);

/// How long a field waits before it says it waits for the daemon's dialog: an answer that
/// comes sooner would only make the row flicker.
pub const WAITING_NOTE_AFTER: Duration = Duration::from_millis(300);

/// How long a passing message stays: "Copied user name", "Synced".
pub const PASSING_FOR: Duration = Duration::from_secs(3);

/// How often the daemon is asked how it is doing while the window has the keyboard, when
/// it sends no events.
pub const POLL_FOCUSED: Duration = Duration::from_secs(3);

/// How often while it does not.
pub const POLL_UNFOCUSED: Duration = Duration::from_secs(15);

/// How often while the daemon sends events and the window has the keyboard: only to keep
/// "synced 5 minutes ago" and the keys' remaining time current. Without the keyboard the
/// window asks only when an event says something changed.
pub const POLL_WATCHING_FOCUSED: Duration = Duration::from_secs(60);

/// How often the ages in the Activity list are written again while it is on screen: they
/// read in minutes, so twice a minute is never more than half a minute late.
pub const ACTIVITY_AGES_EVERY: Duration = Duration::from_secs(30);

/// How long a replaced window stays after it let the shortcut go: a press it heard before
/// is passed on to the new one. The system's shortcut thread lets go within 50 ms.
pub const SHORTCUT_HANDOVER: Duration = Duration::from_millis(150);

/// Whether the window hears the daemon's events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Watch {
    /// No subscription has been tried yet, or the last try failed.
    Off,
    /// A subscription is open.
    Open {
        /// The daemon took this process for the window it started.
        window: bool,
    },
    /// The subscription of the daemon's own window ended; the next try says whether the
    /// daemon still takes this process for its window.
    WindowLost,
    /// The daemon is older than events.
    Unsupported,
}

/// The sections of the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    /// The vault's items.
    #[default]
    Vault,
    /// The SSH keys the agent serves.
    SshKeys,
    /// The agent's audit log.
    Activity,
    /// The settings outside the keys.
    Settings,
}

/// Whether the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Connection {
    /// No poll has come back yet.
    Connecting,
    /// The last poll was answered.
    Up,
    /// The last poll was not.
    Down(DaemonError),
}

/// A vault action in flight. One at a time: each may open a dialog of the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultAction {
    /// Logging in.
    Login,
    /// Unlocking.
    Unlock,
    /// Locking.
    Lock,
    /// Syncing.
    Sync,
    /// Turning quick unlock on (`true`), which waits for the daemon's dialog, or off.
    QuickUnlock(bool),
    /// Setting up the first vault, in the daemon's dialogs: `true` while the new
    /// database is being made.
    SetUp(bool),
}

/// Quick unlock on this device, as the agent last told it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum QuickUnlock {
    /// Not read, or the last read failed.
    Unknown,
    /// The agent is older than quick unlock.
    Unsupported,
    /// The agent's answer.
    Known(VaultQuickUnlock),
}

/// What has to happen outside the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Run this job on the daemon; one about a vault is for the chosen vault
    /// ([`AppModel::job_vault`]).
    Run(Job),
    /// Run this job about the vault called `vault`, which is not the chosen one: the items
    /// of another unlocked vault, for the search.
    RunInVault {
        /// The vault's name.
        vault: String,
        /// The job.
        job: Job,
    },
    /// Ask the daemon how it is doing now rather than at the next poll.
    PollNow,
    /// Open an address in the browser.
    OpenAddress(WebAddress),
    /// Let go of the system-wide shortcut held, and ask for this one.
    SetShortcut(Option<Shortcut>),
    /// Put the keyboard in the search field.
    FocusSearch,
    /// Bring the window to the front: `chaveiro gui` found it open.
    Raise,
    /// Get out of the way, give `window` the keyboard and type `text` into it. The answer
    /// is [`Event::Typed`].
    Type {
        /// The program's window.
        window: TargetWindow,
        /// What to type.
        text: TypedText,
    },
    /// Take any copied secret off the clipboard and close: this was the daemon's window,
    /// and the daemon is gone or no longer takes it for its window.
    Close,
    /// Withdraw the write of this number: hang up, so the daemon closes its dialog.
    Withdraw(u64),
    /// Save what the next window restores, the size and the panes, then ask the daemon for
    /// a new window in place of this one ([`Job::ReplaceWindow`]).
    ReplaceProcess,
    /// The daemon started the new window: end this process. `raise_new` when the user
    /// brought this window back while the daemon was asked, so the new one comes up in
    /// its place.
    EndReplaced {
        /// Ask the daemon to raise the new window before this one ends.
        raise_new: bool,
    },
}

/// Where the window stands on being replaced by a new process: see
/// [`AppModel::replacement_if_due`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Replacement {
    /// Not asked for since the last hide.
    Idle,
    /// The daemon was asked; its answer has not come.
    Asked,
    /// The answer was lost (no answer in time, a dropped connection): the daemon may have
    /// replaced this window all the same. [`Job::CheckStanding`] asks.
    Unanswered,
    /// The daemon could not start the new window: asked again at the next hide.
    Failed,
    /// The daemon is older than the request: never asked again.
    Unsupported,
    /// The new window runs and this one has let the shortcut go: it ends at this time.
    HandingOver(Instant),
    /// The new window runs: this process is ending.
    Done,
}

/// The form that is open: one at a time.
enum OpenForm {
    Login(LoginEditor),
    Item(ItemEditor),
}

impl OpenForm {
    const fn shell(&self) -> &FormShell {
        match self {
            Self::Login(editor) => &editor.shell,
            Self::Item(editor) => &editor.shell,
        }
    }

    const fn shell_mut(&mut self) -> &mut FormShell {
        match self {
            Self::Login(editor) => &mut editor.shell,
            Self::Item(editor) => &mut editor.shell,
        }
    }

    /// Starts the save of write number `write`, as the form's own `save` does.
    fn save(&mut self, write: u64) -> Option<ItemWrite> {
        match self {
            Self::Login(editor) => editor.save(write),
            Self::Item(editor) => editor.save(write),
        }
    }
}

/// One line the window shows for a while, or until the next action.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Notice {
    tone: Tone,
    text: String,
    /// When it goes by itself; `None` stays until replaced.
    until: Option<Instant>,
}

impl Notice {
    fn passing(tone: Tone, text: impl Into<String>, now: Instant) -> Self {
        Self { tone, text: text.into(), until: Some(now + PASSING_FOR) }
    }

    fn lasting(tone: Tone, text: impl Into<String>) -> Self {
        Self { tone, text: text.into(), until: None }
    }

    fn live(&self, now: Instant) -> bool {
        self.until.is_none_or(|until| now < until)
    }
}

/// One field of the selected item.
#[derive(Debug)]
enum FieldState {
    /// Nothing fetched.
    Idle,
    /// Asked of the daemon; the answer has not come.
    Waiting { purpose: FieldPurpose, since: Instant },
    /// On screen.
    Shown {
        value: SecretText,
        /// When it hides by itself, for a secret.
        hide_at: Option<Instant>,
        /// When a one-time code stops being valid.
        expires_at: Option<Instant>,
    },
    /// The last request for it did not give a value.
    Failed { tone: Tone, text: String },
}

/// The field fetch in flight, if any. One at a time, so a click cannot stack dialogs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FieldRequest {
    item_id: String,
    field: &'static str,
    purpose: FieldPurpose,
}

/// Whether the agent can write to the vault. Its status lists what it supports; an agent
/// older than that list says nothing, and the buttons stay on until a write comes back
/// as a request it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writes {
    /// Not said: an agent older than the list of what it supports.
    Unknown,
    /// Not said, and the window asked: a throwaway generated password tells whether the
    /// agent knows the requests that came with writes.
    Checking,
    /// It writes.
    Supported,
    /// It is older than writes.
    Unsupported,
}

/// A move to the trash, or out of it, whose dialog is up.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Moving {
    write: u64,
    item_id: String,
    /// The item the selection moves to once it is gone: the next one in the list, or the
    /// one before it at the end. Only for a trash: a restored item is selected itself.
    then_select: Option<String>,
    /// A restore out of the trash, rather than a move into it.
    restore: bool,
    /// The vault deleted for good when the move was asked ([`AppModel::trash_deletes_for_good`]):
    /// the line that waits for the dialog says so, as the dialog does. The agent's answer
    /// has the last word on the notice after it.
    for_good: bool,
    /// The vault the item moves to, for a move to another vault.
    to: Option<String>,
    /// The name of the item of `to` this one merges into, for a merge.
    into: Option<String>,
}

/// A search of notes and text fields: what was asked for, and the items the agent found
/// once it answered.
#[derive(Debug, Clone)]
struct ContentSearch {
    query: String,
    found: Option<HashSet<String>>,
}

/// The trash, while the list shows it in place of the vault's items.
#[derive(Debug)]
struct TrashListing {
    /// The vault's items, kept for the way back; items read meanwhile land here.
    vault: Catalog,
    /// The selection and the folder of the vault's list, for the way back.
    vault_selected: Option<String>,
    vault_folder: FolderFilter,
    /// The trash is being read.
    loading: bool,
    /// Why the last read failed.
    problem: Option<String>,
}

/// An unlocked vault other than the one chosen in the sidebar, beside several: its items
/// are read so that the search finds them too. A locked one has none here.
#[derive(Debug)]
struct OtherVault {
    /// Its name, as the agent's status rows give it.
    name: String,
    /// Its items, once read.
    catalog: Catalog,
    /// A read of its items is on its way.
    loading: bool,
    /// An event said its items changed: read them again.
    stale: bool,
    /// Its items were read at least once since it unlocked.
    fetched: bool,
}

/// What the window says of an agent older than writes, in the language in use.
fn writes_unsupported_words() -> &'static str {
    tr!("This agent is older than the window and cannot change the vault. Restart it with the \
         new version to create and edit logins here.")
}

/// Why a write is off.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WriteBlock {
    /// The vault's source is only read, as a KeePass database is for an older agent. The
    /// controls are absent, so there is nothing to explain beside them.
    ReadOnly,
    /// The agent is older than writes.
    Unsupported,
    /// An older agent is being asked whether it writes; the answer comes at once.
    Checking,
    /// The window changes logins only: the agent edits no other type.
    NotALogin,
    /// The agent edits logins, notes, cards and identities, and the item is of another
    /// type.
    OtherKind,
    /// The item is in the trash: restore it first.
    Trashed,
    /// The item did not decrypt.
    Unreadable,
    /// The agent refuses it, for this reason.
    Refused(String),
}

impl WriteBlock {
    /// The words of a block that is not the agent's own reason.
    fn words(&self) -> &'static str {
        match self {
            Self::Unsupported => writes_unsupported_words(),
            Self::NotALogin => {
                tr!("Only logins can be changed here; change other kinds in the web vault.")
            }
            Self::OtherKind => {
                tr!("Only logins, secure notes, cards and identities can be changed here; change \
                     other kinds in the web vault.")
            }
            Self::Trashed => tr!("This item is in the trash: restore it to change it."),
            Self::Unreadable => tr!("This item could not be read; change it in the web vault."),
            Self::Refused(_) | Self::Checking | Self::ReadOnly => "",
        }
    }
}

/// The window's state. See the [module documentation](self).
pub struct AppModel {
    connection: Connection,
    watch: Watch,
    /// An event said the vault's items changed: fetch them at the next poll.
    items_stale: bool,
    status: Option<Box<DaemonStatus>>,
    keys: Vec<SshKey>,
    section: Section,
    focused: bool,
    /// The window is hidden in the tray: nothing revealed, no polling, no countdowns.
    hidden: bool,
    /// The window was closed and the process waits for the clipboard: see
    /// [`AppModel::close_window`]. `hidden` too.
    closed: bool,
    /// The window is minimized to the taskbar: nobody sees it, so no countdown on screen
    /// runs. Unlike `hidden` it still shows the model, and revealed values still go with the
    /// keyboard focus, which Windows takes away on minimizing.
    minimized: bool,

    /// The vault chosen in the sidebar, by name, when the agent serves several; `None`
    /// for the default one. Everything below about "the vault" is about this one.
    vault_choice: Option<String>,
    /// The unlocked vaults besides the chosen one, in the order of the configuration.
    others: Vec<OtherVault>,
    /// Bumped each time the items of another vault change, so the window rebuilds its rows.
    others_generation: u64,

    catalog: Catalog,
    /// Bumped each time the catalog is replaced, so the window rebuilds its rows.
    catalog_generation: u64,
    items_loading: bool,
    items_problem: Option<String>,
    /// `synced_seconds_ago` of the status the items were fetched under, to notice a sync
    /// the daemon did by itself.
    items_synced_seconds_ago: Option<u64>,
    query: String,
    folder: FolderFilter,
    /// Listing indices of the items that match the query, in display order.
    visible: Vec<usize>,
    selected: Option<String>,
    fields: Vec<FieldState>,
    field_request: Option<FieldRequest>,
    /// Since when one-time codes refresh by themselves; `None` when they do not.
    totp_refreshing_since: Option<Instant>,

    vault_action: Option<VaultAction>,
    vault_notice: Option<Notice>,
    quick_unlock: QuickUnlock,
    /// The vault's state when quick unlock was last asked for: it is asked again when the
    /// vault's state differs, so a poll that changes nothing asks nothing. `None` when it
    /// is due.
    quick_unlock_read_under: Option<VaultState>,
    /// A read of quick unlock is on its way.
    quick_unlock_reading: bool,
    /// The daemon knows no email for a login: the window asks for one.
    ask_email: bool,
    keys_notice: Option<Notice>,
    /// The key whose unlock waits for the daemon's dialog. One at a time.
    key_unlocking: Option<String>,
    /// The policy editor, open on one key.
    policy_editor: Option<PolicyEditor>,

    /// The form of a new SSH key. It and the policy editor share the window's editor
    /// controls, so one closes when the other opens.
    key_creator: Option<KeyCreator>,
    /// The agent is older than new SSH keys: a Create came back unknown.
    key_creation_unsupported: bool,

    /// The login form or the item form, when one is open.
    form: Option<OpenForm>,
    /// The trash, while the list shows it.
    trash: Option<TrashListing>,
    /// Whether the agent writes to the vault.
    writes: Writes,
    /// Why the agent refused to change an item, by item id, from its answers: the list
    /// does not say which items the account cannot write.
    write_refusals: HashMap<String, String>,
    /// The number of the last write or generator request, to match answers to requests.
    requests_made: u64,
    /// The trash whose dialog is up.
    moving: Option<Moving>,
    /// The folders panel of a KeePass database, and the folder write whose dialog is up.
    folder_panel: FolderPanel,
    /// The history panel of a KeePass entry, and the restore whose dialog is up.
    history_panel: HistoryPanel,
    /// The search of notes and text fields asked for, and what it found.
    content_search: Option<ContentSearch>,
    /// The panel that merges the selected item into an item of another vault. Its write is
    /// the `moving` record, with the item it merges into named.
    merge_panel: MergePanel,
    /// The write of "Empty the recycle bin" whose dialog is up.
    emptying: Option<u64>,
    /// The item to select once the list is read again: the one just saved.
    select_after_fetch: Option<String>,

    activity: ActivityLog,
    /// The Settings page: what the agent said, and what the user changed since.
    settings: SettingsPage,
    /// The system-wide shortcut asked of the system, and the answer once there is one.
    shortcut: Option<(Shortcut, Option<Result<(), ShortcutError>>)>,
    /// When the clock next asks for a shortcut another program holds, and how often it
    /// was set to since the shortcut was first asked for.
    shortcut_retry_at: Option<Instant>,
    shortcut_retries: u32,
    /// See [`AppModel::release_shortcut_before_replacing`].
    shortcut_released_first: bool,
    /// The program that was in front at the shortcut, and a typing that waits.
    auto_type: AutoType,

    clipboard: Box<dyn SecretClipboard>,
    clipboard_watch: ClipboardWatch,
    toast: Option<Notice>,

    /// A secret passed through this process: a field revealed or copied, or a secret typed
    /// or generated in a form. The model wipes its own copies, but the toolkit frees the
    /// copies of the text it drew without wiping them; only a new process is rid of them.
    held_secret: bool,
    replacement: Replacement,
    /// The user asked for the window while the daemon was replacing it: shown by
    /// whichever process stays, once the answer is in.
    raise_after_replacement: bool,
}

impl AppModel {
    /// A window that has heard nothing from the daemon yet.
    #[must_use]
    pub fn new(clipboard: Box<dyn SecretClipboard>) -> Self {
        Self {
            connection: Connection::Connecting,
            watch: Watch::Off,
            items_stale: false,
            status: None,
            keys: Vec::new(),
            section: Section::Vault,
            focused: true,
            hidden: false,
            closed: false,
            minimized: false,
            vault_choice: None,
            others: Vec::new(),
            others_generation: 0,
            catalog: Catalog::default(),
            catalog_generation: 0,
            items_loading: false,
            items_problem: None,
            items_synced_seconds_ago: None,
            query: String::new(),
            folder: FolderFilter::All,
            visible: Vec::new(),
            selected: None,
            fields: Vec::new(),
            field_request: None,
            totp_refreshing_since: None,
            vault_action: None,
            vault_notice: None,
            quick_unlock: QuickUnlock::Unknown,
            quick_unlock_read_under: None,
            quick_unlock_reading: false,
            ask_email: false,
            keys_notice: None,
            key_unlocking: None,
            policy_editor: None,
            key_creator: None,
            key_creation_unsupported: false,
            form: None,
            trash: None,
            writes: Writes::Unknown,
            write_refusals: HashMap::new(),
            requests_made: 0,
            moving: None,
            folder_panel: FolderPanel::default(),
            history_panel: HistoryPanel::default(),
            content_search: None,
            merge_panel: MergePanel::default(),
            emptying: None,
            select_after_fetch: None,
            activity: ActivityLog::default(),
            settings: SettingsPage::default(),
            shortcut: None,
            shortcut_retry_at: None,
            shortcut_retries: 0,
            shortcut_released_first: false,
            auto_type: AutoType::default(),
            clipboard,
            clipboard_watch: ClipboardWatch::new(),
            toast: None,
            held_secret: false,
            replacement: Replacement::Idle,
            raise_after_replacement: false,
        }
    }

    /// The vault the window shows: the one chosen in the sidebar beside several, else the
    /// agent's only (or default) one.
    fn vault(&self) -> Option<&VaultStatus> {
        if self.several_vaults() {
            return self.chosen_row().map(|row| &row.status);
        }
        self.status.as_ref().and_then(|status| status.vault.as_ref())
    }

    /// The agent's vaults, one row each, in the order of the configuration. Empty from an
    /// agent older than the rows, which serves one vault.
    fn vault_rows(&self) -> &[VaultRow] {
        self.status.as_ref().map_or(&[], |status| status.vaults.as_slice())
    }

    /// Whether the agent serves several vaults: the sidebar lists them, and requests about
    /// one name it. With one, the window looks and asks as it did before there could be more.
    fn several_vaults(&self) -> bool {
        self.vault_rows().len() > 1
    }

    /// The row of the chosen vault: the one named in the sidebar, else the default one, as
    /// the agent picks it for a request without a name (`default`, else the first).
    fn chosen_row(&self) -> Option<&VaultRow> {
        let rows = self.vault_rows();
        let named = self.vault_choice.as_deref();
        named
            .and_then(|name| rows.iter().find(|row| row.name == name))
            .or_else(|| rows.iter().find(|row| row.name == "default"))
            .or_else(|| rows.first())
    }

    /// The name of the chosen vault beside several; `None` with one, whose requests name
    /// no vault.
    #[must_use]
    pub fn chosen_vault_name(&self) -> Option<&str> {
        self.several_vaults().then(|| self.chosen_row().map(|row| row.name.as_str())).flatten()
    }

    /// The vault `job`'s request names: the chosen one beside several, for a job about a
    /// vault. The window's shell asks as it starts the job, in the same step the job was
    /// asked for, so the choice is the one it was asked under.
    #[must_use]
    pub fn job_vault(&self, job: &Job) -> Option<String> {
        job.is_vault_scoped().then(|| self.chosen_vault_name().map(str::to_owned)).flatten()
    }

    fn vault_state(&self) -> Option<VaultState> {
        self.vault().map(|vault| vault.state)
    }

    /// What the vault's source offers: the one place the model asks, so that a capability
    /// the source lacks is absent from every button and every key at once.
    fn offers(&self) -> VaultOffers {
        VaultOffers::of(self.vault())
    }

    fn unlocked(&self) -> bool {
        self.connection == Connection::Up && self.vault_state() == Some(VaultState::Unlocked)
    }

    /// The catalog the window lists.
    #[must_use]
    pub const fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// Bumped each time [`Self::catalog`] is replaced.
    #[must_use]
    pub const fn catalog_generation(&self) -> u64 {
        self.catalog_generation
    }

    /// Every item the list can show, with the name of its vault beside several (empty with
    /// one): the chosen vault's, then each other unlocked vault's, in the order
    /// [`Self::visible`] counts them.
    pub fn listed_items(&self) -> impl Iterator<Item = (&str, &VaultItem)> {
        let chosen = self.chosen_vault_name().unwrap_or_default();
        let own = self.catalog.items().map(move |item| (chosen, item));
        let others = self
            .others
            .iter()
            .flat_map(|other| other.catalog.items().map(|item| (other.name.as_str(), item)));
        own.chain(others)
    }

    /// Changes whenever [`Self::listed_items`] does, so the window rebuilds its rows.
    #[must_use]
    pub const fn listing_generation(&self) -> (u64, u64) {
        (self.catalog_generation, self.others_generation)
    }

    /// The listing indices of the items that match the search, in display order.
    #[must_use]
    pub fn visible(&self) -> &[usize] {
        &self.visible
    }

    /// The SSH keys as last polled.
    #[must_use]
    pub fn keys(&self) -> &[SshKey] {
        &self.keys
    }

    /// The section on screen.
    #[must_use]
    pub const fn section(&self) -> Section {
        self.section
    }

    /// How often to poll the daemon now; `None` to poll only when an event or an action
    /// asks for it.
    #[must_use]
    pub const fn poll_cadence(&self) -> Option<Duration> {
        // Hidden, the window reads only what the agent's events say changed, for the tray.
        if self.hidden {
            return None;
        }
        match (self.watch, self.focused) {
            (Watch::Open { .. }, true) => Some(POLL_WATCHING_FOCUSED),
            (Watch::Open { .. }, false) => None,
            (_, true) => Some(POLL_FOCUSED),
            (_, false) => Some(POLL_UNFOCUSED),
        }
    }

    fn selected_item(&self) -> Option<&VaultItem> {
        let id = self.selected.as_deref()?;
        self.catalog.position_of(id).and_then(|index| self.catalog.get(index))
    }

    fn selected_fields(&self) -> &'static [FieldSpec] {
        // A trashed item's fields cannot be read: the agent looks only outside the trash.
        if self.trash.is_some() {
            return &[];
        }
        self.selected_item().map_or(&[], |item| fields_of(item.item_type))
    }

    // Events from the workers.

    /// Takes in what a worker reported.
    pub fn apply(&mut self, event: Event, now: Instant) -> Vec<Effect> {
        // A status read may find that another program let the shortcut go. Any other
        // event, the shortcut's own answer included, asks for a taken one no more, or the
        // two would follow each other without end.
        let status_read = matches!(event, Event::Polled { .. });
        let mut effects = self.take_in(event, now);
        effects.extend(self.follow_shortcut(status_read));
        effects
    }

    fn take_in(&mut self, event: Event, now: Instant) -> Vec<Effect> {
        match event {
            Event::Polled { status, keys, items } => {
                let mut effects = self.polled(status, keys, items, now);
                // The first poll after the agent came back: the log shown is read again.
                effects.extend(self.fetch_activity_if_due());
                effects
            }
            Event::Unreachable { error } => {
                if self.connection != Connection::Down(error.clone()) {
                    self.connection = Connection::Down(error);
                    // The agent that comes back may be another version.
                    self.writes = Writes::Unknown;
                    self.key_creation_unsupported = false;
                    self.quick_unlock = QuickUnlock::Unknown;
                    self.quick_unlock_read_under = None;
                    self.forget_vault();
                    self.forget_other_vaults();
                    self.keys.clear();
                    self.close_editor_of_a_key_gone();
                    self.activity.forget();
                }
                Vec::new()
            }
            // The answer about a vault no longer chosen: kept for the search, or dropped.
            Event::Finished { vault: Some(vault), job, outcome }
                if self.chosen_vault_name() != Some(vault.as_str()) =>
            {
                self.finished_elsewhere(&vault, job, outcome, now)
            }
            Event::Finished { job, outcome, .. } => self.finished(job, outcome, now),
            Event::Watching { window } => {
                if self.watch == Watch::WindowLost && !window {
                    // The daemon replaced this window, and its answer is late or lost.
                    if matches!(self.replacement, Replacement::Asked | Replacement::Unanswered) {
                        return self.end_replaced(now);
                    }
                    // Already on its way out, by its own clock.
                    if matches!(self.replacement, Replacement::HandingOver(_)) {
                        return Vec::new();
                    }
                    // A daemon that started again knows nothing of this process: the
                    // window it trusted is gone, and an ordinary one stays behind.
                    return vec![Effect::Close];
                }
                self.watch = Watch::Open { window };
                // Whatever changed while nobody listened, the log and the settings included.
                self.activity.mark_stale();
                self.settings.mark_stale();
                let mut effects = vec![Effect::PollNow];
                effects.extend(self.fetch_activity_if_due());
                effects.extend(self.fetch_settings_if_due());
                effects
            }
            Event::Changed(event) => self.daemon_changed(&event),
            Event::AddressNotOpened { message } => {
                let text = tr!("Could not open the address: {message}", message = message);
                self.toast = Some(Notice::passing(Tone::Danger, text, now));
                Vec::new()
            }
            Event::ShortcutPressed { front } => {
                let prompter = self.status.as_deref().map(|status| status.prompter.as_str());
                self.auto_type.noted(front, prompter, now);
                self.open_search()
            }
            Event::Typed { outcome } => self.typing_finished(outcome),
            Event::ShortcutHeld { shortcut, outcome } => {
                if let Some((asked, answer)) = &mut self.shortcut
                    && *asked == shortcut
                {
                    if outcome != Err(ShortcutError::Taken) {
                        self.shortcut_retry_at = None;
                    } else if self.shortcut_retry_at.is_none()
                        && let Some(wait) = shortcut_retry_wait(self.shortcut_retries)
                    {
                        self.shortcut_retry_at = Some(now + wait);
                        self.shortcut_retries += 1;
                    }
                    *answer = Some(outcome);
                }
                Vec::new()
            }

            Event::WatchEnded => {
                self.watch = match self.watch {
                    Watch::Open { window: true } => Watch::WindowLost,
                    _ => Watch::Off,
                };
                // Records written while nobody listened: the poll that follows reads the
                // log again if the agent still answers.
                self.activity.mark_stale();
                vec![Effect::PollNow]
            }
            Event::WatchFailed { .. } => {
                if self.watch == Watch::WindowLost {
                    return vec![Effect::Close];
                }
                self.watch = Watch::Off;
                Vec::new()
            }
            Event::WatchUnsupported => {
                self.watch = Watch::Unsupported;
                Vec::new()
            }
        }
    }

    /// An event of the daemon: read again what it says changed.
    fn daemon_changed(&mut self, event: &DaemonEvent) -> Vec<Effect> {
        match event {
            DaemonEvent::Raise => vec![Effect::Raise],
            // Not worth a status poll: only the Activity section reads the log, and only
            // while it is on screen with the keyboard.
            DaemonEvent::Audit => {
                self.activity.mark_stale();
                self.fetch_activity_if_due()
            }
            // A new configuration may set another age for quick unlock: read it again.
            // So may the Settings page's values: read them again, keeping what the user
            // changed and did not save.
            DaemonEvent::Reloaded => {
                self.quick_unlock_read_under = None;
                self.settings.mark_stale();
                let mut effects = vec![Effect::PollNow];
                effects.extend(self.fetch_settings_if_due());
                effects
            }
            // Another vault than the chosen one: its items, if the search holds them, are
            // read again. A lock drops them at the poll that follows.
            DaemonEvent::Vault { vault: Some(vault), change }
                if self.several_vaults() && self.chosen_vault_name() != Some(vault.as_str()) =>
            {
                if !matches!(change, VaultChange::Locked | VaultChange::SyncFailed) {
                    self.mark_other_stale(Some(vault));
                }
                vec![Effect::PollNow]
            }
            DaemonEvent::Vault {
                change: VaultChange::Locked | VaultChange::SyncFailed, ..
            }
            | DaemonEvent::SshKeys
            | DaemonEvent::Stopping => vec![Effect::PollNow],
            // Unlocked, replaced, or a change this window does not know: the items may
            // differ from the ones on screen. An agent older than naming the vault may mean
            // any of them.
            DaemonEvent::Vault { vault, .. } => {
                self.items_stale = true;
                if vault.is_none() {
                    self.mark_other_stale(None);
                }
                vec![Effect::PollNow]
            }
            DaemonEvent::Other => {
                self.items_stale = true;
                self.mark_other_stale(None);
                vec![Effect::PollNow]
            }
        }
    }

    /// The items of the other vault called `name`, or of every other one, are read again at
    /// the next poll.
    fn mark_other_stale(&mut self, name: Option<&str>) {
        for other in &mut self.others {
            if name.is_none_or(|name| other.name == name) {
                other.stale = true;
            }
        }
    }

    /// The agent is out of reach: the other vaults' items go with the chosen one's.
    fn forget_other_vaults(&mut self) {
        if !self.others.is_empty() {
            self.others.clear();
            self.others_generation += 1;
            self.refilter();
        }
    }

    /// Follows the other unlocked vaults of the status just read: a vault that unlocked is
    /// read, one read again when an event said so, and one that locked, logged out or went
    /// from the file forgets its items. Returns the reads to start.
    fn follow_other_vaults(&mut self) -> Vec<Effect> {
        let chosen = self.chosen_vault_name().map(str::to_owned);
        let unlocked: Vec<String> = self
            .vault_rows()
            .iter()
            .filter(|row| row.status.state == VaultState::Unlocked)
            .filter(|row| self.several_vaults() && chosen.as_deref() != Some(row.name.as_str()))
            .map(|row| row.name.clone())
            .collect();
        let mut kept = Vec::with_capacity(unlocked.len());
        let mut held = std::mem::take(&mut self.others);
        for name in unlocked {
            let other = match held.iter().position(|other| other.name == name) {
                Some(position) => held.swap_remove(position),
                None => OtherVault {
                    name,
                    catalog: Catalog::default(),
                    loading: false,
                    stale: false,
                    fetched: false,
                },
            };
            kept.push(other);
        }
        let dropped = held.iter().any(|other| other.fetched);
        self.others = kept;
        let mut effects = Vec::new();
        for other in &mut self.others {
            if !other.loading && (!other.fetched || other.stale) {
                other.loading = true;
                other.stale = false;
                effects
                    .push(Effect::RunInVault { vault: other.name.clone(), job: Job::FetchItems });
            }
        }
        if dropped {
            self.others_generation += 1;
            self.refilter();
        }
        effects
    }

    /// The answer to a job about `vault`, which is not the chosen vault (any more): the
    /// items of another vault are kept for the search; anything else only ends what waited
    /// for it.
    fn finished_elsewhere(
        &mut self,
        vault: &str,
        job: Job,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        match job {
            Job::FetchItems => {
                let Some(other) = self.others.iter_mut().find(|other| other.name == vault) else {
                    return Vec::new();
                };
                other.loading = false;
                // Changed again while the answer was on its way, or failed: the next poll
                // asks again.
                other.stale |= outcome.is_err();
                if let Ok(Response::VaultItems { items }) = outcome {
                    other.fetched = true;
                    if other.catalog.relist(items) {
                        self.others_generation += 1;
                        self.refilter();
                    }
                }
                Vec::new()
            }
            Job::FetchQuickUnlock => {
                self.quick_unlock_reading = false;
                self.read_quick_unlock_if_due()
            }
            // The field asked for went with its vault; a request of the vault shown now is
            // not this one's to end.
            Job::GetField { .. }
            | Job::FetchTrash
            | Job::FetchFolders
            | Job::FetchCollections
            | Job::FetchHistory { .. }
            | Job::SearchContent { .. }
            | Job::CopyHistoryPassword { .. }
            | Job::FetchMergePreview { .. } => Vec::new(),
            // Switching vaults waits for these, so they end here only if the vault went
            // away meanwhile: the notice they leave is still the user's to read.
            _ => self.finished(job, outcome, now),
        }
    }

    /// `items` is the poll's own read of the items, when it made one.
    fn polled(
        &mut self,
        status: Box<DaemonStatus>,
        keys: Option<Vec<SshKey>>,
        items: Option<Result<Response, DaemonError>>,
        now: Instant,
    ) -> Vec<Effect> {
        self.connection = Connection::Up;
        if let Some(keys) = keys {
            self.keys = keys;
            self.close_editor_of_a_key_gone();
        }
        // What the agent lists settles whether it writes; without a list, what a write
        // learned stays.
        if let Some(listed) = &status.capabilities {
            let writes = listed.iter().any(|name| name == "vault-create-login");
            self.writes = if writes { Writes::Supported } else { Writes::Unsupported };
        }
        let shown_before = self.chosen_vault_name().map(str::to_owned);
        self.status = Some(status);
        // A chosen vault the file no longer has: back to the default one.
        if self
            .vault_choice
            .as_deref()
            .is_some_and(|name| !self.vault_rows().iter().any(|row| row.name == name))
        {
            self.vault_choice = None;
        }
        // The items on screen are of the vault shown before: another one now (a reload
        // dropped or added vaults) starts from nothing.
        if self.chosen_vault_name() != shown_before.as_deref() {
            self.forget_vault();
            self.forget_chosen_vault_state();
        }
        let vault = self.vault().cloned();
        if let Some(vault) = vault.as_ref().filter(|vault| vault.state == VaultState::LoggedOut)
            && reports_settings(vault)
        {
            // The login screen asks for the email up front when there is none to use.
            self.ask_email = vault.configured_email.is_none();
        }
        let mut effects = self.read_quick_unlock_if_due();
        effects.extend(self.follow_other_vaults());
        // The page came up while the agent did not answer.
        effects.extend(self.fetch_settings_if_due());
        let Some(vault) = vault.filter(|vault| vault.state == VaultState::Unlocked) else {
            self.forget_vault();
            return effects;
        };
        self.ask_email = false;
        effects.extend(self.check_writes_if_due());
        // Fetch the items once per unlock, and again after a sync the daemon did by itself:
        // the copy on the device is younger than the one the items came from.
        let resynced = match (vault.synced_seconds_ago, self.items_synced_seconds_ago) {
            (Some(now), Some(then)) => now < then,
            _ => false,
        };
        // A fetch that failed is tried again at the next poll.
        let never_fetched = self.catalog_generation == 0;
        if !self.items_loading && (never_fetched || resynced || self.items_stale) {
            self.items_synced_seconds_ago = vault.synced_seconds_ago;
            // The poll read the items right after the status it carries: as fresh as a fetch
            // started now. Only for the first list of an unlock, where nothing has marked what
            // it read stale or resynced since; any other reason fetches again.
            if let Some(outcome) = items.filter(|_| never_fetched && !resynced && !self.items_stale)
            {
                effects.extend(self.finished(Job::FetchItems, outcome, now));
                return effects;
            }
            self.items_loading = true;
            self.items_stale = false;
            effects.push(Effect::Run(Job::FetchItems));
            return effects;
        }
        if let Some(seconds) = vault.synced_seconds_ago {
            self.items_synced_seconds_ago = Some(seconds);
        }
        effects
    }

    /// An agent older than the list of what it supports is asked once per connection, with
    /// a throwaway generated password, whether it knows the requests that came with writes:
    /// the window then never offers a write that fails only after a form is filled in.
    fn check_writes_if_due(&mut self) -> Vec<Effect> {
        // A source that is only read has no writes to check for.
        if self.writes != Writes::Unknown
            || self.capable("vault-create-login").is_some()
            || !self.offers().write()
        {
            return Vec::new();
        }
        self.writes = Writes::Checking;
        vec![Effect::Run(Job::GeneratePassword { rules: PasswordRules::default(), asked: 0 })]
    }

    /// Whether the items list why the agent would refuse to write each one. An agent that
    /// lists what it supports came after those reasons; for an older one, a refusal
    /// teaches them.
    fn lists_refusals(&self) -> bool {
        self.capable("vault-create-login").is_some()
    }

    /// The vault is out of reach: every item and every shown secret goes. A write whose dialog
    /// is up still waits for its answer.
    fn forget_vault(&mut self) {
        self.catalog = Catalog::default();
        // What was searched for is a trace of what the vault holds: a lock, a log out or an
        // agent that restarted leaves the box empty. A section switch does not come here.
        self.query.clear();
        self.content_search = None;
        // The next unlock counts from 1 again, and the window may not have been written
        // to in between: the listing must still differ from the one it built its rows from.
        if self.catalog_generation != 0 {
            self.others_generation += 1;
        }
        self.catalog_generation = 0;
        self.items_loading = false;
        self.items_stale = false;
        self.items_problem = None;
        self.items_synced_seconds_ago = None;
        self.visible.clear();
        self.selected = None;
        self.fields.clear();
        self.totp_refreshing_since = None;
        if let Some(trash) = self.trash.take() {
            self.folder = trash.vault_folder;
        }
        self.close_idle_login_editor();
        self.close_idle_key_creator();
        self.folder_panel.forget();
        self.history_panel.forget();
        self.merge_panel.close();
        self.select_after_fetch = None;
    }

    /// What the window knew of the vault shown, beside its items, goes when another vault
    /// is shown: its quick unlock, its notice, the refusals its answers taught.
    fn forget_chosen_vault_state(&mut self) {
        self.quick_unlock = QuickUnlock::Unknown;
        self.quick_unlock_read_under = None;
        self.vault_notice = None;
        self.ask_email = false;
        self.write_refusals.clear();
        self.field_request = None;
        self.folder = FolderFilter::All;
    }

    /// Closes the login form or the item form, wiping its draft, unless its save waits for
    /// the dialog, whose answer decides.
    fn close_idle_login_editor(&mut self) {
        if self.form.as_ref().is_some_and(|form| form.shell().waiting_write().is_none()) {
            self.form = None;
        }
    }

    fn finished(
        &mut self,
        job: Job,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        match job {
            Job::FetchItems => {
                self.items_loading = false;
                let mut retry = false;
                match outcome {
                    Ok(Response::VaultItems { items }) if self.unlocked() => {
                        self.items_arrived(items)
                    }
                    // The vault locked meanwhile: its next unlock reads the items anew.
                    Err(error) if self.unlocked() => {
                        self.items_problem =
                            Some(words::refusal_words(tr!("list the items"), &error));
                        // The first list of an unlock is asked for until it comes.
                        retry = self.catalog_generation != 0;
                    }
                    Ok(_) | Err(_) => {}
                }
                // A change was announced while this read was on its way (a folder write
                // landed): the read may predate it, and the poll that would start the next
                // one skipped itself while this one ran. Read again now rather than at the
                // poll after, which can be a minute away; that answer carries the new
                // folder paths. A read that failed does not hold the forms back for good.
                if self.items_stale && self.unlocked() {
                    self.items_loading = true;
                    self.items_stale = false;
                    return vec![Effect::Run(Job::FetchItems)];
                }
                if !self.items_stale {
                    self.folder_panel.items_read();
                }
                // At the next poll: asked for at once, a read that keeps failing would repeat
                // without a pause.
                self.items_stale |= retry;
                // The items changed (an event, a sync, a write): the folders may have too.
                // Not while a read of them is on its way or a write of theirs waits: that
                // write's answer reads them.
                self.read_folders_if_idle().into_iter().collect()
            }
            Job::FetchTrash => {
                self.trash_arrived(outcome);
                Vec::new()
            }
            Job::FetchFolders => {
                self.folders_arrived(outcome);
                Vec::new()
            }
            Job::FetchCollections => {
                self.collections_arrived(outcome);
                Vec::new()
            }
            Job::WriteFolder { write, what } => {
                self.folder_write_finished(write, &what, outcome, now)
            }
            Job::SearchContent { search } => {
                self.content_search_arrived(&search, outcome);
                Vec::new()
            }
            Job::FetchHistory { item_id } => {
                self.history_arrived(&item_id, outcome);
                Vec::new()
            }
            Job::FetchMergePreview { item_id, to, into } => {
                self.merge_preview_arrived(&item_id, &to, &into, outcome);
                Vec::new()
            }
            Job::CopyHistoryPassword { .. } => self.history_password_arrived(outcome, now),
            Job::WriteHistory { write, item_id, number } => {
                self.history_write_finished(write, &item_id, number, outcome, now)
            }
            Job::EmptyTrash { write } => self.trash_emptied(write, outcome, now),
            // Lock all holds no action slot: its answer only asks how things are now.
            Job::LockVaults => self.vaults_locked(outcome, now),
            Job::CreateDatabase { then, .. } => self.database_created(then, outcome),
            Job::SetUpVault { created, .. } => {
                self.setup_finished(created, outcome);
                vec![Effect::PollNow]
            }
            Job::Login { .. } | Job::Unlock | Job::Lock | Job::Sync => {
                self.vault_finished(&job, outcome, now)
            }
            Job::FetchQuickUnlock => self.quick_unlock_read(outcome),
            Job::SetQuickUnlock { on } => self.quick_unlock_set(on, outcome, now),
            Job::GetField { item_id, field, purpose, .. } => {
                self.field_finished(&item_id, &field, purpose, outcome, now)
            }
            Job::ReplaceWindow => self.replacement_answered(outcome, now),
            Job::CheckStanding => self.standing_checked(outcome, now),
            Job::LockKeys { key } => {
                self.keys_notice = Some(match outcome {
                    Ok(Response::SshLocked { locked }) => Notice::passing(
                        Tone::Good,
                        match (key.as_deref(), locked) {
                            (Some(name), 0) => tr!("{name} was already locked.", name = name),
                            (Some(name), _) => tr!("Locked {name}.", name = name),
                            (None, 0) => tr!("Every key was already locked.").to_owned(),
                            (None, count) => {
                                trn!(
                                    "Locked {count} key.",
                                    "Locked {count} keys.",
                                    u64::from(count),
                                    count = count
                                )
                            }
                        },
                        now,
                    ),
                    Ok(_) => answered_otherwise_notice(),
                    Err(error) => {
                        Notice::lasting(Tone::Danger, words::refusal_words(tr!("lock"), &error))
                    }
                });
                vec![Effect::PollNow]
            }
            Job::UnlockKey { key } => self.key_unlock_finished(&key, outcome, now),
            Job::SetPolicy { key, .. } => self.policy_save_finished(&key, outcome, now),
            Job::FetchSettings => {
                self.settings.fetched(outcome);
                Vec::new()
            }
            Job::SetSettings { .. } => {
                self.settings.saved(outcome);
                vec![Effect::PollNow]
            }
            Job::FetchActivity => {
                self.activity.finished(outcome);
                // The log may have grown while the answer was on its way.
                self.fetch_activity_if_due()
            }
            Job::GeneratePassword { asked, .. } => {
                self.generated(asked, outcome);
                Vec::new()
            }
            Job::WriteItem { write, what } => self.write_finished(write, &what, outcome, now),
            Job::CreateSshKey { write, .. } => self.key_created(write, outcome, now),
        }
    }

    /// Asks what quick unlock is doing when the vault's state differs from the last time it
    /// was asked, and the agent may know quick unlock. Logged out, or without a vault,
    /// there is nothing to show.
    fn read_quick_unlock_if_due(&mut self) -> Vec<Effect> {
        let state = self
            .vault_state()
            .filter(|state| *state != VaultState::LoggedOut && self.connection == Connection::Up)
            // A source that cannot seal its key has no toggle to read the state for.
            .filter(|_| self.offers().quick_unlock());
        let Some(state) = state else {
            if matches!(self.quick_unlock, QuickUnlock::Known(_)) {
                self.quick_unlock = QuickUnlock::Unknown;
            }
            self.quick_unlock_read_under = None;
            return Vec::new();
        };
        match self.capable("vault-quick-unlock-status") {
            Some(false) => {
                self.quick_unlock = QuickUnlock::Unsupported;
                return Vec::new();
            }
            // The agent was replaced by a newer one between two polls.
            Some(true) if self.quick_unlock == QuickUnlock::Unsupported => {
                self.quick_unlock = QuickUnlock::Unknown;
                self.quick_unlock_read_under = None;
            }
            _ => {}
        }
        // A switch in flight answers with the new state itself.
        let switching = matches!(self.vault_action, Some(VaultAction::QuickUnlock(_)));
        if self.quick_unlock == QuickUnlock::Unsupported
            || self.quick_unlock_reading
            || switching
            || self.quick_unlock_read_under == Some(state)
        {
            return Vec::new();
        }
        self.quick_unlock_reading = true;
        self.quick_unlock_read_under = Some(state);
        vec![Effect::Run(Job::FetchQuickUnlock)]
    }

    /// The answer to a read of quick unlock. One that failed leaves the toggle hidden until
    /// the vault's state changes, rather than asking again at every poll.
    fn quick_unlock_read(&mut self, outcome: Result<Response, DaemonError>) -> Vec<Effect> {
        self.quick_unlock_reading = false;
        self.quick_unlock = match outcome {
            Ok(Response::VaultQuickUnlock(held)) => QuickUnlock::Known(held),
            Err(DaemonError::Refused(refusal)) if refusal.code == ErrorCode::UnknownRequest => {
                QuickUnlock::Unsupported
            }
            Ok(_) | Err(_) => QuickUnlock::Unknown,
        };
        // The vault may have changed while the answer was on its way.
        self.read_quick_unlock_if_due()
    }

    /// The answer to turning quick unlock on or off: the new state, or why not.
    fn quick_unlock_set(
        &mut self,
        on: bool,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        self.vault_action = None;
        let (tone, text) = match outcome {
            Ok(Response::VaultQuickUnlock(held)) => {
                let text = match (held.enabled, held.expires_in_seconds) {
                    (true, Some(seconds)) => tr!(
                        "Quick unlock is on. It turns off in {left}; turn it on again then.",
                        left = words::human_duration(seconds)
                    ),
                    (true, None) => tr!("Quick unlock is on.").to_owned(),
                    (false, _) => tr!("Quick unlock is off.").to_owned(),
                };
                self.vault_notice = Some(Notice::passing(Tone::Good, text, now));
                self.quick_unlock = QuickUnlock::Known(held);
                self.quick_unlock_read_under = self.vault_state();
                return Vec::new();
            }
            Ok(_) => (Tone::Danger, answered_otherwise_words().to_owned()),
            Err(error) => {
                let tone = match &error {
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::NotApproved => {
                        Tone::Neutral
                    }
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::UnknownRequest => {
                        self.quick_unlock = QuickUnlock::Unsupported;
                        Tone::Caution
                    }
                    _ => Tone::Danger,
                };
                let doing =
                    if on { tr!("turn quick unlock on") } else { tr!("turn quick unlock off") };
                (tone, words::refusal_words(doing, &error))
            }
        };
        self.vault_notice = Some(Notice::lasting(tone, text));
        // Whatever the failure left is read again.
        self.quick_unlock_read_under = None;
        self.read_quick_unlock_if_due()
    }

    /// What a click on the quick unlock toggle turns it to; `None` when it does nothing.
    /// Off needs no unlocked vault, nor Windows Hello: it only takes a way in away.
    fn quick_unlock_switch_to(&self) -> Option<bool> {
        let QuickUnlock::Known(held) = &self.quick_unlock else { return None };
        let state = self.vault_state()?;
        if !self.offers().quick_unlock()
            || self.connection != Connection::Up
            || self.vault_action.is_some()
            || state == VaultState::LoggedOut
        {
            return None;
        }
        if held.enabled {
            return Some(false);
        }
        (held.unavailable.is_none() && state == VaultState::Unlocked).then_some(true)
    }

    /// Turns quick unlock on, through the agent's dialog, or off.
    pub fn switch_quick_unlock(&mut self) -> Vec<Effect> {
        let Some(on) = self.quick_unlock_switch_to() else { return Vec::new() };
        self.start_vault_action(VaultAction::QuickUnlock(on), Job::SetQuickUnlock { on })
    }

    /// Whether the next unlock goes through Windows Hello, as far as the agent said.
    fn unlocks_with_windows_hello(&self) -> bool {
        matches!(
            &self.quick_unlock,
            QuickUnlock::Known(held) if held.enabled
                && held.unusable.is_none()
                && held.unavailable.is_none()
                && !held.needs_password_first
        )
    }

    fn quick_unlock_view(&self) -> QuickUnlockView {
        let QuickUnlock::Known(held) = &self.quick_unlock else {
            return QuickUnlockView::default();
        };
        let state = self
            .vault_state()
            .filter(|_| self.connection == Connection::Up && self.offers().quick_unlock());
        let Some(state) = state.filter(|state| *state != VaultState::LoggedOut) else {
            return QuickUnlockView::default();
        };
        QuickUnlockView {
            shown: true,
            on: held.enabled,
            can_switch: self.quick_unlock_switch_to().is_some(),
            label: if held.enabled { tr!("Quick unlock: on") } else { tr!("Quick unlock: off") }
                .to_owned(),
            tip: words::quick_unlock_words(held, state == VaultState::Unlocked),
        }
    }

    /// Reads the audit log if the Activity section is up with the keyboard, the agent
    /// answers, and what is on screen may be out of date.
    fn fetch_activity_if_due(&mut self) -> Vec<Effect> {
        if self.section != Section::Activity
            || !self.focused
            || self.connection != Connection::Up
            || !self.activity.wants_fetch()
        {
            return Vec::new();
        }
        self.activity.begin_fetch();
        vec![Effect::Run(Job::FetchActivity)]
    }

    /// Reads the settings when the Settings page is up, the agent answers, and they are
    /// not read yet or may have changed.
    fn fetch_settings_if_due(&mut self) -> Vec<Effect> {
        if self.section != Section::Settings
            || self.connection != Connection::Up
            || !self.settings.needs_fetch()
        {
            return Vec::new();
        }
        self.settings.fetching();
        vec![Effect::Run(Job::FetchSettings)]
    }

    /// The user changed the setting of row `index` on the Settings page.
    pub fn edit_setting(&mut self, index: usize, input: SettingsInput) {
        self.settings.edit(index, input);
    }

    /// The user put the Settings page back to what the agent holds.
    pub fn revert_settings(&mut self) {
        self.settings.revert();
    }

    /// The user saved the Settings page: the agent writes it, asking about what loosens.
    pub fn save_settings(&mut self) -> Vec<Effect> {
        if self.connection != Connection::Up {
            return Vec::new();
        }
        self.settings
            .save()
            .map(|edits| vec![Effect::Run(Job::SetSettings { edits })])
            .unwrap_or_default()
    }

    /// Reads the audit log again, as the user asked.
    pub fn refresh_activity(&mut self) -> Vec<Effect> {
        self.activity.mark_stale();
        self.fetch_activity_if_due()
    }

    /// Whether the window hears the agent's events: it then learns of every record
    /// without asking.
    const fn hears_events(&self) -> bool {
        matches!(self.watch, Watch::Open { .. })
    }

    /// The Activity section comes up or the window gets the keyboard back while it is up.
    /// What the window heard says whether the log grew meanwhile, except from an agent that
    /// sends no events, or after a failed read: those read again.
    fn activity_comes_into_view(&mut self) {
        if !self.hears_events() || self.activity.failed() {
            self.activity.mark_stale();
        }
    }

    /// Lists only the records `filter` admits.
    pub fn set_activity_filter(&mut self, filter: ActivityFilter) {
        self.activity.set_filter(filter);
    }

    /// The Activity search text changed.
    pub fn set_activity_query(&mut self, query: &str) {
        self.activity.set_query(query);
    }

    /// Moves the Activity selection `delta` rows.
    pub fn move_activity_selection(&mut self, delta: i32) {
        self.activity.move_selection(delta);
    }

    /// Selects the record at `position` of the list and opens its detail.
    pub fn open_activity_at(&mut self, position: usize) {
        self.activity.select_visible(position);
        self.activity.open_detail();
    }

    /// Opens the detail of the selected record, or of the first.
    pub fn open_activity_detail(&mut self) {
        self.activity.open_detail();
    }

    /// Closes the detail of a record. True when one was open.
    pub fn close_activity_detail(&mut self) -> bool {
        self.activity.close_detail()
    }

    /// The Activity records, newest first, with the age of each at `wall`.
    #[must_use]
    pub fn activity_rows(&self, wall: SystemTime) -> Vec<ActivityRowView> {
        self.activity.rows(unix_seconds(wall))
    }

    /// Bumped each time the Activity records are replaced.
    #[must_use]
    pub const fn activity_generation(&self) -> u64 {
        self.activity.generation()
    }

    /// The indices of the Activity records the list shows.
    #[must_use]
    pub fn activity_visible(&self) -> &[usize] {
        self.activity.visible()
    }

    fn key_unlock_finished(
        &mut self,
        name: &str,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        self.key_unlocking = None;
        self.keys_notice = Some(match outcome {
            Ok(Response::SshUnlocked { already, remaining_seconds, .. }) => {
                // The card shows it at once; the poll that follows confirms it.
                if let Some(key) = self.keys.iter_mut().find(|key| key.name == name) {
                    key.state = SshKeyState::Unlocked { remaining_seconds };
                }
                let text = match (already, remaining_seconds) {
                    (true, _) => tr!("{name} was already unlocked.", name = name),
                    (false, Some(seconds)) => tr!(
                        "Unlocked {name} for {left}.",
                        name = name,
                        left = words::human_duration(seconds)
                    ),
                    (false, None) => tr!("Unlocked {name}.", name = name),
                };
                Notice::passing(Tone::Good, text, now)
            }
            Ok(_) => answered_otherwise_notice(),
            Err(error) => {
                let tone = match &error {
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::NotApproved => {
                        Tone::Neutral
                    }
                    _ => Tone::Danger,
                };
                let doing = tr!("unlock {name}", name = name);
                Notice::lasting(tone, words::refusal_words(&doing, &error))
            }
        });
        vec![Effect::PollNow]
    }

    /// Opens the policy editor on the key at `index`, closing any other one that is not
    /// waiting for the dialog. Nothing opens for a key whose agent cannot edit policies.
    pub fn open_policy_editor(&mut self, index: usize) {
        if self.policy_saving() || self.key_creator_waiting() {
            return;
        }
        self.policy_editor = self.keys.get(index).and_then(PolicyEditor::open);
        if self.policy_editor.is_some() {
            self.key_creator = None;
        }
    }

    /// The editor's save waits for the daemon's dialog.
    fn policy_saving(&self) -> bool {
        self.policy_editor.as_ref().is_some_and(|editor| editor.phase() == &EditorPhase::Waiting)
    }

    /// Takes in a change the user made in the policy editor, or in the policy of the new
    /// key: both use the same controls.
    pub fn edit_policy(&mut self, edit: PolicyEdit) {
        if let Some(creator) = &mut self.key_creator {
            creator.apply(NewKeyEdit::Policy(edit));
        } else if let Some(editor) = &mut self.policy_editor {
            editor.apply(edit);
        }
    }

    /// Closes the policy editor, unless its save waits for the dialog. True when it closed.
    pub fn close_policy_editor(&mut self) -> bool {
        if self.policy_saving() {
            return false;
        }
        self.policy_editor.take().is_some()
    }

    /// Sends the editor's draft to the daemon, which asks in its own dialog and writes the
    /// configuration. The window waits as long as the dialog is up, with no timer of its own.
    pub fn save_policy(&mut self) -> Vec<Effect> {
        // Enter in a policy field of the new key's form creates the key.
        if self.key_creator.is_some() {
            return self.save_new_key();
        }
        let Some(editor) = &mut self.policy_editor else { return Vec::new() };
        let Some(policy) = editor.save() else { return Vec::new() };
        self.keys_notice = None;
        vec![Effect::Run(Job::SetPolicy { key: editor.key().to_owned(), policy: Box::new(policy) })]
    }

    fn policy_save_finished(
        &mut self,
        name: &str,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        let Some(editor) = self.policy_editor.as_mut().filter(|editor| editor.key() == name) else {
            return vec![Effect::PollNow];
        };
        match outcome {
            Ok(Response::SshPolicySet { key, changes }) => {
                let served = key.name.clone();
                if let Some(held) = self.keys.iter_mut().find(|held| held.name == name) {
                    *held = *key;
                }
                self.policy_editor = None;
                let text = if changes.is_empty() {
                    tr!("The policy of {served} already said that.", served = served)
                } else {
                    tr!("Saved the policy of {served}.", served = served)
                };
                self.keys_notice = Some(Notice::passing(Tone::Good, text, now));
            }
            Ok(_) => editor.failed(answered_otherwise_words().to_owned()),
            Err(error) => {
                let text = match &error {
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::NotApproved => tr!(
                        "Not saved: the dialog was not approved. The configuration is unchanged."
                    )
                    .to_owned(),
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::UnknownRequest => {
                        tr!("This agent is too old to edit policies; update it.").to_owned()
                    }
                    _ => {
                        let doing = tr!("save the policy of {name}", name = name);
                        words::refusal_words(&doing, &error)
                    }
                };
                editor.failed(text);
            }
        }
        vec![Effect::PollNow]
    }

    /// A poll may drop the edited key, or its editing: the editor closes, unless its save
    /// waits for the dialog, whose answer decides.
    fn close_editor_of_a_key_gone(&mut self) {
        if self.policy_saving() {
            return;
        }
        let still_editable = self.policy_editor.as_ref().is_some_and(|editor| {
            self.keys.iter().any(|key| {
                key.name == editor.key()
                    && key.policy_edit.as_ref().is_some_and(|edit| edit.blocked.is_none())
            })
        });
        if !still_editable {
            self.policy_editor = None;
        }
    }

    // New SSH keys.

    /// Why a new key cannot be made from the window now; `None` when it can.
    fn key_creation_block(&self) -> Option<String> {
        // Not a reason to show: a source that is only read has no "New key" to explain.
        if !self.offers().write() {
            return Some(String::new());
        }
        if self.key_creation_unsupported
            || self.writes == Writes::Unsupported
            || self.capable("vault-create-ssh-key") == Some(false)
        {
            return Some(
                tr!("This agent is older than the window and cannot create SSH keys. Restart it \
                     with the new version to create or import one here.")
                .to_owned(),
            );
        }
        match (self.vault().map(|vault| vault.state), self.chosen_vault_name()) {
            (Some(VaultState::Unlocked), _) => None,
            (Some(_), Some(vault)) => Some(tr!(
                "Unlock the vault {vault} to create or import an SSH key there.",
                vault = vault
            )),
            (Some(_), None) => {
                Some(tr!("Unlock the vault to create or import an SSH key.").to_owned())
            }
            (None, _) => {
                Some(tr!("New keys go to the vault, and the agent has none configured.").to_owned())
            }
        }
    }

    /// Opens the form of a new key, closing the policy editor unless its save waits for
    /// the dialog.
    pub fn open_key_creator(&mut self) {
        if self.key_creator.is_some() || self.policy_saving() || self.key_creation_block().is_some()
        {
            return;
        }
        self.policy_editor = None;
        // An agent that does not list it would refuse the key file as malformed.
        let imports_files = self.capable(capability::IMPORT_KEY_FILE) == Some(true);
        // One that does not list it would save the key in no folder, without a word.
        let takes_folders = self.capable(capability::NEW_KEY_FOLDER) == Some(true);
        self.key_creator =
            Some(KeyCreator::new().importing_files(imports_files).taking_folders(takes_folders));
    }

    /// The new key's Create waits for the daemon's dialog.
    fn key_creator_waiting(&self) -> bool {
        self.key_creator.as_ref().is_some_and(|creator| creator.waiting_write().is_some())
    }

    /// Takes in a change the user made in the form of a new key.
    pub fn edit_new_key(&mut self, edit: NewKeyEdit) {
        if let Some(creator) = &mut self.key_creator {
            self.held_secret |= edit.types_a_secret();
            creator.apply(edit);
        }
    }

    /// Sends the new key to the agent, which asks in its dialog; the form waits as long as
    /// it does, and can withdraw the request meanwhile.
    pub fn save_new_key(&mut self) -> Vec<Effect> {
        let write = self.requests_made + 1;
        let Some(key) = self.key_creator.as_mut().and_then(|creator| creator.save(write)) else {
            return Vec::new();
        };
        // An import reads the private key file into this process, which may hold it in the
        // clear.
        self.held_secret |= matches!(key.source, NewKeySource::Import { .. });
        self.requests_made = write;
        self.keys_notice = None;
        vec![Effect::Run(Job::CreateSshKey { write, key: Box::new(key) })]
    }

    /// Escape or Cancel in the form of a new key: closes it and wipes the draft, or, while
    /// the dialog is up, withdraws the request and keeps the form.
    pub fn close_key_creator(&mut self) -> Vec<Effect> {
        if let Some(creator) = &mut self.key_creator
            && let Some(write) = creator.waiting_write()
        {
            creator.withdrawn();
            return vec![Effect::Withdraw(write)];
        }
        self.key_creator = None;
        Vec::new()
    }

    /// Closes the form of a new key unless its Create waits for the dialog, whose answer
    /// decides.
    fn close_idle_key_creator(&mut self) {
        if !self.key_creator_waiting() {
            self.key_creator = None;
        }
    }

    fn key_created(
        &mut self,
        write: u64,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        if matches!(
            &outcome,
            Err(DaemonError::Refused(refusal)) if refusal.code == ErrorCode::UnknownRequest
        ) {
            self.key_creation_unsupported = true;
        }
        let created = match outcome {
            Ok(Response::VaultSshKeyCreated(created)) => {
                // Said here too: a Create withdrawn a moment after its approval still made
                // the key, and its form no longer waits for it.
                let text = tr!("Created {name}.", name = created.item);
                self.keys_notice = Some(Notice::passing(Tone::Good, text, now));
                Ok(created)
            }
            Ok(_) => {
                Err(DaemonError::Failed(tr!("the agent answered with something else").to_owned()))
            }
            Err(error) => Err(error),
        };
        if let Some(creator) =
            self.key_creator.as_mut().filter(|creator| creator.waiting_write() == Some(write))
        {
            creator.finished(created);
        }
        // The key list and the vault's items change.
        self.items_stale = true;
        vec![Effect::PollNow]
    }

    /// Unlocks the key at `index` of the key list. The daemon asks for its secret in its
    /// dialog; the window waits without a timer of its own.
    pub fn unlock_key(&mut self, index: usize) -> Vec<Effect> {
        let Some(key) = self.keys.get(index) else { return Vec::new() };
        if self.key_unlocking.is_some() || !can_unlock(key) {
            return Vec::new();
        }
        let name = key.name.clone();
        self.key_unlocking = Some(name.clone());
        self.keys_notice = None;
        vec![Effect::Run(Job::UnlockKey { key: name })]
    }

    // Writes to the vault.

    /// Whether the agent lists `name`, a request or a [`capability`], among what it
    /// supports; `None` from an agent older than that list.
    fn capable(&self, name: &str) -> Option<bool> {
        let listed = self.status.as_ref()?.capabilities.as_ref()?;
        Some(listed.iter().any(|held| held == name))
    }

    const fn next_request(&mut self) -> u64 {
        self.requests_made += 1;
        self.requests_made
    }

    /// The answer to a generator request: the form's password.
    fn generated(&mut self, asked: u64, outcome: Result<Response, DaemonError>) {
        let unsupported = matches!(
            &outcome,
            Err(DaemonError::Refused(refusal)) if refusal.code == ErrorCode::UnknownRequest
        );
        if unsupported {
            self.writes = Writes::Unsupported;
        }
        // The check of an older agent: asked 0, which no form's generator uses.
        if asked == 0 {
            if self.writes == Writes::Checking {
                // Any other failure says nothing of writes: they stay offered.
                self.writes = Writes::Supported;
            }
            return;
        }
        let Some(OpenForm::Login(editor)) = &mut self.form else { return };
        match outcome {
            Ok(Response::GeneratedPassword { password }) => {
                self.held_secret = true;
                editor.generated(asked, &password);
            }
            Ok(_) => {
                editor.generation_failed(asked, answered_otherwise_words().into());
            }
            Err(error) => {
                let text = if unsupported {
                    writes_unsupported_words().to_owned()
                } else {
                    words::refusal_words(tr!("generate a password"), &error)
                };
                editor.generation_failed(asked, text);
            }
        }
    }

    /// Why `item` cannot be edited (or, with `trash`, moved to the trash) from this window,
    /// or nothing at all when `item` is `None`; `None` when it can.
    fn write_block(&self, item: Option<&VaultItem>, trash: bool) -> Option<WriteBlock> {
        if !self.offers().write() {
            return Some(WriteBlock::ReadOnly);
        }
        match self.writes {
            Writes::Unsupported => return Some(WriteBlock::Unsupported),
            Writes::Checking => return Some(WriteBlock::Checking),
            Writes::Unknown | Writes::Supported => {}
        }
        let item = item?;
        // The trash's items come back with Restore, and change only once back.
        if self.trash.is_some() {
            return Some(WriteBlock::Trashed);
        }
        let lists_refusals = self.lists_refusals();
        // The window edits logins, and notes, cards and identities when the agent does.
        // What it may trash, the listing says: the agent trashes SSH key items too. An
        // older agent's listing does not, so logins only.
        let edited = item.item_type == VaultItemType::Login
            || ItemKind::of(item.item_type).is_some_and(|kind| self.edits(kind));
        let blocked =
            if trash { item.item_type != VaultItemType::Login && !lists_refusals } else { !edited };
        if blocked {
            // The generic words send the user to the web vault, which a database file has
            // not: the agent's own reason for the entry says where to go.
            if lists_refusals && self.offers().is_database() {
                let listed = if trash { &item.trash_refusal } else { &item.edit_refusal };
                if let Some(message) = listed {
                    return Some(WriteBlock::Refused(words::agent_reason(message).to_owned()));
                }
            }
            let other_kinds = ItemKind::ALL.into_iter().any(|kind| self.edits(kind));
            return Some(if other_kinds { WriteBlock::OtherKind } else { WriteBlock::NotALogin });
        }
        if item.name.is_empty() {
            return Some(WriteBlock::Unreadable);
        }
        let listed = if trash { &item.trash_refusal } else { &item.edit_refusal };
        if lists_refusals {
            return listed
                .as_ref()
                .map(|message| WriteBlock::Refused(words::agent_reason(message).to_owned()));
        }
        // An older agent lists nothing: what a refusal taught stands in.
        self.write_refusals
            .get(&item.id)
            .map(|message| WriteBlock::Refused(words::agent_reason(message).to_owned()))
    }

    /// Why the selected item, or anything, cannot be changed, in words; empty when it can.
    fn write_block_words(
        edit: Option<&WriteBlock>,
        trash: Option<&WriteBlock>,
        deletes_for_good: bool,
    ) -> String {
        // The agent's reason ends by naming the web vault. Each refusal is a whole sentence,
        // so a language can place the reason where it reads best.
        let edit_refused = |reason: &str| {
            tr!("The agent will not change this item here: {reason}", reason = reason)
        };
        let trash_refused = |reason: &str| {
            if deletes_for_good {
                tr!("The agent will not delete this item for good here: {reason}", reason = reason)
            } else {
                tr!(
                    "The agent will not move this item to the trash here: {reason}",
                    reason = reason
                )
            }
        };
        match (edit, trash) {
            (None, None) => String::new(),
            (Some(WriteBlock::Refused(edit)), Some(WriteBlock::Refused(trash)))
                if edit != trash =>
            {
                format!("{}\n{}", edit_refused(edit), trash_refused(trash))
            }
            (Some(WriteBlock::Refused(reason)), Some(_)) if deletes_for_good => {
                tr!("The agent will not change or delete this item here: {reason}", reason = reason)
            }
            (Some(WriteBlock::Refused(reason)), Some(_)) => {
                tr!("The agent will not change or trash this item here: {reason}", reason = reason)
            }
            (Some(WriteBlock::Refused(reason)), None) => edit_refused(reason),
            (None, Some(WriteBlock::Refused(reason))) => trash_refused(reason),
            (Some(block), _) | (None, Some(block)) => block.words().to_owned(),
        }
    }

    /// A write waits for the daemon's dialog: a form's save, a trash or a restore, a
    /// change to a folder, a version brought back, or the recycle bin emptied.
    fn write_waiting(&self) -> bool {
        self.moving.is_some()
            || self.form_waiting_write().is_some()
            || self.folder_panel.writing().is_some()
            || self.history_panel.writing().is_some()
            || self.emptying.is_some()
    }

    /// The write whose dialog the open form waits for.
    fn form_waiting_write(&self) -> Option<u64> {
        self.form.as_ref().and_then(|form| form.shell().waiting_write())
    }

    /// A form is open: the login form or the item form.
    const fn form_open(&self) -> bool {
        self.form.is_some()
    }

    /// Whether a new item may be created now: the vault is open on its own items, no form
    /// is, nothing waits for the dialog, and the items are not older than a folder write (a
    /// form opened then would hold folder names that no longer exist).
    fn can_open_new(&self) -> bool {
        !self.form_open()
            && self.trash.is_none()
            && self.unlocked()
            && self.write_block(None, false).is_none()
            && !self.write_waiting()
            && !self.folder_panel.items_outdated()
    }

    /// Whether the agent creates items of `kind`, as the list of what it supports says.
    fn creates(&self, kind: ItemKind) -> bool {
        self.holds(kind) && self.capable(kind.create_request()) == Some(true)
    }

    /// Whether the agent edits items of `kind`.
    fn edits(&self, kind: ItemKind) -> bool {
        self.holds(kind) && self.capable(kind.edit_request()) == Some(true)
    }

    /// Whether the vault's source has a place for items of `kind`: a database file has
    /// notes, and cards and identities when the agent writes them as entries. An SSH key
    /// item is there to edit wherever it is listed; an account's listing says it refuses.
    fn holds(&self, kind: ItemKind) -> bool {
        match kind {
            ItemKind::Note | ItemKind::SshKey => true,
            ItemKind::Card | ItemKind::Identity => self
                .offers()
                .holds_cards_and_identities(self.capable(capability::DATABASE_CARDS) == Some(true)),
        }
    }

    /// Opens the form on a new login. Nothing happens while another form is open, the
    /// vault is out of reach, the trash is listed, or the agent does not write.
    pub fn open_new_login(&mut self) -> Vec<Effect> {
        if !self.can_open_new() {
            return Vec::new();
        }
        self.close_panels();
        let offers = FormOffers { order: false, ..self.form_offers() };
        self.open_form(OpenForm::Login(LoginEditor::new_login()), offers);
        self.read_collections()
    }

    /// Opens the form on a new item of `kind`, as [`Self::open_new_login`] does, when the
    /// agent creates that kind.
    pub fn open_new_item(&mut self, kind: ItemKind) -> Vec<Effect> {
        if !self.can_open_new() || !self.creates(kind) {
            return Vec::new();
        }
        self.close_panels();
        let offers = FormOffers { order: false, ..self.form_offers() };
        self.open_form(OpenForm::Item(ItemEditor::new_item(kind)), offers);
        self.read_collections()
    }

    /// Reads the collections a new item may go in, when the agent saves one there. A
    /// KeePass database has none.
    fn read_collections(&self) -> Vec<Effect> {
        let saves = self.capable("vault-create-in-collections") == Some(true);
        if saves && !self.offers().is_database() {
            vec![Effect::Run(Job::FetchCollections)]
        } else {
            Vec::new()
        }
    }

    /// Offers the collections on the new item form still open. A read that failed leaves
    /// the form as it is, saving to the user's own vault.
    fn collections_arrived(&mut self, outcome: Result<Response, DaemonError>) {
        let Ok(Response::VaultCollections { collections }) = outcome else { return };
        if let Some(form) = &mut self.form
            && form.shell().original.is_none()
        {
            form.shell_mut().place.offer(collections);
        }
    }

    /// Checks or unchecks the collection on row `index` of the new item form.
    fn choose_place(&mut self, index: i32, on: bool) {
        let (Some(form), Ok(index)) = (&mut self.form, usize::try_from(index)) else { return };
        if form.shell_mut().accepts_change() {
            form.shell_mut().place.choose(index, on);
        }
    }

    /// Opens the form of the selected item's type on it: the login form for a login, the
    /// item form for a note, a card or an identity.
    pub fn open_edit(&mut self) {
        if self.form_open()
            || !self.unlocked()
            || self.write_waiting()
            || self.folder_panel.items_outdated()
        {
            return;
        }
        let Some(item) = self.selected_item() else { return };
        if self.write_block(Some(item), false).is_some() {
            return;
        }
        let form = if item.item_type == VaultItemType::Login {
            LoginEditor::edit(item).map(OpenForm::Login)
        } else {
            ItemEditor::edit(item).map(OpenForm::Item)
        };
        if let Some(form) = form {
            self.open_form(form, self.form_offers());
            // The form takes the panel's place beside the list.
            self.close_panels();
        }
    }

    /// Opens `form`, offering on it what the agent takes.
    fn open_form(&mut self, mut form: OpenForm, offers: FormOffers) {
        form.shell_mut().offer(offers);
        self.form = Some(form);
    }

    /// Closes the folders, history and merge panels, so that something else takes their
    /// place. A merge whose dialog is up keeps its panel.
    fn close_panels(&mut self) {
        self.folder_panel.close();
        self.history_panel.close();
        self.close_merge();
    }

    /// Takes in a change the user made in the item form.
    pub fn edit_item(&mut self, edit: ItemEdit) {
        if let Some(OpenForm::Item(editor)) = &mut self.form {
            self.held_secret |= edit.types_a_secret(editor.kind());
            editor.apply(edit);
        }
    }

    /// The window's `form-text(what, index, text)`: the name, the folder and the custom
    /// fields go to whichever form is open, anything else to the login form.
    pub fn form_text(&mut self, what: &str, index: i32, text: String) -> Vec<Effect> {
        if self.item_form_kind().is_some() {
            let edit = match what {
                "name" => Some(ItemEdit::Name(text)),
                "folder" => Some(ItemEdit::Folder(text)),
                _ => CustomEdit::typed(what, index, text).map(ItemEdit::Custom),
            };
            if let Some(edit) = edit {
                self.edit_item(edit);
            }
            return Vec::new();
        }
        LoginEdit::typed(what, index, text).map(|edit| self.edit_login(edit)).unwrap_or_default()
    }

    /// The window's `form-choose(what, index, choice)`: the kind of a new custom field or
    /// the state of a checkbox, in whichever form is open.
    pub fn form_choose(&mut self, what: &str, index: i32, choice: i32) -> Vec<Effect> {
        self.edit_custom(CustomEdit::chosen(what, index, choice))
    }

    /// The window's `form-add(what)` (`index` `None`) and `form-remove(what, index)`: a
    /// website of the login form, or a custom field of whichever form is open.
    pub fn form_row(&mut self, what: &str, index: Option<i32>) -> Vec<Effect> {
        if what == "custom" {
            return self.edit_custom(CustomEdit::row(what, index));
        }
        LoginEdit::row(what, index).map(|edit| self.edit_login(edit)).unwrap_or_default()
    }

    /// The window's `form-move(what, index, down)`: a custom field of whichever form is
    /// open, one place down or up.
    pub fn form_move(&mut self, what: &str, index: i32, down: bool) -> Vec<Effect> {
        self.edit_custom(CustomEdit::moved(what, index, down))
    }

    /// A change to the custom fields of whichever form is open.
    fn edit_custom(&mut self, edit: Option<CustomEdit>) -> Vec<Effect> {
        let Some(edit) = edit else { return Vec::new() };
        if self.item_form_kind().is_some() {
            self.edit_item(ItemEdit::Custom(edit));
            return Vec::new();
        }
        self.edit_login(LoginEdit::Custom(edit))
    }

    /// The window's `form-toggle(what, index, on)`: the favorite goes to whichever form is
    /// open, anything else to the login form.
    pub fn form_toggle(&mut self, what: &str, index: i32, on: bool) -> Vec<Effect> {
        if what == "place" {
            self.choose_place(index, on);
            return Vec::new();
        }
        if self.item_form_kind().is_some() {
            if what == "favorite" {
                self.edit_item(ItemEdit::Favorite(on));
            }
            return Vec::new();
        }
        LoginEdit::toggled(what, index, on).map(|edit| self.edit_login(edit)).unwrap_or_default()
    }

    /// The kind of the open item form; `None` when none is open.
    #[must_use]
    pub fn item_form_kind(&self) -> Option<ItemKind> {
        match &self.form {
            Some(OpenForm::Item(editor)) => Some(editor.kind()),
            _ => None,
        }
    }

    /// What the agent lets a form offer.
    fn form_offers(&self) -> FormOffers {
        FormOffers {
            kinds: self.capable(capability::FIELD_KIND) == Some(true),
            order: self.capable(capability::FIELD_ORDER) == Some(true),
            folders: self.capable(capability::FOLDER) == Some(true),
        }
    }

    /// Takes in a change the user made in the form; one that asks for a generated
    /// password sends the request.
    pub fn edit_login(&mut self, edit: LoginEdit) -> Vec<Effect> {
        let Some(OpenForm::Login(editor)) = &mut self.form else { return Vec::new() };
        self.held_secret |= edit.types_a_secret();
        let Some(rules) = editor.apply(edit) else { return Vec::new() };
        let asked = self.next_request();
        if let Some(OpenForm::Login(editor)) = &mut self.form {
            editor.generating(asked);
        }
        vec![Effect::Run(Job::GeneratePassword { rules, asked })]
    }

    /// Sends the form to the agent, which asks in its dialog; the form waits as long as it
    /// does, and can withdraw the request meanwhile.
    pub fn save_form(&mut self) -> Vec<Effect> {
        if self.moving.is_some() || !self.unlocked() {
            return Vec::new();
        }
        let write = self.requests_made + 1;
        let what = self.form.as_mut().and_then(|form| form.save(write));
        let Some(what) = what else { return Vec::new() };
        self.requests_made = write;
        self.vault_notice = None;
        vec![Effect::Run(Job::WriteItem { write, what })]
    }

    /// Escape or Cancel in the form: closes it and wipes the draft, or, while its dialog is
    /// up, withdraws the request and keeps the form.
    pub fn close_form(&mut self) -> Vec<Effect> {
        if self.form_waiting_write().is_some() {
            return self.withdraw_write();
        }
        self.form = None;
        Vec::new()
    }

    /// The open form did not save: `text` says why, in `tone`.
    fn form_failed(&mut self, tone: Tone, text: String) {
        if let Some(form) = &mut self.form {
            form.shell_mut().failed(tone, text);
        }
    }

    /// Withdraws the write whose dialog is up: the daemon closes its dialog when the
    /// window hangs up. An approval given a moment before still stands; the list shows it.
    pub fn withdraw_write(&mut self) -> Vec<Effect> {
        if let Some(write) = self.form_waiting_write() {
            self.form_failed(
                Tone::Neutral,
                tr!("Withdrawn: the dialog closes and nothing is saved. If it was approved a \
                     moment before, the change went through and the list shows it.")
                .to_owned(),
            );
            return vec![Effect::Withdraw(write)];
        }
        if let Some(moving) = self.moving.take() {
            let text = if moving.restore {
                tr!("Withdrawn: nothing restored.").to_owned()
            } else if let (Some(to), Some(into)) = (&moving.to, &moving.into) {
                // A merge is a move that ends in an item of the other vault; it is told
                // first so the plain move words do not claim a new item.
                tr!(
                    "Withdrawn: nothing merged into {into} in {to}; the item stays in its vault.",
                    into = into,
                    to = to
                )
            } else if let Some(to) = &moving.to {
                // A move to another vault comes before the trash and delete words: it
                // copies the item over and only then removes the original, and a vault
                // that deletes for good sets `for_good` on it as well.
                tr!("Withdrawn: nothing moved to {to}; the item stays in its vault.", to = to)
            } else if moving.for_good {
                tr!("Withdrawn: nothing deleted.").to_owned()
            } else {
                tr!("Withdrawn: nothing moved to the trash.").to_owned()
            };
            self.vault_notice = Some(Notice::lasting(Tone::Neutral, text));
            return vec![Effect::Withdraw(moving.write)];
        }
        if let Some(writing) = self.history_panel.write_ended() {
            self.vault_notice =
                Some(Notice::lasting(Tone::Neutral, tr!("Withdrawn: nothing restored.")));
            return vec![Effect::Withdraw(writing.write)];
        }
        if let Some(write) = self.emptying.take() {
            self.vault_notice =
                Some(Notice::lasting(Tone::Neutral, tr!("Withdrawn: nothing deleted.")));
            return vec![Effect::Withdraw(write)];
        }
        if let Some(writing) = self.folder_panel.write_ended() {
            let text = match (writing.action, writing.for_good) {
                (FolderAction::Rename, _) => tr!("Withdrawn: no folder renamed."),
                (FolderAction::Move, _) => tr!("Withdrawn: no folder moved."),
                (FolderAction::Remove, false) => {
                    tr!("Withdrawn: no folder moved to the recycle bin.")
                }
                (FolderAction::Remove, true) => tr!("Withdrawn: no folder deleted."),
                (FolderAction::Restore, _) => tr!("Withdrawn: no folder restored."),
                (FolderAction::Create, _) => tr!("Withdrawn: no folder made."),
            };
            self.vault_notice = Some(Notice::lasting(Tone::Neutral, text));
            return vec![Effect::Withdraw(writing.write)];
        }
        Vec::new()
    }

    /// The vault deletes an item for good when it is moved to the trash, as the agent's
    /// status says: a KeePass database with its recycle bin off. An agent older than the
    /// field does not say, and reads as a move to the trash.
    fn trash_deletes_for_good(&self) -> bool {
        self.vault().is_some_and(|vault| vault.trash_deletes_for_good)
    }

    /// Whether the agent lists the trash and restores from it, and the source has writes to
    /// undo: the trash of a read-only source is not shown.
    fn restores(&self) -> bool {
        self.offers().write()
            && self.capable("vault-trashed") == Some(true)
            && self.capable("vault-restore") == Some(true)
    }

    /// Lists the trash in place of the vault's items, or the vault's items again. The
    /// trash is read each time it is shown. It does not show while a form is open or a
    /// write waits, or when the agent does not restore; the way back is always open.
    pub fn show_trash(&mut self, shown: bool) -> Vec<Effect> {
        if shown == self.trash.is_some() {
            return Vec::new();
        }
        if shown {
            if self.form_open() || self.write_waiting() || !self.unlocked() || !self.restores() {
                return Vec::new();
            }
            // The trash lists items, not folders: the panels are for the vault's own items.
            self.close_panels();
            let vault = std::mem::take(&mut self.catalog);
            let vault_selected = self.selected.take();
            self.trash = Some(TrashListing {
                vault,
                vault_selected,
                vault_folder: std::mem::replace(&mut self.folder, FolderFilter::All),
                loading: true,
                problem: None,
            });
            self.fields.clear();
            self.totp_refreshing_since = None;
            self.catalog_generation += 1;
            self.refilter();
            return vec![Effect::Run(Job::FetchTrash)];
        }
        self.leave_trash();
        Vec::new()
    }

    /// Lists the vault's items again, with the selection and the folder they had.
    fn leave_trash(&mut self) {
        let Some(trash) = self.trash.take() else { return };
        self.catalog = trash.vault;
        self.catalog_generation += 1;
        self.folder = trash.vault_folder;
        self.selected = None;
        self.select_id(trash.vault_selected);
        self.refilter();
        // The item just restored, now that its list is back.
        if let Some(id) = self.select_after_fetch.take() {
            if self.catalog.position_of(&id).is_some_and(|index| self.visible.contains(&index)) {
                self.select_id(Some(id));
            } else {
                // Not read yet: the fetch on its way selects it.
                self.select_after_fetch = Some(id);
            }
        }
    }

    /// The answer to the read of the trash.
    fn trash_arrived(&mut self, outcome: Result<Response, DaemonError>) {
        let Some(trash) = &mut self.trash else { return };
        trash.loading = false;
        match outcome {
            Ok(Response::VaultItems { items }) => {
                trash.problem = None;
                self.catalog = Catalog::new(items);
                self.catalog_generation += 1;
                self.refilter();
            }
            Ok(_) => trash.problem = Some(answered_otherwise_words().to_owned()),
            Err(error) => {
                trash.problem = Some(words::refusal_words(tr!("list the trash"), &error));
            }
        }
    }

    /// Brings the selected trashed item back. The daemon's dialog is the confirmation, and
    /// shows an SSH key's policy: the window asks nothing of its own.
    pub fn restore_selected(&mut self) -> Vec<Effect> {
        if self.trash.is_none()
            || self.write_waiting()
            || !self.unlocked()
            || !self.offers().write()
        {
            return Vec::new();
        }
        let Some(item) = self.selected_item() else { return Vec::new() };
        let item_id = item.id.clone();
        let write = self.next_request();
        self.moving = Some(Moving {
            write,
            item_id: item_id.clone(),
            then_select: None,
            restore: true,
            for_good: false,
            to: None,
            into: None,
        });
        self.vault_notice = None;
        vec![Effect::Run(Job::WriteItem { write, what: ItemWrite::Restore { item_id } })]
    }

    /// Whether the window offers "Delete for good" on a trashed item: an unlocked server
    /// account that takes writes, whose agent deletes one item.
    fn delete_offered(&self) -> bool {
        self.unlocked()
            && self.offers().write()
            && !self.offers().is_database()
            && self.capable("vault-delete") == Some(true)
    }

    /// Deletes the selected trashed item for good. The daemon's dialog says there is no way
    /// back and is the confirmation: the window asks nothing of its own.
    pub fn delete_selected(&mut self) -> Vec<Effect> {
        if self.trash.is_none() || self.write_waiting() || !self.delete_offered() {
            return Vec::new();
        }
        let Some(item) = self.selected_item() else { return Vec::new() };
        let item_id = item.id.clone();
        let then_select = self.select_after_leaving();
        let write = self.next_request();
        self.moving = Some(Moving {
            write,
            item_id: item_id.clone(),
            then_select,
            restore: false,
            for_good: true,
            to: None,
            into: None,
        });
        self.vault_notice = None;
        vec![Effect::Run(Job::WriteItem { write, what: ItemWrite::Delete { item_id } })]
    }

    /// Moves the selected item to the trash. The daemon's dialog is the confirmation: the
    /// window asks nothing of its own.
    pub fn trash_selected(&mut self) -> Vec<Effect> {
        if self.write_waiting() || self.form_open() || !self.unlocked() {
            return Vec::new();
        }
        let Some(item) = self.selected_item() else { return Vec::new() };
        if self.write_block(Some(item), true).is_some() {
            return Vec::new();
        }
        let item_id = item.id.clone();
        let write = self.start_leaving(item_id.clone(), None, None);
        vec![Effect::Run(Job::WriteItem { write, what: ItemWrite::Trash { item_id } })]
    }

    /// The vaults the selected item may move to: beside several, each other one that is
    /// unlocked and written, when the chosen vault is unlocked too and the agent moves
    /// items. Empty when the item cannot go anywhere, so the action is not offered.
    #[must_use]
    pub fn move_targets(&self) -> Vec<String> {
        if !self.several_vaults()
            || self.trash.is_some()
            || !self.unlocked()
            || self.capable("vault-move") != Some(true)
        {
            return Vec::new();
        }
        let chosen = self.chosen_vault_name().unwrap_or_default();
        self.vault_rows()
            .iter()
            .filter(|row| {
                row.name != chosen
                    && row.status.state == VaultState::Unlocked
                    && VaultOffers::of(Some(&row.status)).write()
            })
            .map(|row| row.name.clone())
            .collect()
    }

    /// Moves the selected item to the vault `to`. The daemon's dialog is the confirmation,
    /// and the daemon does the move: the window sends the item's id and the vault's name.
    pub fn move_selected_to(&mut self, to: &str) -> Vec<Effect> {
        if self.write_waiting()
            || self.form_open()
            || !self.move_targets().iter().any(|target| target == to)
        {
            return Vec::new();
        }
        let Some(item) = self.selected_item() else { return Vec::new() };
        if self.write_block(Some(item), true).is_some() {
            return Vec::new();
        }
        let item_id = item.id.clone();
        let write = self.start_leaving(item_id.clone(), Some(to.to_owned()), None);
        let what = ItemWrite::MoveTo { item_id, to: to.to_owned() };
        vec![Effect::Run(Job::WriteItem { write, what })]
    }

    // Merging into an item of another vault.

    /// Records the write that takes the selected item out of the list, to the trash or to
    /// the vault `to`, merged into its item `into`, and returns the write's number.
    fn start_leaving(&mut self, item_id: String, to: Option<String>, into: Option<String>) -> u64 {
        let then_select = self.select_after_leaving();
        let for_good = self.trash_deletes_for_good();
        let write = self.next_request();
        self.moving =
            Some(Moving { write, item_id, then_select, restore: false, for_good, to, into });
        self.vault_notice = None;
        write
    }

    /// The item the selection moves to once the selected item has left the list: the next
    /// one, or the one before it at the end.
    fn select_after_leaving(&self) -> Option<String> {
        self.selected_position().and_then(|position| {
            let next = self.visible.get(position + 1);
            let before = position.checked_sub(1).and_then(|before| self.visible.get(before));
            next.or(before).and_then(|index| self.catalog.get(*index)).map(|item| item.id.clone())
        })
    }

    /// The selected item may be merged into an item of another vault: the agent compares
    /// items and merges them, and the item is a login, secure note, card, identity or SSH key
    /// item, the kinds that merge. (Whether the item to merge into is of the same kind, and
    /// for SSH keys holds the same key, is the agent's to check: the preview refuses.) A
    /// client must check the capability first: an agent without it would move the item as a
    /// new one and ignore the item to merge into.
    fn merge_selectable(&self) -> bool {
        self.capable("vault-merge-preview") == Some(true)
            && self.selected_item().is_some_and(|item| {
                matches!(
                    item.item_type,
                    VaultItemType::Login
                        | VaultItemType::SecureNote
                        | VaultItemType::Card
                        | VaultItemType::Identity
                        | VaultItemType::SshKey
                )
            })
    }

    /// A merge may be sent now: the vault is open on its own items and takes writes, no
    /// form is open and nothing waits for a dialog.
    fn merge_free(&self) -> bool {
        self.unlocked()
            && self.trash.is_none()
            && self.capable("vault-merge-preview") == Some(true)
            && self.write_block(None, false).is_none()
            && !self.write_waiting()
            && !self.form_open()
    }

    /// The merge's dialog is up.
    fn merge_writing(&self) -> bool {
        self.moving.as_ref().is_some_and(|moving| moving.into.is_some())
    }

    /// The items of the target vault the picker lists: those of the type of the item that
    /// moves, the one of the same name first. Read from the items the window keeps of the
    /// other unlocked vaults.
    fn merge_candidates(&self) -> Vec<MergeCandidate> {
        let (Some(source), Some(to)) = (self.merge_panel.source(), self.merge_panel.target_vault())
        else {
            return Vec::new();
        };
        self.candidates_in(to, source)
    }

    /// The items of vault `to` that `source` may merge into.
    fn candidates_in(&self, to: &str, source: &MergeSource) -> Vec<MergeCandidate> {
        self.others
            .iter()
            .find(|other| other.name == to)
            .map(|other| candidates_for(other.catalog.items(), source))
            .unwrap_or_default()
    }

    /// Opens the panel that merges the selected item into an item of the vault `to`, in the
    /// detail's place. The picker lists that vault's items, the one of the same name
    /// selected. Nothing happens unless the agent compares items (see
    /// `merge_selectable`) and the item may move to `to`.
    pub fn open_merge(&mut self, to: &str) -> Vec<Effect> {
        if self.write_waiting()
            || self.form_open()
            || self.merge_panel.is_open()
            || !self.merge_selectable()
            || !self.move_targets().iter().any(|target| target == to)
        {
            return Vec::new();
        }
        let Some(item) = self.selected_item() else { return Vec::new() };
        if self.write_block(Some(item), true).is_some() {
            return Vec::new();
        }
        let source = MergeSource {
            id: item.id.clone(),
            name: display_name(item),
            item_type: item.item_type,
        };
        // One panel takes the detail's place at a time.
        self.close_folders();
        self.close_history();
        self.merge_panel.open(source, to);
        self.vault_notice = None;
        Vec::new()
    }

    /// Closes the merge panel, unless its merge waits for the dialog: that one is
    /// withdrawn first.
    pub fn close_merge(&mut self) {
        if !self.merge_writing() {
            self.merge_panel.close();
        }
    }

    /// Selects the item at `index` of the picker's list.
    pub fn select_merge_target(&mut self, index: usize) {
        let candidates = self.merge_candidates();
        self.merge_panel.select(index, &candidates);
    }

    /// Reads the comparison of the item that moves with the item selected in the picker.
    /// The agent opens no dialog for it.
    pub fn compare_merge(&mut self) -> Vec<Effect> {
        if !self.merge_free() {
            return Vec::new();
        }
        let candidates = self.merge_candidates();
        let Some(into) = self.merge_panel.compare(&candidates) else { return Vec::new() };
        self.merge_comparison_job(into).into_iter().collect()
    }

    /// The read of the comparison of the item that moves with the item `into`.
    fn merge_comparison_job(&self, into: String) -> Option<Effect> {
        let item_id = self.merge_panel.source()?.id.clone();
        let to = self.merge_panel.target_vault()?.to_owned();
        Some(Effect::Run(Job::FetchMergePreview { item_id, to, into }))
    }

    /// Back from the comparison to the picker.
    pub fn back_to_merge_picker(&mut self) {
        if !self.merge_writing() {
            self.merge_panel.back();
        }
    }

    /// Picks which value stays in row `row` of the comparison: 0 the moved item's, 1 the
    /// target's, 2 both.
    pub fn pick_merge(&mut self, row: usize, keep: usize) {
        let keep = match keep {
            0 => VaultMergeKeep::Source,
            1 => VaultMergeKeep::Target,
            2 => VaultMergeKeep::Both,
            _ => return,
        };
        if !self.merge_writing() {
            self.merge_panel.pick(row, keep);
        }
    }

    /// Sends the merge with the picks made. The daemon's dialog names the item it merges
    /// into and what changes in it, and is the confirmation: the window asks nothing of its
    /// own. Nothing is sent while a field that differs still has no pick.
    pub fn merge_selected(&mut self) -> Vec<Effect> {
        if !self.merge_free() {
            return Vec::new();
        }
        let (Some(source), Some(to), Some(into), Some(into_name), Some(picks)) = (
            self.merge_panel.source().cloned(),
            self.merge_panel.target_vault().map(str::to_owned),
            self.merge_panel.target_id().map(str::to_owned),
            self.merge_panel.target_name().map(str::to_owned),
            self.merge_panel.settled(),
        ) else {
            return Vec::new();
        };
        if self.catalog.position_of(&source.id).is_none() || !self.move_targets().contains(&to) {
            return Vec::new();
        }
        let write = self.start_leaving(source.id.clone(), Some(to.clone()), Some(into_name));
        self.merge_panel.sending();
        let what = ItemWrite::MergeInto { item_id: source.id, to, into, picks };
        vec![Effect::Run(Job::WriteItem { write, what })]
    }

    /// The answer to the read of a comparison. An answer about another pair of items than
    /// the panel shows, or for a panel closed meanwhile, is not the panel's.
    fn merge_preview_arrived(
        &mut self,
        item_id: &str,
        to: &str,
        into: &str,
        outcome: Result<Response, DaemonError>,
    ) {
        if self.merge_panel.source().map(|source| source.id.as_str()) != Some(item_id) {
            return;
        }
        self.merge_panel.arrived(
            into,
            match outcome {
                Ok(Response::VaultMergePreview(preview)) => Ok(preview),
                Ok(_) => Err((Tone::Danger, answered_otherwise_words().to_owned())),
                Err(error) => Err(words::merge_failure_words(to, &error)),
            },
        );
    }

    /// The merge's dialog was answered with a failure `reason`: what the panel shows is
    /// old, so the comparison is read again, with the picks gone. Returns that read.
    fn merge_read_again(&mut self, reason: Option<&str>) -> Vec<Effect> {
        if !matches!(reason, Some("conflict" | "invalid-pick" | "item-missing" | "unknown-item"))
            || !self.merge_panel.is_comparing()
        {
            return Vec::new();
        }
        let Some(into) = self.merge_panel.target_id().map(str::to_owned) else {
            return Vec::new();
        };
        self.merge_panel.reading();
        self.merge_comparison_job(into).into_iter().collect()
    }

    // The folders of the vault.

    /// Whether the folders panel may be on: an unlocked database whose agent lists folders,
    /// shown on its own items rather than the trash. Group names only: no secret passes
    /// through the panel.
    fn folders_listed(&self) -> bool {
        self.unlocked()
            && self.trash.is_none()
            && self.capable("vault-folders") == Some(true)
            // An older agent lists an account's folders under no request: it has no create.
            && (self.offers().is_database()
                || (self.offers().write() && self.capable("vault-folder-create") == Some(true)))
    }

    /// What the panel's actions may do now: the vault takes writes, no form is open and no
    /// write waits, the items are not older than a folder write, and the agent knows the
    /// request.
    fn folder_gates(&self) -> FolderGates {
        let takes = |request: &str| self.capable(request) == Some(true);
        let database = self.offers().is_database();
        FolderGates {
            can_open: self.folders_listed(),
            free: self.write_block(None, false).is_none()
                && !self.write_waiting()
                && !self.form_open()
                && !self.folder_panel.items_outdated(),
            takes: [
                takes("vault-folder-rename"),
                database && takes("vault-folder-move"),
                takes("vault-folder-remove"),
                database && takes("vault-folder-restore"),
                takes("vault-folder-create"),
            ],
            deletes_for_good: self.trash_deletes_for_good(),
        }
    }

    // The history of a KeePass entry.

    /// Whether the history panel may be on: an unlocked database whose agent lists history,
    /// or an unlocked server vault whose agent releases an earlier password too, shown on
    /// its own items rather than the trash. The list holds names of fields and times only.
    fn history_listed(&self) -> bool {
        self.unlocked()
            && (self.offers().is_database() || self.capable("vault-history-password") == Some(true))
            && self.trash.is_none()
            && self.capable("vault-history") == Some(true)
    }

    /// What the panel's action may do now: the vault takes writes, the agent knows the
    /// request, no form is open and no write waits.
    fn history_gates(&self) -> HistoryGates {
        HistoryGates {
            // Every entry of a hidden password's history is refused, so there is no panel.
            can_open: self.history_listed()
                && self.selected_item().is_some_and(|item| !item.password_hidden),
            server: !self.offers().is_database(),
            restore_offered: self.history_listed()
                && self.offers().is_database()
                && self.offers().write()
                && self.capable("vault-history-restore") == Some(true),
            can_restore: self.history_listed()
                && self.offers().is_database()
                && self.offers().write()
                && self.capable("vault-history-restore") == Some(true)
                && self.write_block(None, false).is_none()
                && !self.write_waiting()
                && !self.form_open(),
        }
    }

    /// Opens the history panel on the selected item, in the detail's place, and reads its
    /// versions.
    pub fn open_history(&mut self) -> Vec<Effect> {
        if self.history_panel.is_open() || !self.history_gates().can_open || self.form_open() {
            return Vec::new();
        }
        let Some(item) = self.selected_item() else { return Vec::new() };
        let (id, name) = (item.id.clone(), display_name(item));
        if self.folder_panel.writing().is_none() {
            self.folder_panel.close();
        }
        self.close_merge();
        self.history_panel.open(&id, &name);
        self.vault_notice = None;
        vec![Effect::Run(Job::FetchHistory { item_id: id })]
    }

    /// Closes the history panel, unless its restore waits for the dialog: that one is
    /// withdrawn first.
    pub fn close_history(&mut self) {
        if self.history_panel.writing().is_none() {
            self.history_panel.close();
        }
    }

    /// Selects the version at `index` of the panel's list.
    pub fn select_history_version(&mut self, index: usize) {
        self.history_panel.select(index);
    }

    /// Puts the selected earlier password of a server item on the clipboard, once the
    /// daemon asked what it asks for a password.
    pub fn copy_history_password(&mut self) -> Vec<Effect> {
        let gates = self.history_gates();
        if !gates.can_open || !gates.server {
            return Vec::new();
        }
        let Some((item_id, number)) = self.history_panel.start_copy() else { return Vec::new() };
        self.vault_notice = None;
        vec![Effect::Run(Job::CopyHistoryPassword { item_id, number })]
    }

    /// The answer to [`Self::copy_history_password`].
    fn history_password_arrived(
        &mut self,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        self.history_panel.copy_ended();
        match outcome {
            Ok(Response::VaultField(value)) => {
                self.held_secret = true;
                self.copy_text(value.value.expose(), tr!("earlier password"), true, now);
            }
            Ok(_) => self.vault_notice = Some(answered_otherwise_notice()),
            Err(error) => {
                self.vault_notice = Some(Notice::lasting(
                    Tone::Caution,
                    words::refusal_words(tr!("copy the earlier password"), &error),
                ));
            }
        }
        vec![Effect::PollNow]
    }

    /// Brings the selected version back. The daemon's dialog names the fields that change
    /// and is the confirmation: the window asks nothing of its own.
    pub fn restore_history_version(&mut self) -> Vec<Effect> {
        if !self.history_gates().can_restore {
            return Vec::new();
        }
        let (Some(item_id), Some(item), Some(number)) = (
            self.history_panel.item_id().map(str::to_owned),
            self.history_panel.item_name().map(str::to_owned),
            self.history_panel.restorable(),
        ) else {
            return Vec::new();
        };
        let write = self.next_request();
        self.history_panel.write_started(HistoryWriting { write, number, item });
        self.vault_notice = None;
        vec![Effect::Run(Job::WriteHistory { write, item_id, number })]
    }

    /// The answer to the read of the versions.
    fn history_arrived(&mut self, item_id: &str, outcome: Result<Response, DaemonError>) {
        // Closed, locked or switched meanwhile, or opened on another item: nothing waits for it.
        if self.history_panel.item_id() != Some(item_id) {
            return;
        }
        self.history_panel.arrived(match outcome {
            Ok(Response::VaultHistory(history)) => Ok(history.versions),
            Ok(_) => Err(answered_otherwise_words().to_owned()),
            Err(error) => Err(words::refusal_words(tr!("list the earlier versions"), &error)),
        });
    }

    /// The answer to bringing a version back. One that went through is followed whether or
    /// not its wait was withdrawn: the dialog may have been answered a moment before.
    fn history_write_finished(
        &mut self,
        write: u64,
        item_id: &str,
        number: u32,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        let ours = self.history_panel.writing().is_some_and(|writing| writing.write == write);
        if ours {
            self.history_panel.write_ended();
        }
        let mut effects = vec![Effect::PollNow];
        // The versions and the item are read again: the restore moved the item into them.
        let read_again = |model: &mut Self, effects: &mut Vec<Effect>| {
            effects.extend(model.fetch_items_now());
            if model.history_panel.item_id() == Some(item_id) {
                model.history_panel.reading();
                effects.push(Effect::Run(Job::FetchHistory { item_id: item_id.to_owned() }));
            }
        };
        match outcome {
            Ok(Response::VaultHistoryWritten(written)) => {
                read_again(self, &mut effects);
                self.vault_notice = Some(Self::history_restored_notice(&written, number, now));
            }
            Ok(_) => {
                if ours {
                    self.vault_notice = Some(answered_otherwise_notice());
                }
            }
            Err(error) => {
                if let DaemonError::Refused(refusal) = &error {
                    // What the window shows is old: another client saved, or changed the
                    // versions, or the file could not be read.
                    if matches!(
                        refusal.reason.as_deref(),
                        Some("conflict" | "unavailable" | "unknown-version" | "nothing-to-change")
                    ) {
                        read_again(self, &mut effects);
                    }
                }
                if ours {
                    let (tone, text) =
                        words::write_failure_words(WriteKind::HistoryRestore, &error);
                    self.vault_notice = Some(Notice::lasting(tone, text));
                }
            }
        }
        effects
    }

    /// What the vault line says after a version was brought back.
    fn history_restored_notice(written: &VaultHistoryWritten, number: u32, now: Instant) -> Notice {
        let item = &written.item;
        if let Some(problem) = &written.sync_problem {
            return Notice::lasting(
                Tone::Caution,
                tr!(
                    "Restored version {number} of {item}, but this device shows it only after \
                     the next sync: {problem}",
                    number = number,
                    item = item,
                    problem = problem
                ),
            );
        }
        Notice::passing(
            Tone::Good,
            tr!(
                "Restored version {number} of {item}; the item as it was is the newest version \
                 now.",
                number = number,
                item = item
            ),
            now,
        )
    }

    // Emptying the trash: a database's recycle bin, or a server account's own items.

    /// Whether the window offers "Empty the recycle bin" for the vault: an unlocked vault
    /// that takes writes, whose agent deletes what the trash holds for good.
    fn empty_trash_offered(&self) -> bool {
        self.unlocked()
            && self.offers().write()
            && self.capable("vault-trash-empty") == Some(true)
            && (self.offers().is_database() || self.capable("vault-delete") == Some(true))
    }

    /// Whether "Empty the recycle bin" may go now: the trash is shown and read, and nothing
    /// waits for a dialog.
    fn can_empty_trash(&self) -> bool {
        self.trash.as_ref().is_some_and(|trash| !trash.loading)
            && self.empty_trash_offered()
            && !self.write_waiting()
    }

    /// Deletes everything in the recycle bin for good. The daemon's dialog says how much
    /// goes and is the confirmation: the window asks nothing of its own.
    pub fn empty_trash(&mut self) -> Vec<Effect> {
        if !self.can_empty_trash() || self.form_open() {
            return Vec::new();
        }
        let write = self.next_request();
        self.emptying = Some(write);
        self.vault_notice = None;
        vec![Effect::Run(Job::EmptyTrash { write })]
    }

    /// The answer to emptying the recycle bin. One that went through is followed whether or
    /// not its wait was withdrawn.
    fn trash_emptied(
        &mut self,
        write: u64,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        let ours = self.emptying == Some(write);
        if ours {
            self.emptying = None;
        }
        let mut effects = vec![Effect::PollNow];
        // The trash on screen and the folders list what the bin held: both are read again.
        let read_again = |model: &mut Self, effects: &mut Vec<Effect>| {
            if let Some(trash) = &mut model.trash {
                trash.loading = true;
                effects.push(Effect::Run(Job::FetchTrash));
            }
            effects.extend(model.fetch_items_now());
            effects.extend(model.read_folders_now());
        };
        match outcome {
            Ok(Response::VaultTrashEmptied(emptied)) => {
                read_again(self, &mut effects);
                self.vault_notice = Some(Self::trash_emptied_notice(&emptied, now));
            }
            Ok(_) => {
                if ours {
                    self.vault_notice = Some(answered_otherwise_notice());
                }
            }
            Err(error) => {
                if let DaemonError::Refused(refusal) = &error
                    && matches!(
                        refusal.reason.as_deref(),
                        Some("conflict" | "unavailable" | "nothing-to-empty")
                    )
                {
                    read_again(self, &mut effects);
                }
                if ours {
                    let (tone, text) = words::write_failure_words(WriteKind::TrashEmpty, &error);
                    self.vault_notice = Some(Notice::lasting(tone, text));
                }
            }
        }
        effects
    }

    /// What the vault line says after the trash was emptied.
    fn trash_emptied_notice(emptied: &VaultTrashEmptied, now: Instant) -> Notice {
        if let Some(problem) = &emptied.sync_problem {
            return Notice::lasting(
                Tone::Caution,
                tr!(
                    "Emptied the recycle bin, but this device shows it only after the next \
                     sync: {problem}",
                    problem = problem
                ),
            );
        }
        let items =
            trn!("{count} item", "{count} items", u64::from(emptied.items), count = emptied.items);
        let folders = trn!(
            "{count} folder",
            "{count} folders",
            u64::from(emptied.folders),
            count = emptied.folders
        );
        let text = if emptied.folders == 0 {
            tr!("Deleted {items} from the trash for good; nothing can restore them.", items = items)
        } else {
            tr!(
                "Emptied the recycle bin: deleted {items} and {folders} for good; nothing can \
                 restore them.",
                items = items,
                folders = folders
            )
        };
        if emptied.left == 0 {
            return Notice::passing(Tone::Good, text, now);
        }
        let left = trn!(
            "{count} item that cannot be deleted from here stays in the trash.",
            "{count} items that cannot be deleted from here stay in the trash.",
            u64::from(emptied.left),
            count = emptied.left
        );
        Notice::lasting(Tone::Caution, format!("{text} {left}"))
    }

    /// Opens the folders panel in the detail's place, with the folder the list is filtered
    /// to selected, and reads the folders. A form that is open keeps its place and says why
    /// the panel did not open: it holds the folder name of its item as it was read, and a
    /// folder change under it would leave the form saving to a path that no longer exists.
    pub fn open_folders(&mut self, now: Instant) -> Vec<Effect> {
        if self.folder_panel.is_open() || !self.folders_listed() {
            return Vec::new();
        }
        if self.form_open() {
            self.vault_notice = Some(Notice::passing(
                Tone::Caution,
                tr!("Save or cancel the open form first: it holds a folder name that a change to \
                     the folders would leave behind."),
                now,
            ));
            return Vec::new();
        }
        let filtered = match &self.folder {
            FolderFilter::Named(path) => Some(path.clone()),
            FolderFilter::All | FolderFilter::Unfiled => None,
        };
        // One panel takes the detail's place at a time.
        self.close_history();
        self.close_merge();
        self.folder_panel.set_account(!self.offers().is_database());
        self.folder_panel.open(filtered.as_deref());
        self.vault_notice = None;
        vec![Effect::Run(Job::FetchFolders)]
    }

    /// Closes the folders panel, unless its write waits for the dialog: that one is
    /// withdrawn first.
    pub fn close_folders(&mut self) {
        if self.folder_panel.writing().is_none() {
            self.folder_panel.close();
        }
    }

    /// Selects the folder at `index` of the panel's list.
    pub fn select_folder(&mut self, index: usize) {
        self.folder_panel.select(index);
    }

    /// Takes in what is typed in the panel's rename input.
    pub fn type_folder_name(&mut self, text: String) {
        self.folder_panel.type_rename(text);
    }

    /// Takes in what is typed in the panel's new folder input.
    pub fn type_new_folder_name(&mut self, text: String) {
        self.folder_panel.type_new_name(text);
    }

    /// Chooses the place the selected folder moves to, as an index of the panel's targets.
    pub fn choose_folder_target(&mut self, index: usize) {
        self.folder_panel.choose_target(index);
    }

    /// Sends `action` on the selected folder to the agent, which asks in its own dialog.
    /// Nothing happens when the panel does not allow it now.
    pub fn change_folder(&mut self, action: FolderAction) -> Vec<Effect> {
        let gates = self.folder_gates();
        let Some(what) = self.folder_panel.write_for(action, &gates) else { return Vec::new() };
        let write = self.next_request();
        self.folder_panel.write_started(FolderWriting {
            write,
            action,
            folder: what.folder().to_owned(),
            for_good: action == FolderAction::Remove && gates.deletes_for_good,
            keeps_items: action == FolderAction::Remove && !self.offers().is_database(),
        });
        self.vault_notice = None;
        vec![Effect::Run(Job::WriteFolder { write, what })]
    }

    /// Reads the folders again when the panel is open and nothing is changing them.
    fn read_folders_if_idle(&mut self) -> Option<Effect> {
        if !self.folder_panel.is_idle() || !self.folders_listed() {
            return None;
        }
        self.folder_panel.reading();
        Some(Effect::Run(Job::FetchFolders))
    }

    /// Reads the folders again whatever the panel is doing, if it is open.
    fn read_folders_now(&mut self) -> Option<Effect> {
        if !self.folder_panel.is_open() {
            return None;
        }
        self.folder_panel.reading();
        Some(Effect::Run(Job::FetchFolders))
    }

    /// The answer to the read of the folders.
    fn folders_arrived(&mut self, outcome: Result<Response, DaemonError>) {
        // Closed, locked or switched meanwhile: nothing is waiting for this list.
        if !self.folder_panel.is_open() {
            return;
        }
        self.folder_panel.arrived(match outcome {
            Ok(Response::VaultFolders { folders }) => Ok(folders),
            Ok(_) => Err(answered_otherwise_words().to_owned()),
            Err(error) => Err(words::refusal_words(tr!("list the folders"), &error)),
        });
    }

    /// The answer to a change of a folder. A change that went through is followed whether
    /// or not its wait was withdrawn: the dialog may have been answered a moment before.
    fn folder_write_finished(
        &mut self,
        write: u64,
        what: &FolderWrite,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        let writing = self.folder_panel.writing().filter(|writing| writing.write == write);
        let (ours, for_good) = (writing.is_some(), writing.is_some_and(|writing| writing.for_good));
        if ours {
            self.folder_panel.write_ended();
        }
        let kind = match what.action() {
            FolderAction::Create => WriteKind::FolderCreate,
            FolderAction::Rename => WriteKind::FolderRename,
            FolderAction::Move => WriteKind::FolderMove,
            FolderAction::Remove if for_good || !self.offers().is_database() => {
                WriteKind::FolderDelete
            }
            FolderAction::Remove => WriteKind::FolderRemove,
            FolderAction::Restore => WriteKind::FolderRestore,
        };
        let mut effects = vec![Effect::PollNow];
        match outcome {
            Ok(Response::VaultFolderWritten(written)) => {
                effects.extend(self.fetch_items_now());
                effects.extend(self.read_folders_now());
                // The items on screen name folders by paths this write may have changed.
                self.folder_panel.outdate_items();
                self.follow_folder_write(what, &written);
                self.vault_notice = Some(Self::folder_written_notice(what, &written, now));
            }
            Ok(_) => {
                if ours {
                    self.vault_notice = Some(answered_otherwise_notice());
                }
            }
            Err(error) => {
                if let DaemonError::Refused(refusal) = &error {
                    match refusal.reason.as_deref() {
                        // The folder is not where the list had it: another client changed it.
                        Some(
                            "folder-not-found" | "folder-trashed" | "folder-not-trashed"
                            | "ambiguous-folder",
                        ) => effects.extend(self.read_folders_now()),
                        // Another client saved first, or the file could not be read: what the
                        // window shows may be old, and its forms must not start from it.
                        Some("conflict" | "unavailable") => {
                            self.folder_panel.outdate_items();
                            effects.extend(self.fetch_items_now());
                            effects.extend(self.read_folders_now());
                        }
                        _ => {}
                    }
                }
                if ours {
                    let (tone, text) = words::write_failure_words(kind, &error);
                    self.vault_notice = Some(Notice::lasting(tone, text));
                }
            }
        }
        effects
    }

    /// Moves the list's folder filter along with a folder that was renamed or moved, or
    /// off a folder that was removed: the filter names a path.
    fn follow_folder_write(&mut self, what: &FolderWrite, written: &VaultFolderWritten) {
        let FolderFilter::Named(filtered) = &self.folder else { return };
        let old = what.folder();
        let below =
            filtered.strip_prefix(old).filter(|rest| rest.is_empty() || rest.starts_with('/'));
        match (what, below, &written.now_at) {
            (FolderWrite::Rename { .. } | FolderWrite::Move { .. }, Some(rest), Some(now_at)) => {
                self.folder = FolderFilter::Named(format!("{now_at}{rest}"));
            }
            (FolderWrite::Remove { .. }, Some(_), _) => self.folder = FolderFilter::All,
            _ => {}
        }
        if matches!(what, FolderWrite::Create { .. }) {
            self.folder_panel.clear_new_name();
        }
        match (what, &written.now_at) {
            (FolderWrite::Remove { .. }, _) | (_, None) => self.folder_panel.deselect(),
            (_, Some(now_at)) => self.folder_panel.select_path(now_at, false),
        }
    }

    /// What the vault line says after a change of a folder went through.
    fn folder_written_notice(
        what: &FolderWrite,
        written: &VaultFolderWritten,
        now: Instant,
    ) -> Notice {
        let folder = &written.folder;
        let now_at = written.now_at.as_deref().unwrap_or(folder);
        if let Some(problem) = &written.sync_problem {
            return Notice::lasting(
                Tone::Caution,
                tr!(
                    "Changed the folder {folder}, but this device shows the change only after \
                     the next sync: {problem}",
                    folder = folder,
                    problem = problem
                ),
            );
        }
        let text = match what {
            FolderWrite::Create { .. } => tr!("Made the folder {folder}.", folder = folder),
            FolderWrite::Remove { .. } if written.items_kept => trn!(
                "Deleted the folder {folder}; its {count} item is kept, in no folder.",
                "Deleted the folder {folder}; its {count} items are kept, in no folder.",
                u64::from(written.items),
                folder = folder,
                count = written.items
            ),
            FolderWrite::Rename { .. } => {
                tr!("Renamed the folder {folder} to {now_at}.", folder = folder, now_at = now_at)
            }
            FolderWrite::Move { .. } => {
                tr!("Moved the folder {folder} to {now_at}.", folder = folder, now_at = now_at)
            }
            FolderWrite::Remove { .. } if written.deleted_for_good => trn!(
                "Deleted the folder {folder} and its {count} item for good; it cannot be \
                 restored.",
                "Deleted the folder {folder} and its {count} items for good; it cannot be \
                 restored.",
                u64::from(written.items),
                folder = folder,
                count = written.items
            ),
            FolderWrite::Remove { .. } => trn!(
                "Moved the folder {folder} and its {count} item to the recycle bin; the folders \
                 list can restore it.",
                "Moved the folder {folder} and its {count} items to the recycle bin; the folders \
                 list can restore it.",
                u64::from(written.items),
                folder = folder,
                count = written.items
            ),
            FolderWrite::Restore { .. } => {
                tr!("Restored the folder {folder} to {now_at}.", folder = folder, now_at = now_at)
            }
        };
        Notice::passing(Tone::Good, text, now)
    }

    /// Reads the items again, now or right after the fetch on its way.
    fn fetch_items_now(&mut self) -> Option<Effect> {
        if self.items_loading {
            self.items_stale = true;
            return None;
        }
        self.items_loading = true;
        // This read starts after any change announced so far: none of them is left to read for.
        self.items_stale = false;
        Some(Effect::Run(Job::FetchItems))
    }

    /// Takes the item of `id` off the list at once, ahead of the fetch that confirms it.
    fn drop_listed(&mut self, id: &str) {
        if self.catalog.position_of(id).is_none() {
            return;
        }
        let kept = self.catalog.items().filter(|item| item.id != id).cloned().collect();
        if self.trash.is_some() {
            // The trash's own list: the vault's items stay as they are.
            self.catalog = Catalog::new(kept);
            self.catalog_generation += 1;
            self.refilter();
            return;
        }
        let after = self.select_after_fetch.take();
        self.items_arrived(kept);
        self.select_after_fetch = after;
    }

    fn write_finished(
        &mut self,
        write: u64,
        what: &ItemWrite,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        // What the move was worded as when it was asked, for the words of a failure.
        let asked_to_delete =
            self.moving.as_ref().is_some_and(|moving| moving.write == write && moving.for_good);
        let kind = match what {
            ItemWrite::Trash { .. } if asked_to_delete => WriteKind::Delete,
            ItemWrite::Trash { .. } => WriteKind::Trash,
            ItemWrite::Restore { .. } => WriteKind::Restore,
            ItemWrite::Delete { .. } => WriteKind::Delete,
            ItemWrite::MoveTo { .. } | ItemWrite::MergeInto { .. } => WriteKind::Move,
            _ => WriteKind::Save,
        };
        let item_id = what.item_id();
        // A write withdrawn meanwhile is no longer the one on screen.
        let ours = if kind == WriteKind::Save {
            self.form_waiting_write() == Some(write)
        } else {
            self.moving.as_ref().is_some_and(|moving| moving.write == write)
        };
        let then_select = if kind != WriteKind::Save && ours {
            self.moving.take().and_then(|moving| moving.then_select)
        } else {
            None
        };
        let mut effects = vec![Effect::PollNow];
        match outcome {
            Ok(Response::VaultMoved(moved)) => {
                effects.extend(self.fetch_items_now());
                self.drop_listed(&moved.from_id);
                if then_select.is_some() {
                    self.select_id(then_select);
                    self.refilter();
                }
                self.vault_notice = Some(if moved.merged {
                    Self::merged_notice(&moved, self.merge_panel.target_name(), now)
                } else {
                    Self::moved_notice(&moved, now)
                });
                // The item has left: the panel has nothing left to show.
                if matches!(what, ItemWrite::MergeInto { .. }) {
                    self.merge_panel.close();
                }
            }
            Ok(Response::VaultWritten(written)) => {
                effects.extend(self.fetch_items_now());
                self.vault_notice = Some(self.written_notice(kind, &written, now));
                match kind {
                    WriteKind::Trash | WriteKind::Delete => {
                        self.drop_listed(&written.item_id);
                        if then_select.is_some() {
                            self.select_id(then_select);
                            self.refilter();
                        }
                    }
                    WriteKind::Restore => {
                        // Back in the vault's list, selected there once it is read again.
                        self.select_after_fetch = Some(written.item_id.clone());
                        if ours {
                            self.leave_trash();
                        } else {
                            self.drop_listed(&written.item_id);
                        }
                    }
                    _ => {
                        if ours {
                            self.form = None;
                        }
                        self.select_after_fetch = Some(written.item_id);
                    }
                }
            }
            Ok(_) => {
                self.write_failed(kind, ours, Tone::Danger, answered_otherwise_words().to_owned());
            }
            Err(error) => {
                if let DaemonError::Refused(refusal) = &error {
                    match refusal.reason.as_deref() {
                        _ if refusal.code == ErrorCode::UnknownRequest => {
                            self.writes = Writes::Unsupported;
                        }
                        // The list does not say which items the account cannot write: the
                        // buttons learn it from the refusal.
                        // A restore is not learned: the trash view lists no refusals, and
                        // the item is still in the trash to try again.
                        Some("refused" | "not-a-login" | "wrong-type")
                            if !matches!(
                                what,
                                ItemWrite::Restore { .. } | ItemWrite::Delete { .. }
                            ) =>
                        {
                            if let Some(id) = item_id {
                                self.write_refusals.insert(id.to_owned(), refusal.message.clone());
                            }
                        }
                        Some("item-missing" | "unknown-item") => {
                            effects.extend(self.fetch_items_now());
                        }
                        _ => {}
                    }
                }
                if let ItemWrite::MergeInto { to, .. } = what {
                    // The panel is on screen with the merge: it says why in its own place,
                    // and reads the comparison again when what it showed is old.
                    if ours {
                        let reason = match &error {
                            DaemonError::Refused(refusal) => refusal.reason.as_deref(),
                            _ => None,
                        };
                        effects.extend(self.merge_read_again(reason));
                        let (tone, text) = words::merge_failure_words(to, &error);
                        self.merge_panel.failed(tone, text);
                    }
                } else {
                    let (tone, text) = match what {
                        ItemWrite::MoveTo { to, .. } => words::move_to_failure_words(to, &error),
                        _ => words::write_failure_words(kind, &error),
                    };
                    self.write_failed(kind, ours, tone, text);
                }
            }
        }
        effects
    }

    /// What the vault line says after a write of `kind` went through.
    fn written_notice(&self, kind: WriteKind, written: &VaultWritten, now: Instant) -> Notice {
        let name = &written.item;
        if let Some(problem) = &written.sync_problem {
            return Notice::lasting(
                Tone::Caution,
                tr!(
                    "The server took the change to {name}, but this device shows it only after \
                     the next sync: {problem}",
                    name = name,
                    problem = problem
                ),
            );
        }
        let text = match kind {
            // A vault with no trash to move it to: nothing here or in the web vault brings
            // it back, so the notice must not point to either.
            WriteKind::Trash | WriteKind::Delete if written.deleted_for_good => {
                tr!("Deleted {name} for good; it cannot be restored.", name = name)
            }
            WriteKind::Trash | WriteKind::Delete if self.restores() => tr!(
                "Moved {name} to the trash; Trash in the list's filter can restore it.",
                name = name
            ),
            WriteKind::Trash | WriteKind::Delete => {
                tr!("Moved {name} to the trash; the web vault can restore it.", name = name)
            }
            WriteKind::Restore => tr!("Restored {name}.", name = name),
            _ => tr!("Saved {name}.", name = name),
        };
        Notice::passing(Tone::Good, text, now)
    }

    /// What the vault line says after a move went through.
    fn moved_notice(moved: &VaultMoved, now: Instant) -> Notice {
        let (item, from, to) = (&moved.item, &moved.from, &moved.to);
        if let Some(problem) = &moved.sync_problem {
            return Notice::lasting(
                Tone::Caution,
                tr!(
                    "Moved {item} to {to}, but this device shows the change only after the next \
                     sync: {problem}",
                    item = item,
                    to = to,
                    problem = problem
                ),
            );
        }
        let text = if moved.deleted_for_good {
            tr!(
                "Moved {item} to {to}; the original in {from} was deleted for good.",
                item = item,
                from = from,
                to = to
            )
        } else {
            tr!(
                "Moved {item} to {to}; the original is in the trash of {from}.",
                item = item,
                from = from,
                to = to
            )
        };
        Notice::passing(Tone::Good, text, now)
    }

    /// What the vault line says after a merge went through. `into` names the item it merged
    /// into, when the window still knows it.
    fn merged_notice(moved: &VaultMoved, into: Option<&str>, now: Instant) -> Notice {
        let (item, from, to) = (&moved.item, &moved.from, &moved.to);
        let into = into.unwrap_or(item);
        if let Some(problem) = &moved.sync_problem {
            return Notice::lasting(
                Tone::Caution,
                tr!(
                    "Merged {item} into {into} in {to}, but this device shows the change only \
                     after the next sync: {problem}",
                    item = item,
                    into = into,
                    to = to,
                    problem = problem
                ),
            );
        }
        let text = if moved.deleted_for_good {
            tr!(
                "Merged {item} into {into} in {to}; the original in {from} was deleted for good.",
                item = item,
                into = into,
                from = from,
                to = to
            )
        } else {
            tr!(
                "Merged {item} into {into} in {to}; the original is in the trash of {from}.",
                item = item,
                into = into,
                from = from,
                to = to
            )
        };
        Notice::passing(Tone::Good, text, now)
    }

    fn write_failed(&mut self, kind: WriteKind, ours: bool, tone: Tone, text: String) {
        if !ours {
            return;
        }
        if kind == WriteKind::Save {
            self.form_failed(tone, text);
        } else {
            self.vault_notice = Some(Notice::lasting(tone, text));
        }
    }

    /// What a write waits for in the daemon's dialog, in words.
    fn write_wait_words(&self) -> String {
        let master = self.vault().and_then(|vault| vault.cli_gate.as_deref()) == Some("master");
        if let Some(writing) = self.folder_panel.writing() {
            return writing.wait_words(master);
        }
        if let Some(HistoryWriting { number, item, .. }) = self.history_panel.writing() {
            return if master {
                tr!(
                    "Type the master password in the chaveiro dialog to restore version \
                     {number} of {item}…",
                    number = number,
                    item = item
                )
            } else {
                tr!(
                    "Approve in the chaveiro dialog to restore version {number} of {item}…",
                    number = number,
                    item = item
                )
            };
        }
        if self.emptying.is_some() {
            return if master {
                tr!("Type the master password in the chaveiro dialog to empty the recycle bin for good…")
                    .to_owned()
            } else {
                tr!("Approve in the chaveiro dialog to empty the recycle bin for good…").to_owned()
            };
        }
        // One whole sentence for each answer and action, so no language has to glue pieces.
        match &self.moving {
            Some(Moving { item_id, to: Some(to), into: Some(into), .. }) => {
                let name = self.listed_name(item_id);
                tr!(
                    "Answer the chaveiro dialog to merge {name} into {into} in {to}…",
                    name = name,
                    into = into,
                    to = to
                )
            }
            Some(Moving { item_id, to: Some(to), .. }) => {
                let name = self.listed_name(item_id);
                tr!("Answer the chaveiro dialog to move {name} to {to}…", name = name, to = to)
            }
            Some(moving) => {
                let name = self.listed_name(&moving.item_id);
                match (master, moving.restore, moving.for_good) {
                    (true, true, _) => tr!(
                        "Type the master password in the chaveiro dialog to restore {name}…",
                        name = name
                    ),
                    (true, false, false) => tr!(
                        "Type the master password in the chaveiro dialog to move {name} to the \
                         trash…",
                        name = name
                    ),
                    (true, false, true) => tr!(
                        "Type the master password in the chaveiro dialog to delete {name} for \
                         good…",
                        name = name
                    ),
                    (false, true, _) => {
                        tr!("Approve in the chaveiro dialog to restore {name}…", name = name)
                    }
                    (false, false, false) => tr!(
                        "Approve in the chaveiro dialog to move {name} to the trash…",
                        name = name
                    ),
                    (false, false, true) => tr!(
                        "Approve in the chaveiro dialog to delete {name} for good…",
                        name = name
                    ),
                }
            }
            None if master => {
                tr!("Type the master password in the chaveiro dialog to save…").to_owned()
            }
            None => tr!("Approve in the chaveiro dialog to save…").to_owned(),
        }
    }

    /// The name of the listed item with `id`, or words that stand in for one that has left
    /// the list.
    fn listed_name(&self, id: &str) -> String {
        self.catalog
            .position_of(id)
            .and_then(|index| self.catalog.get(index))
            .map_or_else(|| tr!("the item").to_owned(), display_name)
    }

    fn writes_view(&self) -> WritesView {
        let unlocked = self.unlocked();
        let item = self.selected_item();
        let edit_block = self.write_block(item, false);
        let trash_block = self.write_block(item, true);
        let waiting = self.write_waiting();
        let free = unlocked && !waiting && !self.form_open();
        let item_free = free && item.is_some();
        let can_create = self.can_open_new();
        let deletes_for_good = self.trash_deletes_for_good();
        WritesView {
            offered: self.offers().write(),
            can_create,
            can_create_kinds: ItemKind::ALL.map(|kind| can_create && self.creates(kind)),
            can_edit: item_free && edit_block.is_none(),
            can_trash: item_free && trash_block.is_none(),
            move_targets: if item_free && trash_block.is_none() {
                self.move_targets()
            } else {
                Vec::new()
            },
            can_restore: item_free && self.trash.is_some(),
            delete_offered: self.trash.is_some() && self.delete_offered(),
            can_delete: item_free && self.trash.is_some() && self.delete_offered(),
            empty_trash_offered: self.trash.is_some() && self.empty_trash_offered(),
            can_empty_trash: unlocked && !waiting && !self.form_open() && self.can_empty_trash(),
            emptying: self.emptying.is_some(),
            deletes_for_good,
            blocked: Self::write_block_words(
                edit_block.as_ref(),
                trash_block.as_ref(),
                deletes_for_good,
            ),
            waiting,
            wait_text: if waiting { self.write_wait_words() } else { String::new() },
        }
    }

    fn items_arrived(&mut self, items: Vec<VaultItem>) {
        // While the trash is listed, the vault's items wait for the way back.
        if self.trash.is_some() {
            let lists_refusals = self.lists_refusals();
            if let Some(trash) = &mut self.trash {
                trash.vault = Catalog::new(items);
            }
            if lists_refusals {
                self.write_refusals.clear();
            }
            self.items_problem = None;
            return;
        }
        // The same list again keeps its generation, so the window keeps its rows. 0 is for
        // a list never fetched, which an empty one is not.
        if self.catalog.relist(items) || self.catalog_generation == 0 {
            self.catalog_generation += 1;
        }
        // A listing that says why each item is refused replaces what refusals taught: a
        // one-off refusal does not outlive the next fetch.
        if self.lists_refusals() {
            self.write_refusals.clear();
        }
        self.items_problem = None;
        // A folder emptied or renamed by the sync is not a filter to keep.
        if !self.folder_choices().contains(&self.folder) {
            self.folder = FolderFilter::All;
        }
        self.refilter();
        // The item just saved, if the search and the folder show it.
        if let Some(id) = self.select_after_fetch.take()
            && self.catalog.position_of(&id).is_some_and(|index| self.visible.contains(&index))
        {
            self.select_id(Some(id));
        }
    }

    /// The filters the folder choice offers, in order: every item, each folder, and the
    /// items in none. Empty for a vault without folders. The vault's folders, also while
    /// the trash is listed.
    fn folder_choices(&self) -> Vec<FolderFilter> {
        let vault = self.trash.as_ref().map_or(&self.catalog, |trash| &trash.vault);
        let (names, unfiled) = vault.folders();
        if names.is_empty() {
            return Vec::new();
        }
        let mut choices = vec![FolderFilter::All];
        choices.extend(names.iter().cloned().map(FolderFilter::Named));
        if unfiled {
            choices.push(FolderFilter::Unfiled);
        }
        choices
    }

    /// The folder choices the filter offers before "Trash": every item at least, when the
    /// agent lists the trash, so that the filter shows for a vault without folders too.
    fn listed_folder_choices(&self) -> Vec<FolderFilter> {
        let mut choices = self.folder_choices();
        if choices.is_empty() && self.restores() {
            choices.push(FolderFilter::All);
        }
        choices
    }

    /// Lists only the items of the filter's choice at `index`: a folder, or the trash,
    /// which comes after the folders.
    pub fn choose_folder(&mut self, index: usize) -> Vec<Effect> {
        let choices = self.listed_folder_choices();
        if index == choices.len() && self.restores() {
            return self.show_trash(true);
        }
        let Some(choice) = choices.into_iter().nth(index) else { return Vec::new() };
        self.leave_trash();
        if self.folder != choice {
            self.folder = choice;
            self.refilter();
        }
        Vec::new()
    }

    /// The answer to Lock all beside several vaults. A failure shows as a lock's would;
    /// the action the shown vault waits for, if any, is left alone.
    fn vaults_locked(
        &mut self,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        if outcome.is_err() {
            let pending = self.vault_action.take();
            let effects = self.vault_finished(&Job::LockVaults, outcome, now);
            self.vault_action = pending;
            return effects;
        }
        vec![Effect::PollNow]
    }

    fn vault_finished(
        &mut self,
        job: &Job,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        self.vault_action = None;
        let doing = match job {
            Job::Login { .. } => tr!("log in"),
            Job::Unlock => tr!("unlock"),
            Job::Lock | Job::LockVaults => tr!("lock"),
            _ => tr!("sync"),
        };
        match outcome {
            Ok(Response::Vault(vault)) => {
                self.vault_notice = match job {
                    Job::Sync => Some(Notice::passing(Tone::Good, tr!("Synced."), now)),
                    _ => None,
                };
                // A login over an open vault replaces the offline copy too.
                if matches!(job, Job::Sync | Job::Login { .. }) && self.unlocked() {
                    // Fresh items, whatever the poll noticed.
                    self.items_loading = true;
                    self.items_synced_seconds_ago = vault.synced_seconds_ago;
                    return vec![Effect::Run(Job::FetchItems), Effect::PollNow];
                }
            }
            Ok(_) => {
                self.vault_notice = Some(answered_otherwise_notice());
            }
            // A login that names no account, to a daemon that knows none: ask for it. Only
            // a daemon that does not report its settings gets this far without an email.
            Err(DaemonError::Refused(refusal))
                if matches!(job, Job::Login { email: None })
                    && refusal.code == ErrorCode::Malformed =>
            {
                self.ask_email = true;
                self.vault_notice = Some(Notice::lasting(
                    Tone::Caution,
                    tr!("The agent knows no email for this vault. Type the account's email."),
                ));
            }
            Err(error) => {
                let tone = match &error {
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::NotApproved => {
                        Tone::Neutral
                    }
                    _ => Tone::Danger,
                };
                self.vault_notice =
                    Some(Notice::lasting(tone, words::refusal_words(doing, &error)));
            }
        }
        vec![Effect::PollNow]
    }

    fn field_finished(
        &mut self,
        item_id: &str,
        field: &str,
        purpose: FieldPurpose,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        self.field_request = None;
        let spec = self
            .catalog
            .position_of(item_id)
            .and_then(|index| self.catalog.get(index))
            .and_then(|item| fields_of(item.item_type).iter().find(|spec| spec.name == field))
            .copied();
        let selected_index = (self.selected.as_deref() == Some(item_id))
            .then(|| self.selected_fields().iter().position(|spec| spec.name == field))
            .flatten();
        match outcome {
            Ok(Response::VaultField(value)) => {
                let label = spec.map_or(tr!("value"), |spec| spec.label());
                let sensitive = spec.is_none_or(|spec| spec.secret);
                // Whether it shows or not, it went through this process.
                self.held_secret |= sensitive;
                if purpose == FieldPurpose::Type {
                    if let Some(state) = selected_index.and_then(|index| self.fields.get_mut(index))
                    {
                        *state = FieldState::Idle;
                    }
                    return self.typing_released(item_id, value.value.expose());
                }
                if purpose == FieldPurpose::Copy {
                    self.copy_text(value.value.expose(), &label.to_lowercase(), sensitive, now);
                }
                let Some(index) = selected_index else { return Vec::new() };
                // A value asked for before the window went to the tray does not show there.
                if self.hidden {
                    if let Some(state) = self.fields.get_mut(index) {
                        *state = FieldState::Idle;
                    }
                    return Vec::new();
                }
                if purpose == FieldPurpose::Reveal
                    || matches!(self.fields.get(index), Some(FieldState::Shown { .. }))
                {
                    self.show_field(index, value, sensitive, now);
                } else if let Some(state) = self.fields.get_mut(index) {
                    *state = FieldState::Idle;
                }
                let is_code = spec.is_some_and(|spec| spec.look == FieldLook::Totp);
                if is_code && purpose == FieldPurpose::Reveal {
                    // A code that needs an approval asks each time it is wanted; one the
                    // daemon releases without a dialog follows by itself.
                    if self.codes_refresh_quietly() {
                        self.totp_refreshing_since.get_or_insert(now);
                    } else {
                        self.totp_refreshing_since = None;
                    }
                }
            }
            Ok(_) => {
                self.auto_type.pending = None;
                self.fail_field(selected_index, Tone::Danger, answered_otherwise_words());
            }
            // A refresh the daemon would have had to ask for: the code just goes, quietly.
            Err(DaemonError::Refused(refusal))
                if refusal.reason.as_deref() == Some("not-asked") =>
            {
                self.totp_refreshing_since = None;
                if let Some(state) = selected_index.and_then(|index| self.fields.get_mut(index)) {
                    *state = FieldState::Idle;
                }
            }
            Err(error) => {
                // Refused or failed: nothing is typed.
                self.auto_type.pending = None;
                let (tone, text) = match &error {
                    // A daemon older than reasons says it in its message only.
                    DaemonError::Refused(refusal)
                        if refusal.reason.as_deref() == Some("field-absent")
                            || refusal.message.ends_with("none stored") =>
                    {
                        (Tone::Neutral, tr!("Not set on this item.").to_owned())
                    }
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::NotApproved => {
                        (Tone::Neutral, words::refusal_words(tr!("show it"), &error))
                    }
                    _ => (Tone::Danger, words::refusal_words(tr!("read it"), &error)),
                };
                self.fail_field(selected_index, tone, &text);
                if purpose != FieldPurpose::Reveal && selected_index.is_none() {
                    self.toast = Some(Notice::passing(tone, text, now));
                }
            }
        }
        Vec::new()
    }

    /// Whether the daemon releases a one-time code to this window without a dialog, so the
    /// next code can follow by itself: the gate is `none`, or `confirm` and this is the
    /// window the daemon started. A daemon that does not report its gate may not know
    /// `prompt: false` either, and its codes are fetched only when asked.
    fn codes_refresh_quietly(&self) -> bool {
        // A protected item's code asks for the master password each time.
        if self.selected_item().is_some_and(|item| item.reprompt) {
            return false;
        }
        let gate = self.vault().and_then(|vault| vault.cli_gate.as_deref());
        let window = self.watch == (Watch::Open { window: true });
        matches!((gate, window), (Some("none"), _) | (Some("confirm"), true))
    }

    fn fail_field(&mut self, index: Option<usize>, tone: Tone, text: &str) {
        if let Some(state) = index.and_then(|index| self.fields.get_mut(index)) {
            *state = FieldState::Failed { tone, text: text.to_owned() };
        }
    }

    fn show_field(&mut self, index: usize, value: VaultFieldValue, sensitive: bool, now: Instant) {
        let expires_at =
            value.seconds_remaining.map(|seconds| now + Duration::from_secs(u64::from(seconds)));
        let hide_at = (sensitive && expires_at.is_none()).then(|| now + REVEAL_FOR);
        if let Some(state) = self.fields.get_mut(index) {
            *state = FieldState::Shown { value: value.value, hide_at, expires_at };
        }
    }

    /// How long a copied secret stays on the clipboard: `clipboard_clear` of the
    /// configuration, or 30 seconds from a daemon that does not say. At least a second:
    /// a copy cleared at once could not be pasted.
    fn clipboard_clear_after(&self) -> Duration {
        self.vault()
            .and_then(|vault| vault.clipboard_clear_seconds)
            .map_or(CLEAR_AFTER, |seconds| Duration::from_secs(seconds.max(1)))
    }

    fn copy_text(&mut self, text: &str, label: &str, sensitive: bool, now: Instant) {
        let clear_after = self.clipboard_clear_after();
        match self.clipboard.put(text, sensitive) {
            Ok(mark) if sensitive => {
                self.held_secret = true;
                self.clipboard_watch.copied(mark, label, now, clear_after);
                self.toast = None;
            }
            Ok(_) => {
                self.clipboard_watch.forget();
                self.toast =
                    Some(Notice::passing(Tone::Neutral, tr!("Copied {label}", label = label), now));
            }
            Err(message) => {
                self.toast = Some(Notice::passing(
                    Tone::Danger,
                    tr!("Could not copy: {message}", message = message),
                    now,
                ));
            }
        }
    }

    // The user's actions.

    /// Shows `section`.
    pub fn select_section(&mut self, section: Section) -> Vec<Effect> {
        let was = std::mem::replace(&mut self.section, section);
        let mut effects = vec![Effect::PollNow];
        if section == Section::Activity {
            // Choosing the section that is up again reads nothing new.
            if was != Section::Activity {
                self.activity_comes_into_view();
            }
            effects.extend(self.fetch_activity_if_due());
        }
        effects.extend(self.fetch_settings_if_due());
        effects
    }

    /// What the shortcut does: the window comes forward with the keyboard in the vault's
    /// search. An open form keeps the window as it is.
    fn open_search(&mut self) -> Vec<Effect> {
        if self.form_open() || self.key_creator.is_some() || self.policy_editor.is_some() {
            return vec![Effect::Raise];
        }
        let mut effects = self.select_section(Section::Vault);
        effects.extend([Effect::Raise, Effect::FocusSearch]);
        effects
    }

    /// Asks the system for the shortcut the agent has in effect, in the agent's own window
    /// alone: any other would take it from that one. A window the daemon is replacing
    /// keeps it until the new one has taken over, so that a press meanwhile is heard. With
    /// `ask_taken_again`, one another program holds is asked for again, since it may let
    /// go.
    fn follow_shortcut(&mut self, ask_taken_again: bool) -> Vec<Effect> {
        let ending = matches!(self.replacement, Replacement::HandingOver(_) | Replacement::Done)
            || (self.shortcut_released_first && self.replacement == Replacement::Asked);
        let wanted = (self.watch == (Watch::Open { window: true }) && !ending && !self.closed)
            .then(|| self.status.as_deref()?.window_shortcut.as_deref()?.parse().ok())
            .flatten();
        let asked = self.shortcut.as_ref().map(|(shortcut, _)| *shortcut);
        let taken =
            ask_taken_again && matches!(&self.shortcut, Some((_, Some(Err(ShortcutError::Taken)))));
        if wanted != asked {
            self.shortcut_retry_at = None;
            self.shortcut_retries = 0;
        }
        let effects = match wanted {
            _ if wanted == asked && !taken => Vec::new(),
            Some(shortcut) => {
                // A second try keeps the last answer on the Settings page.
                if wanted != asked {
                    self.shortcut = Some((shortcut, None));
                }
                vec![Effect::SetShortcut(wanted)]
            }
            None => {
                self.shortcut = None;
                vec![Effect::SetShortcut(None)]
            }
        };
        let problem = match &self.shortcut {
            Some((shortcut, Some(Err(error)))) => Some(shortcut_problem(*shortcut, error)),
            _ => None,
        };
        self.settings.set_shortcut_problem(problem);
        effects
    }

    /// Has a window that is being replaced give the shortcut up before it asks for the new
    /// one, for Wayland's portal: there each process has a session of its own, and what a
    /// desktop does when one of two sessions for the same shortcut closes is not known.
    pub const fn release_shortcut_before_replacing(&mut self) {
        self.shortcut_released_first = true;
    }

    /// The window gained or lost the keyboard. Losing it hides every revealed value.
    pub fn focus_changed(&mut self, focused: bool, now: Instant) -> Vec<Effect> {
        // Away for long, the person went to another program and what the shortcut found
        // in front is stale. A typing already asked for, whose dialog may be what took
        // the keyboard, stays.
        if focused {
            self.auto_type.came_back(now);
        } else if self.focused {
            self.auto_type.left(now);
        }
        self.focused = focused;
        if focused {
            let mut effects = vec![Effect::PollNow];
            if self.section == Section::Activity {
                self.activity_comes_into_view();
                effects.extend(self.fetch_activity_if_due());
            }
            return effects;
        }
        self.hide_all();
        self.totp_refreshing_since = None;
        Vec::new()
    }

    fn hide_all(&mut self) {
        for state in &mut self.fields {
            if matches!(state, FieldState::Shown { .. }) {
                *state = FieldState::Idle;
            }
        }
    }

    /// The window went to the tray. Every revealed value goes, as when the vault locks,
    /// a value on its way will not show, and codes stop refreshing. A copied secret keeps
    /// its time: it is taken off the clipboard as if the window were open.
    pub fn hide_to_tray(&mut self) {
        self.hidden = true;
        self.focused = false;
        self.hide_all();
        self.auto_type.forget();
        self.auto_type.pending = None;
        // A hidden window holds no typed secret either.
        self.close_idle_login_editor();
        self.close_idle_key_creator();
        // A policy holds no secret, but an editor left open would keep a window that
        // held one from being replaced. One whose save waits for its dialog stays.
        self.close_policy_editor();
        self.totp_refreshing_since = None;
        for state in &mut self.fields {
            if matches!(state, FieldState::Waiting { purpose: FieldPurpose::Reveal, .. }) {
                *state = FieldState::Idle;
            }
        }
        if self.replacement == Replacement::Failed {
            self.replacement = Replacement::Idle;
        }
    }

    /// Whether a secret passed through this process; see [`Self::replacement_if_due`].
    #[must_use]
    pub const fn held_secret(&self) -> bool {
        self.held_secret
    }

    /// Asks for a new process in place of this one when it is time: the window is hidden
    /// in the tray, a secret passed through it, and the daemon took it for its own window.
    /// A secret still on the clipboard waits for its clear, which keeps its time; the
    /// window's shell calls this only when no request of the window is in flight, so a
    /// dialog is never withdrawn by the process ending. Asked once per hide.
    pub fn replacement_if_due(&mut self) -> Vec<Effect> {
        let due = self.replacement == Replacement::Idle
            && self.hidden
            // A closed window ends by itself, with none in its place.
            && !self.closed
            && self.held_secret
            && !self.clipboard_pending()
            // A form a save left open (denied, failed) waits for the user, who closes it
            // after bringing the window back; the next hide asks.
            && !self.unsaved_form_open()
            && self.watch == (Watch::Open { window: true })
            // An agent that lists what it supports and not this would refuse it.
            && self.capable(chaveiro_proto::Request::ReplaceWindow.name()) != Some(false);
        if !due {
            return Vec::new();
        }
        self.replacement = Replacement::Asked;
        // Lets the shortcut go where the new window cannot take it over.
        let mut effects = self.follow_shortcut(false);
        effects.push(Effect::ReplaceProcess);
        effects
    }

    /// A form whose content would go with this process: the login or item form, the new
    /// key's, or a policy being edited.
    const fn unsaved_form_open(&self) -> bool {
        self.form_open() || self.key_creator.is_some() || self.policy_editor.is_some()
    }

    /// The daemon's answer to [`Job::ReplaceWindow`].
    fn replacement_answered(
        &mut self,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        match outcome {
            Ok(Response::WindowReplaced) => self.end_replaced(now),
            Err(DaemonError::Refused(refusal)) if refusal.code == ErrorCode::UnknownRequest => {
                self.replacement = Replacement::Unsupported;
                self.raise_kept_window()
            }
            // A window that could not start or a refusal (a program attached to this one):
            // this process stays, as it would have without the request, and asks again at
            // the next hide.
            Ok(_) | Err(DaemonError::Refused(_)) => {
                self.replacement = Replacement::Failed;
                self.raise_kept_window()
            }
            // No answer: the daemon may have replaced this window and lost only the
            // answer. Ask where this process stands.
            Err(_) => {
                self.replacement = Replacement::Unanswered;
                vec![Effect::Run(Job::CheckStanding)]
            }
        }
    }

    /// The answer to [`Job::CheckStanding`], after the answer to the replacement was lost.
    fn standing_checked(
        &mut self,
        outcome: Result<Response, DaemonError>,
        now: Instant,
    ) -> Vec<Effect> {
        if self.replacement != Replacement::Unanswered {
            return Vec::new();
        }
        match outcome {
            // Another process is the window: this one ends as if the answer had come.
            Ok(Response::Watching { window: false }) => self.end_replaced(now),
            // Still the window, or no telling: it stays. If the daemon did replace it, its
            // subscription ends and the next one says so (see `Event::Watching`).
            _ => {
                self.replacement = Replacement::Failed;
                self.raise_kept_window()
            }
        }
    }

    /// The daemon replaced this window: the process ends, and the new window comes up in
    /// its place if the user asked for the window meanwhile.
    fn end_replaced(&mut self, now: Instant) -> Vec<Effect> {
        let holds_the_shortcut = !self.shortcut_released_first
            && self.status.as_deref().is_some_and(|status| status.window_shortcut.is_some());
        if !holds_the_shortcut {
            return self.end_now();
        }
        // The new window is asking for it: let it go, and end once what was heard is in.
        self.replacement = Replacement::HandingOver(now + SHORTCUT_HANDOVER);
        self.follow_shortcut(false)
    }

    fn end_now(&mut self) -> Vec<Effect> {
        self.replacement = Replacement::Done;
        let raise_new = std::mem::take(&mut self.raise_after_replacement) || !self.hidden;
        vec![Effect::EndReplaced { raise_new }]
    }

    /// This process stays the window: a raise the user asked for meanwhile comes now.
    fn raise_kept_window(&mut self) -> Vec<Effect> {
        if std::mem::take(&mut self.raise_after_replacement) {
            vec![Effect::Raise]
        } else {
            Vec::new()
        }
    }

    /// Whether the window may come up now. Not while the daemon is replacing it: the user
    /// could open a form or start a request in a process about to end. The raise is kept
    /// for whichever process stays the window (see [`Effect::EndReplaced`]).
    pub fn raise_now(&mut self) -> bool {
        if matches!(
            self.replacement,
            Replacement::Asked | Replacement::Unanswered | Replacement::HandingOver(_)
        ) {
            self.raise_after_replacement = true;
            return false;
        }
        true
    }

    /// The window was closed with no tray to hide in. The process may stay for a secret on
    /// the clipboard: meanwhile it holds no more than a window in the tray, and lets the
    /// shortcut go, since there is nothing to open.
    pub fn close_window(&mut self) -> Vec<Effect> {
        self.hide_to_tray();
        self.closed = true;
        self.follow_shortcut(false)
    }

    /// Whether the window was closed and not shown since.
    #[must_use]
    pub const fn closed(&self) -> bool {
        self.closed
    }

    /// The window came back, out of the tray or after a close; true for the latter. The
    /// keyboard focus follows from the system, and the next event asks for the shortcut.
    pub const fn show_again(&mut self) -> bool {
        self.hidden = false;
        std::mem::replace(&mut self.closed, false)
    }

    /// Whether the window is hidden in the tray.
    #[must_use]
    pub const fn hidden(&self) -> bool {
        self.hidden
    }

    /// The window was minimized or brought back. Minimized, no countdown ticks, as in the
    /// tray: the window's next refresh sets them going again.
    pub const fn set_minimized(&mut self, minimized: bool) {
        self.minimized = minimized;
    }

    /// Whether the window is minimized to the taskbar.
    #[must_use]
    pub const fn minimized(&self) -> bool {
        self.minimized
    }

    /// Locks the vault and every key: the tray's "Lock all". Only what is unlocked. Beside
    /// several vaults, one lock that names none locks every one of them.
    pub fn lock_everything(&mut self) -> Vec<Effect> {
        let mut effects = if self.several_vaults() {
            // Sent beside whatever the shown vault waits for (an unlock dialog, a sync):
            // that action keeps its slot, and the lock still reaches every other vault.
            if self.connection == Connection::Up
                && self.vault_rows().iter().any(|row| row.status.state == VaultState::Unlocked)
            {
                self.hide_all();
                vec![Effect::Run(Job::LockVaults)]
            } else {
                Vec::new()
            }
        } else {
            self.lock()
        };
        if self.keys.iter().any(key_unlocked) {
            effects.extend(self.lock_keys(None));
        }
        effects
    }

    /// The search text changed.
    pub fn set_query(&mut self, query: &str) {
        if self.query != query {
            query.clone_into(&mut self.query);
            self.content_search = None;
            self.refilter();
        }
    }

    /// What the line under the search box offers about notes and text fields.
    fn content_search_view(&self) -> ContentSearchView {
        if let Some(search) = &self.content_search {
            return match search.found {
                Some(_) => ContentSearchView::Hidden,
                None => ContentSearchView::Waiting,
            };
        }
        if self.query.trim().is_empty()
            || self.trash.is_some()
            || self.capable("vault-search") != Some(true)
        {
            ContentSearchView::Hidden
        } else {
            ContentSearchView::Offered
        }
    }

    /// Asks the agent for the items whose notes or text fields hold what is searched for
    /// too. It asks the person as for a secret, so only a press sends it, never typing.
    pub fn search_content(&mut self) -> Vec<Effect> {
        if self.content_search_view() != ContentSearchView::Offered {
            return Vec::new();
        }
        let search = self.query.clone();
        self.content_search = Some(ContentSearch { query: search.clone(), found: None });
        self.vault_notice = None;
        vec![Effect::Run(Job::SearchContent { search })]
    }

    fn content_search_arrived(&mut self, query: &str, outcome: Result<Response, DaemonError>) {
        // Typed on, locked or switched meanwhile: the answer is about nothing shown.
        let Some(search) = self.content_search.as_mut().filter(|search| search.query == query)
        else {
            return;
        };
        match outcome {
            Ok(Response::VaultItems { items }) => {
                search.found = Some(items.into_iter().map(|item| item.id).collect());
                self.refilter();
            }
            other => {
                self.content_search = None;
                let words = match other {
                    Err(error) => words::refusal_words(tr!("search the notes and fields"), &error),
                    Ok(_) => answered_otherwise_words().to_owned(),
                };
                self.vault_notice = Some(Notice::lasting(Tone::Caution, words));
            }
        }
    }

    /// How many items the list is taken from: what "N of M" counts against.
    fn searched_count(&self) -> usize {
        let others = if self.searches_every_vault() {
            self.others.iter().map(|other| other.catalog.len()).sum()
        } else {
            0
        };
        self.catalog.len() + others
    }

    /// Recomputes the visible items and keeps the selection on one of them.
    fn refilter(&mut self) {
        let found = self.content_search.as_ref().and_then(|search| search.found.as_ref());
        self.visible = match found {
            Some(found) => self.catalog.search_with(&self.query, &self.folder, found),
            None => self.catalog.search(&self.query, &self.folder),
        };
        // A search over every item finds those of the other unlocked vaults too. The
        // matches come vault by vault in the order of the file, whichever is shown, so
        // the list keeps its order when a row of another vault shows that vault. A folder
        // or the trash is one vault's: it keeps to it.
        if self.searches_every_vault() {
            let mut found_by_vault: Vec<(&str, Vec<usize>)> = Vec::new();
            let mut offset = self.catalog.len();
            for other in &self.others {
                let found = other.catalog.search(&self.query, &FolderFilter::All);
                found_by_vault
                    .push((&other.name, found.into_iter().map(|index| index + offset).collect()));
                offset += other.catalog.len();
            }
            let own = std::mem::take(&mut self.visible);
            let chosen = self.chosen_vault_name().unwrap_or_default().to_owned();
            found_by_vault.push((&chosen, own));
            let order = |name: &str| {
                self.vault_rows().iter().position(|row| row.name == name).unwrap_or(usize::MAX)
            };
            found_by_vault.sort_by_key(|(name, _)| order(name));
            self.visible = found_by_vault.into_iter().flat_map(|(_, found)| found).collect();
        }
        let still_visible = self
            .selected
            .as_deref()
            .and_then(|id| self.catalog.position_of(id))
            .is_some_and(|index| self.visible.contains(&index));
        if !still_visible {
            let first = self
                .visible
                .first()
                .and_then(|index| self.catalog.get(*index))
                .map(|item| item.id.clone());
            self.select_id(first);
        }
    }

    fn select_id(&mut self, id: Option<String>) {
        if self.selected == id {
            return;
        }
        self.selected = id;
        self.totp_refreshing_since = None;
        self.fields = self.selected_fields().iter().map(|_| FieldState::Idle).collect();
    }

    /// Whether the search looks at every unlocked vault: beside several, with words typed,
    /// all items listed and not the trash.
    fn searches_every_vault(&self) -> bool {
        self.several_vaults()
            && !self.query.trim().is_empty()
            && self.folder == FolderFilter::All
            && self.trash.is_none()
    }

    /// Whether the items listed are marked with their vault: a search that looks at every
    /// vault lists items of several.
    fn marks_vaults(&self) -> bool {
        self.searches_every_vault()
    }

    /// Selects the item at `position` of the visible list. An item of another vault,
    /// found by the search, chooses that vault first, keeping the search.
    pub fn select_visible(&mut self, position: usize) -> Vec<Effect> {
        let Some(&index) = self.visible.get(position) else { return Vec::new() };
        if let Some(item) = self.catalog.get(index) {
            let id = Some(item.id.clone());
            self.select_id(id);
            // The detail of the item takes the panel's place; a panel with a write waiting
            // stays, for its Withdraw.
            self.close_folders();
            self.close_history();
            self.close_merge();
            return Vec::new();
        }
        let Some((vault, id)) = self.other_item_at(index - self.catalog.len()) else {
            return Vec::new();
        };
        if !self.can_switch_vault() {
            self.refuse_switch();
            return Vec::new();
        }
        let effects = self.switch_vault(Some(vault), true);
        self.select_id(Some(id));
        effects
    }

    /// The vault and the id of the item at `index` of the other vaults' items, counted as
    /// [`Self::listed_items`] lists them.
    fn other_item_at(&self, mut index: usize) -> Option<(String, String)> {
        for other in &self.others {
            if let Some(item) = other.catalog.get(index) {
                return Some((other.name.clone(), item.id.clone()));
            }
            index -= other.catalog.len();
        }
        None
    }

    /// Moves the selection `delta` rows up (negative) or down, stopping at the ends.
    pub fn move_selection(&mut self, delta: i32) -> Vec<Effect> {
        let Some(last) = self.visible.len().checked_sub(1) else { return Vec::new() };
        let current = self.selected_position().unwrap_or(0);
        let target = if delta < 0 {
            current.saturating_sub(delta.unsigned_abs() as usize)
        } else {
            current.saturating_add(delta.unsigned_abs() as usize).min(last)
        };
        self.select_visible(target)
    }

    /// Whether another vault may be chosen now: not while a dialog of the chosen one is up
    /// or a write to it waits, whose answer belongs to what is on screen.
    /// Says on the notice line why another vault was not chosen, so the click or key that
    /// asked does not look ignored.
    fn refuse_switch(&mut self) {
        let reason = if self.form_open() || self.key_creator.is_some() {
            tr!("Save or cancel the open form first, then choose another vault.")
        } else if self.connection != Connection::Up {
            return;
        } else {
            tr!("Answer the agent's dialog first, then choose another vault.")
        };
        self.vault_notice = Some(Notice::lasting(Tone::Caution, reason));
    }

    fn can_switch_vault(&self) -> bool {
        self.vault_action.is_none()
            && !self.write_waiting()
            && !self.form_open()
            && self.key_creator.is_none()
            && self.connection == Connection::Up
    }

    /// The unlocked vault a search typed beside a vault that is not unlocked opens: the
    /// first of the file. `None` when the shown vault is unlocked, or none is.
    fn vault_to_search_from(&self) -> Option<String> {
        if !self.several_vaults() || self.unlocked() {
            return None;
        }
        let chosen = self.chosen_vault_name();
        self.vault_rows()
            .iter()
            .find(|row| {
                row.status.state == VaultState::Unlocked && Some(row.name.as_str()) != chosen
            })
            .map(|row| row.name.clone())
    }

    /// Text typed while the shown vault is locked or logged out, beside an unlocked one:
    /// the search starts there with `text`, and finds the items of every unlocked vault.
    /// The locked vault is neither searched nor unlocked.
    pub fn search_elsewhere(&mut self, text: &str) -> Vec<Effect> {
        let Some(vault) = self.vault_to_search_from().filter(|_| self.can_switch_vault()) else {
            return Vec::new();
        };
        let mut effects = self.select_section(Section::Vault);
        effects.extend(self.switch_vault(Some(vault), false));
        self.set_query(text);
        effects
    }

    /// The sidebar's entry at `index`, beside several vaults: shows that vault's items, its
    /// lock screen or its login. Choosing the vault on screen only brings the Vault section
    /// back. Nothing happens while the chosen vault waits for a dialog.
    pub fn choose_vault(&mut self, index: usize) -> Vec<Effect> {
        let Some(name) = self.vault_rows().get(index).map(|row| row.name.clone()) else {
            return Vec::new();
        };
        let mut effects = self.select_section(Section::Vault);
        if self.chosen_vault_name() == Some(name.as_str()) {
            return effects;
        }
        if !self.can_switch_vault() {
            self.refuse_switch();
            return effects;
        }
        effects.extend(self.switch_vault(Some(name), false));
        effects
    }

    /// Shows the vault called `name` in place of the chosen one. Its items come from what
    /// the search already read, else from a read; the chosen one's are kept for the search
    /// while it stays unlocked. `keep_query` keeps the search the user is in, for an item
    /// found in another vault; a choice in the sidebar starts afresh.
    fn switch_vault(&mut self, name: Option<String>, keep_query: bool) -> Vec<Effect> {
        let query = keep_query.then(|| self.query.clone());
        self.leave_trash();
        let leaving = self.chosen_vault_name().map(str::to_owned);
        let left_unlocked = self.unlocked() && self.catalog_generation != 0;
        let left_catalog = std::mem::take(&mut self.catalog);
        self.content_search = None;
        let left_loading = self.items_loading;
        // The vault shown next, if the search read it already.
        let found = name
            .as_deref()
            .and_then(|name| self.others.iter().position(|other| other.name == name))
            .map(|position| self.others.remove(position));
        if let (Some(leaving), true) = (leaving, left_unlocked) {
            // Kept in the order of the file, as the poll lists the others.
            let order = |name: &str| self.vault_rows().iter().position(|row| row.name == name);
            let at = self
                .others
                .iter()
                .position(|other| order(&other.name) > order(&leaving))
                .unwrap_or(self.others.len());
            self.others.insert(
                at,
                OtherVault {
                    name: leaving,
                    catalog: left_catalog,
                    loading: left_loading,
                    stale: self.items_stale,
                    fetched: true,
                },
            );
        }
        self.forget_vault();
        self.forget_chosen_vault_state();
        self.vault_choice = name;
        if let Some(found) = found {
            if found.fetched {
                self.catalog = found.catalog;
                self.catalog_generation = self.catalog_generation.wrapping_add(1).max(1);
                self.items_stale = found.stale;
            }
            // A read on its way now lands in the chosen vault.
            self.items_loading = found.loading;
        }
        if let Some(query) = query {
            self.query = query;
        }
        self.others_generation += 1;
        self.refilter();
        let mut effects = vec![Effect::PollNow];
        effects.extend(self.read_quick_unlock_if_due());
        effects
    }

    /// The position of the selected item in the visible list.
    #[must_use]
    pub fn selected_position(&self) -> Option<usize> {
        let index = self.catalog.position_of(self.selected.as_deref()?)?;
        self.visible.iter().position(|visible| *visible == index)
    }

    /// Logs in. `email` is what the user typed, empty for the configured account.
    pub fn login(&mut self, email: &str) -> Vec<Effect> {
        // A database has no account: nothing to log in to, and no request to be refused.
        if !self.offers().login() {
            return Vec::new();
        }
        let email = Some(email.trim().to_owned()).filter(|email| !email.is_empty());
        // Only the logged out screen has a field for it: a locked or unlocked vault holds an
        // account, which the agent logs in to again.
        if self.ask_email && email.is_none() && self.vault_state() == Some(VaultState::LoggedOut) {
            self.vault_notice =
                Some(Notice::lasting(Tone::Caution, tr!("Type the account's email first.")));
            return Vec::new();
        }
        self.start_vault_action(VaultAction::Login, Job::Login { email })
    }

    /// The user submitted the form that sets up the first vault: see [`vault_setup::plan`].
    pub fn set_up_vault(&mut self, kind: usize, location: &str, extra: &str) -> Vec<Effect> {
        if !self.offers_setup() {
            return Vec::new();
        }
        let home = std::env::home_dir();
        let plan = match vault_setup::plan(SetupKind::at(kind), location, extra, home.as_deref()) {
            Ok(plan) => plan,
            Err(problem) => {
                self.vault_notice = Some(Notice::lasting(Tone::Caution, problem));
                return Vec::new();
            }
        };
        match plan.create {
            Some(database) => self.start_vault_action(
                VaultAction::SetUp(true),
                Job::CreateDatabase { database, then: plan.source },
            ),
            None => self.start_vault_action(
                VaultAction::SetUp(false),
                Job::SetUpVault { source: plan.source, created: false },
            ),
        }
    }

    /// Whether the screen of an agent without a vault has the form to set one up: an agent
    /// older than the request has none.
    fn offers_setup(&self) -> bool {
        self.connection == Connection::Up
            && self.status.is_some()
            && self.vault().is_none()
            && self.capable("vault-setup") == Some(true)
    }

    fn database_created(
        &mut self,
        then: NewVaultSource,
        outcome: Result<Response, DaemonError>,
    ) -> Vec<Effect> {
        match outcome {
            Ok(Response::KeepassCreated(_)) => {
                self.vault_action = Some(VaultAction::SetUp(false));
                return vec![Effect::Run(Job::SetUpVault { source: then, created: true })];
            }
            outcome => self.setup_finished(false, outcome),
        }
        vec![Effect::PollNow]
    }

    /// The end of a setup: the next status shows the new vault, and its login or unlock.
    fn setup_finished(&mut self, created: bool, outcome: Result<Response, DaemonError>) {
        self.vault_action = None;
        self.vault_notice = match outcome {
            Ok(Response::VaultSetUp { .. }) => None,
            Ok(_) => Some(answered_otherwise_notice()),
            Err(error) => {
                let tone = match &error {
                    DaemonError::Refused(refusal) if refusal.code == ErrorCode::NotApproved => {
                        Tone::Neutral
                    }
                    _ => Tone::Danger,
                };
                let mut words = words::refusal_words(tr!("set up the vault"), &error);
                if created {
                    words.push(' ');
                    words.push_str(tr!(
                        "The new database was made: add it as an existing KeePass file."
                    ));
                }
                Some(Notice::lasting(tone, words))
            }
        };
    }

    /// Unlocks the vault.
    pub fn unlock(&mut self) -> Vec<Effect> {
        if self.vault_state() != Some(VaultState::Locked) {
            return Vec::new();
        }
        self.start_vault_action(VaultAction::Unlock, Job::Unlock)
    }

    /// Locks the vault.
    pub fn lock(&mut self) -> Vec<Effect> {
        if self.vault_state() != Some(VaultState::Unlocked) {
            return Vec::new();
        }
        // Nothing of the vault stays on screen while the lock is on its way.
        self.hide_all();
        self.start_vault_action(VaultAction::Lock, Job::Lock)
    }

    /// Brings the vault from the server.
    pub fn sync(&mut self) -> Vec<Effect> {
        if !self.unlocked() || !self.offers().sync() {
            return Vec::new();
        }
        self.start_vault_action(VaultAction::Sync, Job::Sync)
    }

    fn start_vault_action(&mut self, action: VaultAction, job: Job) -> Vec<Effect> {
        if self.vault_action.is_some() || self.connection != Connection::Up {
            return Vec::new();
        }
        self.vault_action = Some(action);
        self.vault_notice = None;
        vec![Effect::Run(job)]
    }

    /// Copies or reveals the field at `index` of the selected item. Revealing a shown
    /// field hides it instead.
    pub fn field_action(
        &mut self,
        index: usize,
        purpose: FieldPurpose,
        now: Instant,
    ) -> Vec<Effect> {
        self.request_field(index, purpose, true, now)
    }

    /// As [`Self::field_action`]; `prompt` false for a fetch the user did not ask for,
    /// which the daemon refuses rather than open its dialog for.
    fn request_field(
        &mut self,
        index: usize,
        purpose: FieldPurpose,
        prompt: bool,
        now: Instant,
    ) -> Vec<Effect> {
        let Some(spec) = self.selected_fields().get(index).copied() else { return Vec::new() };
        let Some(item) = self.selected_item().cloned() else { return Vec::new() };
        if hidden_by_organization(&item, &spec) {
            // As below: only a shortcut gets here.
            if purpose == FieldPurpose::Copy {
                let text = tr!("The organization hides this password");
                self.toast = Some(Notice::passing(Tone::Neutral, text, now));
            }
            return Vec::new();
        }
        if known_empty(&item, &spec) {
            // Only a shortcut gets here: the row has no buttons.
            if purpose == FieldPurpose::Copy {
                let text = tr!("No {label} on this item", label = spec.label().to_lowercase());
                self.toast = Some(Notice::passing(Tone::Neutral, text, now));
            }
            return Vec::new();
        }
        match (purpose, self.fields.get(index)) {
            (FieldPurpose::Reveal, Some(FieldState::Shown { .. })) => {
                if let Some(state) = self.fields.get_mut(index) {
                    *state = FieldState::Idle;
                }
                return Vec::new();
            }
            (FieldPurpose::Copy, Some(FieldState::Shown { value, expires_at, .. }))
                if expires_at.is_none_or(|expires| now < expires) =>
            {
                // On screen already: no second request and no second dialog.
                let text = value.clone();
                self.copy_text(text.expose(), &spec.label().to_lowercase(), spec.secret, now);
                return Vec::new();
            }
            _ => {}
        }
        match spec.source {
            FieldSource::Subtitle | FieldSource::Uris => {
                let text = match spec.source {
                    FieldSource::Subtitle => item.subtitle.unwrap_or_default(),
                    _ => item.uris.join("\n"),
                };
                if purpose == FieldPurpose::Copy {
                    self.copy_text(&text, &spec.label().to_lowercase(), false, now);
                }
                Vec::new()
            }
            FieldSource::Daemon => {
                if self.field_request.is_some() {
                    return Vec::new();
                }
                if let Some(state) = self.fields.get_mut(index) {
                    *state = FieldState::Waiting { purpose, since: now };
                }
                if purpose == FieldPurpose::Reveal && spec.look == FieldLook::Totp {
                    self.totp_refreshing_since = None;
                }
                self.field_request =
                    Some(FieldRequest { item_id: item.id.clone(), field: spec.name, purpose });
                vec![Effect::Run(Job::GetField {
                    item_id: item.id,
                    field: spec.name.to_owned(),
                    purpose,
                    prompt,
                })]
            }
        }
    }

    /// Copies the field named `name` of the selected item, if it has one: the keyboard
    /// shortcuts for user name, password and code.
    pub fn copy_field_named(&mut self, name: &str, now: Instant) -> Vec<Effect> {
        match self.selected_fields().iter().position(|spec| spec.name == name) {
            Some(index) => self.field_action(index, FieldPurpose::Copy, now),
            None => Vec::new(),
        }
    }

    /// The offer to type the selected login into the program that was in front at the
    /// shortcut: with auto-type on, on a system that types, while the offer lasts.
    fn type_offer(&self, now: Instant) -> Option<TypeOffer> {
        let on = self.status.as_deref().is_some_and(|status| status.window_auto_type);
        let ready = on
            && self.auto_type.unavailable.is_none()
            && self.connection == Connection::Up
            && self.section == Section::Vault
            && self.unlocked()
            && self.trash.is_none()
            && !self.form_open();
        let window = self.auto_type.offered(now).filter(|_| ready)?;
        let item = self.selected_item().filter(|item| item.item_type == VaultItemType::Login)?;
        let has = |name: &str| {
            fields_of(item.item_type).iter().any(|spec| {
                spec.name == name && !known_empty(item, spec) && !hidden_by_organization(item, spec)
            })
        };
        has("password")
            .then(|| TypeOffer { title: auto_type::shown_title(window), login: has("username") })
    }

    /// Types the selected login into the program that was in front at the shortcut: the
    /// user name, Tab and the password, or the password alone. The password is asked of
    /// the daemon as for a copy, unless it is on screen already.
    pub fn type_into(&mut self, password_only: bool, now: Instant) -> Vec<Effect> {
        let Some(offer) = self.type_offer(now) else { return Vec::new() };
        if self.field_request.is_some() {
            return Vec::new();
        }
        let Some(item) = self.selected_item().cloned() else { return Vec::new() };
        let password = self.selected_fields().iter().position(|spec| spec.name == "password");
        let Some(index) = password else { return Vec::new() };
        // Offered once, whatever comes of it.
        let Some(window) = self.auto_type.take() else { return Vec::new() };
        // Said before the daemon is asked for a secret that could not be typed.
        if window.elevated {
            return self.not_typed(auto_type::failure_words(&TypingError::Elevated));
        }
        let username = (offer.login && !password_only)
            .then(|| Zeroizing::new(item.subtitle.unwrap_or_default()));
        if let Some(username) = &username
            && chaveiro_autotype::refuse_control_characters(username).is_err()
        {
            return self.not_typed(
                tr!("Nothing was typed: the user name holds a control character, such as a \
                     newline or a tab, which would act as a key.")
                .to_owned(),
            );
        }
        let item_id = item.id;
        self.auto_type.pending = Some(PendingTyping { item_id: item_id.clone(), window, username });
        if let Some(FieldState::Shown { value, expires_at, .. }) = self.fields.get(index)
            && expires_at.is_none_or(|expires| now < expires)
        {
            let value = value.clone();
            return self.typing_released(&item_id, value.expose());
        }
        self.request_field(index, FieldPurpose::Type, true, now)
    }

    /// The password of the item `item_id` is at hand: it is typed with what waited for it.
    fn typing_released(&mut self, item_id: &str, password: &str) -> Vec<Effect> {
        let pending = self.auto_type.pending.take().filter(|pending| pending.item_id == item_id);
        // Put away meanwhile: the person is doing something else.
        let Some(pending) = pending.filter(|_| !self.hidden && !self.minimized) else {
            return Vec::new();
        };
        let text = match &pending.username {
            Some(username) => TypedText::login(username, password),
            None => TypedText::password(password),
        };
        let Ok(text) = text else {
            return self.not_typed(
                tr!("Nothing was typed: the password holds a control character, such as a \
                     newline or a tab, which would act as a key.")
                .to_owned(),
            );
        };
        self.held_secret = true;
        self.hide_all();
        vec![Effect::Type { window: pending.window, text }]
    }

    /// Says why a typing did not happen.
    fn not_typed(&mut self, why: String) -> Vec<Effect> {
        self.toast = Some(Notice::lasting(Tone::Danger, why));
        Vec::new()
    }

    /// Typing ended. When not all was typed, the window comes back to say so.
    fn typing_finished(&mut self, outcome: Result<(), TypingError>) -> Vec<Effect> {
        match outcome {
            Ok(()) => Vec::new(),
            Err(error) => {
                let mut effects = self.not_typed(auto_type::failure_words(&error));
                effects.push(Effect::Raise);
                effects
            }
        }
    }

    /// What this system says of typing into other programs, read once as the window
    /// starts.
    pub fn set_auto_type_unavailable(&mut self, reason: Option<Unavailable>) {
        self.auto_type.unavailable = reason;
        self.settings.set_auto_type_problem(reason.map(auto_type::unavailable_words));
    }

    /// Opens `address` in the browser, if it is still one of the selected item's and one
    /// that may be opened.
    pub fn open_address(&mut self, address: &str) -> Vec<Effect> {
        let listed = self.selected_fields().iter().any(|spec| spec.source == FieldSource::Uris)
            && self.selected_item().is_some_and(|item| item.uris.iter().any(|uri| uri == address));
        listed
            .then(|| WebAddress::parse(address))
            .flatten()
            .map(|address| vec![Effect::OpenAddress(address)])
            .unwrap_or_default()
    }

    /// Locks the key at `index` of the key list, or every key.
    pub fn lock_keys(&mut self, index: Option<usize>) -> Vec<Effect> {
        let key = match index {
            Some(index) => match self.keys.get(index) {
                Some(key) => Some(key.name.clone()),
                None => return Vec::new(),
            },
            None => None,
        };
        self.keys_notice = None;
        vec![Effect::Run(Job::LockKeys { key })]
    }

    /// Copies the public key (`fingerprint` false) or the fingerprint of the key at `index`.
    pub fn copy_key(&mut self, index: usize, fingerprint: bool, now: Instant) {
        let Some(key) = self.keys.get(index) else { return };
        let (text, label) = if fingerprint {
            (key.fingerprint.clone(), tr!("fingerprint"))
        } else {
            (key.public_key.clone(), tr!("public key"))
        };
        self.copy_text(&text, label, false, now);
    }

    /// Copies the `authorized_keys` line of the key just made.
    pub fn copy_created_key(&mut self, now: Instant) {
        let Some(line) = self.key_creator.as_ref().and_then(KeyCreator::created_line) else {
            return;
        };
        let line = line.to_owned();
        self.copy_text(&line, tr!("authorized_keys line"), false, now);
    }

    // Time.

    /// Does what is due at `now`: hides values whose time is up, refreshes a code that
    /// expired, takes a secret off the clipboard.
    pub fn tick(&mut self, now: Instant) -> Vec<Effect> {
        let mut effects = Vec::new();
        if matches!(self.replacement, Replacement::HandingOver(ends) if ends <= now) {
            effects.extend(self.end_now());
        }
        if self.shortcut_retry_at.is_some_and(|at| at <= now) {
            self.shortcut_retry_at = None;
            effects.extend(self.follow_shortcut(true));
        }
        self.auto_type.expire(now);
        let mut expired_code = None;
        for (index, state) in self.fields.iter_mut().enumerate() {
            if let FieldState::Shown { hide_at, expires_at, .. } = state {
                if expires_at.is_some_and(|at| at <= now) {
                    expired_code = Some(index);
                    *state = FieldState::Idle;
                } else if hide_at.is_some_and(|at| at <= now) {
                    *state = FieldState::Idle;
                }
            }
        }
        if let (Some(index), Some(since)) = (expired_code, self.totp_refreshing_since) {
            if self.focused && now.duration_since(since) < TOTP_REFRESH_FOR {
                let keep_since = since;
                effects.extend(self.request_field(index, FieldPurpose::Reveal, false, now));
                self.totp_refreshing_since = Some(keep_since);
            } else {
                self.totp_refreshing_since = None;
            }
        }
        match self.clipboard_watch.tick(self.clipboard.as_mut(), now) {
            ClearOutcome::Cleared => {
                self.toast = Some(Notice::passing(Tone::Neutral, tr!("Clipboard cleared"), now))
            }
            ClearOutcome::Failed(message) => {
                self.toast = Some(Notice::passing(
                    Tone::Danger,
                    tr!("Could not clear the clipboard: {message}", message = message),
                    now,
                ));
            }
            ClearOutcome::Unconfirmed(message) => {
                self.toast = Some(Notice::passing(
                    Tone::Danger,
                    tr!(
                        "Cleared the clipboard but could not confirm it: {message}",
                        message = message
                    ),
                    now,
                ));
            }
            ClearOutcome::NotYet | ClearOutcome::Replaced => {}
        }
        for notice in [&mut self.toast, &mut self.vault_notice, &mut self.keys_notice] {
            if notice.as_ref().is_some_and(|notice| !notice.live(now)) {
                *notice = None;
            }
        }
        effects
    }

    /// When [`Self::tick`] has something to do next; `None` when nothing waits, so the
    /// window runs no timer at all. A countdown on screen ticks every second, and only while
    /// the window can be seen: minimized, it wakes for the moments that matter (a value to
    /// hide, the clipboard to clear) and for nothing a reader would have to see.
    #[must_use]
    pub fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let handover = match self.replacement {
            Replacement::HandingOver(ends) => Some(ends),
            _ => None,
        };
        let mut deadlines: Vec<Instant> =
            self.shortcut_retry_at.into_iter().chain(handover).collect();
        // Hidden in the tray, only the clipboard and the shortcut have a time to keep;
        // nothing on screen counts down, and notices that ran out meanwhile go at the
        // first tick after the window shows again.
        if self.hidden {
            return deadlines.into_iter().chain(self.clipboard_watch.deadline()).min();
        }
        let mut counting = false;
        for state in &self.fields {
            match state {
                FieldState::Shown { hide_at, expires_at, .. } => {
                    deadlines.extend(*hide_at);
                    deadlines.extend(*expires_at);
                    counting |= expires_at.is_some();
                }
                FieldState::Waiting { since, .. } if now < *since + WAITING_NOTE_AFTER => {
                    deadlines.push(*since + WAITING_NOTE_AFTER);
                }
                _ => {}
            }
        }
        deadlines.extend(self.auto_type.deadline());
        if let Some(deadline) = self.clipboard_watch.deadline() {
            deadlines.push(deadline);
            counting = true;
        }
        for notice in [&self.toast, &self.vault_notice, &self.keys_notice].into_iter().flatten() {
            deadlines.extend(notice.until);
        }
        // The seconds of a countdown and the ages in the Activity list are for the eye. A
        // minimized window shows neither; the refresh that follows its restoring writes them.
        if !self.minimized {
            if counting {
                deadlines.push(now + Duration::from_secs(1));
            }
            // The ages in the Activity list move on by the minute.
            if self.section == Section::Activity && !self.activity.is_empty() {
                deadlines.push(now + ACTIVITY_AGES_EVERY);
            }
        }
        deadlines.into_iter().min()
    }

    /// Takes a secret this window copied off the clipboard, whatever its time: the
    /// window is closing. True when there was one and it is gone.
    pub fn clear_clipboard_now(&mut self) -> bool {
        self.clipboard_watch.clear_now(self.clipboard.as_mut()) == ClearOutcome::Cleared
    }

    /// Whether a copied secret still waits to be taken off the clipboard.
    #[must_use]
    pub fn clipboard_pending(&self) -> bool {
        self.clipboard_watch.deadline().is_some()
    }

    // The view.

    /// What the window shows at `now`, with the records' ages read against the system
    /// clock.
    #[must_use]
    pub fn view(&self, now: Instant) -> View {
        self.view_at(now, SystemTime::now())
    }

    /// What the window shows at `now`, with the records' ages read against `wall`.
    #[must_use]
    pub fn view_at(&self, now: Instant, wall: SystemTime) -> View {
        View {
            section: self.section,
            connection: self.connection_view(),
            footer: self.footer_view(),
            vault: self.vault_view(now),
            keys: self.keys_view(now, unix_seconds(wall)),
            activity: self.activity.view(unix_seconds(wall)),
            settings: self.settings.view(self.status.as_deref()),
            toast: self.toast_view(now),
        }
    }

    fn connection_view(&self) -> ConnectionView {
        match &self.connection {
            Connection::Connecting => ConnectionView::Connecting,
            Connection::Up => ConnectionView::Up,
            Connection::Down(DaemonError::NotRunning { endpoint }) => ConnectionView::Down {
                title: tr!("The agent is not running").to_owned(),
                detail: tr!(
                    "Start chaveiro-agent, or run “chaveiro autostart enable” to start it at every login. This window finds it by itself.\nLooked for it at {endpoint}.",
                    endpoint = endpoint
                ),
                note: checking_again_words().to_owned(),
            },
            // The poll keeps waiting on its connection: asking again would take another.
            // The error's own text is for a terminal; a person reading the window gets
            // what to do.
            Connection::Down(DaemonError::NoAnswer(_)) => ConnectionView::Down {
                title: tr!("The agent does not answer").to_owned(),
                detail: tr!("It is running, and has been silent for a while. If it stays that way, end it from a terminal and start it again:\nchaveiro stop --force")
                    .to_owned(),
                note: tr!("Waiting for its answer").to_owned(),
            },
            Connection::Down(error) => ConnectionView::Down {
                title: tr!("The agent does not answer").to_owned(),
                detail: tr!("{error}\nThis window keeps trying.", error = error),
                note: checking_again_words().to_owned(),
            },
        }
    }

    /// The agent in a few words, for the footer and the tray, when it is out of reach.
    fn agent_down_words(&self) -> &'static str {
        match &self.connection {
            Connection::Down(DaemonError::NoAnswer(_)) => tr!("Agent not answering"),
            _ => tr!("Agent not running"),
        }
    }

    fn footer_view(&self) -> FooterView {
        let agent = match (&self.connection, &self.status) {
            // An update replaced the agent's program while it ran: it is not broken, and the
            // line says what to do about the old version that still runs.
            (Connection::Up, Some(status)) if status.update_installed => FooterLine {
                tone: Tone::Caution,
                text: tr!("Agent {version} running", version = status.version),
                detail: tr!("Update installed, restart needed").to_owned(),
            },
            // A newer release waits to be fetched: not a problem, so the tone stays good, and
            // the window installs nothing; the Settings page names the commands.
            (Connection::Up, Some(status)) if status.update_available.is_some() => FooterLine {
                tone: Tone::Good,
                text: tr!("Agent {version} running", version = status.version),
                detail: tr!(
                    "Update {version} available",
                    version = status.update_available.as_deref().unwrap_or_default()
                ),
            },
            (Connection::Up, Some(status)) => FooterLine::of(
                Tone::Good,
                &tr!("Agent {version} running", version = status.version),
            ),
            (Connection::Down(_), _) => FooterLine::of(Tone::Caution, self.agent_down_words()),
            _ => FooterLine::of(Tone::Neutral, tr!("Looking for the agent")),
        };
        let vault = match (&self.connection, self.vault()) {
            (Connection::Up, Some(vault)) => vault_footer(vault),
            (Connection::Up, None) => FooterLine::of(Tone::Neutral, tr!("No vault configured")),
            _ => FooterLine::default(),
        };
        let mut problems: Vec<(String, String)> = Vec::new();
        let mut relogin = None;
        if let (Connection::Up, Some(status)) = (&self.connection, &self.status) {
            if !status.prompter_available {
                problems.push((
                    "dialog".to_owned(),
                    tr!("The agent cannot show its dialog, so requests that need an approval are refused.").to_owned(),
                ));
            }
            if let Some(vault) = self.vault() {
                // A source with no server has no login to renew and no sync to fail.
                let syncs = VaultOffers::of(Some(vault)).sync();
                if syncs && vault.login_required {
                    // The server asked for nothing when the agent could not read its tokens
                    // from the keyring: the words must not blame it.
                    let words = if vault.keyring_problem.is_some() {
                        tr!("The keyring was not in use when the agent started, so its stored \
                             login was not read. Unlock the keyring and restart the agent, or \
                             log in again.")
                    } else {
                        tr!("The server wants a new login before it syncs again.")
                    };
                    problems.push(("vault".to_owned(), words.to_owned()));
                    // A logged out vault has its own screen with a login form.
                    if vault.state != VaultState::LoggedOut && self.offers().login() {
                        relogin = Some(words.to_owned());
                    }
                } else if let Some(problem) = &vault.sync_problem {
                    // For a file: why its latest change was not read.
                    problems.push(("sync".to_owned(), problem.clone()));
                }
                problems.extend(
                    vault.warnings.iter().map(|warning| ("kdf".to_owned(), sentence(warning))),
                );
            }
            problems.extend(status.problems.iter().map(|problem| {
                let message = worded(problem.explanation.as_ref(), &problem.message);
                (problem.subject.clone(), message)
            }));
        }
        FooterView { agent, vault, problems, relogin }
    }

    fn vault_view(&self, now: Instant) -> VaultView {
        let vault = self.vault();
        let offers = self.offers();
        let screen = match (&self.connection, vault) {
            (Connection::Connecting, _) => VaultScreen::Connecting,
            (Connection::Down(_), _) => VaultScreen::AgentDown,
            (Connection::Up, None) => VaultScreen::NoVault,
            (Connection::Up, Some(vault)) => match vault.state {
                // Nobody can log in to a file that is missing: the screen says why, and
                // has no form.
                VaultState::LoggedOut if offers.unavailable() => VaultScreen::Unavailable,
                VaultState::LoggedOut => VaultScreen::LoggedOut,
                VaultState::Locked => VaultScreen::Locked,
                VaultState::Unlocked
                    if self.catalog_generation == 0 && self.items_problem.is_none() =>
                {
                    VaultScreen::Loading
                }
                VaultState::Unlocked => VaultScreen::Unlocked,
            },
        };
        let config_file =
            self.status.as_ref().map(|status| status.config_file.clone()).unwrap_or_default();
        let setup_offered = screen == VaultScreen::NoVault && self.offers_setup();
        let (heading, explanation) = match screen {
            VaultScreen::NoVault if setup_offered => (
                tr!("Set up your vault").to_owned(),
                tr!(
                    "The agent adds it to {config_file} after you approve it in its dialog. It takes master passwords there too; this window never sees them.",
                    config_file = config_file
                ),
            ),
            VaultScreen::NoVault => (
                tr!("No vault configured").to_owned(),
                tr!(
                    "Add a [vault] section with the server's address to {config_file}, then restart the agent.",
                    config_file = config_file
                ),
            ),
            VaultScreen::LoggedOut => (
                tr!("Log in to your vault").to_owned(),
                vault.and_then(|vault| vault.reason.clone()).map_or_else(
                    || tr!("The agent asks for the master password in its own dialog; this window never sees it.").to_owned(),
                    |reason| tr!("{reason}. The agent asks for the master password in its own dialog.", reason = reason),
                ),
            ),
            VaultScreen::Unavailable => (
                offers.unavailable_heading(),
                // The reason is the daemon's, such as "the file does not exist".
                match vault.and_then(|vault| vault.reason.as_deref()) {
                    Some(reason) => capitalized(&tr!(
                        "{reason}. The agent reads the file again when it changes.",
                        reason = reason.trim_end_matches('.')
                    ))
                    .unwrap_or_default(),
                    None => tr!("The agent cannot read the file.").to_owned(),
                },
            ),
            VaultScreen::Locked if self.unlocks_with_windows_hello() => (
                tr!("The vault is locked").to_owned(),
                if cfg!(target_os = "macos") {
                    tr!("The agent asks for Touch ID, or for the master password in its own dialog; this window never sees it.").to_owned()
                } else {
                    tr!("The agent asks for Windows Hello in its own dialog, or for the master password; this window never sees it.").to_owned()
                },
            ),
            VaultScreen::Locked => (
                tr!("The vault is locked").to_owned(),
                tr!("The agent asks for the master password in its own dialog; this window never sees it.").to_owned(),
            ),
            _ => (String::new(), String::new()),
        };
        let busy_text = match self.vault_action {
            // Touch ID asks in the system's own sheet, not in a chaveiro dialog.
            Some(VaultAction::Unlock)
                if self.unlocks_with_windows_hello() && cfg!(target_os = "macos") =>
            {
                tr!("Touch the Touch ID sensor when the system asks.").to_owned()
            }
            Some(VaultAction::Unlock) if self.unlocks_with_windows_hello() => {
                tr!("Confirm with Windows Hello in the chaveiro dialog.").to_owned()
            }
            Some(VaultAction::Login | VaultAction::Unlock) => {
                tr!("Type the master password in the chaveiro dialog.").to_owned()
            }
            Some(VaultAction::SetUp(true)) => {
                tr!("Type the new database's master password in the chaveiro dialog.").to_owned()
            }
            Some(VaultAction::SetUp(false)) => {
                tr!("Approve the new vault in the chaveiro dialog.").to_owned()
            }
            Some(VaultAction::Sync) => tr!("Syncing with the server…").to_owned(),
            Some(VaultAction::Lock) => tr!("Locking…").to_owned(),
            Some(VaultAction::QuickUnlock(true)) if cfg!(target_os = "macos") => tr!(
                "Type the master password in the chaveiro dialog, then touch the Touch ID sensor."
            )
            .to_owned(),
            Some(VaultAction::QuickUnlock(true)) => tr!(
                "Type the master password in the chaveiro dialog, then confirm with Windows Hello."
            )
            .to_owned(),
            Some(VaultAction::QuickUnlock(false)) => tr!("Turning quick unlock off…").to_owned(),
            None => String::new(),
        };
        let empty_text = if let Some(trash) = &self.trash {
            match (&trash.problem, trash.loading) {
                (Some(problem), _) => problem.clone(),
                (None, true) => tr!("Reading the trash…").to_owned(),
                (None, false) if self.catalog.is_empty() => tr!("The trash is empty.").to_owned(),
                (None, false) if self.visible.is_empty() => {
                    tr!("Nothing in the trash matches “{query}”.", query = self.query.trim())
                }
                (None, false) => String::new(),
            }
        } else if self.items_problem.is_some() {
            self.items_problem.clone().unwrap_or_default()
        } else if self.visible.iter().any(|index| *index >= self.catalog.len()) {
            // The search found items in another vault: the list is not empty.
            String::new()
        } else if self.catalog.is_empty() && self.write_block(None, false).is_none() {
            tr!("The vault has no items. New login (Ctrl+N) adds one.").to_owned()
        } else if self.catalog.is_empty() && !offers.write() {
            offers.read_only_empty_words()
        } else if self.catalog.is_empty() {
            tr!("The vault has no items. Add some in the web vault; they show up after the next sync.")
                .to_owned()
        } else if self.visible.is_empty() {
            // One whole sentence for each place, so no language glues "in {name}" onto it.
            let query = self.query.trim();
            match &self.folder {
                FolderFilter::All => tr!(
                    "No item matches “{query}”. Search looks at names, user names and websites.",
                    query = query
                ),
                FolderFilter::Named(name) => tr!(
                    "No item in {folder} matches “{query}”. Search looks at names, user names and websites.",
                    folder = name,
                    query = query
                ),
                FolderFilter::Unfiled => tr!(
                    "No item outside the folders matches “{query}”. Search looks at names, user names and websites.",
                    query = query
                ),
            }
        } else {
            String::new()
        };
        let choices = self.listed_folder_choices();
        // The trash comes after the folders.
        let folder_choice = if self.trash.is_some() {
            choices.len()
        } else {
            choices.iter().position(|choice| *choice == self.folder).unwrap_or_default()
        };
        let mut folder_choices: Vec<String> = choices
            .into_iter()
            .map(|choice| match choice {
                FolderFilter::All => tr!("All items").to_owned(),
                FolderFilter::Named(name) => name,
                FolderFilter::Unfiled => tr!("No folder").to_owned(),
            })
            .collect();
        if self.restores() {
            folder_choices.push(tr!("Trash").to_owned());
        }
        let writes = self.writes_view();
        let merge = self.merge_view(&writes);
        // Beside the rows of an older list; an empty list says it in their place.
        let stale_list_problem = self.items_problem.as_ref().filter(|_| !self.visible.is_empty());
        VaultView {
            setup_offered,
            screen,
            heading,
            explanation,
            // Logged out, the account a login will use.
            account: vault
                .and_then(|vault| vault.account.clone().or_else(|| vault.configured_email.clone()))
                .unwrap_or_default(),
            server: vault.map(|vault| vault.server.clone()).unwrap_or_default(),
            source: vault.map(source_line).unwrap_or_default(),
            sync_offered: offers.sync(),
            ask_email: self.ask_email,
            busy: self.vault_action,
            busy_text,
            notice: self
                .vault_notice
                .as_ref()
                .filter(|notice| notice.live(now))
                .map(|notice| (notice.tone, notice.text.clone()))
                .or_else(|| stale_list_problem.map(|problem| (Tone::Danger, problem.clone()))),
            // Beside the Sync button, which a source that reads a file does not have.
            sync_words: vault
                .filter(|_| self.offers().sync())
                .and_then(|vault| vault.synced_seconds_ago)
                .map(words::synced_words)
                .unwrap_or_default(),
            item_count: self.searched_count(),
            // While the trash is shown, the vault's items wait in it.
            vault_item_count: self
                .trash
                .as_ref()
                .map_or(self.catalog.len(), |trash| trash.vault.len()),
            visible_count: self.visible.len(),
            search: self.query.clone(),
            selected_position: self.selected_position(),
            empty_text,
            folder_choices,
            folder_choice,
            trash_shown: self.trash.is_some(),
            trash_offered: self.restores(),
            detail: self.detail_view(now),
            writes,
            editor: match &self.form {
                Some(OpenForm::Login(editor)) => Some(editor.view()),
                _ => None,
            },
            item_editor: match &self.form {
                Some(OpenForm::Item(editor)) => Some(editor.view()),
                _ => None,
            },
            quick_unlock: self.quick_unlock_view(),
            vaults: self.vault_entries(),
            marks_vaults: self.marks_vaults(),
            search_elsewhere: self.vault_to_search_from().is_some(),
            content_search: self.content_search_view(),
            folders: self.folder_panel.view(&self.folder_gates()),
            history: self.history_panel.view(self.history_gates()),
            merge,
        }
    }

    /// What the merge panel shows. "Into an item…" is offered where "Move to" is, for an
    /// item that merges, when the agent compares items.
    fn merge_view(&self, writes: &WritesView) -> MergeView {
        let gates = MergeGates {
            offered: !writes.move_targets.is_empty() && self.merge_selectable(),
            free: self.merge_free(),
            reading_target: self.merge_panel.target_vault().is_some_and(|to| {
                !self.others.iter().any(|other| other.name == to && other.fetched)
            }),
        };
        self.merge_panel.view(&self.merge_candidates(), gates)
    }

    /// The sidebar's entries, one per vault, beside several; none with one.
    fn vault_entries(&self) -> Vec<VaultEntryView> {
        if !self.several_vaults() || self.connection != Connection::Up {
            return Vec::new();
        }
        let chosen = self.chosen_vault_name();
        self.vault_rows()
            .iter()
            .map(|row| {
                let is_chosen = chosen == Some(row.name.as_str());
                let unavailable = VaultOffers::of(Some(&row.status)).unavailable();
                // The count of the vault on screen leaves out the trash while it is listed.
                let count = if is_chosen {
                    (self.catalog_generation != 0).then(|| {
                        self.trash.as_ref().map_or(self.catalog.len(), |trash| trash.vault.len())
                    })
                } else {
                    self.others
                        .iter()
                        .find(|other| other.name == row.name && other.fetched)
                        .map(|other| other.catalog.len())
                };
                let state = match row.status.state {
                    VaultState::Unlocked => {
                        count.map(|count| count.to_string()).unwrap_or_default()
                    }
                    VaultState::Locked => tr!("vault" => "Locked").to_owned(),
                    VaultState::LoggedOut if unavailable => {
                        tr!("vault" => "Unavailable").to_owned()
                    }
                    VaultState::LoggedOut => tr!("vault" => "Logged out").to_owned(),
                };
                VaultEntryView {
                    name: row.name.clone(),
                    state,
                    unlocked: row.status.state == VaultState::Unlocked,
                    chosen: is_chosen,
                }
            })
            .collect()
    }

    /// What a secret field waits for, in words, as the gate the daemon reports decides it
    /// for this window. A daemon that reports no gate is taken to ask for a click.
    fn secret_wait_words(&self) -> &'static str {
        let gate = self.vault().and_then(|vault| vault.cli_gate.as_deref());
        let window = self.watch == (Watch::Open { window: true });
        match (gate, window) {
            (Some("none"), _) | (Some("confirm"), true) => tr!("Loading…"),
            (Some("master"), _) => tr!("Type the master password in the chaveiro dialog…"),
            _ => tr!("Waiting for approval in the chaveiro dialog…"),
        }
    }

    fn detail_view(&self, now: Instant) -> Option<DetailView> {
        let item = self.selected_item()?;
        let secret_wait = self.secret_wait_words();
        let fields = fields_of(item.item_type)
            .iter()
            .zip(&self.fields)
            .map(|(spec, state)| field_view(spec, state, item, secret_wait, now))
            .collect();
        Some(DetailView {
            id: item.id.clone(),
            name: display_name(item),
            kind: item.item_type,
            kind_words: if item.reprompt {
                tr!("{kind}, asks for the master password", kind = item_type_words(item.item_type))
            } else {
                item_type_words(item.item_type).to_owned()
            },
            subtitle: item.subtitle.clone().unwrap_or_default(),
            fields,
            addresses: openable_addresses(item),
            type_offer: self.type_offer(now),
            attachments: attachment_lines(&item.attachments),
        })
    }

    fn keys_view(&self, now: Instant, unix_now: u64) -> KeysView {
        KeysView {
            rows: self
                .keys
                .iter()
                .map(|key| {
                    let (certificate, certificate_tone) =
                        words::certificate_words(key, unix_now).unwrap_or_default();
                    KeyView {
                        certificate,
                        certificate_tone,
                        name: key.name.clone(),
                        origin: words::key_origin_words(key),
                        fingerprint: key.fingerprint.clone(),
                        unlocked: matches!(key.state, SshKeyState::Unlocked { .. }),
                        unlocking: self.key_unlocking.as_deref() == Some(key.name.as_str()),
                        can_unlock: can_unlock(key),
                        state: words::key_state_words(key),
                        policy: words::policy_words(
                            key,
                            self.status.as_ref().map_or(&[], |status| &status.sign_sessions),
                        ),
                        origins: words::origins_words(key),
                        // An agent older than policy editing says nothing of it.
                        editable: key.policy_edit.is_some(),
                        edit_blocked: key
                            .policy_edit
                            .as_ref()
                            .and_then(|edit| edit.blocked.clone())
                            .unwrap_or_default(),
                    }
                })
                .collect(),
            editor: self.policy_editor.as_ref().and_then(|editor| {
                let index = self.keys.iter().position(|key| key.name == editor.key())?;
                Some((index, editor.view()))
            }),
            creator: self.key_creator.as_ref().map(|creator| {
                let mut view = creator.view();
                // Beside several vaults, the form says which one the key goes to.
                if let Some(vault) = self.chosen_vault_name() {
                    view.summary = tr!(
                        "{summary} It goes to the vault {vault}.",
                        summary = view.summary,
                        vault = vault
                    );
                }
                view
            }),
            create_offered: self.offers().write(),
            can_create: self.key_creator.is_none()
                && !self.policy_saving()
                && self.key_creation_block().is_none(),
            create_blocked: self.key_creation_block().unwrap_or_default(),
            // While a dialog is up, the line says where the user is expected.
            notice: match (&self.key_unlocking, &self.policy_editor) {
                (Some(name), _) => Some((
                    Tone::Neutral,
                    tr!("Answer the chaveiro dialog to unlock {name}.", name = name),
                )),
                (None, _) if self.key_creator_waiting() => Some((
                    Tone::Neutral,
                    tr!("Answer the chaveiro dialog to create the key.").to_owned(),
                )),
                (None, Some(editor)) if editor.phase() == &EditorPhase::Waiting => Some((
                    Tone::Neutral,
                    tr!(
                        "Answer the chaveiro dialog to save the policy of {name}.",
                        name = editor.key()
                    ),
                )),
                (None, _) => self
                    .keys_notice
                    .as_ref()
                    .filter(|notice| notice.live(now))
                    .map(|notice| (notice.tone, notice.text.clone())),
            },
            any_unlocking: self.key_unlocking.is_some(),
            any_can_unlock: self.keys.iter().any(can_unlock),
            any_unlocked: self.keys.iter().any(key_unlocked),
        }
    }

    /// What the tray shows: one line on the vault and the keys, and whether "Lock all" has
    /// anything to lock.
    #[must_use]
    pub fn tray_view(&self) -> TrayView {
        let status = match &self.connection {
            Connection::Connecting => tr!("Connecting to the agent").to_owned(),
            Connection::Down(_) => self.agent_down_words().to_owned(),
            Connection::Up => {
                // Each part is a whole phrase of its own, translated as one; only the
                // middle dot between them is the window's.
                let rows = self.vault_rows();
                let unlocked_vaults =
                    rows.iter().filter(|row| row.status.state == VaultState::Unlocked).count();
                let several = self.several_vaults().then(|| {
                    trn!(
                        "{unlocked} of {count} vault unlocked",
                        "{unlocked} of {count} vaults unlocked",
                        u64::try_from(rows.len()).unwrap_or(u64::MAX),
                        unlocked = unlocked_vaults,
                        count = rows.len()
                    )
                });
                let one =
                    self.vault_state().filter(|_| several.is_none()).map(|state| match state {
                        VaultState::Unlocked => tr!("Vault unlocked"),
                        VaultState::Locked => tr!("Vault locked"),
                        VaultState::LoggedOut if self.offers().unavailable() => {
                            tr!("Vault unavailable")
                        }
                        VaultState::LoggedOut => tr!("Vault logged out"),
                    });
                let vault = several.or_else(|| one.map(str::to_owned));
                let keys = match (
                    self.keys.len(),
                    self.keys.iter().filter(|key| key_unlocked(key)).count(),
                ) {
                    (0, _) => None,
                    (_, 0) => Some(tr!("no key unlocked").to_owned()),
                    (_, unlocked) => Some(trn!(
                        "{count} key unlocked",
                        "{count} keys unlocked",
                        u64::try_from(unlocked).unwrap_or(u64::MAX),
                        count = unlocked
                    )),
                };
                // The keys' part leads the line when there is no vault part: capital first.
                let keys =
                    if vault.is_some() { keys } else { keys.and_then(|keys| capitalized(&keys)) };
                let line = vault.into_iter().chain(keys).collect::<Vec<_>>();
                let line = if line.is_empty() {
                    tr!("No vault or keys").to_owned()
                } else {
                    line.join(" · ")
                };
                // An update that waits for a restart ends the line, where the tray shows it
                // without a window to open.
                if self.status.as_ref().is_some_and(|status| status.update_installed) {
                    format!("{line} · {}", tr!("update installed, restart needed"))
                } else {
                    line
                }
            }
        };
        let anything_unlocked = self.connection == Connection::Up
            && (self.vault_state() == Some(VaultState::Unlocked)
                || self.vault_rows().iter().any(|row| row.status.state == VaultState::Unlocked)
                || self.keys.iter().any(key_unlocked));
        TrayView { status, anything_unlocked }
    }

    fn toast_view(&self, now: Instant) -> (Tone, String) {
        if let Some((label, seconds)) = self.clipboard_watch.countdown(now) {
            return (
                Tone::Neutral,
                tr!("Copied {label} · clears in {seconds} s", label = label, seconds = seconds),
            );
        }
        self.toast
            .as_ref()
            .filter(|toast| toast.live(now))
            .map_or((Tone::Neutral, String::new()), |toast| (toast.tone, toast.text.clone()))
    }
}

const fn key_unlocked(key: &SshKey) -> bool {
    matches!(key.state, SshKeyState::Unlocked { .. })
}

/// `line` with its first letter in capitals; `None` for an empty line.
fn capitalized(line: &str) -> Option<String> {
    let mut letters = line.chars();
    letters.next().map(|first| first.to_uppercase().chain(letters).collect())
}

/// `time` as seconds since 1970; the epoch for a clock set before it.
fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

/// Whether `ssh-unlock` can unlock `key`, as the daemon decides it: a locked key file with a
/// passphrase, whose policy keeps it unlocked for a while. A vault key unlocks with the
/// vault, a file without a passphrase has nothing to unlock, and a key whose gate asks for
/// its secret at every use, or whose `max_retain` is `never`, is not kept. A daemon older
/// than `passphrase` gets the offer, and its refusal says why.
fn can_unlock(key: &SshKey) -> bool {
    key.state == SshKeyState::Locked
        && key.source == SshKeySource::File
        && key.passphrase != Some(false)
        && !matches!(key.policy.gate.as_str(), "passphrase" | "master")
        && key.policy.max_retain != "never"
}

/// Whether the daemon reports the vault's settings: it always names the gate then, so an
/// absent `configured_email` means the configuration names none. An older daemon names no
/// gate, and the window learns of a missing email only from a refused login.
const fn reports_settings(vault: &VaultStatus) -> bool {
    vault.cli_gate.is_some()
}

/// `words`, which read as part of a line, as a sentence of their own: capital first, full
/// stop last.
fn sentence(words: &impl std::fmt::Display) -> String {
    let words = words.to_string();
    let mut letters = words.chars();
    letters
        .next()
        .map_or_else(String::new, |first| format!("{}{}.", first.to_uppercase(), letters.as_str()))
}

fn vault_footer(vault: &VaultStatus) -> FooterLine {
    let offers = VaultOffers::of(Some(vault));
    // A source with no account says where it is read from, not how fresh a copy is.
    let source = offers.footer_detail(vault);
    match vault.state {
        VaultState::LoggedOut if offers.unavailable() => FooterLine {
            tone: Tone::Caution,
            text: tr!("Vault unavailable").to_owned(),
            detail: source,
        },
        VaultState::LoggedOut => FooterLine::of(Tone::Caution, tr!("Vault logged out")),
        VaultState::Locked => {
            FooterLine { tone: Tone::Neutral, text: tr!("Vault locked").to_owned(), detail: source }
        }
        VaultState::Unlocked => {
            let troubled = vault.sync_problem.is_some() || (offers.sync() && vault.login_required);
            let freshness = if troubled && !offers.sync() {
                tr!("reload failed").to_owned()
            } else if !offers.sync() {
                source
            } else if troubled {
                tr!("sync failed").to_owned()
            } else {
                vault.synced_seconds_ago.map(words::synced_words).unwrap_or_default()
            };
            FooterLine {
                tone: if troubled { Tone::Caution } else { Tone::Good },
                text: tr!("Vault unlocked").to_owned(),
                detail: freshness,
            }
        }
    }
}

/// An item's name, or what to call one whose name did not decrypt.
#[must_use]
pub fn display_name(item: &VaultItem) -> String {
    if item.name.is_empty() {
        tr!("(name could not be read)").to_owned()
    } else {
        item.name.clone()
    }
}

/// What every answer of the wrong shape says, from whichever request it came.
fn answered_otherwise_words() -> &'static str {
    tr!("The agent answered with something else.")
}

/// [`answered_otherwise_words`] as the notice that stays until something replaces it.
fn answered_otherwise_notice() -> Notice {
    Notice::lasting(Tone::Danger, answered_otherwise_words())
}

/// The note under the agent-down screen while the poll goes on.
fn checking_again_words() -> &'static str {
    tr!("Checking again every few seconds")
}

/// The keyboard shortcut that copies a field, if it has one.
#[must_use]
pub fn copy_shortcut(field: &str) -> &'static str {
    match field {
        "username" => "Ctrl+U",
        "password" => "Ctrl+P",
        "totp" => "Ctrl+T",
        _ => "",
    }
}

/// Whether a key the search field did not receive should start a search: printable text,
/// not a space, an arrow, a function key or another named key. Slint hands named keys over
/// as control characters or as characters of the Private Use Area.
#[must_use]
pub fn starts_search(typed: &str) -> bool {
    const NAMED_KEYS: std::ops::RangeInclusive<char> = '\u{e000}'..='\u{f8ff}';
    !typed.is_empty()
        && typed.chars().all(|character| {
            !character.is_control()
                && !character.is_whitespace()
                && !NAMED_KEYS.contains(&character)
        })
}

/// Groups a six- or eight-digit code in halves, as authenticator apps show it.
fn grouped_code(code: &str) -> String {
    let length = code.chars().count();
    if !(length == 6 || length == 8) || !code.chars().all(|character| character.is_ascii_digit()) {
        return code.to_owned();
    }
    let (first, second) = code.split_at(length / 2);
    format!("{first} {second}")
}

/// The wait before the clock asks again for a shortcut that another program holds, after
/// `retries` such asks: some 6 seconds in all, after which only a read of the agent's
/// status asks. The first waits are short: a window started in place of another finds it
/// held until the old one lets go moments later, and a press is lost while neither has it.
fn shortcut_retry_wait(retries: u32) -> Option<Duration> {
    match retries {
        0..15 => Some(Duration::from_millis(10)),
        15..21 => Some(Duration::from_millis(100 << (retries - 15))),
        _ => None,
    }
}

/// Why the window has no `shortcut`, for the Settings page.
fn shortcut_problem(shortcut: Shortcut, error: &ShortcutError) -> String {
    let shortcut = shortcut.to_string();
    match error {
        ShortcutError::Taken => tr!("Another program holds {shortcut}", shortcut = shortcut),
        ShortcutError::Unsupported => tr!("This desktop has no system-wide shortcuts").to_owned(),
        ShortcutError::Failed(message) => {
            tr!("Could not take {shortcut}: {message}", shortcut = shortcut, message = message)
        }
    }
}

/// The addresses of `item` that may be opened: those of its address field that are web
/// addresses.
fn openable_addresses(item: &VaultItem) -> Vec<String> {
    item.uris.iter().filter(|uri| WebAddress::parse(uri).is_some()).cloned().collect()
}

/// Whether the field `spec` of `item` is one its organization keeps from this member, which
/// the daemon refuses to release.
fn hidden_by_organization(item: &VaultItem, spec: &FieldSpec) -> bool {
    item.password_hidden && spec.name == "password"
}

/// Whether the daemon said `item` holds nothing in the field `spec`. A daemon older than
/// the list of filled fields says nothing, and every field may hold a value.
fn known_empty(item: &VaultItem, spec: &FieldSpec) -> bool {
    let listed_empty = match spec.source {
        FieldSource::Subtitle => item.subtitle.as_ref().is_none_or(String::is_empty),
        FieldSource::Uris => item.uris.iter().all(String::is_empty),
        FieldSource::Daemon => false,
    };
    let unlisted = item
        .filled_fields
        .as_ref()
        .is_some_and(|filled| !filled.iter().any(|name| name == spec.name));
    listed_empty || (spec.source == FieldSource::Daemon && unlisted)
}

/// `secret_wait` is what a secret field says while its answer is slow to come.
/// What the pane says of an item's files: a line each, the name and the size.
fn attachment_lines(files: &[VaultAttachment]) -> String {
    let line = |file: &VaultAttachment| {
        // A name is the server's or the file's: it gets one line.
        let name: String = file.name.chars().filter(|c| !c.is_control()).collect();
        match file.size {
            Some(size) => {
                trn!(
                    "{name} ({size} byte)",
                    "{name} ({size} bytes)",
                    size,
                    name = name,
                    size = size
                )
            }
            None => name,
        }
    };
    files.iter().map(line).collect::<Vec<_>>().join("\n")
}

fn field_view(
    spec: &FieldSpec,
    state: &FieldState,
    item: &VaultItem,
    secret_wait: &str,
    now: Instant,
) -> FieldView {
    let listed = match spec.source {
        FieldSource::Subtitle => Some(item.subtitle.clone().unwrap_or_default()),
        FieldSource::Uris => Some(item.uris.join("\n")),
        FieldSource::Daemon => None,
    };
    let mut view = FieldView {
        name: spec.name.to_owned(),
        label: spec.label().to_owned(),
        value: String::new(),
        look: spec.look,
        secret: spec.secret,
        shown: false,
        can_reveal: spec.source == FieldSource::Daemon,
        can_copy: true,
        waiting: false,
        note: String::new(),
        note_tone: Tone::Neutral,
        countdown: None,
        shortcut: copy_shortcut(spec.name).to_owned(),
    };
    if hidden_by_organization(item, spec) {
        view.value = tr!("Hidden by the organization").to_owned();
        view.can_reveal = false;
        view.can_copy = false;
        view.shortcut.clear();
        return view;
    }
    if known_empty(item, spec) {
        // Nothing to show or copy, so no buttons that would ask the daemon for nothing.
        view.value = tr!("Not set").to_owned();
        view.can_reveal = false;
        view.can_copy = false;
        view.shortcut.clear();
        return view;
    }
    if let Some(text) = listed {
        view.shown = true;
        view.value = text;
        return view;
    }
    view.value = if spec.secret {
        "••••••••••".to_owned()
    } else {
        tr!("Not loaded").to_owned()
    };
    match state {
        FieldState::Idle => {}
        FieldState::Waiting { since, purpose } => {
            view.waiting = true;
            if now.duration_since(*since) >= WAITING_NOTE_AFTER {
                view.note = match (spec.secret, purpose) {
                    (true, _) => secret_wait.to_owned(),
                    (false, _) => tr!("Loading…").to_owned(),
                };
            }
        }
        FieldState::Shown { value, expires_at, .. } => {
            view.shown = true;
            view.value = if spec.look == FieldLook::Totp {
                grouped_code(value.expose())
            } else {
                value.expose().to_owned()
            };
            view.countdown = expires_at.map(|at| {
                let left = at.saturating_duration_since(now).as_millis().div_ceil(1000);
                u32::try_from(left).unwrap_or(u32::MAX)
            });
        }
        FieldState::Failed { tone, text } => {
            view.note.clone_from(text);
            view.note_tone = *tone;
        }
    }
    view
}

#[cfg(test)]
mod tests;
