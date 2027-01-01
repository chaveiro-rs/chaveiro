// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window shows, as plain data: [`crate::model::AppModel::view`] builds it, the
//! executable copies it into the Slint window, and tests read it.

use std::fmt;

use chaveiro_proto::VaultItemType;
use zeroize::Zeroize;

use crate::activity::ActivityFilter;
use crate::auto_type::TypeOffer;
use crate::fields::FieldLook;
use crate::item_editor::ItemEditorView;
use crate::login_editor::LoginEditorView;
use crate::model::{Section, VaultAction};

/// How a line should be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    /// Ordinary.
    #[default]
    Neutral,
    /// All is well.
    Good,
    /// Worth a look.
    Caution,
    /// Something failed.
    Danger,
}

/// Whether the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionView {
    /// No answer yet.
    Connecting,
    /// It answers.
    Up,
    /// It does not.
    Down {
        /// One line.
        title: String,
        /// What to do about it.
        detail: String,
        /// What the window does meanwhile, in a quiet line under it.
        note: String,
    },
}

/// One line of the status footer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FooterLine {
    /// How to read it.
    pub tone: Tone,
    /// The words; empty hides the line.
    pub text: String,
    /// What qualifies them, such as "synced 5m ago"; empty when nothing does. The sidebar
    /// writes it on a line of its own under the words.
    pub detail: String,
}

impl FooterLine {
    /// A line of `text` alone, with nothing to qualify it.
    #[must_use]
    pub fn of(tone: Tone, text: &str) -> Self {
        Self { tone, text: text.to_owned(), detail: String::new() }
    }
}

/// The status footer of the sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FooterView {
    /// Whether the agent runs.
    pub agent: FooterLine,
    /// How the vault is.
    pub vault: FooterLine,
    /// What the daemon reports as not working: subject and message.
    pub problems: Vec<(String, String)>,
    /// Why the server wants a new login, when the window offers one over the offline copy.
    pub relogin: Option<String>,
}

/// Which vault screen is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultScreen {
    /// No answer from the daemon yet.
    Connecting,
    /// The daemon does not answer.
    AgentDown,
    /// The daemon has no vault.
    NoVault,
    /// No account on the device.
    LoggedOut,
    /// A source without an account that cannot be opened, such as a database file that is
    /// missing: nobody can log in to fix it, so the screen only says why.
    Unavailable,
    /// Locked.
    Locked,
    /// Unlocked, the items on their way.
    Loading,
    /// Unlocked, the items listed.
    Unlocked,
}

/// One field of the selected item.
///
/// A shown secret is in `value`, so `Debug` leaves it out and the buffer is wiped when the
/// view goes.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldView {
    /// The name `vault-get` takes.
    pub name: String,
    /// The label.
    pub label: String,
    /// What the row shows: the value, or a mask.
    pub value: String,
    /// How the value is laid out.
    pub look: FieldLook,
    /// Whether the value is a secret.
    pub secret: bool,
    /// Whether `value` is the value and not a mask.
    pub shown: bool,
    /// Whether the row offers to show the value: it comes from the daemon.
    pub can_reveal: bool,
    /// Whether the row offers to copy the value: there is one.
    pub can_copy: bool,
    /// Whether a request for it is on its way.
    pub waiting: bool,
    /// A line under the value: what went wrong, or what is awaited.
    pub note: String,
    /// How to read the note.
    pub note_tone: Tone,
    /// For a shown code, the whole seconds it stays valid.
    pub countdown: Option<u32>,
    /// The keyboard shortcut that copies it, or empty.
    pub shortcut: String,
}

impl fmt::Debug for FieldView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.secret && self.shown { "<secret>" } else { self.value.as_str() };
        f.debug_struct("FieldView")
            .field("name", &self.name)
            .field("value", &value)
            .field("shown", &self.shown)
            .field("waiting", &self.waiting)
            .field("note", &self.note)
            .field("countdown", &self.countdown)
            .finish_non_exhaustive()
    }
}

impl Drop for FieldView {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// The selected item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailView {
    /// Its id in the vault, which tells the window the item shown changed even when its
    /// place in the list did not.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its kind, for the icon.
    pub kind: VaultItemType,
    /// Its kind in words.
    pub kind_words: String,
    /// Its line in the list.
    pub subtitle: String,
    /// Its fields.
    pub fields: Vec<FieldView>,
    /// The addresses of a login that may be opened, as the item holds them.
    pub addresses: Vec<String>,
    /// The offer to type it into the program that was in front at the shortcut.
    pub type_offer: Option<TypeOffer>,
    /// The files attached to it, one per line with its size; empty for none. The window
    /// names them only: the command line saves one.
    pub attachments: String,
}

/// The line under the search box about notes and text fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ContentSearchView {
    /// No line: nothing is searched for, the agent cannot, or the items shown hold them.
    #[default]
    Hidden,
    /// A button that searches them too.
    Offered,
    /// Asked for, waiting on the agent and on the person it asks.
    Waiting,
}

/// The vault section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultView {
    /// Which screen.
    pub screen: VaultScreen,
    /// The screen of an agent without a vault has the form that sets one up.
    pub setup_offered: bool,
    /// The headline of a screen without items.
    pub heading: String,
    /// The line under it.
    pub explanation: String,
    /// The account, when the device holds one.
    pub account: String,
    /// The server, or the path of the database file.
    pub server: String,
    /// The source in full, for the locked and unavailable screens: "ana@example.com · server"
    /// or "KeePass database ~/work.kdbx".
    pub source: String,
    /// The source has a copy elsewhere to sync: the Sync button is shown.
    pub sync_offered: bool,
    /// Whether the login screen asks for the email.
    pub ask_email: bool,
    /// The vault action in flight.
    pub busy: Option<VaultAction>,
    /// What the user waits for meanwhile.
    pub busy_text: String,
    /// The outcome of the last action, while it matters.
    pub notice: Option<(Tone, String)>,
    /// "synced 5m ago".
    pub sync_words: String,
    /// How many items the list holds: the vault's, or the trash's while it is shown.
    pub item_count: usize,
    /// How many items the vault has, the trash aside, for the sidebar.
    pub vault_item_count: usize,
    /// How many match the search.
    pub visible_count: usize,
    /// The search text as the model holds it: what filters the list, whatever the search
    /// box was last built with.
    pub search: String,
    /// The selected row.
    pub selected_position: Option<usize>,
    /// The line shown where the list is empty.
    pub empty_text: String,
    /// The choices of the list's filter: "All items", each folder, then "Trash" when the
    /// agent lists the trash; empty when there is nothing to choose and the filter is not
    /// shown.
    pub folder_choices: Vec<String>,
    /// The chosen one, as an index of `folder_choices`.
    pub folder_choice: usize,
    /// The list shows the trash in place of the vault's items.
    pub trash_shown: bool,
    /// The agent lists the trash and restores from it: the filter offers "Trash".
    pub trash_offered: bool,
    /// The selected item.
    pub detail: Option<DetailView>,
    /// What the vault's write buttons offer.
    pub writes: WritesView,
    /// The login form, when it is open: it takes the detail's place.
    pub editor: Option<LoginEditorView>,
    /// The form of a note, a card or an identity, when it is open, in the same place.
    pub item_editor: Option<ItemEditorView>,
    /// The quick unlock toggle of the locked screen and of the toolbar.
    pub quick_unlock: QuickUnlockView,
    /// The sidebar's entry of each vault, beside several; empty with one, whose sidebar
    /// shows the one Vault entry it always had.
    pub vaults: Vec<VaultEntryView>,
    /// The list holds items of several vaults, found by the search: each row names its
    /// vault.
    pub marks_vaults: bool,
    /// The vault shown is not unlocked and another is: typing starts a search there.
    pub search_elsewhere: bool,
    /// What the line under the search box says of notes and text fields.
    pub content_search: ContentSearchView,
    /// The folders panel of a KeePass database.
    pub folders: FoldersView,
    /// The history panel of a KeePass entry.
    pub history: HistoryView,
    /// The panel that merges the selected item into an item of another vault.
    pub merge: MergeView,
}

/// One item of the target vault the moved item may merge into, in the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeCandidateView {
    /// The item's name.
    pub name: String,
    /// Its second line: a login's user name.
    pub subtitle: String,
}

/// One field of the merge view. Words only: no value of either item reaches the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeRowView {
    /// The field's name: "Password", "Field Pin".
    pub field: String,
    /// What the two items hold: "differs", "same", or which one holds it alone.
    pub state: String,
    /// What the merge does with a field that needs no pick; empty for one that does.
    pub outcome: String,
    /// The two items hold the field with different values: it takes a pick.
    pub conflict: bool,
    /// The pick: 0 the moved item's, 1 the target's, 2 both; -1 none yet, and for a field
    /// that takes none.
    pub pick: i32,
}

/// The panel that merges the selected item into an item of another vault, in two steps:
/// the picker of the target vault's items, then the comparison with a pick for each field
/// the two hold differently. Field names and words only: no value reaches the window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MergeView {
    /// "Into an item…" is a choice of the Move to menu: the agent compares items, and the
    /// selected item is a login, a secure note, a card, an identity or an SSH key item.
    pub offered: bool,
    /// The panel is on screen, in the detail's place.
    pub open: bool,
    /// The second step: the comparison. Otherwise the picker.
    pub comparing: bool,
    /// The name of the item that moves.
    pub item_name: String,
    /// The vault it goes to.
    pub to: String,
    /// What is being read: the items of the target vault, or the comparison.
    pub loading: bool,
    /// Why the comparison or the merge did not go through; empty when it did.
    pub problem: String,
    /// How to read the problem: a denial in the dialog is neutral, a failed merge is not.
    pub problem_tone: Tone,
    /// What the empty picker says; empty when it lists items.
    pub empty_text: String,
    /// The items of the target vault it may merge into, the one of the same name first.
    pub candidates: Vec<MergeCandidateView>,
    /// The item selected in the picker.
    pub selected: Option<usize>,
    /// The comparison of the selected item may be read.
    pub can_compare: bool,
    /// The name of the item it merges into, in the second step.
    pub target_name: String,
    /// The fields of both items.
    pub rows: Vec<MergeRowView>,
    /// What stops Merge, or says what it does; empty in the picker.
    pub merge_note: String,
    /// Merge may be sent.
    pub can_merge: bool,
}

/// One earlier version in the history panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRowView {
    /// "Version 2".
    pub label: String,
    /// When it was saved, in local time; or that the file does not say.
    pub saved: String,
    /// The fields it differs from the item in, or that it equals the item.
    pub differs: String,
}

/// The history panel: the earlier versions of the selected KeePass entry, with Restore.
/// Field names and times only: no version's value reaches the window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HistoryView {
    /// The toolbar button shows: the source is a database whose agent lists history, and an
    /// item is selected.
    pub offered: bool,
    /// The panel is on screen, in the detail's place.
    pub open: bool,
    /// The name of the item.
    pub item_name: String,
    /// The list is being read.
    pub loading: bool,
    /// Why the list could not be read; empty when it could.
    pub problem: String,
    /// What the empty list says; empty when there is a list, or while it loads.
    pub empty_text: String,
    /// The versions, oldest first.
    pub rows: Vec<HistoryRowView>,
    /// The selected row.
    pub selected: Option<usize>,
    /// The panel shows Restore: the source takes writes and the agent restores versions.
    pub restore_offered: bool,
    /// Restore may be sent.
    pub can_restore: bool,
    /// What Restore does to the selected version, before the dialog asks.
    pub restore_note: String,
    /// The vault is an account on a server, and the panel offers Copy instead of Restore.
    pub server: bool,
    /// An entry is selected and no copy waits.
    pub can_copy: bool,
}

/// One folder in the folders panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderRowView {
    /// The last name of its path: `Servers` for `Work/Servers`.
    pub name: String,
    /// The path, as the agent names the folder.
    pub path: String,
    /// How many folders it is inside: 0 at the top level.
    pub depth: usize,
    /// "3 items": what is in it, folders below it included.
    pub items: String,
    /// It is in the recycle bin.
    pub trashed: bool,
}

/// The folders panel: the folders as the agent lists them, and the changes it offers to
/// the selected one. Group names and counts only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FoldersView {
    /// The toolbar button shows: the source is a database file whose agent lists folders.
    pub offered: bool,
    /// The panel is on screen, in the detail's place.
    pub open: bool,
    /// The list is being read.
    pub loading: bool,
    /// Why the list could not be read; empty when it could.
    pub problem: String,
    /// What the empty list says; empty when there is a list, or while it loads.
    pub empty_text: String,
    /// The folders, a folder before what is in it, those in the recycle bin last.
    pub rows: Vec<FolderRowView>,
    /// The selected row.
    pub selected: Option<usize>,
    /// The selected folder's path.
    pub selected_name: String,
    /// The selected folder is in the recycle bin.
    pub selected_trashed: bool,
    /// What the rename input holds.
    pub rename_text: String,
    /// Why that name cannot be sent; empty when it can, or when nothing was typed to judge.
    pub rename_problem: String,
    /// Rename may be sent.
    pub can_rename: bool,
    /// The places the selected folder may move to; the first may be the top level.
    pub targets: Vec<String>,
    /// The chosen one, as an index of `targets`.
    pub target: usize,
    /// Move may be sent.
    pub can_move: bool,
    /// Why Move has nowhere to go; empty otherwise.
    pub move_note: String,
    /// Remove may be sent.
    pub can_remove: bool,
    /// What Remove does to this folder, before the dialog asks: the recycle bin, or for good.
    pub remove_note: String,
    /// Restore may be sent.
    pub can_restore: bool,
    /// What Restore does to a folder in the recycle bin.
    pub restore_note: String,
    /// The folders are an account's: no move and no restore.
    pub account: bool,
    /// What the new folder's input holds.
    pub new_name: String,
    /// Why that name cannot be sent; empty when it can, or when nothing was typed.
    pub new_name_problem: String,
    /// Create may be sent.
    pub can_create: bool,
}

/// One vault in the sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEntryView {
    /// Its name in the configuration.
    pub name: String,
    /// Its state in a word or two: "Locked", "Logged out"; for an unlocked vault, how many
    /// items it has once they are read.
    pub state: String,
    /// It is unlocked.
    pub unlocked: bool,
    /// It is the vault on screen.
    pub chosen: bool,
}

/// The toggle that turns quick unlock on and off.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuickUnlockView {
    /// The toggle shows: the agent knows quick unlock, and an account is on the device.
    pub shown: bool,
    /// Quick unlock is on.
    pub on: bool,
    /// A click turns it the other way now.
    pub can_switch: bool,
    /// Its words: "Quick unlock: on".
    pub label: String,
    /// What a hover over it says, and a screen reader after the label: what a click does,
    /// or why it does nothing.
    pub tip: String,
}

/// The buttons that write to the vault, and why one is off.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WritesView {
    /// The vault's source takes writes at all. A source that does not, such as a KeePass
    /// database an older agent only reads, gets no New menu, no Edit, no Trash and no
    /// Restore: they are absent, not disabled with a reason.
    pub offered: bool,
    /// "New login" may open the form.
    pub can_create: bool,
    /// The New menu may open the form of each [`crate::item_editor::ItemKind::ALL`], in
    /// its order: the agent creates that kind.
    pub can_create_kinds: [bool; 3],
    /// The selected item may be edited.
    pub can_edit: bool,
    /// The selected item may go to the trash.
    pub can_trash: bool,
    /// The vaults the selected item may move to; empty when it may not move.
    pub move_targets: Vec<String>,
    /// The trash button deletes for good, as the agent's status says (a KeePass database
    /// with its recycle bin off): its label, its spoken name and the lines about it say so
    /// before the dialog opens.
    pub deletes_for_good: bool,
    /// The selected item of the trash may be restored.
    pub can_restore: bool,
    /// Whether "Delete for good" is shown on a trashed item.
    pub delete_offered: bool,
    /// Whether it may go now.
    pub can_delete: bool,
    /// The trash of a database is shown, and the agent deletes it for good: the toolbar has
    /// "Empty the recycle bin".
    pub empty_trash_offered: bool,
    /// "Empty the recycle bin" may be sent now.
    pub can_empty_trash: bool,
    /// Its dialog is up.
    pub emptying: bool,
    /// Why the selected item cannot be changed here, or why nothing can; empty when it
    /// can. The detail shows it beside the disabled buttons.
    pub blocked: String,
    /// A write waits for the daemon's dialog: the form's save, or a trash.
    pub waiting: bool,
    /// What the user is expected to do meanwhile.
    pub wait_text: String,
}

/// One SSH key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyView {
    /// Its name.
    pub name: String,
    /// Algorithm and source.
    pub origin: String,
    /// `SHA256:...`.
    pub fingerprint: String,
    /// Whether it is unlocked.
    pub unlocked: bool,
    /// Its unlock waits for the daemon's dialog.
    pub unlocking: bool,
    /// It is locked, and the daemon would keep it unlocked for a while: the card offers
    /// to unlock it.
    pub can_unlock: bool,
    /// Its state in words.
    pub state: String,
    /// Its policy in words.
    pub policy: String,
    /// Where requests may come from.
    pub origins: String,
    /// The agent can edit its policy: the card offers "Edit policy".
    pub editable: bool,
    /// Why its policy cannot be edited now; empty when it can.
    pub edit_blocked: String,
    /// Its certificate in one line; empty for a key with none, which then shows no line.
    pub certificate: String,
    /// How the certificate line reads: a caution when it ends within a day, has ended or
    /// cannot be offered.
    pub certificate_tone: Tone,
}

/// The SSH keys section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeysView {
    /// The keys.
    pub rows: Vec<KeyView>,
    /// The policy editor, and the index of the key it is open on.
    pub editor: Option<(usize, crate::policy_editor::PolicyEditorView)>,
    /// The form of a new key, open above the list.
    pub creator: Option<crate::key_creator::KeyCreatorView>,
    /// The source takes new keys at all: "New key" is shown, and the empty list and the
    /// footer hint name it. A source that does not, gets none of them.
    pub create_offered: bool,
    /// "New key" may be used now.
    pub can_create: bool,
    /// Why "New key" is off; empty when it is on.
    pub create_blocked: String,
    /// The outcome of the last lock, while it matters.
    pub notice: Option<(Tone, String)>,
    /// Whether any key is unlocked: "Lock all" has something to do.
    pub any_unlocked: bool,
    /// Some key's unlock waits for the daemon's dialog: no second one starts.
    pub any_unlocking: bool,
    /// Some key offers an unlock, so the keyboard hint names `Space`.
    pub any_can_unlock: bool,
}

/// Which screen of the Activity section is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityScreen {
    /// The records are on their way.
    Loading,
    /// The agent did not give them.
    Failed,
    /// The log has no records.
    Empty,
    /// The records, listed.
    List,
}

/// What a record did, for its icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityKind {
    /// A signature.
    Sign,
    /// A secret field released.
    Reveal,
    /// An unlock or a lock.
    Lock,
    /// A login or a logout.
    Account,
    /// An attempt to change the agent's keys.
    Caution,
}

/// One record in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityRowView {
    /// How the outcome should read.
    pub tone: Tone,
    /// What it did.
    pub kind: ActivityKind,
    /// What was done and to what: "Sign with infra".
    pub title: String,
    /// The outcome in a word when it was not a plain success; empty otherwise.
    pub outcome: String,
    /// How it was approved, or why it was not.
    pub how: String,
    /// For what, who asked and from where, joined by dots.
    pub context: String,
    /// How long ago: "5m ago".
    pub when: String,
}

/// One line of the detail of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityFact {
    /// What it is.
    pub label: String,
    /// The value in plain words.
    pub value: String,
    /// The raw value the log holds, under the words, when it differs from them.
    pub note: String,
    /// Whether the value reads best in a fixed-width face: a fingerprint or a path.
    pub mono: bool,
}

/// The opened record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityDetailView {
    /// The title of its row.
    pub title: String,
    /// How its outcome should read.
    pub tone: Tone,
    /// What it did.
    pub kind: ActivityKind,
    /// Everything the log holds of it, in plain words.
    pub facts: Vec<ActivityFact>,
}

/// The Activity section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityView {
    /// Which screen.
    pub screen: ActivityScreen,
    /// Why the records could not be read.
    pub problem: String,
    /// Which records the list shows.
    pub filter: ActivityFilter,
    /// The search text in effect.
    pub search: String,
    /// How many records are loaded.
    pub total: usize,
    /// How many of them were not allowed.
    pub refused: usize,
    /// How many pass the filter and the search.
    pub visible: usize,
    /// The agent holds records older than the ones loaded.
    pub older_exist: bool,
    /// The selected row.
    pub selected_position: Option<usize>,
    /// The opened record.
    pub detail: Option<ActivityDetailView>,
    /// The line shown where the list is empty.
    pub empty_text: String,
}

/// Everything the window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// The section on screen.
    pub section: Section,
    /// Whether the daemon answers.
    pub connection: ConnectionView,
    /// The status footer.
    pub footer: FooterView,
    /// The vault section.
    pub vault: VaultView,
    /// The SSH keys section.
    pub keys: KeysView,
    /// The Activity section.
    pub activity: ActivityView,
    /// The Settings section.
    pub settings: crate::settings_page::SettingsView,
    /// The quiet line at the bottom: the clipboard countdown or a passing message.
    pub toast: (Tone, String),
}

/// What the tray icon shows. It holds no secret: the window's state in a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayView {
    /// The vault and the keys, such as "Vault unlocked · 2 keys unlocked".
    pub status: String,
    /// The vault or a key is unlocked: "Lock all" has something to do, and the icon says so.
    pub anything_unlocked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn password_row(shown: bool) -> FieldView {
        FieldView {
            name: "password".into(),
            label: "Password".into(),
            value: if shown {
                "correct-horse".into()
            } else {
                "••••••••••".into()
            },
            look: FieldLook::Code,
            secret: true,
            shown,
            can_reveal: true,
            can_copy: true,
            waiting: false,
            note: String::new(),
            note_tone: Tone::Neutral,
            countdown: None,
            shortcut: "Ctrl+P".into(),
        }
    }

    #[test]
    fn a_shown_secret_stays_out_of_debug_output() {
        let printed = format!("{:?}", password_row(true));
        assert!(
            !printed.contains("correct-horse"),
            "(debug of a shown password): expected no value | received: {printed}"
        );
        assert!(
            printed.contains("<secret>"),
            "(debug of a shown password): expected a placeholder | received: {printed}"
        );
        let masked = format!("{:?}", password_row(false));
        assert!(
            masked.contains("••••••••••"),
            "(debug of a masked row): expected the mask | received: {masked}"
        );
    }
}
