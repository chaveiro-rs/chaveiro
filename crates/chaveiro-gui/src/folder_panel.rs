// SPDX-License-Identifier: GPL-3.0-or-later

//! The folders panel: the folders as the agent lists them, and the changes the agent makes
//! (create, rename, move, remove, restore). A KeePass database's folders are a tree with a
//! recycle bin. A Bitwarden account's are only names, which may hold slashes, so its folders
//! take no move and no restore.
//!
//! The panel holds only group names and item counts: no secret passes through it. The
//! agent names a folder by its path (`Work/Servers`) and checks every change itself, so
//! the checks here only spare the user a request that would be refused: the window never
//! offers a name with a `/` in it, an empty one, one a sibling already has, or a target
//! inside the folder itself. [`crate::model::AppModel`] decides whether the panel may open
//! and whether its actions are on (the source, the agent's capabilities, an open form, a
//! write waiting); this module holds the rest and shapes what the window shows.
//!
//! A write goes through the same worker path as any other ([`crate::worker::Job::WriteFolder`]),
//! one at a time, and can be withdrawn while the agent's dialog is up.

use chaveiro_i18n::{tr, trn};
use chaveiro_proto::VaultFolder;

use crate::view::{FolderRowView, FoldersView};
use crate::worker::FolderWrite;

/// What a folder write does, for the words around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderAction {
    /// A new name.
    Rename,
    /// Into another folder, or to the top level.
    Move,
    /// To the recycle bin, or for good where the database has none.
    Remove,
    /// Out of the recycle bin.
    Restore,
    /// A new folder.
    Create,
}

impl FolderAction {
    /// Its place in [`FolderGates::takes`].
    const fn index(self) -> usize {
        match self {
            Self::Rename => 0,
            Self::Move => 1,
            Self::Remove => 2,
            Self::Restore => 3,
            Self::Create => 4,
        }
    }
}

impl FolderWrite {
    /// What the write does.
    #[must_use]
    pub const fn action(&self) -> FolderAction {
        match self {
            Self::Rename { .. } => FolderAction::Rename,
            Self::Move { .. } => FolderAction::Move,
            Self::Remove { .. } => FolderAction::Remove,
            Self::Restore { .. } => FolderAction::Restore,
            Self::Create { .. } => FolderAction::Create,
        }
    }
}

/// The write whose dialog is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderWriting {
    /// The window's number for the write, to withdraw it and to match its answer.
    pub write: u64,
    /// What it does.
    pub action: FolderAction,
    /// The folder's path.
    pub folder: String,
    /// The database has no recycle bin, so a removal deletes: as the agent's status said
    /// when the write was asked.
    pub for_good: bool,
    /// The vault is an account, whose removal deletes the folder and keeps its items.
    pub keeps_items: bool,
}

impl FolderWriting {
    /// What the write waits for in the agent's dialog, in words: one whole sentence for each
    /// answer and action, so no language has to glue pieces. `master` when the dialog asks
    /// for the master password.
    #[must_use]
    pub fn wait_words(&self, master: bool) -> String {
        let folder = &self.folder;
        match (master, self.action, self.for_good) {
            (true, FolderAction::Create, _) => tr!(
                "Type the master password in the chaveiro dialog to make the folder {folder}…",
                folder = folder
            ),
            (false, FolderAction::Create, _) => {
                tr!("Approve in the chaveiro dialog to make the folder {folder}…", folder = folder)
            }
            (true, FolderAction::Remove, _) if self.keeps_items => tr!(
                "Type the master password in the chaveiro dialog to delete the folder {folder} \
                 and keep its items…",
                folder = folder
            ),
            (false, FolderAction::Remove, _) if self.keeps_items => tr!(
                "Approve in the chaveiro dialog to delete the folder {folder} and keep its \
                 items…",
                folder = folder
            ),
            (true, FolderAction::Rename, _) => tr!(
                "Type the master password in the chaveiro dialog to rename the folder {folder}…",
                folder = folder
            ),
            (true, FolderAction::Move, _) => tr!(
                "Type the master password in the chaveiro dialog to move the folder {folder}…",
                folder = folder
            ),
            (true, FolderAction::Remove, false) => tr!(
                "Type the master password in the chaveiro dialog to move the folder {folder} to \
                 the recycle bin…",
                folder = folder
            ),
            (true, FolderAction::Remove, true) => tr!(
                "Type the master password in the chaveiro dialog to delete the folder {folder} \
                 for good…",
                folder = folder
            ),
            (true, FolderAction::Restore, _) => tr!(
                "Type the master password in the chaveiro dialog to restore the folder \
                 {folder}…",
                folder = folder
            ),
            (false, FolderAction::Rename, _) => tr!(
                "Approve in the chaveiro dialog to rename the folder {folder}…",
                folder = folder
            ),
            (false, FolderAction::Move, _) => {
                tr!("Approve in the chaveiro dialog to move the folder {folder}…", folder = folder)
            }
            (false, FolderAction::Remove, false) => tr!(
                "Approve in the chaveiro dialog to move the folder {folder} to the recycle bin…",
                folder = folder
            ),
            (false, FolderAction::Remove, true) => tr!(
                "Approve in the chaveiro dialog to delete the folder {folder} for good…",
                folder = folder
            ),
            (false, FolderAction::Restore, _) => tr!(
                "Approve in the chaveiro dialog to restore the folder {folder}…",
                folder = folder
            ),
        }
    }
}

/// What the model lets the panel's actions do now, which the panel cannot know itself.
#[derive(Debug, Clone, Default)]
pub struct FolderGates {
    /// The panel may open: the source is a database file the agent writes to, it lists the
    /// folder requests, and the vault is unlocked and on its own items.
    pub can_open: bool,
    /// A write may start now: nothing waits for a dialog, no form is open, and the items
    /// are not being read again after a folder write.
    pub free: bool,
    /// The agent lists each request, in the order rename, move, remove, restore, create.
    pub takes: [bool; 5],
    /// The database has no recycle bin: a removal deletes for good.
    pub deletes_for_good: bool,
}

/// The name of the last group of `path`: `Servers` for `Work/Servers`.
fn name_of(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// The path of the folder `path` is in; `None` at the top level.
fn parent_of(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(parent, _)| parent)
}

/// Whether `path` is below `ancestor`, at any depth.
pub(crate) fn is_inside(path: &str, ancestor: &str) -> bool {
    path.strip_prefix(ancestor).is_some_and(|rest| rest.starts_with('/'))
}

/// What the rename input holds, checked as the agent checks a rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenameCheck {
    /// A name the agent takes: trimmed, as it is sent.
    Valid(String),
    /// Nothing, or only spaces.
    Empty,
    /// A `/` in it: a path, not a name.
    HasSlash,
    /// The folder's name already.
    Unchanged,
    /// A sibling already has it.
    Taken,
}

/// A place a folder may be moved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveTarget {
    /// The folder it goes into; `None` for the top level.
    pub parent: Option<String>,
    /// How the choice reads.
    pub label: String,
}

/// The panel's state. See the [module documentation](self).
#[derive(Debug, Default)]
pub struct FolderPanel {
    open: bool,
    /// The folders as the agent listed them, each group (outside the recycle bin, then in
    /// it) in the order of a tree: a folder, then what is in it.
    folders: Vec<VaultFolder>,
    /// The list is being read.
    loading: bool,
    /// Why the last read failed.
    problem: Option<String>,
    /// The folder selected: its path, and whether it is in the recycle bin (a path outside
    /// it and one inside may be the same).
    selected: Option<(String, bool)>,
    /// What the rename input holds.
    rename: String,
    /// The move target chosen, as an index of [`FolderPanel::targets`].
    target: usize,
    writing: Option<FolderWriting>,
    /// A folder write changed the paths the items name their folder by, and the items on
    /// screen have not been read again: an item form opened now would start from a path
    /// that no longer exists.
    items_outdated: bool,
    /// The folders are an account's: names with no tree behind them.
    account: bool,
    /// What the new folder's input holds.
    new_name: String,
}

/// The folders in the order of a tree: by the names in the path, in any case, so that a
/// folder is followed by what is in it.
fn tree_order(folders: &mut [VaultFolder]) {
    folders.sort_by_cached_key(|folder| {
        (
            folder.trashed,
            folder.path.split('/').map(str::to_lowercase).collect::<Vec<_>>(),
            folder.path.clone(),
        )
    });
}

impl FolderPanel {
    /// The panel is on screen.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Opens the panel, with the folder at `path` selected if the list has it, and starts a
    /// read of the list.
    pub fn open(&mut self, path: Option<&str>) {
        self.open = true;
        self.loading = true;
        self.problem = None;
        self.target = 0;
        self.rename.clear();
        self.selected = None;
        if let Some(path) = path {
            self.select_path(path, false);
        }
    }

    /// Closes the panel and forgets what it listed: it reads the list again when it opens.
    /// A write that waits for its dialog is not forgotten.
    pub fn close(&mut self) {
        let (writing, outdated) = (self.writing.take(), self.items_outdated);
        let account = self.account;
        *self = Self { writing, items_outdated: outdated, account, ..Self::default() };
    }

    /// The panel is open with its list read and no write waiting: nothing is changing it.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        self.open && !self.loading && self.writing.is_none()
    }

    /// A read of the list was started.
    pub const fn reading(&mut self) {
        self.loading = true;
    }

    /// The answer to a read: the folders, or why there are none.
    pub fn arrived(&mut self, outcome: Result<Vec<VaultFolder>, String>) {
        self.loading = false;
        match outcome {
            Ok(mut folders) => {
                tree_order(&mut folders);
                self.folders = folders;
                self.problem = None;
                // A folder gone from the list (renamed or removed elsewhere) is not selected.
                let gone = self.selected.as_ref().is_some_and(|(path, trashed)| {
                    !self.folders.iter().any(|f| f.path == *path && f.trashed == *trashed)
                });
                if gone {
                    self.selected = None;
                    self.rename.clear();
                    self.target = 0;
                }
            }
            Err(problem) => {
                self.folders.clear();
                self.selected = None;
                self.problem = Some(problem);
            }
        }
    }

    /// Says whether the folders are an account's, before the panel is opened on them.
    pub const fn set_account(&mut self, account: bool) {
        self.account = account;
    }

    /// Takes in what is typed in the new folder's input.
    pub fn type_new_name(&mut self, text: String) {
        self.new_name = text;
    }

    /// The new folder's input, emptied once its folder is made.
    pub fn clear_new_name(&mut self) {
        self.new_name.clear();
    }

    /// The name of `path` that the rename input starts from and is compared with.
    fn own_name<'a>(&self, path: &'a str) -> &'a str {
        if self.account { path } else { name_of(path) }
    }

    /// The folder `path` is in; an account's folders are in none.
    fn folder_above<'a>(&self, path: &'a str) -> Option<&'a str> {
        if self.account { None } else { parent_of(path) }
    }

    /// Whether `name` has a slash where this vault takes none.
    fn has_bad_slash(&self, name: &str) -> bool {
        if self.account { name.starts_with('/') || name.ends_with('/') } else { name.contains('/') }
    }

    /// What the new folder's input holds, checked. A database's new folder goes to the top
    /// level.
    #[must_use]
    pub fn new_name_check(&self) -> RenameCheck {
        let name = self.new_name.trim();
        if name.is_empty() {
            RenameCheck::Empty
        } else if self.has_bad_slash(name) {
            RenameCheck::HasSlash
        } else if self.folders.iter().any(|other| !other.trashed && other.path == name) {
            RenameCheck::Taken
        } else {
            RenameCheck::Valid(name.to_owned())
        }
    }

    /// The write the Create button sends, when its input holds a valid name.
    #[must_use]
    pub fn create_write(&self) -> Option<FolderWrite> {
        let RenameCheck::Valid(name) = self.new_name_check() else { return None };
        Some(FolderWrite::Create { name })
    }

    /// Selects the folder at `index` of the list.
    pub fn select(&mut self, index: usize) {
        let Some(folder) = self.folders.get(index) else { return };
        let (path, trashed) = (folder.path.clone(), folder.trashed);
        self.select_path(&path, trashed);
    }

    /// Selects the folder at `path`, which the list may not hold yet; the next answer drops
    /// the selection if it never does.
    pub fn select_path(&mut self, path: &str, trashed: bool) {
        self.selected = Some((path.to_owned(), trashed));
        self.rename = self.own_name(path).to_owned();
        self.target = 0;
    }

    /// Selects nothing.
    pub fn deselect(&mut self) {
        self.selected = None;
        self.rename.clear();
        self.target = 0;
    }

    /// The selected folder.
    #[must_use]
    pub fn selected(&self) -> Option<&VaultFolder> {
        let (path, trashed) = self.selected.as_ref()?;
        self.folders.iter().find(|folder| folder.path == *path && folder.trashed == *trashed)
    }

    /// What the rename input holds now.
    #[must_use]
    pub fn rename_text(&self) -> &str {
        &self.rename
    }

    /// Takes in what is typed in the rename input.
    pub fn type_rename(&mut self, text: String) {
        self.rename = text;
    }

    /// Chooses the move target at `index` of [`FolderPanel::targets`].
    pub fn choose_target(&mut self, index: usize) {
        self.target = index;
    }

    /// What the rename input holds, checked.
    #[must_use]
    pub fn rename_check(&self) -> RenameCheck {
        let Some(folder) = self.selected().filter(|folder| !folder.trashed) else {
            return RenameCheck::Empty;
        };
        let name = self.rename.trim();
        if name.is_empty() {
            return RenameCheck::Empty;
        }
        if self.has_bad_slash(name) {
            return RenameCheck::HasSlash;
        }
        if name == self.own_name(&folder.path) {
            return RenameCheck::Unchanged;
        }
        // The agent compares names exactly, so a sibling that differs in case is no clash.
        let parent = self.folder_above(&folder.path);
        let taken = self.folders.iter().any(|other| {
            !other.trashed
                && other.path != folder.path
                && self.folder_above(&other.path) == parent
                && self.own_name(&other.path) == name
        });
        if taken {
            return RenameCheck::Taken;
        }
        RenameCheck::Valid(name.to_owned())
    }

    /// The places the selected folder may move to: the top level and each folder outside
    /// the recycle bin, but not the one it is in, itself, what is inside it, or a folder
    /// that already holds one of its name.
    #[must_use]
    pub fn targets(&self) -> Vec<MoveTarget> {
        let Some(folder) = self.selected().filter(|folder| !folder.trashed && !self.account) else {
            return Vec::new();
        };
        let (name, current) = (name_of(&folder.path), parent_of(&folder.path));
        let holds_name = |parent: Option<&str>| {
            self.folders.iter().any(|other| {
                !other.trashed
                    && other.path != folder.path
                    && parent_of(&other.path) == parent
                    && name_of(&other.path) == name
            })
        };
        let top = (current.is_some() && !holds_name(None))
            .then(|| MoveTarget { parent: None, label: tr!("Top level").to_owned() });
        let inside = self
            .folders
            .iter()
            .filter(|other| !other.trashed)
            .filter(|other| {
                other.path != folder.path
                    && !is_inside(&other.path, &folder.path)
                    && current != Some(other.path.as_str())
                    && !holds_name(Some(other.path.as_str()))
            })
            .map(|other| MoveTarget {
                parent: Some(other.path.clone()),
                label: other.path.clone(),
            });
        top.into_iter().chain(inside).collect()
    }

    /// The write the Rename button sends, when the input holds a valid name.
    #[must_use]
    pub fn rename_write(&self) -> Option<FolderWrite> {
        let folder = self.selected().filter(|folder| !folder.trashed)?;
        let RenameCheck::Valid(name) = self.rename_check() else { return None };
        Some(FolderWrite::Rename { folder: folder.path.clone(), name })
    }

    /// The write the Move button sends, when a target is chosen.
    #[must_use]
    pub fn move_write(&self) -> Option<FolderWrite> {
        let folder = self.selected().filter(|folder| !folder.trashed)?;
        let target = self.targets().into_iter().nth(self.target)?;
        Some(FolderWrite::Move { folder: folder.path.clone(), parent: target.parent })
    }

    /// The write the Remove button sends.
    #[must_use]
    pub fn remove_write(&self) -> Option<FolderWrite> {
        let folder = self.selected().filter(|folder| !folder.trashed)?;
        Some(FolderWrite::Remove { folder: folder.path.clone() })
    }

    /// The write the Restore button sends, for a folder in the recycle bin.
    #[must_use]
    pub fn restore_write(&self) -> Option<FolderWrite> {
        let folder = self.selected().filter(|folder| folder.trashed)?;
        Some(FolderWrite::Restore { folder: folder.path.clone() })
    }

    /// The write `action` sends for the selected folder, when it may be sent now: the
    /// listing is read, the agent takes the request, the model's `gates` are open, and the
    /// folder and what was typed fit the action.
    #[must_use]
    pub fn write_for(&self, action: FolderAction, gates: &FolderGates) -> Option<FolderWrite> {
        if !self.open
            || !gates.can_open
            || !gates.free
            || self.loading
            || !gates.takes.get(action.index()).copied().unwrap_or(false)
        {
            return None;
        }
        match action {
            FolderAction::Rename => self.rename_write(),
            FolderAction::Move => self.move_write(),
            FolderAction::Remove => self.remove_write(),
            FolderAction::Restore => self.restore_write(),
            FolderAction::Create => self.create_write(),
        }
    }

    /// Forgets the listing, the selection and what was outdated: the vault is out of reach
    /// or another one is shown, and its items go too. A write that waits stays, as a form's
    /// save does: its answer decides.
    pub fn forget(&mut self) {
        let writing = self.writing.take();
        *self = Self { writing, ..Self::default() };
    }

    /// Why a name with a slash in it is refused here.
    fn slash_words(&self) -> &'static str {
        if self.account {
            tr!("The name cannot start or end with a /.")
        } else {
            tr!("The name cannot contain a /: it is one name, not a path.")
        }
    }

    /// The write whose dialog is up.
    #[must_use]
    pub const fn writing(&self) -> Option<&FolderWriting> {
        self.writing.as_ref()
    }

    /// Notes the write whose dialog is up.
    pub fn write_started(&mut self, writing: FolderWriting) {
        self.writing = Some(writing);
    }

    /// The write ended or was withdrawn: it no longer waits.
    pub const fn write_ended(&mut self) -> Option<FolderWriting> {
        self.writing.take()
    }

    /// A folder write went through: the items on screen name folders by paths that may have
    /// changed, until they are read again.
    pub const fn outdate_items(&mut self) {
        self.items_outdated = true;
    }

    /// The items were read again (or the read failed): a form may open on them.
    pub const fn items_read(&mut self) {
        self.items_outdated = false;
    }

    /// The items on screen still carry the paths from before a folder write.
    #[must_use]
    pub const fn items_outdated(&self) -> bool {
        self.items_outdated
    }

    /// Whether the row of `path` shows its last name under the rows above it. A database's
    /// folders always do; an account's `Work/Mail` only when it has a folder `Work`.
    fn shown_as_a_tree(&self, path: &str) -> bool {
        !self.account
            || path
                .match_indices('/')
                .all(|(at, _)| self.folders.iter().any(|folder| folder.path == path[..at]))
    }

    /// What the window shows. `gates` is what the model allows now.
    #[must_use]
    pub fn view(&self, gates: &FolderGates) -> FoldersView {
        let selected = self.selected();
        let selected_index = selected.and_then(|chosen| {
            self.folders
                .iter()
                .position(|folder| folder.path == chosen.path && folder.trashed == chosen.trashed)
        });
        let rows = self
            .folders
            .iter()
            .map(|folder| (folder, self.shown_as_a_tree(&folder.path)))
            .map(|(folder, nested)| FolderRowView {
                name: if nested { name_of(&folder.path) } else { &folder.path }.to_owned(),
                path: folder.path.clone(),
                depth: if nested { folder.path.matches('/').count() } else { 0 },
                items: trn!(
                    "{count} item",
                    "{count} items",
                    u64::from(folder.items),
                    count = folder.items
                ),
                trashed: folder.trashed,
            })
            .collect();
        let check = self.rename_check();
        let targets = self.targets();
        let rename_problem = match check {
            RenameCheck::Empty if selected.is_some_and(|folder| !folder.trashed) => {
                tr!("The name cannot be empty.").to_owned()
            }
            RenameCheck::HasSlash => self.slash_words().to_owned(),
            RenameCheck::Taken => {
                tr!("Another folder in the same place already has this name.").to_owned()
            }
            _ => String::new(),
        };
        let new_name_problem = match self.new_name_check() {
            RenameCheck::HasSlash => self.slash_words().to_owned(),
            RenameCheck::Taken => {
                tr!("Another folder in the same place already has this name.").to_owned()
            }
            _ => String::new(),
        };
        let can = |action: FolderAction| self.write_for(action, gates).is_some();
        let movable = !self.account && selected.is_some_and(|folder| !folder.trashed);
        let move_note = if movable && targets.is_empty() {
            tr!("There is no other folder to move it to.").to_owned()
        } else {
            String::new()
        };
        FoldersView {
            offered: gates.can_open,
            open: self.open && gates.can_open,
            loading: self.loading,
            problem: self.problem.clone().unwrap_or_default(),
            empty_text: if self.loading || self.problem.is_some() || !self.folders.is_empty() {
                String::new()
            } else {
                if self.account {
                    tr!("This vault has no folders.")
                } else {
                    tr!("This database has no folders.")
                }
                .to_owned()
            },
            rows,
            selected: selected_index,
            selected_name: selected.map(|folder| folder.path.clone()).unwrap_or_default(),
            selected_trashed: selected.is_some_and(|folder| folder.trashed),
            rename_text: self.rename.clone(),
            rename_problem,
            can_rename: can(FolderAction::Rename),
            targets: targets.iter().map(|target| target.label.clone()).collect(),
            target: self.target.min(targets.len().saturating_sub(1)),
            can_move: can(FolderAction::Move),
            move_note,
            can_remove: can(FolderAction::Remove),
            remove_note: selected
                .filter(|folder| !folder.trashed)
                .map(|folder| {
                    if self.account {
                        kept_note(folder.items)
                    } else {
                        remove_note(folder.items, gates.deletes_for_good)
                    }
                })
                .unwrap_or_default(),
            account: self.account,
            new_name: self.new_name.clone(),
            new_name_problem,
            can_create: can(FolderAction::Create),
            can_restore: can(FolderAction::Restore),
            restore_note: selected
                .filter(|folder| folder.trashed)
                .map(|folder| {
                    trn!(
                        "In the recycle bin with {count} item. Restoring puts it back in the \
                         folder it was removed from.",
                        "In the recycle bin with {count} items. Restoring puts it back in the \
                         folder it was removed from.",
                        u64::from(folder.items),
                        count = folder.items
                    )
                })
                .unwrap_or_default(),
        }
    }
}

/// What removing an account's folder of `items` items does.
fn kept_note(items: u32) -> String {
    trn!(
        "Deletes the folder. Its {count} item stays, in no folder.",
        "Deletes the folder. Its {count} items stay, in no folder.",
        u64::from(items),
        count = items
    )
}

/// What a removal of a folder holding `items` does, before the agent's dialog asks.
fn remove_note(items: u32, for_good: bool) -> String {
    if for_good {
        trn!(
            "Deletes the folder and the {count} item in it for good: this database has no \
             recycle bin.",
            "Deletes the folder and the {count} items in it for good: this database has no \
             recycle bin.",
            u64::from(items),
            count = items
        )
    } else {
        trn!(
            "Moves the folder and the {count} item in it to the recycle bin, where this list \
             can restore it.",
            "Moves the folder and the {count} items in it to the recycle bin, where this list \
             can restore it.",
            u64::from(items),
            count = items
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(path: &str, items: u32, trashed: bool) -> VaultFolder {
        VaultFolder { path: path.to_owned(), items, trashed }
    }

    /// The folders of the fixture database: nested ones, an empty one, one in the bin.
    fn listing() -> Vec<VaultFolder> {
        vec![
            folder("Work/Servers", 2, false),
            folder("Work", 5, false),
            folder("Home", 0, false),
            folder("Work/Servers/Rack", 1, false),
            folder("Old", 3, true),
        ]
    }

    fn panel_on(path: &str) -> FolderPanel {
        let mut panel = FolderPanel::default();
        panel.open(None);
        panel.arrived(Ok(listing()));
        let index = panel
            .folders
            .iter()
            .position(|folder| folder.path == path && !folder.trashed)
            .unwrap_or_else(|| panic!("(folder {path}): expected it in the listing"));
        panel.select(index);
        panel
    }

    fn paths(panel: &FolderPanel) -> Vec<&str> {
        panel.folders.iter().map(|folder| folder.path.as_str()).collect()
    }

    fn labels(panel: &FolderPanel) -> Vec<String> {
        panel.targets().into_iter().map(|target| target.label).collect()
    }

    #[test]
    fn the_list_is_a_tree_with_the_folders_of_the_recycle_bin_last() {
        let mut panel = FolderPanel::default();
        panel.arrived(Ok(listing()));
        assert_eq!(
            paths(&panel),
            ["Home", "Work", "Work/Servers", "Work/Servers/Rack", "Old"],
            "(listing order): expected parents before their folders, the bin last"
        );
    }

    #[test]
    fn an_empty_folder_and_one_in_the_bin_are_rows_like_the_others() {
        let mut panel = FolderPanel::default();
        panel.arrived(Ok(listing()));
        let view = panel.view(&FolderGates { can_open: true, ..FolderGates::default() });
        let empty = &view.rows[0];
        assert_eq!((empty.path.as_str(), empty.items.as_str()), ("Home", "0 items"));
        let binned = view.rows.last().unwrap();
        assert!(binned.trashed, "(row {}): expected the recycle bin mark", binned.path);
        assert_eq!(view.rows[3].depth, 2, "(Work/Servers/Rack): expected the depth of its path");
    }

    #[test]
    fn rename_names_the_problem_before_anything_is_sent() {
        let mut panel = panel_on("Work/Servers");
        let cases = [
            ("Machines", RenameCheck::Valid("Machines".into())),
            ("  Machines  ", RenameCheck::Valid("Machines".into())),
            ("", RenameCheck::Empty),
            ("   ", RenameCheck::Empty),
            ("a/b", RenameCheck::HasSlash),
            ("/Machines", RenameCheck::HasSlash),
            ("Servers", RenameCheck::Unchanged),
            ("Servers ", RenameCheck::Unchanged),
        ];
        for (typed, expected) in cases {
            panel.type_rename(typed.to_owned());
            assert_eq!(
                panel.rename_check(),
                expected,
                "(rename input {typed:?}): expected {expected:?}"
            );
        }
        // A sibling of the same name, as the agent compares: exactly.
        let mut panel = panel_on("Home");
        panel.type_rename("Work".into());
        assert_eq!(panel.rename_check(), RenameCheck::Taken, "(Home renamed Work)");
        panel.type_rename("work".into());
        assert_eq!(
            panel.rename_check(),
            RenameCheck::Valid("work".into()),
            "(Home renamed work): the agent compares exactly"
        );
    }

    #[test]
    fn rename_starts_from_the_folders_own_name_and_sends_nothing_until_it_changes() {
        let mut panel = panel_on("Work/Servers");
        assert_eq!(panel.rename_text(), "Servers");
        assert_eq!(panel.rename_write(), None, "(untouched input): expected nothing to send");
        panel.type_rename("Machines".into());
        assert_eq!(
            panel.rename_write(),
            Some(FolderWrite::Rename { folder: "Work/Servers".into(), name: "Machines".into() })
        );
    }

    #[test]
    fn move_targets_leave_out_the_folder_its_descendants_and_where_it_is() {
        let panel = panel_on("Work/Servers");
        assert_eq!(
            labels(&panel),
            ["Top level", "Home"],
            "(targets of Work/Servers): expected the top level and Home; not itself, Rack, or \
             Work, which it is in"
        );
        let top = panel_on("Work");
        assert_eq!(
            labels(&top),
            ["Home"],
            "(targets of Work): expected no top level, where it is, and none of its own folders"
        );
    }

    #[test]
    fn a_target_that_holds_a_folder_of_the_same_name_is_not_offered() {
        let mut panel = FolderPanel::default();
        panel.open(None);
        panel.arrived(Ok(vec![
            folder("Home", 0, false),
            folder("Home/Servers", 0, false),
            folder("Work", 0, false),
            folder("Work/Servers", 0, false),
        ]));
        panel.select_path("Work/Servers", false);
        assert_eq!(
            labels(&panel),
            ["Top level", "Home/Servers"],
            "(targets of Work/Servers): expected not Home, which has a Servers already, but \
             the Servers inside it"
        );
        panel.arrived(Ok(vec![folder("Home/Servers", 0, false), folder("Servers", 0, false)]));
        panel.select_path("Home/Servers", false);
        assert_eq!(
            labels(&panel),
            ["Servers"],
            "(Home/Servers beside a top-level Servers): expected no top level, where the name is \
             taken, but the Servers folder itself"
        );
    }

    #[test]
    fn move_sends_the_chosen_target_and_the_top_level_as_no_parent() {
        let mut panel = panel_on("Work/Servers");
        panel.choose_target(0);
        assert_eq!(
            panel.move_write(),
            Some(FolderWrite::Move { folder: "Work/Servers".into(), parent: None })
        );
        panel.choose_target(1);
        assert_eq!(
            panel.move_write(),
            Some(FolderWrite::Move { folder: "Work/Servers".into(), parent: Some("Home".into()) })
        );
        panel.choose_target(7);
        assert_eq!(panel.move_write(), None, "(target 7 of 2): expected nothing to send");
    }

    #[test]
    fn a_folder_in_the_bin_offers_restore_only() {
        let mut panel = FolderPanel::default();
        panel.open(None);
        panel.arrived(Ok(listing()));
        panel.select(4);
        assert_eq!(panel.rename_write(), None);
        assert_eq!(panel.move_write(), None);
        assert_eq!(panel.remove_write(), None);
        assert_eq!(panel.restore_write(), Some(FolderWrite::Restore { folder: "Old".into() }));
        let gates =
            FolderGates { can_open: true, free: true, takes: [true; 5], ..Default::default() };
        let view = panel.view(&gates);
        assert!(
            view.can_restore && !view.can_rename && !view.can_move && !view.can_remove,
            "(Old in the bin): expected Restore alone | received: restore {} rename {} move {} \
             remove {}",
            view.can_restore,
            view.can_rename,
            view.can_move,
            view.can_remove
        );
    }

    #[test]
    fn a_folder_outside_the_bin_may_share_its_path_with_one_inside_it() {
        let mut panel = FolderPanel::default();
        panel.arrived(Ok(vec![folder("Old", 1, false), folder("Old", 3, true)]));
        panel.select(1);
        assert_eq!(panel.selected().map(|folder| folder.items), Some(3), "(bin's Old)");
        panel.select(0);
        assert_eq!(panel.selected().map(|folder| folder.items), Some(1), "(Old outside the bin)");
    }

    #[test]
    fn actions_are_off_while_the_gates_say_so() {
        let panel = panel_on("Work");
        let on = FolderGates { can_open: true, free: true, takes: [true; 5], ..Default::default() };
        let view = panel.view(&on);
        assert!(view.can_move && view.can_remove, "(free gates): expected Move and Remove on");
        let busy = FolderGates { free: false, ..on.clone() };
        let view = panel.view(&busy);
        assert!(
            !view.can_move && !view.can_remove && !view.can_rename,
            "(a write waits): expected every action off"
        );
        let without_remove = FolderGates { takes: [true, true, false, true, true], ..on };
        let view = panel.view(&without_remove);
        assert!(
            view.can_move && !view.can_remove,
            "(agent without vault-folder-remove): expected Remove off and Move on"
        );
    }

    #[test]
    fn the_selection_goes_when_the_next_listing_lacks_the_folder() {
        let mut panel = panel_on("Home");
        panel.arrived(Ok(vec![folder("Work", 5, false)]));
        assert!(panel.selected().is_none(), "(Home gone): expected no selection");
        assert_eq!(panel.rename_text(), "", "(Home gone): expected the rename input emptied");
    }

    #[test]
    fn closing_keeps_the_write_that_waits_and_drops_the_listing() {
        let mut panel = panel_on("Home");
        panel.write_started(FolderWriting {
            write: 3,
            action: FolderAction::Remove,
            folder: "Home".into(),
            for_good: false,
            keeps_items: false,
        });
        panel.outdate_items();
        panel.close();
        assert!(!panel.is_open() && panel.folders.is_empty());
        assert_eq!(panel.writing().map(|writing| writing.write), Some(3));
        assert!(panel.items_outdated(), "(closed): expected the items still outdated");
    }

    #[test]
    fn a_failed_read_says_why_and_lists_nothing() {
        let mut panel = FolderPanel::default();
        panel.open(None);
        panel.arrived(Err("Could not list the folders: the vault is locked.".into()));
        let view = panel.view(&FolderGates { can_open: true, ..Default::default() });
        assert_eq!(view.problem, "Could not list the folders: the vault is locked.");
        assert!(view.rows.is_empty() && view.empty_text.is_empty());
    }

    #[test]
    fn the_remove_note_says_which_way_it_goes() {
        let bin = remove_note(2, false);
        assert!(bin.contains("recycle bin") && bin.contains("2 items"), "(to the bin): {bin}");
        let gone = remove_note(1, true);
        assert!(gone.contains("for good") && gone.contains("1 item "), "(for good): {gone}");
    }

    #[test]
    fn the_wait_line_names_the_folder_and_the_action() {
        let writing = |action, for_good| FolderWriting {
            write: 1,
            action,
            folder: "Work/Servers".into(),
            for_good,
            keeps_items: false,
        };
        let cases = [
            (
                false,
                FolderAction::Rename,
                false,
                "Approve in the chaveiro dialog to rename the folder Work/Servers…",
            ),
            (
                true,
                FolderAction::Remove,
                true,
                "Type the master password in the chaveiro dialog to delete the folder Work/Servers for good…",
            ),
            (
                false,
                FolderAction::Remove,
                false,
                "Approve in the chaveiro dialog to move the folder Work/Servers to the recycle bin…",
            ),
        ];
        for (master, action, for_good, expected) in cases {
            assert_eq!(
                writing(action, for_good).wait_words(master),
                expected,
                "(wait line of {action:?}, master {master}, for good {for_good})"
            );
        }
    }

    fn account_panel(paths: &[&str]) -> FolderPanel {
        let mut panel = FolderPanel::default();
        panel.set_account(true);
        panel.open(None);
        panel.arrived(Ok(paths.iter().map(|path| folder(path, 2, false)).collect()));
        panel
    }

    #[test]
    fn an_accounts_folder_is_one_name_shown_as_a_tree_only_under_one_that_exists() {
        let panel = account_panel(&["Work", "Work/Mail", "Home/Bills"]);

        let view = panel.view(&FolderGates { can_open: true, ..FolderGates::default() });

        let rows: Vec<_> = view.rows.iter().map(|row| (row.name.as_str(), row.depth)).collect();
        assert_eq!(rows, [("Home/Bills", 0), ("Work", 0), ("Mail", 1)]);
    }

    #[test]
    fn an_accounts_folder_is_renamed_by_its_whole_name_and_is_not_moved() {
        let mut panel = account_panel(&["Work", "Work/Mail"]);
        panel.select_path("Work/Mail", false);

        assert_eq!(panel.rename_text(), "Work/Mail");
        assert!(panel.targets().is_empty());
        panel.type_rename("Work/Letters".into());
        assert_eq!(
            panel.rename_write(),
            Some(FolderWrite::Rename { folder: "Work/Mail".into(), name: "Work/Letters".into() })
        );
        panel.type_rename("Work/".into());
        assert_eq!(panel.rename_check(), RenameCheck::HasSlash);
    }

    #[test]
    fn a_new_folder_is_sent_only_with_a_name_no_folder_has() {
        let mut panel = account_panel(&["Work"]);

        for refused in ["", " ", "Work", "/Home"] {
            panel.type_new_name(refused.into());
            assert_eq!(panel.create_write(), None, "({refused:?})");
        }
        panel.type_new_name(" Home/Bills ".into());

        assert_eq!(panel.create_write(), Some(FolderWrite::Create { name: "Home/Bills".into() }));
    }
}
