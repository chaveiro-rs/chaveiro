// SPDX-License-Identifier: GPL-3.0-or-later

//! The folders of a fixture: what `vault-folders` lists and the requests that change them,
//! answered as the agent answers them. An account's folders are only names: they take no
//! move and no restore, and removing one keeps its items.
//!
//! A scenario's `folders.json` names the folders outside the recycle bin in document order
//! (`live`, the empty ones too) and the ones in the bin. An item's folder that the list
//! lacks is added when the scenario opens, with the folders above it. A write changes the
//! folders and the folder of every item below them in memory, and shows in the next
//! `vault-folders` and `vault-items`.
//!
//! The checks run in the agent's order and give its reasons: the kind of the vault, then
//! whether it is unlocked, then the folder, then the change, then the dialog. A folder
//! whose path `fixture.json` lists in `write_conflicts` fails after the dialog, as when the
//! file changed under the agent. Only group names pass through here, never a secret.

use chaveiro_core::audit::WritePurpose;
use chaveiro_proto::{
    AuditAction, AuditEvent, AuditOutcome, ErrorCode, Response, VaultFolder, VaultFolderWritten,
    VaultItem, VaultKind, VaultState,
};
use serde::Deserialize;

use super::{FixtureDaemon, FixtureState, refusal_for};
use crate::daemon::{DaemonError, Withdrawal};

/// The folders of a database: those outside the recycle bin and those in it.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct FolderTree {
    /// The paths of the folders outside the bin, parents before their subfolders.
    live: Vec<String>,
    /// The folders in the bin, the order they went in.
    bin: Vec<BinnedFolder>,
}

/// A folder in the recycle bin.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BinnedFolder {
    /// Its path below the bin: the name it had where it was.
    path: String,
    /// The folder it was removed from; `None` for the top level.
    restores_to: Option<String>,
    /// How many items the listing says it holds. For a folder this file names it is a
    /// number only; one the session removed brings back the items it held.
    items: u32,
    /// The folders it held, below the bin, itself first. Empty for a folder of the file.
    #[serde(skip)]
    held_folders: Vec<String>,
    /// The items it held, their folders below the bin.
    #[serde(skip)]
    held_items: Vec<VaultItem>,
}

impl FolderTree {
    /// Adds the folder of each of `items` and the folders above it that the list lacks.
    pub(super) fn include_folders_of(&mut self, items: &[VaultItem]) {
        for item in items {
            let Some(folder) = item.folder.as_deref().filter(|folder| !folder.is_empty()) else {
                continue;
            };
            let mut path = String::new();
            for name in folder.split('/') {
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(name);
                if !self.live.contains(&path) {
                    self.live.push(path.clone());
                }
            }
        }
    }

    /// How many folders the recycle bin holds, those it holds inside them included.
    pub(super) fn bin_count(&self) -> usize {
        self.bin.iter().map(|binned| binned.held_folders.len().max(1)).sum()
    }

    /// Deletes everything in the recycle bin for good.
    pub(super) fn empty_bin(&mut self) {
        self.bin.clear();
    }

    /// What `vault-folders` answers: the live folders with the items below each, then the
    /// ones in the bin.
    fn listed(&self, items: &[VaultItem]) -> Vec<VaultFolder> {
        let live = self.live.iter().map(|path| VaultFolder {
            path: path.clone(),
            items: count_items(items, path),
            trashed: false,
        });
        let binned = self.bin.iter().map(|binned| VaultFolder {
            path: binned.path.clone(),
            items: binned.items,
            trashed: true,
        });
        live.chain(binned).collect()
    }
}

/// A change to a folder, as the four requests ask for it.
#[derive(Debug, Clone, Copy)]
pub(super) enum FolderChange<'a> {
    Create { name: &'a str },
    Rename { folder: &'a str, name: &'a str },
    Move { folder: &'a str, parent: Option<&'a str> },
    Remove { folder: &'a str },
    Restore { folder: &'a str },
}

impl FolderChange<'_> {
    /// The operation an error and the dialog name, as the agent names it.
    const fn operation(&self) -> &'static str {
        match self {
            Self::Create { .. } => "vault folder create",
            Self::Rename { .. } => "vault folder rename",
            Self::Move { .. } => "vault folder move",
            Self::Remove { .. } => "vault folder remove",
            Self::Restore { .. } => "vault folder restore",
        }
    }

    /// What the audit log records as the purpose.
    const fn purpose(&self, deletes_for_good: bool) -> WritePurpose<'static> {
        match self {
            Self::Create { .. } => WritePurpose::CreateFolder,
            Self::Rename { .. } => WritePurpose::RenameFolder,
            Self::Move { .. } => WritePurpose::MoveFolder,
            Self::Remove { .. } if deletes_for_good => WritePurpose::DeleteFolder,
            Self::Remove { .. } => WritePurpose::TrashFolder,
            Self::Restore { .. } => WritePurpose::RestoreFolder,
        }
    }

    const fn folder(&self) -> &str {
        match self {
            Self::Create { name } => name,
            Self::Rename { folder, .. }
            | Self::Move { folder, .. }
            | Self::Remove { folder }
            | Self::Restore { folder } => folder,
        }
    }
}

/// A change that passed the checks, ready for the dialog.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    /// The folder's path as the listing gives it (below the bin for a restore).
    path: String,
    /// How many items are in it and below it.
    items: u32,
    /// Its place in the bin, for a restore.
    bin_index: Option<usize>,
    /// Where a rename or a move puts it.
    goes_to: Option<String>,
}

/// The last name of `path`.
fn name_of(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// The path above `path`; `None` at the top level.
fn parent_of(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(parent, _)| parent)
}

fn joined(parent: Option<&str>, name: &str) -> String {
    parent.map_or_else(|| name.to_owned(), |parent| format!("{parent}/{name}"))
}

/// Whether `path` is `folder` or below it.
fn is_within(path: &str, folder: &str) -> bool {
    path == folder || path.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'))
}

/// `path` with its start `from` replaced by `to`; `None` when `path` is not within `from`.
fn rebased(path: &str, from: &str, to: &str) -> Option<String> {
    is_within(path, from).then(|| format!("{to}{}", &path[from.len()..]))
}

fn count_items(items: &[VaultItem], folder: &str) -> u32 {
    let held = items
        .iter()
        .filter(|item| item.folder.as_deref().is_some_and(|path| is_within(path, folder)))
        .count();
    u32::try_from(held).unwrap_or(u32::MAX)
}

/// The indices of the paths that `asked` names: an exact match, else one in any case. One
/// slash at either end is ignored.
fn matching(paths: &[&str], asked: &str) -> Vec<usize> {
    let trimmed = asked.strip_prefix('/').unwrap_or(asked);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let indices_where = |same: &dyn Fn(&str) -> bool| -> Vec<usize> {
        paths.iter().enumerate().filter(|(_, path)| same(path)).map(|(index, _)| index).collect()
    };
    let exact = indices_where(&|path| path == trimmed);
    if !exact.is_empty() {
        return exact;
    }
    let lowercase = trimmed.to_lowercase();
    indices_where(&|path| path.to_lowercase() == lowercase)
}

/// The refusal for a folder the database does not have.
fn not_found(operation: &str, asked: &str) -> DaemonError {
    failed(
        "folder-not-found",
        format!(
            "({operation} {asked:?}): expected a folder of the database | received: none; \
             `chaveiro vault folder list` shows them"
        ),
    )
}

fn failed(reason: &str, message: String) -> DaemonError {
    refusal_for(ErrorCode::Failed, reason, message)
}

fn ambiguous(operation: &str, asked: &str, several: usize) -> DaemonError {
    failed(
        "ambiguous-folder",
        format!(
            "({operation} {asked:?}): expected a name that one folder has | received: {several} \
             folders with it"
        ),
    )
}

fn nothing_to_change(operation: &str, path: &str, received: &str) -> DaemonError {
    failed(
        "nothing-to-change",
        format!("({operation} {path:?}): expected a change to the folder | received: {received}"),
    )
}

/// Checks `wanted` against the folders, as the agent checks a change before it asks.
fn plan(
    tree: &FolderTree,
    items: &[VaultItem],
    wanted: &FolderChange<'_>,
    account: bool,
) -> Result<Plan, DaemonError> {
    let operation = wanted.operation();
    let asked = wanted.folder();
    if let FolderChange::Create { name } = wanted {
        check_name(operation, name, name, account)?;
        if tree.live.iter().any(|path| path == name) {
            return Err(name_taken(operation, name, name, "in the same folder"));
        }
        return Ok(Plan {
            path: (*name).to_owned(),
            items: 0,
            bin_index: None,
            goes_to: Some((*name).to_owned()),
        });
    }
    let live: Vec<&str> = tree.live.iter().map(String::as_str).collect();
    let bin: Vec<&str> = tree.bin.iter().map(|binned| binned.path.as_str()).collect();
    let in_bin = matches!(wanted, FolderChange::Restore { .. });
    let (searched, other) = if in_bin { (&bin, &live) } else { (&live, &bin) };
    let found = match matching(searched, asked).as_slice() {
        [one] => *one,
        [] if matching(other, asked).is_empty() => return Err(not_found(operation, asked)),
        [] if in_bin => {
            return Err(failed(
                "folder-not-trashed",
                format!(
                    "({operation} {asked:?}): expected a folder in the recycle bin | received: \
                     one outside it"
                ),
            ));
        }
        [] => {
            return Err(failed(
                "folder-trashed",
                format!(
                    "({operation} {asked:?}): expected a folder outside the recycle bin | \
                     received: one in it; `chaveiro vault folder restore` brings it back first"
                ),
            ));
        }
        several => return Err(ambiguous(operation, asked, several.len())),
    };
    if in_bin {
        let binned = tree.bin.get(found).ok_or_else(|| not_found(operation, asked))?;
        return Ok(Plan {
            path: binned.path.clone(),
            items: binned.items,
            bin_index: Some(found),
            goes_to: None,
        });
    }
    let path = live.get(found).copied().ok_or_else(|| not_found(operation, asked))?;
    // An account's folder is one name, in no other folder.
    let name = if account { path } else { name_of(path) };
    let parent = if account { None } else { parent_of(path) };
    // Paths name folders, so two of one name below one folder could no longer be told apart.
    let taken = |name: &str, under: Option<&str>| {
        live.iter().any(|other| {
            *other != path
                && if account {
                    *other == name
                } else {
                    parent_of(other) == under && name_of(other) == name
                }
        })
    };
    let goes_to = match wanted {
        FolderChange::Rename { name: new, .. } => {
            check_name(operation, path, new, account)?;
            if *new == name {
                return Err(nothing_to_change(operation, path, "the name it has"));
            }
            if taken(new, parent) {
                return Err(name_taken(operation, path, new, "in the same folder"));
            }
            Some(joined(parent, new))
        }
        FolderChange::Move { parent: into, .. } => {
            let into = match into {
                Some(asked_parent) => match matching(&live, asked_parent).as_slice() {
                    [one] => Some(
                        live.get(*one)
                            .copied()
                            .ok_or_else(|| not_found(operation, asked_parent))?,
                    ),
                    [] => {
                        return Err(failed(
                            "folder-not-found",
                            format!(
                                "({operation} into {asked_parent:?}): expected a folder of the \
                                 database outside the recycle bin | received: none"
                            ),
                        ));
                    }
                    several => {
                        return Err(ambiguous(operation, asked_parent, several.len()));
                    }
                },
                None => None,
            };
            if into == parent {
                return Err(nothing_to_change(operation, path, "the folder it is in"));
            }
            if into.is_some_and(|into| is_within(into, path)) {
                return Err(failed(
                    "invalid-folder",
                    format!(
                        "({operation} {path:?}): expected a folder outside the one moved | \
                         received: {:?}, the folder itself or one in it",
                        into.unwrap_or_default()
                    ),
                ));
            }
            if taken(name, into) {
                return Err(name_taken(operation, path, name, "in the folder it goes into"));
            }
            Some(joined(into, name))
        }
        FolderChange::Create { .. }
        | FolderChange::Remove { .. }
        | FolderChange::Restore { .. } => None,
    };
    let held = if account {
        let own = items.iter().filter(|item| item.folder.as_deref() == Some(path)).count();
        u32::try_from(own).unwrap_or(u32::MAX)
    } else {
        count_items(items, path)
    };
    Ok(Plan { path: path.to_owned(), items: held, bin_index: None, goes_to })
}

/// Refuses a name no folder can have, as the agent does.
fn check_name(operation: &str, path: &str, name: &str, account: bool) -> Result<(), DaemonError> {
    let slashed =
        if account { name.starts_with('/') || name.ends_with('/') } else { name.contains('/') };
    if !name.trim().is_empty() && !slashed {
        return Ok(());
    }
    let slashes = if account {
        "neither starts nor ends with a slash"
    } else {
        "holds no slash, since a slash separates the groups of a path"
    };
    Err(failed(
        "invalid-folder-name",
        format!(
            "({operation} {path:?}): expected a name that is not empty and {slashes} | received: \
             {name:?}"
        ),
    ))
}

fn name_taken(operation: &str, path: &str, name: &str, under: &str) -> DaemonError {
    failed(
        "name-taken",
        format!(
            "({operation} {path:?}): expected a name no folder {under} has | received: \
             {name:?}, which one has; choose another name"
        ),
    )
}

impl FixtureState {
    /// Makes the change `plan` describes. Returns where the folder is now: `None` for one
    /// the removal deleted.
    fn change_folders(
        &mut self,
        plan: &Plan,
        wanted: &FolderChange<'_>,
        deletes_for_good: bool,
    ) -> Option<String> {
        match wanted {
            FolderChange::Create { .. } => {
                self.folders.live.push(plan.path.clone());
                plan.goes_to.clone()
            }
            FolderChange::Rename { .. } | FolderChange::Move { .. } => {
                let to = plan.goes_to.as_deref()?;
                self.rebase_folders(&plan.path, to);
                Some(to.to_owned())
            }
            FolderChange::Remove { .. } => {
                self.remove_folder(plan, deletes_for_good);
                (!deletes_for_good).then(|| name_of(&plan.path).to_owned())
            }
            FolderChange::Restore { .. } => plan.bin_index.map(|at| self.restore_folder(at)),
        }
    }

    /// [`FixtureState::change_folders`] for an account, whose folders are names of their own.
    fn change_account_folders(&mut self, plan: &Plan, wanted: &FolderChange<'_>) -> Option<String> {
        if matches!(wanted, FolderChange::Create { .. }) {
            self.folders.live.push(plan.path.clone());
            return plan.goes_to.clone();
        }
        let to = plan.goes_to.clone();
        match &to {
            Some(to) => {
                for path in self.folders.live.iter_mut().filter(|path| **path == plan.path) {
                    to.clone_into(path);
                }
            }
            None => self.folders.live.retain(|path| *path != plan.path),
        }
        for item in self.items.iter_mut().chain(&mut self.trash) {
            if item.folder.as_deref() == Some(plan.path.as_str()) {
                item.folder.clone_from(&to);
            }
        }
        to
    }

    /// Moves the folder `from` and everything below it to the path `to`.
    fn rebase_folders(&mut self, from: &str, to: &str) {
        for path in &mut self.folders.live {
            if let Some(new) = rebased(path, from, to) {
                *path = new;
            }
        }
        for item in self.items.iter_mut().chain(&mut self.trash) {
            if let Some(new) = item.folder.as_deref().and_then(|folder| rebased(folder, from, to)) {
                item.folder = Some(new);
            }
        }
    }

    /// Takes the folder and its items out of the live folders: into the bin, or for good.
    fn remove_folder(&mut self, plan: &Plan, deletes_for_good: bool) {
        let below_bin = name_of(&plan.path).to_owned();
        let held_folders: Vec<String> = self
            .folders
            .live
            .iter()
            .filter_map(|path| rebased(path, &plan.path, &below_bin))
            .collect();
        self.folders.live.retain(|path| !is_within(path, &plan.path));
        let (mut held_items, kept): (Vec<VaultItem>, Vec<VaultItem>) =
            std::mem::take(&mut self.items).into_iter().partition(|item| {
                item.folder.as_deref().is_some_and(|folder| is_within(folder, &plan.path))
            });
        self.items = kept;
        if deletes_for_good {
            return;
        }
        for item in &mut held_items {
            item.folder =
                item.folder.as_deref().and_then(|folder| rebased(folder, &plan.path, &below_bin));
        }
        self.folders.bin.push(BinnedFolder {
            path: below_bin,
            restores_to: parent_of(&plan.path).map(str::to_owned),
            items: plan.items,
            held_folders,
            held_items,
        });
    }

    /// Brings the binned folder at `at` back to the folder it came from, else the top
    /// level. Returns its path.
    fn restore_folder(&mut self, at: usize) -> String {
        let binned = self.folders.bin.remove(at);
        let parent = binned
            .restores_to
            .as_deref()
            .filter(|parent| self.folders.live.iter().any(|live| live == parent));
        let now_at = joined(parent, &binned.path);
        let folders = if binned.held_folders.is_empty() {
            vec![binned.path.clone()]
        } else {
            binned.held_folders
        };
        for folder in folders {
            if let Some(new) = rebased(&folder, &binned.path, &now_at) {
                self.folders.live.push(new);
            }
        }
        for mut item in binned.held_items {
            item.folder =
                item.folder.as_deref().and_then(|folder| rebased(folder, &binned.path, &now_at));
            self.items.push(item);
        }
        now_at
    }
}

impl FixtureDaemon {
    /// Refuses a vault that is not a KeePass database, as the agent does.
    fn require_keepass(&self, operation: &str) -> Result<chaveiro_proto::VaultStatus, DaemonError> {
        let vault = self.vault_status()?;
        if vault.kind == VaultKind::Keepass {
            return Ok(vault);
        }
        Err(failed(
            "not-a-keepass-database",
            format!(
                "({operation}): expected a KeePass database, whose folders are groups | \
                 received: vault {:?}, a Bitwarden account; its folders are changed in the web \
                 vault",
                vault.server
            ),
        ))
    }

    /// Answers `vault-folders`.
    pub(super) fn list_folders(&self) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "list its folders")?;
        let state = self.state();
        Ok(Response::VaultFolders { folders: state.folders.listed(&state.items) })
    }

    /// Answers a change to a folder: the checks, the dialog, then the change in memory.
    pub(super) fn write_folder(
        &self,
        wanted: &FolderChange<'_>,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        let operation = wanted.operation();
        let vault = self.vault_status()?;
        let account = vault.kind != VaultKind::Keepass;
        if matches!(wanted, FolderChange::Move { .. } | FolderChange::Restore { .. }) {
            self.require_keepass(operation)?;
        }
        self.require_state(VaultState::Unlocked, "write to it")?;
        let removes = matches!(wanted, FolderChange::Remove { .. });
        let deletes_for_good = account || vault.trash_deletes_for_good;
        let purpose = wanted.purpose(deletes_for_good).to_string();
        let planned = {
            let state = self.state();
            plan(&state.folders, &state.items, wanted, account)?
        };
        self.ask_in_dialog(operation, &purpose, &planned.path, withdrawal)?;
        if self.scenario.write_conflicts.contains(&planned.path) {
            self.record_audit(AuditEvent {
                subject: Some(planned.path.clone()),
                purpose: Some(purpose.clone()),
                reason: Some("conflict".to_owned()),
                approval: Some("confirm".to_owned()),
                ..AuditEvent::new(AuditAction::Write, AuditOutcome::Failed)
            });
            return Err(failed(
                "conflict",
                format!(
                    "({operation}): expected the database as this device last read it | \
                     received: a newer one; nothing was written; `chaveiro vault sync` brings \
                     the newer one, then run the command again"
                ),
            ));
        }
        let now_at = if account {
            self.state().change_account_folders(&planned, wanted)
        } else {
            self.state().change_folders(&planned, wanted, deletes_for_good)
        };
        self.publish_vault(chaveiro_proto::VaultChange::Replaced);
        self.record_audit(AuditEvent {
            subject: Some(planned.path.clone()),
            purpose: Some(purpose),
            approval: Some("confirm".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Allowed)
        });
        Ok(Response::VaultFolderWritten(VaultFolderWritten {
            folder: planned.path,
            now_at,
            items: planned.items,
            deleted_for_good: deletes_for_good && removes && !account,
            items_kept: account && removes,
            sync_problem: self.scenario.sync_problem.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use chaveiro_proto::{Request, VaultFolder};

    use super::super::Scenario;
    use super::*;
    use crate::daemon::Daemon;

    /// The `keepass` scenario with dialogs that answer at once.
    fn keepass_daemon(adjust: impl FnOnce(&mut Scenario)) -> FixtureDaemon {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass");
        FixtureDaemon::with_scenario(&directory, |scenario| {
            scenario.dialog_ms = 0;
            adjust(scenario);
        })
        .unwrap_or_else(|message| {
            panic!("(fixture keepass): expected it to open | received: {message}")
        })
    }

    fn listed(daemon: &FixtureDaemon) -> Vec<(String, u32, bool)> {
        match daemon.call(&Request::VaultFolders { prompt: false }) {
            Ok(Response::VaultFolders { folders }) => folders
                .into_iter()
                .map(|VaultFolder { path, items, trashed }| (path, items, trashed))
                .collect(),
            other => panic!("(vault-folders): expected the folders | received: {other:?}"),
        }
    }

    fn written(daemon: &FixtureDaemon, request: &Request) -> VaultFolderWritten {
        match daemon.call(request) {
            Ok(Response::VaultFolderWritten(written)) => written,
            other => {
                panic!("({}): expected a written folder | received: {other:?}", request.name())
            }
        }
    }

    /// The reason of the refusal `request` gets.
    fn refused_with(daemon: &FixtureDaemon, request: &Request) -> String {
        match daemon.call(request) {
            Err(DaemonError::Refused(error)) => error.reason.unwrap_or_default(),
            other => panic!("({}): expected a refusal | received: {other:?}", request.name()),
        }
    }

    fn rename(folder: &str, name: &str) -> Request {
        Request::VaultFolderRename { folder: folder.into(), name: name.into() }
    }

    fn move_to(folder: &str, parent: Option<&str>) -> Request {
        Request::VaultFolderMove { folder: folder.into(), parent: parent.map(str::to_owned) }
    }

    fn item_folders(daemon: &FixtureDaemon) -> Vec<Option<String>> {
        match daemon.call(&Request::VaultItems { search: None, prompt: false }) {
            Ok(Response::VaultItems { items }) => {
                items.into_iter().map(|item| item.folder).collect()
            }
            other => panic!("(vault-items): expected items | received: {other:?}"),
        }
    }

    #[test]
    fn the_listing_has_empty_folders_and_the_bin_last() {
        let folders = listed(&keepass_daemon(|_| {}));
        assert_eq!(
            folders,
            vec![
                ("Work".to_owned(), 5, false),
                ("Work/Reports".to_owned(), 0, false),
                ("Home".to_owned(), 0, false),
                ("Archive".to_owned(), 0, false),
                ("Old projects".to_owned(), 2, true),
            ],
            "(vault-folders): expected live folders with their counts, then the bin's"
        );
    }

    #[test]
    fn a_bitwarden_vault_takes_no_move_or_restore_and_keeps_the_items_of_a_removed_folder() {
        let daemon = FixtureDaemon::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("vault"),
        )
        .unwrap_or_else(|message| panic!("(fixture vault): expected it to open | {message}"));
        for request in
            [move_to("Work", None), Request::VaultFolderRestore { folder: "Work".into() }]
        {
            assert_eq!(
                refused_with(&daemon, &request),
                "not-a-keepass-database",
                "({}): expected the agent's reason for a Bitwarden account",
                request.name()
            );
        }

        let made = written(
            &daemon,
            &Request::VaultFolderCreate { name: "Bills/Home".into(), parent: None },
        );
        let renamed = written(&daemon, &rename("Bills/Home", "Bills/House"));
        let removed =
            written(&daemon, &Request::VaultFolderRemove { folder: "Bills/House".into() });

        assert_eq!(made.now_at.as_deref(), Some("Bills/Home"));
        assert_eq!(renamed.now_at.as_deref(), Some("Bills/House"));
        assert_eq!((removed.items_kept, removed.deleted_for_good), (true, false));
    }

    #[test]
    fn a_rename_changes_the_folder_its_subfolders_and_its_items() {
        let daemon = keepass_daemon(|_| {});
        let done = written(&daemon, &rename("Work", "Job"));
        assert_eq!(
            (done.folder.as_str(), done.now_at.as_deref(), done.items, done.deleted_for_good),
            ("Work", Some("Job"), 5, false),
            "(rename): expected the new path and the count of the subtree"
        );
        let paths: Vec<String> = listed(&daemon).into_iter().map(|(path, ..)| path).collect();
        assert!(
            paths.contains(&"Job".to_owned()) && paths.contains(&"Job/Reports".to_owned()),
            "(vault-folders): expected Job and Job/Reports | received: {paths:?}"
        );
        assert!(
            item_folders(&daemon).iter().all(|folder| folder.as_deref() == Some("Job")),
            "(vault-items): expected every item in Job | received: {:?}",
            item_folders(&daemon)
        );
    }

    #[test]
    fn a_move_goes_into_a_folder_or_to_the_top_level() {
        let daemon = keepass_daemon(|_| {});
        let into = written(&daemon, &move_to("Archive", Some("Work")));
        assert_eq!(into.now_at.as_deref(), Some("Work/Archive"), "(move into a folder)");
        let out = written(&daemon, &move_to("Work/Reports", None));
        assert_eq!(out.now_at.as_deref(), Some("Reports"), "(move to the top level)");
    }

    #[test]
    fn a_removal_goes_to_the_bin_and_a_restore_brings_the_items_back() {
        let daemon = keepass_daemon(|_| {});
        let removed = written(&daemon, &Request::VaultFolderRemove { folder: "Work".into() });
        assert_eq!(
            (removed.now_at.as_deref(), removed.items, removed.deleted_for_good),
            (Some("Work"), 5, false),
            "(remove): expected the bin's path and the count of the subtree"
        );
        assert!(item_folders(&daemon).is_empty(), "(vault-items): expected the items gone with it");
        let folders = listed(&daemon);
        assert!(
            folders.contains(&("Work".to_owned(), 5, true))
                && !folders.contains(&("Work".to_owned(), 5, false)),
            "(vault-folders): expected Work in the bin only | received: {folders:?}"
        );
        let restored = written(&daemon, &Request::VaultFolderRestore { folder: "Work".into() });
        assert_eq!(restored.now_at.as_deref(), Some("Work"), "(restore): expected its old place");
        assert_eq!(item_folders(&daemon).len(), 5, "(vault-items): expected the items back");
    }

    #[test]
    fn a_restore_goes_back_to_the_folder_the_folder_came_from() {
        let daemon = keepass_daemon(|_| {});
        let restored =
            written(&daemon, &Request::VaultFolderRestore { folder: "Old projects".into() });
        assert_eq!(
            (restored.now_at.as_deref(), restored.items),
            (Some("Work/Old projects"), 2),
            "(restore): expected the folder it was removed from, with the bin's count"
        );
    }

    #[test]
    fn a_database_without_a_bin_deletes_for_good() {
        let daemon = keepass_daemon(|scenario| scenario.trash_deletes_for_good = true);
        let removed = written(&daemon, &Request::VaultFolderRemove { folder: "Work".into() });
        assert_eq!(
            (removed.now_at, removed.deleted_for_good),
            (None, true),
            "(remove): expected no path and the deletion said"
        );
        assert!(
            listed(&daemon).iter().all(|(path, _, trashed)| *trashed || path != "Work"),
            "(vault-folders): expected Work gone and nothing new in the bin"
        );
    }

    #[test]
    fn the_agents_refusals_come_with_its_reasons() {
        let daemon = keepass_daemon(|_| {});
        let refusals = [
            (rename("Work", ""), "invalid-folder-name"),
            (rename("Work", "a/b"), "invalid-folder-name"),
            (rename("Work", "Work"), "nothing-to-change"),
            (rename("Archive", "Home"), "name-taken"),
            (move_to("Work", None), "nothing-to-change"),
            (move_to("Work", Some("Work/Reports")), "invalid-folder"),
            (move_to("Work", Some("Work")), "invalid-folder"),
            (move_to("Archive", Some("Nowhere")), "folder-not-found"),
            (rename("Nowhere", "Job"), "folder-not-found"),
            (Request::VaultFolderRemove { folder: "Old projects".into() }, "folder-trashed"),
            (Request::VaultFolderRestore { folder: "Work".into() }, "folder-not-trashed"),
            (Request::VaultFolderRestore { folder: "Nowhere".into() }, "folder-not-found"),
        ];
        for (request, reason) in refusals {
            assert_eq!(
                refused_with(&daemon, &request),
                reason,
                "({request:?}): expected the agent's reason"
            );
        }
        assert_eq!(
            listed(&daemon).len(),
            5,
            "(vault-folders): expected a refusal to change nothing"
        );
    }

    #[test]
    fn a_move_into_a_folder_that_has_the_name_is_refused() {
        let daemon = keepass_daemon(|_| {});
        // The top level may hold a "Reports" while Work holds one too; Work cannot take it.
        written(&daemon, &rename("Archive", "Reports"));
        assert_eq!(
            refused_with(&daemon, &move_to("Reports", Some("Work"))),
            "name-taken",
            "(move): expected Work/Reports to clash"
        );
    }

    #[test]
    fn a_folder_the_scenario_calls_a_conflict_fails_after_the_dialog_and_changes_nothing() {
        let daemon = keepass_daemon(|scenario| scenario.write_conflicts = vec!["Work".to_owned()]);
        let Err(DaemonError::Refused(error)) = daemon.call(&rename("Work", "Job")) else {
            panic!("(rename): expected a conflict");
        };
        assert_eq!(error.reason.as_deref(), Some("conflict"));
        assert!(
            error.message.contains("nothing was written"),
            "(message): expected the agent's wording | received: {:?}",
            error.message
        );
        assert_eq!(listed(&daemon)[0].0, "Work", "(vault-folders): expected the name unchanged");
    }

    #[test]
    fn a_denied_dialog_changes_nothing() {
        let daemon = keepass_daemon(|scenario| scenario.write_answers = vec!["deny".to_owned()]);
        assert_eq!(refused_with(&daemon, &rename("Work", "Job")), "user-denied");
        assert_eq!(listed(&daemon)[0].0, "Work", "(vault-folders): expected the name unchanged");
    }

    #[test]
    fn a_locked_vault_lists_and_writes_nothing() {
        let directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass-locked");
        let daemon = FixtureDaemon::open(&directory)
            .unwrap_or_else(|message| panic!("(fixture keepass-locked): {message}"));
        for request in [Request::VaultFolders { prompt: false }, rename("Work", "Job")] {
            assert_eq!(
                refused_with(&daemon, &request),
                "",
                "({}): expected the locked refusal, which carries no reason",
                request.name()
            );
        }
    }

    #[test]
    fn a_source_that_cannot_write_refuses_the_four_writes_and_lists_the_folders() {
        let directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass-read-only");
        let daemon = FixtureDaemon::open(&directory)
            .unwrap_or_else(|message| panic!("(fixture keepass-read-only): {message}"));
        assert_eq!(listed(&daemon).len(), 5, "(vault-folders): expected the list to stay readable");
        assert_eq!(
            refused_with(&daemon, &rename("Work", "Job")),
            "read-only-vault",
            "(rename): expected the source's refusal"
        );
    }

    #[test]
    fn matching_takes_an_exact_path_before_one_in_another_case() {
        let paths = ["Work", "work", "Work/Bank"];
        assert_eq!(matching(&paths, "work"), vec![1], "(exact)");
        assert_eq!(matching(&paths, "/Work/"), vec![0], "(a slash at either end)");
        assert_eq!(matching(&paths, "WORK"), vec![0, 1], "(in any case: both)");
        assert!(matching(&paths, "Bank").is_empty(), "(a name without its path)");
    }

    #[test]
    fn rebased_moves_only_what_is_within() {
        assert_eq!(rebased("Work/Bank", "Work", "Job").as_deref(), Some("Job/Bank"));
        assert_eq!(rebased("Work", "Work", "Job").as_deref(), Some("Job"));
        assert_eq!(rebased("Workshop", "Work", "Job"), None, "(a longer name is not below)");
    }

    #[test]
    fn folders_of_items_join_the_list_with_the_folders_above_them() {
        let mut tree = FolderTree { live: vec!["Home".to_owned()], bin: Vec::new() };
        let item = |folder: &str| VaultItem {
            id: "1".into(),
            name: "n".into(),
            item_type: chaveiro_proto::VaultItemType::Login,
            subtitle: None,
            uris: Vec::new(),
            favorite: false,
            folder: Some(folder.to_owned()),
            filled_fields: None,
            custom_fields: None,
            edit_refusal: None,
            trash_refusal: None,
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            attachments: Vec::new(),
        };
        tree.include_folders_of(&[item("Home/Bills"), item("Shop/Wishes/Gifts"), item("")]);
        assert_eq!(
            tree.live,
            ["Home", "Home/Bills", "Shop", "Shop/Wishes", "Shop/Wishes/Gifts"],
            "(folders): expected the ancestors added once, parents first"
        );
    }
}
