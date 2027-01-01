// SPDX-License-Identifier: GPL-3.0-or-later

//! The folders of a vault, listed and changed over the control channel: `vault-folders`,
//! `vault-folder-create`, `vault-folder-rename`, `vault-folder-move`, `vault-folder-remove`
//! and `vault-folder-restore`.
//!
//! In a KeePass database a folder is a group. In a Bitwarden account it is only a name: it
//! has no parent and no trash, so a move and a restore are refused, a name may hold slashes,
//! which clients show as a tree, and removing a folder deletes it and keeps its items. A change goes through the same write path an item's does: the vault
//! has to be unlocked and writable, the network and source gates apply, the user is asked
//! in a dialog that names the folder, the write is recorded in the audit log as a write
//! (the subject the folder's path), and the file is saved under the rule of the module
//! `keepass::write`: a change that touches what another program saved meanwhile is refused.
//!
//! A folder is named as `vault folder list` shows it, by its path (`Work/Servers`) or by
//! its id. The folders' names are all a request or an answer holds: no secret.

use std::collections::BTreeSet;

use chaveiro_core::audit::WritePurpose;
use chaveiro_core::config::KeySource as ConfiguredSource;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultFolder, VaultFolderWritten, VaultKind};
use chaveiro_vault::model::ItemType;

use super::commands::{logged_out, open_vault, unlock};
use super::items::{Refusal, shown_name};
use super::write::{
    Recheck, SeenDeletion, Target, WriteRecords, approve_about, check_deletes_as_shown,
    check_keepass, check_unlocked, write_approved,
};
use super::{
    Deletion, FOLDER_CHANGES, FolderListing, FolderWrite, PlannedWrite, VaultSshKey, VaultState,
    selects,
};
use crate::control::{Caller, count};
use crate::daemon::{DaemonState, OpenVault};

/// What a request asks to do to a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wanted<'a> {
    /// Give the folder another name.
    Rename { folder: &'a str, name: &'a str },
    /// Put the folder in another folder, or at the top level for `None`.
    Move { folder: &'a str, parent: Option<&'a str> },
    /// Move the folder to the recycle bin, or delete it when the database has none.
    Remove { folder: &'a str },
    /// Bring the folder back from the recycle bin.
    Restore { folder: &'a str },
}

impl Wanted<'_> {
    /// The folder as the request names it.
    const fn folder(&self) -> &str {
        match self {
            Self::Rename { folder, .. }
            | Self::Move { folder, .. }
            | Self::Remove { folder }
            | Self::Restore { folder } => folder,
        }
    }

    /// The command's words, for the messages that say what was asked.
    const fn operation(&self) -> &'static str {
        match self {
            Self::Rename { .. } => "vault folder rename",
            Self::Move { .. } => "vault folder move",
            Self::Remove { .. } => "vault folder remove",
            Self::Restore { .. } => "vault folder restore",
        }
    }

    /// What the audit log records as the purpose. `deletes_for_good` is whether a removal
    /// deletes in this database, as the dialog says.
    const fn purpose(&self, deletes_for_good: bool) -> WritePurpose<'static> {
        match self {
            Self::Rename { .. } => WritePurpose::RenameFolder,
            Self::Move { .. } => WritePurpose::MoveFolder,
            Self::Remove { .. } if deletes_for_good => WritePurpose::DeleteFolder,
            Self::Remove { .. } => WritePurpose::TrashFolder,
            Self::Restore { .. } => WritePurpose::RestoreFolder,
        }
    }
}

/// Answers `vault-folders`: the folders of the database, those in the recycle bin last.
/// A locked vault is unlocked first when `prompt` allows a dialog, as for a list of items.
pub(crate) fn list(
    state: &DaemonState,
    caller: &Caller<'_>,
    prompt: bool,
) -> Result<Vec<VaultFolder>, ControlError> {
    let vault = open_vault(state, caller)?;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "list its folders")),
        VaultState::Locked { .. } if !prompt => {
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to list its folders without asking \
                     | received: locked",
                    vault.source
                ),
            ));
        }
        VaultState::Locked { .. } => {
            unlock(state, caller)?;
        }
        VaultState::Unlocked { .. } => {}
    }
    let listings = vault
        .service
        .folders()
        .map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    Ok(listings
        .iter()
        .map(|folder| VaultFolder {
            path: folder.path.join("/"),
            items: count(items_under(&listings, &folder.id)),
            trashed: folder.trashed,
        })
        .collect())
}

/// Answers `vault-folder-create`.
pub(crate) fn create(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    parent: Option<&str>,
) -> Result<VaultFolderWritten, ControlError> {
    const OPERATION: &str = "vault folder create";
    let vault = open_vault(state, caller)?;
    let records = WriteRecords { state, caller };
    let refuse = |target: &Target, refusal: Refusal| records.refused(target, refusal);
    let asked = Target {
        name: name.to_owned(),
        id: None,
        purpose: WritePurpose::CreateFolder.to_string(),
        reprompt: false,
    };
    check_unlocked(vault).map_err(|refusal| refuse(&asked, refusal))?;
    let listings = vault.service.folders().map_err(|error| {
        refuse(&asked, Refusal::new("unavailable", format!("({OPERATION}): {error}")))
    })?;
    let server = vault.kind != VaultKind::Keepass;
    if server && parent.is_some() {
        check_keepass(vault, OPERATION, &FOLDER_CHANGES)
            .map_err(|refusal| refuse(&asked, refusal))?;
    }
    let parent = parent
        .map(|parent| find_parent(&listings, parent, OPERATION))
        .transpose()
        .map_err(|refusal| refuse(&asked, refusal))?;
    let path = parent
        .map_or_else(|| name.to_owned(), |parent| format!("{}/{name}", parent.path.join("/")));
    let target = Target { name: path.clone(), ..asked };
    check_name(OPERATION, &path, name, server).map_err(|refusal| refuse(&target, refusal))?;
    let parent = parent.map(|parent| parent.id.as_str());
    if listings
        .iter()
        .any(|other| !other.trashed && other.parent.as_deref() == parent && other.name == name)
    {
        return Err(refuse(&target, name_taken(OPERATION, &path, name, "in the same folder")));
    }

    let subject = prompt::Subject::VaultFolder { folder: path.clone() };
    let action = prompt::Action::CreateFolder;
    let approval = approve_about(state, vault, caller, OPERATION, action, subject, &target)?;
    let write = PlannedWrite::Folder(FolderWrite::Create { name, parent });
    let written = write_approved(vault, &write, Recheck::Skipped);
    let written = records.settled(vault, OPERATION, &target, approval, written)?;
    records.allowed(&target, approval);
    Ok(VaultFolderWritten {
        folder: path.clone(),
        now_at: Some(path),
        items: 0,
        deleted_for_good: false,
        items_kept: false,
        sync_problem: written.sync_problem,
    })
}

/// Refuses a name no folder can have. A slash separates the groups of a path, so only an
/// account's folder, which has no groups, may hold one.
fn check_name(operation: &str, path: &str, name: &str, server: bool) -> Result<(), Refusal> {
    let slashed =
        if server { name.starts_with('/') || name.ends_with('/') } else { name.contains('/') };
    if !name.trim().is_empty() && !slashed {
        return Ok(());
    }
    let slashes = if server {
        "neither starts nor ends with a slash"
    } else {
        "holds no slash, since a slash separates the groups of a path"
    };
    Err(Refusal::new(
        "invalid-folder-name",
        format!(
            "({operation} {path:?}): expected a name that is not empty and {slashes} | received: \
             {name:?}"
        ),
    ))
}

fn name_taken(operation: &str, path: &str, name: &str, under: &str) -> Refusal {
    Refusal::new(
        "name-taken",
        format!(
            "({operation} {path:?}): expected a name no folder {under} has | received: \
             {name:?}, which one has; choose another name"
        ),
    )
}

/// Answers `vault-folder-rename`.
pub(crate) fn rename(
    state: &DaemonState,
    caller: &Caller<'_>,
    folder: &str,
    name: &str,
) -> Result<VaultFolderWritten, ControlError> {
    carry_out(state, caller, &Wanted::Rename { folder, name })
}

/// Answers `vault-folder-move`.
pub(crate) fn move_into(
    state: &DaemonState,
    caller: &Caller<'_>,
    folder: &str,
    parent: Option<&str>,
) -> Result<VaultFolderWritten, ControlError> {
    carry_out(state, caller, &Wanted::Move { folder, parent })
}

/// Answers `vault-folder-remove`.
pub(crate) fn remove(
    state: &DaemonState,
    caller: &Caller<'_>,
    folder: &str,
) -> Result<VaultFolderWritten, ControlError> {
    carry_out(state, caller, &Wanted::Remove { folder })
}

/// Answers `vault-folder-restore`.
pub(crate) fn restore(
    state: &DaemonState,
    caller: &Caller<'_>,
    folder: &str,
) -> Result<VaultFolderWritten, ControlError> {
    carry_out(state, caller, &Wanted::Restore { folder })
}

fn carry_out(
    state: &DaemonState,
    caller: &Caller<'_>,
    wanted: &Wanted<'_>,
) -> Result<VaultFolderWritten, ControlError> {
    let vault = open_vault(state, caller)?;
    let server = vault.kind != VaultKind::Keepass;
    let removes = matches!(wanted, Wanted::Remove { .. });
    // Asked once, before the dialog and the audit record, so the dialog, the log and the
    // answer say the same thing. `false` while the vault is locked, when no dialog follows.
    // An account has no trash: its folder is deleted, and no item with it.
    let deletes_for_good = removes && (server || vault.service.trash_deletes_for_good());
    let records = WriteRecords { state, caller };
    let refuse = |target: &Target, refusal: Refusal| records.refused(target, refusal);
    // The folder as the request names it, until it is found.
    let asked = Target {
        name: wanted.folder().to_owned(),
        id: None,
        purpose: wanted.purpose(deletes_for_good).to_string(),
        reprompt: false,
    };
    if matches!(wanted, Wanted::Move { .. } | Wanted::Restore { .. }) {
        check_keepass(vault, wanted.operation(), &FOLDER_CHANGES)
            .map_err(|refusal| refuse(&asked, refusal))?;
    }
    check_unlocked(vault).map_err(|refusal| refuse(&asked, refusal))?;

    let listings = vault.service.folders().map_err(|error| {
        refuse(&asked, Refusal::new("unavailable", format!("({}): {error}", wanted.operation())))
    })?;
    let found = find_folder(&listings, wanted).map_err(|refusal| refuse(&asked, refusal))?.clone();
    let target = Target {
        name: found.path.join("/"),
        id: Some(found.id.clone()),
        purpose: asked.purpose,
        reprompt: false,
    };
    // `None` for the top level, else the folder a move goes into.
    let parent = match wanted {
        Wanted::Move { parent: Some(asked_parent), .. } => Some(
            find_parent(&listings, asked_parent, wanted.operation())
                .map_err(|refusal| refuse(&target, refusal))?
                .clone(),
        ),
        _ => None,
    };
    check_change(wanted, &listings, &found, parent.as_ref(), server)
        .map_err(|refusal| refuse(&target, refusal))?;
    let items = count(items_under(&listings, &found.id));
    // What a removal takes, to compare with what it would take when it is written.
    let shown = if removes {
        // An account's items stay where they are served from; only their folder goes.
        if !server {
            check_no_entry_names(state, vault, &listings, &found)
                .map_err(|refusal| refuse(&target, refusal))?;
        }
        Some(contents_of(vault, &listings, &found.id).map_err(|refusal| refuse(&target, refusal))?)
    } else {
        None
    };
    // A delete for good leaves nothing to restore: what it takes is compared too.
    let seen = (deletes_for_good && !server)
        .then(|| SeenDeletion::take(vault, wanted.operation(), Deletion::Folder(&found.id)))
        .transpose()
        .map_err(|refusal| refuse(&target, refusal))?;

    let action = match wanted {
        Wanted::Rename { name, .. } => prompt::Action::RenameFolder { to: (*name).to_owned() },
        Wanted::Move { .. } => {
            prompt::Action::MoveFolder { into: parent.as_ref().map(|parent| parent.path.join("/")) }
        }
        Wanted::Remove { .. } if server => prompt::Action::DeleteFolderKeepingItems { items },
        Wanted::Remove { .. } if deletes_for_good => prompt::Action::DeleteFolder { items },
        Wanted::Remove { .. } => prompt::Action::TrashFolder { items },
        Wanted::Restore { .. } => prompt::Action::RestoreFolder { items },
    };
    let subject = prompt::Subject::VaultFolder { folder: target.name.clone() };
    let approval =
        approve_about(state, vault, caller, wanted.operation(), action, subject, &target)?;

    let id = found.id.as_str();
    let write = match wanted {
        Wanted::Rename { name, .. } => FolderWrite::Rename { id, name },
        Wanted::Move { .. } => {
            FolderWrite::Move { id, parent: parent.as_ref().map(|parent| parent.id.as_str()) }
        }
        Wanted::Remove { .. } => FolderWrite::Remove { id },
        Wanted::Restore { .. } => FolderWrite::Restore { id },
    };
    // The database may be changed and read again while the dialog is open: a removal takes
    // only what the user approved, in the way they approved it.
    let unchanged = |shown: &FolderContents| {
        let removal = format!("{} {:?}", wanted.operation(), target.name);
        let listings = vault.service.folders().map_err(|error| format!("({removal}): {error}"))?;
        let Some(now) = listings
            .iter()
            .find(|folder| folder.id == found.id && !folder.trashed && folder.path == found.path)
        else {
            return Err(format!(
                "({removal}): expected the folder where the dialog showed it | received: \
                 renamed, moved or removed meanwhile; nothing was removed, run the command again"
            ));
        };
        if !server {
            check_deletes_as_shown(vault, wanted.operation(), &target.name, deletes_for_good)?;
        }
        let contents =
            contents_of(vault, &listings, &found.id).map_err(|refusal| refusal.error.message)?;
        if contents != *shown {
            return Err(format!(
                "({removal}): expected the folder as the dialog showed it, {items} item(s) | \
                 received: {} item(s) now, or other ones; nothing was removed, run it again to \
                 see what it holds",
                contents.count
            ));
        }
        if !server {
            check_no_entry_names(state, vault, &listings, now)
                .map_err(|refusal| refusal.error.message)?;
        }
        seen.as_ref().map_or(Ok(()), |seen| seen.check_unchanged(vault, wanted.operation()))
    };
    let removal = shown.as_ref().map(|shown| move || unchanged(shown));
    let recheck = removal.as_ref().map_or(Recheck::Skipped, |removal| Recheck::Unchanged(removal));
    let written = write_approved(vault, &PlannedWrite::Folder(write), recheck);
    let written = records.settled(vault, wanted.operation(), &target, approval, written)?;
    // A removed or restored folder takes SSH key items out of or into service.
    state.rebuild_keys();
    // Where the folder is now, as the file the write left says: a restore goes back to the
    // folder it came from, which the request did not name.
    let now_at = vault
        .service
        .folders()
        .ok()
        .and_then(|after| after.into_iter().find(|folder| folder.id == found.id))
        .map(|folder| folder.path.join("/"));
    records.allowed(&target, approval);
    Ok(VaultFolderWritten {
        folder: target.name,
        now_at,
        items,
        deleted_for_good: deletes_for_good && !server,
        items_kept: server && removes,
        sync_problem: written.sync_problem,
    })
}

/// The folder `wanted` names, among those a write of that kind may take: a restore looks
/// among the folders in the recycle bin only, every other write outside it.
///
/// # Errors
/// [`Refusal`] for no folder of that name, for a name that more than one has, or for a folder
/// that is not changed.
fn find_folder<'a>(
    listings: &'a [FolderListing],
    wanted: &Wanted<'_>,
) -> Result<&'a FolderListing, Refusal> {
    let in_bin = matches!(wanted, Wanted::Restore { .. });
    let operation = wanted.operation();
    let asked = wanted.folder();
    match name_matches(listings, asked, in_bin).as_slice() {
        [one] => changeable(operation, asked, one),
        [] if name_matches(listings, asked, !in_bin).is_empty() => Err(Refusal::new(
            "folder-not-found",
            format!(
                "({operation} {asked:?}): expected a folder of the database | received: none; \
                 `chaveiro vault folder list` shows them"
            ),
        )),
        [] if in_bin => Err(Refusal::new(
            "folder-not-trashed",
            format!(
                "({operation} {asked:?}): expected a folder in the recycle bin | received: one \
                 outside it"
            ),
        )),
        [] => Err(Refusal::new(
            "folder-trashed",
            format!(
                "({operation} {asked:?}): expected a folder outside the recycle bin | received: \
                 one in it; `chaveiro vault folder restore` brings it back first"
            ),
        )),
        several => Err(ambiguous(operation, asked, several)),
    }
}

/// The folder a move goes into, named as a folder to change is, outside the bin.
fn find_parent<'a>(
    listings: &'a [FolderListing],
    asked: &str,
    operation: &str,
) -> Result<&'a FolderListing, Refusal> {
    match name_matches(listings, asked, false).as_slice() {
        [one] => changeable(operation, asked, one),
        [] => Err(Refusal::new(
            "folder-not-found",
            format!(
                "({operation} into {asked:?}): expected a folder of the database outside the \
                 recycle bin | received: none; `chaveiro vault folder list` shows them"
            ),
        )),
        several => Err(ambiguous(operation, asked, several)),
    }
}

/// `folder`, which `asked` names, when it takes a change: one without an id of its own is
/// refused before the dialog, as the file would refuse it after.
pub(super) fn changeable<'a>(
    operation: &str,
    asked: &str,
    folder: &'a FolderListing,
) -> Result<&'a FolderListing, Refusal> {
    match &folder.change_refusal {
        Some(reason) => {
            Err(Refusal::new("invalid-folder", format!("({operation} {asked:?}): {reason}")))
        }
        None => Ok(folder),
    }
}

pub(super) fn ambiguous(operation: &str, asked: &str, several: &[&FolderListing]) -> Refusal {
    let ids: Vec<&str> = several.iter().map(|folder| folder.id.as_str()).collect();
    Refusal::new(
        "ambiguous-folder",
        format!(
            "({operation} {asked:?}): expected a name that one folder has | received: {} \
             folders with it; name one by its id: {}",
            several.len(),
            ids.join(", ")
        ),
    )
}

/// The folders in the bin, or outside it, that `asked` names: an id, else a path, matched
/// exactly, and in any case only when nothing matches exactly. One slash at either end is
/// ignored, as it is for an item's folder.
pub(super) fn name_matches<'a>(
    listings: &'a [FolderListing],
    asked: &str,
    in_bin: bool,
) -> Vec<&'a FolderListing> {
    let among = || listings.iter().filter(|folder| folder.trashed == in_bin);
    let by_id: Vec<_> = among().filter(|folder| folder.id.eq_ignore_ascii_case(asked)).collect();
    if !by_id.is_empty() {
        return by_id;
    }
    let trimmed = asked.strip_prefix('/').unwrap_or(asked);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let exact: Vec<_> = among().filter(|folder| folder.path.join("/") == trimmed).collect();
    if !exact.is_empty() {
        return exact;
    }
    let lowercase = trimmed.to_lowercase();
    among().filter(|folder| folder.path.join("/").to_lowercase() == lowercase).collect()
}

/// Refuses a change the file would refuse after the dialog, or take for no change, before
/// the user is asked.
fn check_change(
    wanted: &Wanted<'_>,
    listings: &[FolderListing],
    found: &FolderListing,
    parent: Option<&FolderListing>,
    server: bool,
) -> Result<(), Refusal> {
    let operation = wanted.operation();
    let path = found.path.join("/");
    // A folder the same name is in: paths name folders, so two of one name below one
    // folder could no longer be told apart.
    let taken = |name: &str, under: Option<&str>| {
        listings.iter().find(|other| {
            !other.trashed
                && other.id != found.id
                && other.parent.as_deref() == under
                && other.name == name
        })
    };
    match wanted {
        Wanted::Rename { name, .. } => {
            check_name(operation, &path, name, server)?;
            if *name == found.name {
                return Err(nothing_to_change(operation, &path, "the name it has"));
            }
            if taken(name, found.parent.as_deref()).is_some() {
                return Err(name_taken(operation, &path, name, "in the same folder"));
            }
        }
        Wanted::Move { .. } => {
            let into = parent.map(|parent| parent.id.as_str());
            if into == found.parent.as_deref() {
                return Err(nothing_to_change(operation, &path, "the folder it is in"));
            }
            if let Some(parent) = parent
                && (parent.id == found.id || is_under(listings, &parent.id, &found.id))
            {
                return Err(Refusal::new(
                    "invalid-folder",
                    format!(
                        "({operation} {path:?}): expected a folder outside the one moved | \
                         received: {:?}, the folder itself or one in it",
                        parent.path.join("/")
                    ),
                ));
            }
            if taken(&found.name, into).is_some() {
                return Err(name_taken(
                    operation,
                    &path,
                    &found.name,
                    "in the folder it goes into",
                ));
            }
        }
        Wanted::Remove { .. } | Wanted::Restore { .. } => {}
    }
    Ok(())
}

fn nothing_to_change(operation: &str, path: &str, received: &str) -> Refusal {
    Refusal::new(
        "nothing-to-change",
        format!("({operation} {path:?}): expected a change to the folder | received: {received}"),
    )
}

/// Whether folder `id` is below folder `ancestor`, at any depth.
fn is_under(listings: &[FolderListing], id: &str, ancestor: &str) -> bool {
    let mut current = listings.iter().find(|folder| folder.id == id);
    // Bounded by the number of folders, in case a file's groups loop.
    for _ in 0..=listings.len() {
        let Some(folder) = current else { return false };
        match folder.parent.as_deref() {
            Some(parent) if parent == ancestor => return true,
            Some(parent) => current = listings.iter().find(|other| other.id == parent),
            None => return false,
        }
    }
    false
}

/// The items in folder `id` and in every folder below it.
fn items_under(listings: &[FolderListing], id: &str) -> usize {
    listings
        .iter()
        .filter(|folder| folder.id == id || is_under(listings, &folder.id, id))
        .map(|folder| folder.items)
        .sum()
}

/// What a removal of a folder takes. Two folders can have one path, which is all an item
/// names its folder by, so the count the folders give is compared with the ids.
#[derive(Debug, PartialEq, Eq)]
struct FolderContents {
    /// The items in the folder and those below it, as the dialog counts them.
    count: usize,
    /// The ids of the items listed under their paths.
    items: BTreeSet<String>,
}

/// The paths of folder `id` and of every folder below it, as an item names its folder.
fn paths_under(listings: &[FolderListing], id: &str) -> Vec<String> {
    listings
        .iter()
        .filter(|folder| folder.id == id || is_under(listings, &folder.id, id))
        .map(|folder| folder.path.join("/"))
        .collect()
}

/// Reads what folder `id` holds.
fn contents_of(
    vault: &OpenVault,
    listings: &[FolderListing],
    id: &str,
) -> Result<FolderContents, Refusal> {
    let paths = paths_under(listings, id);
    let items = vault
        .service
        .items()
        .map_err(|error| Refusal::new("unavailable", format!("(vault folder remove): {error}")))?
        .into_iter()
        .filter(|item| item.folder.as_ref().is_some_and(|folder| paths.contains(folder)))
        .map(|item| item.id)
        .collect();
    Ok(FolderContents { count: items_under(listings, id), items })
}

/// Refuses removing a folder that holds an SSH key item a `[keys.<name>]` entry of this
/// vault names: the removal takes the key out of service, and the entry, with the tighter
/// policy it sets, would name nothing. The user changes the entry first, as for an item
/// that is renamed or moved to another vault.
fn check_no_entry_names(
    state: &DaemonState,
    vault: &OpenVault,
    listings: &[FolderListing],
    found: &FolderListing,
) -> Result<(), Refusal> {
    let config = state.config_in_effect();
    if config.keys.is_empty() {
        return Ok(());
    }
    // An item names its folder by the path of its group, as the listing does.
    let paths = paths_under(listings, &found.id);
    let items = vault
        .service
        .items()
        .map_err(|error| Refusal::new("unavailable", format!("(vault folder remove): {error}")))?;
    for item in items.iter().filter(|item| item.item_type == ItemType::SshKey) {
        if !item.folder.as_ref().is_some_and(|folder| paths.contains(folder)) {
            continue;
        }
        // Matched as the key loader matches an entry to an item, the fingerprint taken from
        // the public key itself.
        let listed = VaultSshKey {
            id: item.id.clone(),
            name: item.name.clone(),
            public_key: item.public_key.clone(),
            policy: None,
        };
        let entry = config.keys.iter().find(|key| {
            let ConfiguredSource::Vault { selector, .. } = &key.source else { return false };
            key.source.is_held_by_vault(&vault.name) && selects(selector, &listed)
        });
        if let Some(entry) = entry {
            return Err(Refusal::new(
                "named-by-entry",
                format!(
                    "(vault folder remove {:?}): expected a folder with no SSH key item a \
                     configured key names | received: [keys.{}] names {:?}, which it holds; \
                     change or remove that entry first, then run the command again",
                    found.path.join("/"),
                    entry.name,
                    shown_name(item)
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(
        id: &str,
        parent: Option<&str>,
        path: &[&str],
        items: usize,
        trashed: bool,
    ) -> FolderListing {
        FolderListing {
            id: id.to_owned(),
            parent: parent.map(str::to_owned),
            name: path.last().copied().unwrap_or_default().to_owned(),
            path: path.iter().map(|part| (*part).to_owned()).collect(),
            items,
            trashed,
            change_refusal: None,
        }
    }

    /// `Work` (1 item) with `Work/Servers` (2) with `Work/Servers/Rack` (4), `Home` (0),
    /// and `Old` (8) in the bin.
    fn tree() -> Vec<FolderListing> {
        vec![
            folder("work", None, &["Work"], 1, false),
            folder("servers", Some("work"), &["Work", "Servers"], 2, false),
            folder("rack", Some("servers"), &["Work", "Servers", "Rack"], 4, false),
            folder("home", None, &["Home"], 0, false),
            folder("old", None, &["Old"], 8, true),
        ]
    }

    fn ids(found: &[&FolderListing]) -> Vec<String> {
        found.iter().map(|folder| folder.id.clone()).collect()
    }

    #[test]
    fn a_folder_is_named_by_id_then_by_exact_path_then_by_path_in_any_case() {
        let tree = tree();

        assert_eq!(ids(&name_matches(&tree, "servers", false)), ["servers"], "id");
        assert_eq!(ids(&name_matches(&tree, "SERVERS", false)), ["servers"], "id, in any case");
        // A path names every folder from the top: the last part alone names none.
        assert!(name_matches(&tree, "Work/Rack", false).is_empty());
        assert!(name_matches(&tree, "Servers/Rack", false).is_empty());
        assert_eq!(ids(&name_matches(&tree, "Work/Servers", false)), ["servers"]);
        assert_eq!(ids(&name_matches(&tree, "/Work/Servers/", false)), ["servers"], "one slash");
        assert_eq!(ids(&name_matches(&tree, "work/SERVERS", false)), ["servers"], "other case");
    }

    #[test]
    fn a_folder_in_the_bin_is_found_only_when_the_bin_is_asked() {
        let tree = tree();

        assert_eq!(ids(&name_matches(&tree, "Old", true)), ["old"]);
        assert!(name_matches(&tree, "Old", false).is_empty());
        assert!(name_matches(&tree, "Home", true).is_empty());
    }

    #[test]
    fn a_path_two_folders_have_is_ambiguous_unless_one_matches_exactly() {
        // Ids that no path equals, as real ones are.
        let tree = vec![
            folder("a1", None, &["Home"], 0, false),
            folder("a2", None, &["Home"], 0, false),
            folder("a3", None, &["HOME"], 0, false),
        ];

        assert_eq!(ids(&name_matches(&tree, "Home", false)), ["a1", "a2"]);
        assert_eq!(ids(&name_matches(&tree, "HOME", false)), ["a3"], "exact first");
        let refusal = find_folder(&tree, &Wanted::Remove { folder: "Home" }).unwrap_err();
        assert_eq!(refusal.reason, "ambiguous-folder");
        assert!(
            refusal.error.message.ends_with("name one by its id: a1, a2"),
            "(message): received: {}",
            refusal.error.message
        );
    }

    #[test]
    fn a_write_looks_among_the_folders_it_may_take_and_says_when_the_other_side_has_it() {
        let tree = tree();
        let reason = |wanted: Wanted<'_>| find_folder(&tree, &wanted).err().map(|r| r.reason);

        assert_eq!(reason(Wanted::Remove { folder: "Work" }), None);
        assert_eq!(reason(Wanted::Restore { folder: "Old" }), None);
        assert_eq!(reason(Wanted::Restore { folder: "Work" }), Some("folder-not-trashed"));
        assert_eq!(reason(Wanted::Remove { folder: "Old" }), Some("folder-trashed"));
        assert_eq!(reason(Wanted::Remove { folder: "Nowhere" }), Some("folder-not-found"));
        assert_eq!(reason(Wanted::Restore { folder: "Nowhere" }), Some("folder-not-found"));
    }

    #[test]
    fn a_folder_is_under_every_folder_above_it_and_no_other() {
        let tree = tree();

        assert!(is_under(&tree, "rack", "servers"));
        assert!(is_under(&tree, "rack", "work"));
        assert!(!is_under(&tree, "work", "rack"), "a parent is not under its child");
        assert!(!is_under(&tree, "work", "work"), "a folder is not under itself");
        assert!(!is_under(&tree, "home", "work"));
        assert!(!is_under(&tree, "nowhere", "work"));
    }

    #[test]
    fn a_folders_items_are_those_of_its_subfolders_too() {
        let tree = tree();

        assert_eq!(items_under(&tree, "work"), 7);
        assert_eq!(items_under(&tree, "servers"), 6);
        assert_eq!(items_under(&tree, "rack"), 4);
        assert_eq!(items_under(&tree, "home"), 0);
        assert_eq!(items_under(&tree, "old"), 8);
    }

    #[test]
    fn a_looping_parent_chain_ends_instead_of_hanging() {
        // A file no client wrote: two folders each the other's parent.
        let looped = vec![
            folder("one", Some("two"), &["One"], 1, false),
            folder("two", Some("one"), &["Two"], 1, false),
        ];

        assert!(!is_under(&looped, "one", "elsewhere"));
    }

    #[test]
    fn a_change_that_the_file_would_refuse_or_take_for_none_is_refused_first() {
        let tree = tree();
        let found = |id: &str| tree.iter().find(|folder| folder.id == id).unwrap();
        let reason = |wanted: Wanted<'_>, id: &str, parent: Option<&str>| {
            check_change(&wanted, &tree, found(id), parent.map(found), false)
                .err()
                .map(|r| r.reason)
        };

        assert_eq!(reason(Wanted::Rename { folder: "", name: "Renamed" }, "home", None), None);
        assert_eq!(
            reason(Wanted::Rename { folder: "", name: "Work" }, "home", None),
            Some("name-taken")
        );
        assert_eq!(
            reason(Wanted::Rename { folder: "", name: "a/b" }, "home", None),
            Some("invalid-folder-name")
        );
        assert_eq!(
            reason(Wanted::Rename { folder: "", name: "Home" }, "home", None),
            Some("nothing-to-change")
        );
        // Home under Work: no `Home` there.
        assert_eq!(reason(Wanted::Move { folder: "", parent: None }, "home", Some("work")), None);
        assert_eq!(
            reason(Wanted::Move { folder: "", parent: None }, "work", Some("rack")),
            Some("invalid-folder")
        );
        assert_eq!(reason(Wanted::Remove { folder: "" }, "work", None), None);
        assert_eq!(reason(Wanted::Restore { folder: "" }, "old", None), None);
    }
}
