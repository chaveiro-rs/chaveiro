// SPDX-License-Identifier: GPL-3.0-or-later

//! Writing to the vault: what happened to an item, a folder, a history or the trash.

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::{tr, trn};
use chaveiro_proto::{VaultFolderWritten, VaultHistoryWritten, VaultTrashEmptied, VaultWritten};

use super::{command_word, in_vault, push_sync_problem, short_item_id};

/// What a write did, for [`vault_written`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// `vault add`, of the kind of item named.
    Created(&'static str),
    /// `vault edit`.
    Edited,
    /// `vault rm`.
    Trashed,
    /// `vault restore`.
    Restored,
}

/// `chaveiro vault add`, `edit`, `rm` and `restore`. `generated` when the password was
/// made here: it is not printed, and `vault get` reads it back.
#[must_use]
pub fn vault_written(
    written: Written,
    answer: &VaultWritten,
    generated: bool,
    chosen: Option<&str>,
) -> String {
    let short_id = short_item_id(&answer.item_id);
    let item = &without_disguises(&answer.item);
    let mut text = match written {
        Written::Created(kind) => tr!(
            "Saved the new {kind} {item} ({short_id}).",
            kind = kind,
            item = item,
            short_id = short_id
        ),
        Written::Edited => {
            tr!("Saved the changes to {item} ({short_id}).", item = item, short_id = short_id)
        }
        // A database with no recycle bin deletes: there is nothing to restore from, so the
        // answer must not name `vault restore`.
        Written::Trashed if answer.deleted_for_good => tr!(
            "Deleted {item} ({short_id}) for good; it cannot be restored.",
            item = item,
            short_id = short_id
        ),
        // The command is a placeholder: the catalog check refuses a message that names one
        // argument twice, and the command is not translated anyway.
        Written::Trashed => tr!(
            "Moved {item} ({short_id}) to the trash; `{restore_command}` brings it back.",
            item = item,
            short_id = short_id,
            restore_command = in_vault(&format!("chaveiro vault restore {short_id}"), chosen)
        ),
        Written::Restored => {
            tr!(
                "Brought {item} ({short_id}) back from the trash.",
                item = item,
                short_id = short_id
            )
        }
    };
    let get_command = in_vault(&format!("chaveiro vault get {short_id}"), chosen);
    match (generated, &answer.sync_problem) {
        (true, None) => text.push_str(&tr!(
            " Its password was generated: `{get_command}` prints it.",
            get_command = get_command
        )),
        // `vault get` reads this device's copy, which does not hold the password yet.
        (true, Some(_)) => text.push_str(&tr!(
            " Its password was generated: run `{sync_command}`, then `{get_command}` prints it.",
            sync_command = in_vault("chaveiro vault sync", chosen),
            get_command = get_command
        )),
        (false, _) => {}
    }
    text.push('\n');
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// What a folder write did, for [`vault_folder_written`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderChange {
    /// `vault folder create`.
    Created,
    /// `vault folder rename`.
    Renamed,
    /// `vault folder move`.
    Moved,
    /// `vault folder remove`.
    Removed,
    /// `vault folder restore`.
    Restored,
}

/// `chaveiro vault folder create`, `rename`, `move`, `remove` and `restore`.
#[must_use]
pub fn vault_folder_written(
    change: FolderChange,
    answer: &VaultFolderWritten,
    chosen: Option<&str>,
) -> String {
    let folder = &without_disguises(&answer.folder);
    // The agent always says where the folder is now unless it deleted it; the old path is
    // the fallback for an answer that does not.
    let now_at = &without_disguises(answer.now_at.as_deref().unwrap_or(folder));
    let count = u64::from(answer.items);
    let mut text = match change {
        FolderChange::Created => tr!("Made the folder {folder}.", folder = folder),
        // An account's folder is only deleted: the answer must not speak of its items going.
        FolderChange::Removed if answer.items_kept => trn!(
            "Deleted the folder {folder}; its {count} item is kept, in no folder.",
            "Deleted the folder {folder}; its {count} items are kept, in no folder.",
            count,
            folder = folder,
            count = answer.items
        ),
        FolderChange::Renamed => {
            tr!("Renamed the folder {folder} to {now_at}.", folder = folder, now_at = now_at)
        }
        FolderChange::Moved => {
            tr!("Moved the folder {folder} to {now_at}.", folder = folder, now_at = now_at)
        }
        // A database with no recycle bin deletes: there is nothing to restore from, so the
        // answer must not name `vault folder restore`.
        FolderChange::Removed if answer.deleted_for_good => trn!(
            "Deleted the folder {folder} and its {count} item for good; it cannot be restored.",
            "Deleted the folder {folder} and its {count} items for good; it cannot be restored.",
            count,
            folder = folder,
            count = answer.items
        ),
        // The command is a placeholder: the catalog check refuses a message that names one
        // argument twice, and the command is not translated anyway.
        FolderChange::Removed => trn!(
            "Moved the folder {folder} and its {count} item to the recycle bin; \
             `{restore_command}` brings it back.",
            "Moved the folder {folder} and its {count} items to the recycle bin; \
             `{restore_command}` brings it back.",
            count,
            folder = folder,
            count = answer.items,
            restore_command = in_vault(
                &format!("chaveiro vault folder restore {}", command_word(now_at)),
                chosen
            )
        ),
        FolderChange::Restored => tr!(
            "Brought the folder {folder} back from the recycle bin; it is now {now_at}.",
            folder = folder,
            now_at = now_at
        ),
    };
    text.push('\n');
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// What a history write did, for [`vault_history_written`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryChange {
    /// `vault history restore`.
    Restored,
    /// `vault history remove`.
    Removed,
}

/// `chaveiro vault history restore` and `remove`: what the write did to the versions.
#[must_use]
pub fn vault_history_written(
    change: HistoryChange,
    answer: &VaultHistoryWritten,
    chosen: Option<&str>,
) -> String {
    let item = without_disguises(&answer.item);
    let mut text = match (change, answer.number) {
        (HistoryChange::Restored, number) => tr!(
            "Restored version {number} of {item}. The item as it was is now version {versions}, \
             so restoring that one undoes this.",
            number = number.unwrap_or_default(),
            item = item,
            versions = answer.versions
        ),
        (HistoryChange::Removed, Some(number)) => trn!(
            "Deleted version {number} of {item} for good; {versions} earlier version remains.",
            "Deleted version {number} of {item} for good; {versions} earlier versions remain.",
            u64::from(answer.versions),
            number = number,
            item = item,
            versions = answer.versions
        ),
        (HistoryChange::Removed, None) => trn!(
            "Deleted the {count} earlier version of {item} for good.",
            "Deleted the {count} earlier versions of {item} for good.",
            u64::from(answer.removed),
            count = answer.removed,
            item = item
        ),
    };
    text.push('\n');
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// `chaveiro vault trash empty`: what was deleted for good.
#[must_use]
pub fn vault_trash_emptied(answer: &VaultTrashEmptied, chosen: Option<&str>) -> String {
    let items =
        trn!("{count} item", "{count} items", u64::from(answer.items), count = answer.items);
    let folders = trn!(
        "{count} folder",
        "{count} folders",
        u64::from(answer.folders),
        count = answer.folders
    );
    let mut text = if answer.folders == 0 {
        tr!("Deleted {items} from the trash for good; nothing can restore them.", items = items)
    } else {
        tr!(
            "Emptied the recycle bin: deleted {items} and {folders} for good; nothing can \
             restore them.",
            items = items,
            folders = folders
        )
    };
    text.push('\n');
    if answer.left > 0 {
        text.push_str(&trn!(
            "{count} item that cannot be deleted from here stays in the trash.",
            "{count} items that cannot be deleted from here stay in the trash.",
            u64::from(answer.left),
            count = answer.left
        ));
        text.push('\n');
    }
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

#[cfg(test)]
mod tests;
