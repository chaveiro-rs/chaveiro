// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading the vault: the lists of items and folders and the history of an item.

use std::time::UNIX_EPOCH;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_proto::{VaultFolder, VaultHistory, VaultItem, VaultItemType, parse_rfc3339_utc};

use super::{Style, Tone, header_row, seconds_words, short_item_id, table};
use crate::history_field::history_field_words;

/// `chaveiro vault folder list`: the folders `trash` picked, with how many items each holds
/// with the folders under it. The paths are the ones the other folder commands take.
#[must_use]
pub fn vault_folders(style: Style, folders: &[VaultFolder], trash: bool) -> String {
    if folders.is_empty() {
        return if trash {
            tr!("The recycle bin holds no folders.\n").to_owned()
        } else {
            tr!("The database has no folders.\n").to_owned()
        };
    }
    let header = [tr!("column title" => "FOLDER"), tr!("column title" => "ITEMS")];
    let mut rows = vec![header_row(&header)];
    for folder in folders {
        rows.push(vec![
            (folder.path.clone(), Some(Tone::Strong)),
            (folder.items.to_string(), None),
        ]);
    }
    table(style, &rows)
}

/// `chaveiro vault history <item>`: the earlier versions, oldest first, with when each was
/// saved in local time and the fields it differs from the item in. A version never shows a
/// value, only which fields would change if it were restored.
#[must_use]
pub fn vault_history(style: Style, history: &VaultHistory, offsets: &dyn UtcOffsets) -> String {
    if history.versions.is_empty() {
        let item = without_disguises(&history.item);
        return tr!("{item} has no earlier versions.\n", item = item);
    }
    let header = [
        tr!("column title" => "VERSION"),
        tr!("column title" => "SAVED"),
        tr!("column title" => "DIFFERS IN"),
    ];
    let mut rows = vec![header_row(&header)];
    for version in &history.versions {
        let saved = version
            .saved
            .as_deref()
            .and_then(parse_rfc3339_utc)
            .and_then(|instant| instant.duration_since(UNIX_EPOCH).ok())
            .map(|since_epoch| since_epoch.as_secs())
            .map_or_else(|| "-".to_owned(), |seconds| seconds_words(seconds, offsets));
        let differs = if version.differs.is_empty() {
            tr!("nothing: it equals the item").to_owned()
        } else {
            version.differs.iter().map(history_field_words).collect::<Vec<_>>().join(", ")
        };
        rows.push(vec![
            (version.number.to_string(), Some(Tone::Strong)),
            (saved, None),
            (differs, None),
        ]);
    }
    table(style, &rows)
}

/// A vault item's kind, in a word or two.
fn item_type_words(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Login => tr!("item type" => "login"),
        VaultItemType::SecureNote => tr!("item type" => "note"),
        VaultItemType::Card => tr!("item type" => "card"),
        VaultItemType::Identity => tr!("item type" => "identity"),
        VaultItemType::SshKey => tr!("item type" => "ssh key"),
        VaultItemType::BankAccount => tr!("item type" => "bank account"),
        VaultItemType::DriversLicense => tr!("item type" => "licence"),
        VaultItemType::Passport => tr!("item type" => "passport"),
        VaultItemType::Other => tr!("item type" => "other"),
    }
}

/// `chaveiro vault list [<search>]`. The id is cut to the length `vault get` still takes.
#[must_use]
pub fn vault_items(style: Style, items: &[VaultItem], search: Option<&str>) -> String {
    if items.is_empty() {
        return match search {
            Some(search) => {
                tr!("No item of the vault matches \"{search}\".\n", search = search)
            }
            None => tr!("The vault has no items.\n").to_owned(),
        };
    }
    items_table(style, items)
}

/// `chaveiro vault list --trash [<search>]`: as [`vault_items`], for the items in the
/// trash.
#[must_use]
pub fn trashed_items(style: Style, items: &[VaultItem], search: Option<&str>) -> String {
    if items.is_empty() {
        return match search {
            Some(search) => {
                tr!("No item in the trash matches \"{search}\".\n", search = search)
            }
            None => tr!("The trash is empty.\n").to_owned(),
        };
    }
    items_table(style, items)
}

/// The table of `items`, with the id cut to the length `vault get` still takes.
fn items_table(style: Style, items: &[VaultItem]) -> String {
    let header = [
        tr!("column title" => "NAME"),
        tr!("column title" => "TYPE"),
        tr!("column title" => "SUBTITLE"),
        tr!("column title" => "ID"),
    ];
    let mut rows = vec![header_row(&header)];
    for item in items {
        let short_id = short_item_id(&item.id);
        rows.push(vec![
            (item.name.clone(), Some(Tone::Strong)),
            (
                if item.reprompt {
                    tr!("{kind} (protected)", kind = item_type_words(item.item_type))
                } else {
                    item_type_words(item.item_type).to_owned()
                },
                None,
            ),
            (item.subtitle.clone().unwrap_or_default(), None),
            (short_id, Some(Tone::Dim)),
        ]);
    }
    table(style, &rows)
}

#[cfg(test)]
mod tests;
