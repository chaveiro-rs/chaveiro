// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines about folders, histories, moves, imports, exports and databases.

use chaveiro_i18n::{tr, trn};
use chaveiro_prompt_proto::{
    Action, LeftBehind, LoginChange, Subject, TransferCounts, TransferLeft, TransferLoss,
};

use super::Fact;
use super::changes::{login_change_facts, merge_part_words, quoted};

/// The version of an item a history write is about, and when it was saved.
pub(super) fn history_version_fact(number: u32, saved: Option<&str>) -> Fact {
    let value = match saved {
        Some(saved) => tr!("{number}, saved {saved}", number = number, saved = saved),
        None => number.to_string(),
    };
    Fact { label: tr!("Version"), value, caution: false }
}

/// The lines of emptying the recycle bin: what goes, which is the cost of the write, so each
/// reads as one.
pub(super) fn empty_trash_facts(items: u32, folders: u32) -> Vec<Fact> {
    vec![
        Fact { label: tr!("Items deleted"), value: items.to_string(), caution: true },
        Fact { label: tr!("Folders deleted"), value: folders.to_string(), caution: true },
    ]
}

/// The lines of an import: the file, what is created, and what the vault does not get.
pub(super) fn import_facts(
    file: &str,
    counts: &TransferCounts,
    left_out: &[TransferLeft],
) -> Vec<Fact> {
    let line = |label: &'static str, value: String, caution| Fact { label, value, caution };
    let mut facts = vec![line(tr!("File"), file.to_owned(), false)];
    let created = [
        (tr!("Logins"), counts.logins, false),
        (tr!("Secure notes"), counts.notes, false),
        (tr!("Cards"), counts.cards, false),
        (tr!("Identities"), counts.identities, false),
        // The agent serves a new key to every program that asks it.
        (tr!("SSH keys"), counts.ssh_keys, true),
        (tr!("New folders"), counts.new_folders, false),
        (tr!("Already there, left out"), counts.duplicates, false),
    ];
    facts.extend(
        created
            .into_iter()
            .filter(|(_, count, _)| *count > 0)
            .map(|(label, count, caution)| line(label, count.to_string(), caution)),
    );
    facts.extend(left_out_facts(left_out));
    facts
}

/// The lines of an export: the file, how it is protected, what goes in and what does not.
pub(super) fn export_facts(
    file: &str,
    unencrypted: bool,
    counts: &TransferCounts,
    left_out: &[TransferLeft],
) -> Vec<Fact> {
    let line = |label: &'static str, value: String, caution| Fact { label, value, caution };
    let mut facts = vec![line(tr!("File"), file.to_owned(), false)];
    let protection =
        if unencrypted { tr!("not encrypted") } else { tr!("encrypted with a password") };
    facts.push(line(tr!("Protection"), protection.to_owned(), unencrypted));
    let written = [
        (tr!("Logins"), counts.logins),
        (tr!("Secure notes"), counts.notes),
        (tr!("Cards"), counts.cards),
        (tr!("Identities"), counts.identities),
        (tr!("SSH keys"), counts.ssh_keys),
        (tr!("Folders"), counts.new_folders),
    ];
    facts.extend(
        written
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .map(|(label, count)| line(label, count.to_string(), false)),
    );
    facts.extend(left_out_facts(left_out));
    facts
}

/// One line for each thing an import or an export does not carry.
fn left_out_facts(left_out: &[TransferLeft]) -> impl Iterator<Item = Fact> {
    left_out.iter().map(|left| Fact {
        label: tr!("Not carried"),
        value: tr!("{what} ({count})", what = transfer_loss_words(left.what), count = left.count),
        caution: true,
    })
}

/// What an import or an export does not carry, in words.
fn transfer_loss_words(what: TransferLoss) -> &'static str {
    match what {
        TransferLoss::Attachments => tr!("attachments"),
        TransferLoss::Passkeys => tr!("passkeys"),
        TransferLoss::PasswordHistory => tr!("password history"),
        TransferLoss::Reprompt => tr!("the master password re-prompt"),
        TransferLoss::LinkedField => tr!("linked custom fields"),
        TransferLoss::CheckboxAsText => tr!("checkbox fields, kept as text"),
        TransferLoss::Favorite => tr!("the favorite mark"),
        TransferLoss::UriMatch => tr!("URI match types"),
        TransferLoss::Organization => tr!("organization ownership"),
        TransferLoss::Trashed => tr!("items in the trash"),
        TransferLoss::UnsupportedType => tr!("items of an unsupported type"),
        TransferLoss::Column => tr!("CSV columns"),
        TransferLoss::FieldReference => tr!("items holding a field reference"),
        TransferLoss::Refused => tr!("items the vault does not take"),
        TransferLoss::LooserPolicy => tr!("SSH key settings looser than the default"),
        TransferLoss::OrganizationItem => tr!("items of an organization"),
        TransferLoss::SharedId => tr!("items with the id of another item"),
        TransferLoss::Other => tr!("something a newer agent names"),
    }
}

/// The lines of a folder write: the folder, then what is done to it or what it holds.
pub(super) fn folder_facts(action: &Action, subject: &Subject) -> Vec<Fact> {
    let folder = match subject {
        Subject::VaultFolder { folder } => {
            Some(Fact { label: tr!("Folder"), value: folder.clone(), caution: false })
        }
        _ => None,
    };
    let items = |count: u32| Fact {
        label: tr!("Holds"),
        value: trn!("{count} item", "{count} items", u64::from(count), count = count),
        caution: false,
    };
    let rest = match action {
        Action::RenameFolder { to } => {
            Fact { label: tr!("New name"), value: to.clone(), caution: false }
        }
        Action::MoveFolder { into } => Fact {
            label: tr!("Into"),
            value: into.clone().unwrap_or_else(|| tr!("the top level").to_owned()),
            caution: false,
        },
        Action::TrashFolder { items: count } | Action::RestoreFolder { items: count } => {
            items(*count)
        }
        // What goes with it is the cost of the write: it reads as one.
        Action::DeleteFolder { items: count } => Fact { caution: true, ..items(*count) },
        Action::DeleteFolderKeepingItems { items: count } => items(*count),
        Action::CreateFolder => return folder.into_iter().collect(),
        _ => return Vec::new(),
    };
    folder.into_iter().chain(std::iter::once(rest)).collect()
}

/// The lines of a move: the vault the item leaves and the one it goes to, marked when that
/// one asks less, then what the new item holds, then what stays behind with the original.
pub(super) fn move_facts(
    from: &str,
    to: &str,
    into: Option<&str>,
    looser: bool,
    changes: &[LoginChange],
    left_behind: &[LeftBehind],
) -> Vec<Fact> {
    let mut facts = vec![
        Fact { label: tr!("From vault"), value: from.to_owned(), caution: false },
        Fact { label: tr!("To vault"), value: to.to_owned(), caution: looser },
    ];
    // A merge changes an item that was already there: its name comes before what changes.
    if let Some(into) = into {
        facts.push(Fact { label: tr!("Into item"), value: quoted(into), caution: false });
    }
    facts.extend(login_change_facts(changes));
    for part in left_behind {
        // A replaced secret is not left with the original: the vault loses it, so it is
        // said under a word of its own.
        if let LeftBehind::Replaced { what, part } = part {
            facts.push(Fact {
                label: tr!("Replaced"),
                value: tr!(
                    "{field}; the old value is not kept anywhere",
                    field = merge_part_words(what, part.as_ref()).with_article
                ),
                caution: true,
            });
            continue;
        }
        let value = match part {
            LeftBehind::History { count } => trn!(
                "{count} earlier version",
                "{count} earlier versions",
                u64::from(*count),
                count = count
            ),
            LeftBehind::Tags { count } => {
                trn!("{count} tag", "{count} tags", u64::from(*count), count = count)
            }
            LeftBehind::Folder { folder } => {
                tr!("the folder {folder}; the new item is in none", folder = folder)
            }
            LeftBehind::Passphrase => {
                tr!("the key's passphrase; the key arrives without one").to_owned()
            }
            LeftBehind::Expiry => tr!("the expiry date").to_owned(),
            LeftBehind::AutoType => tr!("the auto-type settings").to_owned(),
            LeftBehind::AutofillOnPageLoad => tr!("autofill on page load").to_owned(),
            LeftBehind::PasswordDate => {
                tr!("when the password last changed; the new item dates none").to_owned()
            }
            LeftBehind::Icon => tr!("the icon").to_owned(),
            LeftBehind::References { count } => trn!(
                "{count} entry that refers to this one; it will point at the original in the trash",
                "{count} entries that refer to this one; they will point at the original in the trash",
                u64::from(*count),
                count = count
            ),
            LeftBehind::Colours => tr!("the colours").to_owned(),
            LeftBehind::PluginData => tr!("the data plugins keep on the entry").to_owned(),
            LeftBehind::QualityCheckOff => {
                tr!("the password quality check, turned off; the new entry has it on").to_owned()
            }
            LeftBehind::Protection { string } => tr!(
                "the protection of {string}; the new entry keeps it unprotected",
                string = string
            ),
            // The built-in field names are put in the language of the dialog; a custom
            // name stays as the user wrote it.
            LeftBehind::LeftOut { what, part } => tr!(
                "{field}; the item it merges into keeps its own",
                field = merge_part_words(what, part.as_ref()).with_article
            ),
            // Said above, under its own label.
            LeftBehind::Replaced { .. } => continue,
        };
        facts.push(Fact { label: tr!("Not moved"), value, caution: true });
    }
    facts
}

/// The last part of `path`, whichever separator it uses: what a headline names a file by.
pub(super) fn file_name_of(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(path)
}

/// The lines of a new database or a key change: what the database will need to open, and
/// how its key is derived.
pub(super) fn database_facts(action: &Action) -> Vec<Fact> {
    let key_file_value = |path: &str, new: bool| {
        if new { tr!("{path} (made now)", path = path) } else { path.to_owned() }
    };
    match action {
        Action::CreateDatabase { key_file, key_file_new, key_derivation } => {
            let mut facts: Vec<Fact> = key_file
                .iter()
                .map(|path| Fact {
                    label: tr!("Key file"),
                    value: key_file_value(path, *key_file_new),
                    caution: false,
                })
                .collect();
            facts.push(Fact {
                label: tr!("Key derivation"),
                value: key_derivation.clone(),
                caution: false,
            });
            facts
        }
        Action::ChangeMasterKey { new_password, key_file, key_file_new, remove_key_file } => {
            let password = if *new_password { tr!("changes") } else { tr!("stays") };
            let key_file = match (key_file, remove_key_file) {
                (Some(path), _) => key_file_value(path, *key_file_new),
                (None, true) => tr!("none from now on").to_owned(),
                // Its own word: some languages agree it with the noun.
                (None, false) => tr!("unchanged").to_owned(),
            };
            vec![
                Fact { label: tr!("Password"), value: password.to_owned(), caution: false },
                Fact { label: tr!("Key file"), value: key_file, caution: false },
            ]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests;
