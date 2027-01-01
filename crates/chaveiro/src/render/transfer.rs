// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault import`, `vault export` and `vault move`: what was carried over and what was
//! left out.

use std::fmt::Write as _;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::{tr, trn};
use chaveiro_proto::{
    TransferCounts, TransferLoss, VaultExportReport, VaultImportReport, VaultMoved,
    VaultTransferOmission,
};

use super::{in_vault, push_sync_problem, short_item_id};

/// `chaveiro vault move`: where the item is now, and where the original went.
#[must_use]
pub fn vault_moved(answer: &VaultMoved) -> String {
    let (to_id, from_id) = (short_item_id(&answer.to_id), short_item_id(&answer.from_id));
    let (to, from) = (without_disguises(&answer.to), without_disguises(&answer.from));
    let item = without_disguises(&answer.item);
    let mut text = if answer.merged {
        tr!(
            "Merged {item} into the item {to_id} of the vault {to}.",
            item = item,
            to = to,
            to_id = to_id
        )
    } else {
        tr!("Moved {item} to the vault {to} ({to_id}).", item = item, to = to, to_id = to_id)
    };
    text.push(' ');
    text.push_str(&if answer.deleted_for_good {
        tr!(
            "The original in {from} ({from_id}) is deleted for good: that database has no recycle bin.",
            from = from,
            from_id = from_id
        )
    } else {
        tr!(
            "The original is in the trash of {from} ({from_id}).",
            from = from,
            from_id = from_id
        )
    });
    text.push('\n');
    if let Some(problem) = &answer.sync_problem {
        text.push_str(&tr!(
            "The server has it, but this device does not show it yet: {problem}.\n",
            problem = without_disguises(problem)
        ));
        // None from an older agent: a guess could send the user to the vault that is in sync.
        for vault in &answer.sync_problem_vaults {
            text.push_str(&tr!(
                "`{sync_command}` brings what changed in {vault}.\n",
                sync_command = in_vault("chaveiro vault sync", Some(vault)),
                vault = without_disguises(vault)
            ));
        }
    }
    text
}

/// `chaveiro vault import`: what was created, or would be, and what the vault does not
/// get.
#[must_use]
pub fn vault_import(report: &VaultImportReport, chosen: Option<&str>) -> String {
    if report.needs_password {
        return tr!("The file is protected with a password.\n").to_owned();
    }
    let counts = &report.counts;
    let mut text = if report.imported {
        vault_imported(report, chosen)
    } else {
        tr!("Vault {vault}: an import would add:\n", vault = without_disguises(&report.vault))
    };
    for line in transfer_count_lines(counts) {
        let _ = writeln!(text, "  {line}");
    }
    if !report.folders.is_empty() {
        let _ = writeln!(
            text,
            "  {}",
            tr!("new folders: {folders}", folders = listed(&report.folders, counts.new_folders))
        );
    }
    if counts.duplicates > 0 {
        let _ = writeln!(
            text,
            "{}",
            tr!(
                "Left out, as the vault has them already ({count}): {names}. --duplicates adds \
                 them as well.",
                count = counts.duplicates,
                names = listed(&report.duplicates, counts.duplicates)
            )
        );
    }
    text.push_str(&left_out_lines(&report.left_out));
    text
}

/// `chaveiro vault export`: what the file holds and what it does not.
#[must_use]
pub fn vault_exported(report: &VaultExportReport, unencrypted: bool) -> String {
    let items = report.counts.items();
    let mut text = trn!(
        "Wrote {count} item of the vault {vault} to {file}.\n",
        "Wrote {count} items of the vault {vault} to {file}.\n",
        u64::from(items),
        count = items,
        vault = without_disguises(&report.vault),
        file = without_disguises(&report.file)
    );
    for line in transfer_count_lines(&report.counts) {
        let _ = writeln!(text, "  {line}");
    }
    text.push_str(&left_out_lines(&report.left_out));
    if unencrypted {
        let _ = writeln!(
            text,
            "{}",
            tr!("The file is not encrypted: delete it once you have used it.")
        );
    }
    text
}

/// The first line of a finished import, and why this device may not show it yet.
#[must_use]
pub fn vault_imported(report: &VaultImportReport, chosen: Option<&str>) -> String {
    let items = report.counts.items();
    let mut text = trn!(
        "Imported {count} item into the vault {vault}.\n",
        "Imported {count} items into the vault {vault}.\n",
        u64::from(items),
        count = items,
        vault = without_disguises(&report.vault)
    );
    push_sync_problem(&mut text, report.sync_problem.as_deref(), chosen);
    text
}

/// A line for each kind of thing an import or an export does not carry.
fn left_out_lines(left_out: &[VaultTransferOmission]) -> String {
    let line = |left: &VaultTransferOmission| {
        tr!(
            "Not carried, {what} ({count}): {names}",
            what = transfer_loss_words(left.what),
            count = left.count,
            names = listed(&left.names, left.count)
        ) + "\n"
    };
    left_out.iter().map(line).collect()
}

/// A list of names, with how many more there are than it shows.
fn listed(names: &[String], count: u32) -> String {
    let mut text = without_disguises(&names.join(", "));
    let more = u64::from(count).saturating_sub(names.len() as u64);
    if more > 0 {
        text.push_str(&tr!(", and {more} more", more = more));
    }
    text
}

/// What an import creates, one line per kind that it has.
pub(crate) fn transfer_count_lines(counts: &TransferCounts) -> Vec<String> {
    [
        (tr!("logins"), counts.logins),
        (tr!("secure notes"), counts.notes),
        (tr!("cards"), counts.cards),
        (tr!("identities"), counts.identities),
        (tr!("SSH keys"), counts.ssh_keys),
    ]
    .into_iter()
    .filter(|(_, count)| *count > 0)
    // Counted after the name, which needs no plural form.
    .map(|(kind, count)| format!("{kind}: {count}"))
    .collect()
}

/// What an import does not carry, in words.
pub(crate) fn transfer_loss_words(what: TransferLoss) -> &'static str {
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

#[cfg(test)]
mod tests;
