// SPDX-License-Identifier: GPL-3.0-or-later

//! The headline of a request, and the name of what it is about.

use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_core::source_words::{Fit, server_words};
use chaveiro_i18n::{tr, trn};
use chaveiro_prompt_proto::{Action, ItemKind, KeySource, Subject};

use super::changes::field_words;
use super::item_facts::file_name_of;

pub(super) fn headline(action: &Action, subject: &Subject) -> String {
    match action {
        Action::OpenImport => tr!("Open the protected export file?").into(),
        Action::ExportItems { counts, .. } => trn!(
            "Export {count} item to a file?",
            "Export {count} items to a file?",
            u64::from(counts.items()),
            count = counts.items()
        ),
        Action::ExportPassword => tr!("Choose a password for the export file").into(),
        Action::SearchSecrets { .. } => tr!("Search the notes and fields of the vault?").into(),
        Action::ImportItems { counts, .. } => trn!(
            "Import {count} item into the vault?",
            "Import {count} items into the vault?",
            u64::from(counts.items()),
            count = counts.items()
        ),
        Action::SshLogin { user, host: Some(host), .. } => {
            tr!("Log in to {host} as {user}?", host = host, user = user)
        }
        Action::SshLogin { user, host: None, .. } => {
            tr!("Log in to an unknown server as {user}?", user = user)
        }
        Action::SshSignature { namespace } => match namespace.as_str() {
            "git" => tr!("Sign a Git commit or tag?").into(),
            "file" => tr!("Sign a file?").into(),
            other => tr!("Sign data for \u{201c}{namespace}\u{201d}?", namespace = other),
        },
        Action::SshUnrecognized => tr!("Sign unrecognized data?").into(),
        // An item's name is whatever its owner typed, so it is set apart from the sentence.
        Action::Reveal => match subject {
            Subject::SshKey { name, .. } => tr!("Reveal the private key {name}?", name = name),
            Subject::VaultField { item, field } => tr!(
                "Reveal {field} of \u{201c}{item}\u{201d}?",
                field = field_words(field).with_article,
                item = item
            ),
            Subject::VaultItem { item } => tr!("Reveal \u{201c}{item}\u{201d}?", item = item),
            _ => tr!("Reveal the vault?").into(),
        },
        Action::RevealForGit { address } => {
            let server = server_words(address, Fit::Cut);
            match subject {
                // A locked vault has no item yet: the address stands in for its name.
                Subject::VaultField { item, .. } if item != address => tr!(
                    "Give Git the password of \u{201c}{item}\u{201d} for {server}?",
                    item = item,
                    server = server
                ),
                _ => tr!("Give Git a password for {server}?", server = server),
            }
        }
        Action::FillInBrowser { site, .. } => {
            // Whole: cut from its left, a host such as `<anyone>.s3.us-east-1.amazonaws.com`
            // would lose the label that says whose it is.
            let site = server_words(site, Fit::Whole);
            match subject {
                Subject::VaultField { item, .. } => {
                    tr!("Fill \u{201c}{item}\u{201d} on {site}?", item = item, site = site)
                }
                _ => tr!("Fill a login on {site}?", site = site),
            }
        }
        Action::PairBrowser { profile, .. } => {
            tr!("Pair the browser \u{201c}{profile}\u{201d} with the vault?", profile = profile)
        }
        Action::Unlock => match subject {
            Subject::SshKey { name, .. } => tr!("Unlock the key {name}?", name = name),
            Subject::VaultField { item, .. } | Subject::VaultItem { item } => {
                tr!("Unlock {item}?", item = item)
            }
            _ => tr!("Unlock the vault?").into(),
        },
        Action::Login => match subject {
            Subject::Vault { server, .. } => tr!("Log in to {server}?", server = server),
            _ => tr!("Log in?").into(),
        },
        Action::ChangePolicy { .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Change the policy of {name}?", name = name),
            None => tr!("Change a policy?").into(),
        },
        Action::RunProgram { .. } => match subject {
            Subject::Program { program } => tr!(
                "Start {program} with these values from the vault?",
                program = file_name_of(program)
            ),
            _ => tr!("Start a program with values from the vault?").into(),
        },
        Action::SaveLogin { new, .. } => save_headline(SavedKind::Login, *new, subject),
        Action::SaveItem { kind, new, .. } => save_headline(SavedKind::of(*kind), *new, subject),
        Action::RestoreItem => match item_name(subject) {
            Some(item) => tr!("Restore \u{201c}{item}\u{201d} from the trash?", item = item),
            None => tr!("Restore an item from the trash?").into(),
        },
        // Once restored the key signs again, under its policy: the headline says so.
        Action::RestoreSshKey { .. } => match item_name(subject) {
            Some(item) => tr!(
                "Restore the SSH key \u{201c}{item}\u{201d} from the trash and serve it again?",
                item = item
            ),
            None => tr!("Restore an SSH key from the trash and serve it again?").into(),
        },
        Action::SaveSshKey { .. } => match item_name(subject) {
            Some(item) => tr!("Save the new SSH key \u{201c}{item}\u{201d}?", item = item),
            None => tr!("Save a new SSH key?").into(),
        },
        Action::TrashItem => match item_name(subject) {
            Some(item) => tr!("Move \u{201c}{item}\u{201d} to the trash?", item = item),
            None => tr!("Move an item to the trash?").into(),
        },
        Action::DeleteItem => match item_name(subject) {
            Some(item) => tr!("Delete \u{201c}{item}\u{201d} for good?", item = item),
            None => tr!("Delete an item for good?").into(),
        },
        Action::ReloadConfiguration { first_vault: true, .. } => tr!("Set up this vault?").into(),
        Action::ReloadConfiguration { keys, settings, .. } => {
            match (keys.as_slice(), settings.is_empty()) {
                ([key], true) => {
                    tr!("Load a configuration that loosens {key}?", key = key.name)
                }
                ([], false) => {
                    tr!("Load a configuration that loosens the agent's settings?").into()
                }
                _ => tr!("Load a configuration that loosens several keys or settings?").into(),
            }
        }
        Action::EnableQuickUnlock { .. } => quick_unlock_headline(Mechanism::of_this_system()),
        Action::ApproveVaultSources { sources } => match sources.as_slice() {
            [source] => tr!("Approve the source of the vault {vault}?", vault = source.vault),
            _ => tr!("Approve the sources of several vaults?").into(),
        },
        Action::CreateDatabase { .. } => match database_name(subject) {
            Some(name) => tr!("Create the KeePass database {name}?", name = name),
            None => tr!("Create a KeePass database?").into(),
        },
        Action::ChangeMasterKey { .. } => match database_name(subject) {
            Some(name) => tr!("Change the master key of {name}?", name = name),
            None => tr!("Change the master key of the database?").into(),
        },
        Action::MoveItem { to, into: Some(into), .. } => match item_name(subject) {
            Some(item) => tr!(
                "Merge \u{201c}{item}\u{201d} into \u{201c}{into}\u{201d} in the vault {vault}?",
                item = item,
                into = into,
                vault = to
            ),
            None => tr!(
                "Merge an item into \u{201c}{into}\u{201d} in the vault {vault}?",
                into = into,
                vault = to
            ),
        },
        Action::MoveItem { to, .. } => match item_name(subject) {
            Some(item) => {
                tr!("Move \u{201c}{item}\u{201d} to the vault {vault}?", item = item, vault = to)
            }
            None => tr!("Move an item to the vault {vault}?", vault = to),
        },
        // The folder is named in the headline between quotation marks, since a name is
        // whatever its owner typed.
        Action::RenameFolder { to } => match folder_name(subject) {
            Some(folder) => tr!(
                "Rename the folder \u{201c}{folder}\u{201d} to \u{201c}{name}\u{201d}?",
                folder = folder,
                name = to
            ),
            None => tr!("Rename a folder to \u{201c}{name}\u{201d}?", name = to),
        },
        Action::MoveFolder { into } => match (folder_name(subject), into) {
            (Some(folder), Some(into)) => tr!(
                "Move the folder \u{201c}{folder}\u{201d} into \u{201c}{into}\u{201d}?",
                folder = folder,
                into = into
            ),
            (Some(folder), None) => {
                tr!("Move the folder \u{201c}{folder}\u{201d} to the top level?", folder = folder)
            }
            (None, _) => tr!("Move a folder?").into(),
        },
        Action::TrashFolder { .. } => match folder_name(subject) {
            Some(folder) => tr!(
                "Move the folder \u{201c}{folder}\u{201d} and its items to the trash?",
                folder = folder
            ),
            None => tr!("Move a folder to the trash?").into(),
        },
        Action::DeleteFolder { .. } => match folder_name(subject) {
            Some(folder) => tr!(
                "Delete the folder \u{201c}{folder}\u{201d} and its items for good?",
                folder = folder
            ),
            None => tr!("Delete a folder for good?").into(),
        },
        Action::CreateFolder => match folder_name(subject) {
            Some(folder) => tr!("Create the folder \u{201c}{folder}\u{201d}?", folder = folder),
            None => tr!("Create a folder?").into(),
        },
        Action::DeleteFolderKeepingItems { .. } => match folder_name(subject) {
            Some(folder) => {
                tr!(
                    "Delete the folder \u{201c}{folder}\u{201d} and keep its items?",
                    folder = folder
                )
            }
            None => tr!("Delete a folder and keep its items?").into(),
        },
        Action::RestoreFolder { .. } => match folder_name(subject) {
            Some(folder) => {
                tr!("Restore the folder \u{201c}{folder}\u{201d} from the trash?", folder = folder)
            }
            None => tr!("Restore a folder from the trash?").into(),
        },
        Action::ChangeDatabaseSettings { .. } => match database_name(subject) {
            Some(name) => tr!("Change the settings of {name}?", name = name),
            None => tr!("Change the settings of a database?").into(),
        },
        Action::EmptyTrash { .. } => match database_name(subject) {
            Some(name) => tr!("Empty the recycle bin of {name} for good?", name = name),
            None => tr!("Empty the recycle bin for good?").into(),
        },
        Action::RestoreHistory { number, .. } => match item_name(subject) {
            Some(item) => tr!(
                "Restore version {number} of \u{201c}{item}\u{201d}?",
                number = number,
                item = item
            ),
            None => tr!("Restore an earlier version of an item?").into(),
        },
        Action::RemoveHistory { number: Some(number), .. } => match item_name(subject) {
            Some(item) => tr!(
                "Delete version {number} of \u{201c}{item}\u{201d} for good?",
                number = number,
                item = item
            ),
            None => tr!("Delete an earlier version of an item for good?").into(),
        },
        Action::RemoveHistory { number: None, .. } => match item_name(subject) {
            Some(item) => {
                tr!("Delete the earlier versions of \u{201c}{item}\u{201d} for good?", item = item)
            }
            None => tr!("Delete the earlier versions of an item for good?").into(),
        },
        Action::UnlockWithPin => tr!("Unlock with the TPM PIN").into(),
        Action::ChooseQuickUnlockPin { confirming: false } => {
            tr!("Choose a TPM PIN for quick unlock").into()
        }
        Action::ChooseQuickUnlockPin { confirming: true } => {
            tr!("Type the new TPM PIN again").into()
        }
        Action::CreateTpmKey { confirming_pin: true, .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Type the PIN of the new TPM key {name} again", name = name),
            None => tr!("Type the PIN of the new TPM key again").into(),
        },
        Action::CreateTpmKey { confirming_pin: false, .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Create the TPM key {name}?", name = name),
            None => tr!("Create a TPM key?").into(),
        },
        Action::DeleteTpmKey { key_stays: false } => match ssh_key_name(subject) {
            Some(name) => tr!("Delete the TPM key {name} for good?", name = name),
            None => tr!("Delete a TPM key for good?").into(),
        },
        Action::DeleteTpmKey { key_stays: true } => match ssh_key_name(subject) {
            Some(name) => tr!("Remove the entry of the TPM key {name}?", name = name),
            None => tr!("Remove the entry of a TPM key?").into(),
        },
        Action::CreateEnclaveKey { .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Create the Secure Enclave key {name}?", name = name),
            None => tr!("Create a Secure Enclave key?").into(),
        },
        Action::DeleteEnclaveKey => match ssh_key_name(subject) {
            Some(name) => tr!("Delete the Secure Enclave key {name} for good?", name = name),
            None => tr!("Delete a Secure Enclave key for good?").into(),
        },
    }
}

/// The item a subject names, whole or by one of its fields.
fn item_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::VaultItem { item }
        | Subject::OrganizationItem { item, .. }
        | Subject::NewOrganizationItem { item, .. }
        | Subject::VaultField { item, .. } => Some(item),
        _ => None,
    }
}

/// The key a subject names.
fn ssh_key_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::SshKey { name, .. } => Some(name),
        _ => None,
    }
}

/// The folder a subject names, by its path.
fn folder_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::VaultFolder { folder } => Some(folder),
        _ => None,
    }
}

/// The file name of the database a subject names.
fn database_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::Database { path } => Some(file_name_of(path)),
        _ => None,
    }
}

/// What a save writes: a login or one of the other kinds of item. Each has its own
/// sentences, since the words around the kind agree with its gender in some languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SavedKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
}

impl SavedKind {
    fn of(kind: ItemKind) -> Self {
        match kind {
            ItemKind::SecureNote => Self::SecureNote,
            ItemKind::Card => Self::Card,
            ItemKind::Identity => Self::Identity,
            ItemKind::SshKey => Self::SshKey,
        }
    }
}

/// The headline of a save of an item of `kind`: "Save the new card “Visa”?", "Save the
/// changes to card “Visa”?". The item is named when the request names it.
fn save_headline(kind: SavedKind, new: bool, subject: &Subject) -> String {
    match (kind, new, item_name(subject)) {
        (SavedKind::Login, true, Some(item)) => {
            tr!("Save the new login \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Login, true, None) => tr!("Save the new login?").into(),
        (SavedKind::Login, false, Some(item)) => {
            tr!("Save the changes to login \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Login, false, None) => tr!("Save the changes to login?").into(),
        (SavedKind::SecureNote, true, Some(item)) => {
            tr!("Save the new secure note \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SecureNote, true, None) => tr!("Save the new secure note?").into(),
        (SavedKind::SecureNote, false, Some(item)) => {
            tr!("Save the changes to secure note \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SecureNote, false, None) => tr!("Save the changes to secure note?").into(),
        (SavedKind::Card, true, Some(item)) => {
            tr!("Save the new card \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Card, true, None) => tr!("Save the new card?").into(),
        (SavedKind::Card, false, Some(item)) => {
            tr!("Save the changes to card \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Card, false, None) => tr!("Save the changes to card?").into(),
        (SavedKind::Identity, true, Some(item)) => {
            tr!("Save the new identity \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Identity, true, None) => tr!("Save the new identity?").into(),
        (SavedKind::Identity, false, Some(item)) => {
            tr!("Save the changes to identity \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Identity, false, None) => tr!("Save the changes to identity?").into(),
        // A new SSH key has its own action; these say the same if one ever comes this way.
        (SavedKind::SshKey, true, Some(item)) => {
            tr!("Save the new SSH key \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SshKey, true, None) => tr!("Save a new SSH key?").into(),
        (SavedKind::SshKey, false, Some(item)) => {
            tr!("Save the changes to SSH key \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SshKey, false, None) => tr!("Save the changes to SSH key?").into(),
    }
}

pub(super) fn subject_line(subject: &Subject) -> String {
    match subject {
        Subject::SshKey { name, algorithm, source, .. } => match source {
            KeySource::File => {
                tr!("{name} \u{b7} {algorithm} \u{b7} key file", name = name, algorithm = algorithm)
            }
            KeySource::Vault => {
                tr!("{name} \u{b7} {algorithm} \u{b7} vault", name = name, algorithm = algorithm)
            }
            KeySource::SecurityKey => tr!(
                "{name} \u{b7} {algorithm} \u{b7} security key",
                name = name,
                algorithm = algorithm
            ),
            KeySource::Tpm => {
                tr!("{name} \u{b7} {algorithm} \u{b7} TPM key", name = name, algorithm = algorithm)
            }
            KeySource::SecureEnclave => tr!(
                "{name} \u{b7} {algorithm} \u{b7} Secure Enclave key",
                name = name,
                algorithm = algorithm
            ),
        },
        Subject::VaultField { item, field } => {
            format!("{item} \u{b7} {}", field_words(field).bare)
        }
        Subject::VaultItem { item } => tr!("{item} \u{b7} vault", item = item),
        Subject::OrganizationItem { item, organization }
        | Subject::NewOrganizationItem { item, organization, .. } => tr!(
            "{item} \u{b7} organization {organization}",
            item = item,
            organization = organization
        ),
        Subject::Vault { account, server } => format!("{account} \u{b7} {server}"),
        Subject::Configuration { path } | Subject::Database { path } => path.clone(),
        Subject::VaultFolder { folder } => tr!("{folder} \u{b7} folder", folder = folder),
        Subject::Program { program } => program.clone(),
    }
}

/// The question of the dialog that turns quick unlock on, for each [`Mechanism`].
pub(super) fn quick_unlock_headline(mechanism: Mechanism) -> String {
    match mechanism {
        Mechanism::TouchId => tr!("Turn on quick unlock with Touch ID?").into(),
        Mechanism::WindowsHello => tr!("Turn on quick unlock with Windows Hello?").into(),
        Mechanism::TpmPin => tr!("Turn on quick unlock with a TPM PIN?").into(),
    }
}

#[cfg(test)]
mod tests;
