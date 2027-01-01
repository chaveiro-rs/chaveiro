// SPDX-License-Identifier: GPL-3.0-or-later

//! The warnings of the dialog, and which request gets which.

use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_i18n::{tr, trn};
use chaveiro_prompt_proto::{
    Action, EnclaveAccess, Origin, PromptRequest, Subject, UnapprovedVaultSource,
};

use super::Fact;

// The warnings are part of the security model: a translation keeps every condition and
// consequence of the English sentence, and the pt-BR catalog says they await review by a
// native speaker.
pub(super) fn forwarded_warning() -> &'static str {
    tr!(
        "This request comes from another machine through agent forwarding. Allow it only if you started it."
    )
}

pub(super) fn unknown_origin_warning() -> &'static str {
    tr!("The client did not say where this request comes from. It may come from another machine.")
}

pub(super) fn container_warning() -> &'static str {
    tr!(
        "This request comes from inside a container, not from a program on this computer. Allow it only if you started it."
    )
}

fn unrecognized_warning() -> &'static str {
    tr!("This is neither a login nor a file signature. Deny it unless you know what is asking.")
}

pub(super) fn loosening_warning() -> &'static str {
    tr!(
        "This change makes the key ask for less or answer more places. Save it only if you are changing this key's policy yourself, now."
    )
}

pub(super) fn loose_restored_key_warning() -> &'static str {
    tr!(
        "Once restored, this key asks for less or answers more places than a vault key does by default. Restore it only if you are bringing it back yourself, now."
    )
}

pub(super) fn loose_new_key_warning() -> &'static str {
    tr!(
        "This key will ask for less or answer more places than a vault key does by default. Save it only if you are creating this key yourself, now."
    )
}

fn delete_for_good_warning() -> &'static str {
    tr!(
        "This database has its recycle bin turned off, so the item is deleted for good and cannot be restored."
    )
}

pub(super) fn delete_folder_for_good_warning() -> &'static str {
    tr!(
        "This database has its recycle bin turned off, so the folder and every item and folder in it are deleted for good and cannot be restored."
    )
}

fn delete_folder_keeping_items_warning() -> &'static str {
    tr!(
        "The folder is deleted and cannot be restored. Its items are not deleted: they stay, in no folder."
    )
}

pub(super) fn database_loosening_warning() -> &'static str {
    tr!(
        "The new key derivation costs less to run, so the master password is cheaper to guess for whoever gets the file. Change it only if you are doing it yourself, now."
    )
}

pub(super) fn restore_history_warning() -> &'static str {
    tr!("The item as it is now goes into its history, so restoring that version brings it back.")
}

pub(super) fn remove_history_warning() -> &'static str {
    tr!(
        "The versions deleted are gone for good, and so are the passwords in them. Nothing restores them."
    )
}

fn delete_tpm_key_warning(key_stays: bool) -> &'static str {
    if key_stays {
        tr!(
            "The TPM holds a key under this name that is not the one this entry lists. It stays in the TPM; only the entry is removed."
        )
    } else {
        tr!(
            "The key is deleted from the TPM for good. It cannot be made again, and a server that lets its public key in stops letting you in."
        )
    }
}

fn create_tpm_key_warning(with_pin: bool) -> &'static str {
    if with_pin {
        tr!(
            "The key is made in the TPM and cannot be copied out of it. Nobody can read the PIN back, and each wrong PIN counts toward the TPM's lockout, which blocks the PINs of every program on this computer for a while."
        )
    } else {
        tr!("The key is made in the TPM and cannot be copied out of it.")
    }
}

fn delete_enclave_key_warning() -> &'static str {
    tr!(
        "The entry holds the only wrapped copy of the key, and it is removed with it. The key cannot be made again, and a server that lets its public key in stops letting you in."
    )
}

fn create_enclave_key_warning(access: EnclaveAccess) -> &'static str {
    match access {
        EnclaveAccess::Presence => tr!(
            "The key is made in the Secure Enclave and cannot be copied out of it. The configuration keeps a wrapped copy that only this Mac's chip can open, so the key does not work on another Mac."
        ),
        EnclaveAccess::Biometry => tr!(
            "The key is made in the Secure Enclave and cannot be copied out of it. The configuration keeps a wrapped copy that only this Mac's chip can open. Enrolling another finger in Touch ID makes the key unusable for good."
        ),
    }
}

pub(super) fn empty_trash_warning() -> &'static str {
    tr!(
        "Everything in the recycle bin is deleted for good and cannot be restored. The file records the deletions, so a program that syncs it deletes them too."
    )
}

pub(super) fn move_deletes_warning() -> &'static str {
    tr!(
        "The database the item leaves has its recycle bin turned off, so once the copy reads back the original is deleted for good."
    )
}

pub(super) fn looser_move_warning() -> &'static str {
    tr!(
        "The vault the item goes to asks less before it releases a secret than the one it leaves. Move it only if you meant to."
    )
}

fn first_vault_warning() -> &'static str {
    tr!(
        "chaveiro adds this vault to the configuration file and opens it. Set it up only if you asked for this just now and the server or file below is the one you chose. Cancel writes nothing."
    )
}

pub(super) fn reload_warning() -> &'static str {
    tr!(
        "The configuration file was edited, and it makes these keys or settings ask for less or answer more places. Load it only if you edited it yourself, now. Cancel keeps the configuration in force."
    )
}

/// Who else a write to an organization's item reaches, before `other`, the warning the
/// request has anyway.
pub(super) fn with_organization_warning(subject: &Subject, other: String) -> String {
    let shared = match subject {
        Subject::OrganizationItem { .. } => {
            tr!("The item belongs to an organization: the change reaches its other members.")
                .to_owned()
        }
        Subject::NewOrganizationItem { collections, .. } => trn!(
            "Everybody with access to this collection will see the item.",
            "Everybody with access to these collections will see the item.",
            u64::try_from(collections.len()).unwrap_or(u64::MAX)
        ),
        _ => return other,
    };
    if other.is_empty() { shared } else { format!("{shared} {other}") }
}

/// What the dialog of a vault whose source the user has not approved warns of, before
/// `other`, the warning it has anyway: the source may be someone else's, waiting for the
/// password. The sources themselves open the list (see [`unapproved_source_facts`]): in
/// the sentence, a long server or path would push the field off a small screen.
pub(super) fn with_source_warning(
    unapproved: Option<&UnapprovedVaultSource>,
    other: String,
) -> String {
    let Some(unapproved) = unapproved else { return other };
    let source = if unapproved.approved.is_some() {
        changed_source_warning()
    } else if unapproved.unverified {
        unverified_source_warning()
    } else {
        new_source_warning()
    };
    if other.is_empty() { source.to_owned() } else { format!("{source} {other}") }
}

fn changed_source_warning() -> &'static str {
    tr!(
        "The configuration file now points this vault elsewhere than you approved, and whoever did may be waiting for your password. Go on only if you made this change yourself."
    )
}

fn unverified_source_warning() -> &'static str {
    tr!(
        "The configuration file names this vault, but the agent has not yet checked that you approved it, and a program could have written it. Go on only if you expected to type this password here."
    )
}

fn new_source_warning() -> &'static str {
    tr!(
        "No configuration you approved names this vault, and whoever added it may be waiting for your password. Go on only if you added it yourself."
    )
}

/// What the PIN dialog of a security key says when its device may not be the key's, before
/// `other`, the warning the request has anyway.
pub(super) fn with_unsure_device_warning(request: &PromptRequest, other: String) -> String {
    if !request.pin_device_may_lack_key {
        return other;
    }
    let unsure = tr!(
        "The security key plugged in does not say whether it holds this key. Check that it is the right one: a wrong PIN costs it a try."
    );
    if other.is_empty() { unsure.to_owned() } else { format!("{unsure} {other}") }
}

/// The lines that open the list of a vault whose source the user has not approved: what it
/// reads now, and what the configuration they last approved had it read.
pub(super) fn unapproved_source_facts(unapproved: &UnapprovedVaultSource) -> Vec<Fact> {
    let mut facts =
        vec![Fact { label: tr!("Reads now"), value: unapproved.source.clone(), caution: true }];
    if let Some(approved) = &unapproved.approved {
        facts.push(Fact { label: tr!("Approved"), value: approved.clone(), caution: false });
    }
    facts
}

/// What the dialog of a new database or a key change warns of: a key file made now is the
/// only copy, and a new key ends quick unlock.
fn database_warning(action: &Action) -> Option<String> {
    let copy =
        tr!("Keep a copy of the key file somewhere safe: without it the database does not open.");
    match action {
        Action::CreateDatabase { key_file_new: true, .. } => Some(copy.to_owned()),
        // A key file made now says enough: the database will not open without it.
        Action::ChangeMasterKey { key_file_new: true, .. } => Some(copy.to_owned()),
        Action::ChangeMasterKey { .. } => Some(
            tr!("Afterwards only the new key opens the database, and quick unlock turns off.")
                .to_owned(),
        ),
        _ => None,
    }
}

pub(super) fn warning(
    origin: &Origin,
    action: &Action,
    unrecognized: bool,
    loosening: bool,
) -> String {
    let about_origin = match origin {
        Origin::Forwarded { .. } => Some(forwarded_warning()),
        Origin::Unknown => Some(unknown_origin_warning()),
        Origin::Container { .. } => Some(container_warning()),
        Origin::Local | Origin::Wsl { .. } => None,
    };
    let about_action = if unrecognized {
        Some(unrecognized_warning())
    } else if matches!(action, Action::ReloadConfiguration { first_vault: true, .. }) {
        Some(first_vault_warning())
    } else if matches!(action, Action::ReloadConfiguration { .. }) {
        Some(reload_warning())
    } else if let Action::EnableQuickUnlock {
        max_age_seconds,
        password_after_restart,
        login_password,
    } = action
    {
        // What the user gives up. The English is the text the command line and the window
        // show too (`chaveiro_core::quick_unlock::warning`); here it is worded from the
        // same facts, so the dialog can say it in its own language.
        return quick_unlock_warning(*max_age_seconds, *password_after_restart, *login_password)
            .into_iter()
            .chain(about_origin.map(str::to_owned))
            .collect::<Vec<_>>()
            .join(" ");
    } else if let Some(database) = database_warning(action) {
        return std::iter::once(database)
            .chain(about_origin.map(str::to_owned))
            .collect::<Vec<_>>()
            .join(" ");
    } else if matches!(action, Action::ExportItems { unencrypted: true, .. }) {
        Some(unencrypted_export_warning())
    } else if matches!(action, Action::PairBrowser { .. }) {
        Some(pair_browser_warning())
    } else if matches!(action, Action::DeleteItem) {
        Some(delete_for_good_warning())
    } else if matches!(action, Action::DeleteFolderKeepingItems { .. }) {
        Some(delete_folder_keeping_items_warning())
    } else if matches!(action, Action::DeleteFolder { .. }) {
        Some(delete_folder_for_good_warning())
    } else if matches!(action, Action::ChangeDatabaseSettings { .. }) {
        loosening.then_some(database_loosening_warning())
    } else if matches!(action, Action::EmptyTrash { .. }) {
        Some(empty_trash_warning())
    } else if matches!(action, Action::RestoreHistory { .. }) {
        Some(restore_history_warning())
    } else if matches!(action, Action::RemoveHistory { .. }) {
        Some(remove_history_warning())
    } else if let Action::DeleteTpmKey { key_stays } = action {
        Some(delete_tpm_key_warning(*key_stays))
    } else if matches!(action, Action::DeleteEnclaveKey) {
        Some(delete_enclave_key_warning())
    } else if let Action::CreateEnclaveKey { access } = action {
        Some(create_enclave_key_warning(*access))
    } else if let Action::CreateTpmKey { pin, confirming_pin } = action {
        // The second question is only the PIN again: the warning was read with the first.
        (!confirming_pin).then_some(create_tpm_key_warning(*pin))
    } else if let Action::MoveItem { deletes_for_good, looser, .. } = action {
        let words = [
            deletes_for_good.then_some(move_deletes_warning()),
            looser.then_some(looser_move_warning()),
            about_origin,
        ];
        return words.into_iter().flatten().collect::<Vec<_>>().join(" ");
    } else if matches!(action, Action::SaveSshKey { .. }) {
        loosening.then_some(loose_new_key_warning())
    } else if matches!(action, Action::RestoreSshKey { .. }) {
        loosening.then_some(loose_restored_key_warning())
    } else {
        loosening.then_some(loosening_warning())
    };
    about_action.into_iter().chain(about_origin).collect::<Vec<_>>().join(" ")
}

/// Whom a pairing trusts: the site a fill names is the extension's word.
fn pair_browser_warning() -> &'static str {
    tr!("Pair only if you just asked for it in the chaveiro extension of this browser. It will \
         see which logins a page has, and tell the agent which page is open.")
}

/// What an export that is not encrypted gives away.
fn unencrypted_export_warning() -> &'static str {
    tr!("The file is not encrypted. Anyone and any program that can read it can read every \
         password, key and card in it.")
}

/// The three sentences the dialog shows before quick unlock is turned on. `after_restart`
/// is `quick_unlock_after_restart`: when it is off, the last sentence adds that a restart
/// needs the password first. `login_password` is `quick_unlock_login_password`: the Touch ID
/// key then also opens with the Mac's login password.
fn quick_unlock_warning(
    max_age_seconds: u64,
    password_after_restart: bool,
    login_password: bool,
) -> [String; 3] {
    quick_unlock_warning_for(
        Mechanism::of_this_system(),
        max_age_seconds,
        password_after_restart,
        login_password,
    )
}

/// [`quick_unlock_warning`] for `mechanism`: the dialog runs on the machine whose daemon
/// opens the vault, and that machine has one of them. Only Touch ID has a login password
/// choice; the others ignore `login_password`.
fn quick_unlock_warning_for(
    mechanism: Mechanism,
    max_age_seconds: u64,
    password_after_restart: bool,
    login_password: bool,
) -> [String; 3] {
    let age = quick_unlock_age(max_age_seconds);
    let (about_who_unlocks, about_who_can_ask) = match mechanism {
        Mechanism::TouchId => (
            if login_password {
                tr!(
                    "Any fingerprint enrolled on this Mac, and anyone who knows its login password, unlocks the vault without the master password. A new fingerprint no longer turns quick unlock off."
                )
            } else {
                tr!(
                    "Any fingerprint enrolled on this Mac unlocks the vault; one enrolled later turns quick unlock off."
                )
            },
            tr!(
                "Any program you run can start the Touch ID prompt, which does not say who asks. Touch the sensor only after you asked chaveiro to unlock."
            ),
        ),
        Mechanism::WindowsHello => (
            tr!("Your Windows PIN also unlocks the vault."),
            tr!(
                "Any program you run can ask Windows Hello for the key; a face needs no click. Approve only while chaveiro's banner shows."
            ),
        ),
        Mechanism::TpmPin => (
            tr!("Anyone who knows the PIN unlocks the vault on this computer."),
            tr!(
                "Any program you run can try PINs; enough wrong ones lock the TPM for everything that uses it."
            ),
        ),
    };
    [
        about_who_unlocks.to_owned(),
        about_who_can_ask.to_owned(),
        // `password_after_restart` is the opposite of `quick_unlock_after_restart`.
        if password_after_restart {
            tr!(
                "It turns off after {age} and at logout until turned on again, and a restart needs the password first.",
                age = age
            )
        } else {
            tr!("It turns off after {age} and at logout until turned on again.", age = age)
        },
    ]
}

/// How long quick unlock lasts, in words: `14 days`, `1 day`, `12 hours`, `90 minutes`.
/// Rounded down to the largest unit that fits at least once.
fn quick_unlock_age(max_age_seconds: u64) -> String {
    match max_age_seconds {
        86_400.. => {
            let days = max_age_seconds / 86_400;
            trn!("{amount} day", "{amount} days", days, amount = days)
        }
        3600.. => {
            let hours = max_age_seconds / 3600;
            trn!("{amount} hour", "{amount} hours", hours, amount = hours)
        }
        _ => {
            let minutes = max_age_seconds / 60;
            trn!("{amount} minute", "{amount} minutes", minutes, amount = minutes)
        }
    }
}

#[cfg(test)]
mod tests;
