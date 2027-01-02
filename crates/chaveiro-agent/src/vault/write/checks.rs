// SPDX-License-Identifier: GPL-3.0-or-later

//! What refuses a write without asking the user, and what is looked at again once the user
//! has approved.

use std::collections::HashSet;

use chaveiro_proto::{ControlError, ErrorCode, FIELD_ORDER_TOUCHED, VaultCustomField, VaultKind};
use chaveiro_vault::model::{FieldKind, FieldSummary, ItemType};
use zeroize::Zeroizing;

use super::content::{
    asked_kind, checkbox_value, field_order_problem, in_named_order, names_after_edit,
};
use super::ssh_key::check_ssh_key_policy;
use super::{Changes, NewItem, WRITTEN_TYPES, Wanted, write_failure};
use crate::daemon::OpenVault;
use crate::vault::commands::{logged_out, not_for_this_vault};
use crate::vault::items::{Refusal, shown_name};
use crate::vault::{ChosenFolder, DatabaseOnly, Deletion, VaultItem, VaultState, WriteError};

/// The refusal of a checkbox `field` set to a value other than true or false. The value is
/// not repeated: it could be a secret typed into the wrong field.
pub(super) fn not_a_checkbox_value(field: &VaultCustomField) -> String {
    format!(
        "(field {:?}): expected true or false for a checkbox | received: another value",
        field.name
    )
}

/// Refuses custom fields asking for a kind no write makes, or for a checkbox without true
/// or false; `operation` starts the message.
fn check_field_kinds(fields: &[VaultCustomField], operation: &str) -> Result<(), Refusal> {
    for field in fields {
        let problem = match asked_kind(field) {
            Err(problem) => Some(problem),
            Ok(Some(FieldKind::Boolean)) if checkbox_value(&field.value).is_none() => {
                Some(not_a_checkbox_value(field))
            }
            Ok(_) => None,
        };
        if let Some(problem) = problem {
            return Err(Refusal::new("invalid-item", format!("({operation}) {problem}")));
        }
    }
    Ok(())
}

/// Refuses a permanent delete in a KeePass database, where only emptying the whole
/// recycle bin deletes what is in it.
pub(in crate::vault) fn check_server_delete(
    vault: &OpenVault,
    operation: &str,
) -> Result<(), Refusal> {
    if vault.kind != VaultKind::Keepass {
        return Ok(());
    }
    Err(Refusal::new(
        "not-a-server-account",
        format!(
            "({operation}): expected a Bitwarden account | received: vault {:?}, a KeePass \
             database; {} empties its recycle bin",
            vault.source,
            vault.command("trash empty")
        ),
    ))
}

/// Refuses to delete an organization's item for good, also for a member who may restore it:
/// it would be gone for every other member too.
pub(super) fn check_personal(item: &VaultItem, operation: &str) -> Result<(), Refusal> {
    let Some(organization) = &item.organization else { return Ok(()) };
    Err(Refusal::new(
        "refused",
        format!(
            "({operation} {:?}): expected a personal item | received: an item of organization \
             {organization}; delete it in the web vault",
            shown_name(item)
        ),
    ))
}

/// Refuses a permanent delete of `ids` unless each is still in the trash.
pub(in crate::vault) fn check_still_trashed(
    vault: &OpenVault,
    operation: &str,
    ids: &[String],
) -> Result<(), String> {
    let trashed: HashSet<String> = vault
        .service
        .trashed_items()
        .map_err(|error| format!("({operation}): {error}"))?
        .into_iter()
        .map(|item| item.id)
        .collect();
    let gone = ids.iter().filter(|id| !trashed.contains(*id)).count();
    if gone == 0 {
        return Ok(());
    }
    Err(format!(
        "({operation}): expected the {} item(s) still in the trash | received: {gone} restored \
         or removed since the dialog asked; nothing was deleted, run the command again",
        ids.len()
    ))
}

/// Refuses a vault that is not unlocked. A write is something the user sets out to do, so
/// unlocking is a step of its own first, rather than a dialog that asks for the master
/// password about an item the daemon cannot read yet.
pub(in crate::vault) fn check_unlocked(vault: &OpenVault) -> Result<(), Refusal> {
    // Before the state: a vault that is only read says so locked or unlocked.
    if !vault.service.capabilities().write {
        return Err(Refusal {
            reason: chaveiro_proto::SourceOperation::Write.refusal_reason(),
            error: not_for_this_vault(vault, chaveiro_proto::SourceOperation::Write),
        });
    }
    check_open(vault)
}

/// Refuses a vault that is locked or logged out.
fn check_open(vault: &OpenVault) -> Result<(), Refusal> {
    match vault.service.state() {
        VaultState::Unlocked { .. } => Ok(()),
        VaultState::LoggedOut { .. } => {
            Err(Refusal { reason: "logged-out", error: logged_out(vault, "write to it") })
        }
        VaultState::Locked { .. } => Err(Refusal {
            reason: "vault-locked",
            error: ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to write to it | received: locked; \
                     {} first",
                    vault.source,
                    vault.command("unlock")
                ),
            ),
        }),
    }
}

/// Refuses to go on with `operation`, which the user approved, when the vault was closed
/// since it had been closed `times_closed` times
/// ([`VaultService::times_closed`](crate::vault::VaultService::times_closed)), even if it
/// is unlocked again: whoever locked it meant to end what was going on. Whether the vault
/// takes writes is for `operation` to check: a key change looks at the file itself.
pub(in crate::vault) fn check_stayed_open(
    vault: &OpenVault,
    operation: &str,
    times_closed: u64,
) -> Result<(), Refusal> {
    check_open(vault)?;
    if vault.service.times_closed() == times_closed {
        return Ok(());
    }
    Err(Refusal::new(
        "vault-locked",
        format!(
            "({operation}): expected the vault to stay unlocked while the dialog was open | \
             received: one that was locked or logged in again meanwhile; nothing was written, \
             run the command again"
        ),
    ))
}

/// Refuses a removal of `name` whose dialog said otherwise than the vault does now about
/// whether it deletes for good: the recycle bin was turned off or on while the user read
/// it.
pub(in crate::vault) fn check_deletes_as_shown(
    vault: &OpenVault,
    operation: &str,
    name: &str,
    deletes_for_good: bool,
) -> Result<(), String> {
    if vault.service.trash_deletes_for_good() == deletes_for_good {
        return Ok(());
    }
    let (said, now) = if deletes_for_good {
        ("deletes for good", "moves to the recycle bin")
    } else {
        ("moves to the recycle bin", "deletes for good")
    };
    Err(format!(
        "({operation} {name:?}): expected a removal that {said}, as the dialog said | received: \
         one that {now} now; nothing was removed, run the command again"
    ))
}

/// What a removal takes, as it was when the user was asked: its digest under a key made for
/// this one request. Ids and counts do not show that another program changed a
/// password or added an empty folder; this does. Neither value is logged or shown.
pub(in crate::vault) struct SeenDeletion<'a> {
    deletion: Deletion<'a>,
    key: Zeroizing<[u8; 32]>,
    digest: [u8; 32],
}

impl<'a> SeenDeletion<'a> {
    pub(in crate::vault) fn take(
        vault: &OpenVault,
        operation: &str,
        deletion: Deletion<'a>,
    ) -> Result<Self, Refusal> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::fill(key.as_mut_slice()).map_err(|error| {
            Refusal::new(
                "unavailable",
                format!(
                    "({operation}): expected the system's random source to answer | received: \
                     {error}"
                ),
            )
        })?;
        let digest = vault.service.deletion_digest(deletion, &key).map_err(|error| {
            let (reason, error) =
                write_failure(operation, &vault.source, vault.kind, None, &error, &|next| {
                    vault.command(next)
                });
            Refusal { reason, error }
        })?;
        Ok(Self { deletion, key, digest })
    }

    /// Refuses content that is no longer what it was. For the check of
    /// [`crate::vault::VaultService::write_if_unchanged`], which reads the file again first.
    pub(in crate::vault) fn check_unchanged(
        &self,
        vault: &OpenVault,
        operation: &str,
    ) -> Result<(), String> {
        let now = vault
            .service
            .deletion_digest(self.deletion, &self.key)
            .map_err(|error| format!("({operation}): {error}"))?;
        if now == self.digest {
            return Ok(());
        }
        Err(format!(
            "({operation}): expected what is to be removed as it was when the dialog asked | \
             received: content another program changed meanwhile; nothing was removed, look at \
             it and run the command again"
        ))
    }
}

/// Refuses `operation` on a vault that is not a KeePass database, which `change` takes,
/// saying where the account of a server makes it instead.
pub(in crate::vault) fn check_keepass(
    vault: &OpenVault,
    operation: &str,
    change: &DatabaseOnly,
) -> Result<(), Refusal> {
    if vault.kind == VaultKind::Keepass {
        return Ok(());
    }
    Err(Refusal::new(
        "not-a-keepass-database",
        format!(
            "({operation}): expected a KeePass database, {} | received: vault {:?}, a Bitwarden \
             account; {}",
            change.expected, vault.source, change.instead
        ),
    ))
}

/// Refuses a new item no client would save: no name, a custom field without a name or of
/// a kind no write makes.
pub(super) fn check_new_item(new: &NewItem<'_>) -> Result<(), Refusal> {
    if new.name().trim().is_empty() {
        let kind = match new {
            NewItem::Login(_) => "login",
            NewItem::Note(_) => "secure note",
            NewItem::Card(_) => "card",
            NewItem::Identity(_) => "identity",
        };
        return Err(Refusal::new(
            "invalid-item",
            format!("(item name): expected a name for the new {kind} | received: an empty one"),
        ));
    }
    check_field_names(new.fields())?;
    check_field_kinds(new.fields(), "vault add")
}

/// The folder `wanted` names, as the vault knows it: `None` when the write leaves the item's
/// folder alone (a new item in no folder, an edit without one), `Some(None)` for an edit
/// that takes the item out of its folder.
///
/// # Errors
/// The vault's refusal of the folder, before any dialog.
pub(super) fn chosen_folder(
    vault: &OpenVault,
    wanted: &Wanted<'_>,
) -> Result<Option<Option<ChosenFolder>>, Refusal> {
    let asked = match wanted {
        Wanted::Create(new, _) => new.folder(),
        Wanted::Edit { changes, .. } => changes.folder(),
        Wanted::Trash { .. } | Wanted::Restore { .. } | Wanted::Delete { .. } => None,
    };
    match asked {
        None => Ok(None),
        Some("") => Ok(Some(None)),
        Some(name) => vault
            .service
            .folder(name)
            .map(|folder| Some(Some(folder)))
            .map_err(|error| Refusal::new(folder_reason(&error), error.to_string())),
    }
}

/// Why the vault would not name a folder: `ambiguous-folder` for a name more than one
/// folder has, so a script can tell it from a name no folder has, and `invalid-folder` for
/// the rest. Shared by every write that resolves a folder by name.
pub(in crate::vault) const fn folder_reason(error: &WriteError) -> &'static str {
    match error {
        WriteError::AmbiguousFolder(_) => "ambiguous-folder",
        _ => "invalid-folder",
    }
}

fn check_field_names(fields: &[VaultCustomField]) -> Result<(), Refusal> {
    match fields.iter().position(|field| field.name.trim().is_empty()) {
        Some(index) => Err(Refusal::new(
            "invalid-item",
            format!(
                "(custom field {}): expected a name, as in name=value | received: an empty one",
                index + 1
            ),
        )),
        None => Ok(()),
    }
}

/// Refuses an item this write is not for: an edit of another type than its changes are
/// for, a trash or restore of a type the daemon does not write, and one the account would
/// refuse to write: an organization's item, an account or item format this client does
/// not write, an item in the trash or, for a restore, outside it.
pub(super) fn check_type(
    item: &VaultItem,
    wanted: &Wanted<'_>,
    kind: VaultKind,
) -> Result<(), Refusal> {
    let refusal = match wanted {
        Wanted::Create(..) => &None,
        Wanted::Edit { .. } => &item.edit_refusal,
        Wanted::Trash { .. } => &item.trash_refusal,
        // Deleted for good on the same terms as restored; `check_personal` asks for more.
        Wanted::Restore { .. } | Wanted::Delete { .. } => &item.restore_refusal,
    };
    refusal_of(item, wanted.operation(), wanted.types(), refusal.as_deref(), kind)
}

/// Why an edit or a trash of `item` would be refused before the dialog, as [`check_type`]
/// refuses it, for the item listing; `None` when it would not be. The edit is the one of the
/// item's own type: a note's edit for a note, a card's for a card. A type the daemon does not
/// edit, such as an SSH key, gets the refusal of a login's edit, the request a client of an
/// older daemon would try.
pub(in crate::vault) fn listed_refusals(
    item: &VaultItem,
    kind: VaultKind,
) -> (Option<String>, Option<String>) {
    let message = |checked: Result<(), Refusal>| checked.err().map(|refusal| refusal.error.message);
    let edited = if WRITTEN_TYPES.contains(&item.item_type) {
        std::slice::from_ref(&item.item_type)
    } else {
        &[ItemType::Login]
    };
    (
        message(refusal_of(
            item,
            Wanted::EDIT_OPERATION,
            edited,
            item.edit_refusal.as_deref(),
            kind,
        )),
        message(refusal_of(
            item,
            Wanted::TRASH_OPERATION,
            WRITTEN_TYPES,
            item.trash_refusal.as_deref(),
            kind,
        )),
    )
}

/// The checks of [`check_type`] for `operation` on an item of one of `types`, with the
/// account's `refusal` of the item. Only an account on a server has a web vault to name.
pub(in crate::vault) fn refusal_of(
    item: &VaultItem,
    operation: &str,
    types: &[ItemType],
    refusal: Option<&str>,
    kind: VaultKind,
) -> Result<(), Refusal> {
    let on_server = kind != VaultKind::Keepass;
    if !types.is_empty() && !types.contains(&item.item_type) {
        // The reason a login edit always gave stays its own.
        let reason = if types == [ItemType::Login] { "not-a-login" } else { "wrong-type" };
        let editable = WRITTEN_TYPES.contains(&item.item_type);
        let hint = if editable {
            "; edit it with the options of its type"
        } else if on_server {
            "; change other kinds in the web vault"
        } else {
            ""
        };
        let expected: Vec<String> = types.iter().map(|kind| item_kind(*kind)).collect();
        return Err(Refusal::new(
            reason,
            format!(
                "({operation} {:?}): expected {} item | received: {}{hint}",
                shown_name(item),
                join_or(&expected),
                item_kind(item.item_type)
            ),
        ));
    }
    match refusal {
        Some(refusal) => {
            let hint = if on_server { "; change it in the web vault" } else { "" };
            let name = shown_name(item);
            Err(Refusal::new("refused", format!("({operation} {name:?}): {refusal}{hint}")))
        }
        None => Ok(()),
    }
}

/// `words` joined as a list read out: `a`, `a or b`, `a, b or c`.
fn join_or(words: &[String]) -> String {
    match words {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

/// An item's kind in words.
pub(super) fn item_kind(item_type: ItemType) -> String {
    match item_type {
        ItemType::Login => "a login".to_owned(),
        ItemType::SecureNote => "a secure note".to_owned(),
        ItemType::Card => "a card".to_owned(),
        ItemType::Identity => "an identity".to_owned(),
        ItemType::SshKey => "an SSH key".to_owned(),
        ItemType::BankAccount => "a bank account".to_owned(),
        ItemType::DriversLicense => "a driver's licence".to_owned(),
        ItemType::Passport => "a passport".to_owned(),
        ItemType::Unknown(number) => format!("an item of type {number}"),
    }
}

/// Refuses an edit that changes nothing, that empties the name, that removes a custom
/// field the item does not have, or whose order of the custom fields does not name each
/// of them once.
pub(super) fn check_changes(item: &VaultItem, changes: Changes<'_>) -> Result<(), Refusal> {
    let name = shown_name(item);
    let (fields, remove_fields) = changes.fields();
    if changes.touched().is_empty() {
        return Err(Refusal::new(
            "nothing-to-change",
            format!(
                "(vault edit {name:?}): expected at least one field to change | received: none"
            ),
        ));
    }
    if changes.name().is_some_and(|new| new.trim().is_empty()) {
        return Err(Refusal::new(
            "invalid-item",
            format!("(vault edit {name:?}): expected a new name | received: an empty one"),
        ));
    }
    check_field_names(fields)?;
    check_field_kinds(fields, &format!("vault edit {name:?}"))?;
    for field in fields {
        // The write sets the first field of the name that holds a value, so that is the one
        // to check; a linked field of the name only counts when no other field has it.
        let named = |old: &&FieldSummary| old.name == field.name;
        let Some(old) = item
            .custom_fields
            .iter()
            .find(|old| named(old) && old.kind != FieldKind::Linked)
            .or_else(|| item.custom_fields.iter().find(named))
        else {
            continue;
        };
        // Checked above: what is left is a kind a write makes, or none.
        match (old.kind, asked_kind(field).ok().flatten()) {
            // A linked field shows another field and holds no value to set.
            (FieldKind::Linked, _) => {
                return Err(Refusal::new(
                    "invalid-item",
                    format!(
                        "(vault edit {name:?} field {:?}): expected a field that holds a value | \
                         received: a linked field; change it in the web vault",
                        field.name
                    ),
                ));
            }
            // A checkbox stays one unless the request asks for text.
            (FieldKind::Boolean, None) if checkbox_value(&field.value).is_none() => {
                return Err(Refusal::new(
                    "invalid-item",
                    format!("(vault edit {name:?}) {}", not_a_checkbox_value(field)),
                ));
            }
            _ => {}
        }
    }
    let known: Vec<&str> = item
        .custom_fields
        .iter()
        .filter(|field| field.kind != FieldKind::Linked)
        .map(|field| field.name.as_str())
        .collect();
    if let Some(missing) = remove_fields.iter().find(|asked| !known.contains(&asked.as_str())) {
        let known: Vec<String> = known.iter().map(|name| format!("{name:?}")).collect();
        return Err(Refusal::new(
            "unknown-field",
            format!(
                "(vault edit {name:?}): expected a custom field to remove, one of {} | \
                 received: {missing:?}",
                if known.is_empty() { "none".to_owned() } else { known.join(" | ") }
            ),
        ));
    }
    // An edit names a field, so a name two fields that hold a value share does not say
    // which one: a removal would take both and a value go to the first.
    let asked = fields.iter().map(|field| &field.name).chain(remove_fields);
    for asked in asked {
        let count = known.iter().filter(|known| **known == asked.as_str()).count();
        if count > 1 {
            return Err(Refusal::new(
                "invalid-item",
                format!(
                    "(vault edit {name:?} field {asked:?}): expected a name one custom field \
                     has | received: {count} fields named {asked:?}; change them in the web vault"
                ),
            ));
        }
    }
    if let Some(order) = changes.field_order() {
        let after = names_after_edit(&item.custom_fields, fields, remove_fields);
        let Some(ordered) = in_named_order(after.clone(), order, String::as_str) else {
            return Err(Refusal::new(
                "invalid-item",
                field_order_problem(&format!("vault edit {name:?}"), &after, order),
            ));
        };
        // An order the fields already have, with nothing else to do, is an edit of nothing.
        if ordered == after && changes.touched() == [FIELD_ORDER_TOUCHED] {
            return Err(Refusal::new(
                "nothing-to-change",
                format!(
                    "(vault edit {name:?}): expected at least one field to change | received: \
                     the custom fields in the order they have"
                ),
            ));
        }
    }
    if let Changes::SshKey(changes) = changes {
        check_ssh_key_policy(name, changes, &item.custom_fields)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
