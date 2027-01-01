// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes to the vault over the control channel: create and edit a login, secure note,
//! card or identity, create an SSH key item, move any of those to the trash and bring it
//! back, and generate a password. A restore rebuilds the key list, so a restored SSH key
//! item is served again.
//!
//! A new SSH key is generated here only after the user approves; an imported one arrives
//! decrypted from the client, which read the key file. Either way the item holds the
//! private key as an unencrypted OpenSSH PEM, encrypted under the item key by the vault.
//!
//! A write is asked about at least as strictly as a reveal. The dialog asks whatever
//! `[vault].cli_gate` says, and one click when it says `none`: a value released to a
//! script that asked once costs nothing more, while a write nobody saw could replace a
//! password the user relies on. A terminal asks for the master password, as it does for a
//! reveal. The daemon's own window gets no exemption: it does not write yet, and a click
//! there is no approval of this item.
//!
//! What can be refused without the user is refused before the dialog: a vault that is not
//! unlocked, an item that is unknown, ambiguous or of another type than the write is for,
//! an item the account would not write (an organization's, a sealed blob, an account at
//! security version 2 or more, one in the trash, or for a restore one outside it), content
//! that does not read back as stored, an edit that changes nothing or sets a checkbox to
//! something other than true or false. The dialog shows the values a save writes, except
//! secrets, which it names; of a card number, only its last four digits. Every write that
//! gets past those checks is one audit record, allowed, denied or failed, naming the item
//! and what the write touched. Never a value.

use std::collections::HashSet;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink, WritePurpose};
use chaveiro_core::config::{Config, KeyConfig, KeySource as ConfiguredSource, VaultKeySelector};
use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_core::policy_change::{PolicySetting as CorePolicySetting, policy_changes};
use chaveiro_core::synced_policy::policy_setting;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, FIELD_ORDER_TOUCHED, FOLDER_FIELD, PasswordRules, SecretText,
    SshKeyMaterial, VaultCard, VaultCardChanges, VaultCustomField, VaultFieldKind, VaultIdentity,
    VaultIdentityChanges, VaultIdentityFields, VaultKind, VaultLogin, VaultLoginChanges,
    VaultNewItem, VaultNewSshKey, VaultNote, VaultNoteChanges, VaultSshKeyChanges,
    VaultSshKeyCreated, VaultSshKeyPolicy, VaultWritten,
};
use chaveiro_ssh::agent::{Judgement, QuestionOutcome};
use chaveiro_ssh::key::{PublicKeyInfo, UnlockError};
use chaveiro_ssh::new_key::{KeyFile, NewKey, NewKeyAlgorithm};
use chaveiro_vault::account::system_rng;
use chaveiro_vault::generator::{self, generate_password};
use chaveiro_vault::model::{
    CardItem, CustomField, CustomValue, FieldKind, FieldSummary, IdentityItem, ItemType, LoginItem,
    LoginUri, NoteItem, SshKeyItem, ssh_key_policy,
};
use prompt::ItemPart;
use zeroize::Zeroizing;

use super::collections;
use super::commands::{
    audit_outcome_of, judge_master_password, keyring_advice, logged_out, not_answered,
    not_for_this_vault, open_vault, record_question, vault_event,
};
use super::items::{Refusal, find_item, may_be_named, shown_name};
use super::{
    CheckedWriteError, ChosenFolder, ClosedVault, DatabaseOnly, Deletion, EditableItem,
    PlannedWrite, VaultItem, VaultSshKey, VaultState, WriteError, Written,
};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault, VaultCommand};

/// A new item a client asked for.
#[derive(Clone, Copy)]
pub(crate) enum NewItem<'a> {
    Login(&'a VaultLogin),
    Note(&'a VaultNote),
    Card(&'a VaultCard),
    Identity(&'a VaultIdentity),
}

impl<'a> From<&'a VaultNewItem> for NewItem<'a> {
    fn from(item: &'a VaultNewItem) -> Self {
        match item {
            VaultNewItem::Login(login) => Self::Login(login),
            VaultNewItem::Note(note) => Self::Note(note),
            VaultNewItem::Card(card) => Self::Card(card),
            VaultNewItem::Identity(identity) => Self::Identity(identity),
        }
    }
}

/// Where a client asked a new item of an organization to go, as it named it.
#[derive(Clone, Copy)]
pub(crate) struct AskedPlace<'a> {
    organization: &'a str,
    collections: &'a [String],
}

impl NewItem<'_> {
    /// The name, custom fields and folder, which a new item of every type has.
    fn parts(&self) -> (&str, &[VaultCustomField], Option<&str>) {
        // A macro, not a function: each item is its own type with these fields.
        macro_rules! parts {
            ($item:ident) => {
                (&$item.name, &$item.fields, $item.folder.as_deref())
            };
        }
        match self {
            Self::Login(item) => parts!(item),
            Self::Note(item) => parts!(item),
            Self::Card(item) => parts!(item),
            Self::Identity(item) => parts!(item),
        }
    }

    fn name(&self) -> &str {
        self.parts().0
    }

    fn fields(&self) -> &[VaultCustomField] {
        self.parts().1
    }

    /// The folder the new item goes in, by name; `None` for no folder.
    fn folder(&self) -> Option<&str> {
        self.parts().2.filter(|folder| !folder.is_empty())
    }

    /// The item as the vault writes it. The fields were checked before the dialog, so
    /// this does not fail in practice.
    fn content(&self) -> Result<EditableItem, WriteError> {
        Ok(match self {
            Self::Login(login) => EditableItem::Login(login_of(login)?),
            Self::Note(note) => EditableItem::Note(NoteItem {
                name: note.name.clone(),
                notes: note.notes.as_ref().and_then(secret),
                fields: custom_fields(&note.fields)?,
                favorite: note.favorite,
                folder_id: None,
            }),
            Self::Card(card) => EditableItem::Card(CardItem {
                name: card.name.clone(),
                notes: card.notes.as_ref().and_then(secret),
                cardholder_name: card.cardholder_name.as_deref().and_then(text),
                brand: card.brand.as_deref().and_then(text),
                number: card.number.as_ref().and_then(secret),
                exp_month: card.exp_month.as_deref().and_then(text),
                exp_year: card.exp_year.as_deref().and_then(text),
                code: card.code.as_ref().and_then(secret),
                fields: custom_fields(&card.fields)?,
                favorite: card.favorite,
                folder_id: None,
            }),
            Self::Identity(identity) => {
                let mut item = IdentityItem {
                    name: identity.name.clone(),
                    notes: identity.notes.as_ref().and_then(secret),
                    fields: custom_fields(&identity.fields)?,
                    favorite: identity.favorite,
                    ..IdentityItem::default()
                };
                set_identity_fields(&mut item, &identity.identity);
                EditableItem::Identity(Box::new(item))
            }
        })
    }

    /// What the dialog shows of the new item.
    fn dialog(&self) -> prompt::Action {
        match self {
            Self::Login(login) => {
                prompt::Action::SaveLogin { new: true, changes: new_login_changes(login) }
            }
            Self::Note(note) => {
                let mut shown = Vec::new();
                common_new_changes(&mut shown, note.notes.as_ref(), &note.fields, note.favorite);
                save_item(prompt::ItemKind::SecureNote, true, shown)
            }
            Self::Card(card) => {
                let mut shown = Vec::new();
                if let Some(brand) = card.brand.as_deref().and_then(text) {
                    shown.push(prompt::LoginChange::Brand { brand: Some(brand) });
                }
                if let Some(number) = &card.number {
                    shown.extend(number_change(number));
                }
                if let Some(expiry) = expiry(card.exp_month.as_deref(), card.exp_year.as_deref()) {
                    shown.push(prompt::LoginChange::Expiry { expiry: Some(expiry) });
                }
                name_set(
                    &mut shown,
                    "cardholder name",
                    ItemPart::CardholderName,
                    card.cardholder_name.as_deref(),
                );
                name_set(
                    &mut shown,
                    "security code",
                    ItemPart::CardSecurityCode,
                    card.code.as_ref().map(SecretText::expose),
                );
                common_new_changes(&mut shown, card.notes.as_ref(), &card.fields, card.favorite);
                save_item(prompt::ItemKind::Card, true, shown)
            }
            Self::Identity(identity) => {
                let mut shown = Vec::new();
                let fields = &identity.identity;
                if let Some(name) = person_name(&fields.named(), None) {
                    shown.push(prompt::LoginChange::PersonName { name: Some(name) });
                }
                if let Some(email) = fields.email.as_deref().and_then(text) {
                    shown.push(prompt::LoginChange::Email { email: Some(email) });
                }
                for (field, value) in fields.named() {
                    if value.is_some_and(|value| !value.is_empty())
                        && let Some((words, part)) = identity_words(field)
                    {
                        shown.push(named(words, part));
                    }
                }
                common_new_changes(
                    &mut shown,
                    identity.notes.as_ref(),
                    &identity.fields,
                    identity.favorite,
                );
                save_item(prompt::ItemKind::Identity, true, shown)
            }
        }
    }
}

/// The changes to an item a client asked for.
#[derive(Clone, Copy)]
pub(crate) enum Changes<'a> {
    Login(&'a VaultLoginChanges),
    Note(&'a VaultNoteChanges),
    Card(&'a VaultCardChanges),
    Identity(&'a VaultIdentityChanges),
    SshKey(&'a VaultSshKeyChanges),
}

impl Changes<'_> {
    fn touched(&self) -> Vec<String> {
        match self {
            Self::Login(changes) => changes.touched(),
            Self::Note(changes) => changes.touched(),
            Self::Card(changes) => changes.touched(),
            Self::Identity(changes) => changes.touched(),
            Self::SshKey(changes) => changes.touched(),
        }
    }

    fn name(&self) -> Option<&String> {
        self.common().name
    }

    /// The custom fields set and removed.
    fn fields(&self) -> (&[VaultCustomField], &[String]) {
        let common = self.common();
        (common.fields, common.remove_fields)
    }

    /// The folder the item moves to, by name, if the changes give one: empty for none.
    fn folder(&self) -> Option<&str> {
        self.common().folder
    }

    /// The new order of the custom fields, if the changes give one.
    fn field_order(&self) -> Option<&[String]> {
        self.common().order
    }

    /// What every item type changes alike.
    fn common(&self) -> CommonChanges<'_> {
        // A macro, not a function: each set of changes is its own type with these fields.
        macro_rules! common {
            ($changes:ident) => {
                CommonChanges {
                    name: $changes.name.as_ref(),
                    notes: $changes.notes.as_ref(),
                    favorite: $changes.favorite,
                    fields: &$changes.fields,
                    remove_fields: &$changes.remove_fields,
                    order: $changes.field_order.as_deref(),
                    folder: $changes.folder.as_deref(),
                }
            };
        }
        match self {
            Self::Login(changes) => common!(changes),
            Self::Note(changes) => common!(changes),
            Self::Card(changes) => common!(changes),
            Self::Identity(changes) => common!(changes),
            // An SSH key edit sets no custom field by name and no favorite: its policy
            // fields are set by setting (see [`apply_ssh_key_changes`]).
            Self::SshKey(changes) => CommonChanges {
                name: changes.name.as_ref(),
                notes: changes.notes.as_ref(),
                favorite: None,
                fields: &[],
                remove_fields: &[],
                order: None,
                folder: changes.folder.as_deref(),
            },
        }
    }

    const fn item_type(&self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::Note(_) => ItemType::SecureNote,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
            Self::SshKey(_) => ItemType::SshKey,
        }
    }

    /// `current` with the changes made, refused when it is another type than they are for.
    fn apply(&self, current: EditableItem) -> Result<EditableItem, WriteError> {
        match (self, current) {
            (Self::Login(changes), EditableItem::Login(item)) => {
                apply_changes(item, changes).map(EditableItem::Login)
            }
            (Self::Note(changes), EditableItem::Note(item)) => {
                apply_note_changes(item, changes).map(EditableItem::Note)
            }
            (Self::Card(changes), EditableItem::Card(item)) => {
                apply_card_changes(item, changes).map(EditableItem::Card)
            }
            (Self::Identity(changes), EditableItem::Identity(item)) => {
                apply_identity_changes(*item, changes)
                    .map(|item| EditableItem::Identity(Box::new(item)))
            }
            (Self::SshKey(changes), EditableItem::SshKey(item)) => {
                apply_ssh_key_changes(item, changes).map(EditableItem::SshKey)
            }
            (changes, other) => Err(WriteError::Refused(format!(
                "(vault edit): expected {} | received: {}",
                item_kind(changes.item_type()),
                item_kind(other.item_type())
            ))),
        }
    }

    /// What the dialog shows of the edit of `found`, which holds `current`.
    fn dialog(&self, found: Option<&VaultItem>, current: Option<&EditableItem>) -> prompt::Action {
        let (fields, remove_fields) = self.fields();
        let mut shown = Vec::new();
        if let Some(name) = self.name() {
            shown.push(prompt::LoginChange::Rename { name: name.clone() });
        }
        let kind = match self {
            Self::Login(changes) => {
                return prompt::Action::SaveLogin {
                    new: false,
                    changes: edit_changes(changes, found),
                };
            }
            Self::Note(changes) => {
                name_changed(&mut shown, "notes", ItemPart::Notes, changes.notes.is_some());
                prompt::ItemKind::SecureNote
            }
            Self::Card(changes) => {
                card_edit_changes(&mut shown, changes, current);
                prompt::ItemKind::Card
            }
            Self::Identity(changes) => {
                identity_edit_changes(&mut shown, changes, current);
                prompt::ItemKind::Identity
            }
            Self::SshKey(changes) => {
                ssh_key_edit_changes(&mut shown, changes, current);
                prompt::ItemKind::SshKey
            }
        };
        let favorite = match self {
            Self::Note(changes) => changes.favorite,
            Self::Card(changes) => changes.favorite,
            Self::Identity(changes) => changes.favorite,
            Self::Login(_) | Self::SshKey(_) => None,
        };
        field_changes(&mut shown, fields, remove_fields, self.field_order(), found);
        favorite_change(&mut shown, favorite);
        save_item(kind, false, shown)
    }
}

/// One write a client asked for.
pub(crate) enum Wanted<'a> {
    /// A new item: the user's own, or an organization's in the collections named.
    Create(NewItem<'a>, Option<AskedPlace<'a>>),
    Edit {
        item: &'a str,
        changes: Changes<'a>,
    },
    Trash {
        item: &'a str,
    },
    Restore {
        item: &'a str,
    },
    Delete {
        item: &'a str,
    },
}

impl Wanted<'_> {
    const EDIT_OPERATION: &'static str = "vault edit";
    const TRASH_OPERATION: &'static str = "vault rm";
    const RESTORE_OPERATION: &'static str = "vault restore";
    const DELETE_OPERATION: &'static str = "vault trash delete";

    /// The command line's name for it, which error messages start with.
    const fn operation(&self) -> &'static str {
        match self {
            Self::Create(..) => "vault add",
            Self::Edit { .. } => Self::EDIT_OPERATION,
            Self::Trash { .. } => Self::TRASH_OPERATION,
            Self::Restore { .. } => Self::RESTORE_OPERATION,
            Self::Delete { .. } => Self::DELETE_OPERATION,
        }
    }

    /// What the audit log records as its purpose: `create`, `create card`, `edit
    /// <fields>`, `trash`, `delete`, `restore`. `deletes_for_good` is whether a trash
    /// deletes in this vault (see [`Wanted::deletes_for_good`]): the log says `delete`
    /// then, as the dialog does.
    fn purpose(&self, deletes_for_good: bool) -> String {
        let fields;
        let purpose = match self {
            Self::Create(NewItem::Login(_), _) => WritePurpose::Create,
            Self::Create(NewItem::Note(_), _) => WritePurpose::CreateNote,
            Self::Create(NewItem::Card(_), _) => WritePurpose::CreateCard,
            Self::Create(NewItem::Identity(_), _) => WritePurpose::CreateIdentity,
            Self::Edit { changes, .. } => {
                fields = changes.touched().join(", ");
                WritePurpose::Edit(&fields)
            }
            Self::Trash { .. } if deletes_for_good => WritePurpose::Delete,
            Self::Trash { .. } => WritePurpose::Trash,
            Self::Restore { .. } => WritePurpose::Restore,
            Self::Delete { .. } => WritePurpose::Delete,
        };
        purpose.to_string()
    }

    /// Whether this write deletes an item for good, with nothing to restore it from: a
    /// trash in a vault that has none to move it to. Asked of the vault before the dialog,
    /// so the user is told what the write does.
    fn deletes_for_good(&self, vault: &OpenVault) -> bool {
        match self {
            Self::Delete { .. } => true,
            Self::Trash { .. } => vault.service.trash_deletes_for_good(),
            _ => false,
        }
    }

    /// What the dialog asks to do. `found` is the item an edit changes, as listed, and
    /// `current` its content. `deletes_for_good` is [`Wanted::deletes_for_good`].
    fn action(
        &self,
        found: Option<&VaultItem>,
        current: Option<&EditableItem>,
        deletes_for_good: bool,
    ) -> prompt::Action {
        match self {
            Self::Create(new, _) => new.dialog(),
            Self::Edit { changes, .. } => changes.dialog(found, current),
            Self::Trash { .. } if deletes_for_good => prompt::Action::DeleteItem,
            Self::Trash { .. } => prompt::Action::TrashItem,
            Self::Restore { .. } => prompt::Action::RestoreItem,
            Self::Delete { .. } => prompt::Action::DeleteItem,
        }
    }

    /// The item types it may be about.
    fn types(&self) -> &'static [ItemType] {
        match self {
            Self::Create(..) => &[],
            Self::Edit { changes, .. } => match changes.item_type() {
                ItemType::SecureNote => &[ItemType::SecureNote],
                ItemType::Card => &[ItemType::Card],
                ItemType::Identity => &[ItemType::Identity],
                ItemType::SshKey => &[ItemType::SshKey],
                _ => &[ItemType::Login],
            },
            Self::Trash { .. } | Self::Restore { .. } | Self::Delete { .. } => WRITTEN_TYPES,
        }
    }
}

/// The item types the daemon writes: the ones it edits, moves to the trash and brings back.
/// An SSH key's edit leaves the key alone; an account refuses it, a KeePass database takes
/// it.
pub(super) const WRITTEN_TYPES: &[ItemType] =
    &[ItemType::Login, ItemType::SecureNote, ItemType::Card, ItemType::Identity, ItemType::SshKey];

/// A save of an item of `kind`, for the dialog.
const fn save_item(
    kind: prompt::ItemKind,
    new: bool,
    changes: Vec<prompt::LoginChange>,
) -> prompt::Action {
    prompt::Action::SaveItem { kind, new, changes }
}

/// Names `what`, the `part` of the item, when `value` holds something.
fn name_set(shown: &mut Vec<prompt::LoginChange>, what: &str, part: ItemPart, value: Option<&str>) {
    name_changed(shown, what, part, value.is_some_and(|value| !value.is_empty()));
}

/// Names `what`, the `part` of the item, when `changed`.
fn name_changed(shown: &mut Vec<prompt::LoginChange>, what: &str, part: ItemPart, changed: bool) {
    if changed {
        shown.push(named(what, part));
    }
}

/// How the dialog names `field` of an item whose field of that name was of kind `old`, with
/// the part that stands for it: a hidden field, a checkbox or a field, and its name.
fn custom_field_named(field: &VaultCustomField, old: Option<FieldKind>) -> prompt::LoginChange {
    let words = kind_words(field, old);
    let name = field.name.clone();
    let part = match words {
        "hidden field" => ItemPart::HiddenField { name },
        "checkbox" => ItemPart::Checkbox { name },
        _ => ItemPart::Field { name },
    };
    named(&format!("{words} {}", field.name), part)
}

/// The notes, custom fields and favorite of a new item, by name, as for a new login.
fn common_new_changes(
    shown: &mut Vec<prompt::LoginChange>,
    notes: Option<&SecretText>,
    fields: &[VaultCustomField],
    favorite: bool,
) {
    name_set(shown, "notes", ItemPart::Notes, notes.map(SecretText::expose));
    for field in fields {
        shown.push(custom_field_named(field, None));
    }
    name_changed(shown, "favorite", ItemPart::Favorite, favorite);
}

/// What the dialog shows of a card number: its last four ASCII digits, or its name alone
/// when it has too few digits to show four without showing most of it. An empty number
/// removes it. Counts and reads the digits in place: no copy of the whole number is made
/// outside the zeroizing text it comes in.
fn number_change(number: &SecretText) -> Option<prompt::LoginChange> {
    number_change_of(number.expose())
}

/// [`number_change`] of a number read from the vault, for a move.
pub(super) fn number_change_of(text: &str) -> Option<prompt::LoginChange> {
    if text.trim().is_empty() {
        return Some(prompt::LoginChange::CardNumber { last_four: None });
    }
    if text.bytes().filter(u8::is_ascii_digit).count() < 8 {
        return Some(named("card number", ItemPart::CardNumber));
    }
    // ASCII digits are single bytes in UTF-8 and never part of a longer character.
    let reversed: String =
        text.bytes().rev().filter(u8::is_ascii_digit).take(4).map(char::from).collect();
    Some(prompt::LoginChange::CardNumber { last_four: Some(reversed.chars().rev().collect()) })
}

/// A card's expiry as the dialog shows it, `03/2031`, with `?` for an unknown half;
/// `None` when both are unknown.
pub(super) fn expiry(month: Option<&str>, year: Option<&str>) -> Option<String> {
    let month = month.map(str::trim).filter(|month| !month.is_empty());
    let year = year.map(str::trim).filter(|year| !year.is_empty());
    if month.is_none() && year.is_none() {
        return None;
    }
    let month = month.map_or_else(
        || "?".to_owned(),
        |month| match month.parse::<u8>() {
            Ok(number) => format!("{number:02}"),
            Err(_) => month.to_owned(),
        },
    );
    Some(format!("{month}/{}", year.unwrap_or("?")))
}

/// The title, first, middle and last name of an identity as one name, from `named`
/// (the new values) over `current`; `None` when none is set.
pub(super) fn person_name(
    named: &[(&'static str, Option<&str>)],
    current: Option<&IdentityItem>,
) -> Option<String> {
    let current = current.map(IdentityItem::wire_fields);
    let parts: Vec<&str> = [
        ("title", "title"),
        ("first_name", "firstName"),
        ("middle_name", "middleName"),
        ("last_name", "lastName"),
    ]
    .iter()
    .filter_map(|(field, wire)| {
        let new = named.iter().find(|(name, _)| name == field).and_then(|(_, value)| *value);
        let old = current
            .as_ref()
            .and_then(|current| current.iter().find(|(name, _)| name == wire))
            .and_then(|(_, value)| *value);
        new.or(old).map(str::trim).filter(|part| !part.is_empty())
    })
    .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// How the dialog names an identity field it does not show, by the key a write gives it or
/// the one the clients store it under; `None` for the ones on lines of their own (the
/// person's name and the email).
pub(super) fn identity_words(field: &str) -> Option<(&'static str, ItemPart)> {
    Some(match field {
        "ssn" => ("SSN", ItemPart::SocialSecurityNumber),
        "passport_number" | "passportNumber" => ("passport number", ItemPart::PassportNumber),
        "license_number" | "licenseNumber" => ("licence number", ItemPart::LicenceNumber),
        "username" => ("user name", ItemPart::UserName),
        "address1" => ("address line 1", ItemPart::AddressLine1),
        "address2" => ("address line 2", ItemPart::AddressLine2),
        "address3" => ("address line 3", ItemPart::AddressLine3),
        "city" => ("city", ItemPart::City),
        "state" => ("state", ItemPart::State),
        "postal_code" | "postalCode" => ("postal code", ItemPart::PostalCode),
        "country" => ("country", ItemPart::Country),
        "company" => ("company", ItemPart::Company),
        "phone" => ("phone", ItemPart::Phone),
        _ => return None,
    })
}

/// The dialog's lines for an edit of a card that holds `current`: the brand, the number's
/// last digits and the expiry as they will be, the rest by name.
fn card_edit_changes(
    shown: &mut Vec<prompt::LoginChange>,
    changes: &VaultCardChanges,
    current: Option<&EditableItem>,
) {
    let current = match current {
        Some(EditableItem::Card(card)) => Some(card),
        _ => None,
    };
    if let Some(brand) = &changes.brand {
        shown.push(prompt::LoginChange::Brand { brand: text(brand) });
    }
    if let Some(number) = &changes.number {
        shown.extend(number_change(number));
    }
    if changes.exp_month.is_some() || changes.exp_year.is_some() {
        let pick = |new: &Option<String>, old: Option<&Option<String>>| match new {
            Some(new) => Some(new.clone()),
            None => old.and_then(Clone::clone),
        };
        let month = pick(&changes.exp_month, current.map(|card| &card.exp_month));
        let year = pick(&changes.exp_year, current.map(|card| &card.exp_year));
        shown.push(prompt::LoginChange::Expiry {
            expiry: expiry(month.as_deref(), year.as_deref()),
        });
    }
    name_changed(
        shown,
        "cardholder name",
        ItemPart::CardholderName,
        changes.cardholder_name.is_some(),
    );
    name_changed(shown, "security code", ItemPart::CardSecurityCode, changes.code.is_some());
    name_changed(shown, "notes", ItemPart::Notes, changes.notes.is_some());
}

/// The dialog's lines for an edit of an identity that holds `current`: the name and email
/// as they will be, the rest by name.
fn identity_edit_changes(
    shown: &mut Vec<prompt::LoginChange>,
    changes: &VaultIdentityChanges,
    current: Option<&EditableItem>,
) {
    let current = match current {
        Some(EditableItem::Identity(identity)) => Some(&**identity),
        _ => None,
    };
    let named_now = changes.identity.named();
    let name_parts = ["title", "first_name", "middle_name", "last_name"];
    if named_now.iter().any(|(field, value)| value.is_some() && name_parts.contains(field)) {
        shown.push(prompt::LoginChange::PersonName { name: person_name(&named_now, current) });
    }
    if let Some(email) = &changes.identity.email {
        shown.push(prompt::LoginChange::Email { email: text(email) });
    }
    for (field, value) in named_now {
        if value.is_some()
            && let Some((words, part)) = identity_words(field)
        {
            shown.push(named(words, part));
        }
    }
    name_changed(shown, "notes", ItemPart::Notes, changes.notes.is_some());
}

/// The dialog's lines for an edit of an SSH key item that holds `current`: each setting of
/// the policy it carries that changes, worded as `chaveiro ssh-set-policy` words it, then
/// the notes by name. Policy fields set to the value they read as already get one line by
/// name, so the dialog still says they are written.
fn ssh_key_edit_changes(
    shown: &mut Vec<prompt::LoginChange>,
    changes: &VaultSshKeyChanges,
    current: Option<&EditableItem>,
) {
    let current = match current {
        Some(EditableItem::SshKey(item)) => Some(item),
        _ => None,
    };
    let touches_policy = !changes.policy.is_empty() || !changes.reset_policy.is_empty();
    let mut lines = Vec::new();
    if let Some(item) = current {
        let after = with_policy_changes(item.fields.clone(), changes);
        let (old, _) = ssh_key_policy(&policy_pairs(&item.fields));
        let (new, _) = ssh_key_policy(&policy_pairs(&after));
        lines = policy_changes(&old, &new)
            .into_iter()
            .map(|change| prompt::LoginChange::Policy {
                setting: change.setting.as_str().to_owned(),
                from: change.from,
                to: change.to,
                loosens: change.loosens,
            })
            .collect();
    }
    if touches_policy && lines.is_empty() {
        lines.push(named("policy", ItemPart::Policy));
    }
    shown.extend(lines);
    name_changed(shown, "notes", ItemPart::Notes, changes.notes.is_some());
}

/// The custom fields of an SSH key item as the policy reader takes them: (name, value) of
/// each that holds a value, a checkbox as `true` or `false`.
fn policy_pairs(fields: &[CustomField]) -> Vec<(String, String)> {
    fields
        .iter()
        .filter_map(|field| {
            let value = match &field.value {
                CustomValue::Text(Some(value)) => value.clone(),
                CustomValue::Hidden(Some(value)) => value.as_str().to_owned(),
                CustomValue::Boolean(Some(value)) => value.to_string(),
                _ => return None,
            };
            Some((field_name(field).to_owned(), value))
        })
        .collect()
}

/// Whether `field` is a `chaveiro.*` field of policy `setting`, by the name the policy
/// reader matches: any case, spaces around it ignored.
fn is_policy_field(field: &CustomField, setting: &str) -> bool {
    !matches!(field.value, CustomValue::Linked(_))
        && policy_setting(field_name(field)).is_some_and(|name| name.eq_ignore_ascii_case(setting))
}

/// `fields` with the policy of `changes` written: a reset setting loses every field that
/// carries it; a set one takes the new value in the first field that carries it, keeping
/// that field's name and kind, and loses the others, so the item carries the value asked
/// for and no other; a setting no field carries gets a `chaveiro.<setting>` text field at
/// the end. Every other field stays as it was.
fn with_policy_changes(
    mut fields: Vec<CustomField>,
    changes: &VaultSshKeyChanges,
) -> Vec<CustomField> {
    for setting in &changes.reset_policy {
        fields.retain(|field| !is_policy_field(field, setting));
    }
    for (setting, value) in changes.policy.settings() {
        let mut first = true;
        fields.retain_mut(|field| {
            if !is_policy_field(field, setting) {
                return true;
            }
            if !std::mem::take(&mut first) {
                return false;
            }
            field.value = match (&field.value, value.parse::<bool>()) {
                (CustomValue::Hidden(_), _) => {
                    CustomValue::Hidden(Some(Zeroizing::new(value.clone())))
                }
                (CustomValue::Boolean(_), Ok(flag)) => CustomValue::Boolean(Some(flag)),
                _ => CustomValue::Text(Some(value.clone())),
            };
            true
        });
        if first {
            fields.push(CustomField::text(format!("chaveiro.{setting}"), value));
        }
    }
    fields
}

/// Refuses an SSH key item edit whose policy would not read back as asked: a value the
/// reader warns about, a setting it does not know, one both set and reset, or a reset of a
/// setting the item `listed` does not carry.
fn check_ssh_key_policy(
    name: &str,
    changes: &VaultSshKeyChanges,
    listed: &[FieldSummary],
) -> Result<(), Refusal> {
    let operation = format!("vault edit {name:?}");
    let (_, warnings) = ssh_key_policy(&policy_fields(&changes.policy));
    if let Some(warning) = warnings.first() {
        return Err(Refusal::new(
            "invalid-policy",
            format!("({operation}) {warning}; nothing was saved"),
        ));
    }
    let set: Vec<&str> = changes.policy.settings().into_iter().map(|(name, _)| name).collect();
    for asked in &changes.reset_policy {
        let settings = CorePolicySetting::ALL.map(CorePolicySetting::as_str);
        let Some(setting) = settings.into_iter().find(|known| known.eq_ignore_ascii_case(asked))
        else {
            return Err(Refusal::new(
                "invalid-policy",
                format!(
                    "({operation} policy reset): expected one of {} | received: {asked:?}",
                    settings.join(", ")
                ),
            ));
        };
        if set.contains(&setting) {
            return Err(Refusal::new(
                "invalid-policy",
                format!(
                    "({operation} policy {setting}): expected it set or reset | received: both"
                ),
            ));
        }
        let carried = listed.iter().any(|field| {
            field.kind != FieldKind::Linked
                && policy_setting(&field.name)
                    .is_some_and(|name| name.eq_ignore_ascii_case(setting))
        });
        if !carried {
            return Err(Refusal::new(
                "unknown-field",
                format!(
                    "({operation} policy reset): expected a setting the item carries | \
                     received: {setting}, which no chaveiro.{setting} field holds"
                ),
            ));
        }
    }
    Ok(())
}

/// The dialog's lines for custom fields set, removed and put in another `order` on
/// `found`, the same for every item type.
fn field_changes(
    shown: &mut Vec<prompt::LoginChange>,
    fields: &[VaultCustomField],
    remove_fields: &[String],
    order: Option<&[String]>,
    found: Option<&VaultItem>,
) {
    let kind_of = |name: &str| {
        found
            .and_then(|item| item.custom_fields.iter().find(|field| field.name == name))
            .map(|field| field.kind)
    };
    for field in fields {
        let old = kind_of(&field.name);
        if let Some(change) = kind_change(field, old) {
            shown.push(change);
        }
        shown.push(custom_field_named(field, old));
    }
    for name in remove_fields {
        shown.push(named(
            &format!("removal of field {name}"),
            ItemPart::FieldRemoval { name: name.clone() },
        ));
    }
    // An order that leaves every field where the rest of the edit puts it changes nothing,
    // and one that does not fit the fields is refused before the dialog.
    if let (Some(order), Some(item)) = (order, found) {
        let after = names_after_edit(&item.custom_fields, fields, remove_fields);
        if in_named_order(after.clone(), order, String::as_str).is_some_and(|new| new != after) {
            shown.push(named("custom field order", ItemPart::FieldOrder));
        }
    }
}

/// The names of the custom fields `listed` holds once `fields` are set and `remove_fields`
/// removed, in order, as [`apply_common`] makes those changes: a removed name takes every
/// field of that name but a linked one, a set name the first field of it that holds a
/// value, and a name no such field has goes at the end.
fn names_after_edit(
    listed: &[FieldSummary],
    fields: &[VaultCustomField],
    remove_fields: &[String],
) -> Vec<String> {
    let mut after: Vec<(&str, bool)> = listed
        .iter()
        .map(|field| (field.name.as_str(), field.kind == FieldKind::Linked))
        .filter(|(name, linked)| *linked || !remove_fields.iter().any(|removed| removed == name))
        .collect();
    for field in fields {
        if !after.iter().any(|(name, linked)| !linked && *name == field.name) {
            after.push((&field.name, false));
        }
    }
    after.into_iter().map(|(name, _)| name.to_owned()).collect()
}

/// `fields` in the order `order` names them, each name by `name_of`: for each name in
/// `order`, the first field of that name not placed yet, so fields that share a name keep
/// their order among themselves. `None` unless `order` names every field exactly once.
fn in_named_order<T>(
    fields: Vec<T>,
    order: &[String],
    name_of: impl Fn(&T) -> &str,
) -> Option<Vec<T>> {
    if order.len() != fields.len() {
        return None;
    }
    let mut left: Vec<Option<T>> = fields.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(left.len());
    for name in order {
        let slot =
            left.iter_mut().find(|slot| slot.as_ref().is_some_and(|f| name_of(f) == name))?;
        ordered.extend(slot.take());
    }
    Some(ordered)
}

/// The refusal of an `order` that does not name each of the fields `expected` holds once.
/// Field names are no secret: the item list carries them.
fn field_order_problem(subject: &str, expected: &[String], order: &[String]) -> String {
    let quoted = |names: &[String]| -> String {
        if names.is_empty() {
            return "none".to_owned();
        }
        names.iter().map(|name| format!("{name:?}")).collect::<Vec<_>>().join(", ")
    };
    format!(
        "({subject}): expected the names of the custom fields after the edit, each once, in \
         their new order: {} | received: {}",
        quoted(expected),
        quoted(order)
    )
}

/// The dialog's line for a change of favorite.
fn favorite_change(shown: &mut Vec<prompt::LoginChange>, favorite: Option<bool>) {
    match favorite {
        Some(true) => shown.push(named("favorite", ItemPart::Favorite)),
        Some(false) => shown.push(named("no longer a favorite", ItemPart::NoLongerFavorite)),
        None => {}
    }
}

/// What the dialog shows of a new login: its user name and URIs, and its secrets and
/// custom fields by name.
fn new_login_changes(login: &VaultLogin) -> Vec<prompt::LoginChange> {
    let mut shown = Vec::new();
    if let Some(username) = login.username.as_deref().and_then(text) {
        shown.push(prompt::LoginChange::Username { username: Some(username) });
    }
    for uri in login.uris.iter().filter(|uri| !uri.is_empty()) {
        shown.push(prompt::LoginChange::UriAdded { uri: uri.clone() });
    }
    let set =
        |value: &Option<SecretText>| value.as_ref().is_some_and(|value| !value.expose().is_empty());
    for (what, part, present) in [
        ("password", ItemPart::Password, set(&login.password)),
        ("TOTP", ItemPart::Totp, set(&login.totp)),
        ("notes", ItemPart::Notes, set(&login.notes)),
    ] {
        if present {
            shown.push(named(what, part));
        }
    }
    for field in &login.fields {
        shown.push(custom_field_named(field, None));
    }
    if login.favorite {
        shown.push(named("favorite", ItemPart::Favorite));
    }
    shown
}

/// What the dialog shows of an edit of `found`: the new name, the new user name, each URI
/// added or removed, and the rest by name.
fn edit_changes(
    changes: &VaultLoginChanges,
    found: Option<&VaultItem>,
) -> Vec<prompt::LoginChange> {
    let mut shown = Vec::new();
    if let Some(name) = &changes.name {
        shown.push(prompt::LoginChange::Rename { name: name.clone() });
    }
    if let Some(username) = &changes.username {
        shown.push(prompt::LoginChange::Username { username: text(username) });
    }
    if let Some(uris) = &changes.uris {
        let old = found.map_or(&[][..], |item| item.uris.as_slice());
        let new: Vec<&String> = uris.iter().filter(|uri| !uri.is_empty()).collect();
        let removed: Vec<&String> = old.iter().filter(|uri| !new.contains(uri)).collect();
        let added: Vec<&&String> = new.iter().filter(|uri| !old.contains(uri)).collect();
        for uri in &removed {
            shown.push(prompt::LoginChange::UriRemoved { uri: (*uri).clone() });
        }
        for uri in &added {
            shown.push(prompt::LoginChange::UriAdded { uri: (**uri).clone() });
        }
        // The same URIs in another order still change the item.
        if removed.is_empty() && added.is_empty() && !new.iter().copied().eq(old.iter()) {
            shown.push(named("URI order", ItemPart::UriOrder));
        }
    }
    for (what, part, set) in [
        ("password", ItemPart::Password, changes.password.is_some()),
        ("TOTP", ItemPart::Totp, changes.totp.is_some()),
        ("notes", ItemPart::Notes, changes.notes.is_some()),
    ] {
        if set {
            shown.push(named(what, part));
        }
    }
    field_changes(
        &mut shown,
        &changes.fields,
        &changes.remove_fields,
        changes.field_order.as_deref(),
        found,
    );
    favorite_change(&mut shown, changes.favorite);
    shown
}

/// What the dialog calls `field` once written over a field of kind `old`, if any: a
/// hidden field, a checkbox or a field.
fn kind_words(field: &VaultCustomField, old: Option<FieldKind>) -> &'static str {
    // A kind the request cannot ask for is refused before the dialog.
    match asked_kind(field).ok().flatten().or(old) {
        Some(FieldKind::Hidden) => "hidden field",
        Some(FieldKind::Boolean) => "checkbox",
        _ => "field",
    }
}

/// The dialog's line for `field` when it asks for a kind other than `old`, the kind of the
/// field the item has; `None` for a new field or the same kind. A hidden value turning
/// shown is marked with caution: anyone who opens the item then sees it.
fn kind_change(field: &VaultCustomField, old: Option<FieldKind>) -> Option<prompt::LoginChange> {
    let old = old?;
    let new = asked_kind(field).ok().flatten()?;
    if new == old {
        return None;
    }
    // The English words and the values beside them say the same, kind by kind: the words
    // are what an older dialog shows, the values what a newer one words itself.
    let name = field.name.clone();
    let (was_words, was) = match old {
        FieldKind::Hidden => ("hidden field", ItemPart::HiddenField { name }),
        FieldKind::Boolean => ("checkbox", ItemPart::Checkbox { name }),
        _ => ("field", ItemPart::Field { name }),
    };
    let (now_words, now) = match new {
        FieldKind::Hidden => ("now hidden", prompt::FieldBecomes::Hidden),
        FieldKind::Boolean => ("now a checkbox", prompt::FieldBecomes::Checkbox),
        _ if old == FieldKind::Hidden => ("now shown", prompt::FieldBecomes::Shown),
        _ => ("now a text field", prompt::FieldBecomes::TextField),
    };
    Some(prompt::LoginChange::FieldKind {
        what: format!("{was_words} {}, {now_words}", field.name),
        caution: old == FieldKind::Hidden && new != FieldKind::Hidden,
        field: Some(prompt::FieldKindChange { was, now }),
    })
}

/// The kind `field` asks for: its `kind` when set, else what `hidden` says, and `None`
/// when it says neither, which keeps the kind of a field the item has and makes a new
/// one text.
///
/// # Errors
/// The words of the refusal for a kind no write makes (`linked`, or one this version does
/// not know) and for a `hidden` that disagrees with `kind`.
fn asked_kind(field: &VaultCustomField) -> Result<Option<FieldKind>, String> {
    let from_hidden =
        field.hidden.map(|hidden| if hidden { FieldKind::Hidden } else { FieldKind::Text });
    let Some(kind) = field.kind else { return Ok(from_hidden) };
    let kind = match kind {
        VaultFieldKind::Text => FieldKind::Text,
        VaultFieldKind::Hidden => FieldKind::Hidden,
        VaultFieldKind::Boolean => FieldKind::Boolean,
        VaultFieldKind::Linked | VaultFieldKind::Other => {
            let received = if kind == VaultFieldKind::Linked {
                "linked"
            } else {
                "a kind this version does not know"
            };
            return Err(format!(
                "(field {:?}): expected the kind text | hidden | boolean | received: {received}",
                field.name
            ));
        }
    };
    // A client sends `hidden` beside `kind` for an older daemon: the two have to agree.
    if let Some(hidden) = field.hidden
        && hidden != (kind == FieldKind::Hidden)
    {
        return Err(format!(
            "(field {:?}): expected hidden {} with the kind {} | received: hidden {hidden}",
            field.name,
            !hidden,
            match kind {
                FieldKind::Hidden => "hidden",
                FieldKind::Boolean => "boolean",
                _ => "text",
            }
        ));
    }
    Ok(Some(kind))
}

/// The refusal of a checkbox `field` set to a value other than true or false. The value is
/// not repeated: it could be a secret typed into the wrong field.
fn not_a_checkbox_value(field: &VaultCustomField) -> String {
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

/// A change the dialog names without a value.
pub(super) fn named(what: &str, part: ItemPart) -> prompt::LoginChange {
    prompt::LoginChange::Named { what: what.to_owned(), part: Some(part) }
}

/// The item a write is about.
pub(super) struct Target {
    /// Its name, as the dialog and the audit log show it.
    pub(super) name: String,
    /// Its id; `None` for an item yet to be created.
    pub(super) id: Option<String>,
    /// What the audit log records as the purpose.
    pub(super) purpose: String,
    /// The item asks for the master password again, so a write to it does too.
    pub(super) reprompt: bool,
}

/// Answers `vault-create-login`.
pub(crate) fn create(
    state: &DaemonState,
    caller: &Caller<'_>,
    login: &VaultLogin,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Create(NewItem::Login(login), None))
}

/// Answers `vault-edit-login`.
pub(crate) fn edit(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    changes: &VaultLoginChanges,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Edit { item, changes: Changes::Login(changes) })
}

/// Answers `vault-trash`.
pub(crate) fn trash(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Trash { item })
}

/// Answers `vault-delete`.
pub(crate) fn delete(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Delete { item })
}

/// Answers `vault-restore`.
pub(crate) fn restore(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Restore { item })
}

/// Answers `vault-create-note`, `vault-create-card` and `vault-create-identity`.
pub(crate) fn create_item(
    state: &DaemonState,
    caller: &Caller<'_>,
    new: NewItem<'_>,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Create(new, None))
}

/// Answers `vault-create-in-collections`.
pub(crate) fn create_in_collections(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &VaultNewItem,
    organization: &str,
    collections: &[String],
) -> Result<VaultWritten, ControlError> {
    let place = AskedPlace { organization, collections };
    carry_out(state, caller, &Wanted::Create(item.into(), Some(place)))
}

/// Answers `vault-edit-note`, `vault-edit-card` and `vault-edit-identity`.
pub(crate) fn edit_item(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    changes: Changes<'_>,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Edit { item, changes })
}

/// Answers `vault-generate-password`: a password made to `rules` from the system's
/// random source. It needs no vault and asks nothing: the password is new, so nothing is
/// released.
pub(crate) fn generate(rules: &PasswordRules) -> Result<SecretText, ControlError> {
    let password = generate_password(&generator_rules(rules), &mut system_rng())
        .map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    Ok(SecretText::new(String::from(password.as_str())))
}

/// Answers `vault-create-ssh-key`: saves a new SSH key item, generated here once the user
/// approves or imported from the request, with its policy in `chaveiro.*` fields, and
/// serves the key at once.
///
/// What can be refused without the user is refused before the dialog: a vault that is not
/// unlocked, an empty name, a policy setting that would not read back as given, an
/// algorithm this agent does not generate, an imported key it cannot read or does not sign
/// with, and a key the vault already holds. The audit records the fingerprint, never key
/// material.
pub(crate) fn create_ssh_key(
    state: &DaemonState,
    caller: &Caller<'_>,
    new: &VaultNewSshKey,
) -> Result<VaultSshKeyCreated, ControlError> {
    let operation = match new.material {
        SshKeyMaterial::Generate { .. } => "ssh new",
        SshKeyMaterial::Import { .. } | SshKeyMaterial::ImportFile { .. } => "ssh import",
    };
    let vault = open_vault(state, caller)?;
    let records = WriteRecords { state, caller };
    let refuse = |target: &Target, refusal: Refusal| records.refused(target, refusal);
    let mut target = Target {
        name: new.name.clone(),
        id: None,
        purpose: WritePurpose::CreateSshKey(None).to_string(),
        reprompt: false,
    };
    check_unlocked(vault).map_err(|refusal| refuse(&target, refusal))?;
    let fields = policy_fields(&new.policy);
    let (policy, prepared, name) =
        check_new_ssh_key(operation, new, &fields).map_err(|refusal| refuse(&target, refusal))?;
    target.name.clone_from(&name);
    check_name_free(operation, &name, vault, &state.config_in_effect())
        .map_err(|refusal| refuse(&target, refusal))?;
    if let Prepared::Imported(key) = &prepared {
        target.purpose = WritePurpose::CreateSshKey(Some(key.fingerprint())).to_string();
        check_key_new(operation, state, vault, key.public_key(), None)
            .map_err(|refusal| refuse(&target, refusal))?;
    }
    // Looked up before the dialog, so a folder the vault has no place for is refused before
    // the user is asked, and the dialog shows the folder as the vault names it.
    let folder =
        new_key_folder(vault, new.folder.as_deref()).map_err(|refusal| refuse(&target, refusal))?;
    let action = prompt::Action::SaveSshKey {
        algorithm: prepared.algorithm().to_owned(),
        fingerprint: match &prepared {
            Prepared::Imported(key) => Some(key.fingerprint().to_owned()),
            Prepared::Generate(_) => None,
        },
        policy: dialog_policy(&policy),
        folder: folder.as_ref().map(|chosen| chosen.name.clone()),
    };
    let approval = approve(state, vault, caller, operation, action, None, &target)?;

    // Made only now, so a denied request makes no key.
    let key = match prepared {
        Prepared::Imported(key) => key,
        Prepared::Generate(algorithm) => {
            NewKey::generate(algorithm, &mut system_rng()).map_err(|error| {
                let error = ControlError::new(ErrorCode::Failed, format!("({operation}): {error}"));
                records.failed(&target, approval, "internal", error)
            })?
        }
    };
    target.purpose = WritePurpose::CreateSshKey(Some(key.fingerprint())).to_string();
    // Checked again: a sync, a reload or another write may have come while the dialog was
    // open, bringing an item of that name or a key that is this one.
    let refuse_approved = |refusal: Refusal| records.refused_approved(&target, approval, refusal);
    check_name_free(operation, &name, vault, &state.config_in_effect()).map_err(refuse_approved)?;
    check_key_new(operation, state, vault, key.public_key(), None).map_err(refuse_approved)?;
    let (public_key, fingerprint) = (key.public_key().to_owned(), key.fingerprint().to_owned());
    let algorithm = key.algorithm().to_owned();
    // Wiped when dropped, once the write is sent.
    let item = SshKeyItem {
        name,
        private_key: key.into_private_key(),
        public_key: public_key.clone(),
        fingerprint: fingerprint.clone(),
        notes: new.notes.as_ref().and_then(secret),
        fields: fields.iter().map(|(name, value)| CustomField::text(name, value)).collect(),
        favorite: new.favorite,
        folder_id: folder.map(|chosen| chosen.id),
    };
    let written = write_approved(vault, &PlannedWrite::CreateSshKey(&item), Recheck::Skipped);
    drop(item);
    let written = records.settled(vault, operation, &target, approval, written)?;
    // The sync after the write brought the item: serve its key now.
    state.rebuild_keys();
    target.id = Some(written.item_id.clone());
    records.allowed(&target, approval);
    let not_served = why_not_served(state, &public_key, written.sync_problem.as_deref());
    Ok(VaultSshKeyCreated {
        item: target.name,
        item_id: written.item_id,
        public_key,
        fingerprint,
        algorithm,
        sync_problem: written.sync_problem,
        served: not_served.is_none(),
        not_served,
    })
}

/// The folder a new SSH key goes in, as the vault knows it: `None` for no folder (none
/// asked for, or an empty name).
///
/// # Errors
/// The vault's refusal of the folder (not found, ambiguous, not a usable group path),
/// before any dialog.
fn new_key_folder(vault: &OpenVault, asked: Option<&str>) -> Result<Option<ChosenFolder>, Refusal> {
    match asked.filter(|name| !name.is_empty()) {
        None => Ok(None),
        Some(name) => vault
            .service
            .folder(name)
            .map(Some)
            .map_err(|error| Refusal::new(folder_reason(&error), error.to_string())),
    }
}

/// Why the agent does not serve the new key `public_key`, by the key list as it stands;
/// `None` when it serves it from the vault.
fn why_not_served(
    state: &DaemonState,
    public_key: &str,
    sync_problem: Option<&str>,
) -> Option<String> {
    let blob = PublicKeyInfo::from_openssh_line(public_key).ok()?.blob;
    let statuses = state.agent.statuses();
    let served_from_vault =
        statuses.iter().any(|key| key.kind == prompt::KeySource::Vault && key.public.blob == blob);
    if served_from_vault {
        return None;
    }
    if let Some(problem) = sync_problem {
        return Some(format!("the sync after the write did not go through: {problem}"));
    }
    if let Some(other) = statuses.iter().find(|key| key.public.blob == blob) {
        return Some(format!(
            "it is the key of \"{}\", which the agent serves instead",
            other.name
        ));
    }
    Some("the agent left it out; `chaveiro status` says why".to_owned())
}

/// The key of a new SSH key item, before the dialog.
enum Prepared {
    /// To generate once the user approves.
    Generate(NewKeyAlgorithm),
    /// Read from the request.
    Imported(NewKey),
}

impl Prepared {
    /// The key type in words, as the key list shows it.
    fn algorithm(&self) -> &str {
        match self {
            Self::Generate(NewKeyAlgorithm::Ed25519) => "ED25519",
            Self::Imported(key) => key.algorithm(),
        }
    }
}

/// The `chaveiro.*` custom fields that carry `policy`, as (name, value).
fn policy_fields(policy: &VaultSshKeyPolicy) -> Vec<(String, String)> {
    policy
        .settings()
        .into_iter()
        .map(|(setting, value)| (format!("chaveiro.{setting}"), value))
        .collect()
}

/// Refuses a new SSH key no client should save: no name, a policy field that would not
/// read back as given, a key type this agent does not generate, an imported key it cannot
/// read or does not sign with, a key file whose passphrase is wrong or missing. Returns the
/// policy the item will carry, its key and its name.
fn check_new_ssh_key(
    operation: &str,
    new: &VaultNewSshKey,
    fields: &[(String, String)],
) -> Result<(KeyPolicy, Prepared, String), Refusal> {
    let unnamed = || {
        Refusal::new(
            "invalid-item",
            format!("({operation}): expected a name for the new key | received: an empty one"),
        )
    };
    let import_file = matches!(new.material, SshKeyMaterial::ImportFile { .. });
    // A key file sent whole may name itself, once it is read.
    if new.name.trim().is_empty() && !import_file {
        return Err(unnamed());
    }
    // Checked by the reader a sync uses: what it warns about would not say what was asked.
    let (policy, warnings) = ssh_key_policy(fields);
    if let Some(warning) = warnings.first() {
        return Err(Refusal::new(
            "invalid-policy",
            format!("({operation}) {warning}; nothing was saved"),
        ));
    }
    let prepared = match &new.material {
        SshKeyMaterial::Generate { algorithm } => {
            Prepared::Generate(algorithm.parse().map_err(|error| {
                Refusal::new("unsupported-algorithm", format!("({operation}) {error}"))
            })?)
        }
        SshKeyMaterial::Import { private_key } => Prepared::Imported(
            NewKey::from_openssh_text(private_key.expose())
                .map_err(|error| Refusal::new("invalid-key", format!("({operation}) {error}")))?,
        ),
        SshKeyMaterial::ImportFile { contents, passphrase, .. } => {
            Prepared::Imported(decrypt_key_file(operation, contents, passphrase.as_ref())?)
        }
    };
    let mut name = if new.name.trim().is_empty() { String::new() } else { new.name.clone() };
    if name.is_empty() {
        // The key's comment, else the file's name, as `chaveiro ssh import` names it.
        let comment = match &prepared {
            Prepared::Imported(key) => key.comment().trim().to_owned(),
            Prepared::Generate(_) => String::new(),
        };
        let file_name = match &new.material {
            SshKeyMaterial::ImportFile { file_name, .. } => file_name.clone(),
            _ => None,
        };
        name = Some(comment)
            .filter(|comment| !comment.is_empty())
            .or_else(|| file_name.map(|name| name.trim().to_owned()))
            .unwrap_or_default();
    }
    if name.is_empty() {
        return Err(unnamed());
    }
    Ok((policy, prepared, name))
}

/// The key in `contents`, a key file a client read, decrypted with `passphrase` when it
/// has one. Done before the dialog, so the dialog shows the key's fingerprint, and a wrong
/// or missing passphrase is answered with [`ErrorCode::WrongPassphrase`] and no dialog.
/// The decrypted key is wiped with the [`NewKey`]; the request's texts with the request.
fn decrypt_key_file(
    operation: &str,
    contents: &SecretText,
    passphrase: Option<&SecretText>,
) -> Result<NewKey, Refusal> {
    let invalid = |error: &dyn std::fmt::Display| {
        Refusal::new("invalid-key", format!("({operation}) {error}"))
    };
    let file =
        KeyFile::from_bytes(contents.expose().as_bytes()).map_err(|error| invalid(&error))?;
    let wrong = |received: &str| Refusal {
        reason: "wrong-passphrase",
        error: ControlError::new(
            ErrorCode::WrongPassphrase,
            format!(
                "({operation}): expected the passphrase of the key file | received: {received}; \
                 nothing was saved"
            ),
        ),
    };
    file.into_new_key(passphrase.map(SecretText::expose)).map_err(|error| match error {
        UnlockError::WrongSecret => wrong("one that does not decrypt it"),
        UnlockError::SecretRequired => wrong("none"),
        other => invalid(&other),
    })
}

/// The entry of `config` that names an item of `vault` with `item = "<name>"`. Matched as
/// [`crate::vault::load_scoped_vault_keys`] matches an entry: exactly, and only the entries
/// for `vault`, as an entry for another vault never looks here.
fn entry_naming<'a>(config: &'a Config, vault: &OpenVault, name: &str) -> Option<&'a KeyConfig> {
    config.keys.iter().filter(|key| key.source.is_held_by_vault(&vault.name)).find(|key| {
        matches!(&key.source, ConfiguredSource::Vault {
            selector: VaultKeySelector::ItemName(named), ..
        } if named == name)
    })
}

/// Refuses a name an SSH key item of `vault` has, or an entry of the configuration names
/// there ([`entry_naming`]). A second item of that name would make such an entry name two
/// items, and the key it means could no longer be told apart.
fn check_name_free(
    operation: &str,
    name: &str,
    vault: &OpenVault,
    config: &Config,
) -> Result<(), Refusal> {
    let choose = "; choose another name (for ssh import, with --name)";
    if let Some(existing) = vault.service.ssh_keys().iter().find(|key| key.name == name) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "({operation}): expected a name no SSH key item has | received: {name:?}, the \
                 name of item {} ({}){choose}",
                existing.name, existing.id
            ),
        ));
    }
    if let Some(entry) = entry_naming(config, vault, name) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "({operation}): expected a name no configured key names | received: {name:?}, \
                 which [keys.{}] names with item = {name:?}{choose}",
                entry.name
            ),
        ));
    }
    Ok(())
}

/// Refuses renaming an SSH key item of `vault` from `old` to `new` when an entry of the
/// configuration names either ([`entry_naming`]): away from it, the entry would name no item
/// and its tighter policy would no longer apply; to it, the entry would take an item it did
/// not mean.
fn check_rename_keeps_entries(
    old: &str,
    new: &str,
    vault: &OpenVault,
    config: &Config,
) -> Result<(), Refusal> {
    if old == new {
        return Ok(());
    }
    if let Some(entry) = entry_naming(config, vault, old) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "(vault edit {old:?}): expected a rename of an item no configured key names | \
                 received: [keys.{}] names it with item = {old:?}; change that entry first, or \
                 name the item by id with item_id",
                entry.name
            ),
        ));
    }
    if let Some(entry) = entry_naming(config, vault, new) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "(vault edit {old:?}): expected a name no configured key names | received: \
                 {new:?}, which [keys.{}] names with item = {new:?}; choose another name",
                entry.name
            ),
        ));
    }
    Ok(())
}

/// Refuses the key of `public_key` when the vault or the agent holds it already, naming
/// who holds it: an SSH key item other than `except_id`, compared by its public key, or by
/// fingerprint when that does not parse, or a key the agent serves from a file.
fn check_key_new(
    operation: &str,
    state: &DaemonState,
    vault: &OpenVault,
    public_key: &str,
    except_id: Option<&str>,
) -> Result<(), Refusal> {
    let public = PublicKeyInfo::from_openssh_line(public_key)
        .map_err(|error| Refusal::new("invalid-key", format!("({operation}) {error}")))?;
    let items =
        vault.service.items().map_err(|error| Refusal::new("unavailable", error.to_string()))?;
    let duplicate = |holder: String, expected: &str| {
        Err(Refusal::new(
            "duplicate-key",
            format!(
                "({operation}): expected {expected} | received: {}, the key of {holder}",
                public.fingerprint
            ),
        ))
    };
    for held in vault.service.ssh_keys() {
        if except_id == Some(held.id.as_str()) {
            continue;
        }
        let same = match held.public_key.as_deref().map(PublicKeyInfo::from_openssh_line) {
            Some(Ok(other)) => other.blob == public.blob,
            // An item whose public key does not parse still says its fingerprint.
            _ => items.iter().any(|item| {
                item.id == held.id && item.fingerprint.as_deref() == Some(&public.fingerprint)
            }),
        };
        if same {
            return duplicate(format!("{:?}", held.name), "a key the vault does not hold");
        }
    }
    let from_file =
        state.agent.statuses().into_iter().find(|served| {
            served.kind == prompt::KeySource::File && served.public.blob == public.blob
        });
    if let Some(served) = from_file {
        return duplicate(
            format!("file key {:?}", served.name),
            "a key the agent does not serve already",
        );
    }
    Ok(())
}

/// The trashed SSH key item `id` as a restore would serve it again, refused when it has no
/// public key the agent reads: the dialog has to show which key comes back.
fn restored_ssh_key(
    operation: &str,
    vault: &OpenVault,
    id: &str,
) -> Result<(VaultSshKey, PublicKeyInfo), Refusal> {
    let key = vault
        .service
        .trashed_ssh_key(id)
        .map_err(|error| Refusal::new("unavailable", error.to_string()))?
        .ok_or_else(|| {
            Refusal::new(
                "unknown-item",
                format!("({operation}): expected an SSH key item in the trash | received: {id}"),
            )
        })?;
    let public = key
        .public_key
        .as_deref()
        .map(PublicKeyInfo::from_openssh_line)
        .transpose()
        .map_err(|error| Refusal::new("invalid-key", format!("({operation}) {error}")))?
        .ok_or_else(|| {
            Refusal::new(
                "invalid-key",
                format!(
                    "({operation} {:?}): expected a public key to show | received: none",
                    key.name
                ),
            )
        })?;
    Ok((key, public))
}

/// Refuses to restore SSH key item `key` when it would come back beside a key the agent
/// serves: an SSH key item of the same name, which `item = "<name>"` entries could no
/// longer tell apart, or the same key held by another item or a key file, which `ssh`
/// could reach only once and whose entry's tightening the restored copy could slip past.
/// An entry that names the trashed item itself is no conflict: it tightens it once back.
fn check_restored_key_free(
    operation: &str,
    state: &DaemonState,
    vault: &OpenVault,
    key: &VaultSshKey,
) -> Result<(), Refusal> {
    let live = vault.service.ssh_keys();
    if let Some(existing) = live.iter().find(|held| held.name == key.name && held.id != key.id) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "({operation}): expected a name no SSH key item has | received: {:?}, the name \
                 of item {}; rename or trash that item first",
                key.name, existing.id
            ),
        ));
    }
    let public_key = key.public_key.as_deref().unwrap_or_default();
    check_key_new(operation, state, vault, public_key, Some(&key.id))
}

/// What the dialog shows to restore SSH key item `key`: its type, fingerprint and the
/// policy it will be served with, as a new key's dialog shows them.
fn restore_ssh_key_action(
    key: &VaultSshKey,
    public: &PublicKeyInfo,
    config: &Config,
    scope: super::VaultScope<'_>,
) -> prompt::Action {
    prompt::Action::RestoreSshKey {
        algorithm: public.algorithm.clone(),
        fingerprint: public.fingerprint.clone(),
        policy: dialog_policy(&super::served_policy(key, config, scope)),
    }
}

/// The policy the dialog shows: every setting of `policy`, the key's effective policy,
/// defaults included, each marked for caution when it asks for less or answers more places
/// than a vault key does by default, as a policy edit from that default would be judged.
fn dialog_policy(policy: &KeyPolicy) -> Vec<prompt::PolicySetting> {
    let looser = policy_changes(&KeyPolicy::vault_default(), policy);
    CorePolicySetting::ALL
        .into_iter()
        .map(|setting| prompt::PolicySetting {
            setting: setting.as_str().to_owned(),
            value: setting.value_in(policy),
            caution: looser.iter().any(|change| change.setting == setting && change.loosens),
        })
        .collect()
}

/// The rules of the wire as the generator takes them.
fn generator_rules(rules: &PasswordRules) -> generator::PasswordRules {
    generator::PasswordRules {
        // Past `usize` on no platform this runs on; the generator refuses it anyway.
        length: usize::try_from(rules.length).unwrap_or(usize::MAX),
        lowercase: rules.lowercase,
        uppercase: rules.uppercase,
        digits: rules.digits,
        symbols: rules.symbols,
        avoid_ambiguous: rules.avoid_ambiguous,
    }
}

/// A record of a write to `target` for `caller`.
pub(super) fn write_event(
    caller: &Caller<'_>,
    outcome: AuditOutcome,
    target: &Target,
) -> AuditEvent {
    AuditEvent {
        subject_id: target.id.clone(),
        purpose: Some(target.purpose.clone()),
        ..vault_event(AuditAction::Write, outcome, &target.name, caller)
    }
}

/// Whether an approved write looks at the vault again before it is written. Every write
/// names one: the dialog can stay open long enough for the vault to change under it.
#[derive(Clone, Copy)]
pub(super) enum Recheck<'a> {
    /// Written only while the closure finds the vault as the dialog described it, checked
    /// under the sync turn, and refused as a conflict otherwise (see
    /// [`VaultService::write_if_unchanged`](super::VaultService::write_if_unchanged)).
    Unchanged(&'a dyn Fn() -> Result<(), String>),
    /// Written with no look under the sync turn: a change made meanwhile is left to the
    /// source's own rule for it.
    Skipped,
}

/// Writes `plan` to `vault`, after `recheck`.
pub(super) fn write_approved(
    vault: &OpenVault,
    plan: &PlannedWrite<'_>,
    recheck: Recheck<'_>,
) -> Result<Written, CheckedWriteError> {
    match recheck {
        Recheck::Unchanged(unchanged) => vault.service.write_if_unchanged(plan, unchanged),
        Recheck::Skipped => vault.service.write(plan).map_err(CheckedWriteError::Write),
    }
}

/// The audit records of the writes one request asks for: every refusal, failure and
/// success, each naming the item or what stands for it.
#[derive(Clone, Copy)]
pub(super) struct WriteRecords<'a> {
    pub(super) state: &'a DaemonState,
    pub(super) caller: &'a Caller<'a>,
}

impl WriteRecords<'_> {
    fn record(
        self,
        outcome: AuditOutcome,
        reason: Option<&str>,
        approval: Option<&str>,
        target: &Target,
    ) {
        self.state.audit.record(AuditEvent {
            reason: reason.map(str::to_owned),
            approval: approval.map(str::to_owned),
            ..write_event(self.caller, outcome, target)
        });
    }

    /// Records a write refused before the dialog; returns the error the client gets.
    pub(super) fn refused(self, target: &Target, refusal: Refusal) -> ControlError {
        self.record(AuditOutcome::Refused, Some(refusal.reason), None, target);
        refusal.into_error()
    }

    /// [`WriteRecords::refused`], for a write the user had approved with `approval`.
    pub(super) fn refused_approved(
        self,
        target: &Target,
        approval: &str,
        refusal: Refusal,
    ) -> ControlError {
        self.record(AuditOutcome::Refused, Some(refusal.reason), Some(approval), target);
        refusal.into_error()
    }

    /// Records an approved write that did not go through for `reason`; returns `error` with
    /// that reason.
    pub(super) fn failed(
        self,
        target: &Target,
        approval: &str,
        reason: &str,
        error: ControlError,
    ) -> ControlError {
        self.record(AuditOutcome::Failed, Some(reason), Some(approval), target);
        error.with_reason(reason)
    }

    /// What `operation`'s approved write to `vault` came to. A write that did not happen is
    /// recorded here, as refused when the recheck stopped it and as failed otherwise; one
    /// that did is the caller's to record with [`WriteRecords::allowed`], once it knows
    /// what the record names.
    pub(super) fn settled(
        self,
        vault: &OpenVault,
        operation: &str,
        target: &Target,
        approval: &str,
        written: Result<Written, CheckedWriteError>,
    ) -> Result<Written, ControlError> {
        written.map_err(|error| match error {
            CheckedWriteError::Changed(problem) => {
                let error = ControlError::new(ErrorCode::Failed, problem);
                self.refused_approved(target, approval, Refusal { reason: "conflict", error })
            }
            CheckedWriteError::Write(error) => {
                let keyring_problem = vault.service.keyring_problem();
                let (reason, failure) = write_failure(
                    operation,
                    &vault.source,
                    vault.kind,
                    keyring_problem.as_deref(),
                    &error,
                    &|command| vault.command(command),
                );
                self.failed(target, approval, reason, failure)
            }
        })
    }

    /// Records a second question, after the one the user approved the write with (`approval`),
    /// that `outcome` ended without the answer the write needs.
    pub(super) fn unanswered(self, target: &Target, approval: &str, outcome: &QuestionOutcome) {
        self.record(audit_outcome_of(outcome), outcome.audit_reason(), Some(approval), target);
    }

    /// Records an approved write that went through.
    pub(super) fn allowed(self, target: &Target, approval: &str) {
        self.record(AuditOutcome::Allowed, None, Some(approval), target);
    }
}

fn carry_out(
    state: &DaemonState,
    caller: &Caller<'_>,
    wanted: &Wanted<'_>,
) -> Result<VaultWritten, ControlError> {
    let vault = open_vault(state, caller)?;
    // Asked once, before the dialog and the audit record: the dialog, the log and the answer
    // all say the same thing. `false` while the vault is locked, when no dialog follows.
    let deletes_for_good = wanted.deletes_for_good(vault);
    let records = WriteRecords { state, caller };
    let refuse = |target: &Target, refusal: Refusal| records.refused(target, refusal);
    // The item as the request names it, until it is found.
    let asked = Target {
        name: match wanted {
            Wanted::Create(new, _) => new.name().to_owned(),
            Wanted::Edit { item, .. }
            | Wanted::Trash { item }
            | Wanted::Restore { item }
            | Wanted::Delete { item } => (*item).to_owned(),
        },
        id: None,
        purpose: wanted.purpose(deletes_for_good),
        reprompt: false,
    };
    check_unlocked(vault).map_err(|refusal| refuse(&asked, refusal))?;

    // Where a new item of an organization goes, resolved before the dialog that names it.
    let mut place = None;
    let (target, action, listed_folder, organization) = match wanted {
        Wanted::Create(new, asked_place) => {
            check_new_item(new).map_err(|refusal| refuse(&asked, refusal))?;
            place = asked_place
                .map(|to| collections::resolve(vault, to.organization, to.collections))
                .transpose()
                .map_err(|refusal| refuse(&asked, refusal))?;
            (asked, wanted.action(None, None, false), None, None)
        }
        Wanted::Edit { item, .. }
        | Wanted::Trash { item }
        | Wanted::Restore { item }
        | Wanted::Delete { item } => {
            if matches!(wanted, Wanted::Delete { .. }) {
                check_server_delete(vault, wanted.operation())
                    .map_err(|refusal| refuse(&asked, refusal))?;
            }
            // A restore and a permanent delete look among the trashed items only, every
            // other write outside them.
            let trashed = matches!(wanted, Wanted::Restore { .. } | Wanted::Delete { .. });
            let items = vault
                .service
                .items_matching(trashed, &may_be_named(item))
                .map_err(|error| refuse(&asked, Refusal::new("unavailable", error.to_string())))?;
            let found = find_item(&items, item, &|next| vault.command(next))
                .map_err(|refusal| refuse(&asked, refusal))?;
            let target = Target {
                name: shown_name(found).to_owned(),
                id: Some(found.id.clone()),
                purpose: asked.purpose,
                reprompt: found.reprompt,
            };
            check_type(found, wanted, vault.kind).map_err(|refusal| refuse(&target, refusal))?;
            if matches!(wanted, Wanted::Delete { .. }) {
                check_personal(found, wanted.operation())
                    .map_err(|refusal| refuse(&target, refusal))?;
            }
            let mut current = None;
            if let Wanted::Edit { changes, .. } = wanted {
                check_changes(found, *changes).map_err(|refusal| refuse(&target, refusal))?;
                if let Changes::SshKey(VaultSshKeyChanges { name: Some(new_name), .. }) = changes {
                    check_rename_keeps_entries(
                        shown_name(found),
                        new_name,
                        vault,
                        &state.config_in_effect(),
                    )
                    .map_err(|refusal| refuse(&target, refusal))?;
                }
                // The content an edit starts from has to read back as it is stored. Read
                // now, it also gives the dialog what an edit leaves as it is.
                current = Some(vault.service.editable_item(&found.id).map_err(|error| {
                    refuse(
                        &target,
                        Refusal::new(
                            "refused",
                            format!("(vault edit {:?}): {error}", shown_name(found)),
                        ),
                    )
                })?);
            }
            let mut action = wanted.action(Some(found), current.as_ref(), deletes_for_good);
            // Wiped now: the write reads the item again when it starts.
            drop(current);
            // A restored SSH key is served again at once, under the policy it carries: the
            // dialog shows which key and that policy, as for a new key, and a key that
            // would come back beside one the agent serves is refused first.
            if matches!(wanted, Wanted::Restore { .. }) && found.item_type == ItemType::SshKey {
                let operation = wanted.operation();
                let (key, public) = restored_ssh_key(operation, vault, &found.id)
                    .map_err(|refusal| refuse(&target, refusal))?;
                check_restored_key_free(operation, state, vault, &key)
                    .map_err(|refusal| refuse(&target, refusal))?;
                let config = state.config_in_effect();
                let scope = state.vault_scope(&config, vault);
                action = restore_ssh_key_action(&key, &public, &config, scope);
            }
            (target, action, found.folder.clone(), found.organization.clone())
        }
    };
    // Looked up before the dialog, so a folder the vault has no place for is refused before
    // the user is asked, and the dialog shows the folder as the vault names it.
    let folder = chosen_folder(vault, wanted).map_err(|refusal| refuse(&target, refusal))?;
    let action = match &folder {
        Some(chosen) => {
            let name = chosen.as_ref().map(|folder| folder.name.clone());
            let moves = matches!(wanted, Wanted::Create(..)) || name != listed_folder;
            if !moves
                && matches!(wanted, Wanted::Edit { changes, .. } if changes.touched() == [FOLDER_FIELD])
            {
                let refusal = Refusal::new(
                    "nothing-to-change",
                    format!(
                        "(vault edit {:?}): expected at least one field to change | received: \
                         the folder the item is in",
                        target.name
                    ),
                );
                return Err(refuse(&target, refusal));
            }
            if moves {
                with_change(action, prompt::LoginChange::Folder { folder: name })
            } else {
                action
            }
        }
        None => action,
    };
    let restores_a_key = matches!(action, prompt::Action::RestoreSshKey { .. });
    // The save reads the file again first, so it no longer sees what another program changed
    // while the user was asked: the content of the item is compared too, whether it goes to
    // the recycle bin or for good.
    let seen = (vault.kind == VaultKind::Keepass && matches!(wanted, Wanted::Trash { .. }))
        .then(|| {
            let item = Deletion::Item(target.id.as_deref().unwrap_or_default());
            SeenDeletion::take(vault, wanted.operation(), item)
        })
        .transpose()
        .map_err(|refusal| refuse(&target, refusal))?;

    let operation = wanted.operation();
    let approval = match &place {
        Some(place) => {
            let subject = place.subject(target.name.clone());
            approve_about(state, vault, caller, operation, action, subject, &target)?
        }
        None => approve(state, vault, caller, operation, action, organization, &target)?,
    };

    let id = target.id.as_deref().unwrap_or_default();
    // Checked again: a sync, a reload or another write may have come while the dialog was
    // open, bringing an item of that name or a key that is this one.
    if restores_a_key {
        let operation = wanted.operation();
        restored_ssh_key(operation, vault, id)
            .and_then(|(key, _)| check_restored_key_free(operation, state, vault, &key))
            .map_err(|refusal| records.refused_approved(&target, approval, refusal))?;
    }
    // The folder id an item is to take, when the write names a folder.
    let folder_id = folder.map(|chosen| chosen.map(|folder| folder.id));
    let written = match wanted {
        Wanted::Create(new, _) => {
            // Wiped when dropped, once the write is sent. The fields were checked before
            // the dialog, so building the item does not fail in practice.
            new.content().map_err(CheckedWriteError::Write).and_then(|mut item| {
                item.set_folder_id(folder_id.flatten());
                let plan = match &place {
                    Some(place) => PlannedWrite::CreateShared {
                        item: &item,
                        organization_id: &place.organization_id,
                        collection_ids: &place.collection_ids,
                    },
                    None => PlannedWrite::Create(&item),
                };
                write_approved(vault, &plan, Recheck::Skipped)
            })
        }
        Wanted::Edit { changes, .. } => {
            let change = |item: EditableItem| {
                let mut item = changes.apply(item)?;
                if let Some(folder_id) = &folder_id {
                    item.set_folder_id(folder_id.clone());
                }
                Ok(item)
            };
            write_approved(vault, &PlannedWrite::Edit { id, change: &change }, Recheck::Skipped)
        }
        // A database may be changed and read again while the dialog is open: a trash deletes
        // the way the dialog said it would, or not at all. A server's trash holds what it
        // takes, and a trash there goes through without a sync before it.
        Wanted::Trash { .. } => {
            let unchanged = || {
                check_deletes_as_shown(vault, wanted.operation(), &target.name, deletes_for_good)?;
                seen.as_ref().map_or(Ok(()), |seen| seen.check_unchanged(vault, wanted.operation()))
            };
            let recheck = if vault.kind == VaultKind::Keepass {
                Recheck::Unchanged(&unchanged)
            } else {
                Recheck::Skipped
            };
            write_approved(vault, &PlannedWrite::Trash { id }, recheck)
        }
        Wanted::Restore { .. } => {
            write_approved(vault, &PlannedWrite::Restore { id }, Recheck::Skipped)
        }
        // Nothing takes it back: the vault is synced first, and an item that another
        // client has restored meanwhile is left alone.
        Wanted::Delete { .. } => {
            let ids = [id.to_owned()];
            let unchanged = || check_still_trashed(vault, wanted.operation(), &ids);
            write_approved(
                vault,
                &PlannedWrite::Delete { ids: &ids },
                Recheck::Unchanged(&unchanged),
            )
        }
    };
    let written = records.settled(vault, wanted.operation(), &target, approval, written)?;
    // The answer and the key list show what the sync after the write brought: a restored
    // SSH key item is served again.
    state.rebuild_keys();
    let name = match wanted {
        Wanted::Edit { changes, .. } => changes.name().cloned().unwrap_or(target.name),
        Wanted::Create(..)
        | Wanted::Trash { .. }
        | Wanted::Restore { .. }
        | Wanted::Delete { .. } => target.name,
    };
    let done = Target {
        name,
        id: Some(written.item_id.clone()),
        purpose: target.purpose,
        reprompt: target.reprompt,
    };
    records.allowed(&done, approval);
    Ok(VaultWritten {
        item: done.name,
        item_id: written.item_id,
        sync_problem: written.sync_problem,
        deleted_for_good: deletes_for_good,
    })
}

/// Refuses a permanent delete in a KeePass database, where only emptying the whole
/// recycle bin deletes what is in it.
pub(super) fn check_server_delete(vault: &OpenVault, operation: &str) -> Result<(), Refusal> {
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
fn check_personal(item: &VaultItem, operation: &str) -> Result<(), Refusal> {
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
pub(super) fn check_still_trashed(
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
pub(super) fn check_unlocked(vault: &OpenVault) -> Result<(), Refusal> {
    // Before the state: a vault that is only read says so locked or unlocked.
    if !vault.service.capabilities().write {
        return Err(Refusal {
            reason: chaveiro_proto::SourceOperation::Write.refusal_reason(),
            error: not_for_this_vault(vault, chaveiro_proto::SourceOperation::Write),
        });
    }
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

/// Refuses a removal of `name` whose dialog said otherwise than the vault does now about
/// whether it deletes for good: the recycle bin was turned off or on while the user read
/// it.
pub(super) fn check_deletes_as_shown(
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
pub(super) struct SeenDeletion<'a> {
    deletion: Deletion<'a>,
    key: Zeroizing<[u8; 32]>,
    digest: [u8; 32],
}

impl<'a> SeenDeletion<'a> {
    pub(super) fn take(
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
    /// [`super::VaultService::write_if_unchanged`], which reads the file again first.
    pub(super) fn check_unchanged(&self, vault: &OpenVault, operation: &str) -> Result<(), String> {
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
pub(super) fn check_keepass(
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
fn check_new_item(new: &NewItem<'_>) -> Result<(), Refusal> {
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
fn chosen_folder(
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
pub(super) const fn folder_reason(error: &WriteError) -> &'static str {
    match error {
        WriteError::AmbiguousFolder(_) => "ambiguous-folder",
        _ => "invalid-folder",
    }
}

/// `action` with `change` among the lines of what a save writes. Only a save has them.
fn with_change(action: prompt::Action, change: prompt::LoginChange) -> prompt::Action {
    match action {
        prompt::Action::SaveLogin { new, mut changes } => {
            changes.push(change);
            prompt::Action::SaveLogin { new, changes }
        }
        prompt::Action::SaveItem { kind, new, mut changes } => {
            changes.push(change);
            prompt::Action::SaveItem { kind, new, changes }
        }
        other => other,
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
fn check_type(item: &VaultItem, wanted: &Wanted<'_>, kind: VaultKind) -> Result<(), Refusal> {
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
pub(super) fn listed_refusals(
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
pub(super) fn refusal_of(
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
fn item_kind(item_type: ItemType) -> String {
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
fn check_changes(item: &VaultItem, changes: Changes<'_>) -> Result<(), Refusal> {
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

/// What `cli_gate` asks before a write, and the approval the audit log records. A write
/// always asks: `none` releases values without a question, and is no permission to
/// change them.
pub(super) const fn write_question(gate: Gate) -> (prompt::Ask, &'static str) {
    match gate {
        Gate::None | Gate::Confirm => (prompt::Ask::Confirm, "confirm"),
        // The configuration refuses `passphrase` as `cli_gate`.
        Gate::Master | Gate::Passphrase => (prompt::Ask::MasterPassword, "master-password"),
    }
}

/// [`write_question`] for a write that does `action`, which asks for the master
/// password when it loosens the policy of an SSH key, as `chaveiro ssh-set-policy` does: a
/// click must not hand out what only the password should.
fn write_question_for(gate: Gate, action: &prompt::Action) -> (prompt::Ask, &'static str) {
    // A key derivation that costs less to guess at is asked about like a looser key policy.
    if let prompt::Action::ChangeDatabaseSettings { changes } = action
        && changes.iter().any(|change| change.loosens)
    {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    // Every secret of the vault leaves it: a click is never enough.
    if matches!(action, prompt::Action::ExportItems { .. }) {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    // A new SSH key is served to every program that asks the agent: a click is not enough
    // to add keys from a file.
    if let prompt::Action::ImportItems { counts, .. } = action
        && counts.ssh_keys > 0
    {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    let changes = match action {
        prompt::Action::SaveItem { changes, .. } | prompt::Action::SaveLogin { changes, .. } => {
            changes.as_slice()
        }
        _ => &[],
    };
    if changes
        .iter()
        .any(|change| matches!(change, prompt::LoginChange::Policy { loosens: true, .. }))
    {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    write_question(gate)
}

/// Asks the user about `operation`, on `target`, as `action` describes it. Returns the
/// approval for the audit log, or the error the client gets, after recording a refusal
/// worth recording.
fn approve(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    operation: &str,
    action: prompt::Action,
    organization: Option<String>,
    target: &Target,
) -> Result<&'static str, ControlError> {
    let item = target.name.clone();
    // An organization's item is named with it: the change reaches its other members.
    let subject = match organization {
        Some(organization) => prompt::Subject::OrganizationItem { item, organization },
        None => prompt::Subject::VaultItem { item },
    };
    approve_about(state, vault, caller, operation, action, subject, target)
}

/// [`approve`] for a write about something that is not an item: `subject` is what the
/// dialog names, and `target` what the audit log does.
pub(super) fn approve_about(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    operation: &str,
    action: prompt::Action,
    subject: prompt::Subject,
    target: &Target,
) -> Result<&'static str, ControlError> {
    // As the official clients do before they edit a protected item.
    let gate = if target.reprompt { Gate::Master } else { state.vault_cli_gate(&vault.name) };
    let (mut ask, mut approval) = write_question_for(gate, &action);
    // A terminal never answers yes or no: the master password stands in for the click.
    if ask == prompt::Ask::Confirm
        && state.agent.prompter_with(caller.terminal) == Prompter::Terminal
    {
        (ask, approval) = (prompt::Ask::MasterPassword, "master-password");
    }
    let question = caller.question(
        ask,
        subject,
        action,
        state.vault_name_for_dialog(vault),
        vault.service.unapproved_source().filter(|_| ask == prompt::Ask::MasterPassword),
    );
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            match ask {
                prompt::Ask::MasterPassword => judge_master_password(vault, response),
                _ => Judgement::Accept,
            }
        });
    if outcome == QuestionOutcome::Accepted {
        return Ok(approval);
    }
    record_question(state, &outcome, |outcome| write_event(caller, outcome, target));
    let wanted_answer =
        if ask == prompt::Ask::Confirm { "an approval" } else { "the master password" };
    let asker = state.agent.prompter_with(caller.terminal);
    Err(not_answered(operation, wanted_answer, outcome, asker))
}

/// The audit reason and the client's error for a write the server or the client refused.
/// Each says what to do next, in the commands the source has: a database file has no
/// `vault sync`, the agent follows the file by itself. `keyring_problem` is
/// [`VaultService::keyring_problem`](super::VaultService::keyring_problem): a login that is
/// wanted while it is set is not the server's doing.
pub(super) fn write_failure(
    operation: &str,
    server: &str,
    kind: VaultKind,
    keyring_problem: Option<&str>,
    error: &WriteError,
    command: VaultCommand<'_>,
) -> (&'static str, ControlError) {
    let failed = |message: String| ControlError::new(ErrorCode::Failed, message);
    // The server asked for nothing: the keyring that may hold the session was not in use.
    if let (WriteError::LoginRequired(reason), Some(problem)) = (error, keyring_problem) {
        return (
            "keyring-unavailable",
            failed(format!(
                "({operation}): expected a stored session | received: {reason}; {}, then run \
                 the command again",
                keyring_advice(problem, &command("login"))
            )),
        );
    }
    let is_file = kind == VaultKind::Keepass;
    match error {
        WriteError::Conflict(reason) if is_file => (
            "conflict",
            failed(format!(
                "({operation}): {reason}; the agent reads the file again by itself, then run \
                 the command again"
            )),
        ),
        WriteError::Conflict(reason) => (
            "conflict",
            failed(format!(
                "({operation}): {reason}; {} brings the newer item, then run the command \
                 again",
                command("sync")
            )),
        ),
        WriteError::ItemMissing(reason) => (
            "item-missing",
            failed(format!(
                "({operation}): {reason}; {} shows what is left",
                command(if is_file { "list" } else { "sync" })
            )),
        ),
        // Locked or logged out while the user was being asked; nothing was sent.
        WriteError::NotUnlocked(ClosedVault::LoggedOut, reason) => {
            // A database file has no login: it is the file that cannot be read.
            let next = if is_file { "make the file readable".to_owned() } else { command("login") };
            (
                "logged-out",
                ControlError::new(
                    ErrorCode::VaultLoggedOut,
                    format!(
                        "({operation}): {reason}; nothing was written; {next} first, then run \
                         the command again"
                    ),
                ),
            )
        }
        WriteError::NotUnlocked(ClosedVault::Locked, reason) => (
            "vault-locked",
            ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "({operation}): {reason}; nothing was written; {} first, then run the command \
                     again",
                    command("unlock")
                ),
            ),
        ),
        WriteError::Refused(reason) => ("refused", failed(format!("({operation}): {reason}"))),
        WriteError::AmbiguousFolder(reason) => {
            ("ambiguous-folder", failed(format!("({operation}): {reason}")))
        }
        WriteError::LoginRequired(reason) => (
            "login-required",
            failed(format!(
                "({operation}): expected a session {server} accepts | received: {reason}; \
                 {} starts a new one, then run the command again",
                command("login")
            )),
        ),
        WriteError::OutcomeUnknown(reason) => (
            "outcome-unknown",
            failed(format!(
                "({operation}): {reason}; run {} and look before trying again, so that nothing is \
                 saved twice",
                command("sync")
            )),
        ),
        WriteError::Unavailable(reason) => (
            "unavailable",
            failed(format!(
                "({operation}): {reason}; if the write may have gone through, \
                 {} and look before trying again",
                command(if is_file { "list" } else { "sync" })
            )),
        ),
    }
}

/// A new custom field of the wire as the vault stores it: of the kind asked for, shown
/// text when none is.
fn custom_field(field: &VaultCustomField) -> Result<CustomField, WriteError> {
    let value = changed_value(&CustomValue::Text(None), field)?;
    Ok(CustomField { name: Some(field.name.clone()), value })
}

/// The value `field` sets on a custom field that holds `old`. The field keeps its kind
/// unless `field` asks for another: a hidden field stays hidden, a checkbox stays a
/// checkbox.
fn changed_value(old: &CustomValue, field: &VaultCustomField) -> Result<CustomValue, WriteError> {
    let value = field.value.expose();
    let hidden = || CustomValue::Hidden(Some(Zeroizing::new(value.to_owned())));
    let shown = || CustomValue::Text(Some(value.to_owned()));
    match (asked_kind(field).map_err(WriteError::Refused)?, old) {
        (Some(FieldKind::Hidden), _) | (None, CustomValue::Hidden(_)) => Ok(hidden()),
        (Some(FieldKind::Boolean), _) | (None, CustomValue::Boolean(_)) => {
            checkbox_value(&field.value)
                .map(|flag| CustomValue::Boolean(Some(flag)))
                .ok_or_else(|| WriteError::Refused(not_a_checkbox_value(field)))
        }
        _ => Ok(shown()),
    }
}

/// `value` as a checkbox takes it: `true` or `false`, in any case.
fn checkbox_value(value: &SecretText) -> Option<bool> {
    let value = value.expose().trim();
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// A secret of the wire as the vault stores it; an empty one is none.
fn secret(value: &SecretText) -> Option<Zeroizing<String>> {
    Some(value.expose())
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
}

/// A text of the wire as the vault stores it; an empty one is none.
fn text(value: &str) -> Option<String> {
    Some(value).filter(|value| !value.is_empty()).map(str::to_owned)
}

/// The URIs of the wire, matched as `kept` matched the same URI, and as the account's
/// default otherwise. Empty ones are dropped.
fn uris_of(uris: &[String], kept: &[LoginUri]) -> Vec<LoginUri> {
    uris.iter()
        .filter(|uri| !uri.is_empty())
        .map(|uri| LoginUri {
            uri: Some(uri.clone()),
            match_type: kept
                .iter()
                .find(|old| old.uri.as_deref() == Some(uri.as_str()))
                .and_then(|old| old.match_type),
        })
        .collect()
}

/// The new login of a create, as the vault writes it.
fn login_of(login: &VaultLogin) -> Result<LoginItem, WriteError> {
    Ok(LoginItem {
        name: login.name.clone(),
        notes: login.notes.as_ref().and_then(secret),
        username: login.username.as_deref().and_then(text),
        password: login.password.as_ref().and_then(secret),
        totp: login.totp.as_ref().and_then(secret),
        uris: uris_of(&login.uris, &[]),
        fields: login.fields.iter().map(custom_field).collect::<Result<_, _>>()?,
        favorite: login.favorite,
        folder_id: None,
    })
}

/// The parts every item type has, to change in place.
struct Common<'a> {
    name: &'a mut String,
    notes: &'a mut Option<Zeroizing<String>>,
    favorite: &'a mut bool,
    fields: &'a mut Vec<CustomField>,
}

/// The [`Common`] parts of `item`, whichever type it is.
macro_rules! common_of {
    ($item:ident) => {
        Common {
            name: &mut $item.name,
            notes: &mut $item.notes,
            favorite: &mut $item.favorite,
            fields: &mut $item.fields,
        }
    };
}

/// `item` with `changes` made: what is set replaces, an empty text clears, the rest stays
/// as read, nulls and linked fields included. A custom field set by a name the item has
/// takes the new value in that field's place, and keeps its kind unless the change asks
/// for another; another goes at the end. A field order given then puts the fields in it.
fn apply_changes(
    mut item: LoginItem,
    changes: &VaultLoginChanges,
) -> Result<LoginItem, WriteError> {
    apply_common(common_of!(item), Changes::Login(changes).common())?;
    if let Some(username) = &changes.username {
        item.username = text(username);
    }
    if let Some(password) = &changes.password {
        item.password = secret(password);
    }
    if let Some(totp) = &changes.totp {
        item.totp = secret(totp);
    }
    if let Some(uris) = &changes.uris {
        item.uris = uris_of(uris, &item.uris);
    }
    Ok(item)
}

/// The changes every item type takes.
struct CommonChanges<'a> {
    name: Option<&'a String>,
    notes: Option<&'a SecretText>,
    favorite: Option<bool>,
    fields: &'a [VaultCustomField],
    remove_fields: &'a [String],
    /// The new order of the custom fields.
    order: Option<&'a [String]>,
    folder: Option<&'a str>,
}

/// Makes `changes` to `item`, as [`apply_changes`] describes for a login.
fn apply_common(item: Common<'_>, changes: CommonChanges<'_>) -> Result<(), WriteError> {
    if let Some(name) = changes.name {
        if name.trim().is_empty() {
            return Err(WriteError::Refused(
                "(item name): expected a new name | received: an empty one".to_owned(),
            ));
        }
        item.name.clone_from(name);
    }
    if let Some(notes) = changes.notes {
        *item.notes = secret(notes);
    }
    if let Some(favorite) = changes.favorite {
        *item.favorite = favorite;
    }
    // By the name the item list gives: a field stored without one goes by `""`.
    item.fields.retain(|field| {
        matches!(field.value, CustomValue::Linked(_))
            || !changes.remove_fields.iter().any(|name| field_name(field) == name)
    });
    for field in changes.fields {
        let holds_a_value = |old: &&mut CustomField| {
            old.is_named(&field.name) && !matches!(old.value, CustomValue::Linked(_))
        };
        match item.fields.iter_mut().find(holds_a_value) {
            Some(old) => old.value = changed_value(&old.value, field)?,
            None => item.fields.push(custom_field(field)?),
        }
    }
    if let Some(order) = changes.order {
        // Checked against the listed item before the dialog; the stored one differs only
        // when a sync changed its fields meanwhile.
        let expected: Vec<String> =
            item.fields.iter().map(|field| field_name(field).to_owned()).collect();
        let fields = std::mem::take(item.fields);
        *item.fields = in_named_order(fields, order, field_name).ok_or_else(|| {
            WriteError::Refused(field_order_problem("custom field order", &expected, order))
        })?;
    }
    Ok(())
}

/// The name a field order gives `field` by: its own, or an empty one, as the item list
/// names a field without one.
fn field_name(field: &CustomField) -> &str {
    field.name.as_deref().unwrap_or_default()
}

/// New custom fields of the wire, as the vault stores them.
fn custom_fields(fields: &[VaultCustomField]) -> Result<Vec<CustomField>, WriteError> {
    fields.iter().map(custom_field).collect()
}

/// A secure note with `changes` made, as [`apply_changes`] makes them to a login.
fn apply_note_changes(
    mut item: NoteItem,
    changes: &VaultNoteChanges,
) -> Result<NoteItem, WriteError> {
    apply_common(common_of!(item), Changes::Note(changes).common())?;
    Ok(item)
}

/// The name, notes, folder and policy of an SSH key item with `changes` made: the name and
/// notes as [`apply_changes`] makes them to a login, the policy as [`with_policy_changes`]
/// writes it. The favorite flag and every other field stay as read.
fn apply_ssh_key_changes(
    mut item: NoteItem,
    changes: &VaultSshKeyChanges,
) -> Result<NoteItem, WriteError> {
    apply_common(common_of!(item), Changes::SshKey(changes).common())?;
    item.fields = with_policy_changes(std::mem::take(&mut item.fields), changes);
    Ok(item)
}

/// A card with `changes` made: what is set replaces, an empty text clears.
fn apply_card_changes(
    mut item: CardItem,
    changes: &VaultCardChanges,
) -> Result<CardItem, WriteError> {
    apply_common(common_of!(item), Changes::Card(changes).common())?;
    let set = |slot: &mut Option<String>, new: &Option<String>| {
        if let Some(new) = new {
            *slot = text(new);
        }
    };
    set(&mut item.cardholder_name, &changes.cardholder_name);
    set(&mut item.brand, &changes.brand);
    set(&mut item.exp_month, &changes.exp_month);
    set(&mut item.exp_year, &changes.exp_year);
    if let Some(number) = &changes.number {
        item.number = secret(number);
    }
    if let Some(code) = &changes.code {
        item.code = secret(code);
    }
    Ok(item)
}

/// An identity with `changes` made: what is set replaces, an empty text clears.
fn apply_identity_changes(
    mut item: IdentityItem,
    changes: &VaultIdentityChanges,
) -> Result<IdentityItem, WriteError> {
    apply_common(common_of!(item), Changes::Identity(changes).common())?;
    set_identity_fields(&mut item, &changes.identity);
    Ok(item)
}

/// Sets each field of `item` that `fields` sets; an empty text clears it.
fn set_identity_fields(item: &mut IdentityItem, fields: &VaultIdentityFields) {
    let plain = |slot: &mut Option<String>, new: &Option<String>| {
        if let Some(new) = new {
            *slot = text(new);
        }
    };
    plain(&mut item.title, &fields.title);
    plain(&mut item.first_name, &fields.first_name);
    plain(&mut item.middle_name, &fields.middle_name);
    plain(&mut item.last_name, &fields.last_name);
    plain(&mut item.address1, &fields.address1);
    plain(&mut item.address2, &fields.address2);
    plain(&mut item.address3, &fields.address3);
    plain(&mut item.city, &fields.city);
    plain(&mut item.state, &fields.state);
    plain(&mut item.postal_code, &fields.postal_code);
    plain(&mut item.country, &fields.country);
    plain(&mut item.company, &fields.company);
    plain(&mut item.email, &fields.email);
    plain(&mut item.phone, &fields.phone);
    plain(&mut item.username, &fields.username);
    let hidden = |slot: &mut Option<Zeroizing<String>>, new: &Option<SecretText>| {
        if let Some(new) = new {
            *slot = secret(new);
        }
    };
    hidden(&mut item.ssn, &fields.ssn);
    hidden(&mut item.passport_number, &fields.passport_number);
    hidden(&mut item.license_number, &fields.license_number);
}

#[cfg(test)]
mod tests {
    use chaveiro_vault::model::UriMatch;

    use super::*;
    use crate::daemon::vault_command;

    /// A name the dialog shows, with the part it must carry. The table is written apart from
    /// the code under test: a part that is wrong there fails the comparison it is used in.
    fn named(what: &str) -> prompt::LoginChange {
        let part = match what {
            "password" => ItemPart::Password,
            "TOTP" => ItemPart::Totp,
            "notes" => ItemPart::Notes,
            "favorite" => ItemPart::Favorite,
            "no longer a favorite" => ItemPart::NoLongerFavorite,
            "URI order" => ItemPart::UriOrder,
            "custom field order" => ItemPart::FieldOrder,
            "policy" => ItemPart::Policy,
            "card number" => ItemPart::CardNumber,
            "cardholder name" => ItemPart::CardholderName,
            "security code" => ItemPart::CardSecurityCode,
            "SSN" => ItemPart::SocialSecurityNumber,
            "city" => ItemPart::City,
            other => {
                let field = |prefix: &str| other.strip_prefix(prefix).map(str::to_owned);
                if let Some(name) = field("hidden field ") {
                    ItemPart::HiddenField { name }
                } else if let Some(name) = field("checkbox ") {
                    ItemPart::Checkbox { name }
                } else if let Some(name) = field("removal of field ") {
                    ItemPart::FieldRemoval { name }
                } else if let Some(name) = field("field ") {
                    ItemPart::Field { name }
                } else {
                    panic!("(test table): expected a part for {other:?} | received: none")
                }
            }
        };
        super::named(what, part)
    }

    /// The part each name of a save carries in the wire form the dialog reads, and no value.
    #[test]
    fn every_name_of_a_save_carries_the_part_it_stands_for() {
        let changes = VaultLoginChanges {
            password: Some(SecretText::new("PWSECRET".into())),
            totp: Some(SecretText::new("TOTPSECRET".into())),
            notes: Some(SecretText::new("NOTESSECRET".into())),
            fields: vec![hidden("pin", "PINSECRET")],
            remove_fields: vec!["old".into()],
            favorite: Some(false),
            ..VaultLoginChanges::default()
        };
        let shown = edit_changes(&changes, None);
        let parts: Vec<_> = shown
            .iter()
            .map(|change| match change {
                prompt::LoginChange::Named { what, part } => (what.as_str(), part.clone()),
                other => panic!("(edit): expected only names | received: {other:?}"),
            })
            .collect();
        assert_eq!(
            parts,
            [
                ("password", Some(ItemPart::Password)),
                ("TOTP", Some(ItemPart::Totp)),
                ("notes", Some(ItemPart::Notes)),
                ("hidden field pin", Some(ItemPart::HiddenField { name: "pin".into() })),
                ("removal of field old", Some(ItemPart::FieldRemoval { name: "old".into() })),
                ("no longer a favorite", Some(ItemPart::NoLongerFavorite)),
            ],
            "(parts of an edit)"
        );
        let wire = serde_json::to_string(&shown).unwrap();
        for secret in ["PWSECRET", "TOTPSECRET", "NOTESSECRET", "PINSECRET"] {
            assert!(!wire.contains(secret), "(wire form of an edit): expected no value | {wire}");
        }
    }

    fn hidden(name: &str, value: &str) -> VaultCustomField {
        VaultCustomField {
            name: name.into(),
            value: SecretText::new(value.into()),
            hidden: Some(true),
            kind: None,
        }
    }

    fn github() -> LoginItem {
        LoginItem {
            name: "GitHub".into(),
            username: Some("ana".into()),
            password: Some(Zeroizing::new("hunter2".into())),
            notes: Some(Zeroizing::new("recovery codes in the safe".into())),
            uris: vec![
                LoginUri {
                    uri: Some("https://github.com".into()),
                    match_type: Some(UriMatch::Host),
                },
                LoginUri { uri: Some("https://gist.github.com".into()), match_type: None },
            ],
            fields: vec![
                CustomField::hidden("pin", Zeroizing::new("1234".into())),
                CustomField::text("team", "infra"),
            ],
            ..LoginItem::default()
        }
    }

    #[test]
    fn an_edit_changes_what_it_sets_and_keeps_the_rest() {
        let changes = VaultLoginChanges {
            username: Some(String::new()),
            password: Some(SecretText::new("correct horse".into())),
            uris: Some(vec!["https://github.com".into(), "https://api.github.com".into()]),
            fields: vec![hidden("team", "platform"), hidden("backup", "5678")],
            remove_fields: vec!["pin".into()],
            favorite: Some(true),
            ..VaultLoginChanges::default()
        };

        let edited = apply_changes(github(), &changes).unwrap();

        assert_eq!(edited.name, "GitHub");
        assert_eq!(edited.username, None, "(empty user name): expected it cleared");
        assert_eq!(edited.password.as_deref().map(String::as_str), Some("correct horse"));
        assert_eq!(
            edited.notes.as_deref().map(String::as_str),
            Some("recovery codes in the safe"),
            "(notes not in the changes): expected them kept"
        );
        assert_eq!(
            edited.uris,
            [
                LoginUri {
                    uri: Some("https://github.com".into()),
                    match_type: Some(UriMatch::Host)
                },
                LoginUri { uri: Some("https://api.github.com".into()), match_type: None },
            ],
            "(URIs): expected a kept URI to keep how it is matched"
        );
        let fields: Vec<(&str, bool)> = edited
            .fields
            .iter()
            .map(|field| {
                (
                    field.name.as_deref().unwrap_or_default(),
                    matches!(field.value, CustomValue::Hidden(_)),
                )
            })
            .collect();
        assert_eq!(fields, [("team", true), ("backup", true)]);
        assert!(edited.favorite);
    }

    fn field(name: &str, value: &str, hidden: Option<bool>) -> VaultCustomField {
        VaultCustomField {
            name: name.into(),
            value: SecretText::new(value.into()),
            hidden,
            kind: None,
        }
    }

    /// Regression: `vault edit --field pin=…` on a hidden field turned it into shown text,
    /// since the edit replaced the whole field, kind included.
    #[test]
    fn an_edit_keeps_a_fields_kind_unless_asked_for_another() {
        let mut item = github();
        item.fields.push(CustomField::boolean("admin", false));
        item.fields.insert(
            0,
            CustomField { name: Some("shown-as".into()), value: CustomValue::Linked(Some(100)) },
        );
        let changes = VaultLoginChanges {
            fields: vec![
                field("pin", "9999", None),
                field("admin", "TRUE", None),
                field("team", "platform", Some(true)),
                field("shown-as", "new", None),
            ],
            remove_fields: vec!["shown-as".into()],
            ..VaultLoginChanges::default()
        };

        let edited = apply_changes(item, &changes).unwrap();

        assert_eq!(
            edited.fields,
            [
                // A linked field is neither set nor removed by name, and keeps its place.
                CustomField {
                    name: Some("shown-as".into()),
                    value: CustomValue::Linked(Some(100))
                },
                CustomField::hidden("pin", Zeroizing::new("9999".into())),
                CustomField::hidden("team", Zeroizing::new("platform".into())),
                CustomField::boolean("admin", true),
                CustomField::text("shown-as", "new"),
            ]
        );

        let mut item = github();
        item.fields.push(CustomField::boolean("admin", false));
        let not_a_flag =
            VaultLoginChanges { fields: vec![field("admin", "yes", None)], ..Default::default() };
        assert_eq!(
            apply_changes(item.clone(), &not_a_flag).map(drop),
            Err(WriteError::Refused(
                "(field \"admin\"): expected true or false for a checkbox | received: another \
                 value"
                    .into()
            ))
        );
        // Asked for text, a checkbox becomes text.
        let as_text = VaultLoginChanges {
            fields: vec![field("admin", "yes", Some(false))],
            ..Default::default()
        };
        assert_eq!(
            apply_changes(item, &as_text).unwrap().fields[2],
            CustomField::text("admin", "yes")
        );
    }

    #[test]
    fn a_checkbox_set_to_another_value_or_a_linked_field_set_at_all_is_refused_before_asking() {
        let mut item = crate::vault::tests::login_item("login-1", "GitHub");
        item.custom_fields = vec![
            FieldSummary { name: "admin".into(), kind: FieldKind::Boolean },
            FieldSummary { name: "user".into(), kind: FieldKind::Linked },
        ];
        let set = |field: VaultCustomField| VaultLoginChanges {
            fields: vec![field],
            ..VaultLoginChanges::default()
        };
        let refusal = |changes: VaultLoginChanges| {
            check_changes(&item, Changes::Login(&changes)).map_err(|refusal| refusal.error.message)
        };

        assert_eq!(refusal(set(field("admin", "false", None))), Ok(()));
        assert_eq!(refusal(set(field("admin", "on", Some(false)))), Ok(()));
        assert_eq!(
            refusal(set(field("admin", "on", None))),
            Err("(vault edit \"GitHub\") (field \"admin\"): expected true or false for a \
                 checkbox | received: another value"
                .to_owned())
        );
        assert_eq!(
            refusal(set(field("user", "x", None))),
            Err("(vault edit \"GitHub\" field \"user\"): expected a field that holds a value | \
                 received: a linked field; change it in the web vault"
                .to_owned())
        );
    }

    #[test]
    fn the_dialog_is_shown_the_values_written_and_the_secrets_by_name() {
        let login = VaultLogin {
            name: "Mail".into(),
            username: Some("ana".into()),
            password: Some(SecretText::new("s3cret".into())),
            totp: Some(SecretText::new(String::new())),
            uris: vec!["https://mail.example".into(), String::new()],
            fields: vec![field("pin", "1234", Some(true)), field("team", "infra", None)],
            favorite: true,
            ..VaultLogin::default()
        };
        assert_eq!(
            new_login_changes(&login),
            [
                prompt::LoginChange::Username { username: Some("ana".into()) },
                prompt::LoginChange::UriAdded { uri: "https://mail.example".into() },
                named("password"),
                named("hidden field pin"),
                named("field team"),
                named("favorite"),
            ]
        );

        let mut found = crate::vault::tests::login_item("login-1", "GitHub");
        found.uris = vec!["https://github.com".into(), "https://gist.github.com".into()];
        found.custom_fields = vec![FieldSummary { name: "pin".into(), kind: FieldKind::Hidden }];
        let changes = VaultLoginChanges {
            name: Some("GitHub work".into()),
            username: Some(String::new()),
            notes: Some(SecretText::new("new notes".into())),
            uris: Some(vec!["https://github.com".into(), "https://api.github.com".into()]),
            fields: vec![field("pin", "0000", None)],
            remove_fields: vec!["old".into()],
            favorite: Some(false),
            ..VaultLoginChanges::default()
        };
        let shown = edit_changes(&changes, Some(&found));
        assert_eq!(
            shown,
            [
                prompt::LoginChange::Rename { name: "GitHub work".into() },
                prompt::LoginChange::Username { username: None },
                prompt::LoginChange::UriRemoved { uri: "https://gist.github.com".into() },
                prompt::LoginChange::UriAdded { uri: "https://api.github.com".into() },
                named("notes"),
                named("hidden field pin"),
                named("removal of field old"),
                named("no longer a favorite"),
            ]
        );
        let debug = format!("{shown:?}");
        assert!(
            !debug.contains("new notes") && !debug.contains("0000"),
            "(dialog changes): expected no secret value | received: {debug}"
        );
        let reordered = VaultLoginChanges {
            uris: Some(vec!["https://gist.github.com".into(), "https://github.com".into()]),
            ..VaultLoginChanges::default()
        };
        assert_eq!(edit_changes(&reordered, Some(&found)), [named("URI order")]);
    }

    #[test]
    fn the_dialog_says_when_a_field_takes_another_kind_and_marks_a_hidden_one_shown() {
        let mut found = crate::vault::tests::login_item("login-1", "GitHub");
        let summary = |name: &str, kind| FieldSummary { name: name.into(), kind };
        found.custom_fields =
            vec![summary("PIN", FieldKind::Hidden), summary("team", FieldKind::Text)];
        let of_kind = |name: &str, value: &str, kind| VaultCustomField {
            kind: Some(kind),
            ..field(name, value, None)
        };
        let changes = VaultLoginChanges {
            fields: vec![
                of_kind("PIN", "4417", VaultFieldKind::Text),
                of_kind("team", "true", VaultFieldKind::Boolean),
                of_kind("new", "x", VaultFieldKind::Boolean),
                of_kind("PIN2", "y", VaultFieldKind::Hidden),
            ],
            ..VaultLoginChanges::default()
        };
        let kinds: Vec<_> = edit_changes(&changes, Some(&found))
            .into_iter()
            .filter(|change| matches!(change, prompt::LoginChange::FieldKind { .. }))
            .collect();
        assert_eq!(
            kinds,
            [
                prompt::LoginChange::FieldKind {
                    what: "hidden field PIN, now shown".into(),
                    caution: true,
                    field: Some(prompt::FieldKindChange {
                        was: ItemPart::HiddenField { name: "PIN".into() },
                        now: prompt::FieldBecomes::Shown,
                    }),
                },
                prompt::LoginChange::FieldKind {
                    what: "field team, now a checkbox".into(),
                    caution: false,
                    field: Some(prompt::FieldKindChange {
                        was: ItemPart::Field { name: "team".into() },
                        now: prompt::FieldBecomes::Checkbox,
                    }),
                },
            ],
            "(kind changes): expected one line per field of the item whose kind changes"
        );
    }

    #[test]
    fn an_edit_that_empties_the_name_is_refused() {
        let changes = VaultLoginChanges { name: Some(" ".into()), ..VaultLoginChanges::default() };
        let refused = apply_changes(github(), &changes).map(drop).unwrap_err();
        assert_eq!(
            refused,
            WriteError::Refused("(item name): expected a new name | received: an empty one".into())
        );
    }

    #[test]
    fn a_new_login_takes_its_secrets_and_drops_empty_values() {
        let login = VaultLogin {
            name: "Mail".into(),
            username: Some(String::new()),
            password: Some(SecretText::new("correct horse".into())),
            totp: Some(SecretText::new(String::new())),
            uris: vec!["https://mail.example.com".into(), String::new()],
            fields: vec![VaultCustomField {
                name: "account".into(),
                value: SecretText::new("42".into()),
                hidden: None,
                kind: None,
            }],
            favorite: true,
            ..VaultLogin::default()
        };
        let item = login_of(&login).unwrap();
        assert_eq!(item.username, None);
        assert_eq!(item.password.as_deref().map(String::as_str), Some("correct horse"));
        assert_eq!(item.totp, None);
        assert_eq!(
            item.uris,
            [LoginUri { uri: Some("https://mail.example.com".into()), match_type: None }]
        );
        assert_eq!(item.fields, [CustomField::text("account", "42")]);
        assert!(item.favorite);
    }

    fn of_kind(name: &str, value: &str, kind: VaultFieldKind) -> VaultCustomField {
        VaultCustomField::of_kind(name.into(), SecretText::new(value.into()), kind)
    }

    #[test]
    fn a_new_field_takes_the_kind_asked_for_checkbox_included() {
        let login = VaultLogin {
            name: "Mail".into(),
            fields: vec![
                of_kind("team", "infra", VaultFieldKind::Text),
                of_kind("pin", "1234", VaultFieldKind::Hidden),
                of_kind("admin", "TRUE", VaultFieldKind::Boolean),
                // From a client older than kinds.
                field("old", "x", Some(true)),
            ],
            ..VaultLogin::default()
        };
        assert_eq!(
            login_of(&login).unwrap().fields,
            [
                CustomField::text("team", "infra"),
                CustomField::hidden("pin", Zeroizing::new("1234".into())),
                CustomField::boolean("admin", true),
                CustomField::hidden("old", Zeroizing::new("x".into())),
            ]
        );
        assert_eq!(
            new_login_changes(&login)[..3],
            [named("field team"), named("hidden field pin"), named("checkbox admin")]
        );
    }

    #[test]
    fn an_edit_given_a_kind_turns_the_field_into_it() {
        let changes = VaultLoginChanges {
            fields: vec![
                of_kind("pin", "true", VaultFieldKind::Boolean),
                of_kind("team", "platform", VaultFieldKind::Hidden),
            ],
            ..VaultLoginChanges::default()
        };
        let edited = apply_changes(github(), &changes).unwrap();
        assert_eq!(
            edited.fields,
            [
                CustomField::boolean("pin", true),
                CustomField::hidden("team", Zeroizing::new("platform".into())),
            ]
        );
    }

    #[test]
    fn a_kind_no_write_makes_or_that_disagrees_with_hidden_is_refused_before_asking() {
        let login = |field: VaultCustomField| VaultLogin {
            name: "Mail".into(),
            fields: vec![field],
            ..VaultLogin::default()
        };
        let refusal = |field| {
            check_new_item(&NewItem::Login(&login(field))).map_err(|refusal| refusal.error.message)
        };
        let mut conflicting = of_kind("admin", "true", VaultFieldKind::Boolean);
        conflicting.hidden = Some(true);
        let cases = [
            (
                of_kind("user", "x", VaultFieldKind::Linked),
                "(vault add) (field \"user\"): expected the kind text | hidden | boolean | \
                 received: linked",
            ),
            (
                of_kind("date", "x", VaultFieldKind::Other),
                "(vault add) (field \"date\"): expected the kind text | hidden | boolean | \
                 received: a kind this version does not know",
            ),
            (
                conflicting,
                "(vault add) (field \"admin\"): expected hidden false with the kind boolean | \
                 received: hidden true",
            ),
            (
                of_kind("admin", "s3cret", VaultFieldKind::Boolean),
                "(vault add) (field \"admin\"): expected true or false for a checkbox | \
                 received: another value",
            ),
        ];
        for (field, expected) in cases {
            assert_eq!(refusal(field), Err(expected.to_owned()));
        }
        assert_eq!(refusal(of_kind("admin", "false", VaultFieldKind::Boolean)), Ok(()));
    }

    #[test]
    fn a_settings_change_that_loosens_the_key_derivation_asks_for_the_master_password() {
        let change = |setting: &str, loosens: bool| prompt::PolicyChange {
            setting: setting.into(),
            from: "a".into(),
            to: "b".into(),
            loosens,
        };
        let action = |changes| prompt::Action::ChangeDatabaseSettings { changes };
        assert_eq!(
            write_question_for(Gate::Confirm, &action(vec![change("key-derivation", true)])),
            (prompt::Ask::MasterPassword, "master-password"),
            "(a loosened key derivation): expected the master password"
        );
        assert_eq!(
            write_question_for(
                Gate::Confirm,
                &action(vec![change("name", false), change("key-derivation", false)])
            ),
            (prompt::Ask::Confirm, "confirm"),
            "(a raised key derivation and a name): expected a click"
        );
        assert_eq!(
            write_question_for(Gate::Master, &action(vec![change("name", false)])),
            (prompt::Ask::MasterPassword, "master-password"),
            "(cli_gate master): expected what it asks"
        );
    }

    #[test]
    fn an_edit_that_loosens_a_key_policy_asks_for_the_master_password() {
        let edit = |loosens: bool| prompt::Action::SaveItem {
            kind: prompt::ItemKind::SshKey,
            new: false,
            changes: vec![prompt::LoginChange::Policy {
                setting: "gate".into(),
                from: if loosens { "master" } else { "none" }.into(),
                to: if loosens { "none" } else { "master" }.into(),
                loosens,
            }],
        };
        assert_eq!(
            write_question_for(Gate::Confirm, &edit(true)),
            (prompt::Ask::MasterPassword, "master-password"),
            "(gate master to none): expected the master password"
        );
        assert_eq!(
            write_question_for(Gate::Confirm, &edit(false)),
            (prompt::Ask::Confirm, "confirm"),
            "(gate none to master): expected a click"
        );
        assert_eq!(
            write_question_for(Gate::Master, &edit(false)),
            (prompt::Ask::MasterPassword, "master-password"),
            "(cli_gate master): expected what it asks"
        );
    }

    #[test]
    fn a_write_asks_at_least_one_click_whatever_the_gate() {
        assert_eq!(write_question(Gate::None), (prompt::Ask::Confirm, "confirm"));
        assert_eq!(write_question(Gate::Confirm), (prompt::Ask::Confirm, "confirm"));
        assert_eq!(write_question(Gate::Master), (prompt::Ask::MasterPassword, "master-password"));
    }

    #[test]
    fn generated_passwords_follow_the_rules_and_bad_rules_are_named() {
        let rules = PasswordRules {
            length: 32,
            symbols: false,
            avoid_ambiguous: true,
            ..PasswordRules::default()
        };
        let password = generate(&rules).unwrap();
        assert_eq!(password.expose().len(), 32);
        assert!(
            password.expose().chars().all(|c| c.is_ascii_alphanumeric() && !"lIO01".contains(c)),
            "(no symbols, no ambiguous characters) received a password breaking them"
        );
        let none = PasswordRules {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordRules::default()
        };
        let error = generate(&none).unwrap_err();
        assert!(
            error.message.contains("expected at least one of lowercase"),
            "received: {error:?}"
        );
    }

    #[test]
    fn write_failures_say_what_to_do_next() {
        let cases = [
            (WriteError::Conflict("(item x): newer".into()), "conflict", "vault sync"),
            (WriteError::ItemMissing("(vault write): gone".into()), "item-missing", "vault sync"),
            (WriteError::Refused("(vault write): sealed".into()), "refused", "sealed"),
            (WriteError::LoginRequired("ended".into()), "login-required", "vault login"),
            (WriteError::Unavailable("timeout".into()), "unavailable", "look before trying"),
            (
                WriteError::OutcomeUnknown("it may have been saved".into()),
                "outcome-unknown",
                "vault sync` and look before trying again",
            ),
            (
                WriteError::NotUnlocked(ClosedVault::Locked, "received: locked".into()),
                "vault-locked",
                "received: locked; nothing was written; `chaveiro vault unlock` first",
            ),
            (
                WriteError::NotUnlocked(ClosedVault::LoggedOut, "received: logged out".into()),
                "logged-out",
                "received: logged out; nothing was written; `chaveiro vault login` first",
            ),
        ];
        for (error, reason, advice) in cases {
            let (got, failure) = write_failure(
                "vault edit",
                "https://vault.example.com",
                VaultKind::Bitwarden,
                None,
                &error,
                &|command| vault_command(None, command),
            );
            assert_eq!(got, reason);
            let code = match reason {
                "vault-locked" => ErrorCode::VaultLocked,
                "logged-out" => ErrorCode::VaultLoggedOut,
                _ => ErrorCode::Failed,
            };
            assert_eq!(failure.code, code, "({reason}): expected {code:?}");
            assert!(
                failure.message.starts_with("(vault edit)") && failure.message.contains(advice),
                "({reason}): expected the operation and {advice:?} | received: {}",
                failure.message
            );
        }
    }

    /// A login the keyring may be keeping is not the server's doing: the failure says the
    /// keyring was not in use, and the audit reason tells it apart from an ended session.
    #[test]
    fn a_write_that_needs_a_login_the_keyring_may_hold_does_not_blame_the_server() {
        let problem =
            "(secret service collection \"Login\"): expected it unlocked | received: locked";
        let (reason, failure) = write_failure(
            "vault edit",
            "https://vault.example.com",
            VaultKind::Bitwarden,
            Some(problem),
            &WriteError::LoginRequired("no stored session".into()),
            &|command| vault_command(None, command),
        );
        assert_eq!(reason, "keyring-unavailable");
        for wanted in [
            "(vault edit): expected a stored session | received: no stored session;",
            problem,
            "unlock the keyring and restart the agent",
            "`chaveiro vault login` starts a new session",
        ] {
            assert!(
                failure.message.contains(wanted),
                "(failure with a keyring problem): expected {wanted:?} | received: {}",
                failure.message
            );
        }
        assert!(
            !failure.message.contains("accepts"),
            "(failure with a keyring problem): expected no mention of the server accepting | received: {}",
            failure.message
        );
        // Another failure keeps its words whatever the keyring did.
        let (reason, _) = write_failure(
            "vault edit",
            "https://vault.example.com",
            VaultKind::Bitwarden,
            Some(problem),
            &WriteError::Conflict("(item x): newer".into()),
            &|command| vault_command(None, command),
        );
        assert_eq!(reason, "conflict");
    }

    /// A database file has no `vault sync`: the advice names what the file does have.
    #[test]
    fn a_database_files_write_failures_do_not_send_the_user_to_a_sync_it_lacks() {
        for error in [
            WriteError::Conflict("(item x): newer".into()),
            WriteError::ItemMissing("(vault write): gone".into()),
            WriteError::Unavailable("timeout".into()),
        ] {
            let (_, failure) = write_failure(
                "vault edit",
                "~/work.kdbx",
                VaultKind::Keepass,
                None,
                &error,
                &|command| vault_command(None, command),
            );
            assert!(
                !failure.message.contains("vault sync"),
                "(advice for a database file): expected no `vault sync` | received: {}",
                failure.message
            );
        }
    }

    /// Without the name a copied command acts on the default vault.
    #[test]
    fn the_advice_of_a_write_failure_names_a_vault_the_configuration_names() {
        use VaultKind::{Bitwarden, Keepass};
        let login = || WriteError::LoginRequired("ended".into());
        let not_unlocked = |closed| WriteError::NotUnlocked(closed, "closed".into());
        for (kind, keyring, error, command) in [
            (Bitwarden, None, WriteError::Conflict("newer".into()), "sync"),
            (Bitwarden, None, WriteError::ItemMissing("gone".into()), "sync"),
            (Keepass, None, WriteError::ItemMissing("gone".into()), "list"),
            (Bitwarden, None, login(), "login"),
            (Bitwarden, Some("locked"), login(), "login"),
            (Bitwarden, None, WriteError::OutcomeUnknown("unknown".into()), "sync"),
            (Bitwarden, None, WriteError::Unavailable("timeout".into()), "sync"),
            (Keepass, None, WriteError::Unavailable("timeout".into()), "list"),
            (Keepass, None, not_unlocked(ClosedVault::Locked), "unlock"),
            (Bitwarden, None, not_unlocked(ClosedVault::LoggedOut), "login"),
        ] {
            let (reason, failure) =
                write_failure("vault edit", "source", kind, keyring, &error, &|next| {
                    vault_command(Some("work"), next)
                });
            let expected = format!("`chaveiro vault {command} --vault work`");
            assert!(
                failure.message.contains(&expected),
                "({reason}): expected {expected} | received: {}",
                failure.message
            );
        }
    }

    #[test]
    fn every_item_kind_has_words() {
        assert_eq!(item_kind(ItemType::SshKey), "an SSH key");
        assert_eq!(item_kind(ItemType::Unknown(9)), "an item of type 9");
        let words = |list: &[&str]| {
            join_or(&list.iter().map(|word| (*word).to_owned()).collect::<Vec<_>>())
        };
        assert_eq!(words(&["a"]), "a");
        assert_eq!(words(&["a", "b"]), "a or b");
        assert_eq!(words(&["a", "b", "c"]), "a, b or c");
    }

    #[test]
    fn a_card_number_shows_its_last_four_digits_only_when_long_enough() {
        let change = |number: &str| number_change(&SecretText::new(number.into()));
        assert_eq!(
            change("4111 1111 1111 1234"),
            Some(prompt::LoginChange::CardNumber { last_four: Some("1234".into()) })
        );
        assert_eq!(change(""), Some(prompt::LoginChange::CardNumber { last_four: None }));
        // Too short to show four digits of without showing most of it.
        assert_eq!(change("12345"), Some(named("card number")));
        // Regression: letters counted as digits and could be shown as the tail.
        assert_eq!(
            change("4111-1111 1111 12AB"),
            Some(prompt::LoginChange::CardNumber { last_four: Some("1112".into()) })
        );
        assert_eq!(change("ABCDEFGH 12"), Some(named("card number")), "(letters): not digits");
        assert_eq!(change("   "), Some(prompt::LoginChange::CardNumber { last_four: None }));
    }

    #[test]
    fn an_expiry_reads_as_month_and_year_with_unknown_halves_marked() {
        assert_eq!(expiry(Some("3"), Some("2031")), Some("03/2031".into()));
        assert_eq!(expiry(Some("12"), None), Some("12/?".into()));
        assert_eq!(expiry(None, Some("2031")), Some("?/2031".into()));
        assert_eq!(expiry(Some("March"), Some("31")), Some("March/31".into()));
        assert_eq!(expiry(Some(" "), None), None);
    }

    fn ana() -> IdentityItem {
        IdentityItem {
            name: "Ana".into(),
            title: Some("Dr".into()),
            first_name: Some("Ana".into()),
            last_name: Some("Silva".into()),
            email: Some("ana@example.com".into()),
            ssn: Some(Zeroizing::new("123-45-6789".into())),
            fields: vec![CustomField::text("team", "infra")],
            ..IdentityItem::default()
        }
    }

    #[test]
    fn a_new_item_of_every_type_gives_its_name_fields_and_folder() {
        let fields = vec![field("team", "infra", None)];
        let named = |folder: &str| Some(folder.to_owned());
        let login = VaultLogin {
            name: "login".into(),
            fields: fields.clone(),
            folder: named("Work"),
            ..VaultLogin::default()
        };
        let note = VaultNote {
            name: "note".into(),
            fields: fields.clone(),
            folder: named("Work"),
            ..VaultNote::default()
        };
        let card = VaultCard {
            name: "card".into(),
            fields: fields.clone(),
            folder: named("Work"),
            ..VaultCard::default()
        };
        let identity = VaultIdentity {
            name: "identity".into(),
            fields: fields.clone(),
            folder: named(""),
            ..VaultIdentity::default()
        };
        for (item, name, folder) in [
            (NewItem::Login(&login), "login", Some("Work")),
            (NewItem::Note(&note), "note", Some("Work")),
            (NewItem::Card(&card), "card", Some("Work")),
            (NewItem::Identity(&identity), "identity", None),
        ] {
            assert_eq!(item.name(), name);
            assert_eq!(item.fields(), fields, "({name}): its custom fields");
            assert_eq!(item.folder(), folder, "({name}): its folder, none for an empty name");
        }
    }

    #[test]
    fn every_identity_field_off_the_name_and_email_lines_is_worded_by_both_its_keys() {
        let own_line = [
            "title",
            "first_name",
            "middle_name",
            "last_name",
            "firstName",
            "middleName",
            "lastName",
            "email",
        ];
        let written = VaultIdentityFields::default();
        let stored = IdentityItem::default();
        let written = written.named().map(|(field, _)| field);
        let stored = stored.wire_fields().map(|(field, _)| field);
        for field in written.into_iter().chain(stored) {
            assert_eq!(
                identity_words(field).is_none(),
                own_line.contains(&field),
                "({field}): expected words for a field off the name and email lines, and only it"
            );
        }
    }

    #[test]
    fn a_person_name_takes_the_new_parts_over_the_stored_ones() {
        let fields = VaultIdentityFields {
            first_name: Some("Beatriz".into()),
            middle_name: Some("Maria".into()),
            ..VaultIdentityFields::default()
        };
        assert_eq!(
            person_name(&fields.named(), Some(&ana())),
            Some("Dr Beatriz Maria Silva".into())
        );
        assert_eq!(person_name(&fields.named(), None), Some("Beatriz Maria".into()));
        assert_eq!(person_name(&VaultIdentityFields::default().named(), None), None);
        // An emptied part drops out.
        let cleared =
            VaultIdentityFields { title: Some(String::new()), ..VaultIdentityFields::default() };
        assert_eq!(person_name(&cleared.named(), Some(&ana())), Some("Ana Silva".into()));
    }

    #[test]
    fn an_identity_edit_sets_clears_and_keeps_fields() {
        let changes = VaultIdentityChanges {
            identity: VaultIdentityFields {
                city: Some("Porto".into()),
                ssn: Some(SecretText::new(String::new())),
                passport_number: Some(SecretText::new("P1".into())),
                ..VaultIdentityFields::default()
            },
            remove_fields: vec!["team".into()],
            ..VaultIdentityChanges::default()
        };
        let edited = apply_identity_changes(ana(), &changes).unwrap();
        assert_eq!(edited.city.as_deref(), Some("Porto"));
        assert_eq!(edited.ssn, None, "(empty ssn): expected it cleared");
        assert_eq!(edited.passport_number.as_deref().map(String::as_str), Some("P1"));
        assert_eq!(edited.email.as_deref(), Some("ana@example.com"), "(email): expected it kept");
        assert!(edited.fields.is_empty(), "(removed field): received {:?}", edited.fields);
    }

    #[test]
    fn a_card_edit_sets_clears_and_keeps_fields() {
        let card = CardItem {
            name: "Visa".into(),
            brand: Some("Visa".into()),
            number: Some(Zeroizing::new("4111111111111111".into())),
            exp_month: Some("3".into()),
            code: Some(Zeroizing::new("737".into())),
            ..CardItem::default()
        };
        let changes = VaultCardChanges {
            exp_year: Some("2035".into()),
            code: Some(SecretText::new(String::new())),
            brand: Some(String::new()),
            favorite: Some(true),
            ..VaultCardChanges::default()
        };
        let edited = apply_card_changes(card, &changes).unwrap();
        assert_eq!(
            (edited.exp_month.as_deref(), edited.exp_year.as_deref()),
            (Some("3"), Some("2035"))
        );
        assert_eq!((edited.code.is_none(), edited.brand.is_none()), (true, true));
        assert_eq!(edited.number.as_deref().map(String::as_str), Some("4111111111111111"));
        assert!(edited.favorite);
    }

    #[test]
    fn a_note_edit_renames_and_refuses_an_empty_name() {
        let note = NoteItem { name: "Wifi".into(), ..NoteItem::default() };
        let renamed = VaultNoteChanges {
            name: Some("Router".into()),
            notes: Some(SecretText::new("passphrase".into())),
            ..VaultNoteChanges::default()
        };
        let edited = apply_note_changes(note.clone(), &renamed).unwrap();
        assert_eq!(
            (edited.name.as_str(), edited.notes.as_deref().map(String::as_str)),
            ("Router", Some("passphrase"))
        );
        let emptied = VaultNoteChanges { name: Some(" ".into()), ..VaultNoteChanges::default() };
        assert!(matches!(apply_note_changes(note, &emptied), Err(WriteError::Refused(_))));
    }

    #[test]
    fn changes_of_one_type_are_refused_on_an_item_of_another() {
        let changes = VaultCardChanges::default();
        let refused = Changes::Card(&changes).apply(EditableItem::Login(github())).unwrap_err();
        assert_eq!(
            refused,
            WriteError::Refused("(vault edit): expected a card | received: a login".into())
        );
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    fn summary(name: &str, kind: FieldKind) -> FieldSummary {
        FieldSummary { name: name.into(), kind }
    }

    #[test]
    fn a_named_order_keeps_fields_of_one_name_in_their_order_and_takes_no_misfit() {
        fn name_of(field: &(String, i32)) -> &str {
            &field.0
        }
        let numbered = |list: &[(&str, i32)]| -> Vec<(String, i32)> {
            list.iter().map(|(name, number)| ((*name).to_owned(), *number)).collect()
        };
        let fields = numbered(&[("a", 1), ("b", 2), ("a", 3), ("", 4)]);
        assert_eq!(
            in_named_order(fields.clone(), &names(&["", "a", "b", "a"]), name_of),
            Some(numbered(&[("", 4), ("a", 1), ("b", 2), ("a", 3)])),
            "(two fields named a): expected the first a first"
        );
        for misfit in [&["a", "b", ""][..], &["a", "b", "a", "a"], &["a", "b", "c", ""]] {
            assert_eq!(
                in_named_order(fields.clone(), &names(misfit), name_of),
                None,
                "(order {misfit:?}): expected none for an order that does not name each once"
            );
        }
    }

    #[test]
    fn names_after_an_edit_follow_how_the_edit_sets_and_removes() {
        let listed = [
            summary("shown-as", FieldKind::Linked),
            summary("pin", FieldKind::Hidden),
            summary("team", FieldKind::Text),
            summary("pin", FieldKind::Text),
        ];
        // A removed name takes both pins but not the linked field; a set name the item has
        // stays in place; a new one goes last.
        assert_eq!(
            names_after_edit(
                &listed,
                &[field("team", "x", None), field("new", "y", None)],
                &names(&["pin", "shown-as"])
            ),
            ["shown-as", "team", "new"]
        );
        // A set name only a linked field has is a new field.
        assert_eq!(
            names_after_edit(&listed[..1], &[field("shown-as", "z", None)], &[]),
            ["shown-as", "shown-as"]
        );
    }

    /// The same fields, the same rules and the same dialog for every type: a card stands in
    /// for the three that share the item form.
    #[test]
    fn a_card_edit_sets_removes_and_reorders_custom_fields_as_a_login_edit_does() {
        let card = CardItem {
            name: "Visa".into(),
            fields: vec![
                CustomField::hidden("PIN", Zeroizing::new("1234".into())),
                CustomField::text("bank", "Example Bank"),
                CustomField::boolean("virtual", false),
                CustomField::text("old", "x"),
            ],
            ..CardItem::default()
        };
        let changes = VaultCardChanges {
            fields: vec![field("PIN", "4321", None), field("virtual", "true", None), {
                VaultCustomField {
                    kind: Some(VaultFieldKind::Boolean),
                    ..field("ok", "false", None)
                }
            }],
            remove_fields: vec!["old".into()],
            field_order: Some(names(&["ok", "virtual", "PIN", "bank"])),
            ..VaultCardChanges::default()
        };
        let edited = apply_card_changes(card, &changes).unwrap();
        assert_eq!(
            edited.fields,
            [
                CustomField::boolean("ok", false),
                CustomField::boolean("virtual", true),
                CustomField::hidden("PIN", Zeroizing::new("4321".into())),
                CustomField::text("bank", "Example Bank"),
            ],
            "(card fields): expected kinds kept, the removed one gone and the new order"
        );

        let misfit =
            VaultNoteChanges { field_order: Some(names(&["team"])), ..VaultNoteChanges::default() };
        let note = NoteItem {
            name: "Router".into(),
            fields: vec![CustomField::text("team", "a"), CustomField::text("site", "b")],
            ..NoteItem::default()
        };
        assert_eq!(
            apply_note_changes(note, &misfit).map(drop),
            Err(WriteError::Refused(
                "(custom field order): expected the names of the custom fields after the edit, \
                 each once, in their new order: \"team\", \"site\" | received: \"team\""
                    .into()
            )),
            "(an order the stored item outgrew): expected a refusal naming both"
        );
    }

    /// The item list names a field stored without a name `""`, and `check_changes` takes
    /// `""` as a field to remove: the write must remove that field, and an order sent with
    /// the removal must still fit what is left.
    #[test]
    fn a_field_stored_without_a_name_is_removed_by_the_empty_name_the_list_gives_it() {
        let note = NoteItem {
            name: "Router".into(),
            fields: vec![
                CustomField::text("team", "a"),
                CustomField { name: None, value: CustomValue::Text(Some("stray".into())) },
                CustomField::text("site", "b"),
            ],
            ..NoteItem::default()
        };
        let changes = VaultNoteChanges {
            remove_fields: vec![String::new()],
            field_order: Some(names(&["site", "team"])),
            ..VaultNoteChanges::default()
        };
        let edited = apply_note_changes(note, &changes).map(|note| note.fields);
        assert_eq!(
            edited,
            Ok(vec![CustomField::text("site", "b"), CustomField::text("team", "a")]),
            "(removal of \"\"): expected the unnamed field gone and the rest in the new order"
        );
    }

    #[test]
    fn the_dialog_of_a_note_card_or_identity_edit_names_its_fields_as_for_a_login() {
        let mut found = crate::vault::tests::login_item("card-1", "Visa");
        found.item_type = ItemType::Card;
        found.custom_fields =
            vec![summary("PIN", FieldKind::Hidden), summary("bank", FieldKind::Text)];
        let changes = VaultCardChanges {
            fields: vec![
                VaultCustomField { kind: Some(VaultFieldKind::Text), ..field("PIN", "4417", None) },
                field("branch", "0042", Some(true)),
            ],
            remove_fields: vec!["bank".into()],
            field_order: Some(names(&["branch", "PIN"])),
            ..VaultCardChanges::default()
        };
        let action = Changes::Card(&changes).dialog(Some(&found), None);
        assert_eq!(
            action,
            prompt::Action::SaveItem {
                kind: prompt::ItemKind::Card,
                new: false,
                changes: vec![
                    prompt::LoginChange::FieldKind {
                        what: "hidden field PIN, now shown".into(),
                        caution: true,
                        field: Some(prompt::FieldKindChange {
                            was: ItemPart::HiddenField { name: "PIN".into() },
                            now: prompt::FieldBecomes::Shown,
                        }),
                    },
                    named("field PIN"),
                    named("hidden field branch"),
                    named("removal of field bank"),
                    named("custom field order"),
                ],
            }
        );
        let debug = format!("{action:?}");
        assert!(
            !debug.contains("4417") && !debug.contains("0042"),
            "(card dialog): expected no field value | received: {debug}"
        );
        // The order the rest of the edit gives anyway is no change of its own.
        let natural =
            VaultCardChanges { field_order: Some(names(&["PIN", "branch"])), ..changes.clone() };
        let shown = match Changes::Card(&natural).dialog(Some(&found), None) {
            prompt::Action::SaveItem { changes, .. } => changes,
            other => panic!("(card edit): expected SaveItem | received: {other:?}"),
        };
        assert!(!shown.contains(&named("custom field order")), "received: {shown:?}");
    }

    /// An SSH key item's details: a policy carried in three fields, one of them under a
    /// name the reader matches loosely, beside a field of the user's.
    fn ssh_key_details() -> NoteItem {
        NoteItem {
            name: "deploy".into(),
            notes: None,
            fields: vec![
                CustomField::text("server", "build-01"),
                CustomField::text(" Chaveiro.Gate ", "master"),
                CustomField::hidden("chaveiro.retain", Zeroizing::new("8h".to_owned())),
                CustomField::text("chaveiro.prompt", "gui-only"),
            ],
            favorite: true,
            folder_id: None,
        }
    }

    fn policy_of(gate: Option<&str>, origins: Option<&[&str]>) -> VaultSshKeyPolicy {
        VaultSshKeyPolicy {
            gate: gate.map(str::to_owned),
            origins: origins.map(names),
            ..VaultSshKeyPolicy::default()
        }
    }

    #[test]
    fn an_ssh_key_policy_change_rewrites_its_own_fields_and_keeps_every_other() {
        let changes = VaultSshKeyChanges {
            name: Some("deploy prod".into()),
            notes: Some(SecretText::new("rotated".into())),
            policy: policy_of(Some("confirm"), Some(&["local"])),
            reset_policy: names(&["prompt"]),
            ..VaultSshKeyChanges::default()
        };
        let edited = apply_ssh_key_changes(ssh_key_details(), &changes).unwrap();
        assert_eq!(edited.name, "deploy prod");
        assert_eq!(edited.notes.as_deref().map(String::as_str), Some("rotated"));
        assert!(edited.favorite, "(favorite): expected it kept");
        assert_eq!(
            edited.fields,
            [
                CustomField::text("server", "build-01"),
                // The field's own name stays: only its value changes.
                CustomField::text(" Chaveiro.Gate ", "confirm"),
                // Untouched, kind included.
                CustomField::hidden("chaveiro.retain", Zeroizing::new("8h".to_owned())),
                CustomField::text("chaveiro.origins", "local"),
            ],
            "(fields): expected the gate rewritten in place, prompt gone, origins added"
        );
        // A duplicate of a set setting goes, so the item carries the one value asked for.
        let mut twice = ssh_key_details();
        twice.fields.push(CustomField::text("chaveiro.gate", "none"));
        let only_gate =
            VaultSshKeyChanges { policy: policy_of(Some("confirm"), None), ..changes.clone() };
        let fields = with_policy_changes(twice.fields, &only_gate);
        let gates: Vec<_> = fields.iter().filter(|field| is_policy_field(field, "gate")).collect();
        assert_eq!(gates, [&CustomField::text(" Chaveiro.Gate ", "confirm")]);
        // A checkbox that carries burst stays a checkbox.
        let burst = vec![CustomField::boolean("chaveiro.burst", true)];
        let off = VaultSshKeyChanges {
            policy: VaultSshKeyPolicy { burst: Some(false), ..VaultSshKeyPolicy::default() },
            ..VaultSshKeyChanges::default()
        };
        assert_eq!(
            with_policy_changes(burst, &off),
            [CustomField::boolean("chaveiro.burst", false)]
        );
    }

    #[test]
    fn policy_pairs_read_every_field_that_holds_a_value_and_policy_fields_match_loosely() {
        let mut fields = ssh_key_details().fields;
        fields.push(CustomField::boolean("chaveiro.burst", false));
        fields.push(CustomField {
            name: Some("chaveiro.origins".into()),
            value: CustomValue::Linked(Some(100)),
        });
        let pairs: Vec<(String, String)> = policy_pairs(&fields);
        assert_eq!(
            pairs,
            [
                ("server".to_owned(), "build-01".to_owned()),
                (" Chaveiro.Gate ".to_owned(), "master".to_owned()),
                ("chaveiro.retain".to_owned(), "8h".to_owned()),
                ("chaveiro.prompt".to_owned(), "gui-only".to_owned()),
                ("chaveiro.burst".to_owned(), "false".to_owned()),
            ]
        );
        assert!(is_policy_field(&fields[1], "gate") && !is_policy_field(&fields[0], "gate"));
        assert!(!is_policy_field(&fields[5], "origins"), "(linked field): expected no match");
    }

    #[test]
    fn an_ssh_key_policy_edit_is_checked_before_the_dialog() {
        let mut found = crate::vault::tests::login_item("key-1", "deploy");
        found.item_type = ItemType::SshKey;
        found.custom_fields =
            vec![summary("chaveiro.gate", FieldKind::Text), summary("server", FieldKind::Text)];
        let refusal = |changes: VaultSshKeyChanges| {
            check_changes(&found, Changes::SshKey(&changes))
                .map_err(|refusal| (refusal.reason, refusal.error.message))
        };
        let reset = |settings: &[&str]| VaultSshKeyChanges {
            reset_policy: names(settings),
            ..VaultSshKeyChanges::default()
        };
        assert_eq!(refusal(reset(&["gate"])), Ok(()));
        assert_eq!(refusal(reset(&["GATE"])), Ok(()), "(reset by name): expected any case");
        let (reason, message) = refusal(reset(&["retain"])).unwrap_err();
        assert_eq!(reason, "unknown-field");
        assert!(message.contains("which no chaveiro.retain field holds"), "{message}");
        let (reason, message) = refusal(reset(&["colour"])).unwrap_err();
        assert_eq!(reason, "invalid-policy");
        assert!(message.ends_with("received: \"colour\""), "{message}");
        let both = VaultSshKeyChanges { policy: policy_of(Some("none"), None), ..reset(&["gate"]) };
        assert_eq!(refusal(both).unwrap_err().0, "invalid-policy");
        let typo = VaultSshKeyChanges {
            policy: policy_of(Some("mastr"), None),
            ..VaultSshKeyChanges::default()
        };
        let (reason, message) = refusal(typo).unwrap_err();
        assert_eq!(reason, "invalid-policy");
        assert!(message.ends_with("nothing was saved"), "{message}");
        assert_eq!(refusal(VaultSshKeyChanges::default()).unwrap_err().0, "nothing-to-change");
    }

    #[test]
    fn the_dialog_of_an_ssh_key_edit_words_each_policy_change_as_a_policy_edit_does() {
        let current = EditableItem::SshKey(ssh_key_details());
        let changes = VaultSshKeyChanges {
            policy: policy_of(Some("none"), None),
            reset_policy: names(&["retain"]),
            notes: Some(SecretText::new("rotated".into())),
            ..VaultSshKeyChanges::default()
        };
        let mut shown = Vec::new();
        ssh_key_edit_changes(&mut shown, &changes, Some(&current));
        let policy =
            |setting: &str, from: &str, to: &str, loosens: bool| prompt::LoginChange::Policy {
                setting: setting.into(),
                from: from.into(),
                to: to.into(),
                loosens,
            };
        // The effective policy before and after, as the agent reads it from the fields: a
        // master gate keeps nothing unlocked, so with it gone retain reads as the field
        // says and the reset one as the default.
        let pairs = |fields: &[(&str, &str)]| -> Vec<(String, String)> {
            fields.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
        };
        let before = ssh_key_policy(&pairs(&[
            ("chaveiro.gate", "master"),
            ("chaveiro.retain", "8h"),
            ("chaveiro.prompt", "gui-only"),
        ]))
        .0;
        let after =
            ssh_key_policy(&pairs(&[("chaveiro.gate", "none"), ("chaveiro.prompt", "gui-only")])).0;
        let mut expected: Vec<prompt::LoginChange> = policy_changes(&before, &after)
            .into_iter()
            .map(|change| policy(change.setting.as_str(), &change.from, &change.to, change.loosens))
            .collect();
        assert_eq!(expected[0], policy("gate", "master", "none", true));
        expected.push(named("notes"));
        assert_eq!(shown, expected);
        // A value the item already carries changes nothing, and the dialog still says
        // the policy is written.
        let same = VaultSshKeyChanges {
            policy: policy_of(Some("master"), None),
            ..VaultSshKeyChanges::default()
        };
        let mut shown = Vec::new();
        ssh_key_edit_changes(&mut shown, &same, Some(&current));
        assert_eq!(shown, [named("policy")]);
        assert!(matches!(
            Changes::SshKey(&same).dialog(None, Some(&current)),
            prompt::Action::SaveItem { kind: prompt::ItemKind::SshKey, new: false, .. }
        ));
    }

    #[test]
    fn an_ssh_key_without_its_key_is_never_created() {
        let error = EditableItem::SshKey(ssh_key_details()).create().map(drop).unwrap_err();
        assert!(error.to_string().contains("ssh new"), "(create): received: {error}");
    }

    #[test]
    fn a_field_order_that_misfits_or_changes_nothing_is_refused_before_asking() {
        let mut item = crate::vault::tests::login_item("note-1", "Router");
        item.item_type = ItemType::SecureNote;
        item.custom_fields = vec![
            summary("team", FieldKind::Text),
            summary("site", FieldKind::Hidden),
            summary("user", FieldKind::Linked),
        ];
        let refusal = |changes: VaultNoteChanges| {
            check_changes(&item, Changes::Note(&changes))
                .map_err(|refusal| (refusal.reason, refusal.error.message))
        };
        let ordered = |order: &[&str]| VaultNoteChanges {
            field_order: Some(names(order)),
            ..VaultNoteChanges::default()
        };

        assert_eq!(refusal(ordered(&["user", "site", "team"])), Ok(()));
        assert_eq!(
            refusal(ordered(&["site", "team"])),
            Err((
                "invalid-item",
                "(vault edit \"Router\"): expected the names of the custom fields after the \
                 edit, each once, in their new order: \"team\", \"site\", \"user\" | received: \
                 \"site\", \"team\""
                    .to_owned()
            ))
        );
        assert_eq!(
            refusal(ordered(&["team", "site", "user"])),
            Err((
                "nothing-to-change",
                "(vault edit \"Router\"): expected at least one field to change | received: \
                 the custom fields in the order they have"
                    .to_owned()
            ))
        );
        // The same order beside another change is no refusal: the other change is the edit.
        let renamed =
            VaultNoteChanges { name: Some("Modem".into()), ..ordered(&["team", "site", "user"]) };
        assert_eq!(refusal(renamed), Ok(()));
        // The refusals a login edit gets, a note gets too.
        let linked = VaultNoteChanges {
            fields: vec![field("user", "x", None)],
            ..VaultNoteChanges::default()
        };
        assert!(
            matches!(refusal(linked), Err(("invalid-item", ref message)) if message.contains("a linked field")),
            "(linked field on a note): expected the login's refusal"
        );
    }

    /// Fields are addressed by name, so a name two fields share does not say which one to
    /// change: removing it took both, and setting it the first. Such an edit is refused
    /// before the dialog; an order still places fields of one name among themselves.
    #[test]
    fn an_edit_of_a_name_two_custom_fields_share_is_refused_before_asking() {
        let mut item = crate::vault::tests::login_item("login-1", "Bank");
        item.custom_fields = vec![
            summary("PIN", FieldKind::Hidden),
            summary("site", FieldKind::Text),
            summary("PIN", FieldKind::Hidden),
            summary("user", FieldKind::Text),
            summary("user", FieldKind::Linked),
        ];
        let refusal = |changes: VaultLoginChanges| {
            check_changes(&item, Changes::Login(&changes))
                .map_err(|refusal| (refusal.reason, refusal.error.message))
        };
        let shared = Err((
            "invalid-item",
            "(vault edit \"Bank\" field \"PIN\"): expected a name one custom field has | \
             received: 2 fields named \"PIN\"; change them in the web vault"
                .to_owned(),
        ));

        let removed =
            VaultLoginChanges { remove_fields: names(&["PIN"]), ..VaultLoginChanges::default() };
        assert_eq!(refusal(removed), shared, "(removal of a shared name)");
        let set = VaultLoginChanges {
            fields: vec![field("PIN", "4321", None)],
            ..VaultLoginChanges::default()
        };
        assert_eq!(refusal(set), shared, "(value of a shared name)");
        // A linked field holds no value, so it shares no name with the one that does.
        let unique = VaultLoginChanges {
            fields: vec![field("user", "ana", None)],
            ..VaultLoginChanges::default()
        };
        assert_eq!(refusal(unique), Ok(()), "(name one field with a value has)");
        let ordered = VaultLoginChanges {
            field_order: Some(names(&["site", "PIN", "PIN", "user", "user"])),
            ..VaultLoginChanges::default()
        };
        assert_eq!(refusal(ordered), Ok(()), "(order of fields that share a name)");
    }

    /// The write sets the first field of a name that holds a value, so the check must look
    /// at that field and not at a linked field of the same name listed before it.
    #[test]
    fn a_set_of_a_name_a_linked_field_has_before_a_text_field_is_checked_against_the_text_field() {
        let mut item = crate::vault::tests::login_item("login-1", "Bank");
        item.custom_fields = vec![
            summary("user", FieldKind::Linked),
            summary("user", FieldKind::Boolean),
            summary("site", FieldKind::Linked),
            summary("note", FieldKind::Linked),
            summary("note", FieldKind::Text),
        ];
        let refusal = |field: VaultCustomField| {
            let changes = VaultLoginChanges { fields: vec![field], ..VaultLoginChanges::default() };
            check_changes(&item, Changes::Login(&changes)).map_err(|refusal| refusal.error.message)
        };

        assert_eq!(refusal(field("note", "hello", None)), Ok(()), "(text after a linked field)");
        // The checkbox after the linked field is the one the write sets, so its rules apply.
        assert_eq!(refusal(field("user", "true", None)), Ok(()), "(checkbox after a linked field)");
        assert_eq!(
            refusal(field("user", "maybe", None)),
            Err("(vault edit \"Bank\") (field \"user\"): expected true or false for a checkbox | \
                 received: another value"
                .to_owned()),
            "(checkbox value after a linked field)"
        );
        // A name only a linked field has still holds no value to set.
        assert_eq!(
            refusal(field("site", "x", None)),
            Err("(vault edit \"Bank\" field \"site\"): expected a field that holds a value | \
                 received: a linked field; change it in the web vault"
                .to_owned()),
            "(name only a linked field has)"
        );
    }

    #[test]
    fn the_dialog_of_a_new_card_or_identity_shows_only_what_is_not_secret() {
        let card = VaultCard {
            name: "Visa".into(),
            cardholder_name: Some("Ana Silva".into()),
            brand: Some("Visa".into()),
            number: Some(SecretText::new("4111111111111234".into())),
            exp_month: Some("3".into()),
            exp_year: Some("2031".into()),
            code: Some(SecretText::new("737".into())),
            ..VaultCard::default()
        };
        assert_eq!(
            NewItem::Card(&card).dialog(),
            prompt::Action::SaveItem {
                kind: prompt::ItemKind::Card,
                new: true,
                changes: vec![
                    prompt::LoginChange::Brand { brand: Some("Visa".into()) },
                    prompt::LoginChange::CardNumber { last_four: Some("1234".into()) },
                    prompt::LoginChange::Expiry { expiry: Some("03/2031".into()) },
                    named("cardholder name"),
                    named("security code"),
                ],
            }
        );
        let identity = VaultIdentity {
            name: "Ana".into(),
            identity: VaultIdentityFields {
                first_name: Some("Ana".into()),
                last_name: Some("Silva".into()),
                email: Some("ana@example.com".into()),
                ssn: Some(SecretText::new("123-45-6789".into())),
                city: Some("Lisbon".into()),
                ..VaultIdentityFields::default()
            },
            ..VaultIdentity::default()
        };
        assert_eq!(
            NewItem::Identity(&identity).dialog(),
            prompt::Action::SaveItem {
                kind: prompt::ItemKind::Identity,
                new: true,
                changes: vec![
                    prompt::LoginChange::PersonName { name: Some("Ana Silva".into()) },
                    prompt::LoginChange::Email { email: Some("ana@example.com".into()) },
                    named("city"),
                    named("SSN"),
                ],
            }
        );
    }

    #[test]
    fn the_dialog_of_a_card_edit_completes_the_expiry_from_the_stored_card() {
        let stored = EditableItem::Card(CardItem {
            name: "Visa".into(),
            exp_month: Some("3".into()),
            exp_year: Some("2031".into()),
            ..CardItem::default()
        });
        let changes =
            VaultCardChanges { exp_year: Some("2035".into()), ..VaultCardChanges::default() };
        assert_eq!(
            Changes::Card(&changes).dialog(None, Some(&stored)),
            prompt::Action::SaveItem {
                kind: prompt::ItemKind::Card,
                new: false,
                changes: vec![prompt::LoginChange::Expiry { expiry: Some("03/2035".into()) }],
            }
        );
    }

    /// The handlers through the control channel's `respond`, on a daemon whose dialog
    /// follows a script and whose vault is a [`FakeVaultAccount`].
    mod through_the_daemon {
        use std::sync::Arc;

        use crate::vault::SyncError;
        use chaveiro_core::policy::KeyPolicy;
        use chaveiro_proto::{Request, Response};
        use chaveiro_ssh::agent::Requester;
        use chaveiro_ssh::key::PublicKeyInfo;
        use chaveiro_vault::model::SecretField;

        use super::*;
        use crate::control::respond;
        use crate::daemon::tests::{Sandbox, VAULT_SECTION, config_with_key};
        use crate::daemon::{Daemon, Replacements};
        use crate::test_support::{DialogAnswer, ScriptedDialog, client_caller};
        use crate::vault::CollectionListing;
        use crate::vault::tests::{FakeVaultAccount, FakeVaultServer, MASTER_PASSWORD, login_item};

        /// The password of the login `GitHub` the fake vault holds.
        const STORED_PASSWORD: &str = "hunter2";
        /// The password a test writes.
        const NEW_PASSWORD: &str = "correct horse";

        /// An unlocked vault with the SSH key `deploy` (`item-1`), the login `GitHub`
        /// (`login-1`) and a second login named `github` (`login-2`).
        fn unlocked_account() -> FakeVaultAccount {
            let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
            FakeVaultAccount::locked()
                .already_unlocked()
                .with_key("item-1", "deploy", free)
                .with_item_of(
                    login_item("login-1", "GitHub"),
                    &[(SecretField::Password, STORED_PASSWORD)],
                )
                .with_item_of(login_item("login-2", "github"), &[])
        }

        struct Running {
            sandbox: Sandbox,
            daemon: Daemon,
            dialog: ScriptedDialog,
            server: Arc<FakeVaultServer>,
        }

        impl Running {
            fn start(
                name: &str,
                extra: &str,
                account: FakeVaultAccount,
                answers: &[DialogAnswer],
            ) -> Self {
                let config = format!("{}{VAULT_SECTION}{extra}", config_with_key("work"));
                let sandbox = Sandbox::new(name, &config);
                let dialog = ScriptedDialog::answering(answers);
                let server = account.server();
                let replacements = Replacements {
                    approver: Some(Box::new(dialog.clone())),
                    vault_account: Some(Box::new(account)),
                    ..Replacements::default()
                };
                let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
                Self { sandbox, daemon, dialog, server }
            }

            fn call(&self, request: &Request) -> Response {
                self.call_as(request, false)
            }

            /// `request` from a client, or from the daemon's own window when `window`.
            fn call_as(&self, request: &Request, window: bool) -> Response {
                let requester = Requester::default();
                let caller = Caller { window, ..client_caller(&requester) };
                respond(self.daemon.state(), request, &caller)
            }

            /// The audit records of writes.
            fn writes_audited(&self) -> Vec<String> {
                std::fs::read_to_string(self.sandbox.options.paths.audit_log())
                    .unwrap_or_default()
                    .lines()
                    .filter(|line| line.contains(r#""action":"write""#))
                    .map(str::to_owned)
                    .collect()
            }

            fn served_keys(&self) -> Vec<String> {
                self.daemon.state().agent.statuses().into_iter().map(|key| key.name).collect()
            }
        }

        fn written(response: Response) -> VaultWritten {
            match response {
                Response::VaultWritten(written) => written,
                other => panic!("(response): expected vault-written | received: {other:?}"),
            }
        }

        #[test]
        fn each_end_of_a_write_records_its_outcome_reason_and_approval() {
            let running = Running::start("write-records", "", unlocked_account(), &[]);
            let requester = Requester::default();
            let caller = client_caller(&requester);
            let records = WriteRecords { state: running.daemon.state(), caller: &caller };
            let vault = running.daemon.state().default_vault().unwrap();
            let target = Target {
                name: "site".into(),
                id: Some("id-1".into()),
                purpose: "trash".into(),
                reprompt: false,
            };
            let error = || ControlError::new(ErrorCode::Failed, "(test): no");
            let refusal = || Refusal { reason: "unavailable", error: error() };

            let changed = Err(CheckedWriteError::Changed("(test): changed".into()));
            let unwritten =
                Err(CheckedWriteError::Write(WriteError::Refused("(test): unwritten".into())));
            let returned = [
                records.refused(&target, refusal()),
                records.refused_approved(&target, "confirm", refusal()),
                records.failed(&target, "confirm", "internal", error()),
                records.settled(vault, "vault rm", &target, "confirm", changed).unwrap_err(),
                records.settled(vault, "vault rm", &target, "confirm", unwritten).unwrap_err(),
            ];
            records.allowed(&target, "confirm");

            let returned: Vec<_> = returned
                .iter()
                .map(|error| (error.reason.as_deref(), error.message.as_str()))
                .collect();
            assert_eq!(
                returned,
                [
                    (Some("unavailable"), "(test): no"),
                    (Some("unavailable"), "(test): no"),
                    (Some("internal"), "(test): no"),
                    (Some("conflict"), "(test): changed"),
                    (Some("refused"), "(vault rm): (test): unwritten"),
                ]
            );
            let audit = running.writes_audited();
            let expected = [
                ("refused", Some("unavailable"), None),
                ("refused", Some("unavailable"), Some("confirm")),
                ("failed", Some("internal"), Some("confirm")),
                ("refused", Some("conflict"), Some("confirm")),
                ("failed", Some("refused"), Some("confirm")),
                ("allowed", None, Some("confirm")),
            ];
            assert_eq!(audit.len(), expected.len(), "(audit): received: {audit:?}");
            for (line, (outcome, reason, approval)) in audit.iter().zip(expected) {
                let record: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_eq!(
                    (
                        record["outcome"].as_str(),
                        record["reason"].as_str(),
                        record["approval"].as_str(),
                    ),
                    (Some(outcome), reason, approval),
                    "(audit record): received: {line}"
                );
                assert_eq!(record["subject_id"].as_str(), Some("id-1"), "received: {line}");
                assert_eq!(record["purpose"].as_str(), Some("trash"), "received: {line}");
            }
        }

        fn refused(response: Response, code: ErrorCode, reason: &str) -> ControlError {
            match response {
                Response::Error(error) => {
                    assert_eq!(
                        (error.code, error.reason.as_deref()),
                        (code, Some(reason)),
                        "(error): expected {code:?} with reason {reason} | received: {error:?}"
                    );
                    error
                }
                other => panic!("(response): expected an error {code:?} | received: {other:?}"),
            }
        }

        fn create(name: &str) -> Request {
            Request::VaultCreateLogin {
                login: VaultLogin {
                    name: name.into(),
                    password: Some(SecretText::new(NEW_PASSWORD.into())),
                    fields: vec![hidden("pin", "1234")],
                    ..VaultLogin::default()
                },
            }
        }

        /// An account of the organization Acme, which may add to `Shared` and `Ops` and
        /// only read `Seen`.
        fn organization_account() -> FakeVaultAccount {
            let collection = |id: &str, name: &str, writable| CollectionListing {
                id: id.into(),
                name: name.into(),
                organization_id: "org-1".into(),
                organization: "Acme".into(),
                writable,
            };
            unlocked_account().with_collections(&[
                collection("col-1", "Shared", true),
                collection("col-2", "Ops", true),
                collection("col-3", "Seen", false),
            ])
        }

        fn create_shared(collections: &[&str]) -> Request {
            let Request::VaultCreateLogin { login } = create("Mail") else {
                panic!("(create): expected a login")
            };
            Request::VaultCreateInCollections {
                organization: "Acme".into(),
                collections: collections.iter().map(|&name| name.to_owned()).collect(),
                item: VaultNewItem::Login(login),
            }
        }

        #[test]
        fn a_create_in_collections_is_approved_naming_them_and_audited_without_a_value() {
            let running = Running::start(
                "write-shared",
                "",
                organization_account(),
                &[DialogAnswer::Approve],
            );

            let written = written(running.call(&create_shared(&["Ops", "col-1"])));

            assert_eq!(written.item_id, "new-login-1");
            assert_eq!(
                running.dialog.shown()[0].subject,
                prompt::Subject::NewOrganizationItem {
                    item: "Mail".into(),
                    organization: "Acme".into(),
                    collections: vec!["Ops".into(), "Shared".into()],
                }
            );
            assert_eq!(
                running.server.placed(),
                [("org-1".to_owned(), vec!["col-2".to_owned(), "col-1".to_owned()])]
            );
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            for part in [r#""outcome":"allowed""#, r#""purpose":"create""#] {
                assert!(audit[0].contains(part), "(audit): expected {part} | received: {audit:?}");
            }
            assert_no_secret(&audit[0]);
        }

        #[test]
        fn a_collection_that_may_only_be_read_is_refused_before_the_dialog() {
            let running = Running::start(
                "write-shared-reader",
                "",
                organization_account(),
                &[DialogAnswer::Approve],
            );

            let response = running.call(&create_shared(&["Shared", "Seen"]));

            let Response::Error(error) = response else {
                panic!("(response): expected a refusal | received: {response:?}")
            };
            assert_eq!(error.reason.as_deref(), Some("read-only-collection"), "{error:?}");
            assert_eq!(running.dialog.shown().len(), 0, "(dialog): expected none");
            assert_eq!(running.server.writes(), Vec::<String>::new());
            let audit = running.writes_audited();
            assert!(
                audit.len() == 1 && audit[0].contains("read-only-collection"),
                "(audit): expected the refusal | received: {audit:?}"
            );
        }

        #[test]
        fn the_collections_listed_are_the_ones_the_account_may_add_to() {
            let running = Running::start("collections-list", "", organization_account(), &[]);

            let response = running.call(&Request::VaultCollections { prompt: false });

            let Response::VaultCollections { collections } = response else {
                panic!("(response): expected the collections | received: {response:?}")
            };
            let listed: Vec<(&str, &str)> = collections
                .iter()
                .map(|collection| (collection.organization.as_str(), collection.name.as_str()))
                .collect();
            assert_eq!(listed, [("Acme", "Shared"), ("Acme", "Ops")]);
        }

        fn change_password(item: &str) -> Request {
            Request::VaultEditLogin {
                item: item.into(),
                changes: VaultLoginChanges {
                    password: Some(SecretText::new(NEW_PASSWORD.into())),
                    ..VaultLoginChanges::default()
                },
            }
        }

        /// Fails the test when `line` holds a secret the test wrote or the vault holds.
        /// Field by field, so the `1234` among them is not found in a time or a hash.
        fn assert_no_secret(line: &str) {
            assert_no_secret_in_audit(
                &[line.to_owned()],
                &[STORED_PASSWORD, NEW_PASSWORD, "1234", MASTER_PASSWORD],
            );
        }

        #[test]
        fn an_approved_create_is_written_named_in_the_dialog_and_audited_without_a_secret() {
            let running =
                Running::start("write-create", "", unlocked_account(), &[DialogAnswer::Approve]);

            let written = written(running.call(&create("Mail")));

            assert_eq!(
                written,
                VaultWritten {
                    item: "Mail".into(),
                    item_id: "new-login-1".into(),
                    sync_problem: None,
                    deleted_for_good: false,
                }
            );
            let shown = running.dialog.shown();
            assert_eq!(shown.len(), 1);
            assert_eq!(
                (shown[0].ask, &shown[0].subject, &shown[0].action),
                (
                    prompt::Ask::Confirm,
                    &prompt::Subject::VaultItem { item: "Mail".into() },
                    &prompt::Action::SaveLogin {
                        new: true,
                        changes: vec![named("password"), named("hidden field pin")]
                    }
                )
            );
            let sent = running.server.written_login("new-login-1").unwrap();
            assert_eq!(sent.password.as_deref().map(String::as_str), Some(NEW_PASSWORD));
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            for part in [
                r#""outcome":"allowed""#,
                r#""subject":"Mail""#,
                r#""subject_id":"new-login-1""#,
                r#""purpose":"create""#,
                r#""approval":"confirm""#,
            ] {
                assert!(
                    audit[0].contains(part),
                    "(audit): expected {part} | received: {}",
                    audit[0]
                );
            }
            assert_no_secret(&audit[0]);
        }

        #[test]
        fn a_denied_edit_writes_nothing_and_is_audited_with_what_it_would_change() {
            let running =
                Running::start("write-edit-denied", "", unlocked_account(), &[DialogAnswer::Deny]);

            let error = refused(
                running.call(&change_password("login-1")),
                ErrorCode::NotApproved,
                "user-denied",
            );

            assert_eq!(
                error.message,
                "(vault edit): expected an approval in the dialog | received: the dialog was denied"
            );
            assert_eq!(running.server.writes(), Vec::<String>::new());
            assert_eq!(
                running.dialog.shown()[0].action,
                prompt::Action::SaveLogin { new: false, changes: vec![named("password")] }
            );
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            assert!(audit[0].contains(r#""outcome":"denied""#), "received: {}", audit[0]);
            assert!(audit[0].contains(r#""purpose":"edit password""#), "received: {}", audit[0]);
            assert!(audit[0].contains(r#""subject_id":"login-1""#), "received: {}", audit[0]);
            assert_no_secret(&audit[0]);
        }

        #[test]
        fn a_master_cli_gate_asks_for_the_master_password_before_a_write() {
            let running = Running::start(
                "write-master-gate",
                "cli_gate = \"master\"\n",
                unlocked_account(),
                &[DialogAnswer::Secret("wrong"), DialogAnswer::Secret(MASTER_PASSWORD)],
            );

            written(running.call(&change_password("login-1")));

            let shown = running.dialog.shown();
            assert_eq!(shown[0].ask, prompt::Ask::MasterPassword);
            assert_eq!(running.server.writes(), ["update login-1"]);
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""approval":"master-password""#), "received: {}", audit[0]);
        }

        #[test]
        fn a_bitwarden_vault_refuses_to_move_or_restore_a_folder_and_says_why() {
            let running = Running::start("folders-bitwarden", "", unlocked_account(), &[]);
            let requests = [
                Request::VaultFolderMove { folder: "Work".into(), parent: None },
                Request::VaultFolderRestore { folder: "Work".into() },
                Request::VaultFolderCreate { name: "Mail".into(), parent: Some("Work".into()) },
            ];

            for request in &requests {
                let Response::Error(error) = running.call(request) else {
                    panic!("({}): expected a refusal", request.name());
                };
                assert!(
                    error.message.contains("a Bitwarden account; rename one to `parent/name`"),
                    "({}): received: {}",
                    request.name(),
                    error.message
                );
            }

            assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 3, "(audit): received: {audit:?}");
            assert!(
                audit.iter().all(|line| line.contains(r#""outcome":"refused""#)
                    && line.contains(r#""reason":"not-a-keepass-database""#)),
                "(audit): received: {audit:?}"
            );
        }

        #[test]
        fn a_bitwarden_folder_is_made_renamed_and_deleted_keeping_its_items() {
            let item = VaultItem { folder: Some("Old".into()), ..login_item("login-3", "Filed") };
            let account = unlocked_account().with_item_of(item, &[]).with_folders(&["Old"]);
            let running = Running::start(
                "folders-bitwarden-write",
                "",
                account,
                &[DialogAnswer::Approve, DialogAnswer::Approve, DialogAnswer::Approve],
            );
            let folders = || match running.call(&Request::VaultFolders { prompt: false }) {
                Response::VaultFolders { folders } => folders
                    .into_iter()
                    .map(|folder| (folder.path, folder.items))
                    .collect::<Vec<_>>(),
                other => panic!("(vault-folders): expected the folders | received: {other:?}"),
            };
            let written = |request: Request| match running.call(&request) {
                Response::VaultFolderWritten(written) => written,
                other => panic!("({}): expected it written | received: {other:?}", request.name()),
            };

            let made =
                written(Request::VaultFolderCreate { name: "Work/Mail".into(), parent: None });
            assert_eq!(made.now_at.as_deref(), Some("Work/Mail"));
            let renamed = written(Request::VaultFolderRename {
                folder: "Work/Mail".into(),
                name: "Work/Letters".into(),
            });
            assert_eq!(renamed.now_at.as_deref(), Some("Work/Letters"));
            assert_eq!(folders(), [("Old".to_owned(), 1), ("Work/Letters".to_owned(), 0)]);
            let removed = written(Request::VaultFolderRemove { folder: "Old".into() });

            assert_eq!(
                (removed.items, removed.items_kept, removed.deleted_for_good),
                (1, true, false)
            );
            let shown = running.dialog.shown();
            assert_eq!(
                shown.last().unwrap().action,
                prompt::Action::DeleteFolderKeepingItems { items: 1 }
            );
            let audit = running.writes_audited();
            assert!(
                audit.len() == 3 && audit[2].contains("delete folder"),
                "(audit): received: {audit:?}"
            );
        }

        #[test]
        fn a_server_trash_is_emptied_of_personal_items_and_keeps_an_organizations() {
            let account = unlocked_account()
                .with_item_of(login_item("login-3", "Acme"), &[])
                .with_organization("login-3")
                .with_trashed("login-1")
                .with_trashed("login-2")
                .with_trashed("login-3");
            let running =
                Running::start("trash-empty-server", "", account, &[DialogAnswer::Approve]);

            let Response::VaultTrashEmptied(emptied) = running.call(&Request::VaultTrashEmpty)
            else {
                panic!("(vault-trash-empty): expected it to go through");
            };

            assert_eq!((emptied.items, emptied.folders, emptied.left), (2, 0, 1));
            assert_eq!(
                running.dialog.shown()[0].action,
                prompt::Action::EmptyTrash { items: 2, folders: 0 }
            );
            assert_eq!(running.server.writes(), ["delete login-1 login-2"]);
            let audit = running.writes_audited();
            assert!(
                audit.len() == 1 && audit[0].contains("empty trash"),
                "(audit): received: {audit:?}"
            );
        }

        #[test]
        fn a_server_trash_with_nothing_to_delete_is_refused_before_the_dialog() {
            let running = Running::start("trash-empty-nothing", "", unlocked_account(), &[]);

            let refused = running.call(&Request::VaultTrashEmpty);

            assert!(
                matches!(&refused, Response::Error(error)
                    if error.reason.as_deref() == Some("nothing-to-empty")),
                "(empty trash): expected nothing-to-empty | received: {refused:?}"
            );
            assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
        }

        #[test]
        fn a_trashed_server_item_is_deleted_for_good_once_approved() {
            let account = unlocked_account().with_trashed("login-1");
            let running = Running::start(
                "trash-delete",
                "",
                account,
                &[DialogAnswer::Deny, DialogAnswer::Approve],
            );
            let delete = Request::VaultDelete { item: "login-1".into() };

            let denied = running.call(&delete);
            assert!(matches!(denied, Response::Error(_)), "(denied): received: {denied:?}");
            assert_eq!(running.server.writes(), Vec::<String>::new());

            let deleted = written(running.call(&delete));
            assert!(deleted.deleted_for_good, "(deleted_for_good): received: {deleted:?}");
            assert_eq!(running.dialog.shown()[1].action, prompt::Action::DeleteItem);
            assert_eq!(running.server.writes(), ["delete login-1"]);
            let audit = running.writes_audited();
            assert!(audit[1].contains(r#""purpose":"delete""#), "(audit): received: {audit:?}");
        }

        #[test]
        fn an_item_outside_the_trash_is_not_deleted_for_good() {
            let running = Running::start("trash-delete-live", "", unlocked_account(), &[]);

            let refused = running.call(&Request::VaultDelete { item: "login-1".into() });

            assert!(
                matches!(&refused, Response::Error(error)
                    if error.reason.as_deref() == Some("unknown-item")),
                "(live item): expected unknown-item | received: {refused:?}"
            );
            assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
        }

        #[test]
        fn a_trashed_organization_item_is_not_deleted_for_good() {
            let account = unlocked_account()
                .with_item_of(login_item("login-3", "Acme"), &[])
                .with_organization("login-3")
                .with_trashed("login-3");
            let running = Running::start("trash-delete-shared", "", account, &[]);

            let refused = running.call(&Request::VaultDelete { item: "login-3".into() });

            assert!(
                matches!(&refused, Response::Error(error)
                    if error.message.contains("received: an item of organization Acme")),
                "(shared item): expected a refusal naming Acme | received: {refused:?}"
            );
            assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
            assert_eq!(running.server.writes(), Vec::<String>::new());
        }

        #[test]
        fn an_item_that_left_the_trash_while_the_dialog_was_open_stays() {
            let account = unlocked_account().with_trashed("login-1");
            let running =
                Running::start("trash-delete-gone", "", account, &[DialogAnswer::Approve]);
            running.server.remove_at_fetch(running.server.fetches() + 1, "login-1");

            let refused = running.call(&Request::VaultDelete { item: "login-1".into() });

            assert!(
                matches!(&refused, Response::Error(error)
                    if error.reason.as_deref() == Some("conflict")),
                "(gone meanwhile): expected conflict | received: {refused:?}"
            );
            assert_eq!(running.server.writes(), Vec::<String>::new());
        }

        #[test]
        fn a_bitwarden_vault_refuses_every_history_request_and_asks_nothing() {
            let running = Running::start("history-bitwarden", "", unlocked_account(), &[]);
            let item = || "GitHub".to_owned();

            for request in [
                Request::VaultHistoryRestore { item: item(), number: 1 },
                Request::VaultHistoryRemove { item: item(), number: None },
            ] {
                let Response::Error(error) = running.call(&request) else {
                    panic!("({}): expected a refusal", request.name());
                };
                assert!(
                    error.message.contains("expected a KeePass database, whose entries keep earlier versions | received: vault")
                        && error.message.contains("a Bitwarden account"),
                    "({}): received: {}",
                    request.name(),
                    error.message
                );
                assert_eq!(error.reason.as_deref(), Some("not-a-keepass-database"));
            }
            assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
            assert_eq!(running.server.writes(), Vec::<String>::new());
            // Both writes are audited as refused.
            assert_eq!(running.writes_audited().len(), 2, "(audit)");
        }

        #[test]
        fn a_bitwarden_vault_refuses_both_settings_requests_and_asks_nothing() {
            let running = Running::start("settings-bitwarden", "", unlocked_account(), &[]);

            for request in [
                Request::VaultKeepassSettings { prompt: false },
                Request::VaultKeepassSettingsSet {
                    changes: chaveiro_proto::KeepassSettingsChanges {
                        name: Some("Home".into()),
                        ..Default::default()
                    },
                },
            ] {
                let Response::Error(error) = running.call(&request) else {
                    panic!("({}): expected a refusal", request.name());
                };
                assert!(
                    error.message.contains(
                        "expected a KeePass database, whose key derivation, cipher and limits \
                         are set here | received: vault"
                    ) && error.message.contains("a Bitwarden account"),
                    "({}): received: {}",
                    request.name(),
                    error.message
                );
                assert_eq!(error.reason.as_deref(), Some("not-a-keepass-database"));
            }
            assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
            assert_eq!(running.server.writes(), Vec::<String>::new());
            // The write is audited as refused; the read is no write.
            assert_eq!(running.writes_audited().len(), 1, "(audit)");
        }

        #[test]
        fn a_trash_rebuilds_the_key_list_from_the_sync_after_it() {
            let running =
                Running::start("write-trash", "", unlocked_account(), &[DialogAnswer::Approve]);
            // Someone added a key on the server: the sync after the trash brings it.
            let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
            running.server.hold_only_the_rsa_key("item-9", "laptop", free);
            assert!(!running.served_keys().contains(&"laptop".to_owned()));

            let written = written(running.call(&Request::VaultTrash { item: "login-1".into() }));

            assert_eq!(written.item, "GitHub");
            assert_eq!(running.dialog.shown()[0].action, prompt::Action::TrashItem);
            assert!(
                running.served_keys().contains(&"laptop".to_owned()),
                "(keys after the write): expected the synced key | received: {:?}",
                running.served_keys()
            );
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""purpose":"trash""#), "received: {}", audit[0]);
        }

        #[test]
        fn what_can_be_refused_without_the_user_never_opens_the_dialog() {
            let cases: [(&str, Request, ErrorCode, &str); 5] = [
                ("ambiguous", change_password("GITHUB"), ErrorCode::Failed, "ambiguous-item"),
                (
                    "unknown",
                    Request::VaultTrash { item: "nothing".into() },
                    ErrorCode::Failed,
                    "unknown-item",
                ),
                ("ssh key", change_password("deploy"), ErrorCode::Failed, "not-a-login"),
                (
                    "no change",
                    Request::VaultEditLogin {
                        item: "login-1".into(),
                        changes: VaultLoginChanges::default(),
                    },
                    ErrorCode::Failed,
                    "nothing-to-change",
                ),
                ("no name", create(" "), ErrorCode::Failed, "invalid-item"),
            ];
            for (label, request, code, reason) in cases {
                let running = Running::start(
                    &format!("write-refused-{}", label.replace(' ', "-")),
                    "",
                    unlocked_account(),
                    &[DialogAnswer::Approve],
                );
                refused(running.call(&request), code, reason);
                assert!(running.dialog.shown().is_empty(), "({label}): expected no dialog");
                assert_eq!(running.server.writes(), Vec::<String>::new(), "({label})");
                let audit = running.writes_audited();
                assert!(
                    audit.len() == 1 && audit[0].contains(r#""outcome":"refused""#),
                    "({label}): expected one refused record | received: {audit:?}"
                );
            }

            let locked = FakeVaultAccount::locked();
            let running =
                Running::start("write-refused-locked", "", locked, &[DialogAnswer::Approve]);
            let error =
                refused(running.call(&create("Mail")), ErrorCode::VaultLocked, "vault-locked");
            assert!(
                error.message.ends_with("`chaveiro vault unlock` first"),
                "received: {error:?}"
            );
            assert!(running.dialog.shown().is_empty());
        }

        #[test]
        fn an_item_the_account_would_not_write_is_refused_without_a_dialog() {
            let organization = VaultItem {
                organization_id: Some("org-1".into()),
                organization: Some("Acme".into()),
                edit_refusal: Some(
                    "(vault write): expected a personal item | received: an item of organization \
                     org-1"
                        .into(),
                ),
                trash_refusal: Some("(vault write): expected a personal item".into()),
                ..login_item("team-1", "Team login")
            };
            let account = unlocked_account().with_item_of(organization, &[]);
            let running =
                Running::start("write-organization", "", account, &[DialogAnswer::Approve]);

            let error =
                refused(running.call(&change_password("team-1")), ErrorCode::Failed, "refused");

            assert_eq!(
                error.message,
                "(vault edit \"Team login\"): (vault write): expected a personal item | received: \
                 an item of organization org-1; change it in the web vault"
            );
            refused(
                running.call(&Request::VaultTrash { item: "team-1".into() }),
                ErrorCode::Failed,
                "refused",
            );
            assert!(running.dialog.shown().is_empty(), "(organization item): expected no dialog");
            assert_eq!(running.server.writes(), Vec::<String>::new());
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 2, "received: {audit:?}");
            for line in &audit {
                assert!(
                    line.contains(r#""outcome":"refused""#)
                        && line.contains(r#""reason":"refused""#)
                        && line.contains(r#""subject_id":"team-1""#),
                    "(audit): expected a refused record of team-1 | received: {line}"
                );
            }
        }

        #[test]
        fn a_write_the_member_may_make_names_the_organization_in_the_dialog() {
            let shared = VaultItem {
                organization_id: Some("org-1".into()),
                organization: Some("Acme".into()),
                ..login_item("team-1", "Team login")
            };
            let account = unlocked_account().with_item_of(shared, &[]);
            let running =
                Running::start("trash-organization", "", account, &[DialogAnswer::Approve]);

            written(running.call(&Request::VaultTrash { item: "team-1".into() }));

            assert_eq!(
                running.dialog.shown()[0].subject,
                prompt::Subject::OrganizationItem {
                    item: "Team login".into(),
                    organization: "Acme".into(),
                }
            );
        }

        /// A card the fake holds as `card-1`.
        fn stored_card() -> EditableItem {
            EditableItem::Card(CardItem {
                name: "Visa".into(),
                brand: Some("Visa".into()),
                number: Some(Zeroizing::new("4111111111111111".into())),
                exp_month: Some("3".into()),
                exp_year: Some("2031".into()),
                code: Some(Zeroizing::new("737".into())),
                ..CardItem::default()
            })
        }

        /// A secure note the fake holds as `note-1`, in the trash.
        fn trashed_note() -> EditableItem {
            EditableItem::Note(NoteItem { name: "Old wifi".into(), ..NoteItem::default() })
        }

        fn account_with_other_types() -> FakeVaultAccount {
            unlocked_account()
                .with_content("card-1", &stored_card())
                .with_content("note-1", &trashed_note())
                .with_trashed("note-1")
        }

        #[test]
        fn a_new_card_is_shown_by_its_last_digits_written_whole_and_audited_without_them() {
            let running = Running::start(
                "write-card",
                "",
                unlocked_account(),
                &[DialogAnswer::Approve, DialogAnswer::Approve],
            );
            let request = Request::VaultCreateCard {
                card: VaultCard {
                    name: "Mastercard".into(),
                    brand: Some("Mastercard".into()),
                    number: Some(SecretText::new("5555555555554444".into())),
                    // Not digits alone, which turn up by chance in the audit's pids.
                    code: Some(SecretText::new("Q3Z".into())),
                    ..VaultCard::default()
                },
            };

            let saved = written(running.call(&request));

            assert_eq!(saved.item_id, "new-card-1");
            let shown = running.dialog.shown();
            assert_eq!(
                shown[0].action,
                prompt::Action::SaveItem {
                    kind: prompt::ItemKind::Card,
                    new: true,
                    changes: vec![
                        prompt::LoginChange::Brand { brand: Some("Mastercard".into()) },
                        prompt::LoginChange::CardNumber { last_four: Some("4444".into()) },
                        named("security code"),
                    ],
                }
            );
            let Some(EditableItem::Card(sent)) = running.server.written_item("new-card-1") else {
                panic!("(written item): expected a card");
            };
            assert_eq!(sent.number.as_deref().map(String::as_str), Some("5555555555554444"));
            // An identity's secrets go the same way.
            written(running.call(&Request::VaultCreateIdentity {
                identity: VaultIdentity {
                    name: "Ana".into(),
                    identity: VaultIdentityFields {
                        ssn: Some(SecretText::new("123-45-6789".into())),
                        passport_number: Some(SecretText::new("X1234567".into())),
                        ..VaultIdentityFields::default()
                    },
                    ..VaultIdentity::default()
                },
            }));
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""purpose":"create card""#), "received: {}", audit[0]);
            assert_no_secret_in_audit(
                &audit,
                &[
                    "5555555555554444",
                    "5555 5555 5555 4444",
                    "4444",
                    "Q3Z",
                    "123-45-6789",
                    "X1234567",
                ],
            );
        }

        /// Fails when a text field of any audit record in `records` contains one of
        /// `secrets`. The record's time, the server's id, the calling process and the hash
        /// of the record before (`prev`) are left out: they come from elsewhere, and short
        /// digit runs turn up in them by chance, as `4444` did in a `prev` on CI.
        fn assert_no_secret_in_audit(records: &[String], secrets: &[&str]) {
            fn texts<'a>(
                value: &'a serde_json::Value,
                found: &mut Vec<(String, &'a str)>,
                at: &str,
            ) {
                match value {
                    serde_json::Value::String(text) => found.push((at.to_owned(), text)),
                    serde_json::Value::Array(items) => {
                        items.iter().for_each(|item| texts(item, found, at));
                    }
                    serde_json::Value::Object(fields) => {
                        for (key, field) in fields {
                            if !["time", "subject_id", "process", "prev"].contains(&key.as_str()) {
                                texts(field, found, key);
                            }
                        }
                    }
                    _ => {}
                }
            }
            for record in records {
                let parsed: serde_json::Value =
                    serde_json::from_str(record).unwrap_or_else(|error| {
                        panic!("(audit record): expected JSON | received: {error}: {record}")
                    });
                let mut found = Vec::new();
                texts(&parsed, &mut found, "");
                assert!(found.iter().any(|(key, _)| key == "subject"), "(audit): {record}");
                for (key, text) in found {
                    for secret in secrets {
                        assert!(
                            !text.contains(secret),
                            "(audit {key}): expected no secret | received: one in {text:?}"
                        );
                    }
                }
            }
        }

        /// Found as a flaky card test on CI: the `prev` hash of a record held `4444`, the
        /// card's last digits. The check looks at what a record says, not at its chain.
        #[test]
        fn the_audit_secret_check_ignores_the_chain_hash_but_not_the_subject() {
            let chained = r#"{"time":"2026-12-12T08:00:05.134Z","action":"write","subject":"Card","prev":"4444a34e37f85525"}"#;
            assert_no_secret_in_audit(&[chained.to_owned()], &["4444"]);
            let leaked = r#"{"action":"write","subject":"Card 4444"}"#;
            let caught = std::panic::catch_unwind(|| {
                assert_no_secret_in_audit(&[leaked.to_owned()], &["4444"]);
            });
            assert!(caught.is_err(), "(subject with the secret): expected the check to fail");
        }

        #[test]
        fn a_card_edit_starts_from_the_stored_card_and_an_edit_of_another_type_is_refused() {
            let running = Running::start(
                "write-card-edit",
                "",
                account_with_other_types(),
                &[DialogAnswer::Approve],
            );
            let renew =
                VaultCardChanges { exp_year: Some("2035".into()), ..VaultCardChanges::default() };

            written(
                running
                    .call(&Request::VaultEditCard { item: "Visa".into(), changes: renew.clone() }),
            );

            let Some(EditableItem::Card(sent)) = running.server.written_item("card-1") else {
                panic!("(written item): expected the card");
            };
            assert_eq!(sent.exp_year.as_deref(), Some("2035"));
            assert_eq!(sent.code.as_deref().map(String::as_str), Some("737"), "(code): kept");
            // Card changes on a login, login changes on a card: refused before a dialog.
            let error = refused(
                running.call(&Request::VaultEditCard { item: "login-1".into(), changes: renew }),
                ErrorCode::Failed,
                "wrong-type",
            );
            assert_eq!(
                error.message,
                "(vault edit \"GitHub\"): expected a card item | received: a login; edit it with \
                 the options of its type"
            );
            let error =
                refused(running.call(&change_password("card-1")), ErrorCode::Failed, "not-a-login");
            assert!(error.message.contains("received: a card"), "received: {error:?}");
            assert_eq!(running.dialog.shown().len(), 1, "(refused edits): expected no dialog");
        }

        #[test]
        fn a_write_names_a_folder_shows_it_in_the_dialog_and_refuses_one_the_vault_lacks() {
            let stored =
                EditableItem::Note(NoteItem { name: "Wifi".into(), ..NoteItem::default() });
            let running = Running::start(
                "write-folder",
                "",
                unlocked_account().with_content("note-1", &stored).with_folders(&["Home"]),
                &[DialogAnswer::Approve, DialogAnswer::Approve, DialogAnswer::Approve],
            );
            let to = |folder: &str| VaultNoteChanges {
                folder: Some(folder.into()),
                ..VaultNoteChanges::default()
            };
            let edit =
                |folder: &str| Request::VaultEditNote { item: "Wifi".into(), changes: to(folder) };

            written(running.call(&edit("Home")));
            let Some(EditableItem::Note(sent)) = running.server.written_item("note-1") else {
                panic!("(written item): expected the note");
            };
            assert_eq!(sent.folder_id.as_deref(), Some("Home"), "(moved note): folder id");
            assert_eq!(
                running.dialog.shown()[0].action,
                prompt::Action::SaveItem {
                    kind: prompt::ItemKind::SecureNote,
                    new: false,
                    changes: vec![prompt::LoginChange::Folder { folder: Some("Home".into()) }],
                }
            );

            // The folder the note is in already, and one the vault does not have: refused
            // before a dialog.
            let error =
                refused(running.call(&edit("Home")), ErrorCode::Failed, "nothing-to-change");
            assert!(error.message.contains("the folder the item is in"), "received: {error:?}");
            let error =
                refused(running.call(&edit("Nowhere")), ErrorCode::Failed, "invalid-folder");
            assert!(error.message.contains("(folder \"Nowhere\")"), "received: {error:?}");
            assert_eq!(running.dialog.shown().len(), 1, "(refused folders): expected no dialog");

            // An empty folder takes the note out of its folder.
            written(running.call(&edit("")));
            let Some(EditableItem::Note(sent)) = running.server.written_item("note-1") else {
                panic!("(written item): expected the note");
            };
            assert_eq!(sent.folder_id, None, "(note taken out of its folder)");
            assert_eq!(
                running.dialog.shown()[1].action,
                prompt::Action::SaveItem {
                    kind: prompt::ItemKind::SecureNote,
                    new: false,
                    changes: vec![prompt::LoginChange::Folder { folder: None }],
                }
            );

            // A new item goes in the folder named.
            let note = VaultNote {
                name: "Router".into(),
                folder: Some("Home".into()),
                ..VaultNote::default()
            };
            let created = written(running.call(&Request::VaultCreateNote { note }));
            let Some(EditableItem::Note(sent)) = running.server.written_item(&created.item_id)
            else {
                panic!("(written item): expected the new note");
            };
            assert_eq!(sent.folder_id.as_deref(), Some("Home"), "(new note): folder id");
        }

        /// #385: Bitwarden lets two folders share a name, and a write that takes the first
        /// can put the item where the user did not mean. Every write that names a folder
        /// (`vault add --folder`, `vault edit --folder`) is refused, before any dialog.
        #[test]
        fn a_write_naming_a_folder_two_share_is_refused_before_a_dialog_for_every_item_kind() {
            let stored =
                EditableItem::Note(NoteItem { name: "Wifi".into(), ..NoteItem::default() });
            let running = Running::start(
                "write-ambiguous-folder",
                "",
                unlocked_account()
                    .with_content("note-1", &stored)
                    .with_folders(&["Work", "Home", "Work"]),
                &[DialogAnswer::Approve],
            );
            let expected_message = "(folder \"Work\"): expected a name that one folder has | \
                                    received: 2 folders with it";
            let note_edit = Request::VaultEditNote {
                item: "Wifi".into(),
                changes: VaultNoteChanges {
                    folder: Some("Work".into()),
                    ..VaultNoteChanges::default()
                },
            };
            let note_create = Request::VaultCreateNote {
                note: VaultNote {
                    name: "Router".into(),
                    folder: Some("Work".into()),
                    ..VaultNote::default()
                },
            };
            let login_create = Request::VaultCreateLogin {
                login: VaultLogin {
                    name: "Mail".into(),
                    folder: Some("Work".into()),
                    ..VaultLogin::default()
                },
            };
            for (what, request) in [
                ("vault edit --folder", note_edit),
                ("vault add (note) --folder", note_create),
                ("vault add (login) --folder", login_create),
            ] {
                let error = refused(running.call(&request), ErrorCode::Failed, "ambiguous-folder");
                assert!(
                    error.message.contains(expected_message),
                    "({what}): expected a message containing {expected_message:?} | received: \
                     {:?}",
                    error.message
                );
            }
            assert_eq!(running.dialog.shown().len(), 0, "(refused writes): expected no dialog");
            assert!(
                running.server.written_item("note-1").is_none(),
                "(refused edit): expected nothing written"
            );

            // The name only one folder has is still taken.
            let home = Request::VaultEditNote {
                item: "Wifi".into(),
                changes: VaultNoteChanges {
                    folder: Some("Home".into()),
                    ..VaultNoteChanges::default()
                },
            };
            written(running.call(&home));
        }

        #[test]
        fn custom_fields_of_an_identity_are_set_reordered_and_audited_by_name_only() {
            let stored = EditableItem::Identity(Box::new(IdentityItem {
                name: "Ana".into(),
                fields: vec![
                    CustomField::hidden("member id", Zeroizing::new("Q7X-41".into())),
                    CustomField::text("team", "infra"),
                ],
                ..IdentityItem::default()
            }));
            let running = Running::start(
                "write-identity-fields",
                "",
                unlocked_account().with_content("identity-1", &stored),
                &[DialogAnswer::Approve],
            );
            let changes = VaultIdentityChanges {
                fields: vec![
                    VaultCustomField {
                        name: "member id".into(),
                        value: SecretText::new("Z9W-88".into()),
                        hidden: None,
                        kind: None,
                    },
                    VaultCustomField::of_kind(
                        "badge".into(),
                        SecretText::new("true".into()),
                        VaultFieldKind::Boolean,
                    ),
                ],
                field_order: Some(vec!["badge".into(), "team".into(), "member id".into()]),
                ..VaultIdentityChanges::default()
            };

            written(running.call(&Request::VaultEditIdentity { item: "Ana".into(), changes }));

            assert_eq!(
                running.dialog.shown()[0].action,
                prompt::Action::SaveItem {
                    kind: prompt::ItemKind::Identity,
                    new: false,
                    changes: vec![
                        named("hidden field member id"),
                        named("checkbox badge"),
                        named("custom field order"),
                    ],
                }
            );
            let Some(EditableItem::Identity(sent)) = running.server.written_item("identity-1")
            else {
                panic!("(written item): expected the identity");
            };
            assert_eq!(
                sent.fields,
                [
                    CustomField::boolean("badge", true),
                    CustomField::text("team", "infra"),
                    CustomField::hidden("member id", Zeroizing::new("Z9W-88".into())),
                ],
                "(identity fields): expected the hidden one kept hidden, and the new order"
            );
            let audit = running.writes_audited();
            assert!(
                audit[0].contains(r#""purpose":"edit field_order, member id, badge""#),
                "received: {}",
                audit[0]
            );
            assert_no_secret_in_audit(&audit, &["Q7X-41", "Z9W-88"]);

            // An order that leaves a field out is refused before any dialog.
            let short = VaultIdentityChanges {
                field_order: Some(vec!["team".into()]),
                ..VaultIdentityChanges::default()
            };
            let error = refused(
                running.call(&Request::VaultEditIdentity { item: "Ana".into(), changes: short }),
                ErrorCode::Failed,
                "invalid-item",
            );
            assert!(error.message.contains("expected the names of the custom fields"), "{error:?}");
            assert_eq!(running.dialog.shown().len(), 1, "(misfit order): expected no dialog");
        }

        #[test]
        fn a_trashed_item_is_listed_apart_restored_by_name_and_audited() {
            let running = Running::start(
                "write-restore",
                "",
                account_with_other_types(),
                &[DialogAnswer::Approve],
            );
            let Response::VaultItems { items } =
                running.call(&Request::VaultTrashed { search: None, prompt: false })
            else {
                panic!("(vault-trashed): expected the items");
            };
            let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
            assert_eq!(names, ["Old wifi"]);
            assert!(listed_ids(&running).iter().all(|id| id != "note-1"));

            let written = written(running.call(&Request::VaultRestore { item: "old wifi".into() }));

            assert_eq!((written.item.as_str(), written.item_id.as_str()), ("Old wifi", "note-1"));
            assert_eq!(running.dialog.shown()[0].action, prompt::Action::RestoreItem);
            assert_eq!(running.server.writes(), ["restore note-1"]);
            assert!(listed_ids(&running).iter().any(|id| id == "note-1"));
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""purpose":"restore""#), "received: {}", audit[0]);
            // An item outside the trash is not found among the trashed ones.
            refused(
                running.call(&Request::VaultRestore { item: "GitHub".into() }),
                ErrorCode::Failed,
                "unknown-item",
            );
            assert_eq!(running.dialog.shown().len(), 1, "(unknown item): expected no dialog");
        }

        /// The ids `vault-items` lists.
        fn listed_ids(running: &Running) -> Vec<String> {
            let Response::VaultItems { items } =
                running.call(&Request::VaultItems { search: None, prompt: false })
            else {
                panic!("(vault-items): expected the items");
            };
            items.into_iter().map(|item| item.id).collect()
        }

        /// The listed item of `id`, as `vault-items` gives it.
        fn listed(running: &Running, id: &str) -> chaveiro_proto::VaultItem {
            let Response::VaultItems { items } =
                running.call(&Request::VaultItems { search: None, prompt: false })
            else {
                panic!("(vault-items): expected the items");
            };
            items.into_iter().find(|item| item.id == id).unwrap_or_else(|| {
                panic!("(vault-items): expected an item of id {id:?} | received: none")
            })
        }

        #[test]
        fn the_listing_says_up_front_what_an_edit_or_a_trash_would_refuse() {
            let organization = VaultItem {
                organization_id: Some("org-1".into()),
                organization: Some("Acme".into()),
                edit_refusal: Some("(vault write): expected a personal item".into()),
                trash_refusal: Some("(vault write): expected a personal item".into()),
                ..login_item("team-1", "Team login")
            };
            let account = unlocked_account().with_item_of(organization, &[]);
            let running = Running::start("write-listed-refusals", "", account, &[]);

            // A login the account writes is refused nothing.
            let writable = listed(&running, "login-1");
            assert_eq!((writable.edit_refusal, writable.trash_refusal), (None, None));
            // An item the account refuses, and an SSH key item, which an account only moves
            // to the trash: each listed reason is the message of the write it stands for,
            // for the SSH key the edit of its own type.
            let rename_key = Request::VaultEditSshKey {
                item: "item-1".into(),
                changes: VaultSshKeyChanges {
                    name: Some("renamed".into()),
                    ..VaultSshKeyChanges::default()
                },
            };
            for (id, edit, trash) in [
                ("team-1", change_password("team-1"), Some("refused")),
                ("item-1", rename_key, None),
            ] {
                let item = listed(&running, id);
                let edit_error = refused(running.call(&edit), ErrorCode::Failed, "refused");
                if id == "item-1" {
                    assert!(
                        edit_error.message.contains("received: a type 5 item"),
                        "(SSH key edit on an account): expected the account's refusal | \
                         received: {}",
                        edit_error.message
                    );
                }
                assert_eq!(
                    item.edit_refusal.as_deref(),
                    Some(edit_error.message.as_str()),
                    "({id})"
                );
                match trash {
                    Some(reason) => {
                        let trash_error = refused(
                            running.call(&Request::VaultTrash { item: id.into() }),
                            ErrorCode::Failed,
                            reason,
                        );
                        assert_eq!(
                            item.trash_refusal.as_deref(),
                            Some(trash_error.message.as_str()),
                            "({id})"
                        );
                    }
                    None => {
                        assert_eq!(item.trash_refusal, None, "({id}): expected a trash allowed")
                    }
                }
            }
            assert!(running.dialog.shown().is_empty(), "(refused writes): expected no dialog");
        }

        #[test]
        fn the_listed_edit_refusal_of_a_card_is_the_card_edit_s() {
            let team_card = VaultItem {
                item_type: ItemType::Card,
                subtitle: Some("Visa, *1111".into()),
                username: None,
                organization_id: Some("org-1".into()),
                organization: Some("Acme".into()),
                edit_refusal: Some("(vault write): expected a personal item".into()),
                ..login_item("team-card", "Team card")
            };
            let account = account_with_other_types().with_item_of(team_card, &[]);
            let running = Running::start("write-listed-card-refusals", "", account, &[]);
            let renew =
                VaultCardChanges { exp_year: Some("2035".into()), ..VaultCardChanges::default() };

            // A card the account writes: its own edit is refused nothing, though a login's
            // would be.
            let personal = listed(&running, "card-1");
            assert_eq!(personal.edit_refusal, None, "(card-1): expected an edit allowed");
            // A card of an organization: the listed reason is the card edit's message.
            let edit_error = refused(
                running.call(&Request::VaultEditCard { item: "team-card".into(), changes: renew }),
                ErrorCode::Failed,
                "refused",
            );
            assert_eq!(
                listed(&running, "team-card").edit_refusal.as_deref(),
                Some(edit_error.message.as_str()),
                "(team-card)"
            );
            assert!(running.dialog.shown().is_empty(), "(refused edit): expected no dialog");
        }

        #[test]
        fn a_new_checkbox_is_written_as_one_and_named_so_in_the_dialog() {
            let running =
                Running::start("write-checkbox", "", unlocked_account(), &[DialogAnswer::Approve]);
            let request = Request::VaultCreateLogin {
                login: VaultLogin {
                    name: "Mail".into(),
                    fields: vec![of_kind("admin", "true", VaultFieldKind::Boolean)],
                    ..VaultLogin::default()
                },
            };

            written(running.call(&request));

            assert_eq!(
                running.dialog.shown()[0].action,
                prompt::Action::SaveLogin { new: true, changes: vec![named("checkbox admin")] }
            );
            let sent = running.server.written_login("new-login-1").unwrap();
            assert_eq!(sent.fields, [CustomField::boolean("admin", true)]);
        }

        #[test]
        fn a_write_from_the_daemons_own_window_is_asked_about_once() {
            let running =
                Running::start("write-window", "", unlocked_account(), &[DialogAnswer::Approve]);

            written(running.call_as(&change_password("login-1"), true));

            let shown = running.dialog.shown();
            assert_eq!(shown.len(), 1, "(write from the window): expected one dialog");
            assert_eq!(shown[0].ask, prompt::Ask::Confirm);
            assert_eq!(running.server.writes(), ["update login-1"]);
        }

        #[test]
        fn a_conflict_is_audited_as_failed_and_tells_the_user_to_sync() {
            let running =
                Running::start("write-conflict", "", unlocked_account(), &[DialogAnswer::Approve]);
            running.server.answer_writes_with_a_conflict();

            let error =
                refused(running.call(&change_password("login-1")), ErrorCode::Failed, "conflict");

            assert!(error.message.contains("`chaveiro vault sync`"), "received: {error:?}");
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""outcome":"failed""#), "received: {}", audit[0]);
            assert!(audit[0].contains(r#""reason":"conflict""#), "received: {}", audit[0]);
        }

        fn new_ssh_key(name: &str, material: SshKeyMaterial) -> Request {
            Request::VaultCreateSshKey {
                key: VaultNewSshKey {
                    name: name.into(),
                    material,
                    notes: None,
                    favorite: false,
                    policy: VaultSshKeyPolicy {
                        gate: Some("none".into()),
                        origins: Some(vec!["local".into(), "wsl".into()]),
                        ..VaultSshKeyPolicy::default()
                    },
                    folder: None,
                },
            }
        }

        /// [`new_ssh_key`] asking for `folder`.
        fn new_ssh_key_in(name: &str, material: SshKeyMaterial, folder: &str) -> Request {
            let Request::VaultCreateSshKey { key } = new_ssh_key(name, material) else {
                unreachable!("(new_ssh_key): expected a vault-create-ssh-key request");
            };
            Request::VaultCreateSshKey {
                key: VaultNewSshKey { folder: Some(folder.into()), ..key },
            }
        }

        fn generate_ed25519() -> SshKeyMaterial {
            SshKeyMaterial::Generate { algorithm: "ed25519".into() }
        }

        fn import(fixture_name: &str) -> SshKeyMaterial {
            SshKeyMaterial::Import {
                private_key: SecretText::new(crate::vault::tests::fixture(fixture_name)),
            }
        }

        fn created(response: Response) -> VaultSshKeyCreated {
            match response {
                Response::VaultSshKeyCreated(created) => created,
                other => panic!("(response): expected vault-ssh-key-created | received: {other:?}"),
            }
        }

        /// The policy the agent serves `name` with, when it serves it.
        fn served_policy(running: &Running, name: &str) -> Option<KeyPolicy> {
            let statuses = running.daemon.state().agent.statuses();
            statuses.into_iter().find(|key| key.name == name).map(|key| key.policy)
        }

        #[test]
        fn a_generated_key_is_made_after_the_approval_saved_and_served_with_its_policy() {
            let running =
                Running::start("ssh-new", "", unlocked_account(), &[DialogAnswer::Approve]);

            let created = created(running.call(&new_ssh_key("laptop", generate_ed25519())));

            let shown = running.dialog.shown();
            assert_eq!(shown.len(), 1);
            assert_eq!(shown[0].subject, prompt::Subject::VaultItem { item: "laptop".into() });
            let prompt::Action::SaveSshKey { algorithm, fingerprint, policy, folder } =
                &shown[0].action
            else {
                panic!("(dialog): expected a new SSH key | received: {:?}", shown[0].action);
            };
            assert_eq!((algorithm.as_str(), fingerprint), ("ED25519", &None));
            // No folder asked for: none shown and none written.
            assert_eq!(folder, &None, "(dialog folder of a key asked for none)");
            assert_eq!(running.server.written_ssh_key(&created.item_id).unwrap().folder_id, None);
            // Every setting, defaults included; the two the request loosens are marked.
            let shown_policy: Vec<(&str, &str, bool)> = policy
                .iter()
                .map(|setting| (setting.setting.as_str(), setting.value.as_str(), setting.caution))
                .collect();
            let default = KeyPolicy::vault_default();
            let retain = default.retain.to_string();
            let max_retain = default.max_retain.to_string();
            let prompt_mode = default.prompt.to_string();
            let burst = default.burst.to_string();
            let relock_on = format!(
                "[{}]",
                default.relock_on.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
            );
            assert_eq!(
                shown_policy,
                [
                    ("gate", "none", true),
                    ("retain", retain.as_str(), false),
                    ("max_retain", max_retain.as_str(), false),
                    ("relock_on", relock_on.as_str(), false),
                    ("origins", "[local, wsl]", true),
                    ("prompt", prompt_mode.as_str(), false),
                    ("burst", burst.as_str(), false),
                    ("sign_session", "off", false),
                ]
            );
            assert!(created.served && created.not_served.is_none(), "received: {created:?}");
            let sent = running.server.written_ssh_key(&created.item_id).unwrap();
            assert!(sent.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
            assert_eq!(
                (sent.public_key.as_str(), sent.fingerprint.as_str()),
                (created.public_key.as_str(), created.fingerprint.as_str())
            );
            assert_eq!(
                sent.fields,
                [
                    CustomField::text("chaveiro.gate", "none"),
                    CustomField::text("chaveiro.origins", "local,wsl")
                ]
            );
            assert!(
                created.public_key.starts_with("ssh-ed25519 ") && created.algorithm == "ED25519"
            );
            // Served at once, under the item's policy.
            let served = served_policy(&running, "laptop").unwrap_or_else(|| {
                panic!("(served keys): expected laptop | received: {:?}", running.served_keys())
            });
            assert_eq!(served.gate, Gate::None);
            assert_eq!(
                served.origins,
                [chaveiro_core::policy::OriginRule::Local, chaveiro_core::policy::OriginRule::Wsl]
            );
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            let purpose = format!(r#""purpose":"create ssh-key {}""#, created.fingerprint);
            for part in [r#""outcome":"allowed""#, r#""subject":"laptop""#, purpose.as_str()] {
                assert!(
                    audit[0].contains(part),
                    "(audit): expected {part} | received: {}",
                    audit[0]
                );
            }
            assert!(!audit[0].contains("PRIVATE"), "(audit): expected no key | {}", audit[0]);
        }

        #[test]
        fn a_new_key_in_a_folder_shows_the_folder_and_is_saved_in_it() {
            let running = Running::start(
                "ssh-new-folder",
                "",
                unlocked_account().with_folders(&["Servers"]),
                &[DialogAnswer::Approve, DialogAnswer::Approve],
            );

            let created =
                created(running.call(&new_ssh_key_in("laptop", generate_ed25519(), "Servers")));

            let shown = running.dialog.shown();
            let prompt::Action::SaveSshKey { folder, .. } = &shown[0].action else {
                panic!("(dialog): expected a new SSH key | received: {:?}", shown[0].action);
            };
            assert_eq!(folder.as_deref(), Some("Servers"), "(dialog folder)");
            let sent = running.server.written_ssh_key(&created.item_id).unwrap();
            assert_eq!(sent.folder_id.as_deref(), Some("Servers"), "(written key folder id)");

            // An empty folder is none, as for the other kinds.
            let unfiled = created_in_no_folder(
                &running,
                new_ssh_key_in("desk", import("id_ed25519_plain_second"), ""),
            );
            assert_eq!(unfiled.0, None, "(dialog folder of a key asked for an empty one)");
            assert_eq!(unfiled.1, None, "(written folder id of a key asked for an empty one)");
        }

        /// What a request for a new key shows and writes as its folder: the dialog's and the
        /// item's `folder_id`.
        fn created_in_no_folder(
            running: &Running,
            request: Request,
        ) -> (Option<String>, Option<String>) {
            let created = created(running.call(&request));
            let shown = running.dialog.shown();
            let prompt::Action::SaveSshKey { folder, .. } = &shown.last().unwrap().action else {
                panic!("(dialog): expected a new SSH key");
            };
            let written = running.server.written_ssh_key(&created.item_id).unwrap();
            (folder.clone(), written.folder_id)
        }

        /// #385: the first of two folders of one name is no answer, for a generated key
        /// (`ssh new --folder`) and an imported one (`ssh import --folder`) alike.
        #[test]
        fn a_new_key_in_a_folder_two_folders_have_is_refused_before_the_dialog() {
            let running = Running::start(
                "ssh-new-folder-twice",
                "",
                unlocked_account()
                    .with_folder_ids(&[("folder-1", "Servers"), ("folder-2", "Servers")]),
                &[DialogAnswer::Approve],
            );

            for (what, material) in
                [("ssh new", generate_ed25519()), ("ssh import", import("id_ed25519_plain_second"))]
            {
                let error = refused(
                    running.call(&new_ssh_key_in("laptop", material, "Servers")),
                    ErrorCode::Failed,
                    "ambiguous-folder",
                );
                assert!(
                    error.message.contains(
                        "(folder \"Servers\"): expected a name that one folder has | received: \
                         2 folders with it"
                    ),
                    "({what} --folder): expected the folder and the count | received: {error:?}"
                );
            }
            assert!(running.dialog.shown().is_empty(), "(ambiguous folder): expected no dialog");
            assert_eq!(running.server.writes(), Vec::<String>::new(), "(ambiguous folder)");
        }

        #[test]
        fn a_new_key_in_a_folder_the_vault_lacks_is_refused_before_the_dialog() {
            let running = Running::start(
                "ssh-new-folder-missing",
                "",
                unlocked_account().with_folders(&["Servers"]),
                &[DialogAnswer::Approve],
            );

            let error = refused(
                running.call(&new_ssh_key_in("laptop", generate_ed25519(), "Nowhere")),
                ErrorCode::Failed,
                "invalid-folder",
            );

            assert!(error.message.contains("(folder \"Nowhere\")"), "received: {error:?}");
            assert!(running.dialog.shown().is_empty(), "(missing folder): expected no dialog");
            assert_eq!(running.server.writes(), Vec::<String>::new(), "(missing folder)");
        }

        #[test]
        fn a_key_name_an_item_has_is_refused_before_the_folder_is_looked_up_or_asked_about() {
            let running = Running::start(
                "ssh-new-folder-name-taken",
                "",
                unlocked_account().with_folders(&["Servers"]),
                &[DialogAnswer::Approve],
            );

            // `deploy` is the SSH key item `unlocked_account` holds.
            refused(
                running.call(&new_ssh_key_in("deploy", generate_ed25519(), "Servers")),
                ErrorCode::Failed,
                "name-taken",
            );

            assert!(running.dialog.shown().is_empty(), "(name taken): expected no dialog");
        }

        #[test]
        fn a_denied_generation_makes_and_writes_nothing() {
            let running =
                Running::start("ssh-new-denied", "", unlocked_account(), &[DialogAnswer::Deny]);

            refused(
                running.call(&new_ssh_key("laptop", generate_ed25519())),
                ErrorCode::NotApproved,
                "user-denied",
            );

            assert_eq!(running.server.writes(), Vec::<String>::new());
            let audit = running.writes_audited();
            assert!(
                audit.len() == 1 && audit[0].contains(r#""purpose":"create ssh-key""#),
                "(audit): expected one denied record without a fingerprint | received: {audit:?}"
            );
        }

        #[test]
        fn an_imported_key_shows_its_fingerprint_and_keeps_its_comment() {
            let running =
                Running::start("ssh-import", "", unlocked_account(), &[DialogAnswer::Approve]);

            let created =
                created(running.call(&new_ssh_key("second", import("id_ed25519_plain_second"))));

            let fingerprint = PublicKeyInfo::from_openssh_line(&crate::vault::tests::fixture(
                "id_ed25519_plain_second.pub",
            ))
            .unwrap()
            .fingerprint;
            assert_eq!(created.fingerprint, fingerprint);
            let prompt::Action::SaveSshKey { fingerprint: shown, .. } =
                &running.dialog.shown()[0].action
            else {
                panic!("(dialog): expected a new SSH key");
            };
            assert_eq!(shown.as_deref(), Some(fingerprint.as_str()));
            assert!(served_policy(&running, "second").is_some(), "{:?}", running.served_keys());
        }

        #[test]
        fn a_key_file_is_decrypted_before_the_dialog_and_a_wrong_passphrase_opens_none() {
            let running = Running::start(
                "ssh-import-file",
                "",
                unlocked_account(),
                &[DialogAnswer::Approve, DialogAnswer::Approve],
            );
            let file = |passphrase: Option<&str>| SshKeyMaterial::ImportFile {
                contents: SecretText::new(crate::vault::tests::fixture("id_ed25519_gcm")),
                passphrase: passphrase.map(|text| SecretText::new(text.into())),
                file_name: Some("id_ed25519".into()),
            };

            for (passphrase, received) in [
                (Some("not it"), "received: one that does not decrypt it"),
                (None, "received: none"),
            ] {
                let error = refused(
                    running.call(&new_ssh_key("", file(passphrase))),
                    ErrorCode::WrongPassphrase,
                    "wrong-passphrase",
                );
                assert!(error.message.contains(received), "({passphrase:?}): {error:?}");
                assert!(!error.message.contains("not it"), "(message): {error:?}");
            }
            assert!(running.dialog.shown().is_empty(), "(wrong passphrase): expected no dialog");

            let decrypted =
                created(running.call(&new_ssh_key("", file(Some("correct horse battery staple")))));
            let fingerprint = PublicKeyInfo::from_openssh_line(&crate::vault::tests::fixture(
                "id_ed25519_gcm.pub",
            ))
            .unwrap()
            .fingerprint;
            assert_eq!(decrypted.fingerprint, fingerprint);
            let shown = running.dialog.shown();
            let prompt::Action::SaveSshKey { fingerprint: in_dialog, .. } = &shown[0].action else {
                panic!("(dialog): expected a new SSH key | received: {:?}", shown[0].action);
            };
            assert_eq!(in_dialog.as_deref(), Some(fingerprint.as_str()));
            assert_eq!(decrypted.item, "fixture gcm", "(no name): expected the key's comment");

            // A key without a comment, sent without a name, is named after its file.
            let plain = NewKey::generate(NewKeyAlgorithm::Ed25519, &mut system_rng()).unwrap();
            assert_eq!(plain.comment(), "", "(generated key): expected no comment");
            let uncommented = SshKeyMaterial::ImportFile {
                contents: SecretText::new(plain.private_key().to_owned()),
                passphrase: None,
                file_name: Some("laptop".into()),
            };
            let named_after_file = created(running.call(&new_ssh_key(" ", uncommented)));
            assert_eq!(
                named_after_file.item, "laptop",
                "(no name, no comment): expected the file's name"
            );
        }

        #[test]
        fn what_a_new_ssh_key_can_be_refused_for_never_opens_the_dialog() {
            let invalid_policy = Request::VaultCreateSshKey {
                key: VaultNewSshKey {
                    policy: VaultSshKeyPolicy {
                        gate: Some("mastr".into()),
                        ..VaultSshKeyPolicy::default()
                    },
                    ..match new_ssh_key("x", generate_ed25519()) {
                        Request::VaultCreateSshKey { key } => key,
                        _ => unreachable!(),
                    }
                },
            };
            let garbage = SshKeyMaterial::Import {
                private_key: SecretText::new("-----BEGIN RSA PRIVATE KEY-----\nc2VjcmV0\n".into()),
            };
            let cases: [(&str, Request, &str, &str); 5] = [
                (
                    "no name",
                    new_ssh_key(" ", generate_ed25519()),
                    "invalid-item",
                    "expected a name",
                ),
                (
                    "rsa generation",
                    new_ssh_key("x", SshKeyMaterial::Generate { algorithm: "rsa".into() }),
                    "unsupported-algorithm",
                    "(ssh new) (key type): expected ed25519",
                ),
                ("bad policy", invalid_policy, "invalid-policy", "(chaveiro.gate): expected none"),
                (
                    "pem key",
                    new_ssh_key("x", garbage),
                    "invalid-key",
                    "a RSA PRIVATE KEY PEM file; `ssh-keygen -p -f <file>`",
                ),
                (
                    "duplicate",
                    new_ssh_key("again", import("id_ed25519_plain")),
                    "duplicate-key",
                    "expected a key the vault does not hold | received: SHA256:",
                ),
            ];
            for (label, request, reason, words) in cases {
                let running = Running::start(
                    &format!("ssh-refused-{}", label.replace(' ', "-")),
                    "",
                    unlocked_account(),
                    &[DialogAnswer::Approve],
                );
                let error = refused(running.call(&request), ErrorCode::Failed, reason);
                assert!(
                    error.message.contains(words) && !error.message.contains("c2VjcmV0"),
                    "({label}): expected {words:?} and no key material | received: {}",
                    error.message
                );
                assert!(running.dialog.shown().is_empty(), "({label}): expected no dialog");
                assert_eq!(running.server.writes(), Vec::<String>::new(), "({label})");
            }
            let duplicate = Running::start("ssh-refused-dup-name", "", unlocked_account(), &[]);
            let error = refused(
                duplicate.call(&new_ssh_key("again", import("id_ed25519_plain"))),
                ErrorCode::Failed,
                "duplicate-key",
            );
            assert!(
                error.message.ends_with("the key of \"deploy\""),
                "received: {}",
                error.message
            );

            let locked = Running::start("ssh-refused-locked", "", FakeVaultAccount::locked(), &[]);
            refused(
                locked.call(&new_ssh_key("x", generate_ed25519())),
                ErrorCode::VaultLocked,
                "vault-locked",
            );
        }

        #[test]
        fn a_rename_away_from_or_to_a_name_a_configured_entry_uses_is_refused_before_the_dialog() {
            let entry = |name: &str| {
                format!("[keys.{name}]\nsource = \"vault\"\nitem = \"{name}\"\ngate = \"master\"\n")
            };
            let rename = |item: &str, to: &str| Request::VaultEditSshKey {
                item: item.into(),
                changes: VaultSshKeyChanges {
                    name: Some(to.into()),
                    ..VaultSshKeyChanges::default()
                },
            };
            // An SSH key item the account would edit, as a KeePass database does.
            let editable_key = || {
                FakeVaultAccount::locked().already_unlocked().with_item_of(
                    VaultItem { item_type: ItemType::SshKey, ..login_item("item-1", "deploy") },
                    &[],
                )
            };
            for (label, configured, to, words) in [
                (
                    "away",
                    "deploy",
                    "renamed",
                    "(vault edit \"deploy\"): expected a rename of an item no configured key \
                     names | received: [keys.deploy] names it with item = \"deploy\"",
                ),
                (
                    "onto",
                    "infra",
                    "infra",
                    "(vault edit \"deploy\"): expected a name no configured key names | \
                     received: \"infra\", which [keys.infra] names with item = \"infra\"",
                ),
            ] {
                let running = Running::start(
                    &format!("ssh-rename-entry-{label}"),
                    &entry(configured),
                    editable_key(),
                    &[DialogAnswer::Approve],
                );
                let error =
                    refused(running.call(&rename("item-1", to)), ErrorCode::Failed, "name-taken");
                assert!(
                    error.message.starts_with(words),
                    "(rename {label}): expected {words:?} | received: {}",
                    error.message
                );
                assert!(running.dialog.shown().is_empty(), "(rename {label}): expected no dialog");
            }
        }

        /// Regression: an entry for one vault kept its item's name from the keys of every
        /// other vault.
        #[test]
        fn a_name_is_held_only_by_the_entries_of_its_own_vault() {
            let running = Running::start("ssh-name-scope", "", unlocked_account(), &[]);
            let vault = running.daemon.state().default_vault().unwrap();
            for (held_by, expected) in [("default", Some("name-taken")), ("work", None)] {
                let config: Config = format!(
                    "[vaults.default]\nserver = \"https://vault.example.com\"\n\
                     [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
                     [keys.infra]\nsource = \"vault\"\nvault = \"{held_by}\"\nitem = \"infra\"\n"
                )
                .parse()
                .unwrap();
                let refusals = [
                    check_name_free("ssh new", "infra", vault, &config),
                    check_rename_keeps_entries("infra", "other", vault, &config),
                    check_rename_keeps_entries("other", "infra", vault, &config),
                ]
                .map(|checked| checked.err().map(|refusal| refusal.reason));
                assert_eq!(
                    refusals, [expected; 3],
                    "(new, renamed from, renamed to, entry of vault {held_by})"
                );
            }
        }

        #[test]
        fn a_name_an_item_or_a_configured_entry_uses_is_refused_before_the_dialog() {
            // The configured entry would name two items once a second "infra" existed, and
            // its restrictions would no longer single out the key it means.
            let entry = "[keys.infra]\nsource = \"vault\"\nitem = \"infra\"\ngate = \"master\"\n";
            for (label, name, words) in [
                (
                    "item",
                    "deploy",
                    "(ssh new): expected a name no SSH key item has | received: \"deploy\", the \
                     name of item deploy (item-1); choose another name (for ssh import, with \
                     --name)",
                ),
                (
                    "entry",
                    "infra",
                    "(ssh new): expected a name no configured key names | received: \"infra\", \
                     which [keys.infra] names with item = \"infra\"; choose another name (for \
                     ssh import, with --name)",
                ),
            ] {
                let running = Running::start(
                    &format!("ssh-name-taken-{label}"),
                    entry,
                    unlocked_account(),
                    &[DialogAnswer::Approve],
                );
                let error = refused(
                    running.call(&new_ssh_key(name, generate_ed25519())),
                    ErrorCode::Failed,
                    "name-taken",
                );
                assert_eq!(error.message, words, "({label})");
                assert!(running.dialog.shown().is_empty(), "({label}): expected no dialog");
                assert_eq!(running.server.writes(), Vec::<String>::new(), "({label})");
            }
        }

        #[test]
        fn a_name_taken_while_the_dialog_is_open_is_refused_after_the_approval() {
            let running = Running::start(
                "ssh-name-taken-late",
                "",
                unlocked_account(),
                &[DialogAnswer::Approve],
            );
            let server = Arc::clone(&running.server);
            let service = Arc::clone(&running.daemon.state().default_vault().unwrap().service);
            // A sync while the dialog is open brings an item of the same name.
            running.dialog.while_open(move || {
                server.hold_only_the_rsa_key("item-9", "laptop", KeyPolicy::vault_default());
                service.sync().unwrap();
            });

            let error = refused(
                running.call(&new_ssh_key("laptop", generate_ed25519())),
                ErrorCode::Failed,
                "name-taken",
            );

            assert!(
                error.message.contains("the name of item laptop (item-9)"),
                "{}",
                error.message
            );
            assert_eq!(running.server.writes(), Vec::<String>::new());
            let audit = running.writes_audited();
            assert!(
                audit.len() == 1
                    && audit[0].contains(r#""outcome":"refused""#)
                    && audit[0].contains(r#""approval":"#),
                "(audit): expected one refusal that records the approval | received: {audit:?}"
            );
        }

        #[test]
        fn a_key_the_agent_serves_from_a_file_is_refused_as_a_duplicate() {
            let running = Running::start("ssh-dup-file", "", unlocked_account(), &[]);
            // The key behind the file key "work", decrypted as `chaveiro ssh import` does.
            let decrypted = KeyFile::read(&running.sandbox.key_file())
                .unwrap()
                .into_new_key(Some("correct horse battery staple"))
                .unwrap();
            let import = SshKeyMaterial::Import {
                private_key: SecretText::new(decrypted.private_key().to_owned()),
            };

            let error = refused(
                running.call(&new_ssh_key("copy", import)),
                ErrorCode::Failed,
                "duplicate-key",
            );

            assert!(
                error.message.starts_with(
                    "(ssh import): expected a key the agent does not serve already | received: \
                     SHA256:"
                ) && error.message.ends_with("the key of file key \"work\""),
                "received: {}",
                error.message
            );
            assert!(running.dialog.shown().is_empty());
        }

        #[test]
        fn a_key_whose_sync_failed_is_saved_but_said_not_served() {
            let running =
                Running::start("ssh-not-served", "", unlocked_account(), &[DialogAnswer::Approve]);
            running.server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));

            let created = created(running.call(&new_ssh_key("laptop", generate_ed25519())));

            assert!(!created.served, "received: {created:?}");
            assert_eq!(
                created.not_served.as_deref(),
                Some("the sync after the write did not go through: (sync): offline")
            );
            assert!(!running.served_keys().contains(&"laptop".to_owned()));
        }

        #[test]
        fn a_trash_whose_sync_failed_stops_serving_the_key_until_a_sync_agrees() {
            let running = Running::start(
                "ssh-trash-offline",
                "",
                unlocked_account(),
                &[DialogAnswer::Approve],
            );
            assert!(running.served_keys().contains(&"deploy".to_owned()));
            running.server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));

            let written = written(running.call(&Request::VaultTrash { item: "deploy".into() }));

            assert!(written.sync_problem.is_some(), "received: {written:?}");
            assert!(
                !running.served_keys().contains(&"deploy".to_owned()),
                "(served keys): expected deploy gone at once | received: {:?}",
                running.served_keys()
            );
            // A sync that applies says what the server holds: here, the item restored.
            running.server.fail_syncs_with(None);
            running.server.hold_only_the_rsa_key("item-1", "deploy", KeyPolicy::vault_default());
            running.daemon.state().default_vault().unwrap().service.sync().unwrap();
            running.daemon.state().rebuild_keys();
            assert!(running.served_keys().contains(&"deploy".to_owned()));
        }

        #[test]
        fn an_ssh_key_item_goes_to_the_trash_and_out_of_the_served_keys() {
            let running =
                Running::start("ssh-trash", "", unlocked_account(), &[DialogAnswer::Approve]);
            assert!(running.served_keys().contains(&"deploy".to_owned()));

            let written = written(running.call(&Request::VaultTrash { item: "deploy".into() }));

            assert_eq!(written.item_id, "item-1");
            assert_eq!(running.server.writes(), ["trash item-1"]);
            assert!(
                !running.served_keys().contains(&"deploy".to_owned()),
                "(served keys): expected deploy gone | received: {:?}",
                running.served_keys()
            );
        }

        /// The gate setting of the policy in restore dialog `action`: (value, caution).
        fn restored_gate(action: &prompt::Action) -> (String, bool) {
            let prompt::Action::RestoreSshKey { policy, .. } = action else {
                panic!("(dialog): expected a restore of an SSH key | received: {action:?}");
            };
            let gate = policy.iter().find(|setting| setting.setting == "gate").unwrap();
            (gate.value.clone(), gate.caution)
        }

        #[test]
        fn a_restored_gate_none_key_shows_its_key_and_loose_policy_then_is_served_again() {
            let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
            let account = FakeVaultAccount::locked()
                .already_unlocked()
                .with_key("item-1", "deploy", free)
                .with_trashed("item-1");
            let running = Running::start("ssh-restore", "", account, &[DialogAnswer::Approve]);
            assert!(!running.served_keys().contains(&"deploy".to_owned()));

            let restored = written(running.call(&Request::VaultRestore { item: "deploy".into() }));

            assert_eq!(restored.item_id, "item-1");
            let shown = running.dialog.shown();
            // Regression: the dialog said "Restore “deploy” from the trash?" and nothing of
            // the key, and one click put a gate-none key back into service.
            let prompt::Action::RestoreSshKey { algorithm, fingerprint, .. } = &shown[0].action
            else {
                panic!("(dialog): expected a restore of an SSH key | received: {shown:?}");
            };
            let public = PublicKeyInfo::from_openssh_line(&crate::vault::tests::fixture(
                "id_ed25519_plain.pub",
            ))
            .unwrap();
            assert_eq!((algorithm.as_str(), fingerprint), ("ED25519", &public.fingerprint));
            assert_eq!(restored_gate(&shown[0].action), ("none".to_owned(), true));
            assert_eq!(running.server.writes(), ["restore item-1"]);
            assert!(
                running.served_keys().contains(&"deploy".to_owned()),
                "(served keys): expected deploy back | received: {:?}",
                running.served_keys()
            );
        }

        #[test]
        fn a_restored_key_shows_the_policy_a_configured_entry_tightens_it_to() {
            let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
            let account = FakeVaultAccount::locked()
                .already_unlocked()
                .with_key("item-1", "deploy", free)
                .with_trashed("item-1");
            let entry =
                "[keys.pinned]\nsource = \"vault\"\nitem_id = \"item-1\"\ngate = \"master\"\n";
            let running =
                Running::start("ssh-restore-tight", entry, account, &[DialogAnswer::Approve]);

            written(running.call(&Request::VaultRestore { item: "deploy".into() }));

            assert_eq!(
                restored_gate(&running.dialog.shown()[0].action),
                ("master".to_owned(), false)
            );
            assert!(running.served_keys().contains(&"pinned".to_owned()));
        }

        #[test]
        fn a_restore_beside_a_live_key_of_that_name_or_that_key_is_refused_before_the_dialog() {
            let default = KeyPolicy::vault_default();
            let second = VaultSshKey {
                id: "item-2".into(),
                name: "deploy".into(),
                public_key: Some(crate::vault::tests::fixture("id_ed25519_plain_second.pub")),
                policy: Some(default.clone()),
            };
            let account = FakeVaultAccount::locked()
                .already_unlocked()
                .with_key("item-1", "deploy", default.clone())
                .with_item(second, &crate::vault::tests::fixture("id_ed25519_plain_second"))
                .with_trashed("item-2")
                // The live key again, under another name, in the trash.
                .with_key("item-3", "spare", default)
                .with_trashed("item-3");
            let running = Running::start("ssh-restore-taken", "", account, &[]);

            let error = refused(
                running.call(&Request::VaultRestore { item: "item-2".into() }),
                ErrorCode::Failed,
                "name-taken",
            );
            assert_eq!(
                error.message,
                "(vault restore): expected a name no SSH key item has | received: \"deploy\", \
                 the name of item item-1; rename or trash that item first"
            );
            let error = refused(
                running.call(&Request::VaultRestore { item: "spare".into() }),
                ErrorCode::Failed,
                "duplicate-key",
            );
            assert!(error.message.ends_with("the key of \"deploy\""), "received: {error:?}");
            assert!(running.dialog.shown().is_empty(), "(refused restores): expected no dialog");
            assert!(running.server.writes().is_empty());
        }

        #[test]
        fn a_restore_is_not_served_in_place_of_a_key_a_configured_entry_claims() {
            let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
            let account = FakeVaultAccount::locked()
                .already_unlocked()
                .with_key("item-1", "deploy", KeyPolicy::vault_default())
                .with_key("item-2", "a-spare", free)
                .with_trashed("item-2");
            // The entry tightens the live key; the trashed copy sorts first by name, and
            // would have been served under its own loose policy instead.
            let entry =
                "[keys.pinned]\nsource = \"vault\"\nitem_id = \"item-1\"\ngate = \"master\"\n";
            let running = Running::start("ssh-restore-claimed", entry, account, &[]);
            assert!(running.served_keys().contains(&"pinned".to_owned()));

            refused(
                running.call(&Request::VaultRestore { item: "a-spare".into() }),
                ErrorCode::Failed,
                "duplicate-key",
            );

            assert!(running.dialog.shown().is_empty());
            let served = running.served_keys();
            assert!(
                served.contains(&"pinned".to_owned()) && !served.contains(&"a-spare".to_owned()),
                "(served keys): expected the entry's key only | received: {served:?}"
            );
        }

        #[test]
        fn a_generated_password_needs_no_vault_and_no_dialog() {
            let running = Running::start("write-generate", "", FakeVaultAccount::logged_out(), &[]);
            let rules = PasswordRules { length: 24, ..PasswordRules::default() };
            let Response::GeneratedPassword { password } =
                running.call(&Request::VaultGeneratePassword { rules })
            else {
                panic!("(response): expected a generated password");
            };
            assert_eq!(password.expose().len(), 24);
            assert!(running.dialog.shown().is_empty());
        }
    }
}
