// SPDX-License-Identifier: GPL-3.0-or-later

//! Cards and identities as KeePass entries.
//!
//! KeePass has no card or identity type, so such an item is an entry whose string
//! `chaveiro.type` says `card` or `identity`, and whose fields are named strings, protected
//! for the secrets. KeePassXC and KeePass 2 keep strings they do not know through their own
//! edits, so the marker survives them, and they show every field as an attribute of the
//! entry. An entry without the marker stays a login or a note, whatever strings it holds.
//!
//! | Card            | String            | Identity          | String                   |
//! |-----------------|-------------------|-------------------|--------------------------|
//! | cardholder      | `Cardholder`      | title             | `Personal title`         |
//! | brand           | `Brand`           | first, middle, last name | `First name`, `Middle name`, `Last name` |
//! | number          | `Card number` (protected) | user name  | `UserName`, the entry's own |
//! | expiry month    | `Expiry month`    | address lines     | `Address 1`, `Address 2`, `Address 3` |
//! | expiry year     | `Expiry year`     | city, state, postal code, country | `City`, `State`, `Postal code`, `Country` |
//! | security code   | `Security code` (protected) | company, email, phone | `Company`, `Email`, `Phone` |
//! |                 |                   | SSN, passport, licence | `Social security number`, `Passport number`, `License number` (protected) |
//!
//! The name is the entry's title and the notes its notes, as for a login. A field left
//! empty has no string.

use chaveiro_core::vault_item::SecretField;
use chaveiro_kdbx::{Entry, EntryEdit, NewEntry, NewField, Uuid};
use chaveiro_proto::{VaultListedCard, VaultListedIdentity};
use chaveiro_vault::model::{CardItem, CustomField, IdentityItem};
use zeroize::Zeroizing;

use super::mapping::{
    check_favorite, entry_of, fields_edit, fields_of, folder_of, refused, secret_of, set_standard,
    strings_of_fields,
};
use crate::vault::WriteError;

/// The string that marks an entry as a card or an identity.
pub(super) const TYPE_FIELD: &str = "chaveiro.type";

/// The kinds of item the marker names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TypedKind {
    /// `chaveiro.type` is `card`.
    Card,
    /// `chaveiro.type` is `identity`.
    Identity,
}

impl TypedKind {
    /// The marker's value.
    const fn word(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Identity => "identity",
        }
    }

    /// The strings of this kind, with whether each is protected, in the item's order.
    const fn strings(self) -> &'static [(&'static str, bool)] {
        match self {
            Self::Card => &CARD_STRINGS,
            Self::Identity => &IDENTITY_STRINGS,
        }
    }
}

/// A card's strings, in the order of [`card_values`].
const CARD_STRINGS: [(&str, bool); 6] = [
    ("Cardholder", false),
    ("Brand", false),
    ("Card number", true),
    ("Expiry month", false),
    ("Expiry year", false),
    ("Security code", true),
];

/// An identity's strings, in the order of [`identity_values`]. The user name is the
/// entry's own `UserName`.
const IDENTITY_STRINGS: [(&str, bool); 17] = [
    ("Personal title", false),
    ("First name", false),
    ("Middle name", false),
    ("Last name", false),
    ("Address 1", false),
    ("Address 2", false),
    ("Address 3", false),
    ("City", false),
    ("State", false),
    ("Postal code", false),
    ("Country", false),
    ("Company", false),
    ("Email", false),
    ("Phone", false),
    ("Social security number", true),
    ("Passport number", true),
    ("License number", true),
];

/// What the marker of `entry` says it is; `None` for an entry without one, or with a value
/// the marker does not take, which then stays a login or a note.
pub(super) fn typed_kind(entry: &Entry) -> Option<TypedKind> {
    let marker = entry.field(TYPE_FIELD)?.value.expose().trim().to_ascii_lowercase();
    [TypedKind::Card, TypedKind::Identity].into_iter().find(|kind| kind.word() == marker)
}

/// Whether string `key` of `entry` is part of what makes it a card or an identity, and so
/// not a custom field of it.
pub(super) fn is_typed_string(entry: &Entry, key: &str) -> bool {
    typed_kind(entry).is_some_and(|kind| {
        key == TYPE_FIELD || kind.strings().iter().any(|(name, _)| *name == key)
    })
}

/// Whether string `key` is one of the strings of `kind` that a listing shows: not one of
/// its secrets, which are protected.
pub(super) fn is_listed_typed_string(kind: TypedKind, key: &str) -> bool {
    kind.strings().iter().any(|(name, protected)| !protected && *name == key)
}

/// The value of string `key` of `entry`, when it holds one.
pub(super) fn plain_of(entry: &Entry, key: &str) -> Option<String> {
    entry
        .field(key)
        .map(|field| field.value.expose())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn secret(value: &Option<Zeroizing<String>>) -> Option<&str> {
    value.as_deref().map(String::as_str)
}

/// The values of a card's strings, in the order of [`CARD_STRINGS`].
fn card_values(card: &CardItem) -> [Option<&str>; 6] {
    [
        card.cardholder_name.as_deref(),
        card.brand.as_deref(),
        secret(&card.number),
        card.exp_month.as_deref(),
        card.exp_year.as_deref(),
        secret(&card.code),
    ]
}

/// The values of an identity's strings, in the order of [`IDENTITY_STRINGS`].
fn identity_values(identity: &IdentityItem) -> [Option<&str>; 17] {
    [
        identity.title.as_deref(),
        identity.first_name.as_deref(),
        identity.middle_name.as_deref(),
        identity.last_name.as_deref(),
        identity.address1.as_deref(),
        identity.address2.as_deref(),
        identity.address3.as_deref(),
        identity.city.as_deref(),
        identity.state.as_deref(),
        identity.postal_code.as_deref(),
        identity.country.as_deref(),
        identity.company.as_deref(),
        identity.email.as_deref(),
        identity.phone.as_deref(),
        secret(&identity.ssn),
        secret(&identity.passport_number),
        secret(&identity.license_number),
    ]
}

/// The card `entry` is, as an edit starts from it.
pub(super) fn card_of(entry: &Entry) -> CardItem {
    let plain = |key| plain_of(entry, key);
    CardItem {
        name: entry.title().unwrap_or_default().to_owned(),
        notes: secret_of(entry, "Notes"),
        cardholder_name: plain("Cardholder"),
        brand: plain("Brand"),
        number: secret_of(entry, "Card number"),
        exp_month: plain("Expiry month"),
        exp_year: plain("Expiry year"),
        code: secret_of(entry, "Security code"),
        fields: fields_of(entry),
        favorite: false,
        folder_id: folder_of(entry),
    }
}

/// The identity `entry` is, as an edit starts from it.
pub(super) fn identity_of(entry: &Entry) -> IdentityItem {
    let plain = |key| plain_of(entry, key);
    IdentityItem {
        name: entry.title().unwrap_or_default().to_owned(),
        notes: secret_of(entry, "Notes"),
        title: plain("Personal title"),
        first_name: plain("First name"),
        middle_name: plain("Middle name"),
        last_name: plain("Last name"),
        address1: plain("Address 1"),
        address2: plain("Address 2"),
        address3: plain("Address 3"),
        city: plain("City"),
        state: plain("State"),
        postal_code: plain("Postal code"),
        country: plain("Country"),
        company: plain("Company"),
        email: plain("Email"),
        phone: plain("Phone"),
        ssn: secret_of(entry, "Social security number"),
        username: plain("UserName"),
        passport_number: secret_of(entry, "Passport number"),
        license_number: secret_of(entry, "License number"),
        fields: fields_of(entry),
        favorite: false,
        folder_id: folder_of(entry),
    }
}

/// Refuses a custom field named like one of `kind`'s strings or the marker: it would be
/// read back as that field.
fn check_custom_names(kind: TypedKind, fields: &[CustomField]) -> Result<(), WriteError> {
    for field in fields {
        let name = field.name.as_deref().unwrap_or_default();
        if name == TYPE_FIELD || kind.strings().iter().any(|(string, _)| *string == name) {
            return Err(refused(
                &format!("custom field {name:?}"),
                &format!("a name the {} does not keep its own fields under", kind.word()),
                "one of them",
            ));
        }
    }
    Ok(())
}

/// The strings of `kind` with `values`, empty ones left out.
fn typed_strings(kind: TypedKind, values: &[Option<&str>]) -> Vec<NewField> {
    kind.strings()
        .iter()
        .zip(values)
        .filter_map(|((name, protected), value)| {
            value
                .filter(|value| !value.is_empty())
                .map(|value| NewField::new(*name, value).protected(*protected))
        })
        .collect()
}

/// A new entry of `kind`: title, user name, notes, the marker, the kind's strings, then the
/// custom fields.
#[expect(clippy::too_many_arguments, reason = "the parts of an entry, each named once")]
fn new_typed(
    uuid: Uuid,
    kind: TypedKind,
    name: &str,
    username: Option<&str>,
    notes: Option<&str>,
    values: &[Option<&str>],
    custom: &[CustomField],
    favorite: bool,
) -> Result<NewEntry, WriteError> {
    check_favorite(favorite)?;
    check_custom_names(kind, custom)?;
    let custom = strings_of_fields(custom)?;
    let mut fields = vec![
        NewField::new("Title", name),
        NewField::new("UserName", username.unwrap_or_default()),
        NewField::new("Password", ""),
        NewField::new("URL", ""),
        NewField::new("Notes", notes.unwrap_or_default()),
        NewField::new(TYPE_FIELD, kind.word()),
    ];
    fields.extend(typed_strings(kind, values));
    fields.extend(custom);
    Ok(entry_of(uuid, fields, Vec::new()))
}

/// The entry that holds the card `item`; the write puts it in its folder's group.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn new_card(uuid: Uuid, item: &CardItem) -> Result<NewEntry, WriteError> {
    let values = card_values(item);
    new_typed(
        uuid,
        TypedKind::Card,
        &item.name,
        None,
        secret(&item.notes),
        &values,
        &item.fields,
        item.favorite,
    )
}

/// The entry that holds the identity `item`; the write puts it in its folder's group.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn new_identity(uuid: Uuid, item: &IdentityItem) -> Result<NewEntry, WriteError> {
    let values = identity_values(item);
    new_typed(
        uuid,
        TypedKind::Identity,
        &item.name,
        item.username.as_deref(),
        secret(&item.notes),
        &values,
        &item.fields,
        item.favorite,
    )
}

/// What changes in the strings of `kind`: set where the value changed, removed where it
/// was emptied.
fn typed_edit(edit: &mut EntryEdit, kind: TypedKind, old: &[Option<&str>], new: &[Option<&str>]) {
    for (((name, protected), before), after) in kind.strings().iter().zip(old).zip(new) {
        let (before, after) = (before.unwrap_or_default(), after.unwrap_or_default());
        if before == after {
            continue;
        }
        if after.is_empty() {
            edit.remove_fields.push((*name).to_owned());
        } else {
            edit.set_fields.push(NewField::new(*name, after).protected(*protected));
        }
    }
}

/// The edit that turns the card `old` into `new`.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn card_edit(old: &CardItem, new: &CardItem) -> Result<EntryEdit, WriteError> {
    check_favorite(new.favorite)?;
    check_custom_names(TypedKind::Card, &new.fields)?;
    let mut edit = EntryEdit::default();
    set_standard(&mut edit, "Title", Some(old.name.as_str()), Some(new.name.as_str()));
    set_standard(&mut edit, "Notes", secret(&old.notes), secret(&new.notes));
    typed_edit(&mut edit, TypedKind::Card, &card_values(old), &card_values(new));
    fields_edit(&mut edit, &old.fields, &new.fields)?;
    Ok(edit)
}

/// The edit that turns the identity `old` into `new`.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn identity_edit(
    old: &IdentityItem,
    new: &IdentityItem,
) -> Result<EntryEdit, WriteError> {
    check_favorite(new.favorite)?;
    check_custom_names(TypedKind::Identity, &new.fields)?;
    let mut edit = EntryEdit::default();
    set_standard(&mut edit, "Title", Some(old.name.as_str()), Some(new.name.as_str()));
    set_standard(&mut edit, "UserName", old.username.as_deref(), new.username.as_deref());
    set_standard(&mut edit, "Notes", secret(&old.notes), secret(&new.notes));
    typed_edit(&mut edit, TypedKind::Identity, &identity_values(old), &identity_values(new));
    fields_edit(&mut edit, &old.fields, &new.fields)?;
    Ok(edit)
}

/// The string a secret of a card or an identity is kept in; `None` for a secret `kind`
/// does not have, and for the secrets every entry has.
pub(super) fn secret_key(kind: TypedKind, field: SecretField) -> Option<&'static str> {
    match (kind, field) {
        (TypedKind::Card, SecretField::CardNumber) => Some("Card number"),
        (TypedKind::Card, SecretField::CardCode) => Some("Security code"),
        (TypedKind::Identity, SecretField::Ssn) => Some("Social security number"),
        (TypedKind::Identity, SecretField::PassportNumber) => Some("Passport number"),
        (TypedKind::Identity, SecretField::LicenseNumber) => Some("License number"),
        _ => None,
    }
}

/// The secrets of `kind` that `entry` holds a value for, in the listing's order.
pub(super) fn stored_typed_secrets(entry: &Entry, kind: TypedKind) -> Vec<SecretField> {
    let secrets: &[SecretField] = match kind {
        TypedKind::Card => &[SecretField::CardNumber, SecretField::CardCode],
        TypedKind::Identity => {
            &[SecretField::Ssn, SecretField::PassportNumber, SecretField::LicenseNumber]
        }
    };
    secrets
        .iter()
        .copied()
        .filter(|field| {
            // Looked at where it is: a copy would leave the number in memory nobody wipes.
            secret_key(kind, *field).is_some_and(|key| {
                entry.field(key).is_some_and(|stored| !stored.value.expose().is_empty())
            })
        })
        .collect()
}

/// What a listing says of a card entry: its plain fields, never the number or the code.
pub(super) fn listed_card(entry: &Entry) -> VaultListedCard {
    let plain = |key| plain_of(entry, key);
    VaultListedCard {
        cardholder_name: plain("Cardholder"),
        brand: plain("Brand"),
        exp_month: plain("Expiry month"),
        exp_year: plain("Expiry year"),
    }
}

/// What a listing says of an identity entry: its plain fields, never the numbers.
pub(super) fn listed_identity(entry: &Entry) -> VaultListedIdentity {
    let plain = |key| plain_of(entry, key);
    VaultListedIdentity {
        title: plain("Personal title"),
        first_name: plain("First name"),
        middle_name: plain("Middle name"),
        last_name: plain("Last name"),
        username: plain("UserName"),
        company: plain("Company"),
        email: plain("Email"),
        phone: plain("Phone"),
        address1: plain("Address 1"),
        address2: plain("Address 2"),
        address3: plain("Address 3"),
        city: plain("City"),
        state: plain("State"),
        postal_code: plain("Postal code"),
        country: plain("Country"),
    }
}

/// The list's line under a card's name: its brand and last four digits, as for an
/// account's card.
pub(super) fn card_subtitle(entry: &Entry) -> Option<String> {
    let brand = plain_of(entry, "Brand");
    let last_four = entry.field("Card number").and_then(|field| {
        let digits: Vec<char> =
            field.value.expose().chars().rev().filter(char::is_ascii_digit).take(4).collect();
        (digits.len() == 4).then(|| digits.into_iter().rev().collect::<String>())
    });
    match (brand, last_four) {
        (Some(brand), Some(last)) => Some(format!("{brand}, *{last}")),
        (None, Some(last)) => Some(format!("*{last}")),
        (Some(brand), None) => Some(brand),
        (None, None) => None,
    }
}

/// The list's line under an identity's name: the first and last names.
pub(super) fn identity_subtitle(entry: &Entry) -> Option<String> {
    let names: Vec<String> =
        ["First name", "Last name"].into_iter().filter_map(|key| plain_of(entry, key)).collect();
    (!names.is_empty()).then(|| names.join(" "))
}
