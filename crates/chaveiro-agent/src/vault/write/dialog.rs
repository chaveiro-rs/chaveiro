// SPDX-License-Identifier: GPL-3.0-or-later

//! What the dialog shows of a write: the values a save writes, and its secrets by name.

use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    SecretText, VaultCardChanges, VaultCustomField, VaultIdentityChanges, VaultLogin,
    VaultLoginChanges,
};
use chaveiro_vault::model::{FieldKind, IdentityItem};
use prompt::ItemPart;

use super::content::{asked_kind, in_named_order, names_after_edit, text};
use super::ssh_key::ssh_key_edit_changes;
use super::{Changes, NewItem};
use crate::vault::{EditableItem, VaultItem};

impl NewItem<'_> {
    /// What the dialog shows of the new item.
    pub(super) fn dialog(&self) -> prompt::Action {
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

impl Changes<'_> {
    /// What the dialog shows of the edit of `found`, which holds `current`.
    pub(super) fn dialog(
        &self,
        found: Option<&VaultItem>,
        current: Option<&EditableItem>,
    ) -> prompt::Action {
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
pub(super) fn name_changed(
    shown: &mut Vec<prompt::LoginChange>,
    what: &str,
    part: ItemPart,
    changed: bool,
) {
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
pub(in crate::vault) fn number_change_of(text: &str) -> Option<prompt::LoginChange> {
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
pub(in crate::vault) fn expiry(month: Option<&str>, year: Option<&str>) -> Option<String> {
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
pub(in crate::vault) fn person_name(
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
pub(in crate::vault) fn identity_words(field: &str) -> Option<(&'static str, ItemPart)> {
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
pub(super) fn new_login_changes(login: &VaultLogin) -> Vec<prompt::LoginChange> {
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

/// A change the dialog names without a value.
pub(in crate::vault) fn named(what: &str, part: ItemPart) -> prompt::LoginChange {
    prompt::LoginChange::Named { what: what.to_owned(), part: Some(part) }
}

/// `action` with `change` among the lines of what a save writes. Only a save has them.
pub(super) fn with_change(action: prompt::Action, change: prompt::LoginChange) -> prompt::Action {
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

#[cfg(test)]
mod tests;
