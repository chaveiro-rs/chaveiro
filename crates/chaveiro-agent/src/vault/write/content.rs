// SPDX-License-Identifier: GPL-3.0-or-later

//! The item a request describes, new or edited, as the vault stores it.

use chaveiro_proto::{
    SecretText, VaultCard, VaultCardChanges, VaultCustomField, VaultFieldKind, VaultIdentity,
    VaultIdentityChanges, VaultIdentityFields, VaultLogin, VaultLoginChanges, VaultNewItem,
    VaultNote, VaultNoteChanges, VaultSshKeyChanges,
};
use chaveiro_vault::model::{
    CardItem, CustomField, CustomValue, FieldKind, FieldSummary, IdentityItem, ItemType, LoginItem,
    LoginUri, NoteItem,
};
use zeroize::Zeroizing;

use super::checks::{item_kind, not_a_checkbox_value};
use super::ssh_key::with_policy_changes;
use crate::vault::{EditableItem, WriteError};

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

    pub(super) fn name(&self) -> &str {
        self.parts().0
    }

    pub(super) fn fields(&self) -> &[VaultCustomField] {
        self.parts().1
    }

    /// The folder the new item goes in, by name; `None` for no folder.
    pub(super) fn folder(&self) -> Option<&str> {
        self.parts().2.filter(|folder| !folder.is_empty())
    }

    /// The item as the vault writes it. The fields were checked before the dialog, so
    /// this does not fail in practice.
    pub(super) fn content(&self) -> Result<EditableItem, WriteError> {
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
    pub(super) fn touched(&self) -> Vec<String> {
        match self {
            Self::Login(changes) => changes.touched(),
            Self::Note(changes) => changes.touched(),
            Self::Card(changes) => changes.touched(),
            Self::Identity(changes) => changes.touched(),
            Self::SshKey(changes) => changes.touched(),
        }
    }

    pub(super) fn name(&self) -> Option<&String> {
        self.common().name
    }

    /// The custom fields set and removed.
    pub(super) fn fields(&self) -> (&[VaultCustomField], &[String]) {
        let common = self.common();
        (common.fields, common.remove_fields)
    }

    /// The folder the item moves to, by name, if the changes give one: empty for none.
    pub(super) fn folder(&self) -> Option<&str> {
        self.common().folder
    }

    /// The new order of the custom fields, if the changes give one.
    pub(super) fn field_order(&self) -> Option<&[String]> {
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

    pub(super) const fn item_type(&self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::Note(_) => ItemType::SecureNote,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
            Self::SshKey(_) => ItemType::SshKey,
        }
    }

    /// `current` with the changes made, refused when it is another type than they are for.
    pub(super) fn apply(&self, current: EditableItem) -> Result<EditableItem, WriteError> {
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
}

/// The names of the custom fields `listed` holds once `fields` are set and `remove_fields`
/// removed, in order, as [`apply_common`] makes those changes: a removed name takes every
/// field of that name but a linked one, a set name the first field of it that holds a
/// value, and a name no such field has goes at the end.
pub(super) fn names_after_edit(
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
pub(super) fn in_named_order<T>(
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
pub(super) fn field_order_problem(subject: &str, expected: &[String], order: &[String]) -> String {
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

/// The kind `field` asks for: its `kind` when set, else what `hidden` says, and `None`
/// when it says neither, which keeps the kind of a field the item has and makes a new
/// one text.
///
/// # Errors
/// The words of the refusal for a kind no write makes (`linked`, or one this version does
/// not know) and for a `hidden` that disagrees with `kind`.
pub(super) fn asked_kind(field: &VaultCustomField) -> Result<Option<FieldKind>, String> {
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
pub(super) fn checkbox_value(value: &SecretText) -> Option<bool> {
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
pub(super) fn secret(value: &SecretText) -> Option<Zeroizing<String>> {
    Some(value.expose())
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
}

/// A text of the wire as the vault stores it; an empty one is none.
pub(super) fn text(value: &str) -> Option<String> {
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
pub(super) fn field_name(field: &CustomField) -> &str {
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
pub(super) fn apply_ssh_key_changes(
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
mod tests;
