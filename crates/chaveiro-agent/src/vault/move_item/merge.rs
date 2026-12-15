// SPDX-License-Identifier: GPL-3.0-or-later

//! The pure half of a merge (#328): which fields two items hold, which differ, and what the
//! target item holds once the user's picks are applied.
//!
//! Nothing here reads a vault or asks anyone. The rows it builds say only whether a field is
//! in an item and whether the two values are equal, so they are safe to hand to a client; the
//! merged item carries the values and is wiped when dropped, as every item type is.
//!
//! What merges: two items of one type, a login, a secure note, a card, an identity or an
//! SSH key item. A field counts as held when its value is not empty. A field only one item
//! holds is added to the target; equal values stay as they are; two held values that differ
//! are a conflict, and the caller picks per conflict which stays. The addresses of a login
//! are a set: the target's, then the ones only the source has, and they never conflict.
//! Custom fields are matched by name.
//!
//! A card and an identity have fixed fields, not named ones, so "the same field" is the same
//! [`Fixed`] field of the kind: a pick names it as [`Fixed::name`] does (`number`, `code`,
//! `ssn`, `firstName`). A card's expiry is one field, month and year together, so a merge
//! never mixes the month of one with the year of the other.
//!
//! An SSH key item merges its notes and custom fields only. Whether the two hold the same
//! key is not for this module to say, since the key is no part of the item it reads; the
//! caller checks it before it asks for a merge. The policy fields (`chaveiro.*`) must be
//! equal on both sides: a merge would otherwise change what the key may do, or loosen it.
//!
//! The source goes to the trash once the merge is written, so no value of it may vanish
//! without a trace. When the target's value wins, a password of the source goes to the
//! target's history, a secret (a TOTP secret, a hidden field, a card number or security
//! code, a social security, passport or licence number) is set aside in a hidden field named
//! `<field> (from <vault>)` (as a pick of both does), and anything else is named in
//! [`Merged::discarded`] for the dialog and the audit record.

use std::borrow::Cow;

use chaveiro_core::synced_policy::policy_setting;
use chaveiro_prompt_proto::ItemPart;
use chaveiro_proto::{VaultMergeField, VaultMergeKeep, VaultMergePick};
use chaveiro_vault::model::{
    CardItem, CustomField, CustomValue, LoginItem, LoginUri, NoteItem, UriMatch,
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

use super::super::write::expiry;
use super::{EditableItem, Refusal};

/// A fixed field of a card or an identity. An identity's user name is not here: it is the
/// [`FieldKey::Username`] a login has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fixed {
    Cardholder,
    Brand,
    CardNumber,
    Expiry,
    SecurityCode,
    Title,
    FirstName,
    MiddleName,
    LastName,
    Address1,
    Address2,
    Address3,
    City,
    State,
    PostalCode,
    Country,
    Company,
    Email,
    Phone,
    Ssn,
    PassportNumber,
    LicenseNumber,
}

impl Fixed {
    /// Every fixed field, in the order a merge view shows them.
    const ALL: [Self; 22] = [
        Self::Cardholder,
        Self::Brand,
        Self::CardNumber,
        Self::Expiry,
        Self::SecurityCode,
        Self::Title,
        Self::FirstName,
        Self::MiddleName,
        Self::LastName,
        Self::Address1,
        Self::Address2,
        Self::Address3,
        Self::City,
        Self::State,
        Self::PostalCode,
        Self::Country,
        Self::Company,
        Self::Email,
        Self::Phone,
        Self::Ssn,
        Self::PassportNumber,
        Self::LicenseNumber,
    ];

    /// The name a pick and the preview give the field. An identity's are the keys the
    /// clients store it under.
    const fn name(self) -> &'static str {
        match self {
            Self::Cardholder => "cardholder",
            Self::Brand => "brand",
            Self::CardNumber => "number",
            Self::Expiry => "expiry",
            Self::SecurityCode => "code",
            Self::Title => "title",
            Self::FirstName => "firstName",
            Self::MiddleName => "middleName",
            Self::LastName => "lastName",
            Self::Address1 => "address1",
            Self::Address2 => "address2",
            Self::Address3 => "address3",
            Self::City => "city",
            Self::State => "state",
            Self::PostalCode => "postalCode",
            Self::Country => "country",
            Self::Company => "company",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Ssn => "ssn",
            Self::PassportNumber => "passportNumber",
            Self::LicenseNumber => "licenseNumber",
        }
    }

    /// How the dialog and the audit record word the field, and the name of the field that
    /// keeps a value of it set aside.
    const fn words(self) -> &'static str {
        match self {
            Self::Cardholder => "cardholder name",
            Self::Brand => "brand",
            Self::CardNumber => "card number",
            Self::Expiry => "expiry date",
            Self::SecurityCode => "card security code",
            Self::Title => "title",
            Self::FirstName => "first name",
            Self::MiddleName => "middle name",
            Self::LastName => "last name",
            Self::Address1 => "address line 1",
            Self::Address2 => "address line 2",
            Self::Address3 => "address line 3",
            Self::City => "city",
            Self::State => "state",
            Self::PostalCode => "postal code",
            Self::Country => "country",
            Self::Company => "company",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Ssn => "social security number",
            Self::PassportNumber => "passport number",
            Self::LicenseNumber => "licence number",
        }
    }

    /// The part a dialog or a terminal client words in the language of its user, in place of
    /// [`Fixed::words`].
    const fn part(self) -> ItemPart {
        match self {
            Self::Cardholder => ItemPart::CardholderName,
            Self::Brand => ItemPart::Brand,
            Self::CardNumber => ItemPart::CardNumber,
            Self::Expiry => ItemPart::ExpiryDate,
            Self::SecurityCode => ItemPart::CardSecurityCode,
            Self::Title => ItemPart::Title,
            Self::FirstName => ItemPart::FirstName,
            Self::MiddleName => ItemPart::MiddleName,
            Self::LastName => ItemPart::LastName,
            Self::Address1 => ItemPart::AddressLine1,
            Self::Address2 => ItemPart::AddressLine2,
            Self::Address3 => ItemPart::AddressLine3,
            Self::City => ItemPart::City,
            Self::State => ItemPart::State,
            Self::PostalCode => ItemPart::PostalCode,
            Self::Country => ItemPart::Country,
            Self::Company => ItemPart::Company,
            Self::Email => ItemPart::Email,
            Self::Phone => ItemPart::Phone,
            Self::Ssn => ItemPart::SocialSecurityNumber,
            Self::PassportNumber => ItemPart::PassportNumber,
            Self::LicenseNumber => ItemPart::LicenceNumber,
        }
    }

    /// [`Fixed::words`] with the part it names.
    fn named(self) -> Named {
        Named::new(self.words(), self.part())
    }

    /// Whether the value is a secret: the item types keep it wiped on drop, and a merge never
    /// leaves it out, whichever side a pick keeps.
    const fn secret(self) -> bool {
        matches!(
            self,
            Self::CardNumber
                | Self::SecurityCode
                | Self::Ssn
                | Self::PassportNumber
                | Self::LicenseNumber
        )
    }
}

/// A field of an item a merge compares.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldKey {
    /// A login's or an identity's user name.
    Username,
    Password,
    Totp,
    Notes,
    /// A fixed field of a card or an identity.
    Fixed(Fixed),
    /// An address, counted from 1 over the target's and then the source's only.
    Uri(usize),
    /// A custom field, by its name.
    Custom(String),
}

impl FieldKey {
    /// The name a pick and the preview give the field.
    fn name(&self) -> String {
        match self {
            Self::Username => "username".to_owned(),
            Self::Password => "password".to_owned(),
            Self::Totp => "totp".to_owned(),
            Self::Notes => "notes".to_owned(),
            Self::Fixed(fixed) => fixed.name().to_owned(),
            Self::Uri(number) => format!("uri:{number}"),
            Self::Custom(name) => format!("field:{name}"),
        }
    }
}

/// What a field holds, for comparing: the kind is part of it, so a hidden field and a shown
/// one of the same text differ.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held<'a> {
    Text(&'a str),
    Hidden(&'a str),
    Flag(bool),
}

/// The value of a custom field when it holds one.
fn held_of(field: &CustomField) -> Option<Held<'_>> {
    match &field.value {
        CustomValue::Text(Some(text)) if !text.is_empty() => Some(Held::Text(text)),
        CustomValue::Hidden(Some(text)) if !text.is_empty() => Some(Held::Hidden(text)),
        CustomValue::Boolean(Some(flag)) => Some(Held::Flag(*flag)),
        _ => None,
    }
}

/// One item as a merge reads it. Borrows the item: nothing of it is copied.
struct View<'a> {
    username: Option<&'a str>,
    password: Option<&'a str>,
    totp: Option<&'a str>,
    notes: Option<&'a str>,
    /// The fixed fields of a card or an identity that are held, in no particular order.
    fixed: Vec<(Fixed, Cow<'a, str>)>,
    /// The addresses that are not empty, the first of each kind only.
    uris: Vec<(&'a str, Option<UriMatch>)>,
    /// Every custom field that has a name, in order.
    fields: Vec<&'a CustomField>,
}

impl<'a> View<'a> {
    fn field(&self, name: &str) -> Option<&'a CustomField> {
        self.fields.iter().copied().find(|field| field.is_named(name))
    }

    /// What the item holds in `fixed`, when it holds something.
    fn fixed(&self, fixed: Fixed) -> Option<&str> {
        self.fixed.iter().find(|(held, _)| *held == fixed).map(|(_, value)| value.as_ref())
    }
}

/// `value` when it is not empty.
fn held_text(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

/// The fixed fields `item` holds. The expiry of a card is one field, as the dialog words it
/// (`03/2031`), so `3` and `03` are the same month.
fn fixed_of(item: &EditableItem) -> Vec<(Fixed, Cow<'_, str>)> {
    let mut held: Vec<(Fixed, Cow<'_, str>)> = Vec::new();
    match item {
        EditableItem::Card(card) => {
            let values = [
                (Fixed::Cardholder, held_text(card.cardholder_name.as_deref())),
                (Fixed::Brand, held_text(card.brand.as_deref())),
                (Fixed::CardNumber, held_text(card.number.as_deref().map(String::as_str))),
                (Fixed::SecurityCode, held_text(card.code.as_deref().map(String::as_str))),
            ];
            held.extend(
                values.into_iter().filter_map(|(fixed, text)| Some((fixed, Cow::Borrowed(text?)))),
            );
            if let Some(expiry) = expiry(card.exp_month.as_deref(), card.exp_year.as_deref()) {
                held.push((Fixed::Expiry, Cow::Owned(expiry)));
            }
        }
        EditableItem::Identity(identity) => {
            for (wire, text) in identity.wire_fields() {
                // The user name has the key of a login's.
                let fixed = Fixed::ALL.into_iter().find(|fixed| fixed.name() == wire);
                if let (Some(fixed), Some(text)) = (fixed, held_text(text)) {
                    held.push((fixed, Cow::Borrowed(text)));
                }
            }
        }
        EditableItem::Login(_) | EditableItem::Note(_) | EditableItem::SshKey(_) => {}
    }
    held
}

/// What a merge says of why two items do not merge.
fn not_mergeable(context: &str, expected: &str, received: String) -> Refusal {
    Refusal::new(
        "not-mergeable",
        format!("({context}): expected {expected}, which a merge needs | received: {received}"),
    )
}

/// Reads `item` for a merge. `side` names it in a refusal.
fn view<'a>(
    item: &'a EditableItem,
    side: &str,
    context: &str,
    source_side: bool,
) -> Result<View<'a>, Refusal> {
    let (username, password, totp, notes, uris, fields): (_, _, _, _, &[LoginUri], &[CustomField]) =
        match item {
            EditableItem::Login(LoginItem {
                username,
                password,
                totp,
                notes,
                uris,
                fields,
                ..
            }) => (
                held_text(username.as_deref()),
                held_text(password.as_deref().map(String::as_str)),
                held_text(totp.as_deref().map(String::as_str)),
                held_text(notes.as_deref().map(String::as_str)),
                uris.as_slice(),
                fields.as_slice(),
            ),
            EditableItem::Note(NoteItem { notes, fields, .. })
            | EditableItem::SshKey(NoteItem { notes, fields, .. })
            | EditableItem::Card(CardItem { notes, fields, .. }) => (
                None,
                None,
                None,
                held_text(notes.as_deref().map(String::as_str)),
                &[],
                fields.as_slice(),
            ),
            EditableItem::Identity(identity) => (
                held_text(identity.username.as_deref()),
                None,
                None,
                held_text(identity.notes.as_deref().map(String::as_str)),
                &[],
                identity.fields.as_slice(),
            ),
        };
    let mut seen: Vec<(&str, Option<UriMatch>)> = Vec::new();
    for uri in uris {
        if let Some(address) = held_text(uri.uri.as_deref())
            && !seen.contains(&(address, uri.match_type))
        {
            seen.push((address, uri.match_type));
        }
    }
    let mut named = Vec::new();
    for field in fields {
        let Some(name) = field.name.as_deref() else {
            // A source field with no name cannot be matched; a target's is left as it is.
            if source_side {
                return Err(not_mergeable(
                    context,
                    "custom fields that have a name",
                    format!("a field of {side} without one"),
                ));
            }
            continue;
        };
        if named.iter().any(|other: &&CustomField| other.is_named(name)) {
            return Err(not_mergeable(
                context,
                "custom fields with names that differ",
                format!("{side} has two fields named {name:?}"),
            ));
        }
        named.push(field);
    }
    Ok(View { username, password, totp, notes, fixed: fixed_of(item), uris: seen, fields: named })
}

/// One field of the two items: where it is held and whether the values are equal.
struct Row {
    key: FieldKey,
    in_source: bool,
    in_target: bool,
    same: bool,
}

impl Row {
    fn conflicts(&self) -> bool {
        self.in_source && self.in_target && !self.same
    }

    fn as_field(&self) -> VaultMergeField {
        VaultMergeField {
            field: self.key.name(),
            in_source: self.in_source,
            in_target: self.in_target,
            same: self.same,
        }
    }
}

/// The rows of two items, in the order a merge view shows them. A field neither holds has no
/// row.
fn rows_of(source: &View<'_>, target: &View<'_>) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut single = |key: FieldKey, from_source: Option<&str>, from_target: Option<&str>| {
        if from_source.is_some() || from_target.is_some() {
            rows.push(Row {
                key,
                in_source: from_source.is_some(),
                in_target: from_target.is_some(),
                same: from_source.is_some() && from_source == from_target,
            });
        }
    };
    single(FieldKey::Username, source.username, target.username);
    single(FieldKey::Password, source.password, target.password);
    single(FieldKey::Totp, source.totp, target.totp);
    single(FieldKey::Notes, source.notes, target.notes);
    for fixed in Fixed::ALL {
        single(FieldKey::Fixed(fixed), source.fixed(fixed), target.fixed(fixed));
    }
    // The addresses are a set: the target's in its order, then the ones only the source has.
    let mut number = 0;
    for uri in &target.uris {
        number += 1;
        let both = source.uris.contains(uri);
        rows.push(Row { key: FieldKey::Uri(number), in_source: both, in_target: true, same: both });
    }
    for _ in source.uris.iter().filter(|uri| !target.uris.contains(uri)) {
        number += 1;
        rows.push(Row {
            key: FieldKey::Uri(number),
            in_source: true,
            in_target: false,
            same: false,
        });
    }
    let names =
        target.fields.iter().chain(&source.fields).filter_map(|field| field.name.as_deref());
    let mut done: Vec<&str> = Vec::new();
    for name in names {
        if done.contains(&name) {
            continue;
        }
        done.push(name);
        let from_source = source.field(name).and_then(held_of);
        let from_target = target.field(name).and_then(held_of);
        if from_source.is_some() || from_target.is_some() {
            rows.push(Row {
                key: FieldKey::Custom(name.to_owned()),
                in_source: from_source.is_some(),
                in_target: from_target.is_some(),
                same: from_source.is_some() && from_source == from_target,
            });
        }
    }
    rows
}

/// What a merge of `source` into `target` would hold, field by field, and never a value.
///
/// # Errors
/// `not-mergeable` for a pair of items that do not merge.
pub(super) fn preview(
    source: &EditableItem,
    target: &EditableItem,
    context: &str,
) -> Result<Vec<VaultMergeField>, Refusal> {
    let (source, target) = views(source, target, context)?;
    Ok(rows_of(&source, &target).iter().map(Row::as_field).collect())
}

/// Both items read for a merge: of one type, a login or a note, with their fields told apart.
fn views<'a>(
    source: &'a EditableItem,
    target: &'a EditableItem,
    context: &str,
) -> Result<(View<'a>, View<'a>), Refusal> {
    let source_view = view(source, "the item that moves", context, true)?;
    let target_view = view(target, "the item it merges into", context, false)?;
    if source.item_type() != target.item_type() {
        return Err(not_mergeable(
            context,
            "two items of one type",
            format!("a {:?} item and a {:?} one", source.item_type(), target.item_type()),
        ));
    }
    // A field of the target that shows another field of it holds no value to put one in.
    for field in &source_view.fields {
        let name = field.name.as_deref().unwrap_or_default();
        if target_view
            .field(name)
            .is_some_and(|other| matches!(other.value, CustomValue::Linked(_)))
        {
            return Err(not_mergeable(
                context,
                "a target field that holds a value",
                format!("the field {name:?} of the item it merges into shows another field"),
            ));
        }
    }
    if matches!(source, EditableItem::SshKey(_)) {
        different_policy(&source_view, &target_view, context)?;
    }
    Ok((source_view, target_view))
}

/// Refuses two SSH key items that hold a policy field (`chaveiro.*`: the gate, the lifetime,
/// the origins and the rest) differently, one lacking it included. The target keeps its key
/// and so its policy: a merge that took the source's policy would change what the key may
/// do, or loosen it, and one that kept the target's would drop a restriction the source
/// carries. Only the field's name is in the refusal.
fn different_policy<'a>(
    source: &View<'a>,
    target: &View<'a>,
    context: &str,
) -> Result<(), Refusal> {
    let names =
        source.fields.iter().chain(&target.fields).filter_map(|field| field.name.as_deref());
    for name in names.filter(|name| policy_setting(name).is_some()) {
        let held = |view: &View<'a>| view.field(name).and_then(held_of);
        if held(source) != held(target) {
            return Err(not_mergeable(
                context,
                "two SSH key items with the same key policy",
                format!("the field {name:?} differs between them"),
            ));
        }
    }
    Ok(())
}

/// A part of an item named in two ways: `words`, in English, for the audit record and for
/// a dialog or a client that does not read `part`; and `part`, the same as a value that
/// they word in the language of their user. Never a value of the item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Named {
    pub(super) words: String,
    pub(super) part: ItemPart,
}

impl Named {
    pub(super) fn new(words: impl Into<String>, part: ItemPart) -> Self {
        Self { words: words.into(), part }
    }
}

impl PartialEq<&str> for Named {
    /// Compares the English words, as the audit record spells them.
    fn eq(&self, words: &&str) -> bool {
        self.words == *words
    }
}

/// The target as the merge leaves it.
pub(super) struct Merged {
    /// The target item with the merge applied.
    pub(super) item: EditableItem,
    /// A password of the source the target does not keep, for its history.
    pub(super) earlier_password: Option<Zeroizing<String>>,
    /// What changes in the target, by name: the lines of the dialog and the audit record.
    pub(super) changed: Vec<Named>,
    /// The values of the source that go nowhere because the target's was picked, by name:
    /// shown in the dialog as left out and written in the audit record. A source password
    /// is in the target's history, and a secret is set aside in a field, so neither is here.
    pub(super) discarded: Vec<Named>,
    /// The secrets of the target that a pick of the source overwrites, by name, worded as
    /// `discarded` is. Nothing here keeps the old value: a vault that keeps the old values of
    /// an edit (a KeePass entry's history) makes the caller drop these, and one that does not
    /// has the dialog say the value is replaced and not kept. A password is not here: it goes
    /// to the target's password history.
    pub(super) replaced: Vec<Named>,
}

impl std::fmt::Debug for Merged {
    /// The names of what changes; no value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Merged")
            .field("changed", &self.changed)
            .field("discarded", &self.discarded)
            .field("replaced", &self.replaced)
            .field("earlier_password", &self.earlier_password.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

/// The `invalid-pick` refusal with `received` in its words.
fn invalid_pick(context: &str, expected: &str, received: String) -> Refusal {
    Refusal::new("invalid-pick", format!("({context}): expected {expected} | received: {received}"))
}

/// The picks by field, checked against the conflicts of `rows`: one pick for each conflict, and
/// none for anything else.
fn picks_by_field(
    rows: &[Row],
    picks: &[VaultMergePick],
    context: &str,
) -> Result<BTreeMap<String, VaultMergeKeep>, Refusal> {
    let mut chosen: BTreeMap<String, VaultMergeKeep> = BTreeMap::new();
    for pick in picks {
        let row = rows.iter().find(|row| row.key.name() == pick.field);
        match row {
            None => {
                return Err(invalid_pick(
                    context,
                    "a pick for a field both items hold",
                    format!("{:?}, which neither item holds", pick.field),
                ));
            }
            Some(row) if !row.conflicts() => {
                return Err(invalid_pick(
                    context,
                    "a pick for a field the two items hold differently",
                    format!("{:?}, which needs none", pick.field),
                ));
            }
            Some(_) => {}
        }
        if chosen.insert(pick.field.clone(), pick.keep).is_some() {
            return Err(invalid_pick(
                context,
                "one pick for each field",
                format!("{:?} picked twice", pick.field),
            ));
        }
    }
    let missing: Vec<String> = rows
        .iter()
        .filter(|row| row.conflicts())
        .map(|row| row.key.name())
        .filter(|name| !chosen.contains_key(name))
        .collect();
    if !missing.is_empty() {
        return Err(invalid_pick(
            context,
            "a pick (source, target or both) for every field the two items hold differently",
            format!("none for {}", missing.join(", ")),
        ));
    }
    Ok(chosen)
}

/// How the audit record names a custom field, and the part for the dialog: as the move names
/// its parts.
pub(super) fn custom_named(field: &CustomField) -> Named {
    let name = field.name.as_deref().unwrap_or_default();
    let (kind, part) = match field.value {
        CustomValue::Hidden(_) => ("hidden field", ItemPart::HiddenField { name: name.to_owned() }),
        CustomValue::Boolean(_) => ("checkbox", ItemPart::Checkbox { name: name.to_owned() }),
        CustomValue::Text(_) | CustomValue::Linked(_) => {
            ("field", ItemPart::Field { name: name.to_owned() })
        }
    };
    Named::new(format!("{kind} {name}"), part)
}

/// How the dialog words a custom field that a pick leaves out or overwrites (`field “team”`),
/// so a custom name is told from a built-in one. A checkbox is a field to the user too.
fn quoted_field_named(name: &str) -> Named {
    Named::new(format!("field \u{201c}{name}\u{201d}"), ItemPart::Field { name: name.to_owned() })
}

/// What `merge` writes into the target for one field of the source.
struct Parts<'m> {
    username: Option<&'m mut Option<String>>,
    password: Option<&'m mut Option<Zeroizing<String>>>,
    totp: Option<&'m mut Option<Zeroizing<String>>>,
    notes: &'m mut Option<Zeroizing<String>>,
    uris: Option<&'m mut Vec<LoginUri>>,
    fields: &'m mut Vec<CustomField>,
}

/// The slots of `item` a merge writes into, besides its fixed fields.
fn parts_of(item: &mut EditableItem) -> Parts<'_> {
    match item {
        EditableItem::Login(login) => Parts {
            username: Some(&mut login.username),
            password: Some(&mut login.password),
            totp: Some(&mut login.totp),
            notes: &mut login.notes,
            uris: Some(&mut login.uris),
            fields: &mut login.fields,
        },
        EditableItem::Note(NoteItem { notes, fields, .. })
        | EditableItem::SshKey(NoteItem { notes, fields, .. })
        | EditableItem::Card(CardItem { notes, fields, .. }) => {
            Parts { username: None, password: None, totp: None, notes, uris: None, fields }
        }
        EditableItem::Identity(identity) => Parts {
            username: Some(&mut identity.username),
            password: None,
            totp: None,
            notes: &mut identity.notes,
            uris: None,
            fields: &mut identity.fields,
        },
    }
}

/// Copies the fixed field `fixed` of `source` into `target`, over what it holds. Both are
/// of one type, which [`views`] has checked; anything else changes nothing.
fn take_fixed(target: &mut EditableItem, source: &EditableItem, fixed: Fixed) {
    match (target, source) {
        (EditableItem::Card(target), EditableItem::Card(source)) => match fixed {
            Fixed::Cardholder => target.cardholder_name.clone_from(&source.cardholder_name),
            Fixed::Brand => target.brand.clone_from(&source.brand),
            Fixed::CardNumber => target.number.clone_from(&source.number),
            Fixed::SecurityCode => target.code.clone_from(&source.code),
            // One field, so one half never comes from one card and the other from another.
            Fixed::Expiry => {
                target.exp_month.clone_from(&source.exp_month);
                target.exp_year.clone_from(&source.exp_year);
            }
            _ => {}
        },
        (EditableItem::Identity(target), EditableItem::Identity(source)) => match fixed {
            Fixed::Title => target.title.clone_from(&source.title),
            Fixed::FirstName => target.first_name.clone_from(&source.first_name),
            Fixed::MiddleName => target.middle_name.clone_from(&source.middle_name),
            Fixed::LastName => target.last_name.clone_from(&source.last_name),
            Fixed::Address1 => target.address1.clone_from(&source.address1),
            Fixed::Address2 => target.address2.clone_from(&source.address2),
            Fixed::Address3 => target.address3.clone_from(&source.address3),
            Fixed::City => target.city.clone_from(&source.city),
            Fixed::State => target.state.clone_from(&source.state),
            Fixed::PostalCode => target.postal_code.clone_from(&source.postal_code),
            Fixed::Country => target.country.clone_from(&source.country),
            Fixed::Company => target.company.clone_from(&source.company),
            Fixed::Email => target.email.clone_from(&source.email),
            Fixed::Phone => target.phone.clone_from(&source.phone),
            Fixed::Ssn => target.ssn.clone_from(&source.ssn),
            Fixed::PassportNumber => target.passport_number.clone_from(&source.passport_number),
            Fixed::LicenseNumber => target.license_number.clone_from(&source.license_number),
            _ => {}
        },
        _ => {}
    }
}

/// Puts `field` in `fields`, over the one of its name, unless a value set aside holds that
/// name: the put would erase it.
fn put_field(
    fields: &mut Vec<CustomField>,
    field: CustomField,
    set_aside_names: &[String],
    context: &str,
) -> Result<(), Refusal> {
    if let Some(name) =
        field.name.as_deref().filter(|name| set_aside_names.iter().any(|n| n == name))
    {
        return Err(not_mergeable(
            context,
            "no field named like the one a merge sets a value aside in",
            format!("a field named {name:?} would replace it"),
        ));
    }
    match fields.iter_mut().find(|other| other.name == field.name) {
        Some(other) => *other = field,
        None => fields.push(field),
    }
    Ok(())
}

/// What a merge does with one field both items hold differently, or only the source holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// The source's value goes in the target, over the target's if it has one.
    Take,
    /// The target's password stays; the source's goes in the target's password history.
    History,
    /// The target's value stays; the source's goes in a hidden or shown field of its own.
    SetAside,
    /// The target's value stays; the source's goes nowhere and the dialog and audit name it.
    Discard,
}

/// What happens to the source's value of `row`, which the source holds and the target either
/// lacks or holds differently.
fn fate_of(row: &Row, keep: Option<VaultMergeKeep>, source: &View<'_>) -> Fate {
    if !row.in_target || keep == Some(VaultMergeKeep::Source) {
        return Fate::Take;
    }
    if keep == Some(VaultMergeKeep::Both) {
        return Fate::SetAside;
    }
    // The target's value wins. A secret of the source is kept as a hidden field, since the
    // original may be deleted for good; a password goes in the history; the rest is named.
    match &row.key {
        FieldKey::Password => Fate::History,
        FieldKey::Totp => Fate::SetAside,
        // A card number, a security code and the numbers that identify a person are kept
        // like a TOTP secret: the original may be deleted for good, and nobody can look
        // them up again.
        FieldKey::Fixed(fixed) if fixed.secret() => Fate::SetAside,
        FieldKey::Custom(name)
            if source
                .field(name)
                .is_some_and(|field| matches!(field.value, CustomValue::Hidden(Some(_)))) =>
        {
            Fate::SetAside
        }
        _ => Fate::Discard,
    }
}

/// The name of `key` for the field a set-aside value goes in, as `<name> (from <vault>)`.
fn set_aside_name(key: &FieldKey, source_vault: &str) -> String {
    let display = match key {
        FieldKey::Username => "username",
        FieldKey::Password => "password",
        FieldKey::Totp => "totp",
        FieldKey::Notes => "notes",
        FieldKey::Custom(name) => name,
        FieldKey::Fixed(fixed) => fixed.words(),
        // An address never conflicts, so it is never set aside.
        FieldKey::Uri(_) => "address",
    };
    format!("{display} (from {source_vault})")
}

/// The target as it is once `source` is merged into it and `picks` decide each conflict.
/// `source_vault` names the vault the source leaves, for the field a pick of `both` adds.
///
/// # Errors
/// `not-mergeable` for items that do not merge, `invalid-pick` for a conflict without a pick,
/// a pick without a conflict or a pick twice.
pub(super) fn merge(
    source: &EditableItem,
    target: &EditableItem,
    picks: &[VaultMergePick],
    source_vault: &str,
    context: &str,
) -> Result<Merged, Refusal> {
    let (source_view, target_view) = views(source, target, context)?;
    let rows = rows_of(&source_view, &target_view);
    let chosen = picks_by_field(&rows, picks, context)?;

    // What happens to each value of the source that the target does not already hold.
    let mut fates: Vec<(&Row, Fate)> = rows
        .iter()
        .filter(|row| row.in_source && !row.same)
        .map(|row| (row, fate_of(row, chosen.get(&row.key.name()).copied(), &source_view)))
        .collect();
    // A card number or code set aside is of no use without the expiry and the cardholder it
    // belongs to, so the ones the pick left out go beside it, shown.
    let secret_of_card_set_aside = fates.iter().any(|(row, fate)| {
        *fate == Fate::SetAside
            && matches!(row.key, FieldKey::Fixed(Fixed::CardNumber | Fixed::SecurityCode))
    });
    if secret_of_card_set_aside {
        for (row, fate) in &mut fates {
            if *fate == Fate::Discard
                && matches!(row.key, FieldKey::Fixed(Fixed::Expiry | Fixed::Cardholder))
            {
                *fate = Fate::SetAside;
            }
        }
    }
    // A value set aside goes in a field named after it. A name an item already has would
    // lose one of the two values, so no field of either item may carry it, and no two may
    // share it. This is checked before anything is applied: the fields of the source that
    // come over later would otherwise land on it.
    let mut set_aside_names: Vec<String> = Vec::new();
    for (row, _) in fates.iter().filter(|(_, fate)| *fate == Fate::SetAside) {
        let name = set_aside_name(&row.key, source_vault);
        let taken = set_aside_names.contains(&name)
            || source_view.field(&name).is_some()
            || target_view.field(&name).is_some();
        if taken {
            return Err(not_mergeable(
                context,
                "no field named like the one a merge sets a value aside in",
                format!("a field named {name:?} is already in one of the two items"),
            ));
        }
        set_aside_names.push(name);
    }

    let mut item = target.clone();
    let mut earlier_password = None;
    let mut changed: Vec<Named> = Vec::new();
    let mut discarded: Vec<Named> = Vec::new();
    let mut replaced: Vec<Named> = Vec::new();
    let mut password_history = false;
    // The fixed fields the source gives the target, copied once `parts` lets go of the item.
    let mut taken_fixed: Vec<Fixed> = Vec::new();
    let Parts { mut username, mut password, mut totp, notes, mut uris, fields } =
        parts_of(&mut item);
    let note = |named: Named, changed: &mut Vec<Named>| {
        if !changed.contains(&named) {
            changed.push(named);
        }
    };

    for (row, fate) in fates {
        match fate {
            Fate::History => {
                earlier_password = source_view.password.map(|text| Zeroizing::new(text.to_owned()));
                password_history = true;
                continue;
            }
            Fate::Discard => {
                discarded.push(match &row.key {
                    FieldKey::Username => Named::new("user name", ItemPart::UserName),
                    FieldKey::Notes => Named::new("notes", ItemPart::Notes),
                    FieldKey::Fixed(fixed) => fixed.named(),
                    // As the dialog words a field it knows (`field “team”`), so a custom
                    // name is told from a built-in one and the dialog can translate the
                    // rest; a checkbox is a field to the user too.
                    FieldKey::Custom(name) => quoted_field_named(name),
                    // Left out as a pick names them: the audit record spells these so.
                    FieldKey::Totp => Named::new(row.key.name(), ItemPart::Totp),
                    FieldKey::Password => Named::new(row.key.name(), ItemPart::Password),
                    FieldKey::Uri(_) => Named::new(row.key.name(), ItemPart::Uri),
                });
                continue;
            }
            Fate::Take | Fate::SetAside => {}
        }
        if fate == Fate::Take {
            // A secret of the target that this overwrites has no copy but the vault's own.
            if row.in_target {
                let secret_words = match &row.key {
                    FieldKey::Totp => Some(Named::new("TOTP code", ItemPart::Totp)),
                    FieldKey::Fixed(fixed) if fixed.secret() => Some(fixed.named()),
                    FieldKey::Custom(name)
                        if target_view.field(name).is_some_and(|field| {
                            matches!(field.value, CustomValue::Hidden(Some(_)))
                        }) =>
                    {
                        Some(quoted_field_named(name))
                    }
                    _ => None,
                };
                replaced.extend(secret_words);
            }
            match &row.key {
                FieldKey::Username => {
                    if let (Some(slot), Some(value)) =
                        (username.as_deref_mut(), source_view.username)
                    {
                        *slot = Some(value.to_owned());
                    }
                    note(Named::new("user name", ItemPart::UserName), &mut changed);
                }
                FieldKey::Password => {
                    if let (Some(slot), Some(value)) =
                        (password.as_deref_mut(), source_view.password)
                    {
                        *slot = Some(Zeroizing::new(value.to_owned()));
                    }
                    // The password the target held goes to its history in the write.
                    password_history |= row.in_target;
                    note(Named::new("password", ItemPart::Password), &mut changed);
                }
                FieldKey::Totp => {
                    if let (Some(slot), Some(value)) = (totp.as_deref_mut(), source_view.totp) {
                        *slot = Some(Zeroizing::new(value.to_owned()));
                    }
                    note(Named::new("TOTP", ItemPart::Totp), &mut changed);
                }
                FieldKey::Notes => {
                    if let Some(value) = source_view.notes {
                        *notes = Some(Zeroizing::new(value.to_owned()));
                    }
                    note(Named::new("notes", ItemPart::Notes), &mut changed);
                }
                FieldKey::Fixed(fixed) => {
                    taken_fixed.push(*fixed);
                    note(fixed.named(), &mut changed);
                }
                FieldKey::Uri(number) => {
                    // Only a source address the target lacks has this row.
                    if let Some(list) = uris.as_deref_mut()
                        && let Some((address, match_type)) =
                            nth_source_only_uri(&source_view, &target_view, *number)
                    {
                        list.push(LoginUri { uri: Some(address.to_owned()), match_type });
                    }
                    note(Named::new("URI", ItemPart::Uri), &mut changed);
                }
                FieldKey::Custom(name) => {
                    if let Some(field) = source_view.field(name) {
                        note(custom_named(field), &mut changed);
                        put_field(fields, field.clone(), &set_aside_names, context)?;
                    }
                }
            }
            continue;
        }
        // Set aside: the target keeps its value, the source's goes in a field of its own.
        let extra = match &row.key {
            FieldKey::Username => {
                source_view.username.map(|text| CustomValue::Text(Some(text.to_owned())))
            }
            FieldKey::Password => source_view
                .password
                .map(|text| CustomValue::Hidden(Some(Zeroizing::new(text.to_owned())))),
            FieldKey::Totp => source_view
                .totp
                .map(|text| CustomValue::Hidden(Some(Zeroizing::new(text.to_owned())))),
            FieldKey::Notes => {
                source_view.notes.map(|text| CustomValue::Text(Some(text.to_owned())))
            }
            FieldKey::Custom(name) => source_view.field(name).map(|field| field.value.clone()),
            FieldKey::Fixed(fixed) => source_view.fixed(*fixed).map(|text| {
                if fixed.secret() {
                    CustomValue::Hidden(Some(Zeroizing::new(text.to_owned())))
                } else {
                    CustomValue::Text(Some(text.to_owned()))
                }
            }),
            FieldKey::Uri(_) => {
                return Err(invalid_pick(
                    context,
                    "no pick for an address",
                    format!("{:?}", row.key.name()),
                ));
            }
        };
        let new_name = set_aside_name(&row.key, source_vault);
        if let Some(value) = extra {
            let field = CustomField { name: Some(new_name.clone()), value };
            note(custom_named(&field), &mut changed);
            fields.push(field);
        }
    }
    if password_history {
        changed.push(Named::new("password history", ItemPart::PasswordHistory));
    }
    for fixed in taken_fixed {
        take_fixed(&mut item, source, fixed);
    }
    Ok(Merged { item, earlier_password, changed, discarded, replaced })
}

/// The `number`th address of the rows (counted from 1 over the target's, then the source's
/// only), when it is one of the source's only.
fn nth_source_only_uri<'a>(
    source: &View<'a>,
    target: &View<'a>,
    number: usize,
) -> Option<(&'a str, Option<UriMatch>)> {
    let index = number.checked_sub(target.uris.len() + 1)?;
    source.uris.iter().filter(|uri| !target.uris.contains(uri)).nth(index).copied()
}

#[cfg(test)]
mod tests;
