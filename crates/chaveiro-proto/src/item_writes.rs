// SPDX-License-Identifier: GPL-3.0-or-later

//! What a client sends to create or change a login, note, card or identity, and the answer to
//! a write.

use serde::{Deserialize, Serialize};

use crate::SecretText;
use crate::items::VaultFieldKind;
use crate::wire::is_false;

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// A login item to create, for [`Request::VaultCreateLogin`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultLogin {
    /// The item's name; not empty.
    pub name: String,
    /// The user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretText>,
    /// The TOTP secret: base32, or an `otpauth://` URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<SecretText>,
    /// The URIs, in order, matched as the account's default says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder to put the item in, by name; see [`FOLDER_FIELD`]. `None` or empty
    /// puts it in no folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What the `folder` of a write names. For an account, the name of one of its folders, as
/// [`VaultItem::folder`] gives it: a folder that does not exist is refused. For a KeePass
/// database, a group path below the root group, its parts joined with `/` (`Work/Servers`),
/// as KeePassXC's command line names groups: the first group of each name is taken, and
/// a group that does not exist is created. A group whose name holds a `/` cannot be named.
/// In an edit, an empty folder takes the item out of its folder.
///
/// A client sends a folder only to a daemon that lists [`capability::FOLDER`].
pub const FOLDER_FIELD: &str = "folder";

/// A custom field of an item to write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCustomField {
    /// The field's name.
    pub name: String,
    /// Its value. For a checkbox, `true` or `false`.
    pub value: SecretText,
    /// `Some(true)` for a hidden field, which clients show only on request, `Some(false)`
    /// for shown text. `None` keeps the kind of the field the edit changes (a checkbox
    /// stays one), and makes a new field shown text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// The kind the field takes: `text`, `hidden` or `boolean`, whose value is `true` or
    /// `false`. When set it decides, and `hidden`, if also set, has to agree with it;
    /// `None` leaves the kind to `hidden` as above. A `linked` or unknown kind is refused.
    ///
    /// A daemon older than the field ignores it and goes by `hidden` alone, so a client
    /// sends `hidden` beside it, and asks for `boolean` only from a daemon that lists
    /// [`capability::FIELD_KIND`] in [`DaemonStatus::capabilities`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<VaultFieldKind>,
}

impl VaultCustomField {
    /// A field of `kind` set to `value`, with `hidden` set to agree, as a daemon older
    /// than `kind` reads it.
    #[must_use]
    pub fn of_kind(name: String, value: SecretText, kind: VaultFieldKind) -> Self {
        Self { name, value, hidden: Some(kind == VaultFieldKind::Hidden), kind: Some(kind) }
    }
}

/// What [`Request::VaultEditLogin`] changes. A field left out keeps its value; an empty
/// text clears one, except the name, which a login cannot be without.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultLoginChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A new user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// A new password. The old one goes to the item's password history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretText>,
    /// A new TOTP secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<SecretText>,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// The URIs that replace all of the item's. A URI the item had keeps how it is
    /// matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uris: Option<Vec<String>>,
    /// Custom fields to set: one the item has by that name takes the value and the kind,
    /// in its place; another is added at the end.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The names of the item's custom fields in the order they take, once the fields set,
    /// added and removed are: every field once, and a name several fields share as many
    /// times as they share it, for them in their order. Linked fields count too. `None`
    /// keeps the order, with new fields at the end.
    ///
    /// A daemon older than the field ignores it, so a client sends it only to a daemon
    /// that lists [`capability::FIELD_ORDER`] in [`DaemonStatus::capabilities`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as [`FOLDER_FIELD`] says; empty for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// The name [`VaultLoginChanges::touched`] and its kin give a new order of the custom
/// fields.
pub const FIELD_ORDER_TOUCHED: &str = "field_order";

impl VaultLoginChanges {
    /// What the changes touch, by the names [`Request::VaultGet`] takes: `name`,
    /// `username`, `password`, `totp`, `notes`, `uri`, `favorite`, [`FOLDER_FIELD`],
    /// [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed. Never a value.
    /// Empty when nothing changes.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        touched_names(
            &[
                ("name", self.name.is_some()),
                ("username", self.username.is_some()),
                ("password", self.password.is_some()),
                ("totp", self.totp.is_some()),
                ("notes", self.notes.is_some()),
                ("uri", self.uris.is_some()),
                ("favorite", self.favorite.is_some()),
                (FOLDER_FIELD, self.folder.is_some()),
                (FIELD_ORDER_TOUCHED, self.field_order.is_some()),
            ],
            &self.fields,
            &self.remove_fields,
        )
    }
}

/// A secure note to create, for [`Request::VaultCreateNote`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultNote {
    /// The item's name; not empty.
    pub name: String,
    /// The note's text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder, as for [`VaultLogin::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What [`Request::VaultEditNote`] changes, as [`VaultLoginChanges`] does for a login.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultNoteChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// New text; empty clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields to set, as for [`VaultLoginChanges::fields`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The new order of the custom fields, as for [`VaultLoginChanges::field_order`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

impl VaultNoteChanges {
    /// What the changes touch: `name`, `notes`, `favorite`, [`FOLDER_FIELD`],
    /// [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed. Never a value.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        touched_names(
            &[
                ("name", self.name.is_some()),
                ("notes", self.notes.is_some()),
                ("favorite", self.favorite.is_some()),
                (FOLDER_FIELD, self.folder.is_some()),
                (FIELD_ORDER_TOUCHED, self.field_order.is_some()),
            ],
            &self.fields,
            &self.remove_fields,
        )
    }
}

/// A card to create, for [`Request::VaultCreateCard`]. The month and year are text, as the
/// official clients store them: `3`, `2031`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultCard {
    /// The item's name; not empty.
    pub name: String,
    /// The name on the card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    /// `Visa`, `Mastercard` and so on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// The card number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<SecretText>,
    /// The expiry month, `1` to `12`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    /// The expiry year, four digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    /// The security code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<SecretText>,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder, as for [`VaultLogin::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What [`Request::VaultEditCard`] changes. A field left out keeps its value; an empty text
/// clears one, except the name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultCardChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A new name on the card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    /// A new brand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// A new number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<SecretText>,
    /// A new expiry month.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    /// A new expiry year.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    /// A new security code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<SecretText>,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields to set, as for [`VaultLoginChanges::fields`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The new order of the custom fields, as for [`VaultLoginChanges::field_order`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

impl VaultCardChanges {
    /// What the changes touch, by their names here (`cardholder_name`, `number`, ...),
    /// [`FOLDER_FIELD`], [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed.
    /// Never a value.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        touched_names(
            &[
                ("name", self.name.is_some()),
                ("cardholder_name", self.cardholder_name.is_some()),
                ("brand", self.brand.is_some()),
                ("number", self.number.is_some()),
                ("exp_month", self.exp_month.is_some()),
                ("exp_year", self.exp_year.is_some()),
                ("code", self.code.is_some()),
                ("notes", self.notes.is_some()),
                ("favorite", self.favorite.is_some()),
                (FOLDER_FIELD, self.folder.is_some()),
                (FIELD_ORDER_TOUCHED, self.field_order.is_some()),
            ],
            &self.fields,
            &self.remove_fields,
        )
    }
}

/// The fields of an identity, as both [`VaultIdentity`] and [`VaultIdentityChanges`] carry
/// them: in a create, the value; in an edit, the new value, empty to clear.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultIdentityFields {
    /// `Mr`, `Ms`, `Dr` and the like.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// First name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    /// Middle name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    /// Last name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    /// First address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    /// Second address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    /// Third address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address3: Option<String>,
    /// City or town.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// State or province.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Postal code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    /// Country.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Company.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    /// Email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Social security number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssn: Option<SecretText>,
    /// User name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Passport number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passport_number: Option<SecretText>,
    /// Driver's licence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_number: Option<SecretText>,
}

impl VaultIdentityFields {
    /// Whether no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.named().iter().all(|(_, value)| value.is_none())
    }

    /// Each field by its name here, with its value when set, in the official clients'
    /// order. The secrets are among them: for a caller that encrypts or compares, not one
    /// that shows.
    #[must_use]
    pub fn named(&self) -> [(&'static str, Option<&str>); 18] {
        [
            ("title", self.title.as_deref()),
            ("first_name", self.first_name.as_deref()),
            ("middle_name", self.middle_name.as_deref()),
            ("last_name", self.last_name.as_deref()),
            ("address1", self.address1.as_deref()),
            ("address2", self.address2.as_deref()),
            ("address3", self.address3.as_deref()),
            ("city", self.city.as_deref()),
            ("state", self.state.as_deref()),
            ("postal_code", self.postal_code.as_deref()),
            ("country", self.country.as_deref()),
            ("company", self.company.as_deref()),
            ("email", self.email.as_deref()),
            ("phone", self.phone.as_deref()),
            ("ssn", self.ssn.as_ref().map(SecretText::expose)),
            ("username", self.username.as_deref()),
            ("passport_number", self.passport_number.as_ref().map(SecretText::expose)),
            ("license_number", self.license_number.as_ref().map(SecretText::expose)),
        ]
    }
}

/// An identity to create, for [`Request::VaultCreateIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultIdentity {
    /// The item's name; not empty.
    pub name: String,
    /// The identity's own fields. Nested rather than flattened: serde buffers a flattened
    /// object in copies of its own, which would keep the secrets unwiped.
    #[serde(default, skip_serializing_if = "VaultIdentityFields::is_empty")]
    pub identity: VaultIdentityFields,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder, as for [`VaultLogin::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What [`Request::VaultEditIdentity`] changes. A field left out keeps its value; an empty
/// text clears one, except the name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultIdentityChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// New values of the identity's own fields, nested as in [`VaultIdentity`].
    #[serde(default, skip_serializing_if = "VaultIdentityFields::is_empty")]
    pub identity: VaultIdentityFields,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields to set, as for [`VaultLoginChanges::fields`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The new order of the custom fields, as for [`VaultLoginChanges::field_order`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

impl VaultIdentityChanges {
    /// What the changes touch, by their names here (`first_name`, `ssn`, ...),
    /// [`FOLDER_FIELD`], [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed.
    /// Never a value.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        let mut named = vec![("name", self.name.is_some())];
        named.extend(self.identity.named().map(|(name, value)| (name, value.is_some())));
        named.push(("notes", self.notes.is_some()));
        named.push(("favorite", self.favorite.is_some()));
        named.push((FOLDER_FIELD, self.folder.is_some()));
        named.push((FIELD_ORDER_TOUCHED, self.field_order.is_some()));
        touched_names(&named, &self.fields, &self.remove_fields)
    }
}

/// The names in `named` that are set, then the custom fields set and removed, each once.
fn touched_names(
    named: &[(&str, bool)],
    fields: &[VaultCustomField],
    remove_fields: &[String],
) -> Vec<String> {
    let mut touched: Vec<String> =
        named.iter().filter(|(_, set)| *set).map(|(name, _)| (*name).to_owned()).collect();
    for name in fields.iter().map(|field| &field.name).chain(remove_fields) {
        if !touched.contains(name) {
            touched.push(name.clone());
        }
    }
    touched
}

/// What a generated password is made of, for [`Request::VaultGeneratePassword`]. The
/// default is 20 characters of all four classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordRules {
    /// Number of characters.
    pub length: u32,
    /// Use and require `a` to `z`.
    pub lowercase: bool,
    /// Use and require `A` to `Z`.
    pub uppercase: bool,
    /// Use and require `0` to `9`.
    pub digits: bool,
    /// Use and require `!@#$%^&*`.
    pub symbols: bool,
    /// Leave out `l`, `I`, `O`, `0` and `1`.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordRules {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

/// Answer to a write: the item as the server now holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultWritten {
    /// The item's name, after the write.
    pub item: String,
    /// The item's id: the new one, for a create.
    pub item_id: String,
    /// Why the vault on this device does not show the write yet: the sync after it did
    /// not go through. The write stands on the server; `chaveiro vault sync` brings it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// The write deleted the item for good: it was a remove from a vault with no trash to
    /// move it to (a KeePass database with its recycle bin off), so `vault restore` cannot
    /// bring it back. An older daemon never sets it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted_for_good: bool,
}

/// A new item of an organization, for [`Request::VaultCreateInCollections`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
#[expect(
    clippy::large_enum_variant,
    reason = "a request holds it inline, as `VaultCreateIdentity` holds its identity"
)]
pub enum VaultNewItem {
    /// A login.
    Login(VaultLogin),
    /// A secure note.
    Note(VaultNote),
    /// A card.
    Card(VaultCard),
    /// An identity.
    Identity(VaultIdentity),
}

#[cfg(test)]
mod tests;
