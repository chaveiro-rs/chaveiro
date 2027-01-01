// SPDX-License-Identifier: MIT OR Apache-2.0

//! Items on the move: what an import, an export, a move or a merge counts, leaves out and
//! replaces.

use serde::{Deserialize, Serialize};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// What an [`Action::ImportItems`] would create, or an [`Action::ExportItems`] writes,
/// counted.
///
/// Added in version 1 of the contract without a change of number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TransferCounts {
    /// Logins.
    pub logins: u32,
    /// Secure notes.
    pub notes: u32,
    /// Cards.
    pub cards: u32,
    /// Identities.
    pub identities: u32,
    /// SSH key items.
    pub ssh_keys: u32,
    /// Folders an import makes, because the vault does not have them yet, or an export
    /// writes.
    pub new_folders: u32,
    /// Items left out because the vault has them already.
    pub duplicates: u32,
}

impl TransferCounts {
    /// How many items are created.
    #[must_use]
    pub const fn items(&self) -> u32 {
        self.logins
            .saturating_add(self.notes)
            .saturating_add(self.cards)
            .saturating_add(self.identities)
            .saturating_add(self.ssh_keys)
    }
}

/// Something an import or an export does not carry over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransferLoss {
    /// Attached files.
    Attachments,
    /// Passkeys of a login.
    Passkeys,
    /// Earlier passwords of an item.
    PasswordHistory,
    /// The master password re-prompt of an item.
    Reprompt,
    /// A custom field linked to another field.
    LinkedField,
    /// A checkbox field, which arrives as the text `true` or `false`.
    CheckboxAsText,
    /// The favorite mark.
    Favorite,
    /// The match type of a URI.
    UriMatch,
    /// An item of an organization, which arrives as a personal one.
    Organization,
    /// An item in the trash of the exporting vault, which is not imported.
    Trashed,
    /// An item of a type chaveiro does not import.
    UnsupportedType,
    /// A column of a CSV file no field takes.
    Column,
    /// An item whose text the vault would read as a reference to another entry.
    FieldReference,
    /// An item the vault does not take.
    Refused,
    /// The `chaveiro.*` settings of an SSH key that would ask for less than the default.
    LooserPolicy,
    /// An item of an organization, which an export leaves out.
    OrganizationItem,
    /// A KeePass entry with the id of another one, which is not read.
    SharedId,
    /// A kind from a newer daemon.
    #[serde(other)]
    Other,
}

/// How many items, or columns, one [`TransferLoss`] touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TransferLeft {
    /// What is lost.
    pub what: TransferLoss,
    /// How many items or columns it touches.
    pub count: u32,
}

/// Something of an item an [`Action::MoveItem`] does not carry to the other vault. It stays
/// with the original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum LeftBehind {
    /// Earlier versions: an account's password history, a KeePass entry's history.
    History {
        /// How many.
        count: u32,
    },
    /// Tags of a KeePass entry.
    Tags {
        /// How many.
        count: u32,
    },
    /// The folder of an SSH key item: a new one goes in no folder.
    Folder {
        /// The folder's name, or a KeePass group path.
        folder: String,
    },
    /// The passphrase a KeePass SSH key entry keeps in its password: the key arrives
    /// without one.
    Passphrase,
    /// The date a KeePass entry expires on.
    Expiry,
    /// A KeePass entry's own auto-type settings: the new entry has the defaults.
    AutoType,
    /// A Bitwarden login's autofill on page load.
    AutofillOnPageLoad,
    /// When a Bitwarden login's password last changed: the new item dates none.
    PasswordDate,
    /// A KeePass entry's icon or custom icon.
    Icon,
    /// A KeePass entry's text or background colour.
    Colours,
    /// Data plugins keep on a KeePass entry (`CustomData`).
    PluginData,
    /// A KeePass entry's password quality check, turned off.
    QualityCheckOff,
    /// Field references other KeePass entries hold to the entry: they point at the
    /// original in the trash once it moves.
    References {
        /// How many entries hold one.
        count: u32,
    },
    /// The protected flag of a KeePass standard string: the new entry keeps it unprotected.
    Protection {
        /// The string: `Title`, `UserName`, `URL` or `Notes`.
        string: String,
    },
    /// A value of the item that moves which a merge leaves out because the user kept the one
    /// of the item it merges into. Only its name travels, never the value.
    LeftOut {
        /// What is left out, as the dialog words a field it knows: `user name`, `notes`,
        /// `field “team”` (a custom name, shown as the user wrote it).
        what: String,
        /// The same, as a value the prompter words in its own language. Absent from a daemon
        /// older than the field, and then `what` is shown as it is.
        ///
        /// Added in version 1 of the contract without a change of number. [`LeftBehind`]
        /// rejects fields it does not know, so a prompter built before this one fails to read
        /// a request that carries it, which counts as a denial; a daemon is shipped with the
        /// prompter that reads it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<ItemPart>,
    },
    /// A secret of the item a merge goes into which the user's pick of the moved item's
    /// value overwrites, in a vault that keeps no earlier version of it: the old value is
    /// gone once the merge is written. Only its name travels, worded as for
    /// [`LeftBehind::LeftOut`].
    Replaced {
        /// The secret that is replaced: `card number`, `TOTP code`, `field “pin”`.
        what: String,
        /// The same, as for [`LeftBehind::LeftOut::part`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<ItemPart>,
    },
}

/// A custom field that takes another kind, as values: the field as it is now, by its kind
/// and name, and the kind it becomes. For [`LoginChange::FieldKind`], beside the English
/// `what`.
///
/// Never holds the value of the field, only its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldKindChange {
    /// The field the item has: [`ItemPart::Field`], [`ItemPart::HiddenField`] or
    /// [`ItemPart::Checkbox`], with the name as the user wrote it. Another part, or one
    /// from a newer daemon, is not worded: `what` is shown.
    pub was: ItemPart,
    /// What it becomes.
    pub now: FieldBecomes,
}

/// What kind of custom field a field becomes in an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldBecomes {
    /// It hides its value.
    Hidden,
    /// It is a checkbox.
    Checkbox,
    /// It shows a value it hid: anyone who opens the item then sees it.
    Shown,
    /// It is a text field that shows its value.
    TextField,
    /// A kind from a newer daemon. The `what` beside it has the words.
    #[serde(other)]
    Other,
}

/// A part of an item, named without its value: what a merge changes in the item it goes
/// into, what it leaves out or replaces, and what an edit of an item writes. The prompter
/// words it in its own language;
/// a custom field's name is the user's own text and is shown as they wrote it.
///
/// Never holds a value, only the name of the part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "part", rename_all = "kebab-case")]
pub enum ItemPart {
    /// The user name of a login, or of an identity.
    UserName,
    /// An address of a login.
    Uri,
    /// The password of a login.
    Password,
    /// The earlier passwords of a login, which a changed password joins.
    PasswordHistory,
    /// The one-time code secret of a login.
    Totp,
    /// The notes of an item.
    Notes,
    /// Whether the item is a favourite.
    Favorite,
    /// The private key of an SSH key item.
    PrivateKey,
    /// The number of a card.
    CardNumber,
    /// The security code of a card.
    CardSecurityCode,
    /// The name on a card.
    CardholderName,
    /// The brand of a card.
    Brand,
    /// The expiry date of a card.
    ExpiryDate,
    /// An identity's title.
    Title,
    /// An identity's first name.
    FirstName,
    /// An identity's middle name.
    MiddleName,
    /// An identity's last name.
    LastName,
    /// The first line of an identity's address.
    #[serde(rename = "address-line-1")]
    AddressLine1,
    /// The second line of an identity's address.
    #[serde(rename = "address-line-2")]
    AddressLine2,
    /// The third line of an identity's address.
    #[serde(rename = "address-line-3")]
    AddressLine3,
    /// An identity's city.
    City,
    /// An identity's state.
    State,
    /// An identity's postal code.
    PostalCode,
    /// An identity's country.
    Country,
    /// An identity's company.
    Company,
    /// An identity's email address.
    Email,
    /// An identity's phone number.
    Phone,
    /// An identity's social security number.
    SocialSecurityNumber,
    /// An identity's passport number.
    PassportNumber,
    /// An identity's licence number.
    LicenceNumber,
    /// A custom field that shows its value.
    Field {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// A custom field that hides its value.
    HiddenField {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// A custom field that is a checkbox.
    Checkbox {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// The order of the URIs of a login, when an edit changes only that.
    UriOrder,
    /// The order of the custom fields of an item.
    FieldOrder,
    /// The removal of a custom field of an item.
    FieldRemoval {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// An item that stops being a favorite.
    NoLongerFavorite,
    /// The policy an SSH key item carries, when an edit writes it without a setting changing.
    Policy,
    /// A part from a newer daemon. Its words are in the `what` beside it.
    #[serde(other)]
    Other,
}

#[cfg(test)]
mod tests;
