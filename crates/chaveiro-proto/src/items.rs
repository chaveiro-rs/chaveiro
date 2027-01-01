// SPDX-License-Identifier: GPL-3.0-or-later

//! The items of a vault as a client reads them: listings, field values, logins for a browser,
//! collections, folders, the trash and the history.

use serde::{Deserialize, Serialize};

use crate::SecretText;
use crate::wire::{is_false, is_zero};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// How many characters of an item id a list shows. [`Request::VaultGet`] takes an id
/// that long, or longer, when it begins one item's id only.
pub const SHORT_ITEM_ID_LENGTH: usize = 8;

/// A file attached to an item, without its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAttachment {
    /// The attachment's id on the server; its name in a KeePass database.
    pub id: String,
    /// The file's name. It comes from the server or the file: never use it as a path.
    pub name: String,
    /// The size in bytes: exact for a KeePass database; for a server, the size it states
    /// of the sealed file, a few bytes more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// One item of the vault, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    /// The item's id.
    pub id: String,
    /// The item's name. Empty when it did not decrypt.
    pub name: String,
    /// What kind of item it is.
    #[serde(rename = "type")]
    pub item_type: VaultItemType,
    /// A second line for lists: a login's user name, a card's brand and last digits, an
    /// identity's name, an SSH key's fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    /// A login's URIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    /// Marked as a favorite.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The name of the folder the item is in. Absent for an item in none, and for one in
    /// a folder whose name did not decrypt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// The fields that hold a value, by the names [`Request::VaultGet`] takes them by:
    /// `username`, `uri`, `password`, `totp`, `notes` and so on, then the names of the
    /// custom fields, in order. Only whether a value is there, never the value. `None`
    /// from a daemon older than the field: it says nothing about which fields are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filled_fields: Option<Vec<String>>,
    /// Every custom field of the item, filled or not, in order: its name and its kind,
    /// never its value. `None` from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<Vec<VaultFieldSummary>>,
    /// Why the edit of the item's type ([`Request::VaultEditLogin`], `VaultEditNote`,
    /// `VaultEditCard`, `VaultEditIdentity` or `VaultEditSshKey`) would refuse the item, in
    /// the words of that refusal; for a type no request edits, the login edit's refusal.
    /// `None` when it would not refuse, and from a daemon older than the field, which says
    /// nothing either way. A daemon from before the note, card and identity edits gave the
    /// login edit's refusal for every type, and one from before the SSH key edit gave an SSH
    /// key the login edit's refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_refusal: Option<String>,
    /// Why [`Request::VaultTrash`] would refuse the item; `None` as for `edit_refusal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_refusal: Option<String>,
    /// A card's fields that are not secrets, for a form to start from. `None` for
    /// another kind, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<VaultListedCard>,
    /// An identity's fields that are not secrets, as `card` is for a card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<VaultListedIdentity>,
    /// The item asks for the master password again before a secret of it is shown,
    /// copied or changed. Absent when it does not, and from an older daemon.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reprompt: bool,
    /// The organization hides the item's password, hidden fields and password history
    /// from this member, and `vault-get` refuses them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub password_hidden: bool,
    /// The files attached to the item, which [`Request::VaultAttachmentGet`] releases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<VaultAttachment>,
}

/// The fields of a card a listing carries: never the number or the code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultListedCard {
    /// The cardholder's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    /// The brand, as stored: `Visa`, `Mastercard`, `Amex` and so on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// The expiry month, as stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    /// The expiry year, as stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
}

/// The fields of an identity a listing carries, by the names of
/// [`VaultIdentityFields`]: never the social security, passport or licence numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultListedIdentity {
    /// Title.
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
    /// User name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Company.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    /// Email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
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
}

impl VaultListedIdentity {
    /// Each field by its name in [`VaultIdentityFields::named`], with its value when set.
    #[must_use]
    pub fn named(&self) -> [(&'static str, Option<&str>); 15] {
        [
            ("title", self.title.as_deref()),
            ("first_name", self.first_name.as_deref()),
            ("middle_name", self.middle_name.as_deref()),
            ("last_name", self.last_name.as_deref()),
            ("username", self.username.as_deref()),
            ("company", self.company.as_deref()),
            ("email", self.email.as_deref()),
            ("phone", self.phone.as_deref()),
            ("address1", self.address1.as_deref()),
            ("address2", self.address2.as_deref()),
            ("address3", self.address3.as_deref()),
            ("city", self.city.as_deref()),
            ("state", self.state.as_deref()),
            ("postal_code", self.postal_code.as_deref()),
            ("country", self.country.as_deref()),
        ]
    }
}

/// One custom field of a listed item: what it is called and what kind it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFieldSummary {
    /// The field's name.
    pub name: String,
    /// Its kind.
    pub kind: VaultFieldKind,
}

/// The kinds of custom fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultFieldKind {
    /// Shown text.
    Text,
    /// Text that clients show only on request.
    Hidden,
    /// A checkbox: `true` or `false`.
    Boolean,
    /// Shows another field of the item and holds no value of its own. Listed only: a
    /// write cannot make one or set one.
    Linked,
    /// A kind this version does not know.
    #[serde(other)]
    Other,
}

/// The kinds of vault items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultItemType {
    /// A login: user name, password, URIs, TOTP.
    Login,
    /// Notes only.
    SecureNote,
    /// A payment card.
    Card,
    /// A person's details.
    Identity,
    /// An SSH key.
    SshKey,
    /// A bank account.
    BankAccount,
    /// A driver's licence.
    DriversLicense,
    /// A passport.
    Passport,
    /// A kind this version does not know.
    #[serde(other)]
    Other,
}

/// What Git says about the credential it wants, for [`Request::VaultCredential`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCredentialQuery {
    /// `https`, `http`, `smtp` and the like.
    pub protocol: String,
    /// The host, with `:port` when the address named one.
    pub host: String,
    /// The path, when Git is configured to send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The user name, when the address or the configuration already has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// A login's credential, as [`Request::VaultCredential`] released it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCredential {
    /// The item's name.
    pub item: String,
    /// The item's id.
    pub item_id: String,
    /// The login's user name, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The password.
    pub password: SecretText,
}

/// The most characters the name of a browser profile has.
pub const MAX_BROWSER_PROFILE_CHARS: usize = 64;

/// The [`ControlError::reason`] of a browser request by a profile that is not paired.
pub const BROWSER_NOT_PAIRED_REASON: &str = "browser-not-paired";

/// What a browser profile signs starts with this and a zero byte. The bytes of the
/// connection's [`Response::BrowserChallenge`] follow.
pub const BROWSER_PROOF_CONTEXT: &str = "chaveiro browser extension v1";

/// Shows that the client holds the key of a browser profile: an ECDSA P-256 key the
/// extension made, whose private half its scripts cannot read out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProof {
    /// The public key, in Base64: the 65 bytes of an uncompressed point, which `WebCrypto`
    /// exports as `raw`.
    pub public_key: String,
    /// The signature over [`BROWSER_PROOF_CONTEXT`], a zero byte and the challenge, with
    /// SHA-256, in Base64: the 64 bytes of `r` and `s`, which `WebCrypto` returns.
    pub signature: String,
}

/// A browser profile paired with a vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProfile {
    /// What the user calls it.
    pub name: String,
    /// The `SHA256:` fingerprint of its public key.
    pub fingerprint: String,
    /// When it was paired, in seconds since the Unix epoch.
    pub paired_at: u64,
}

/// A login that belongs to a page: enough to pick one, and never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserLogin {
    /// The item's id, for [`Request::BrowserFill`].
    pub id: String,
    /// The item's name.
    pub name: String,
    /// Its user name, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// The [`ControlError::reason`] of a [`Request::VaultCredential`] or a
/// [`Request::BrowserFill`] no login matches.
pub const NO_LOGIN_REASON: &str = "no-login";

/// The most fields one [`Request::VaultRun`] may name: more would not be read in a dialog.
pub const MAX_RUN_FIELDS: usize = 32;

/// One field a [`Request::VaultRun`] asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRunField {
    /// The item, named as [`Request::VaultGet`] names one.
    pub item: String,
    /// The field, named as [`Request::VaultGet`] names one.
    pub field: String,
    /// The environment variable the program gets the value in, for the dialog.
    pub variable: String,
}

/// One field of an item, as [`Request::VaultGet`] released it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFieldValue {
    /// The item's name.
    pub item: String,
    /// The item's id.
    pub item_id: String,
    /// The field, as the daemon names it: `password`, `totp`, or a custom field's name.
    pub field: String,
    /// The value. For `totp`, the current code.
    pub value: SecretText,
    /// For `totp`: how many seconds the code stays valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_remaining: Option<u32>,
}

/// A collection of an organization, for [`Response::VaultCollections`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCollection {
    /// Its id.
    pub id: String,
    /// Its name; empty when it did not decrypt.
    pub name: String,
    /// Its organization's id.
    pub organization_id: String,
    /// Its organization's name, as the server sends it.
    pub organization: String,
}

/// A folder of a vault, for [`Response::VaultFolders`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolder {
    /// The folder's path: the names of the groups from just below the root group, with `/`
    /// between them. For a folder in the recycle bin (`trashed`), the path below the
    /// recycle bin, which is not named in it: a folder `Old` the bin holds is `Old`.
    pub path: String,
    /// How many items are in the folder and the folders under it.
    pub items: u32,
    /// The folder is in the recycle bin: only a restore names it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trashed: bool,
}

/// Answer to [`Request::VaultFolderRename`], [`Request::VaultFolderMove`],
/// [`Request::VaultFolderRemove`] and [`Request::VaultFolderRestore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolderWritten {
    /// The folder's path before the write, as [`VaultFolder::path`] gives it.
    pub folder: String,
    /// Where it is now: its new path, or for a removal that went to the recycle bin its path
    /// there, below the bin. Absent when the removal deleted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_at: Option<String>,
    /// How many items were in it and the folders under it: what a removal took with it.
    pub items: u32,
    /// The write deleted the folder for good: the database has no recycle bin turned on, so
    /// a restore cannot bring it back.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deleted_for_good: bool,
    /// The write deleted an account's folder: its items are still there, in no folder.
    #[serde(default, skip_serializing_if = "is_false")]
    pub items_kept: bool,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// Answer to [`Request::VaultTrashEmpty`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTrashEmptied {
    /// How many items were deleted, those in the folders of the bin included.
    pub items: u32,
    /// How many folders were deleted, those in the folders of the bin included.
    pub folders: u32,
    /// How many items stay in the trash of a server account because they cannot be deleted
    /// from here: those of an organization.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left: u32,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// Answer to [`Request::VaultHistory`]: what the earlier versions of an item differ in. A
/// value never travels in it, so that a list shows no old password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHistory {
    /// The item's id.
    pub id: String,
    /// The item's name.
    pub item: String,
    /// The versions, oldest first. Empty for an item that was never changed.
    pub versions: Vec<VaultHistoryVersion>,
}

/// One earlier version of an item, for [`VaultHistory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHistoryVersion {
    /// What a request names it by: 1 for the oldest. A version goes on keeping its number
    /// as the item is changed, since a new one comes last; a removal renumbers the ones
    /// after it.
    pub number: u32,
    /// When it was saved, RFC 3339 in UTC; absent when the file does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<String>,
    /// What it differs from the item in as it is now, in the order of the item's fields.
    /// Empty for a version equal to the item.
    pub differs: Vec<VaultHistoryField>,
}

/// A part of an item that an earlier version holds otherwise, for [`VaultHistoryVersion`]:
/// the part, never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "field", rename_all = "kebab-case")]
pub enum VaultHistoryField {
    /// The item's name.
    Title,
    /// The user name.
    UserName,
    /// The password.
    Password,
    /// The address.
    Url,
    /// The notes.
    Notes,
    /// A custom field, by its name.
    Custom {
        /// The field's name.
        name: String,
    },
    /// An attachment, by its name: present in one and not the other, or with other bytes.
    Attachment {
        /// The attachment's name.
        name: String,
    },
    /// The tags.
    Tags,
    /// Something else of the entry, such as its icon, colours, expiry or auto-type. Also what
    /// a newer daemon names that this one does not know.
    #[serde(other)]
    Other,
}

/// Answer to [`Request::VaultHistoryRestore`] and [`Request::VaultHistoryRemove`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHistoryWritten {
    /// The item's name.
    pub item: String,
    /// The version restored or removed; absent when a removal took every one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u32>,
    /// How many versions a removal deleted; 0 for a restore.
    pub removed: u32,
    /// How many versions the item has now.
    pub versions: u32,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

#[cfg(test)]
mod tests;
