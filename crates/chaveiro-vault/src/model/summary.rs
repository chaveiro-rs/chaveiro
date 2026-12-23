// SPDX-License-Identifier: GPL-3.0-or-later

//! What a decrypted item looks like before any secret is revealed.

use std::fmt;

use chaveiro_core::policy::KeyPolicy;
pub use chaveiro_core::vault_item::{FieldKind, FieldSummary, ItemType, SecretField};
use zeroize::Zeroizing;

use super::login::UriMatch;

/// How an item is stored on the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemFormat {
    /// Each field is its own EncString.
    FieldLevel,
    /// Everything is in one sealed blob (newer personal items on new-format accounts).
    SealedBlob,
}

/// How much of an item could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readability {
    /// Everything read.
    Full,
    /// Some fields did not decrypt; the rest are listed.
    Partial {
        /// One line per field that failed.
        reasons: Vec<String>,
    },
    /// The item could not be read at all, or has a type this client does not know.
    Unsupported {
        /// Why.
        reason: String,
    },
}

/// The non-secret parts of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardSummary {
    /// The brand, as the user typed it.
    pub brand: Option<String>,
    /// The last four digits of the number.
    pub last_four: Option<String>,
    /// The cardholder's name.
    pub cardholder_name: Option<String>,
    /// The expiry month, as stored: `1` to `12` from the official clients.
    pub exp_month: Option<String>,
    /// The expiry year, as stored.
    pub exp_year: Option<String>,
}

/// The non-secret parts of an identity: every field but the social security, passport
/// and licence numbers, which have no place here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentitySummary {
    /// Title: Mr, Mrs, Ms, Mx or Dr from the official clients.
    pub title: Option<String>,
    /// First name.
    pub first_name: Option<String>,
    /// Middle name.
    pub middle_name: Option<String>,
    /// Last name.
    pub last_name: Option<String>,
    /// User name.
    pub username: Option<String>,
    /// Company.
    pub company: Option<String>,
    /// Email address.
    pub email: Option<String>,
    /// Phone number.
    pub phone: Option<String>,
    /// First address line.
    pub address1: Option<String>,
    /// Second address line.
    pub address2: Option<String>,
    /// Third address line.
    pub address3: Option<String>,
    /// City or town.
    pub city: Option<String>,
    /// State or province.
    pub state: Option<String>,
    /// Postal code.
    pub postal_code: Option<String>,
    /// Country.
    pub country: Option<String>,
}

/// The non-secret parts of an SSH key item, and its policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeySummary {
    /// The public key line, `<algorithm> <base64> [comment]`, when present and well
    /// formed.
    pub public_key: Option<String>,
    /// `SHA256:<base64>`, when present and well formed.
    pub fingerprint: Option<String>,
    /// The policy: [`KeyPolicy::vault_default`] with the item's `chaveiro.*` fields
    /// applied. Synced fields may loosen the default; local configuration can only
    /// tighten it later. An invalid, contradictory or undecryptable field makes the
    /// setting it may concern stricter than the default, with a warning.
    ///
    /// This policy is only as trustworthy as the server: in a field-level item the server
    /// can delete a field without detection, which returns that setting to the default.
    /// The local configuration is the authority.
    pub policy: KeyPolicy,
    /// The `chaveiro.*` fields as stored (name, value), for display.
    pub policy_fields: Vec<(String, String)>,
    /// The SSH certificate line from the `chaveiro.certificate` custom field, when the item
    /// has one. As stored: not parsed or checked here. The first such field counts; a second
    /// one adds a warning.
    pub certificate: Option<String>,
    /// The item belongs to an organization. Anyone with the organization key can write its
    /// fields, so they can only make [`Self::policy`] stricter than the default, never
    /// looser. A UI should show where the key comes from.
    pub organization_owned: bool,
}

/// An item with its non-secret text decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ItemSummary {
    /// Item id.
    pub id: String,
    /// The owning organization, for shared items.
    pub organization_id: Option<String>,
    /// The folder, for personal items in one.
    pub folder_id: Option<String>,
    /// Collections of an organization item.
    pub collection_ids: Vec<String>,
    /// The kind of item.
    pub item_type: ItemType,
    /// The name; empty when it did not decrypt.
    pub name: String,
    /// A second line for lists: the login's username, the card's brand and last digits,
    /// the identity's name, the SSH key's fingerprint.
    pub subtitle: Option<String>,
    /// A login's URIs.
    pub uris: Vec<String>,
    /// The match setting of each of [`ItemSummary::uris`], in the same order; `None` for the
    /// user's default. Empty when the source has no such setting.
    pub uri_matches: Vec<Option<UriMatch>>,
    /// Marked as favorite.
    pub favorite: bool,
    /// Last change, as the server wrote it (RFC 3339).
    pub revision_date: Option<String>,
    /// In the trash.
    pub deleted: bool,
    /// Archived.
    pub archived: bool,
    /// A login with a password.
    pub has_password: bool,
    /// A login with a TOTP secret.
    pub has_totp: bool,
    /// The secrets that hold a value, custom fields included, in [`SecretField::ALL`]
    /// order and then by index. Read from whether a value is stored, without decrypting
    /// it: a value that decrypts to empty text counts, though a client rarely stores one.
    pub stored_secrets: Vec<SecretField>,
    /// Card details, for cards.
    pub card: Option<CardSummary>,
    /// The non-secret fields, for identities.
    pub identity: Option<IdentitySummary>,
    /// Key details and policy, for SSH keys.
    pub ssh_key: Option<SshKeySummary>,
    /// Custom fields, in order; [`SecretField::CustomField`] takes the index.
    pub fields: Vec<FieldSummary>,
    /// How the item is stored.
    pub format: ItemFormat,
    /// How much could be read.
    pub readability: Readability,
    /// Problems that did not stop reading: a policy field that did not parse, a public key
    /// line that is not well formed.
    pub warnings: Vec<String>,
}

/// A TOTP code and how long it stays valid.
pub struct TotpCode {
    /// The code.
    pub code: Zeroizing<String>,
    /// Seconds until the next code.
    pub seconds_remaining: u32,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"<redacted>")
            .field("seconds_remaining", &self.seconds_remaining)
            .finish()
    }
}

/// A folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// Folder id.
    pub id: String,
    /// The name; empty when it did not decrypt.
    pub name: String,
}

/// An organization collection this account can see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    /// Collection id.
    pub id: String,
    /// The organization.
    pub organization_id: Option<String>,
    /// The name; empty when it did not decrypt.
    pub name: String,
    /// Whether this member may add items to it: the server said it is not read-only.
    pub writable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_not_printed_by_debug() {
        let code = TotpCode { code: Zeroizing::new("123456".into()), seconds_remaining: 7 };
        assert_eq!(format!("{code:?}"), "TotpCode { code: \"<redacted>\", seconds_remaining: 7 }");
    }
}
