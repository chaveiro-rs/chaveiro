// SPDX-License-Identifier: GPL-3.0-or-later

//! An identity item to write, and its encryption into the fields of a cipher request.
//!
//! `identity` holds the 18 fields of the official clients, in their order (`bitwarden/
//! clients` `libs/common/src/vault/models/api/identity.api.ts`): `title`, `firstName`,
//! `middleName`, `lastName`, `address1`, `address2`, `address3`, `city`, `state`,
//! `postalCode`, `country`, `company`, `email`, `phone`, `ssn`, `username`,
//! `passportNumber`, `licenseNumber`. Every one is an EncString (`domain/identity.ts`;
//! `request/cipher.request.ts`, `case CipherType.Identity`), and the SDK has the same set
//! (`bitwarden/sdk-internal` `crates/bitwarden-vault/src/cipher/identity.rs`, `Identity`).

use std::fmt;

use rand_core::CryptoRng;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::login::{CustomField, encrypt_common};
use crate::crypto::CryptoError;
use crate::crypto::cipher::encrypt_optional;
use crate::crypto::keys::SymmetricKey;

/// The content of an identity item to create, or to replace an existing one's with.
///
/// The social security, passport and licence numbers, the notes and hidden fields are
/// wiped on drop and left out of `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IdentityItem {
    /// The item name; must not be empty.
    pub name: String,
    /// Notes.
    pub notes: Option<Zeroizing<String>>,
    /// `Mr`, `Ms`, `Dr` and the like.
    pub title: Option<String>,
    /// First name.
    pub first_name: Option<String>,
    /// Middle name.
    pub middle_name: Option<String>,
    /// Last name.
    pub last_name: Option<String>,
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
    /// Company.
    pub company: Option<String>,
    /// Email address.
    pub email: Option<String>,
    /// Phone number.
    pub phone: Option<String>,
    /// Social security number.
    pub ssn: Option<Zeroizing<String>>,
    /// User name.
    pub username: Option<String>,
    /// Passport number.
    pub passport_number: Option<Zeroizing<String>>,
    /// Driver's licence number.
    pub license_number: Option<Zeroizing<String>>,
    /// Custom fields, in order.
    pub fields: Vec<CustomField>,
    /// Shown among the favorites.
    pub favorite: bool,
    /// The folder, one of [`super::Vault::folders`]; `None` for no folder.
    pub folder_id: Option<String>,
}

impl IdentityItem {
    /// Each field of `identity`, by its key on the wire, in the clients' order. The values
    /// borrow from `self`, the secrets among them.
    #[must_use]
    pub fn wire_fields(&self) -> [(&'static str, Option<&str>); 18] {
        fn plain(value: &Option<String>) -> Option<&str> {
            value.as_deref()
        }
        fn secret(value: &Option<Zeroizing<String>>) -> Option<&str> {
            value.as_deref().map(String::as_str)
        }
        [
            ("title", plain(&self.title)),
            ("firstName", plain(&self.first_name)),
            ("middleName", plain(&self.middle_name)),
            ("lastName", plain(&self.last_name)),
            ("address1", plain(&self.address1)),
            ("address2", plain(&self.address2)),
            ("address3", plain(&self.address3)),
            ("city", plain(&self.city)),
            ("state", plain(&self.state)),
            ("postalCode", plain(&self.postal_code)),
            ("country", plain(&self.country)),
            ("company", plain(&self.company)),
            ("email", plain(&self.email)),
            ("phone", plain(&self.phone)),
            ("ssn", secret(&self.ssn)),
            ("username", plain(&self.username)),
            ("passportNumber", secret(&self.passport_number)),
            ("licenseNumber", secret(&self.license_number)),
        ]
    }
}

impl fmt::Debug for IdentityItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |value: &Option<Zeroizing<String>>| value.as_ref().map(|_| "<redacted>");
        f.debug_struct("IdentityItem")
            .field("name", &self.name)
            .field("notes", &redacted(&self.notes))
            .field("title", &self.title)
            .field("first_name", &self.first_name)
            .field("middle_name", &self.middle_name)
            .field("last_name", &self.last_name)
            .field("address1", &self.address1)
            .field("address2", &self.address2)
            .field("address3", &self.address3)
            .field("city", &self.city)
            .field("state", &self.state)
            .field("postal_code", &self.postal_code)
            .field("country", &self.country)
            .field("company", &self.company)
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("ssn", &redacted(&self.ssn))
            .field("username", &self.username)
            .field("passport_number", &redacted(&self.passport_number))
            .field("license_number", &redacted(&self.license_number))
            .field("fields", &self.fields)
            .field("favorite", &self.favorite)
            .field("folder_id", &self.folder_id)
            .finish()
    }
}

/// The encrypted parts of a cipher request for `item`: `name`, `notes`, `fields` and
/// `identity`, every text an EncString under `key`, the item key; an absent value is
/// `null`.
pub(crate) fn encrypt_identity(
    item: &IdentityItem,
    key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> Result<Map<String, Value>, CryptoError> {
    let notes = item.notes.as_deref().map(String::as_str);
    let mut body = encrypt_common(&item.name, notes, &item.fields, key, rng)?;
    let mut identity = Map::new();
    for (name, value) in item.wire_fields() {
        identity.insert(name.into(), encrypt_optional(key, value, rng)?);
    }
    body.insert("identity".into(), Value::Object(identity));
    Ok(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::cipher::decrypt_field;
    use crate::crypto::test_rng::HashRng;

    pub(crate) const SSN: &str = "123-45-6789";
    pub(crate) const PASSPORT: &str = "P9876543";
    pub(crate) const LICENCE: &str = "D1234-5678";

    /// An identity with every field set, each to a value no other field has.
    pub(crate) fn sample_identity() -> IdentityItem {
        let plain = |text: &str| Some(text.to_owned());
        let secret = |text: &str| Some(Zeroizing::new(text.to_owned()));
        IdentityItem {
            name: "Ana at home".into(),
            notes: secret("identity notes"),
            title: plain("Dr"),
            first_name: plain("Ana"),
            middle_name: plain("Maria"),
            last_name: plain("Silva"),
            address1: plain("1 Main Street"),
            address2: plain("Flat 2"),
            address3: plain("Back door"),
            city: plain("Lisbon"),
            state: plain("Lisboa"),
            postal_code: plain("1000-001"),
            country: plain("PT"),
            company: plain("Acme"),
            email: plain("ana@example.com"),
            phone: plain("+351 210 000 000"),
            ssn: secret(SSN),
            username: plain("ana.silva"),
            passport_number: secret(PASSPORT),
            license_number: secret(LICENCE),
            fields: Vec::new(),
            favorite: false,
            folder_id: None,
        }
    }

    #[test]
    fn every_identity_field_is_an_enc_string() {
        let mut rng = HashRng::new(41);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let item = sample_identity();
        let body = Value::Object(encrypt_identity(&item, &key, &mut rng).unwrap());
        let identity = body["identity"].as_object().unwrap();
        let keys: Vec<&str> = identity.keys().map(String::as_str).collect();
        assert_eq!(keys.len(), 18, "(identity): expected 18 keys | received: {keys:?}");
        for (name, value) in item.wire_fields() {
            let stored = identity[name].as_str().unwrap();
            assert!(!stored.contains(value.unwrap()), "(identity {name}): expected no plaintext");
            assert_eq!(decrypt_field(&key, stored).unwrap().as_str(), value.unwrap(), "{name}");
        }
    }

    #[test]
    fn an_absent_identity_value_is_null_and_debug_hides_the_secrets() {
        let mut rng = HashRng::new(42);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let bare = IdentityItem { name: "Bare".into(), ..IdentityItem::default() };
        let body = Value::Object(encrypt_identity(&bare, &key, &mut rng).unwrap());
        assert!(body["identity"].as_object().unwrap().values().all(Value::is_null), "{body}");
        let debug = format!("{:?}", sample_identity());
        for secret in [SSN, PASSPORT, LICENCE, "identity notes"] {
            assert!(!debug.contains(secret), "(debug): expected no {secret:?} | {debug}");
        }
        assert!(debug.contains("ana@example.com"), "{debug}");
    }
}
