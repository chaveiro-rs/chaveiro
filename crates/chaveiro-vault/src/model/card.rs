// SPDX-License-Identifier: GPL-3.0-or-later

//! A card item to write, and its encryption into the fields of a cipher request.
//!
//! `card` holds `cardholderName`, `brand`, `number`, `expMonth`, `expYear` and `code`, in
//! that order in the official clients (`bitwarden/clients` `libs/common/src/vault/models/
//! api/card.api.ts`), every one an EncString, the brand and the expiry included
//! (`domain/card.ts`; `request/cipher.request.ts`, `case CipherType.Card`). The SDK has the
//! same six (`bitwarden/sdk-internal` `crates/bitwarden-vault/src/cipher/card.rs`, `Card`),
//! and the official server types each as an `[EncryptedString]` (`CipherCardModel.cs`).

use std::fmt;

use rand_core::CryptoRng;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::login::{CustomField, encrypt_common};
use crate::crypto::CryptoError;
use crate::crypto::cipher::encrypt_optional;
use crate::crypto::keys::SymmetricKey;

/// The content of a card item to create, or to replace an existing one's with. Every
/// value is text as the clients store it: the expiry month as `3` or `03`, the year as
/// typed.
///
/// The number, the security code, the notes and hidden fields are wiped on drop and left
/// out of `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CardItem {
    /// The item name; must not be empty.
    pub name: String,
    /// Notes.
    pub notes: Option<Zeroizing<String>>,
    /// The name on the card.
    pub cardholder_name: Option<String>,
    /// The brand: `Visa`, `Mastercard` and so on, as the clients name them.
    pub brand: Option<String>,
    /// The card number.
    pub number: Option<Zeroizing<String>>,
    /// The expiry month.
    pub exp_month: Option<String>,
    /// The expiry year.
    pub exp_year: Option<String>,
    /// The security code.
    pub code: Option<Zeroizing<String>>,
    /// Custom fields, in order.
    pub fields: Vec<CustomField>,
    /// Shown among the favorites.
    pub favorite: bool,
    /// The folder, one of [`super::Vault::folders`]; `None` for no folder.
    pub folder_id: Option<String>,
}

impl fmt::Debug for CardItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |value: &Option<Zeroizing<String>>| value.as_ref().map(|_| "<redacted>");
        f.debug_struct("CardItem")
            .field("name", &self.name)
            .field("notes", &redacted(&self.notes))
            .field("cardholder_name", &self.cardholder_name)
            .field("brand", &self.brand)
            .field("number", &redacted(&self.number))
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("code", &redacted(&self.code))
            .field("fields", &self.fields)
            .field("favorite", &self.favorite)
            .field("folder_id", &self.folder_id)
            .finish()
    }
}

/// The encrypted parts of a cipher request for `item`: `name`, `notes`, `fields` and
/// `card`, every text an EncString under `key`, the item key; an absent value is `null`.
pub(crate) fn encrypt_card(
    item: &CardItem,
    key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> Result<Map<String, Value>, CryptoError> {
    let notes = item.notes.as_deref().map(String::as_str);
    let mut body = encrypt_common(&item.name, notes, &item.fields, key, rng)?;
    let mut optional = |text: Option<&str>| encrypt_optional(key, text, rng);
    let card = json!({
        "cardholderName": optional(item.cardholder_name.as_deref())?,
        "brand": optional(item.brand.as_deref())?,
        "number": optional(item.number.as_deref().map(String::as_str))?,
        "expMonth": optional(item.exp_month.as_deref())?,
        "expYear": optional(item.exp_year.as_deref())?,
        "code": optional(item.code.as_deref().map(String::as_str))?,
    });
    body.insert("card".into(), card);
    Ok(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::cipher::decrypt_field;
    use crate::crypto::test_rng::HashRng;

    pub(crate) const CARD_NUMBER: &str = "4111111111111111";
    pub(crate) const CARD_CODE: &str = "737";

    pub(crate) fn sample_card() -> CardItem {
        CardItem {
            name: "Visa".into(),
            notes: Some(Zeroizing::new("call the bank first".into())),
            cardholder_name: Some("Ana Silva".into()),
            brand: Some("Visa".into()),
            number: Some(Zeroizing::new(CARD_NUMBER.into())),
            exp_month: Some("3".into()),
            exp_year: Some("2031".into()),
            code: Some(Zeroizing::new(CARD_CODE.into())),
            fields: Vec::new(),
            favorite: false,
            folder_id: None,
        }
    }

    #[test]
    fn every_card_field_is_an_enc_string_under_the_item_key() {
        let mut rng = HashRng::new(31);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let body = Value::Object(encrypt_card(&sample_card(), &key, &mut rng).unwrap());
        let serialized = body.to_string();
        for plain in [CARD_NUMBER, "Ana Silva", "2031", "call the bank"] {
            assert!(
                !serialized.contains(plain),
                "(request body): expected no plaintext | received: {plain:?} in it"
            );
        }
        let text = |name: &str| decrypt_field(&key, body["card"][name].as_str().unwrap()).unwrap();
        let read: Vec<String> =
            ["cardholderName", "brand", "number", "expMonth", "expYear", "code"]
                .iter()
                .map(|name| text(name).to_string())
                .collect();
        assert_eq!(read, ["Ana Silva", "Visa", CARD_NUMBER, "3", "2031", CARD_CODE]);
    }

    #[test]
    fn an_absent_card_value_is_null_and_debug_hides_the_secrets() {
        let mut rng = HashRng::new(32);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let bare = CardItem { name: "Bare".into(), ..CardItem::default() };
        let body = Value::Object(encrypt_card(&bare, &key, &mut rng).unwrap());
        for name in ["cardholderName", "brand", "number", "expMonth", "expYear", "code"] {
            assert!(body["card"][name].is_null(), "(card {name}): expected null | {body}");
        }
        let debug = format!("{:?}", sample_card());
        assert!(!debug.contains(CARD_NUMBER) && !debug.contains(CARD_CODE), "{debug}");
        assert!(debug.contains("Ana Silva"), "(debug): expected the cardholder | {debug}");
    }
}
