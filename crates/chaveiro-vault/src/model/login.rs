// SPDX-License-Identifier: GPL-3.0-or-later

//! A login item to write, and its encryption into the fields of a cipher request.
//!
//! The JSON shape follows the official clients' `CipherRequest` (`libs/common/src/vault/
//! models/request/cipher.request.ts` in `bitwarden/clients`) and the `LoginUri` encryption
//! of the SDK (`crates/bitwarden-vault/src/cipher/login.rs` in `bitwarden/sdk-internal`):
//! every text is a field-level EncString, and each URI carries `uriChecksum`, the
//! EncString of base64(SHA-256(uri)). Clients drop a URI whose checksum does not match,
//! so it is not optional.

use std::fmt;

use rand_core::CryptoRng;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::CryptoError;
use crate::crypto::cipher::encrypt_optional;
use crate::crypto::encoding::b64_encode;
use crate::crypto::keys::SymmetricKey;

/// How a client matches a login URI against a page; `null` on the wire means the user's
/// default setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriMatch {
    /// 0: same base domain.
    Domain,
    /// 1: same host and port.
    Host,
    /// 2: the page URL starts with the URI.
    StartsWith,
    /// 3: the same URL.
    Exact,
    /// 4: the URI is a regular expression.
    RegularExpression,
    /// 5: never matched.
    Never,
}

impl UriMatch {
    /// The number on the wire.
    #[must_use]
    pub fn wire_number(self) -> u8 {
        match self {
            Self::Domain => 0,
            Self::Host => 1,
            Self::StartsWith => 2,
            Self::Exact => 3,
            Self::RegularExpression => 4,
            Self::Never => 5,
        }
    }

    /// The match type with wire number `number`; `None` for a number this client does not
    /// know.
    #[must_use]
    pub fn from_wire(number: i64) -> Option<Self> {
        match number {
            0 => Some(Self::Domain),
            1 => Some(Self::Host),
            2 => Some(Self::StartsWith),
            3 => Some(Self::Exact),
            4 => Some(Self::RegularExpression),
            5 => Some(Self::Never),
            _ => None,
        }
    }
}

/// One URI of a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginUri {
    /// The URI; `None` for an entry stored without one, which an edit keeps as it is.
    pub uri: Option<String>,
    /// How to match it; `None` for the user's default.
    pub match_type: Option<UriMatch>,
}

impl LoginUri {
    /// `uri`, matched as the user's default.
    #[must_use]
    pub fn new(uri: impl Into<String>) -> Self {
        Self { uri: Some(uri.into()), match_type: None }
    }
}

/// The value of a custom field, which also sets its type. A `None` value is stored as
/// `null`, which clients show as an empty field; it is kept apart from an empty text so
/// an edit writes back what it read.
#[derive(Clone, PartialEq, Eq)]
pub enum CustomValue {
    /// Type 0: shown text.
    Text(Option<String>),
    /// Type 1: hidden text.
    Hidden(Option<Zeroizing<String>>),
    /// Type 2: a checkbox, stored as `"true"` or `"false"`.
    Boolean(Option<bool>),
    /// Type 3: a field that shows another field of the item, by its `linkedId` (100 is a
    /// login's username, 101 its password). It holds no value of its own.
    Linked(Option<u32>),
}

impl fmt::Debug for CustomValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.debug_tuple("Text").field(text).finish(),
            Self::Hidden(None) => f.write_str("Hidden(None)"),
            Self::Hidden(Some(_)) => f.write_str("Hidden(<redacted>)"),
            Self::Boolean(flag) => f.debug_tuple("Boolean").field(flag).finish(),
            Self::Linked(id) => f.debug_tuple("Linked").field(id).finish(),
        }
    }
}

/// A custom field of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomField {
    /// The field's name; `None` for a field stored without one.
    pub name: Option<String>,
    /// Its value and type.
    pub value: CustomValue,
}

impl CustomField {
    /// A shown text field.
    #[must_use]
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self { name: Some(name.into()), value: CustomValue::Text(Some(value.into())) }
    }

    /// A hidden text field.
    #[must_use]
    pub fn hidden(name: impl Into<String>, value: Zeroizing<String>) -> Self {
        Self { name: Some(name.into()), value: CustomValue::Hidden(Some(value)) }
    }

    /// A checkbox.
    #[must_use]
    pub fn boolean(name: impl Into<String>, value: bool) -> Self {
        Self { name: Some(name.into()), value: CustomValue::Boolean(Some(value)) }
    }

    /// Whether the field is named `name`.
    #[must_use]
    pub fn is_named(&self, name: &str) -> bool {
        self.name.as_deref() == Some(name)
    }
}

/// The content of a login item to create, or to replace an existing one's with.
///
/// The secrets (password, TOTP secret, notes, hidden fields) are wiped on drop and left
/// out of `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LoginItem {
    /// The item name; must not be empty.
    pub name: String,
    /// Notes.
    pub notes: Option<Zeroizing<String>>,
    /// The username.
    pub username: Option<String>,
    /// The password.
    pub password: Option<Zeroizing<String>>,
    /// The TOTP secret or `otpauth://` URI.
    pub totp: Option<Zeroizing<String>>,
    /// The URIs, in order.
    pub uris: Vec<LoginUri>,
    /// Custom fields, in order.
    pub fields: Vec<CustomField>,
    /// Shown among the favorites.
    pub favorite: bool,
    /// The folder, one of [`super::Vault::folders`]; `None` for no folder.
    pub folder_id: Option<String>,
}

impl fmt::Debug for LoginItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |value: &Option<Zeroizing<String>>| value.as_ref().map(|_| "<redacted>");
        f.debug_struct("LoginItem")
            .field("name", &self.name)
            .field("notes", &redacted(&self.notes))
            .field("username", &self.username)
            .field("password", &redacted(&self.password))
            .field("totp", &redacted(&self.totp))
            .field("uris", &self.uris)
            .field("fields", &self.fields)
            .field("favorite", &self.favorite)
            .field("folder_id", &self.folder_id)
            .finish()
    }
}

/// The encrypted parts of a cipher request for `item`: `name`, `notes`, `fields` and
/// `login` (without the passkeys and settings an update carries over), every text an
/// EncString under `key`, the item key.
pub(crate) fn encrypt_login(
    item: &LoginItem,
    key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> Result<Map<String, Value>, CryptoError> {
    let mut body = encrypt_common(
        &item.name,
        item.notes.as_deref().map(String::as_str),
        &item.fields,
        key,
        rng,
    )?;
    let mut optional = |text: Option<&str>| encrypt_optional(key, text, rng);
    let username = optional(item.username.as_deref())?;
    let password = optional(item.password.as_deref().map(String::as_str))?;
    let totp = optional(item.totp.as_deref().map(String::as_str))?;
    let mut uris = Vec::with_capacity(item.uris.len());
    for uri in &item.uris {
        // No URI, no checksum: there is nothing for a client to check.
        let checksum = uri.uri.as_ref().map(|text| b64_encode(&Sha256::digest(text.as_bytes())));
        uris.push(json!({
            "uri": optional(uri.uri.as_deref())?,
            "uriChecksum": optional(checksum.as_deref())?,
            "match": uri.match_type.map(UriMatch::wire_number),
        }));
    }
    body.insert(
        "login".into(),
        json!({"username": username, "password": password, "totp": totp, "uris": uris}),
    );
    Ok(body)
}

/// The parts of a cipher request every item type has: `name`, `notes` and `fields`, each
/// text an EncString under `key`, the item key.
pub(crate) fn encrypt_common(
    name: &str,
    notes: Option<&str>,
    custom_fields: &[CustomField],
    key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> Result<Map<String, Value>, CryptoError> {
    let mut optional = |text: Option<&str>| encrypt_optional(key, text, rng);
    let name = optional(Some(name))?;
    let notes = optional(notes)?;
    let mut fields = Vec::with_capacity(custom_fields.len());
    for field in custom_fields {
        let (kind, value, linked) = match &field.value {
            CustomValue::Text(text) => (0, optional(text.as_deref())?, None),
            CustomValue::Hidden(text) => (1, optional(text.as_deref().map(String::as_str))?, None),
            CustomValue::Boolean(flag) => {
                (2, optional(flag.map(|flag| if flag { "true" } else { "false" }))?, None)
            }
            CustomValue::Linked(id) => (3, Value::Null, *id),
        };
        fields.push(json!({
            "type": kind,
            "name": optional(field.name.as_deref())?,
            "value": value,
            "linkedId": linked,
        }));
    }
    let mut body = Map::new();
    body.insert("name".into(), name);
    body.insert("notes".into(), notes);
    body.insert("fields".into(), Value::Array(fields));
    Ok(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::cipher::decrypt_field;
    use crate::crypto::test_rng::HashRng;

    pub(crate) fn sample_login() -> LoginItem {
        LoginItem {
            name: "Mail account".into(),
            notes: Some(Zeroizing::new("note text".into())),
            username: Some("ana.user".into()),
            password: Some(Zeroizing::new("hunter2-secret".into())),
            totp: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".into())),
            uris: vec![LoginUri {
                uri: Some("https://mail.example".into()),
                match_type: Some(UriMatch::Host),
            }],
            fields: vec![
                CustomField::hidden("pin", Zeroizing::new("pin-43210987".into())),
                CustomField::text("region-name", "eu"),
                CustomField::boolean("admin", true),
            ],
            favorite: true,
            folder_id: None,
        }
    }

    fn text(key: &SymmetricKey, value: &Value) -> String {
        decrypt_field(key, value.as_str().unwrap()).unwrap().to_string()
    }

    #[test]
    fn every_text_is_an_enc_string_that_decrypts_under_the_key() {
        let mut rng = HashRng::new(11);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let body = Value::Object(encrypt_login(&sample_login(), &key, &mut rng).unwrap());
        let serialized = body.to_string();
        for plain in [
            "Mail account",
            "note text",
            "ana.user",
            "hunter2-secret",
            "JBSWY3DPEHPK3PXP",
            "mail.example",
            "pin-43210987",
            "region-name",
        ] {
            assert!(
                !serialized.contains(plain),
                "(request body): expected no plaintext | received: {plain:?} in it"
            );
        }
        assert_eq!(text(&key, &body["name"]), "Mail account");
        assert_eq!(text(&key, &body["notes"]), "note text");
        assert_eq!(text(&key, &body["login"]["username"]), "ana.user");
        assert_eq!(text(&key, &body["login"]["password"]), "hunter2-secret");
        assert_eq!(text(&key, &body["login"]["totp"]), "JBSWY3DPEHPK3PXP");
        let uri = &body["login"]["uris"][0];
        assert_eq!(text(&key, &uri["uri"]), "https://mail.example");
        assert_eq!(uri["match"], 1);
        // base64(SHA-256("https://mail.example")), as the SDK computes it.
        let expected = b64_encode(&Sha256::digest(b"https://mail.example"));
        assert_eq!(text(&key, &uri["uriChecksum"]), expected);
        let kinds: Vec<i64> = body["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["type"].as_i64().unwrap())
            .collect();
        assert_eq!(kinds, [1, 0, 2]);
        assert_eq!(text(&key, &body["fields"][0]["value"]), "pin-43210987");
        assert_eq!(text(&key, &body["fields"][2]["value"]), "true");
        assert_eq!(text(&key, &body["fields"][1]["name"]), "region-name");
    }

    #[test]
    fn absent_values_are_null_and_debug_hides_secrets() {
        let mut rng = HashRng::new(12);
        let key = SymmetricKey::generate_xaes256_gcm(&mut rng);
        let item = LoginItem { name: "Bare".into(), ..LoginItem::default() };
        let body = Value::Object(encrypt_login(&item, &key, &mut rng).unwrap());
        assert!(body["notes"].is_null() && body["login"]["password"].is_null());
        assert!(body["name"].as_str().unwrap().starts_with("7."), "XAES keys write type 7");
        let debug = format!("{:?}", sample_login());
        assert!(
            !debug.contains("hunter2")
                && !debug.contains("pin-43210987")
                && !debug.contains("note text"),
            "{debug}"
        );
        assert_eq!(UriMatch::Never.wire_number(), 5);
    }

    #[test]
    fn null_uris_names_and_values_stay_null_and_linked_fields_keep_their_link() {
        let mut rng = HashRng::new(13);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let item = LoginItem {
            name: "Odd".into(),
            uris: vec![LoginUri { uri: None, match_type: Some(UriMatch::Never) }],
            fields: vec![
                CustomField { name: None, value: CustomValue::Text(Some("v".into())) },
                CustomField { name: Some("blank".into()), value: CustomValue::Hidden(None) },
                CustomField { name: Some("unset".into()), value: CustomValue::Boolean(None) },
                CustomField { name: Some("user".into()), value: CustomValue::Linked(Some(100)) },
            ],
            ..LoginItem::default()
        };
        let body = Value::Object(encrypt_login(&item, &key, &mut rng).unwrap());
        let uri = &body["login"]["uris"][0];
        assert!(uri["uri"].is_null() && uri["uriChecksum"].is_null(), "{uri}");
        assert_eq!(uri["match"], 5);
        let fields = &body["fields"];
        assert!(fields[0]["name"].is_null(), "{}", fields[0]);
        assert_eq!(text(&key, &fields[0]["value"]), "v");
        assert!(fields[1]["value"].is_null() && fields[2]["value"].is_null(), "{fields}");
        assert_eq!(fields[3]["type"], 3);
        assert_eq!(fields[3]["linkedId"], 100);
        assert!(fields[3]["value"].is_null(), "{}", fields[3]);
        assert_eq!(text(&key, &fields[3]["name"]), "user");
        assert_eq!(format!("{:?}", CustomValue::Hidden(None)), "Hidden(None)");
        assert!(item.fields[3].is_named("user") && !item.fields[0].is_named(""));
        assert_eq!(LoginUri::new("https://a.example").uri.as_deref(), Some("https://a.example"));
    }

    #[test]
    fn match_types_read_back_from_their_wire_numbers() {
        for number in 0..=5 {
            let read = UriMatch::from_wire(number).map(UriMatch::wire_number);
            assert_eq!(read, u8::try_from(number).ok(), "(match {number}): expected a round trip");
        }
        assert_eq!(UriMatch::from_wire(6), None, "(match 6): expected an unknown type");
        assert_eq!(UriMatch::from_wire(-1), None, "(match -1): expected an unknown type");
    }
}
