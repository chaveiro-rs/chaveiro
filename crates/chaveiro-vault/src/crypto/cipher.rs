// SPDX-License-Identifier: GPL-3.0-or-later

//! Item ("cipher") keys, encrypted fields and sealed item blobs.
//!
//! An item's fields are encrypted under its own item key when the item has one (`key`),
//! else under the owner key: the organization key for organization items, the user key
//! otherwise. Newer personal items on V2 accounts instead carry everything in a sealed blob
//! in `data`; [`open_sealed_blob`] returns its content as JSON text.

use std::fmt;
use std::ops::Deref;

use rand_core::CryptoRng;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::CryptoError;
use super::cbor::{self, Value};
use super::cose::{self, ContentFormat, Encrypt0};
use super::enc_string::EncString;
use super::encoding::{b64_decode, hex_encode};
use super::keys::{SymmetricAlgorithm, SymmetricKey};
use super::primitives::{aes256_gcm_decrypt, unpad};

/// The key an item's fields are encrypted under.
#[derive(Debug)]
pub enum ItemKey<'a> {
    /// The item has no key of its own; fields are under the owner key.
    Owner(&'a SymmetricKey),
    /// The item's own key, unwrapped from its `key` field.
    Item(SymmetricKey),
}

impl ItemKey<'_> {
    /// True when the item has its own key.
    #[must_use]
    pub fn is_item_key(&self) -> bool {
        matches!(self, ItemKey::Item(_))
    }
}

impl Deref for ItemKey<'_> {
    type Target = SymmetricKey;

    fn deref(&self) -> &SymmetricKey {
        match self {
            ItemKey::Owner(key) => key,
            ItemKey::Item(key) => key,
        }
    }
}

/// Picks the owner key of an item: the organization key when `organization_id` is set, the
/// user key otherwise. `organization_key` looks up an organization's key by id.
///
/// # Errors
/// [`CryptoError::WrongKey`] when the item belongs to an organization whose key is missing;
/// falling back to the user key would only produce a confusing MAC failure.
pub fn owner_key<'a>(
    user_key: &'a SymmetricKey,
    organization_id: Option<&str>,
    organization_key: impl FnOnce(&str) -> Option<&'a SymmetricKey>,
) -> Result<&'a SymmetricKey, CryptoError> {
    match organization_id {
        None => Ok(user_key),
        Some(id) => organization_key(id).ok_or_else(|| {
            CryptoError::wrong_key(
                "organization item",
                format!("the key of organization {id}"),
                "no key for it",
            )
        }),
    }
}

/// Resolves the key of an item from its owner key and its `key` field.
///
/// # Errors
/// Whatever unwrapping `wrapped_item_key` reports.
pub fn item_key<'a>(
    owner_key: &'a SymmetricKey,
    wrapped_item_key: Option<&str>,
) -> Result<ItemKey<'a>, CryptoError> {
    match wrapped_item_key {
        None => Ok(ItemKey::Owner(owner_key)),
        Some(text) => Ok(ItemKey::Item(SymmetricKey::unwrap_with(owner_key, &text.parse()?)?)),
    }
}

/// Decrypts one encrypted field (an EncString) to text.
///
/// # Errors
/// As [`EncString::decrypt_text`].
pub fn decrypt_field(key: &SymmetricKey, field: &str) -> Result<Zeroizing<String>, CryptoError> {
    field.parse::<EncString>()?.decrypt_text(key)
}

/// Encrypts one field: type 2 under an AES-CBC-HMAC key, type 7 (Utf8) under an
/// XAES-256-GCM key. Returns the EncString text.
///
/// # Errors
/// As [`EncString::encrypt`].
pub fn encrypt_field(
    key: &SymmetricKey,
    plaintext: &str,
    rng: &mut impl CryptoRng,
) -> Result<String, CryptoError> {
    Ok(EncString::encrypt_text(key, plaintext, rng)?.to_string())
}

/// [`encrypt_field`] as a JSON value; `null` for no text.
///
/// # Errors
/// As [`encrypt_field`].
pub(crate) fn encrypt_optional(
    key: &SymmetricKey,
    plaintext: Option<&str>,
    rng: &mut impl CryptoRng,
) -> Result<serde_json::Value, CryptoError> {
    plaintext.map(|text| encrypt_field(key, text, rng)).transpose().map(Into::into)
}

/// True when an item's `data` is a sealed blob: a JSON object with a top-level
/// `format_version`. Anything else is a legacy item.
#[must_use]
pub fn is_sealed_blob(data: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(data)
        .is_ok_and(|object| object.contains_key("format_version"))
}

/// The decrypted content of a sealed blob, as JSON text.
///
/// The content is CBOR on the wire; it comes back as JSON so the item layer can read
/// blob items and legacy items with the same deserializers. Maps become objects (keys in
/// wire order), integers numbers, text strings strings, and `null`, `true` and `false`
/// themselves. The text lives in a zeroizing buffer sized exactly up front, so no partial
/// copy is left behind by growth.
pub struct BlobContent {
    json: Zeroizing<String>,
}

impl fmt::Debug for BlobContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobContent(<{} bytes of JSON redacted>)", self.json.len())
    }
}

impl BlobContent {
    /// The content, `CipherBlobV1` of the blob schema, as JSON text.
    #[must_use]
    pub fn json(&self) -> &str {
        &self.json
    }
}

#[derive(Deserialize)]
struct SealedContainer {
    format_version: u64,
    wrapped_cek: String,
    envelope: String,
}

/// Opens a sealed blob: the item key unwraps the content-encryption key, which decrypts the
/// envelope; the padded CBOR inside must be `{"version": "1", "content": …}`.
///
/// # Errors
/// [`CryptoError::WrongKey`] when the item has no key of its own (blob items always do) or
/// the envelope names another key, [`CryptoError::Unsupported`] for another format or
/// content version, [`CryptoError::Malformed`] for broken structure,
/// [`CryptoError::Unauthentic`] when the tag fails.
pub fn open_sealed_blob(item_key: &ItemKey<'_>, data: &str) -> Result<BlobContent, CryptoError> {
    const WHAT: &str = "sealed blob envelope";
    if !item_key.is_item_key() {
        return Err(CryptoError::wrong_key(
            "sealed blob",
            "the item's own key (`key`)",
            "an item without one",
        ));
    }
    let container: SealedContainer = serde_json::from_str(data).map_err(|error| {
        CryptoError::malformed(
            "sealed blob",
            "JSON with format_version, wrapped_cek and envelope",
            error.to_string(),
        )
    })?;
    if container.format_version != 1 {
        return Err(CryptoError::unsupported(
            "sealed blob format_version",
            "1",
            container.format_version.to_string(),
        ));
    }

    let cek = SymmetricKey::unwrap_with(item_key, &container.wrapped_cek.parse()?)?;
    cek.require("sealed blob content key", SymmetricAlgorithm::Aes256Gcm)?;

    let envelope = b64_decode(WHAT, &container.envelope)?;
    let message = Encrypt0::parse(WHAT, &envelope)?;
    if message.alg != Some(cose::ALG_A256GCM) {
        return Err(CryptoError::wrong_key(
            WHAT,
            "alg 3 (A256GCM), the content key's",
            format!("{:?}", message.alg),
        ));
    }
    match &message.content_format {
        Ok(ContentFormat::CborPadded) => {}
        other => {
            return Err(CryptoError::malformed(
                WHAT,
                "content type application/x.bitwarden.cbor-padded",
                format!("{other:?}"),
            ));
        }
    }
    match message.kid {
        Some(kid) if kid == cek.id().as_bytes() => {}
        other => {
            return Err(CryptoError::wrong_key(
                WHAT,
                format!("key {}", other.map_or_else(|| "id".to_owned(), hex_encode)),
                format!("key {}", cek.id()),
            ));
        }
    }
    // A missing namespace is tolerated, a wrong one is not.
    if !matches!(message.safe_namespace, None | Some(2)) {
        return Err(CryptoError::malformed(
            WHAT,
            "safe namespace 2 (DataEnvelope)",
            format!("{:?}", message.safe_namespace),
        ));
    }
    if !matches!(message.content_namespace, None | Some(1)) {
        return Err(CryptoError::malformed(
            WHAT,
            "content namespace 1 (VaultItem)",
            format!("{:?}", message.content_namespace),
        ));
    }

    let mut plaintext = aes256_gcm_decrypt(
        WHAT,
        cek.material(),
        message.nonce,
        &message.aad(),
        message.ciphertext,
    )?;
    unpad("sealed blob padding", &mut plaintext)?;

    const CONTENT: &str = "sealed blob content";
    let value = cbor::decode(CONTENT, &plaintext)?;
    let entries = value.as_map(CONTENT)?;
    match Value::map_get_text(entries, "version") {
        Some(Value::Text("1")) => {}
        Some(Value::Text(other)) => {
            return Err(CryptoError::unsupported(CONTENT, "version \"1\"", format!("{other:?}")));
        }
        other => {
            return Err(CryptoError::malformed(
                CONTENT,
                "a text version",
                other.map_or_else(|| "nothing".to_owned(), Value::kind),
            ));
        }
    }
    let content = match Value::map_get_text(entries, "content") {
        Some(content @ Value::Map(_)) => content,
        other => {
            return Err(CryptoError::malformed(
                CONTENT,
                "a content map",
                other.map_or_else(|| "nothing".to_owned(), Value::kind),
            ));
        }
    };
    Ok(BlobContent { json: cbor_to_json(content)? })
}

/// Renders a CBOR value as JSON into an exactly sized zeroizing string.
fn cbor_to_json(value: &Value<'_>) -> Result<Zeroizing<String>, CryptoError> {
    let mut counter = LengthCounter(0);
    write_json(value, &mut counter)?;
    let mut json = Zeroizing::new(String::with_capacity(counter.0));
    write_json(value, &mut *json)?;
    Ok(json)
}

/// Counts the bytes a JSON rendering would take.
struct LengthCounter(usize);

impl fmt::Write for LengthCounter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

fn write_json(value: &Value<'_>, out: &mut impl fmt::Write) -> Result<(), CryptoError> {
    let format_error = |_| {
        CryptoError::malformed(
            "sealed blob content",
            "content that renders as JSON",
            "a formatter error",
        )
    };
    match value {
        Value::Null => out.write_str("null").map_err(format_error),
        Value::Bool(flag) => {
            out.write_str(if *flag { "true" } else { "false" }).map_err(format_error)
        }
        Value::Int(number) => write!(out, "{number}").map_err(format_error),
        Value::Text(text) => write_json_string(text, out).map_err(format_error),
        Value::Bytes(bytes) => Err(CryptoError::unsupported(
            "sealed blob content",
            "text, numbers, booleans, null, arrays and maps",
            format!("a byte string of {} bytes", bytes.len()),
        )),
        Value::Array(items) => {
            out.write_char('[').map_err(format_error)?;
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.write_char(',').map_err(format_error)?;
                }
                write_json(item, out)?;
            }
            out.write_char(']').map_err(format_error)
        }
        Value::Map(entries) => {
            out.write_char('{').map_err(format_error)?;
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.write_char(',').map_err(format_error)?;
                }
                let Value::Text(key) = key else {
                    return Err(CryptoError::malformed(
                        "sealed blob content",
                        "text map keys",
                        key.kind(),
                    ));
                };
                write_json_string(key, out).map_err(format_error)?;
                out.write_char(':').map_err(format_error)?;
                write_json(item, out)?;
            }
            out.write_char('}').map_err(format_error)
        }
    }
}

fn write_json_string(text: &str, out: &mut impl fmt::Write) -> fmt::Result {
    out.write_char('"')?;
    for character in text.chars() {
        match character {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            control if u32::from(control) < 0x20 => write!(out, "\\u{:04x}", u32::from(control))?,
            other => out.write_char(other)?,
        }
    }
    out.write_char('"')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::KeyId;
    use crate::crypto::test_rng::{HashRng, ScriptedRng};
    use crate::crypto::test_vectors::blob;

    fn blob_item_key() -> SymmetricKey {
        SymmetricKey::from_bytes(&b64_decode("t", blob::ITEM_KEY).unwrap()).unwrap()
    }

    #[test]
    fn opens_the_reference_sealed_blob() {
        assert!(is_sealed_blob(blob::SEALED));
        let content = open_sealed_blob(&ItemKey::Item(blob_item_key()), blob::SEALED).unwrap();
        assert_eq!(content.json(), blob::CONTENT_JSON);
        // The text parses as JSON with the expected shape.
        let parsed: serde_json::Value = serde_json::from_str(content.json()).unwrap();
        assert_eq!(parsed["typeData"]["type"], "secureNote");
        assert_eq!(
            format!("{content:?}"),
            format!("BlobContent(<{} bytes of JSON redacted>)", blob::CONTENT_JSON.len())
        );
    }

    #[test]
    fn no_text_encrypts_to_null_and_empty_text_to_a_field() {
        let (key, mut rng) = (blob_item_key(), HashRng::new(1));
        let absent = encrypt_optional(&key, None, &mut rng).unwrap();
        assert!(absent.is_null(), "(no text): expected null | received: {absent}");
        for text in ["", "a note"] {
            let sealed = encrypt_optional(&key, Some(text), &mut rng).unwrap();
            assert_eq!(decrypt_field(&key, sealed.as_str().unwrap()).unwrap().as_str(), text);
        }
    }

    #[test]
    fn blob_detection_is_by_json_shape() {
        assert!(is_sealed_blob(r#"{"format_version":2}"#));
        assert!(!is_sealed_blob(r#"{"Name":"2.abc"}"#));
        assert!(!is_sealed_blob("not json"));
        assert!(!is_sealed_blob("[1]"));
    }

    #[test]
    fn blob_needs_the_item_key_and_format_1() {
        let key = blob_item_key();
        assert_eq!(
            open_sealed_blob(&ItemKey::Owner(&key), blob::SEALED).unwrap_err().to_string(),
            "(sealed blob): expected the item's own key (`key`) | received: an item without one"
        );
        let future = blob::SEALED.replace(r#""format_version":1"#, r#""format_version":2"#);
        assert_eq!(
            open_sealed_blob(&ItemKey::Item(key.duplicate()), &future).unwrap_err().to_string(),
            "(sealed blob format_version): expected 1 | received: 2"
        );
        let other = SymmetricKey::aes256_cbc_hmac_from_array(&[5; 64]);
        assert_eq!(
            open_sealed_blob(&ItemKey::Item(other), blob::SEALED).unwrap_err(),
            CryptoError::Unauthentic { what: "type 2 EncString" }
        );
    }

    #[test]
    fn a_changed_envelope_fails_authentication() {
        let container: serde_json::Value = serde_json::from_str(blob::SEALED).unwrap();
        let mut envelope = b64_decode("t", container["envelope"].as_str().unwrap()).unwrap();
        let last = envelope.len() - 1;
        envelope[last] ^= 1;
        let tampered = blob::SEALED.replace(
            container["envelope"].as_str().unwrap(),
            &crate::crypto::encoding::b64_encode(&envelope),
        );
        assert_eq!(
            open_sealed_blob(&ItemKey::Item(blob_item_key()), &tampered).unwrap_err(),
            CryptoError::Unauthentic { what: "sealed blob envelope" }
        );
    }

    /// The envelope header fields a test can vary.
    struct EnvelopeHeader<'a> {
        alg: i64,
        kid: &'a [u8],
        safe_namespace: i64,
        content_namespace: i64,
    }

    /// The reference vector with its protected header rebuilt from `header`, keeping the
    /// nonce and ciphertext.
    fn sealed_with_header(header: &EnvelopeHeader<'_>) -> String {
        let container: serde_json::Value = serde_json::from_str(blob::SEALED).unwrap();
        let envelope = b64_decode("t", container["envelope"].as_str().unwrap()).unwrap();
        let message = Encrypt0::parse("t", &envelope).unwrap();
        let mut protected = Vec::new();
        cbor::write::map(&mut protected, 5);
        cbor::write::int(&mut protected, 1);
        cbor::write::int(&mut protected, header.alg);
        cbor::write::int(&mut protected, 3);
        cbor::write::text(&mut protected, "application/x.bitwarden.cbor-padded");
        cbor::write::int(&mut protected, 4);
        cbor::write::bytes(&mut protected, header.kid);
        cbor::write::int(&mut protected, -80_002);
        cbor::write::int(&mut protected, header.safe_namespace);
        cbor::write::int(&mut protected, -80_001);
        cbor::write::int(&mut protected, header.content_namespace);
        let rebuilt = cose::encode_encrypt0(&protected, message.nonce, message.ciphertext);
        blob::SEALED.replace(
            container["envelope"].as_str().unwrap(),
            &crate::crypto::encoding::b64_encode(&rebuilt),
        )
    }

    fn vector_cek_id() -> KeyId {
        let container: serde_json::Value = serde_json::from_str(blob::SEALED).unwrap();
        let wrapped = container["wrapped_cek"].as_str().unwrap().parse().unwrap();
        SymmetricKey::unwrap_with(&blob_item_key(), &wrapped).unwrap().id()
    }

    /// Each envelope header check refuses on its own, before the AEAD runs.
    #[test]
    fn envelope_header_mismatches_are_refused() {
        let kid = vector_cek_id();
        let good =
            EnvelopeHeader { alg: 3, kid: kid.as_bytes(), safe_namespace: 2, content_namespace: 1 };
        // The rebuilt header is byte-identical to the vector's, so it still opens.
        open_sealed_blob(&ItemKey::Item(blob_item_key()), &sealed_with_header(&good)).unwrap();

        let other_kid = [0x11; 16];
        let cases = [
            ("kid", EnvelopeHeader { kid: &other_kid, ..good }),
            ("alg", EnvelopeHeader { alg: -70_010, ..good }),
            ("safe namespace", EnvelopeHeader { safe_namespace: 3, ..good }),
            ("content namespace", EnvelopeHeader { content_namespace: 2, ..good }),
        ];
        for (name, header) in cases {
            let error =
                open_sealed_blob(&ItemKey::Item(blob_item_key()), &sealed_with_header(&header))
                    .unwrap_err();
            let refused_by_its_check = match name {
                "kid" | "alg" => {
                    matches!(error, CryptoError::WrongKey { what: "sealed blob envelope", .. })
                }
                _ => matches!(error, CryptoError::Malformed { what: "sealed blob envelope", .. }),
            };
            assert!(refused_by_its_check, "{name}: expected the {name} check | received: {error}");
        }
    }

    /// A `wrapped_cek` that unwraps to an AES-CBC-HMAC key is not used as the CEK.
    #[test]
    fn a_cbc_hmac_content_key_is_refused() {
        let mut rng = ScriptedRng::new(&[]);
        let item_key = blob_item_key();
        let cbc_cek = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let wrapped = cbc_cek.wrap_with(&item_key, &mut rng).unwrap().to_string();
        let container: serde_json::Value = serde_json::from_str(blob::SEALED).unwrap();
        let sealed = blob::SEALED.replace(container["wrapped_cek"].as_str().unwrap(), &wrapped);
        assert_eq!(
            open_sealed_blob(&ItemKey::Item(item_key), &sealed).unwrap_err().to_string(),
            "(sealed blob content key): expected AES-256-GCM | received: AES-256-CBC-HMAC"
        );
    }

    /// An item key that unwraps to 32 bytes (AES-CBC without a MAC key) is refused.
    #[test]
    fn a_32_byte_item_key_is_refused() {
        let mut rng = ScriptedRng::new(&[]);
        let owner = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let wrapped =
            EncString::encrypt(&owner, &[9; 32], ContentFormat::OctetStream, &mut rng).unwrap();
        assert_eq!(
            item_key(&owner, Some(&wrapped.to_string())).unwrap_err().to_string(),
            "(symmetric key): expected a 64-byte AES-CBC-HMAC key or a padded COSE key | received: a 32-byte AES-CBC key without MAC"
        );
    }

    #[test]
    fn json_rendering_escapes_and_sizes_exactly() {
        let value = Value::Map(vec![
            (Value::Text("a\"b"), Value::Text("line\nbreak\\\u{1}é")),
            (Value::Text("n"), Value::Array(vec![Value::Int(-5), Value::Null, Value::Bool(true)])),
        ]);
        let json = cbor_to_json(&value).unwrap();
        assert_eq!(json.as_str(), r#"{"a\"b":"line\nbreak\\\u0001é","n":[-5,null,true]}"#);
        assert_eq!(json.capacity(), json.len());
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["a\"b"], "line\nbreak\\\u{1}é");

        assert!(cbor_to_json(&Value::Map(vec![(Value::Int(1), Value::Null)])).is_err());
        assert!(cbor_to_json(&Value::Bytes(&[1])).is_err());
    }

    #[test]
    fn item_key_selection() {
        let mut rng = ScriptedRng::new(&[]);
        let user_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let item = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);

        let owner = owner_key(&user_key, None, |_| None).unwrap();
        assert_eq!(owner.id(), user_key.id());
        let owner =
            owner_key(&user_key, Some("org-1"), |id| (id == "org-1").then_some(&organization_key))
                .unwrap();
        assert_eq!(owner.id(), organization_key.id());
        assert_eq!(
            owner_key(&user_key, Some("org-2"), |_| None).unwrap_err().to_string(),
            "(organization item): expected the key of organization org-2 | received: no key for it"
        );

        let wrapped = item.wrap_with(owner, &mut rng).unwrap().to_string();
        let resolved = item_key(owner, Some(&wrapped)).unwrap();
        assert!(resolved.is_item_key());
        assert_eq!(resolved.id(), item.id());
        assert!(!item_key(owner, None).unwrap().is_item_key());
    }

    #[test]
    fn fields_round_trip_under_both_key_kinds() {
        let mut rng = ScriptedRng::new(&[]);
        for key in [
            SymmetricKey::generate_aes256_cbc_hmac(&mut rng),
            SymmetricKey::generate_xaes256_gcm(&mut rng),
        ] {
            let field = encrypt_field(&key, "correct horse", &mut rng).unwrap();
            let expected_type =
                if key.algorithm() == SymmetricAlgorithm::Aes256CbcHmac { "2." } else { "7." };
            assert!(field.starts_with(expected_type), "{field}");
            assert_eq!(decrypt_field(&key, &field).unwrap().as_str(), "correct horse");
        }
    }
}
