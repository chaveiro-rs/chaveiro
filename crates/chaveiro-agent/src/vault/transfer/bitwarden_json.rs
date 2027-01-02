// SPDX-License-Identifier: GPL-3.0-or-later

//! The JSON export of the official clients (`libs/common/src/models/export` of
//! `bitwarden/clients`), unencrypted or protected with a password.
//!
//! An "account restricted" export, encrypted with the key of the account that wrote it,
//! is not read. An error never quotes the file, which is all secrets: text that is not JSON
//! is named by its line and column.

use std::collections::{BTreeMap, HashMap};

use chaveiro_core::timestamp::parse_rfc3339_utc;
use chaveiro_prompt_proto::{wiped_json, wiped_line};
use chaveiro_proto::TransferLoss;
use chaveiro_vault::crypto::export_file::{ExportFileError, open_export};
use chaveiro_vault::crypto::kdf::Kdf;
use chaveiro_vault::model::{CustomField, CustomValue, ItemType, LoginUri, UriMatch};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use serde_json::error::Category;
use zeroize::Zeroizing;

use super::{EarlierPassword, ImportedItem, ItemContent, ParsedFile, ParsedItem};
use crate::vault::{CardItem, EditableItem, IdentityItem, LoginItem, NoteItem, SshKeyItem};

type Secret = Option<Zeroizing<String>>;

fn secret<'de, D: Deserializer<'de>>(from: D) -> Result<Secret, D::Error> {
    Ok(Option::<String>::deserialize(from)?.map(Zeroizing::new))
}

/// A list an export writes as `null` when it holds nothing.
fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(from)?.unwrap_or_default())
}

/// The top of a file: which kind of export it is, and the password-protected parts.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    password_protected: bool,
    salt: Option<String>,
    kdf_type: Option<i64>,
    kdf_iterations: Option<u32>,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    validation: Option<String>,
    data: Option<String>,
}

#[derive(Deserialize)]
struct PlainExport {
    #[serde(default, deserialize_with = "list")]
    folders: Vec<Folder>,
    #[serde(default, deserialize_with = "list")]
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Folder {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(rename = "type")]
    kind: i64,
    name: Option<String>,
    #[serde(default, deserialize_with = "secret")]
    notes: Secret,
    favorite: Option<bool>,
    reprompt: Option<i64>,
    folder_id: Option<String>,
    organization_id: Option<String>,
    deleted_date: Option<String>,
    #[serde(default, deserialize_with = "list")]
    fields: Vec<Field>,
    login: Option<Login>,
    card: Option<Card>,
    identity: Option<Identity>,
    ssh_key: Option<SshKey>,
    #[serde(default, deserialize_with = "list")]
    password_history: Vec<Past>,
    #[serde(default, deserialize_with = "list")]
    attachments: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Past {
    #[serde(default, deserialize_with = "secret")]
    password: Secret,
    /// Whatever the file holds: [`date_of`] says whether it is a date.
    last_used_date: Option<Value>,
}

/// `value` when it is a time as the servers write one. Another tool's word or number is
/// no date: the server could refuse the whole import over it.
fn date_of(value: Option<Value>) -> Option<String> {
    match value {
        Some(Value::String(text)) => parse_rfc3339_utc(&text).is_some().then_some(text),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Field {
    name: Option<String>,
    #[serde(default, deserialize_with = "secret")]
    value: Secret,
    #[serde(rename = "type", default)]
    kind: Option<i64>,
    linked_id: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Login {
    username: Option<String>,
    #[serde(default, deserialize_with = "secret")]
    password: Secret,
    #[serde(default, deserialize_with = "secret")]
    totp: Secret,
    #[serde(default, deserialize_with = "list")]
    uris: Vec<Uri>,
    /// Counted, not read: each holds the private key of a passkey.
    #[serde(default, deserialize_with = "list")]
    fido2_credentials: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
    #[serde(rename = "match")]
    match_type: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Card {
    cardholder_name: Option<String>,
    brand: Option<String>,
    #[serde(default, deserialize_with = "secret")]
    number: Secret,
    exp_month: Option<String>,
    exp_year: Option<String>,
    #[serde(default, deserialize_with = "secret")]
    code: Secret,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Identity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    #[serde(default, deserialize_with = "secret")]
    ssn: Secret,
    username: Option<String>,
    #[serde(default, deserialize_with = "secret")]
    passport_number: Secret,
    #[serde(default, deserialize_with = "secret")]
    license_number: Secret,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKey {
    #[serde(default, deserialize_with = "secret")]
    private_key: Secret,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

/// A JSON document read into `T`, with an error that quotes none of it. Read without the
/// buffer `serde_json` decodes an escaped string in, which it frees unwiped: every line
/// break of a private key is an escape.
fn read<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, String> {
    wiped_json::from_slice(text.as_bytes()).map_err(|error| {
        let received = match error.classify() {
            // Found after the text was split into values, so its position is not the file's.
            Category::Data => {
                return "(Bitwarden JSON): expected an export of a Bitwarden client | received: \
                        a value of another type, or a missing one"
                    .to_owned();
            }
            Category::Eof => "a file cut short",
            _ => "text that is not JSON",
        };
        format!(
            "(Bitwarden JSON, line {} column {}): expected an export of a Bitwarden client | \
             received: {received}",
            error.line(),
            error.column(),
        )
    })
}

/// What a Bitwarden JSON file holds.
pub(crate) enum Export {
    /// An unencrypted export.
    Plain(ParsedFile),
    /// A password-protected one, still closed.
    Protected(Protected),
}

/// A password-protected export: what it takes to open it.
pub(crate) struct Protected {
    salt: String,
    kdf: Kdf,
    validation: String,
    data: String,
}

/// Why a protected export did not give its items.
pub(crate) enum OpenError {
    WrongPassword,
    Unreadable(String),
}

impl Protected {
    /// The unencrypted export in the file, opened with `password`, and its items.
    pub(crate) fn open(
        &self,
        password: &str,
    ) -> Result<(Zeroizing<String>, ParsedFile), OpenError> {
        let text = open_export(password, &self.salt, &self.kdf, &self.validation, &self.data)
            .map_err(|error| match error {
                ExportFileError::WrongPassword => OpenError::WrongPassword,
                ExportFileError::Crypto(error) => OpenError::Unreadable(error.to_string()),
            })?;
        let parsed = plain(&text).map_err(OpenError::Unreadable)?;
        Ok((text, parsed))
    }
}

/// Reads `text` as one of the two exports this module takes.
pub(crate) fn parse(text: &str) -> Result<Export, String> {
    let envelope: Envelope = read(text)?;
    if !envelope.encrypted {
        return plain(text).map(Export::Plain);
    }
    let (Some(salt), Some(kdf_type), Some(iterations), Some(validation), Some(data), true) = (
        envelope.salt,
        envelope.kdf_type,
        envelope.kdf_iterations,
        envelope.validation,
        envelope.data,
        envelope.password_protected,
    ) else {
        return Err("(Bitwarden JSON): expected an unencrypted or password-protected export | \
                    received: one encrypted for the account that made it, which only that \
                    account's clients open; export again with a file password"
            .to_owned());
    };
    let kdf = Kdf::from_wire(kdf_type, iterations, envelope.kdf_memory, envelope.kdf_parallelism)
        .map_err(|error| format!("(Bitwarden JSON): {error}"))?;
    Ok(Export::Protected(Protected { salt, kdf, validation, data }))
}

/// The items of `text`, an unencrypted export.
pub(crate) fn plain(text: &str) -> Result<ParsedFile, String> {
    let export: PlainExport = read(text)?;
    let folders: HashMap<String, String> = export
        .folders
        .into_iter()
        .filter_map(|folder| Some((folder.id?, folder.name?)))
        .filter(|(_, name)| !name.is_empty())
        .collect();
    let mut parsed = ParsedFile::default();
    for mut item in export.items {
        let name = item.name.clone().unwrap_or_default();
        if item.deleted_date.is_some() {
            parsed.skipped.push((name, TransferLoss::Trashed));
            continue;
        }
        let mut losses = Vec::new();
        let mut lost = |is_there: bool, what| {
            if is_there {
                losses.push(what);
            }
        };
        lost(!item.attachments.is_empty(), TransferLoss::Attachments);
        // The file holds the newest first. An entry with no password is nothing to keep.
        let kept = std::mem::take(&mut item.password_history);
        let listed = kept.len();
        let history: Vec<EarlierPassword> = kept
            .into_iter()
            .rev()
            .filter_map(|past| {
                Some(EarlierPassword {
                    password: past.password?,
                    used: date_of(past.last_used_date),
                })
            })
            .collect();
        lost(history.len() < listed, TransferLoss::PasswordHistory);
        lost(item.organization_id.is_some(), TransferLoss::Organization);
        lost(
            item.login.as_ref().is_some_and(|login| !login.fido2_credentials.is_empty()),
            TransferLoss::Passkeys,
        );
        let folder = item.folder_id.as_ref().and_then(|id| folders.get(id)).cloned();
        let reprompt = item.reprompt.is_some_and(|reprompt| reprompt != 0);
        let Some(content) = content(item) else {
            parsed.skipped.push((name, TransferLoss::UnsupportedType));
            continue;
        };
        let item = ImportedItem { content, folder, reprompt, history };
        parsed.items.push(ParsedItem { item, losses });
    }
    Ok(parsed)
}

fn custom_field(field: Field) -> CustomField {
    let text = |value: Secret| value.map(|value| value.to_string());
    let value = match field.kind.unwrap_or(0) {
        1 => CustomValue::Hidden(field.value),
        2 => CustomValue::Boolean(field.value.map(|value| value.eq_ignore_ascii_case("true"))),
        3 => CustomValue::Linked(field.linked_id),
        _ => CustomValue::Text(text(field.value)),
    };
    CustomField { name: field.name, value }
}

/// The content of `item`; `None` for a type, or an item of a type without its object,
/// that is not imported.
fn content(item: Item) -> Option<ItemContent> {
    let name = item.name.unwrap_or_default();
    let notes = item.notes;
    let favorite = item.favorite.unwrap_or(false);
    let fields: Vec<CustomField> = item.fields.into_iter().map(custom_field).collect();
    let folder_id = None;
    let editable = match item.kind {
        1 => {
            let login = item.login?;
            EditableItem::Login(LoginItem {
                name,
                notes,
                username: login.username,
                password: login.password,
                totp: login.totp,
                uris: login
                    .uris
                    .into_iter()
                    .map(|uri| LoginUri {
                        uri: uri.uri,
                        match_type: uri.match_type.and_then(UriMatch::from_wire),
                    })
                    .collect(),
                fields,
                favorite,
                folder_id,
            })
        }
        2 => EditableItem::Note(NoteItem { name, notes, fields, favorite, folder_id }),
        3 => {
            let card = item.card?;
            EditableItem::Card(CardItem {
                name,
                notes,
                cardholder_name: card.cardholder_name,
                brand: card.brand,
                number: card.number,
                exp_month: card.exp_month,
                exp_year: card.exp_year,
                code: card.code,
                fields,
                favorite,
                folder_id,
            })
        }
        4 => {
            let identity = item.identity?;
            EditableItem::Identity(Box::new(IdentityItem {
                name,
                notes,
                title: identity.title,
                first_name: identity.first_name,
                middle_name: identity.middle_name,
                last_name: identity.last_name,
                address1: identity.address1,
                address2: identity.address2,
                address3: identity.address3,
                city: identity.city,
                state: identity.state,
                postal_code: identity.postal_code,
                country: identity.country,
                company: identity.company,
                email: identity.email,
                phone: identity.phone,
                ssn: identity.ssn,
                username: identity.username,
                passport_number: identity.passport_number,
                license_number: identity.license_number,
                fields,
                favorite,
                folder_id,
            }))
        }
        5 => {
            let key = item.ssh_key?;
            return Some(ItemContent::SshKey(SshKeyItem {
                name,
                private_key: key.private_key?,
                public_key: key.public_key.unwrap_or_default(),
                fingerprint: key.key_fingerprint.unwrap_or_default(),
                notes,
                fields,
                favorite,
                folder_id,
            }));
        }
        _ => return None,
    };
    Some(ItemContent::Item(editable))
}

/// The unencrypted export that holds `items`, laid out as the official clients write it,
/// in a buffer wiped when it is dropped.
pub(crate) fn write(items: &[ImportedItem]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut folders: Vec<&str> = items.iter().filter_map(|item| item.folder.as_deref()).collect();
    folders.sort_unstable();
    folders.dedup();
    let document = Written {
        encrypted: false,
        folders: folders
            .iter()
            .enumerate()
            .map(|(index, name)| WrittenFolder { id: index.to_string(), name })
            .collect(),
        items: items
            .iter()
            .map(|item| {
                written(item, |folder| {
                    folders.binary_search(&folder).ok().map(|index| index.to_string())
                })
            })
            .collect(),
    };
    wiped_line::serialize(&document, FIRST_EXPORT_BUFFER)
        .map_err(|error| format!("(export): expected items that serialize | received: {error}"))
}

/// The room an export starts with; it grows without leaving copies behind.
const FIRST_EXPORT_BUFFER: usize = 64 * 1024;

#[derive(Serialize)]
struct Written<'a> {
    encrypted: bool,
    folders: Vec<WrittenFolder<'a>>,
    items: Vec<WrittenItem<'a>>,
}

#[derive(Serialize)]
struct WrittenFolder<'a> {
    id: String,
    name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WrittenItem<'a> {
    folder_id: Option<String>,
    organization_id: Option<&'a str>,
    collection_ids: Option<&'a str>,
    #[serde(rename = "type")]
    kind: i64,
    reprompt: u8,
    name: &'a str,
    notes: Option<&'a str>,
    favorite: bool,
    fields: Vec<WrittenField<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    password_history: Vec<WrittenPast<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<WrittenLogin<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_note: Option<WrittenNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<WrittenCard<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<BTreeMap<&'static str, Option<&'a str>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<WrittenSshKey<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WrittenPast<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_date: Option<&'a str>,
    password: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WrittenField<'a> {
    name: Option<&'a str>,
    value: Option<&'a str>,
    #[serde(rename = "type")]
    kind: u8,
    linked_id: Option<u32>,
}

#[derive(Serialize)]
struct WrittenLogin<'a> {
    uris: Vec<WrittenUri<'a>>,
    username: Option<&'a str>,
    password: Option<&'a str>,
    totp: Option<&'a str>,
}

#[derive(Serialize)]
struct WrittenUri<'a> {
    #[serde(rename = "match")]
    match_type: Option<u8>,
    uri: Option<&'a str>,
}

#[derive(Serialize)]
struct WrittenNote {
    #[serde(rename = "type")]
    kind: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WrittenCard<'a> {
    cardholder_name: Option<&'a str>,
    brand: Option<&'a str>,
    number: Option<&'a str>,
    exp_month: Option<&'a str>,
    exp_year: Option<&'a str>,
    code: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WrittenSshKey<'a> {
    private_key: &'a str,
    public_key: &'a str,
    key_fingerprint: &'a str,
}

fn text_of(value: &Option<Zeroizing<String>>) -> Option<&str> {
    value.as_deref().map(String::as_str)
}

fn written_field(field: &CustomField) -> WrittenField<'_> {
    let (kind, value, linked_id) = match &field.value {
        CustomValue::Text(value) => (0, value.as_deref(), None),
        CustomValue::Hidden(value) => (1, text_of(value), None),
        CustomValue::Boolean(value) => {
            (2, value.map(|value| if value { "true" } else { "false" }), None)
        }
        CustomValue::Linked(linked) => (3, None, *linked),
    };
    WrittenField { name: field.name.as_deref(), value, kind, linked_id }
}

/// One item as the file holds it.
fn written(item: &ImportedItem, folder_id: impl Fn(&str) -> Option<String>) -> WrittenItem<'_> {
    let mut entry = WrittenItem {
        folder_id: item.folder.as_deref().and_then(folder_id),
        organization_id: None,
        collection_ids: None,
        kind: 0,
        reprompt: u8::from(item.reprompt),
        name: item.content.name(),
        notes: None,
        favorite: false,
        fields: Vec::new(),
        password_history: item
            .history
            .iter()
            .rev()
            .map(|past| WrittenPast {
                last_used_date: past.used.as_deref(),
                password: &past.password,
            })
            .collect(),
        login: None,
        secure_note: None,
        card: None,
        identity: None,
        ssh_key: None,
    };
    let (kind, notes, favorite, fields): (ItemType, _, _, &[CustomField]) = match &item.content {
        ItemContent::Item(EditableItem::Login(login)) => {
            entry.login = Some(WrittenLogin {
                uris: login
                    .uris
                    .iter()
                    .map(|uri| WrittenUri {
                        match_type: uri.match_type.map(UriMatch::wire_number),
                        uri: uri.uri.as_deref(),
                    })
                    .collect(),
                username: login.username.as_deref(),
                password: text_of(&login.password),
                totp: text_of(&login.totp),
            });
            (ItemType::Login, &login.notes, login.favorite, &login.fields)
        }
        ItemContent::Item(EditableItem::Note(note) | EditableItem::SshKey(note)) => {
            entry.secure_note = Some(WrittenNote { kind: 0 });
            (ItemType::SecureNote, &note.notes, note.favorite, &note.fields)
        }
        ItemContent::Item(EditableItem::Card(card)) => {
            entry.card = Some(WrittenCard {
                cardholder_name: card.cardholder_name.as_deref(),
                brand: card.brand.as_deref(),
                number: text_of(&card.number),
                exp_month: card.exp_month.as_deref(),
                exp_year: card.exp_year.as_deref(),
                code: text_of(&card.code),
            });
            (ItemType::Card, &card.notes, card.favorite, &card.fields)
        }
        ItemContent::Item(EditableItem::Identity(identity)) => {
            entry.identity = Some(identity.wire_fields().into_iter().collect());
            (ItemType::Identity, &identity.notes, identity.favorite, &identity.fields)
        }
        ItemContent::SshKey(key) => {
            entry.ssh_key = Some(WrittenSshKey {
                private_key: &key.private_key,
                public_key: &key.public_key,
                key_fingerprint: &key.fingerprint,
            });
            (ItemType::SshKey, &key.notes, key.favorite, &key.fields)
        }
    };
    entry.kind = kind.wire_number();
    entry.notes = text_of(notes);
    entry.favorite = favorite;
    entry.fields = fields.iter().map(written_field).collect();
    entry
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::freed_memory::unwiped_copies_freed;

    const EXPORT: &str = r#"{
      "encrypted": false,
      "folders": [{"id": "f1", "name": "Work/Bank"}],
      "items": [
        {"type": 1, "name": "Mail", "folderId": "f1", "favorite": true, "reprompt": 1,
         "login": {"username": "ana", "password": "hunter2", "totp": null,
                   "uris": [{"uri": "https://mail.example", "match": 3}],
                   "fido2Credentials": [{}]},
         "fields": [{"name": "pin", "value": "1234", "type": 1},
                    {"name": "on", "value": "true", "type": 2}],
         "passwordHistory": [{"password": "newer", "lastUsedDate": "2026-05-01T00:00:00.000Z"},
                             {"password": "old"}, {}]},
        {"type": 2, "name": "Note", "notes": "text", "secureNote": {"type": 0}},
        {"type": 3, "name": "Visa", "card": {"number": "4111111111111111", "code": "123"}},
        {"type": 4, "name": "Me", "identity": {"firstName": "Ana", "ssn": "000"}},
        {"type": 5, "name": "Key", "sshKey": {"privateKey": "PEM", "publicKey": "ssh-ed25519 A",
                                              "keyFingerprint": "SHA256:x"}},
        {"type": 1, "name": "Gone", "deletedDate": "2026-01-01T00:00:00Z", "login": {}},
        {"type": 99, "name": "New kind"}
      ]
    }"#;

    fn plain_of(text: &str) -> ParsedFile {
        match parse(text).unwrap() {
            Export::Plain(parsed) => parsed,
            Export::Protected(_) => panic!("(export): expected a plain one | received: protected"),
        }
    }

    #[test]
    fn every_item_type_is_read_with_its_folder_and_losses() {
        let parsed = plain_of(EXPORT);

        assert_eq!(parsed.items.len(), 5);
        let first = &parsed.items[0];
        assert_eq!(first.item.folder.as_deref(), Some("Work/Bank"));
        assert!(first.item.reprompt);
        // One entry has no password to keep.
        assert_eq!(first.losses, [TransferLoss::PasswordHistory, TransferLoss::Passkeys]);
        let history: Vec<(&str, Option<&str>)> = first
            .item
            .history
            .iter()
            .map(|past| (past.password.as_str(), past.used.as_deref()))
            .collect();
        assert_eq!(history, [("old", None), ("newer", Some("2026-05-01T00:00:00.000Z"))]);
        let ItemContent::Item(EditableItem::Login(login)) = &first.item.content else {
            panic!("(item 0): expected a login | received: {:?}", first.item.content);
        };
        assert_eq!(login.password.as_deref().map(String::as_str), Some("hunter2"));
        assert_eq!(login.uris[0].match_type, Some(UriMatch::Exact));
        assert_eq!(login.fields[1].value, CustomValue::Boolean(Some(true)));
        assert!(matches!(parsed.items[4].item.content, ItemContent::SshKey(_)));
        assert_eq!(
            parsed.skipped,
            [
                ("Gone".to_owned(), TransferLoss::Trashed),
                ("New kind".to_owned(), TransferLoss::UnsupportedType)
            ]
        );
    }

    #[test]
    fn a_history_date_that_is_no_time_is_no_date() {
        let parsed = plain_of(
            r#"{"items": [{"type": 1, "name": "Mail", "login": {}, "passwordHistory": [
                {"password": "word", "lastUsedDate": "yesterday"},
                {"password": "number", "lastUsedDate": 1767225600},
                {"password": "null", "lastUsedDate": null}
            ]}]}"#,
        );

        let history = &parsed.items[0].item.history;
        let read: Vec<(&str, Option<&str>)> =
            history.iter().map(|past| (past.password.as_str(), past.used.as_deref())).collect();
        assert_eq!(read, [("null", None), ("number", None), ("word", None)]);
        assert!(parsed.items[0].losses.is_empty(), "{:?}", parsed.items[0].losses);
    }

    /// Regression: a secret with an escape in the JSON, as every line break of a private key
    /// is, and the private key of a passkey were left in freed memory.
    #[test]
    fn reading_an_export_leaves_no_unwiped_secret() {
        let secrets =
            ["first line\nof a private key", "a \"quoted\" password", "passkeyPrivateKey"];
        let [key, password, passkey] = secrets;
        let text = serde_json::json!({"items": [
            {"type": 1, "name": "Mail", "login": {
                "password": password, "fido2Credentials": [{"keyValue": passkey}]}},
            {"type": 5, "name": "Key", "sshKey": {"privateKey": key}},
        ]})
        .to_string();

        for secret in secrets {
            let freed = unwiped_copies_freed(secret.as_bytes(), || {
                assert_eq!(plain_of(&text).items.len(), 2, "(items read)");
            });
            assert_eq!(freed, 0, "({secret:?}): expected no unwiped copy | received: {freed}");
        }
    }

    #[test]
    fn a_parse_error_quotes_nothing_of_the_file() {
        let wrong_type = parse(r#"{"items": [{"type": 1, "favorite": "hunter2"}]}"#).err().unwrap();
        assert_eq!(
            wrong_type,
            "(Bitwarden JSON): expected an export of a Bitwarden client | received: a value of \
             another type, or a missing one"
        );

        let not_json = parse("{\"items\":\n [hunter2]}").err().unwrap();
        assert_eq!(
            not_json,
            "(Bitwarden JSON, line 2 column 3): expected an export of a Bitwarden client | \
             received: text that is not JSON"
        );
    }

    #[test]
    fn an_export_bound_to_an_account_is_refused() {
        let error = parse(r#"{"encrypted": true, "items": []}"#).err().unwrap();

        assert!(error.contains("received: one encrypted for the account"), "{error}");
    }
}
