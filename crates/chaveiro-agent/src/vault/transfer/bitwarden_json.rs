// SPDX-License-Identifier: GPL-3.0-or-later

//! The JSON export of the official clients (`libs/common/src/models/export` of
//! `bitwarden/clients`), unencrypted or protected with a password.
//!
//! An "account restricted" export, encrypted with the key of the account that wrote it,
//! is not read. A parse error names a line and a column and never what is there: the
//! file is all secrets.

use std::collections::HashMap;

use chaveiro_proto::ImportLoss;
use chaveiro_vault::crypto::export_file::{ExportFileError, open_export};
use chaveiro_vault::crypto::kdf::Kdf;
use chaveiro_vault::model::{CustomField, CustomValue, LoginUri, UriMatch};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{ImportedItem, ItemContent, ParsedFile, ParsedItem};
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
    password_history: Vec<Value>,
    #[serde(default, deserialize_with = "list")]
    attachments: Vec<Value>,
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
    #[serde(default, deserialize_with = "list")]
    fido2_credentials: Vec<Value>,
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

/// A JSON document read into `T`, with an error that quotes none of it.
fn read<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|error| {
        format!(
            "(Bitwarden JSON, line {} column {}): expected an export of a Bitwarden client | \
             received: {}",
            error.line(),
            error.column(),
            match error.classify() {
                serde_json::error::Category::Data => "a value of another type, or a missing one",
                serde_json::error::Category::Eof => "a file cut short",
                _ => "text that is not JSON",
            }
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
    /// The items of the file, opened with `password`.
    pub(crate) fn open(&self, password: &str) -> Result<ParsedFile, OpenError> {
        let text = open_export(password, &self.salt, &self.kdf, &self.validation, &self.data)
            .map_err(|error| match error {
                ExportFileError::WrongPassword => OpenError::WrongPassword,
                ExportFileError::Crypto(error) => OpenError::Unreadable(error.to_string()),
            })?;
        plain(&text).map_err(OpenError::Unreadable)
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

fn plain(text: &str) -> Result<ParsedFile, String> {
    let export: PlainExport = read(text)?;
    let folders: HashMap<String, String> = export
        .folders
        .into_iter()
        .filter_map(|folder| Some((folder.id?, folder.name?)))
        .filter(|(_, name)| !name.is_empty())
        .collect();
    let mut parsed = ParsedFile::default();
    for item in export.items {
        let name = item.name.clone().unwrap_or_default();
        if item.deleted_date.is_some() {
            parsed.skipped.push((name, ImportLoss::Trashed));
            continue;
        }
        let mut losses = Vec::new();
        let mut lost = |is_there: bool, what| {
            if is_there {
                losses.push(what);
            }
        };
        lost(!item.attachments.is_empty(), ImportLoss::Attachments);
        lost(!item.password_history.is_empty(), ImportLoss::PasswordHistory);
        lost(item.organization_id.is_some(), ImportLoss::Organization);
        lost(
            item.login.as_ref().is_some_and(|login| !login.fido2_credentials.is_empty()),
            ImportLoss::Passkeys,
        );
        let folder = item.folder_id.as_ref().and_then(|id| folders.get(id)).cloned();
        let reprompt = item.reprompt.is_some_and(|reprompt| reprompt != 0);
        let Some(content) = content(item) else {
            parsed.skipped.push((name, ImportLoss::UnsupportedType));
            continue;
        };
        parsed.items.push(ParsedItem { item: ImportedItem { content, folder, reprompt }, losses });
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

#[cfg(test)]
mod tests {
    use super::*;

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
         "passwordHistory": [{"password": "old"}]},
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
        assert_eq!(first.losses, [ImportLoss::PasswordHistory, ImportLoss::Passkeys]);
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
                ("Gone".to_owned(), ImportLoss::Trashed),
                ("New kind".to_owned(), ImportLoss::UnsupportedType)
            ]
        );
    }

    #[test]
    fn a_parse_error_quotes_nothing_of_the_file() {
        let error = parse(r#"{"items": [{"type": 1, "favorite": "hunter2"}]}"#).err().unwrap();

        assert!(
            error.contains("line 1") && !error.contains("hunter2"),
            "(parse error): expected a position and no value | received: {error}"
        );
    }

    #[test]
    fn an_export_bound_to_an_account_is_refused() {
        let error = parse(r#"{"encrypted": true, "items": []}"#).err().unwrap();

        assert!(error.contains("received: one encrypted for the account"), "{error}");
    }
}
