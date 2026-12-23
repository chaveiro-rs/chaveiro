// SPDX-License-Identifier: GPL-3.0-or-later

use std::time::Duration;

use chaveiro_core::policy::{Gate, KeyPolicy, OriginRule, Retention};
use serde_json::{Value, json};

use super::*;
use crate::crypto::cipher::encrypt_field;
use crate::crypto::test_rng::HashRng;
use crate::crypto::test_support::{encrypt_to_test_private_key, seal_blob, test_account};
use crate::crypto::unlock::AccountVersion;

const ORGANIZATION: &str = "org-1";
// A made-up Ed25519 public key line and fingerprint; only their shape is checked.
const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMlVkXwN8YFfq+GJ5d3iGjc5dFTKDtTKSI3ef9wEj9rS work";
const FINGERPRINT: &str = "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8";
const PRIVATE_KEY: &str =
    "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
// RFC 6238's SHA-1 secret, in base32.
const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// Builds sync responses for a test account.
struct Fixture {
    rng: HashRng,
    user_key: SymmetricKey,
    organization_key: SymmetricKey,
}

impl Fixture {
    /// A V1 account (AES-CBC-HMAC user key) or a V2 one (XAES-256-GCM).
    fn new(v2: bool) -> Self {
        let mut rng = HashRng::new(u64::from(v2));
        let user_key = if v2 {
            SymmetricKey::generate_xaes256_gcm(&mut rng)
        } else {
            SymmetricKey::generate_aes256_cbc_hmac(&mut rng)
        };
        let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        Self { rng, user_key, organization_key }
    }

    /// `template` with every string leaf encrypted under `key`.
    fn encrypt_strings(&mut self, template: &Value, key: &SymmetricKey) -> Value {
        match template {
            Value::String(text) => Value::String(encrypt_field(key, text, &mut self.rng).unwrap()),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.encrypt_strings(item, key)).collect())
            }
            Value::Object(entries) => Value::Object(
                entries
                    .iter()
                    .map(|(name, item)| (name.clone(), self.encrypt_strings(item, key)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// A field-level item: `secret` (name, notes, fields and the type object, in plaintext)
    /// is encrypted under the owner key, or under a fresh item key when `own_key` is set.
    fn field_item(&mut self, id: &str, item_type: i64, secret: Value, own_key: bool) -> Value {
        let owner = if secret.get("organizationId").is_some() {
            self.organization_key.duplicate()
        } else {
            self.user_key.duplicate()
        };
        let (key, wrapped) = if own_key {
            let item_key = SymmetricKey::generate_aes256_cbc_hmac(&mut self.rng);
            let wrapped = item_key.wrap_with(&owner, &mut self.rng).unwrap().to_string();
            (item_key, Some(wrapped))
        } else {
            (owner, None)
        };
        let mut encrypted = self.encrypt_strings(&secret, &key);
        let object = encrypted.as_object_mut().unwrap();
        if let Some(organization) = secret.get("organizationId") {
            object.insert("organizationId".into(), organization.clone());
        }
        object.insert("id".into(), json!(id));
        object.insert("type".into(), json!(item_type));
        object.insert("key".into(), json!(wrapped));
        object.insert("revisionDate".into(), json!("2026-11-30T10:00:00Z"));
        encrypted
    }

    /// A sealed-blob item with `content` (a `CipherBlobV1`, plaintext).
    fn blob_item(&mut self, id: &str, item_type: i64, content: &Value) -> Value {
        let item_key = SymmetricKey::generate_xaes256_gcm(&mut self.rng);
        let wrapped = item_key.wrap_with(&self.user_key, &mut self.rng).unwrap().to_string();
        let data = seal_blob(&item_key, content, &mut self.rng);
        json!({"id": id, "type": item_type, "key": wrapped, "name": null, "data": data})
    }

    fn sync(&mut self, ciphers: Vec<Value>) -> Value {
        let organization_key =
            encrypt_to_test_private_key(self.organization_key.expose_for_tests(), &mut self.rng);
        let folder = encrypt_field(&self.user_key, "Work", &mut self.rng).unwrap();
        let collection = encrypt_field(&self.organization_key, "Ops", &mut self.rng).unwrap();
        json!({
            "object": "sync",
            "profile": {"id": "u", "organizations": [{"id": ORGANIZATION, "key": organization_key}]},
            "folders": [{"id": "folder-1", "name": folder}],
            "collections": [
                {"id": "col-1", "organizationId": ORGANIZATION, "name": collection},
                {"id": "col-2", "organizationId": ORGANIZATION, "name": "2.ignored", "defaultUserCollectionEmail": "a@example.com"},
            ],
            "ciphers": ciphers,
        })
    }

    fn vault(&mut self, ciphers: Vec<Value>) -> Vault {
        let sync = self.sync(ciphers);
        let account = test_account(&self.user_key, &mut self.rng);
        Vault::from_sync_json(sync.to_string().as_bytes(), account, &mut self.rng).unwrap()
    }
}

/// One item of each type, as field-level content (`name`, `notes`, `fields` and the type
/// object) in plaintext. The same values serve as blob content.
fn every_type() -> Vec<(&'static str, i64, &'static str, Value)> {
    vec![
        (
            "login",
            1,
            "login",
            json!({"username": "alice", "password": "pw-1", "totp": TOTP_SECRET, "uris": [{"uri": "https://a.example", "match": null}]}),
        ),
        ("note", 2, "secureNote", json!({})),
        (
            "card",
            3,
            "card",
            json!({"cardholderName": "Alice", "brand": "Visa", "number": "4111 1111 1111 1234", "expMonth": "7", "expYear": "2031", "code": "123"}),
        ),
        (
            "identity",
            4,
            "identity",
            json!({"firstName": "Alice", "lastName": "Doe", "city": "Lisbon", "email": "alice@example.com", "ssn": "123-45-6789", "passportNumber": "P1", "licenseNumber": "L1"}),
        ),
        (
            "ssh",
            5,
            "sshKey",
            json!({"privateKey": PRIVATE_KEY, "publicKey": PUBLIC_KEY, "fingerprint": FINGERPRINT}),
        ),
        (
            "bank",
            6,
            "bankAccount",
            json!({"bankName": "Bank", "accountNumber": "000123", "pin": "9999"}),
        ),
        (
            "licence",
            7,
            "driversLicense",
            json!({"firstName": "Alice", "lastName": "Doe", "licenseNumber": "DL-7"}),
        ),
        (
            "passport",
            8,
            "passport",
            json!({"givenName": "Alice", "surname": "Doe", "passportNumber": "PP-8"}),
        ),
    ]
}

/// The legacy type object name of each type.
fn legacy_object(item_type: i64) -> Option<&'static str> {
    match item_type {
        1 => Some("login"),
        3 => Some("card"),
        4 => Some("identity"),
        5 => Some("sshKey"),
        6 => Some("bankAccount"),
        7 => Some("driversLicense"),
        8 => Some("passport"),
        _ => None,
    }
}

fn common_secrets(id: &str) -> Value {
    json!({
        "name": format!("{id} name"),
        "notes": format!("{id} notes"),
        "fields": [
            {"name": "shown", "value": "visible", "type": 0},
            {"name": "hidden", "value": format!("{id} hidden"), "type": 1},
        ],
    })
}

/// The values each reveal must return, per item id.
fn expected_reveals(id: &str) -> Vec<(SecretField, String)> {
    let mut expected = vec![
        (SecretField::Notes, format!("{id} notes")),
        (SecretField::CustomField(1), format!("{id} hidden")),
    ];
    let typed: &[(SecretField, &str)] = match id {
        "login" => &[(SecretField::Password, "pw-1"), (SecretField::Totp, TOTP_SECRET)],
        "card" => {
            &[(SecretField::CardNumber, "4111 1111 1111 1234"), (SecretField::CardCode, "123")]
        }
        "identity" => &[
            (SecretField::Ssn, "123-45-6789"),
            (SecretField::PassportNumber, "P1"),
            (SecretField::LicenseNumber, "L1"),
        ],
        "ssh" => &[(SecretField::SshPrivateKey, PRIVATE_KEY)],
        "bank" => &[(SecretField::AccountNumber, "000123"), (SecretField::Pin, "9999")],
        "licence" => &[(SecretField::LicenseNumber, "DL-7")],
        "passport" => &[(SecretField::PassportNumber, "PP-8")],
        _ => &[],
    };
    expected.extend(typed.iter().map(|(field, value)| (*field, (*value).to_owned())));
    expected
}

fn assert_every_type(vault: &Vault, format: ItemFormat) {
    for (id, item_type, _, _) in every_type() {
        let summary = vault.item(id).unwrap();
        assert_eq!(summary.item_type.wire_number(), item_type, "{id}");
        assert_eq!(summary.format, format, "{id}");
        assert_eq!(summary.readability, Readability::Full, "{id}");
        assert_eq!(summary.name, format!("{id} name"));
        assert_eq!(
            summary.fields,
            [
                FieldSummary { name: "shown".into(), kind: FieldKind::Text },
                FieldSummary { name: "hidden".into(), kind: FieldKind::Hidden },
            ],
            "{id}"
        );
        assert!(summary.warnings.is_empty(), "{id}: {:?}", summary.warnings);
        let revealed = expected_reveals(id);
        let mut stored: Vec<SecretField> = SecretField::ALL
            .into_iter()
            .filter(|field| revealed.iter().any(|(expected, _)| expected == field))
            .collect();
        // Both custom fields hold a value, the shown one too.
        stored.extend([SecretField::CustomField(0), SecretField::CustomField(1)]);
        assert_eq!(summary.stored_secrets, stored, "{id}");
        for (field, value) in revealed {
            let revealed =
                vault.reveal(id, field).unwrap_or_else(|error| panic!("{id} {field:?}: {error}"));
            assert_eq!(revealed.as_str(), value, "{id} {field:?}");
        }
    }

    let login = vault.item("login").unwrap();
    assert_eq!(login.subtitle.as_deref(), Some("alice"));
    assert_eq!(login.uris, ["https://a.example"]);
    assert!(login.has_password && login.has_totp);
    let card = vault.item("card").unwrap();
    assert_eq!(
        card.card,
        Some(CardSummary {
            brand: Some("Visa".into()),
            last_four: Some("1234".into()),
            cardholder_name: Some("Alice".into()),
            exp_month: Some("7".into()),
            exp_year: Some("2031".into()),
        })
    );
    assert_eq!(card.subtitle.as_deref(), Some("Visa, *1234"));
    let identity = vault.item("identity").unwrap();
    assert_eq!(identity.subtitle.as_deref(), Some("Alice Doe"));
    assert_eq!(
        identity.identity,
        Some(IdentitySummary {
            first_name: Some("Alice".into()),
            last_name: Some("Doe".into()),
            city: Some("Lisbon".into()),
            email: Some("alice@example.com".into()),
            ..IdentitySummary::default()
        })
    );
    // The identity's numbers are secrets: no summary carries them.
    let summarized = format!("{identity:?}");
    for secret in ["123-45-6789", "\"P1\"", "\"L1\""] {
        assert!(
            !summarized.contains(secret),
            "(identity summary): expected no secret number | received: {secret} in it"
        );
    }
    assert_eq!(vault.item("licence").unwrap().subtitle.as_deref(), Some("Alice Doe"));
    assert_eq!(vault.item("passport").unwrap().subtitle.as_deref(), Some("Alice Doe"));
    assert_eq!(vault.item("bank").unwrap().subtitle.as_deref(), Some("Bank"));
    let ssh = vault.item("ssh").unwrap().ssh_key.as_ref().unwrap();
    assert_eq!(ssh.public_key.as_deref(), Some(PUBLIC_KEY));
    assert_eq!(ssh.fingerprint.as_deref(), Some(FINGERPRINT));
    assert_eq!(ssh.policy, KeyPolicy::vault_default());
    assert_eq!(vault.item("ssh").unwrap().subtitle.as_deref(), Some(FINGERPRINT));

    let code = vault.totp("login", 59).unwrap();
    assert_eq!((code.code.as_str(), code.seconds_remaining), ("287082", 1));
}

#[test]
fn field_level_items_of_every_type_summarise_and_reveal() {
    let mut fixture = Fixture::new(false);
    let mut ciphers = Vec::new();
    for (index, (id, item_type, _, data)) in every_type().into_iter().enumerate() {
        let mut secret = common_secrets(id);
        if let Some(object) = legacy_object(item_type) {
            let mut data = data;
            // Legacy SSH items name the fingerprint `keyFingerprint`.
            if let Some(fingerprint) = data.as_object_mut().unwrap().remove("fingerprint") {
                data["keyFingerprint"] = fingerprint;
            }
            secret[object] = data;
        }
        // Every other item has its own key, so both key paths are covered.
        ciphers.push(fixture.field_item(id, item_type, secret, index % 2 == 0));
    }
    let vault = fixture.vault(ciphers);
    assert_eq!(vault.keys().version(), AccountVersion::V1);
    assert_every_type(&vault, ItemFormat::FieldLevel);
}

#[test]
fn sealed_blob_items_of_every_type_summarise_and_reveal() {
    let mut fixture = Fixture::new(true);
    let ciphers = every_type()
        .into_iter()
        .map(|(id, item_type, blob_type, data)| {
            let mut content = common_secrets(id);
            let mut type_data = data;
            type_data["type"] = json!(blob_type);
            content["typeData"] = type_data;
            fixture.blob_item(id, item_type, &content)
        })
        .collect();
    let vault = fixture.vault(ciphers);
    assert_eq!(vault.keys().version(), AccountVersion::V2);
    assert_every_type(&vault, ItemFormat::SealedBlob);
}

#[test]
fn pascal_case_items_read_like_camel_case() {
    let mut fixture = Fixture::new(false);
    let item = fixture.field_item(
        "login",
        1,
        json!({"name": "n", "login": {"username": "u", "password": "p"}, "fields": [{"name": "f", "value": "v", "type": 1}]}),
        false,
    );
    let pascal = json!({
        "Id": item["id"], "Type": item["type"], "Name": item["name"], "Key": null,
        "Login": {"Username": item["login"]["username"], "Password": item["login"]["password"]},
        "Fields": [{"Name": item["fields"][0]["name"], "Value": item["fields"][0]["value"], "Type": 1}],
        "Favorite": true, "DeletedDate": "2026-12-01T00:00:00Z",
    });
    let vault = fixture.vault(vec![pascal]);
    let summary = vault.item("login").unwrap();
    assert_eq!((summary.name.as_str(), summary.subtitle.as_deref()), ("n", Some("u")));
    assert!(summary.favorite && summary.deleted && !summary.archived);
    // No TOTP seed and no notes: only what is there counts as stored.
    assert_eq!(summary.stored_secrets, [SecretField::Password, SecretField::CustomField(0)]);
    assert_eq!(vault.reveal("login", SecretField::Password).unwrap().as_str(), "p");
    assert_eq!(vault.reveal("login", SecretField::CustomField(0)).unwrap().as_str(), "v");
}

#[test]
fn organization_items_folders_and_collections_use_their_keys() {
    let mut fixture = Fixture::new(false);
    let item = fixture.field_item(
        "shared",
        1,
        json!({"organizationId": ORGANIZATION, "name": "Shared", "login": {"password": "org-pw"}}),
        true,
    );
    let mut item = item;
    item["collectionIds"] = json!(["col-1"]);
    let vault = fixture.vault(vec![item]);
    let summary = vault.item("shared").unwrap();
    assert_eq!(summary.organization_id.as_deref(), Some(ORGANIZATION));
    assert_eq!(summary.collection_ids, ["col-1"]);
    assert_eq!(summary.name, "Shared");
    assert_eq!(vault.reveal("shared", SecretField::Password).unwrap().as_str(), "org-pw");
    assert_eq!(vault.folders(), [Folder { id: "folder-1".into(), name: "Work".into() }]);
    let names: Vec<&str> = vault.collections().iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Ops", "a@example.com"]);
    assert!(vault.warnings().is_empty(), "{:?}", vault.warnings());
}

#[test]
fn an_organization_key_that_does_not_open_is_a_warning_not_a_failure() {
    let mut fixture = Fixture::new(false);
    let item = fixture.field_item(
        "shared",
        2,
        json!({"organizationId": ORGANIZATION, "name": "Shared"}),
        false,
    );
    let mut sync = fixture.sync(vec![item]);
    sync["profile"]["organizations"][0]["key"] = json!("4.AAAA");
    let account = test_account(&fixture.user_key, &mut fixture.rng);
    let vault =
        Vault::from_sync_json(sync.to_string().as_bytes(), account, &mut fixture.rng).unwrap();
    assert!(
        vault.warnings().iter().any(|w| w.starts_with("organization org-1: key unavailable")),
        "expected an organization key warning | received: {:?}",
        vault.warnings()
    );
    let summary = vault.item("shared").unwrap();
    assert!(
        matches!(&summary.readability, Readability::Unsupported { reason } if reason.contains("the key of organization org-1")),
        "{:?}",
        summary.readability
    );
    assert!(matches!(
        vault.reveal("shared", SecretField::Notes),
        Err(VaultError::Unreadable { .. })
    ));
}

#[test]
fn unknown_and_misshapen_items_are_unsupported_and_the_rest_still_read() {
    let mut fixture = Fixture::new(false);
    let unknown = fixture.field_item("future", 42, json!({"name": "Future"}), false);
    let note = fixture.field_item("note", 2, json!({"name": "Note"}), false);
    let misshapen = json!({"id": "bad", "type": 1, "fields": "not a list"});
    let foreign_key = {
        let mut item = fixture.field_item("foreign", 2, json!({"name": "x"}), false);
        let stranger = SymmetricKey::generate_aes256_cbc_hmac(&mut fixture.rng);
        let other = SymmetricKey::generate_aes256_cbc_hmac(&mut fixture.rng);
        item["key"] = json!(other.wrap_with(&stranger, &mut fixture.rng).unwrap().to_string());
        item
    };
    let vault = fixture.vault(vec![unknown, misshapen, note, foreign_key]);

    let future = vault.item("future").unwrap();
    assert_eq!(future.item_type, ItemType::Unknown(42));
    assert_eq!(future.name, "Future");
    assert_eq!(
        future.readability,
        Readability::Unsupported { reason: "(item type): expected 1 to 8 | received: 42".into() }
    );

    let bad = vault.item("bad").unwrap();
    assert!(
        matches!(&bad.readability, Readability::Unsupported { reason } if reason.starts_with("(item JSON): expected the item shape")),
        "{:?}",
        bad.readability
    );
    assert!(matches!(vault.reveal("bad", SecretField::Notes), Err(VaultError::Unreadable { .. })));

    let foreign = vault.item("foreign").unwrap();
    assert!(matches!(foreign.readability, Readability::Unsupported { .. }));
    assert_eq!(vault.item("note").unwrap().readability, Readability::Full);
    assert_eq!(vault.items().count(), 4);
}

#[test]
fn an_undecryptable_field_makes_the_item_partial() {
    let mut fixture = Fixture::new(false);
    let mut item = fixture.field_item(
        "login",
        1,
        json!({"name": "Login", "login": {"username": "u", "password": "p"}}),
        false,
    );
    let stranger = SymmetricKey::generate_aes256_cbc_hmac(&mut fixture.rng);
    item["login"]["username"] = json!(encrypt_field(&stranger, "x", &mut fixture.rng).unwrap());
    item["login"]["password"] = json!("2.not|an|encstring");
    let vault = fixture.vault(vec![item]);
    let summary = vault.item("login").unwrap();
    assert_eq!(summary.name, "Login");
    assert_eq!(summary.subtitle, None);
    let Readability::Partial { reasons } = &summary.readability else {
        panic!("expected Partial | received: {:?}", summary.readability);
    };
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].starts_with("username: "), "{reasons:?}");
    // The password is listed as present; revealing it reports why it fails.
    assert!(summary.has_password);
    assert!(matches!(
        vault.reveal("login", SecretField::Password),
        Err(VaultError::Unreadable { id, .. }) if id == "login"
    ));
}

#[test]
fn ssh_policy_comes_from_custom_fields_with_warnings_for_bad_values() {
    let mut fixture = Fixture::new(false);
    let item = fixture.field_item(
        "ssh",
        5,
        json!({
            "name": "Deploy key",
            "sshKey": {"privateKey": PRIVATE_KEY, "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "MD5:00"},
            "fields": [
                {"name": "chaveiro.gate", "value": "none", "type": 0},
                {"name": "chaveiro.retain", "value": "8h", "type": 0},
                {"name": "chaveiro.max_retain", "value": "1d", "type": 0},
                {"name": "chaveiro.origins", "value": "local,wsl", "type": 0},
                {"name": "chaveiro.burst", "value": "sometimes", "type": 0},
                {"name": "chaveiro.prompt", "value": "tty-only", "type": 3},
                {"name": "unrelated", "value": "secret", "type": 1},
            ],
        }),
        false,
    );
    let vault = fixture.vault(vec![item]);
    let summary = vault.item("ssh").unwrap();
    let ssh = summary.ssh_key.as_ref().unwrap();
    assert_eq!(ssh.policy.gate, Gate::None);
    assert_eq!(ssh.policy.retain, Retention::For(Duration::from_secs(8 * 3600)));
    assert_eq!(ssh.policy.origins, [OriginRule::Local, OriginRule::Wsl]);
    assert!(!ssh.policy.burst, "an invalid burst value takes the strict value");
    assert_eq!(ssh.policy.prompt, KeyPolicy::vault_default().prompt, "linked fields are ignored");
    assert_eq!(ssh.policy_fields.len(), 5);
    assert!(!ssh.policy_fields.iter().any(|(name, _)| name == "unrelated"));
    assert_eq!((ssh.public_key.as_deref(), ssh.fingerprint.as_deref()), (None, None));
    let warnings = summary.warnings.join("\n");
    for expected in ["(SSH public key blob)", "(SSH fingerprint)", "(chaveiro.burst)"] {
        assert!(warnings.contains(expected), "expected {expected} | received: {warnings}");
    }
    assert_eq!(vault.reveal("ssh", SecretField::SshPrivateKey).unwrap().as_str(), PRIVATE_KEY);
}

#[test]
fn the_certificate_field_is_kept_apart_from_the_policy_and_leaves_it_alone() {
    let mut fixture = Fixture::new(false);
    let line = "ssh-ed25519-cert-v01@openssh.com AAAAexample alice@example.com";
    let item = ssh_item_with_fields(
        &mut fixture,
        &[("chaveiro.gate", "none"), (" Chaveiro.Certificate ", line)],
    );
    let vault = fixture.vault(vec![item]);
    let summary = vault.item("ssh").unwrap();
    let ssh = summary.ssh_key.as_ref().unwrap();

    assert_eq!(ssh.certificate.as_deref(), Some(line), "(certificate field)");
    assert_eq!(ssh.policy.gate, Gate::None, "(policy next to a certificate field)");
    assert_eq!(
        ssh.policy_fields,
        [("chaveiro.gate".to_owned(), "none".to_owned())],
        "(policy fields): expected the certificate left out"
    );
    assert!(summary.warnings.is_empty(), "received: {:?}", summary.warnings);
}

#[test]
fn an_empty_certificate_field_is_no_certificate_and_a_second_one_is_reported() {
    let mut fixture = Fixture::new(false);
    let item = ssh_item_with_fields(&mut fixture, &[("chaveiro.certificate", "  ")]);
    let vault = fixture.vault(vec![item]);
    let summary = vault.item("ssh").unwrap();
    assert_eq!(summary.ssh_key.as_ref().unwrap().certificate, None);
    assert!(summary.warnings.is_empty(), "received: {:?}", summary.warnings);

    let mut fixture = Fixture::new(false);
    let item = ssh_item_with_fields(
        &mut fixture,
        &[("chaveiro.certificate", "first"), ("chaveiro.certificate", "second")],
    );
    let vault = fixture.vault(vec![item]);
    let summary = vault.item("ssh").unwrap();
    assert_eq!(summary.ssh_key.as_ref().unwrap().certificate.as_deref(), Some("first"));
    assert_eq!(
        summary.warnings,
        [
            "(chaveiro.certificate): expected one field of this name | received: 2; the first one is used"
        ]
    );
}

/// An SSH item with `fields` (plaintext name and value pairs), field-level.
fn ssh_item_with_fields(fixture: &mut Fixture, fields: &[(&str, &str)]) -> Value {
    let fields: Vec<Value> = fields
        .iter()
        .map(|(name, value)| json!({"name": name, "value": value, "type": 0}))
        .collect();
    fixture.field_item(
        "ssh",
        5,
        json!({
            "name": "Deploy key",
            "sshKey": {"privateKey": PRIVATE_KEY, "publicKey": PUBLIC_KEY, "keyFingerprint": FINGERPRINT},
            "fields": fields,
        }),
        false,
    )
}

/// Regression: a custom field whose name or value did not decrypt was skipped, so a server
/// could corrupt `chaveiro.gate=master` and get the one-click default.
#[test]
fn an_undecryptable_field_on_an_ssh_item_makes_its_policy_strict() {
    for (index, part) in [(0, "name"), (0, "value"), (1, "name")] {
        let mut fixture = Fixture::new(false);
        let mut item = ssh_item_with_fields(
            &mut fixture,
            &[("chaveiro.gate", "master"), ("note", "x"), ("chaveiro.burst", "true")],
        );
        item["fields"][index][part] = json!("2.not|an|encstring");
        let vault = fixture.vault(vec![item]);
        let summary = vault.item("ssh").unwrap();
        let policy = &summary.ssh_key.as_ref().unwrap().policy;
        assert_eq!(
            (policy.gate, policy.retain, policy.burst),
            (Gate::Master, Retention::Never, false),
            "field {index} {part}: expected the strict policy | received: {policy:?}"
        );
        assert!(
            summary
                .warnings
                .iter()
                .any(|warning| warning.contains("every setting takes its strict value")),
            "field {index} {part}: {:?}",
            summary.warnings
        );
    }
}

/// Regression: the vault only passed fields named exactly `chaveiro.*` to the policy, so
/// `Chaveiro.gate=master` on an item was dropped and the one-click default applied.
#[test]
fn a_policy_field_with_another_case_or_blanks_still_sets_the_policy() {
    for name in ["Chaveiro.gate", "chaveiro.gate ", " CHAVEIRO.Gate"] {
        let mut fixture = Fixture::new(false);
        let item = ssh_item_with_fields(&mut fixture, &[(name, "master")]);
        let vault = fixture.vault(vec![item]);
        let policy = &vault.item("ssh").unwrap().ssh_key.as_ref().unwrap().policy;
        assert_eq!(
            policy.gate,
            Gate::Master,
            "field {name:?}: expected gate master | received: {policy:?}"
        );
    }
}

/// Regression: an SSH item of an organization could loosen its policy like a personal one,
/// and a hostile server can add the user to an organization whose key it knows.
#[test]
fn organization_ssh_items_cannot_loosen_the_default_policy() {
    let mut fixture = Fixture::new(false);
    let item = fixture.field_item(
        "org-ssh",
        5,
        json!({
            "organizationId": ORGANIZATION,
            "name": "Shared deploy key",
            "sshKey": {"privateKey": PRIVATE_KEY, "publicKey": PUBLIC_KEY, "keyFingerprint": FINGERPRINT},
            "fields": [
                {"name": "chaveiro.gate", "value": "none", "type": 0},
                {"name": "chaveiro.origins", "value": "local,forwarded:*", "type": 0},
                {"name": "chaveiro.prompt", "value": "gui-only", "type": 0},
            ],
        }),
        true,
    );
    let personal = ssh_item_with_fields(&mut fixture, &[("chaveiro.gate", "none")]);
    let vault = fixture.vault(vec![item, personal]);

    let summary = vault.item("org-ssh").unwrap();
    let ssh = summary.ssh_key.as_ref().unwrap();
    assert!(ssh.organization_owned);
    assert_eq!(ssh.policy.gate, Gate::Confirm, "a looser gate is ignored");
    assert_eq!(ssh.policy.origins, [OriginRule::Local], "a looser origin list is ignored");
    assert_eq!(ssh.policy.prompt, chaveiro_core::policy::PromptMode::GuiOnly, "stricter applies");
    assert!(
        summary.warnings.iter().any(|warning| warning.contains("organization org-1")),
        "{:?}",
        summary.warnings
    );

    let personal = vault.item("ssh").unwrap().ssh_key.as_ref().unwrap();
    assert!(!personal.organization_owned);
    assert_eq!(personal.policy.gate, Gate::None, "a personal item may loosen the default");
}

#[test]
fn a_partial_ssh_item_warns_about_its_policy() {
    let mut fixture = Fixture::new(false);
    let mut item = ssh_item_with_fields(&mut fixture, &[("chaveiro.gate", "none")]);
    item["sshKey"]["publicKey"] = json!("2.not|an|encstring");
    let vault = fixture.vault(vec![item]);
    let summary = vault.item("ssh").unwrap();
    assert!(matches!(summary.readability, Readability::Partial { .. }));
    assert_eq!(summary.ssh_key.as_ref().unwrap().policy.gate, Gate::None);
    assert!(
        summary
            .warnings
            .iter()
            .any(|warning| warning
                .starts_with("(policy): expected an item that decrypts completely")),
        "{:?}",
        summary.warnings
    );
}

#[test]
fn reveal_names_missing_items_and_fields() {
    let mut fixture = Fixture::new(false);
    let item =
        fixture.field_item("login", 1, json!({"name": "L", "login": {"username": "u"}}), false);
    let vault = fixture.vault(vec![item]);
    assert_eq!(
        vault.reveal("nope", SecretField::Password).unwrap_err(),
        VaultError::ItemNotFound { id: "nope".into() }
    );
    assert_eq!(
        vault.reveal("login", SecretField::Password).unwrap_err().to_string(),
        "(item login): expected a password | received: a type 1 item without one"
    );
    assert!(matches!(
        vault.reveal("login", SecretField::CustomField(3)),
        Err(VaultError::FieldAbsent { field: SecretField::CustomField(3), .. })
    ));
    assert!(!vault.item("login").unwrap().has_password);
    assert!(matches!(vault.totp("login", 0), Err(VaultError::FieldAbsent { .. })));
}

#[test]
fn items_are_found_through_the_id_index_and_the_first_of_an_id_wins() {
    let mut fixture = Fixture::new(false);
    let ciphers = ["one", "two", "one"]
        .into_iter()
        .zip(["First", "Second", "Third"])
        .map(|(id, name)| {
            fixture.field_item(id, 1, json!({"name": name, "login": {"username": "u"}}), false)
        })
        .collect();
    let mut vault = fixture.vault(ciphers);
    let name = |vault: &Vault, id: &str| vault.item(id).map(|item| item.name.clone());
    assert_eq!(name(&vault, "one").as_deref(), Some("First"), "(id one): expected the first");
    assert_eq!(name(&vault, "two").as_deref(), Some("Second"));
    assert_eq!(vault.stored_item("one").unwrap().summary.name, "First");
    // Nothing else finds an item: a lookup does not walk the list.
    vault.positions.clear();
    assert_eq!(name(&vault, "one"), None, "(emptied index): expected no scan to find it");
    assert!(vault.stored_item("two").is_none());
    assert!(matches!(vault.item_extras("two"), Err(VaultError::ItemNotFound { .. })));
    assert!(matches!(
        vault.reveal("two", SecretField::Password),
        Err(VaultError::ItemNotFound { .. })
    ));
}

#[test]
fn a_body_that_is_not_a_sync_response_is_malformed() {
    let mut fixture = Fixture::new(false);
    for (body, received) in [
        (&b"<html>"[..], "6 bytes that are not JSON"),
        (&br#"{"ciphers":[]}"#[..], "missing field `profile`"),
    ] {
        let account = test_account(&fixture.user_key, &mut fixture.rng);
        let error = Vault::from_sync_json(body, account, &mut fixture.rng).unwrap_err();
        assert!(
            matches!(&error, VaultError::Malformed { received: text, .. } if text.contains(received)),
            "expected Malformed with {received:?} | received: {error}"
        );
    }
}

#[test]
fn last_four_digits_skip_separators_and_need_four() {
    let cases = [
        ("4111 1111-1111 1234", Some("1234")),
        ("1234", Some("1234")),
        ("12 3", None),
        ("", None),
        ("５５５５ 9876", Some("9876")),
        ("1x2y3z4", Some("1234")),
    ];
    for (number, expected) in cases {
        assert_eq!(last_four_digits(number).as_deref(), expected, "number {number:?}");
    }
}

#[test]
fn debug_output_holds_counts_not_content() {
    let mut fixture = Fixture::new(false);
    let item = fixture.field_item("login", 1, json!({"name": "Secret name"}), false);
    let vault = fixture.vault(vec![item]);
    let debug = format!("{vault:?}");
    assert_eq!(
        debug,
        "Vault { version: V1, organizations: 1, items: 1, folders: 1, collections: 2, warnings: 0 }"
    );
}

/// A field-level login with every field an edit starts from, and a linked field.
fn editable_login(match_type: Value) -> Value {
    json!({
        "name": "Mail",
        "notes": "note text",
        "login": {
            "username": "ana",
            "password": "pw-1",
            "totp": TOTP_SECRET,
            "uris": [
                {"uri": "https://mail.example", "match": match_type},
                {"uri": "https://webmail.example", "match": null},
            ],
        },
        "fields": [
            {"name": "region", "value": "eu", "type": 0},
            {"name": "pin", "value": "4321", "type": 1},
            {"name": "admin", "value": "true", "type": 2},
            {"name": "linked", "value": null, "type": 3, "linkedId": 100},
        ],
    })
}

#[test]
fn a_login_reads_back_as_the_content_an_edit_starts_from() {
    let mut fixture = Fixture::new(false);
    let mut login = fixture.field_item("login", 1, editable_login(json!(1)), true);
    login["favorite"] = json!(true);
    login["folderId"] = json!("folder-1");
    let note = fixture.field_item("note", 2, json!({"name": "Note"}), false);
    let odd_match = fixture.field_item("odd", 1, editable_login(json!(9)), false);
    let vault = fixture.vault(vec![login, note, odd_match]);

    let item = vault.login_item("login").unwrap();

    let expected = LoginItem {
        name: "Mail".into(),
        notes: Some(Zeroizing::new("note text".into())),
        username: Some("ana".into()),
        password: Some(Zeroizing::new("pw-1".into())),
        totp: Some(Zeroizing::new(TOTP_SECRET.into())),
        uris: vec![
            LoginUri { uri: Some("https://mail.example".into()), match_type: Some(UriMatch::Host) },
            LoginUri::new("https://webmail.example"),
        ],
        // The linked field stays in its place, with its link.
        fields: vec![
            CustomField::text("region", "eu"),
            CustomField::hidden("pin", Zeroizing::new("4321".into())),
            CustomField::boolean("admin", true),
            CustomField { name: Some("linked".into()), value: CustomValue::Linked(Some(100)) },
        ],
        favorite: true,
        folder_id: Some("folder-1".into()),
    };
    assert_eq!(item, expected, "(login item): expected every modelled field");

    let refused = |id: &str| match vault.login_item(id) {
        Err(VaultError::Unreadable { reason, .. }) => reason,
        other => panic!("(login_item {id}): expected Unreadable | received: {other:?}"),
    };
    assert_eq!(refused("note"), "(item type): expected a login (1) | received: type 2");
    assert_eq!(refused("odd"), "(uri 0 match): expected 0 to 5 | received: 9");
    assert!(
        matches!(vault.login_item("gone"), Err(VaultError::ItemNotFound { .. })),
        "(unknown id): expected ItemNotFound"
    );
}

#[test]
fn a_login_reads_back_its_nulls_as_nulls_and_keeps_linked_fields_in_place() {
    let mut fixture = Fixture::new(false);
    let sparse = json!({
        "name": "Sparse",
        "login": {"uris": [{"uri": null, "match": 3}, {"uri": "https://a.example"}]},
        "fields": [
            {"name": "shown-as", "value": null, "type": 3, "linkedId": 101},
            {"name": null, "value": "unnamed", "type": 0},
            {"name": "empty", "value": null, "type": 1},
            {"name": "unset", "value": null, "type": 2},
            {"name": "blank", "value": "", "type": 0},
        ],
    });
    let odd_flag = json!({
        "name": "Odd flag",
        "fields": [{"name": "admin", "value": "yes", "type": 2}],
    });
    let sparse = fixture.field_item("sparse", 1, sparse, false);
    let odd_flag = fixture.field_item("odd-flag", 1, odd_flag, false);
    let vault = fixture.vault(vec![sparse, odd_flag]);

    let item = vault.login_item("sparse").unwrap();

    assert_eq!(
        item.uris,
        [
            LoginUri { uri: None, match_type: Some(UriMatch::Exact) },
            LoginUri::new("https://a.example"),
        ]
    );
    assert_eq!(
        item.fields,
        [
            CustomField { name: Some("shown-as".into()), value: CustomValue::Linked(Some(101)) },
            CustomField { name: None, value: CustomValue::Text(Some("unnamed".into())) },
            CustomField { name: Some("empty".into()), value: CustomValue::Hidden(None) },
            CustomField { name: Some("unset".into()), value: CustomValue::Boolean(None) },
            CustomField::text("blank", ""),
        ]
    );
    match vault.login_item("odd-flag") {
        Err(VaultError::Unreadable { reason, .. }) => assert_eq!(
            reason,
            "(field 0 value): expected true or false for a checkbox | received: \"yes\""
        ),
        other => panic!("(odd checkbox): expected Unreadable | received: {other:?}"),
    }
}

#[test]
fn an_item_asks_reprompt_only_when_the_account_says_so() {
    let mut fixture = Fixture::new(false);
    let mut guarded =
        fixture.field_item("guarded", 2, json!({"name": "A", "secureNote": {}}), false);
    guarded["reprompt"] = json!(1);
    let mut plain = fixture.field_item("plain", 2, json!({"name": "B", "secureNote": {}}), false);
    plain["reprompt"] = json!(0);
    let vault = fixture.vault(vec![guarded, plain]);

    assert!(vault.asks_reprompt("guarded"), "(reprompt 1): expected it asked");
    assert!(!vault.asks_reprompt("plain"), "(reprompt 0): expected it not asked");
    assert!(!vault.asks_reprompt("nothing"), "(no such item): expected it not asked");
}

#[test]
fn item_extras_count_what_the_item_readers_leave_out() {
    let mut fixture = Fixture::new(false);
    let mut login = fixture.field_item(
        "login",
        1,
        json!({"name": "GitHub", "login": {"username": "alice"}}),
        false,
    );
    login["attachments"] = json!([{"id": "a-1"}, {"id": "a-2"}]);
    login["passwordHistory"] = json!([{"password": "2.x|y|z"}]);
    login["login"]["fido2Credentials"] = json!([{"credentialId": "2.x|y|z"}]);
    login["reprompt"] = json!(1);
    login["login"]["autofillOnPageLoad"] = json!(true);
    login["revisionDate"] = json!("2026-12-01T10:00:00.000Z");
    login["login"]["passwordRevisionDate"] = json!("2026-11-01T10:00:00.000Z");
    let plain = fixture.field_item("plain", 2, json!({"name": "Note", "secureNote": {}}), false);
    let vault = fixture.vault(vec![login, plain]);

    assert_eq!(
        vault.item_extras("login").unwrap(),
        ItemExtras {
            attachments: 2,
            passkeys: 1,
            password_history: 1,
            reprompt: true,
            autofill_on_page_load: true,
            revision_date: Some("2026-12-01T10:00:00.000Z".to_owned()),
            password_revision_date: true,
            unmodelled: Vec::new(),
        }
    );
    assert_eq!(
        vault.item_extras("plain").unwrap(),
        ItemExtras {
            revision_date: Some("2026-11-30T10:00:00Z".to_owned()),
            ..ItemExtras::default()
        },
        "(a note with nothing beyond its content): expected its revision date alone"
    );
    assert!(
        matches!(vault.item_extras("nothing"), Err(VaultError::ItemNotFound { .. })),
        "(item extras of an unknown id): expected ItemNotFound"
    );
}

#[test]
fn ssh_key_parts_read_the_name_notes_and_fields_of_an_ssh_key_item_only() {
    let mut fixture = Fixture::new(false);
    let ssh = ssh_item_with_fields(&mut fixture, &[("chaveiro.gate", "master")]);
    let note = fixture.field_item("note", 2, json!({"name": "Note", "secureNote": {}}), false);
    let vault = fixture.vault(vec![ssh, note]);

    let parts = vault.ssh_key_parts("ssh").unwrap();
    assert_eq!(parts.name, "Deploy key");
    assert_eq!(parts.fields, [CustomField::text("chaveiro.gate", "master")]);
    match vault.ssh_key_parts("note") {
        Err(VaultError::Unreadable { reason, .. }) => {
            assert!(reason.starts_with("(item type): expected an SSH key"), "{reason}");
        }
        other => panic!("(ssh key parts of a note): expected Unreadable | received: {other:?}"),
    }
}

#[test]
fn keys_the_client_does_not_model_are_named_and_empty_ones_are_not() {
    let mut fixture = Fixture::new(false);
    let mut login = fixture.field_item(
        "login",
        1,
        json!({"name": "GitHub", "login": {"username": "alice", "uris": [{"uri": "https://github.com"}]}}),
        false,
    );
    login["archivedDate"] = json!("2026-12-01T10:00:00.000Z");
    login["login"]["someNewField"] = json!("kept by a newer client");
    login["login"]["uris"][0]["someUriSetting"] = json!(1);
    login["login"]["httpAuthenticationEnabled"] = json!(false);
    login["login"]["fido2Credentials"] = json!([]);
    login["deletedDate"] = Value::Null;
    login["newEmptyList"] = json!([]);
    let plain =
        fixture.field_item("plain", 2, json!({"name": "Note", "secureNote": {"type": 0}}), false);
    let vault = fixture.vault(vec![login, plain]);
    let mut named = vault.item_extras("login").unwrap().unmodelled;
    named.sort();
    assert_eq!(
        named,
        ["archivedDate", "login.someNewField", "login.uris[0].someUriSetting"],
        "(login with keys of a newer client): expected each named by its path, the empty ones not"
    );
    assert_eq!(
        vault.item_extras("plain").unwrap().unmodelled,
        Vec::<String>::new(),
        "(a plain note): expected nothing unmodelled"
    );
}

/// The keys a current Bitwarden server sends for each item in `/api/sync`, as its
/// `CipherDetailsResponseModel` and the type models (`CipherLoginModel` and the others)
/// name them, with the values a plain personal item has. Not captured from a server: the
/// shape follows the server's models, the values are made up.
fn as_a_server_sends_it(mut item: Value, item_type: &str) -> Value {
    let type_objects = [
        "login",
        "card",
        "identity",
        "secureNote",
        "sshKey",
        "bankAccount",
        "driversLicense",
        "passport",
    ];
    let object = item.as_object_mut().unwrap();
    for name in type_objects {
        object.entry(name).or_insert(Value::Null);
    }
    // `data` is the server's own copy of the type object, as a JSON string.
    let data = json!({"Name": object.get("name").cloned(), "Type": item_type}).to_string();
    for (key, value) in [
        ("object", json!("cipherDetails")),
        ("notes", Value::Null),
        ("fields", Value::Null),
        ("data", json!(data)),
        ("folderId", Value::Null),
        ("organizationId", Value::Null),
        ("favorite", json!(false)),
        ("edit", json!(true)),
        ("viewPassword", json!(true)),
        ("permissions", json!({"delete": true, "restore": true})),
        ("organizationUseTotp", json!(false)),
        ("collectionIds", json!([])),
        ("sharedFolderIds", Value::Null),
        ("creationDate", json!("2026-10-01T10:00:00.000Z")),
        ("deletedDate", Value::Null),
        ("archivedDate", Value::Null),
        ("reprompt", json!(0)),
        ("attachments", Value::Null),
        ("passwordHistory", Value::Null),
    ] {
        object.entry(key).or_insert(value);
    }
    item
}

#[test]
fn items_as_a_current_server_sends_them_hold_nothing_unmodelled() {
    let mut fixture = Fixture::new(false);
    let field = json!([{"type": 0, "name": "PIN", "value": "1234", "linkedId": null}]);
    let mut login = fixture.field_item(
        "login",
        1,
        json!({
            "name": "GitHub",
            "notes": "work account",
            "fields": field,
            "login": {
                "username": "alice",
                "password": "hunter2",
                "totp": TOTP_SECRET,
                "uri": "https://github.com",
                "uris": [{"uri": "https://github.com", "uriChecksum": "checksum"}],
            },
        }),
        false,
    );
    let wire = &mut login["login"];
    wire["uris"][0]["match"] = Value::Null;
    wire["passwordRevisionDate"] = json!("2026-11-01T10:00:00.000Z");
    wire["autofillOnPageLoad"] = Value::Null;
    wire["httpAuthenticationEnabled"] = Value::Null;
    wire["fido2Credentials"] = Value::Null;
    let card = fixture.field_item(
        "card",
        3,
        json!({"name": "Visa", "card": {
            "cardholderName": "Ana Souza", "brand": "Visa", "number": "4111111111111111",
            "expMonth": "7", "expYear": "2031", "code": "123",
        }}),
        false,
    );
    let identity = fixture.field_item(
        "identity",
        4,
        json!({"name": "Me", "identity": {
            "title": "Dr", "firstName": "Ana", "middleName": "M", "lastName": "Souza",
            "address1": "Rua A, 1", "address2": "Apto 2", "address3": "Bloco B",
            "city": "Recife", "state": "PE", "postalCode": "50000-000", "country": "BR",
            "company": "Acme", "email": "ana@example.com", "phone": "+55 81 0000-0000",
            "ssn": "000.000.000-00", "username": "ana", "passportNumber": "X0000000",
            "licenseNumber": "0000000",
        }}),
        false,
    );
    let note =
        fixture.field_item("note", 2, json!({"name": "Note", "secureNote": {"type": 0}}), false);
    let ssh = fixture.field_item(
        "ssh",
        5,
        json!({"name": "Deploy key", "sshKey": {
            "privateKey": PRIVATE_KEY, "publicKey": PUBLIC_KEY, "keyFingerprint": FINGERPRINT,
        }}),
        true,
    );
    let items = [(login, "1"), (card, "3"), (identity, "4"), (note, "2"), (ssh, "5")]
        .map(|(item, item_type)| as_a_server_sends_it(item, item_type));
    let vault = fixture.vault(items.to_vec());

    // Each reads as its type does, so the fixture is a readable item and not a refused one.
    let login = vault.login_item("login").unwrap();
    assert_eq!(login.username.as_deref(), Some("alice"), "(login as a server sends it)");
    vault.card_item("card").unwrap();
    vault.identity_item("identity").unwrap();
    vault.note_item("note").unwrap();
    vault.ssh_key_parts("ssh").unwrap();
    for id in ["login", "card", "identity", "note", "ssh"] {
        let extras = vault.item_extras(id).unwrap();
        assert_eq!(
            extras.unmodelled,
            Vec::<String>::new(),
            "({id} as a current server sends it): expected every key modelled or empty"
        );
    }
    assert!(
        vault.item_extras("login").unwrap().password_revision_date,
        "(login with a passwordRevisionDate): expected the date noted"
    );
}

#[test]
fn the_password_history_counts_from_the_oldest_and_opens_one_entry_at_a_time() {
    let mut fixture = Fixture::new(false);
    let mut login = fixture.field_item(
        "login",
        1,
        json!({"name": "GitHub", "login": {"username": "alice"}}),
        false,
    );
    let key = fixture.user_key.duplicate();
    // Stored newest first, as servers and clients keep it.
    let newer = fixture.encrypt_strings(&json!("second password"), &key);
    let older = fixture.encrypt_strings(&json!("first password"), &key);
    login["passwordHistory"] = json!([
        {"password": newer, "lastUsedDate": "2026-05-01T00:00:00.000Z"},
        {"password": older},
    ]);
    let vault = fixture.vault(vec![login]);

    assert_eq!(
        vault.password_history_dates("login").unwrap(),
        [None, Some("2026-05-01T00:00:00.000Z".to_owned())]
    );
    assert_eq!(*vault.previous_password("login", 1).unwrap(), "first password");
    assert_eq!(*vault.previous_password("login", 2).unwrap(), "second password");
    for number in [0, 3] {
        let error = vault.previous_password("login", number).unwrap_err().to_string();
        assert!(
            error.contains("numbered 1 to 2") && error.contains(&format!("received: {number}")),
            "(entry {number}): received: {error}"
        );
    }
}

#[test]
fn a_listed_login_carries_the_match_setting_of_each_uri() {
    let mut fixture = Fixture::new(false);
    let known = fixture.field_item("known", 1, editable_login(json!(3)), false);
    let unknown = fixture.field_item("unknown", 1, editable_login(json!(9)), false);
    let vault = fixture.vault(vec![known, unknown]);

    for (id, expected) in [("known", UriMatch::Exact), ("unknown", UriMatch::Never)] {
        let summary = vault.items().find(|item| item.id == id).unwrap();
        assert_eq!(summary.uris.len(), 2, "({id})");
        assert_eq!(summary.uri_matches, [Some(expected), None], "({id})");
    }
}

#[test]
fn only_an_item_the_server_marks_hides_its_password() {
    let mut fixture = Fixture::new(false);
    let mut hidden = fixture.field_item("hidden", 1, json!({"name": "A", "login": {}}), false);
    hidden["viewPassword"] = json!(false);
    let mut seen = fixture.field_item("seen", 1, json!({"name": "B", "login": {}}), false);
    seen["viewPassword"] = json!(true);
    let unmarked = fixture.field_item("unmarked", 1, json!({"name": "C", "login": {}}), false);
    let vault = fixture.vault(vec![hidden, seen, unmarked]);

    assert!(vault.hides_password("hidden"), "(viewPassword false): expected it hidden");
    for id in ["seen", "unmarked", "nothing"] {
        assert!(!vault.hides_password(id), "({id}): expected it not hidden");
    }
}
