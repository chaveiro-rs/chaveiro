// SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end tests against a real Vaultwarden. They run only when
//! `CHAVEIRO_TEST_VAULTWARDEN_URL` is set (see `tests/vaultwarden/README.md`) and print a
//! note otherwise. Each test registers a random account with client-side key generation
//! and creates its own items, so any empty or shared server works.

// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_core::policy::{Gate, OriginRule, PromptMode};
use chaveiro_vault::account::{
    Account, AccountError, AccountStatus, AccountWarning, KdfChange, LoginMethod,
    MAX_ATTACHMENT_SIZE, MemoryTokenStore, SystemClock, SystemRng, VaultWrite, system_rng,
};
use chaveiro_vault::api::{
    ApiError, ApiKey, HttpRequest, HttpTransport, Method, SecondFactor, ServerUrl,
    TwoFactorProvider, UreqTransport,
};
use chaveiro_vault::crypto::cipher::{decrypt_field, encrypt_field};
use chaveiro_vault::crypto::keys::SymmetricKey;
use chaveiro_vault::crypto::totp::Totp;
use chaveiro_vault::crypto::{ContentFormat, CryptoError, EncString};
use chaveiro_vault::model::{
    CardItem, CustomField, CustomValue, FieldKind, IdentityItem, ItemFormat, ItemType, LoginItem,
    LoginUri, NoteItem, Readability, SecretField, SshKeyItem, UriMatch,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[path = "vaultwarden/seed.rs"]
mod seed;

use seed::{
    ITERATIONS, Seeded, call, call_ok, field, hidden, random_hex, register,
    register_with_iterations, server_url, text,
};

const TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
// A made-up Ed25519 public key with the real blob layout; the server stores it as text.
const SSH_PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMlVkXwN8YFfq+GJ5d3iGjc5dFTKDtTKSI3ef9wEj9rS chaveiro-test";
const SSH_FINGERPRINT: &str = "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8";
const SSH_PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a real key, stored and returned as text\n-----END OPENSSH PRIVATE KEY-----\n";

type LiveAccount = Account<UreqTransport, MemoryTokenStore, SystemClock, SystemRng>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("chaveiro-vault-it-{}", random_hex(8))))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Seeded {
    fn open(&self, dir: &TempDir) -> LiveAccount {
        Account::open(
            UreqTransport::new(),
            ServerUrl::parse(&self.url).unwrap(),
            &dir.0,
            MemoryTokenStore::new(),
            SystemClock,
            system_rng(),
        )
        .unwrap()
    }
}

#[test]
fn password_login_reads_every_item_type_and_unlocks_offline() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let login = seeded.create_item(1, &json!({
        "name": "Example login", "notes": "login notes",
        "login": {"username": "alice", "password": "login-password", "totp": TOTP_SEED, "uris": [{"uri": "https://example.com", "match": null}]},
        "fields": [hidden("pin", "4321")],
    }));
    let note = seeded.create_item(
        2,
        &json!({"name": "A note", "notes": "secret note", "secureNote": {"type": 0}}),
    );
    let card = seeded.create_item(3, &json!({
        "name": "Card", "card": {"cardholderName": "Alice", "brand": "Visa", "number": "4111111111111111", "expMonth": "12", "expYear": "2030", "code": "321"},
    }));
    let identity = seeded.create_item(4, &json!({
        "name": "Identity", "identity": {"firstName": "Alice", "lastName": "Doe", "ssn": "078-05-1120", "passportNumber": "X1234567", "licenseNumber": "D7654321"},
    }));
    let ssh = seeded.create_item(5, &json!({
        "name": "Deploy key",
        "sshKey": {"privateKey": SSH_PRIVATE_KEY, "publicKey": SSH_PUBLIC_KEY, "keyFingerprint": SSH_FINGERPRINT},
        "fields": [
            text("chaveiro.gate", "none"),
            text("chaveiro.origins", "local,wsl"),
            text("chaveiro.burst", "false"),
            text("chaveiro.prompt", "loud"),
        ],
    }));

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    let report = account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker)
        .unwrap();
    assert_eq!(report.warnings, [], "(login warnings): expected none at {ITERATIONS} iterations");
    assert_eq!(
        account.status(),
        AccountStatus::Unlocked { email: seeded.email.clone(), login_required: false }
    );

    let vault = account.vault().unwrap();
    assert_eq!(vault.items().count(), 5);
    for item in vault.items() {
        assert_eq!(item.readability, Readability::Full, "{}: {:?}", item.name, item.readability);
        assert_eq!(item.format, ItemFormat::FieldLevel);
    }
    let summary = vault.item(&login).unwrap();
    assert_eq!((summary.item_type, summary.subtitle.as_deref()), (ItemType::Login, Some("alice")));
    assert_eq!(summary.uris, ["https://example.com"]);
    assert!(summary.has_password && summary.has_totp);
    assert_eq!(summary.fields[0].kind, FieldKind::Hidden);
    let card_summary = vault.item(&card).unwrap();
    assert_eq!(card_summary.subtitle.as_deref(), Some("Visa, *1111"));
    assert_eq!(vault.item(&identity).unwrap().subtitle.as_deref(), Some("Alice Doe"));

    let reveal =
        |id: &str, field: SecretField| vault.reveal(id, field).unwrap().as_str().to_owned();
    assert_eq!(reveal(&login, SecretField::Password), "login-password");
    assert_eq!(reveal(&login, SecretField::Notes), "login notes");
    assert_eq!(reveal(&login, SecretField::CustomField(0)), "4321");
    assert_eq!(reveal(&note, SecretField::Notes), "secret note");
    assert_eq!(reveal(&card, SecretField::CardNumber), "4111111111111111");
    assert_eq!(reveal(&card, SecretField::CardCode), "321");
    assert_eq!(reveal(&identity, SecretField::Ssn), "078-05-1120");
    assert_eq!(reveal(&identity, SecretField::PassportNumber), "X1234567");
    assert_eq!(reveal(&identity, SecretField::LicenseNumber), "D7654321");
    assert_eq!(reveal(&ssh, SecretField::SshPrivateKey), SSH_PRIVATE_KEY);
    let at = now();
    let code = vault.totp(&login, at).unwrap();
    assert_eq!(code.code, Totp::parse(TOTP_SEED).unwrap().generate(at));

    let keys = account.ssh_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].public_key.as_deref(), Some(SSH_PUBLIC_KEY));
    assert_eq!(keys[0].fingerprint.as_deref(), Some(SSH_FINGERPRINT));
    let ssh_summary = vault.item(&ssh).unwrap();
    let policy = &ssh_summary.ssh_key.as_ref().unwrap().policy;
    assert_eq!(policy.gate, Gate::None);
    assert_eq!(policy.origins, [OriginRule::Local, OriginRule::Wsl]);
    assert!(!policy.burst);
    assert_eq!(policy.prompt, PromptMode::GuiOnly, "the invalid prompt value is strict");
    assert_eq!(
        ssh_summary.warnings.len(),
        1,
        "the invalid prompt value: {:?}",
        ssh_summary.warnings
    );

    account.sync().unwrap();
    account.lock();
    assert_eq!(account.ssh_keys(), keys, "the locked list comes from the cache");
    assert_eq!(
        account.unlock("wrong").unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    drop(account);

    // A fresh process: offline unlock from the cache alone.
    let mut reopened = seeded.open(&dir);
    assert!(matches!(reopened.status(), AccountStatus::Locked { .. }));
    reopened.unlock(&seeded.password).unwrap();
    assert_eq!(
        reopened.vault().unwrap().reveal(&card, SecretField::CardCode).unwrap().as_str(),
        "321"
    );
    reopened.logout().unwrap();
    assert_eq!(reopened.status(), AccountStatus::LoggedOut { reason: None });
}

#[test]
fn a_wrong_password_is_refused_by_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    assert_eq!(
        account
            .login_with_password(&seeded.email, "not the password", None, KdfChange::RefuseWeaker)
            .unwrap_err(),
        AccountError::Api(ApiError::WrongCredentials)
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
}

/// #87 against a real server: an account below the recommended settings is refused at the
/// first login on a device, and logs in with a warning once the user accepts them.
#[test]
fn a_first_login_below_the_recommended_kdf_needs_accepting() {
    let Some(url) = server_url() else { return };
    let weak = 100_000;
    let seeded = register_with_iterations(&url, weak);
    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    let error = account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker)
        .unwrap_err();
    assert!(
        matches!(error, AccountError::KdfWeakAtFirstLogin { .. }),
        "(first login at {weak} iterations): expected it refused | received: {error}"
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });

    let report = account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::AcceptAny)
        .unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: weak }]);
}

/// The personal API key of `seeded`, as the web vault's "View API key" shows it.
fn api_key_of(seeded: &Seeded) -> ApiKey {
    let answer = call_ok(
        &seeded.url,
        Method::Post,
        "/api/accounts/api-key",
        Some(&seeded.access_token),
        &json!({"masterPasswordHash": seeded.password_hash.as_str()}),
    );
    let secret = field(&answer, "apiKey").as_str().unwrap().to_owned();
    ApiKey::new(&format!("user.{}", seeded.user_id), &secret).unwrap()
}

/// Turns on authenticator two-factor for `seeded` and returns its generator.
fn enable_totp(seeded: &Seeded) -> Totp {
    let token = Some(seeded.access_token.as_str());
    let hash = json!({"masterPasswordHash": seeded.password_hash.as_str()});
    let url = &seeded.url;
    let started = call_ok(url, Method::Post, "/api/two-factor/get-authenticator", token, &hash);
    let key = field(field(&started, "authenticator"), "key")
        .as_str()
        .unwrap_or_else(|| panic!("(get-authenticator): expected a key | received: {started}"))
        .to_owned();
    let totp = Totp::parse(&key).unwrap();
    let mut enable = hash.clone();
    enable["key"] = json!(key);
    enable["token"] = json!(totp.generate(now()).as_str());
    enable["userVerificationToken"] = field(&started, "userVerificationToken").clone();
    call_ok(url, Method::Post, "/api/two-factor/authenticator", token, &enable);
    totp
}

#[test]
fn api_key_login_unlocks_and_syncs() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    seeded.create_item(2, &json!({"name": "Note", "notes": "n", "secureNote": {"type": 0}}));
    let key = api_key_of(&seeded);

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    let login = account.start_api_key_login(key).unwrap();
    assert_eq!(login.email(), seeded.email, "(key login): expected the account's email");
    assert_eq!(
        account.finish_api_key_login(&login, "wrong", KdfChange::RefuseWeaker).unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    account.finish_api_key_login(&login, &seeded.password, KdfChange::RefuseWeaker).unwrap();
    assert_eq!(account.login_method(), Some(LoginMethod::ApiKey));
    assert_eq!(account.vault().unwrap().items().count(), 1);
    account.sync().unwrap();

    let refused = ApiKey::new(&format!("user.{}", seeded.user_id), "notthesecret").unwrap();
    assert_eq!(
        seeded.open(&TempDir::new()).start_api_key_login(refused).unwrap_err(),
        AccountError::Api(ApiError::WrongCredentials)
    );
}

#[test]
fn api_key_login_skips_the_second_step_of_a_totp_account() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    enable_totp(&seeded);
    let key = api_key_of(&seeded);

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    let refused =
        account.login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker);
    assert!(
        matches!(refused, Err(AccountError::Api(ApiError::TwoFactorRequired { .. }))),
        "(password login): expected the second step asked | received: {refused:?}"
    );
    account.login_with_api_key(key, &seeded.password, KdfChange::RefuseWeaker).unwrap();
    assert_eq!(
        account.status(),
        AccountStatus::Unlocked { email: seeded.email.clone(), login_required: false }
    );
    account.sync().unwrap();
}

#[test]
fn totp_two_factor_login_and_remember_token() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let totp = enable_totp(&seeded);

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    match account.login_with_password(
        &seeded.email,
        &seeded.password,
        None,
        KdfChange::RefuseWeaker,
    ) {
        Err(AccountError::Api(ApiError::TwoFactorRequired { providers, .. })) => {
            assert!(providers.contains(&TwoFactorProvider::Authenticator), "{providers:?}");
        }
        other => panic!("expected TwoFactorRequired | received: {other:?}"),
    }
    // The server refuses a code twice; wait for the next one after the enrolment code.
    std::thread::sleep(Duration::from_secs(u64::from(totp.seconds_remaining(now())) + 1));
    let code = SecondFactor::Code {
        provider: TwoFactorProvider::Authenticator,
        code: totp.generate(now()),
        remember: true,
    };
    account
        .login_with_password(&seeded.email, &seeded.password, Some(code), KdfChange::RefuseWeaker)
        .unwrap();
    account.lock();
    // The remember token stands in for the code now.
    account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker)
        .unwrap();
    assert!(matches!(account.status(), AccountStatus::Unlocked { .. }));
}

/// Logs `seeded` in on a fresh device in `dir`.
fn fresh_login(seeded: &Seeded, dir: &TempDir) -> LiveAccount {
    let mut account = seeded.open(dir);
    account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker)
        .unwrap();
    account
}

/// Decrypts the EncString at `value` with `key`, outside the vault model.
fn open_text(key: &SymmetricKey, value: &Value) -> String {
    let text =
        value.as_str().unwrap_or_else(|| panic!("expected an EncString | received: {value}"));
    assert!(text.starts_with("2."), "(field): expected a type 2 EncString | received: {text}");
    decrypt_field(key, text).unwrap().to_string()
}

fn written_login(folder: &str) -> LoginItem {
    LoginItem {
        name: "Written by chaveiro".into(),
        notes: Some(Zeroizing::new("written notes".into())),
        username: Some("writer-user".into()),
        password: Some(Zeroizing::new("written-password".into())),
        totp: Some(Zeroizing::new(TOTP_SEED.into())),
        uris: vec![LoginUri {
            uri: Some("https://written.example".into()),
            match_type: Some(UriMatch::Host),
        }],
        fields: vec![
            CustomField::hidden("pin", Zeroizing::new("9876".into())),
            CustomField::text("note", "plain"),
            CustomField::boolean("admin", true),
        ],
        favorite: true,
        folder_id: Some(folder.to_owned()),
    }
}

#[test]
fn login_items_written_by_chaveiro_round_trip_through_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let folder = seeded.create_folder("Work");
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);

    // Create.
    let item = written_login(&folder);
    let created = account.write(VaultWrite::CreateLogin(&item)).unwrap();
    created.synced.as_ref().unwrap();
    let id = created.item_id;
    assert_eq!(account.vault().unwrap().item(&id).unwrap().name, "Written by chaveiro");

    // The server's copy has the shape the official clients write: an item key wrapped by
    // the user key, every text a type 2 EncString under the item key, URI checksums.
    let stored = seeded.cipher(&id);
    assert_eq!(field(&stored, "type"), 1);
    assert_eq!(field(&stored, "folderId"), folder.as_str());
    assert_eq!(field(&stored, "favorite"), true);
    assert!(field(&stored, "organizationId").is_null());
    let wrapped = field(&stored, "key").as_str().unwrap().parse().unwrap();
    let item_key = SymmetricKey::unwrap_with(&seeded.user_key, &wrapped).unwrap();
    assert_eq!(open_text(&item_key, field(&stored, "name")), "Written by chaveiro");
    assert_eq!(open_text(&item_key, field(&stored, "notes")), "written notes");
    let login = field(&stored, "login");
    assert_eq!(open_text(&item_key, field(login, "username")), "writer-user");
    assert_eq!(open_text(&item_key, field(login, "password")), "written-password");
    assert_eq!(open_text(&item_key, field(login, "totp")), TOTP_SEED);
    let uri = &field(login, "uris")[0];
    assert_eq!(open_text(&item_key, field(uri, "uri")), "https://written.example");
    assert_eq!(field(uri, "match"), 1);
    let checksum = STANDARD.encode(Sha256::digest(b"https://written.example"));
    assert_eq!(open_text(&item_key, field(uri, "uriChecksum")), checksum);
    let fields = field(&stored, "fields").as_array().unwrap();
    let kinds: Vec<i64> = fields.iter().map(|f| field(f, "type").as_i64().unwrap()).collect();
    assert_eq!(kinds, [1, 0, 2]);
    assert_eq!(open_text(&item_key, field(&fields[0], "value")), "9876");
    assert_eq!(open_text(&item_key, field(&fields[2], "value")), "true");
    assert!(
        decrypt_field(&seeded.user_key, field(&stored, "name").as_str().unwrap()).is_err(),
        "(name): expected it under the item key, not the user key"
    );

    // Read back on another device after a fresh login.
    let other_dir = TempDir::new();
    let other = fresh_login(&seeded, &other_dir);
    let vault = other.vault().unwrap();
    let summary = vault.item(&id).unwrap();
    assert_eq!(summary.readability, Readability::Full);
    assert_eq!(
        (summary.name.as_str(), summary.subtitle.as_deref()),
        ("Written by chaveiro", Some("writer-user"))
    );
    assert_eq!(summary.uris, ["https://written.example"]);
    assert_eq!(summary.folder_id.as_deref(), Some(folder.as_str()));
    assert!(summary.favorite && summary.has_password && summary.has_totp);
    let kinds: Vec<FieldKind> = summary.fields.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [FieldKind::Hidden, FieldKind::Text, FieldKind::Boolean]);
    let reveal = |field: SecretField| vault.reveal(&id, field).unwrap().as_str().to_owned();
    assert_eq!(reveal(SecretField::Password), "written-password");
    assert_eq!(reveal(SecretField::Notes), "written notes");
    assert_eq!(reveal(SecretField::Totp), TOTP_SEED);
    assert_eq!(reveal(SecretField::CustomField(0)), "9876");

    // Update: the server takes the item's revision date, and the item key stays.
    std::thread::sleep(Duration::from_millis(2100));
    let changed = LoginItem {
        name: "Renamed".into(),
        password: Some(Zeroizing::new("changed-password".into())),
        ..written_login(&folder)
    };
    let updated = account.write(VaultWrite::UpdateLogin { id: &id, item: &changed }).unwrap();
    updated.synced.as_ref().unwrap();
    let stored_after = seeded.cipher(&id);
    assert_eq!(field(&stored_after, "key"), field(&stored, "key"));
    assert_ne!(field(&stored_after, "revisionDate"), field(&stored, "revisionDate"));
    assert_eq!(open_text(&item_key, field(&stored_after, "name")), "Renamed");
    // The old password went to the history, as an official client records it; the hidden
    // field kept its value, so it adds nothing.
    let history = field(&stored_after, "passwordHistory").as_array().unwrap();
    assert_eq!(history.len(), 1, "(password history): expected one entry | received: {history:?}");
    assert_eq!(open_text(&item_key, field(&history[0], "password")), "written-password");
    assert!(field(&history[0], "lastUsedDate").is_string());
    assert!(field(field(&stored_after, "login"), "passwordRevisionDate").is_string());
    let reread = fresh_login(&seeded, &TempDir::new());
    assert_eq!(reread.vault().unwrap().item(&id).unwrap().name, "Renamed");
    assert_eq!(
        reread.vault().unwrap().reveal(&id, SecretField::Password).unwrap().as_str(),
        "changed-password"
    );
    assert_eq!(reread.vault().unwrap().item(&id).unwrap().readability, Readability::Full);

    // The other device still holds the first revision: its update is refused, and the
    // server keeps the newer one.
    let mut stale = other;
    let late = LoginItem { name: "Late edit".into(), ..written_login(&folder) };
    assert_eq!(
        stale.write(VaultWrite::UpdateLogin { id: &id, item: &late }).unwrap_err(),
        AccountError::WriteConflict { id: id.clone() }
    );
    assert_eq!(open_text(&item_key, field(&seeded.cipher(&id), "name")), "Renamed");

    // Trash: the soft delete, visible to a fresh login as deleted.
    let trashed = account.write(VaultWrite::Trash { id: &id }).unwrap();
    trashed.synced.as_ref().unwrap();
    assert!(account.vault().unwrap().item(&id).unwrap().deleted);
    assert!(!field(&seeded.cipher(&id), "deletedDate").is_null());
    let after_trash = fresh_login(&seeded, &TempDir::new());
    assert!(after_trash.vault().unwrap().item(&id).unwrap().deleted);

    // The cache holds the synced state: an offline unlock sees the trashed item.
    account.lock();
    account.unlock(&seeded.password).unwrap();
    assert!(account.vault().unwrap().item(&id).unwrap().deleted);
}

/// A real unencrypted Ed25519 key, from the SSH crate's fixtures.
const FIXTURE_PRIVATE_KEY: &str =
    include_str!("../../chaveiro-ssh/tests/fixtures/id_ed25519_plain");
const FIXTURE_PUBLIC_KEY: &str =
    include_str!("../../chaveiro-ssh/tests/fixtures/id_ed25519_plain.pub");

/// An SSH key item as the agent writes one for the fixture key: the public key without a
/// comment, as the official clients store a generated key, and a policy field.
fn written_ssh_key(name: &str) -> SshKeyItem {
    let mut words = FIXTURE_PUBLIC_KEY.split_whitespace();
    let public_key = format!("{} {}", words.next().unwrap(), words.next().unwrap());
    let blob = STANDARD.decode(public_key.split(' ').nth(1).unwrap()).unwrap();
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(blob));
    SshKeyItem {
        name: name.into(),
        private_key: Zeroizing::new(FIXTURE_PRIVATE_KEY.into()),
        public_key,
        fingerprint: format!("SHA256:{digest}"),
        notes: Some(Zeroizing::new("key notes".into())),
        fields: vec![
            CustomField::text("chaveiro.gate", "none"),
            CustomField::text("chaveiro.origins", "local,wsl"),
        ],
        favorite: false,
        folder_id: None,
    }
}

#[test]
fn ssh_key_items_written_by_chaveiro_round_trip_through_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);
    let item = written_ssh_key("Written key");

    let created = account.write(VaultWrite::CreateSshKey(&item)).unwrap();
    created.synced.as_ref().unwrap();
    let id = created.item_id;

    // The server's copy: type 5, an item key wrapped by the user key, and the three texts
    // of `sshKey` as type 2 EncStrings under it.
    let stored = seeded.cipher(&id);
    assert_eq!(field(&stored, "type"), 5);
    let wrapped = field(&stored, "key").as_str().unwrap().parse().unwrap();
    let item_key = SymmetricKey::unwrap_with(&seeded.user_key, &wrapped).unwrap();
    let ssh = field(&stored, "sshKey");
    assert_eq!(open_text(&item_key, field(ssh, "privateKey")), FIXTURE_PRIVATE_KEY);
    assert_eq!(open_text(&item_key, field(ssh, "publicKey")), item.public_key);
    assert_eq!(open_text(&item_key, field(ssh, "keyFingerprint")), item.fingerprint);

    // Another device reads the key and the policy its fields carry.
    let other = fresh_login(&seeded, &TempDir::new());
    let vault = other.vault().unwrap();
    let summary = vault.item(&id).unwrap();
    assert_eq!(summary.item_type, ItemType::SshKey);
    assert_eq!(summary.readability, Readability::Full);
    let ssh_key = summary.ssh_key.as_ref().unwrap();
    assert_eq!(ssh_key.public_key.as_deref(), Some(item.public_key.as_str()));
    assert_eq!(ssh_key.fingerprint.as_deref(), Some(item.fingerprint.as_str()));
    assert_eq!(ssh_key.policy.gate, Gate::None);
    assert_eq!(ssh_key.policy.origins, [OriginRule::Local, OriginRule::Wsl]);
    assert_eq!(
        vault.reveal(&id, SecretField::SshPrivateKey).unwrap().as_str(),
        FIXTURE_PRIVATE_KEY
    );

    // Trash: the soft delete, as for a login.
    account.write(VaultWrite::Trash { id: &id }).unwrap().synced.unwrap();
    assert!(!field(&seeded.cipher(&id), "deletedDate").is_null());
    assert!(account.vault().unwrap().item(&id).unwrap().deleted);
}

fn written_note() -> NoteItem {
    NoteItem {
        name: "Written note".into(),
        notes: Some(Zeroizing::new("the note's text\nover two lines".into())),
        fields: vec![CustomField::hidden("door code", Zeroizing::new("4455".into()))],
        favorite: true,
        folder_id: None,
    }
}

fn written_card() -> CardItem {
    CardItem {
        name: "Written card".into(),
        notes: Some(Zeroizing::new("card notes".into())),
        cardholder_name: Some("Ana Silva".into()),
        brand: Some("Visa".into()),
        number: Some(Zeroizing::new("4111111111111111".into())),
        exp_month: Some("3".into()),
        exp_year: Some("2031".into()),
        code: Some(Zeroizing::new("737".into())),
        // One field of each kind chaveiro writes.
        fields: vec![
            CustomField::text("bank", "Example Bank"),
            CustomField::hidden("PIN", Zeroizing::new("2580".into())),
            CustomField::boolean("contactless", true),
        ],
        favorite: false,
        folder_id: None,
    }
}

/// An identity with all 18 fields set, each to a different value.
fn written_identity() -> IdentityItem {
    let some = |value: &str| Some(value.to_owned());
    let secret = |value: &str| Some(Zeroizing::new(value.to_owned()));
    IdentityItem {
        name: "Written identity".into(),
        notes: Some(Zeroizing::new("identity notes".into())),
        title: some("Dr"),
        first_name: some("Ana"),
        middle_name: some("Maria"),
        last_name: some("Silva"),
        address1: some("1 Main Street"),
        address2: some("Flat 2"),
        address3: some("Back door"),
        city: some("Lisbon"),
        state: some("Lisboa"),
        postal_code: some("1000-001"),
        country: some("PT"),
        company: some("Acme"),
        email: some("ana@example.com"),
        phone: some("+351 210 000 000"),
        ssn: secret("123-45-6789"),
        username: some("ana.silva"),
        passport_number: secret("P9876543"),
        license_number: secret("D1234-5678"),
        fields: vec![
            CustomField::hidden("member id", Zeroizing::new("Q7X-41".into())),
            CustomField::boolean("donor", false),
        ],
        favorite: false,
        folder_id: None,
    }
}

/// The item key of item `id` on the server, unwrapped with the user key.
fn server_item_key(seeded: &Seeded, stored: &Value) -> SymmetricKey {
    let wrapped = field(stored, "key").as_str().unwrap().parse().unwrap();
    SymmetricKey::unwrap_with(&seeded.user_key, &wrapped).unwrap()
}

#[test]
fn notes_cards_and_identities_written_by_chaveiro_round_trip_through_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);
    let note = written_note();
    let card = written_card();
    let identity = written_identity();
    let note_id = account.write(VaultWrite::CreateNote(&note)).unwrap().item_id;
    let card_id = account.write(VaultWrite::CreateCard(&card)).unwrap().item_id;
    let identity_id = account.write(VaultWrite::CreateIdentity(&identity)).unwrap().item_id;

    // The server's copies: the type, a wrapped item key, every text an EncString under it.
    let stored_note = seeded.cipher(&note_id);
    assert_eq!(field(&stored_note, "type"), 2);
    assert_eq!(field(field(&stored_note, "secureNote"), "type"), 0);
    let stored_card = seeded.cipher(&card_id);
    assert_eq!(field(&stored_card, "type"), 3);
    let card_key = server_item_key(&seeded, &stored_card);
    let on_card = field(&stored_card, "card");
    for (key, expected) in [
        ("cardholderName", "Ana Silva"),
        ("brand", "Visa"),
        ("number", "4111111111111111"),
        ("expMonth", "3"),
        ("expYear", "2031"),
        ("code", "737"),
    ] {
        assert_eq!(open_text(&card_key, field(on_card, key)), expected, "(card.{key})");
    }
    let card_fields: Vec<(String, i64, String)> = field(&stored_card, "fields")
        .as_array()
        .unwrap()
        .iter()
        .map(|on_server| {
            (
                open_text(&card_key, field(on_server, "name")),
                field(on_server, "type").as_i64().unwrap(),
                open_text(&card_key, field(on_server, "value")),
            )
        })
        .collect();
    assert_eq!(
        card_fields,
        [
            ("bank".to_owned(), 0, "Example Bank".to_owned()),
            ("PIN".to_owned(), 1, "2580".to_owned()),
            ("contactless".to_owned(), 2, "true".to_owned()),
        ],
        "(card.fields): expected text, hidden and boolean, in order, under the item key"
    );
    let stored_identity = seeded.cipher(&identity_id);
    assert_eq!(field(&stored_identity, "type"), 4);
    let identity_key = server_item_key(&seeded, &stored_identity);
    for (key, expected) in identity.wire_fields() {
        let on_server = field(field(&stored_identity, "identity"), key);
        assert_eq!(
            Some(open_text(&identity_key, on_server).as_str()),
            expected,
            "(identity.{key})"
        );
    }

    // Another device reads each back as written.
    let other = fresh_login(&seeded, &TempDir::new());
    let vault = other.vault().unwrap();
    assert_eq!(vault.note_item(&note_id).unwrap(), note, "(note read back)");
    assert_eq!(vault.card_item(&card_id).unwrap(), card, "(card read back)");
    assert_eq!(vault.identity_item(&identity_id).unwrap(), identity, "(identity read back)");
    assert_eq!(vault.item(&card_id).unwrap().readability, Readability::Full);

    // Update the card: the item key stays and the server takes the new revision. Its
    // fields change too: the PIN gets a new value and goes first, the bank goes.
    std::thread::sleep(Duration::from_millis(1100));
    let mut renewed = account.vault().unwrap().card_item(&card_id).unwrap();
    renewed.exp_year = Some("2035".into());
    renewed.code = Some(Zeroizing::new("912".into()));
    renewed.fields = vec![
        CustomField::hidden("PIN", Zeroizing::new("1357".into())),
        CustomField::boolean("contactless", true),
    ];
    account.write(VaultWrite::UpdateCard { id: &card_id, item: &renewed }).unwrap().synced.unwrap();
    let after = seeded.cipher(&card_id);
    assert_eq!(field(&after, "key"), field(&stored_card, "key"));
    assert_eq!(open_text(&card_key, field(field(&after, "card"), "expYear")), "2035");
    assert_eq!(open_text(&card_key, field(field(&after, "card"), "number")), "4111111111111111");
    let names: Vec<String> = field(&after, "fields")
        .as_array()
        .unwrap()
        .iter()
        .map(|on_server| open_text(&card_key, field(on_server, "name")))
        .collect();
    assert_eq!(names, ["PIN", "contactless"], "(card.fields after the update)");
    // The PIN's old value went to the history, as an official client records a hidden field.
    let history = field(&after, "passwordHistory").as_array().unwrap();
    assert_eq!(history.len(), 1, "(card history): expected the old PIN | received: {history:?}");
    assert_eq!(open_text(&card_key, field(&history[0], "password")), "PIN: 2580");
    assert_eq!(
        fresh_login(&seeded, &TempDir::new()).vault().unwrap().card_item(&card_id).unwrap(),
        renewed
    );

    // Update the note and the identity.
    let mut moved = account.vault().unwrap().identity_item(&identity_id).unwrap();
    moved.city = Some("Porto".into());
    moved.ssn = None;
    account.write(VaultWrite::UpdateIdentity { id: &identity_id, item: &moved }).unwrap();
    let mut renamed = account.vault().unwrap().note_item(&note_id).unwrap();
    renamed.name = "Written note, renamed".into();
    account.write(VaultWrite::UpdateNote { id: &note_id, item: &renamed }).unwrap();
    let reread = fresh_login(&seeded, &TempDir::new());
    assert_eq!(reread.vault().unwrap().identity_item(&identity_id).unwrap(), moved);
    assert_eq!(reread.vault().unwrap().note_item(&note_id).unwrap(), renamed);
}

#[test]
fn a_trashed_item_is_restored_through_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);
    let id = account.write(VaultWrite::CreateCard(&written_card())).unwrap().item_id;
    account.write(VaultWrite::Trash { id: &id }).unwrap().synced.unwrap();
    assert!(!field(&seeded.cipher(&id), "deletedDate").is_null());

    // An item outside the trash is refused before anything is sent.
    let active = account.write(VaultWrite::CreateNote(&written_note())).unwrap().item_id;
    let refused = account.write(VaultWrite::Restore { id: &active }).unwrap_err().to_string();
    assert!(
        refused.contains("expected an item in the trash"),
        "(restore of an active item): expected a refusal | received: {refused}"
    );

    let restored = account.write(VaultWrite::Restore { id: &id }).unwrap();
    restored.synced.as_ref().unwrap();
    assert!(field(&seeded.cipher(&id), "deletedDate").is_null(), "(deletedDate): expected null");
    assert!(!account.vault().unwrap().item(&id).unwrap().deleted);
    let other = fresh_login(&seeded, &TempDir::new());
    assert!(!other.vault().unwrap().item(&id).unwrap().deleted);
    assert_eq!(other.vault().unwrap().card_item(&id).unwrap(), written_card());
}

/// Puts `content` on item `id` as the file `name`, as the official clients do: a key of the
/// file's own under the user key, then the sealed file as a multipart upload.
fn upload_attachment(seeded: &Seeded, id: &str, name: &str, content: &[u8]) {
    let mut rng = system_rng();
    let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
    let sealed = EncString::encrypt(&key, content, ContentFormat::OctetStream, &mut rng).unwrap();
    let EncString::AesCbc256HmacSha256 { iv, mac, data } = sealed else {
        panic!("(sealed file): expected a type 2 value");
    };
    let sealed = [&[2][..], &iv, &mac, &data].concat();
    let announced = call_ok(
        &seeded.url,
        Method::Post,
        &format!("/api/ciphers/{id}/attachment/v2"),
        Some(&seeded.access_token),
        &json!({
            "key": key.wrap_with(&seeded.user_key, &mut rng).unwrap().to_string(),
            "fileName": encrypt_field(&seeded.user_key, name, &mut rng).unwrap(),
            "fileSize": sealed.len(),
        }),
    );
    let attachment = field(&announced, "attachmentId").as_str().unwrap().to_owned();

    let boundary = format!("chaveiro-{}", random_hex(12));
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"f\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(&sealed);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let response = UreqTransport::new()
        .send(HttpRequest {
            method: Method::Post,
            url: format!("{}/api/ciphers/{id}/attachment/{attachment}", seeded.url),
            headers: vec![
                (
                    "Content-Type",
                    Zeroizing::new(format!("multipart/form-data; boundary={boundary}")),
                ),
                ("Authorization", Zeroizing::new(format!("Bearer {}", *seeded.access_token))),
            ],
            body: Zeroizing::new(body),
            response_limit: 1 << 20,
        })
        .unwrap();
    assert!(
        (200..300).contains(&response.status),
        "(upload of {name}): expected 2xx | received: {}",
        response.status
    );
}

/// Syncs, then downloads the attachment of item `id` named `name`.
fn download_attachment(account: &mut LiveAccount, id: &str, name: &str) -> Vec<u8> {
    account.sync().unwrap();
    let listed = account.vault().unwrap().attachments(id);
    let file = listed
        .iter()
        .find(|file| file.name == name)
        .unwrap_or_else(|| panic!("(attachments): expected {name} | received: {listed:?}"));
    let ticket = account.start_attachment(id, &file.id).unwrap();
    account.finish_attachment(ticket.fetch()).unwrap().to_vec()
}

/// The server states the size of the sealed file, which bounds the download: a file of
/// every padding, and one of exactly the limit, come back whole. The server's `DOMAIN` has
/// to be the URL under test, as the download address is made from it.
#[test]
fn attachments_uploaded_to_the_server_download_whole() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);
    // An item without a key of its own, so that the file's key and name go under the user's.
    let id = seeded.create_item(2, &json!({"name": "files", "secureNote": {"type": 0}}));
    for length in [0, 15, 16, 17, MAX_ATTACHMENT_SIZE] {
        let content: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let name = format!("file-{length}.bin");
        upload_attachment(&seeded, &id, &name, &content);
        let downloaded = download_attachment(&mut account, &id, &name);
        assert!(downloaded == content, "({name}): expected it as uploaded");
    }
}

/// A permanent delete takes the listed items off the server, and nothing else.
#[test]
fn trashed_items_are_deleted_for_good_on_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);
    let ids: Vec<String> = (0..3)
        .map(|_| account.write(VaultWrite::CreateNote(&written_note())).unwrap().item_id)
        .collect();
    for id in &ids[..2] {
        account.write(VaultWrite::Trash { id }).unwrap().synced.unwrap();
    }

    let deleted = account.write(VaultWrite::Delete { ids: &ids[..2] }).unwrap();
    deleted.synced.as_ref().unwrap();

    for id in &ids[..2] {
        let (status, _) = call(
            &url,
            Method::Get,
            &format!("/api/ciphers/{id}"),
            Some(&seeded.access_token),
            None,
        );
        assert!(status >= 400, "({id}): expected it gone | received: {status}");
        assert!(account.vault().unwrap().item(id).is_none());
    }
    assert!(account.vault().unwrap().item(&ids[2]).is_some());
}

/// The command that runs the official Bitwarden CLI (`tests/vaultwarden/bw.sh`), or `None`
/// with a note when `CHAVEIRO_TEST_BW` is unset.
fn official_cli_command() -> Option<String> {
    match std::env::var("CHAVEIRO_TEST_BW") {
        Ok(command) if !command.trim().is_empty() => Some(command.trim().to_owned()),
        _ => {
            eprintln!(
                "skipped: set CHAVEIRO_TEST_BW to run the official client (see crates/chaveiro-vault/tests/vaultwarden/README.md)"
            );
            None
        }
    }
}

/// The lowest PBKDF2 iteration count the official clients accept without changing it
/// (`PBKDF2KdfConfig.ITERATIONS.min`).
const OFFICIAL_MINIMUM_ITERATIONS: u32 = 600_000;

/// The official CLI logged in to one account, with its own state directory.
struct OfficialCli {
    command: String,
    /// `BITWARDENCLI_APPDATA_DIR`: the CLI's profile, removed on drop.
    profile: TempDir,
    session: Option<Zeroizing<String>>,
}

impl OfficialCli {
    /// Points a fresh CLI profile at the server of `seeded` and logs in with the password.
    fn login(command: String, seeded: &Seeded) -> Self {
        let mut cli = Self { command, profile: TempDir::new(), session: None };
        // The CLI refuses plain HTTP, so it reaches the server through bw.sh's HTTPS front
        // unless the test server itself is HTTPS.
        let server = match std::env::var("CHAVEIRO_TEST_BW_SERVER_URL") {
            Ok(url) if !url.trim().is_empty() => url.trim().to_owned(),
            _ if seeded.url.starts_with("https://") => seeded.url.clone(),
            _ => "https://localhost:8225".to_owned(),
        };
        cli.run(&["config", "server", &server], None, None);
        // Vaultwarden asks no new-device code without mail set up, so the password is
        // enough. It goes through BW_PASSWORD, never the command line.
        let session = cli.run(
            &["login", &seeded.email, "--passwordenv", "BW_PASSWORD", "--raw"],
            None,
            Some(&seeded.password),
        );
        let session = session.trim();
        // A login that fails after the token exchange still exits 0, printing "undefined".
        assert!(
            !session.is_empty() && session != "undefined",
            "(bw login --raw): expected a session key | received: {session:?}"
        );
        cli.session = Some(Zeroizing::new(session.to_owned()));
        let status = cli.json(&["status"]);
        assert_eq!(
            status["status"], "unlocked",
            "(bw status): expected an unlocked vault after login | received: {status}"
        );
        cli
    }

    /// Runs `bw args...` with `stdin` and `BW_PASSWORD`, and returns its stdout. A failure
    /// stops the test with the command's stderr.
    fn run(&self, args: &[&str], stdin: Option<&str>, password: Option<&str>) -> String {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let mut command = Command::new(&self.command);
        command
            .args(args)
            .arg("--nointeraction")
            .env("BITWARDENCLI_APPDATA_DIR", &self.profile.0)
            .env_remove("BW_SESSION")
            .env_remove("BW_PASSWORD")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(session) = &self.session {
            command.env("BW_SESSION", session.as_str());
        }
        if let Some(password) = password {
            command.env("BW_PASSWORD", password);
        }
        let mut child = command.spawn().unwrap_or_else(|error| {
            panic!(
                "(CHAVEIRO_TEST_BW): expected a runnable command | received: {:?}: {error}",
                self.command
            )
        });
        let mut input = child.stdin.take().unwrap();
        input.write_all(stdin.unwrap_or_default().as_bytes()).unwrap();
        drop(input);
        let output = child.wait_with_output().unwrap();
        let shown = if args.first() == Some(&"create") { "create item <base64>" } else { "" };
        assert!(
            output.status.success(),
            "(bw {}): expected exit 0 | received: {} with stderr {}",
            if shown.is_empty() { args.join(" ") } else { shown.to_owned() },
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that prints JSON, and parses it.
    fn json(&self, args: &[&str]) -> Value {
        let printed = self.run(args, None, None);
        serde_json::from_str(&printed).unwrap_or_else(|error| {
            panic!("(bw {}): expected JSON | received: {error}: {printed}", args.join(" "))
        })
    }

    fn sync(&self) {
        self.run(&["sync"], None, None);
    }

    fn item(&self, id: &str) -> Value {
        self.json(&["get", "item", id])
    }
}

/// The string at JSON `pointer` of an item the official client printed.
fn bw_text<'a>(item: &'a Value, pointer: &str) -> &'a str {
    item.pointer(pointer).and_then(Value::as_str).unwrap_or_else(|| {
        panic!("(bw item {pointer}): expected a string | received: {:?}", item.pointer(pointer))
    })
}

/// `(name, value, type)` of each custom field of an item the official client printed;
/// a linked field has no value.
fn bw_fields(item: &Value) -> Vec<(String, Option<String>, i64)> {
    let fields = item["fields"].as_array().unwrap_or_else(|| {
        panic!("(bw item /fields): expected an array | received: {}", item["fields"])
    });
    fields
        .iter()
        .map(|field| {
            (
                bw_text(field, "/name").to_owned(),
                field["value"].as_str().map(str::to_owned),
                field["type"].as_i64().unwrap(),
            )
        })
        .collect()
}

/// `(uri, match)` of each URI of a login the official client printed.
fn bw_uris(item: &Value) -> Vec<(String, Option<i64>)> {
    let uris = item.pointer("/login/uris").and_then(Value::as_array).unwrap_or_else(|| {
        panic!("(bw item /login/uris): expected an array | received: {}", item["login"])
    });
    uris.iter().map(|uri| (bw_text(uri, "/uri").to_owned(), uri["match"].as_i64())).collect()
}

/// The passwords of the history of an item the official client printed, newest first.
fn bw_history(item: &Value) -> Vec<String> {
    let history = item["passwordHistory"].as_array().unwrap_or_else(|| {
        panic!(
            "(bw item /passwordHistory): expected an array | received: {}",
            item["passwordHistory"]
        )
    });
    history
        .iter()
        .map(|entry| {
            assert!(
                entry["lastUsedDate"].is_string(),
                "(bw history entry): expected a lastUsedDate | received: {entry}"
            );
            bw_text(entry, "/password").to_owned()
        })
        .collect()
}

fn owned(pairs: &[(&str, Option<&str>, i64)]) -> Vec<(String, Option<String>, i64)> {
    pairs
        .iter()
        .map(|(name, value, kind)| ((*name).to_owned(), value.map(str::to_owned), *kind))
        .collect()
}

fn cross_client_login() -> LoginItem {
    LoginItem {
        name: "Cross-client from chaveiro".into(),
        notes: Some(Zeroizing::new("notes\nover two lines".into())),
        username: Some("cross-user".into()),
        password: Some(Zeroizing::new("first-password".into())),
        totp: Some(Zeroizing::new(TOTP_SEED.into())),
        uris: vec![
            LoginUri { uri: Some("https://one.example".into()), match_type: Some(UriMatch::Host) },
            LoginUri {
                uri: Some("https://two.example/login?next=/".into()),
                match_type: Some(UriMatch::StartsWith),
            },
        ],
        fields: vec![
            CustomField::text("region", "eu-west"),
            CustomField::hidden("pin", Zeroizing::new("2468".into())),
            CustomField::boolean("admin", true),
        ],
        favorite: true,
        folder_id: None,
    }
}

/// chaveiro creates, updates and trashes a login; the official client reads each step.
fn chaveiro_writes_read_by_the_official_client(account: &mut LiveAccount, cli: &OfficialCli) {
    let item = cross_client_login();
    let id = account.write(VaultWrite::CreateLogin(&item)).unwrap().item_id;
    cli.sync();
    let read = cli.item(&id);
    assert_eq!(read["type"], 1, "(bw item /type): expected a login");
    assert_eq!(bw_text(&read, "/name"), "Cross-client from chaveiro");
    assert_eq!(bw_text(&read, "/notes"), "notes\nover two lines");
    assert_eq!(read["favorite"], true, "(bw item /favorite): expected true");
    assert_eq!(bw_text(&read, "/login/username"), "cross-user");
    assert_eq!(bw_text(&read, "/login/password"), "first-password");
    assert_eq!(bw_text(&read, "/login/totp"), TOTP_SEED);
    // The official client drops a URI whose checksum does not match: both must be here.
    assert_eq!(
        bw_uris(&read),
        [
            ("https://one.example".to_owned(), Some(1)),
            ("https://two.example/login?next=/".to_owned(), Some(2))
        ],
        "(bw item /login/uris): expected both URIs with their match types"
    );
    assert_eq!(
        bw_fields(&read),
        owned(&[
            ("region", Some("eu-west"), 0),
            ("pin", Some("2468"), 1),
            ("admin", Some("true"), 2)
        ])
    );
    let listed = cli.json(&["list", "items", "--search", "Cross-client from chaveiro"]);
    assert!(
        listed.as_array().is_some_and(|items| items.iter().any(|entry| entry["id"] == id.as_str())),
        "(bw list items): expected item {id} | received: {listed}"
    );

    // Update: a new password and a new hidden value. Both old values go to the history.
    std::thread::sleep(Duration::from_millis(1100));
    let mut changed = cross_client_login();
    changed.password = Some(Zeroizing::new("second-password".into()));
    changed.fields[1].value = CustomValue::Hidden(Some(Zeroizing::new("1357".into())));
    account.write(VaultWrite::UpdateLogin { id: &id, item: &changed }).unwrap().synced.unwrap();
    cli.sync();
    let read = cli.item(&id);
    assert_eq!(bw_text(&read, "/login/password"), "second-password");
    assert_eq!(bw_fields(&read)[1], ("pin".to_owned(), Some("1357".to_owned()), 1));
    assert_eq!(
        bw_history(&read),
        ["pin: 2468", "first-password"],
        "(bw item /passwordHistory): expected the hidden field, then the password, newest first"
    );
    assert!(
        read.pointer("/login/passwordRevisionDate").is_some_and(Value::is_string),
        "(bw item /login/passwordRevisionDate): expected a date | received: {}",
        read["login"]
    );
    assert_eq!(bw_uris(&read).len(), 2, "(bw item /login/uris): expected both after the update");

    // Trash.
    account.write(VaultWrite::Trash { id: &id }).unwrap().synced.unwrap();
    cli.sync();
    let trash = cli.json(&["list", "items", "--trash"]);
    assert!(
        trash.as_array().is_some_and(|items| items.iter().any(|entry| entry["id"] == id.as_str())),
        "(bw list items --trash): expected item {id} | received: {trash}"
    );
    let active = cli.json(&["list", "items"]);
    assert!(
        !active.as_array().unwrap().iter().any(|entry| entry["id"] == id.as_str()),
        "(bw list items): expected item {id} out of the active list | received: {active}"
    );
}

/// The official client creates a login; chaveiro reads it, updates it, and the official
/// client still sees what chaveiro does not model.
fn official_writes_read_by_chaveiro(seeded: &Seeded, account: &mut LiveAccount, cli: &OfficialCli) {
    let mut template = cli.json(&["get", "template", "item"]);
    let login = json!({
        "username": "bw-user",
        "password": "bw-password",
        "totp": TOTP_SEED,
        "uris": [
            {"uri": "https://bw-one.example", "match": 3},
            {"uri": "https://bw-two.example", "match": null},
        ],
    });
    for (name, value) in [
        ("type", json!(1)),
        ("name", json!("Cross-client from bw")),
        ("notes", json!("bw notes")),
        ("favorite", json!(true)),
        ("reprompt", json!(1)),
        ("login", login),
        (
            "fields",
            json!([
                {"name": "color", "value": "blue", "type": 0},
                {"name": "secret-word", "value": "swordfish", "type": 1},
                {"name": "enabled", "value": "false", "type": 2},
                // Linked: shows the login's username (100). chaveiro does not write these.
                {"name": "user link", "value": null, "type": 3, "linkedId": 100},
            ]),
        ),
    ] {
        template[name] = value;
    }
    let encoded = STANDARD.encode(template.to_string());
    let created: Value = serde_json::from_str(&cli.run(&["create", "item", &encoded], None, None))
        .unwrap_or_else(|error| {
            panic!("(bw create item): expected the item as JSON | received: {error}")
        });
    let id = bw_text(&created, "/id").to_owned();

    account.sync().unwrap();
    let vault = account.vault().unwrap();
    let summary = vault.item(&id).unwrap_or_else(|| {
        panic!("(chaveiro vault): expected the item bw created, {id} | received: none")
    });
    assert_eq!(summary.readability, Readability::Full, "(bw item read by chaveiro)");
    assert_eq!(
        (summary.name.as_str(), summary.subtitle.as_deref()),
        ("Cross-client from bw", Some("bw-user"))
    );
    assert_eq!(summary.uris, ["https://bw-one.example", "https://bw-two.example"]);
    assert!(summary.favorite && summary.has_password && summary.has_totp);
    let kinds: Vec<(&str, FieldKind)> =
        summary.fields.iter().map(|f| (f.name.as_str(), f.kind)).collect();
    assert_eq!(
        kinds,
        [
            ("color", FieldKind::Text),
            ("secret-word", FieldKind::Hidden),
            ("enabled", FieldKind::Boolean),
            ("user link", FieldKind::Linked)
        ]
    );
    let reveal = |field: SecretField| vault.reveal(&id, field).unwrap().as_str().to_owned();
    assert_eq!(reveal(SecretField::Password), "bw-password");
    assert_eq!(reveal(SecretField::Notes), "bw notes");
    assert_eq!(reveal(SecretField::Totp), TOTP_SEED);
    assert_eq!(reveal(SecretField::CustomField(0)), "blue");
    assert_eq!(reveal(SecretField::CustomField(1)), "swordfish");
    assert_eq!(reveal(SecretField::CustomField(2)), "false");
    // chaveiro's summary has no match types; the server copy has the ones bw wrote.
    let stored = seeded.cipher(&id);
    let matches: Vec<Value> = field(field(&stored, "login"), "uris")
        .as_array()
        .unwrap()
        .iter()
        .map(|u| field(u, "match").clone())
        .collect();
    assert_eq!(matches, [json!(3), Value::Null]);

    // chaveiro updates the bw item: a new name and password, the rest as bw wrote it. An
    // edit starts from the item as read back, as the agent's edits do, so what chaveiro
    // does not change (the linked field among them) is written back as it came.
    std::thread::sleep(Duration::from_millis(1100));
    let mut update = account.vault().unwrap().login_item(&id).unwrap();
    update.name = "Cross-client from bw, edited".into();
    update.password = Some(Zeroizing::new("chaveiro-password".into()));
    account.write(VaultWrite::UpdateLogin { id: &id, item: &update }).unwrap().synced.unwrap();
    cli.sync();
    let read = cli.item(&id);
    assert_eq!(bw_text(&read, "/name"), "Cross-client from bw, edited");
    assert_eq!(bw_text(&read, "/login/password"), "chaveiro-password");
    assert_eq!(bw_text(&read, "/login/username"), "bw-user");
    assert_eq!(bw_text(&read, "/login/totp"), TOTP_SEED);
    assert_eq!(bw_text(&read, "/notes"), "bw notes");
    assert_eq!(read["favorite"], true, "(bw item /favorite): expected true after the update");
    assert_eq!(read["reprompt"], 1, "(bw item /reprompt): expected bw's 1 kept by chaveiro");
    assert_eq!(
        bw_uris(&read),
        [
            ("https://bw-one.example".to_owned(), Some(3)),
            ("https://bw-two.example".to_owned(), None)
        ]
    );
    assert_eq!(
        bw_fields(&read),
        owned(&[
            ("color", Some("blue"), 0),
            ("secret-word", Some("swordfish"), 1),
            ("enabled", Some("false"), 2),
            ("user link", None, 3)
        ]),
        "(bw item /fields): expected bw's fields, the linked one included"
    );
    let linked = &read["fields"][3]["linkedId"];
    assert_eq!(linked, 100, "(bw item linked field): expected linkedId 100 | received: {linked}");
    assert_eq!(bw_history(&read), ["bw-password"]);
}

/// The official client reads an SSH key item written the way `seed.rs` writes them.
fn seeded_ssh_key_read_by_the_official_client(seeded: &Seeded, cli: &OfficialCli) {
    let id = seeded.create_item(5, &json!({
        "name": "Cross-client key",
        "sshKey": {"privateKey": SSH_PRIVATE_KEY, "publicKey": SSH_PUBLIC_KEY, "keyFingerprint": SSH_FINGERPRINT},
    }));
    cli.sync();
    let read = cli.item(&id);
    assert_eq!(read["type"], 5, "(bw item /type): expected an SSH key");
    assert_eq!(bw_text(&read, "/sshKey/privateKey"), SSH_PRIVATE_KEY);
    assert_eq!(bw_text(&read, "/sshKey/publicKey"), SSH_PUBLIC_KEY);
    assert_eq!(bw_text(&read, "/sshKey/keyFingerprint"), SSH_FINGERPRINT);
}

/// chaveiro creates and trashes an SSH key item; the official client reads the same
/// private key, public key, fingerprint and policy fields, and sees it in the trash.
fn chaveiro_ssh_key_read_by_the_official_client(account: &mut LiveAccount, cli: &OfficialCli) {
    let item = written_ssh_key("Cross-client key from chaveiro");
    let id = account.write(VaultWrite::CreateSshKey(&item)).unwrap().item_id;
    cli.sync();
    let read = cli.item(&id);
    assert_eq!(read["type"], 5, "(bw item /type): expected an SSH key");
    assert_eq!(bw_text(&read, "/name"), "Cross-client key from chaveiro");
    assert_eq!(bw_text(&read, "/sshKey/privateKey"), FIXTURE_PRIVATE_KEY);
    assert_eq!(bw_text(&read, "/sshKey/publicKey"), item.public_key);
    assert_eq!(bw_text(&read, "/sshKey/keyFingerprint"), item.fingerprint);
    assert_eq!(
        bw_fields(&read),
        owned(&[("chaveiro.gate", Some("none"), 0), ("chaveiro.origins", Some("local,wsl"), 0)])
    );
    account.write(VaultWrite::Trash { id: &id }).unwrap().synced.unwrap();
    cli.sync();
    let trash = cli.json(&["list", "items", "--trash"]);
    assert!(
        trash.as_array().is_some_and(|items| items.iter().any(|entry| entry["id"] == id.as_str())),
        "(bw list items --trash): expected SSH key item {id} | received: {trash}"
    );
}

/// chaveiro creates a note, a card and an identity; the official client reads every field.
/// Then chaveiro trashes and restores the card, and the official client sees it active.
fn chaveiro_item_types_read_by_the_official_client(account: &mut LiveAccount, cli: &OfficialCli) {
    let note = written_note();
    let card = written_card();
    let identity = written_identity();
    let note_id = account.write(VaultWrite::CreateNote(&note)).unwrap().item_id;
    let card_id = account.write(VaultWrite::CreateCard(&card)).unwrap().item_id;
    let identity_id = account.write(VaultWrite::CreateIdentity(&identity)).unwrap().item_id;
    cli.sync();

    let read = cli.item(&note_id);
    assert_eq!(read["type"], 2, "(bw item /type): expected a secure note");
    assert_eq!(read["secureNote"]["type"], 0, "(bw item /secureNote/type): expected 0");
    assert_eq!(bw_text(&read, "/name"), "Written note");
    assert_eq!(bw_text(&read, "/notes"), "the note's text\nover two lines");
    assert_eq!(bw_fields(&read), owned(&[("door code", Some("4455"), 1)]));

    let read = cli.item(&card_id);
    assert_eq!(read["type"], 3, "(bw item /type): expected a card");
    for (pointer, expected) in [
        ("/name", "Written card"),
        ("/notes", "card notes"),
        ("/card/cardholderName", "Ana Silva"),
        ("/card/brand", "Visa"),
        ("/card/number", "4111111111111111"),
        ("/card/expMonth", "3"),
        ("/card/expYear", "2031"),
        ("/card/code", "737"),
    ] {
        assert_eq!(bw_text(&read, pointer), expected, "(bw item {pointer})");
    }
    assert_eq!(
        bw_fields(&read),
        owned(&[
            ("bank", Some("Example Bank"), 0),
            ("PIN", Some("2580"), 1),
            ("contactless", Some("true"), 2)
        ]),
        "(bw item /fields): expected chaveiro's card fields with their kinds, in order"
    );

    let read = cli.item(&identity_id);
    assert_eq!(read["type"], 4, "(bw item /type): expected an identity");
    for (key, expected) in identity.wire_fields() {
        let pointer = format!("/identity/{key}");
        assert_eq!(Some(bw_text(&read, &pointer)), expected, "(bw item {pointer})");
    }
    assert_eq!(
        bw_fields(&read),
        owned(&[("member id", Some("Q7X-41"), 1), ("donor", Some("false"), 2)]),
        "(bw item /fields): expected chaveiro's identity fields"
    );

    // Trash and restore: the official client sees the card back among the active items.
    account.write(VaultWrite::Trash { id: &card_id }).unwrap().synced.unwrap();
    account.write(VaultWrite::Restore { id: &card_id }).unwrap().synced.unwrap();
    cli.sync();
    let active = cli.json(&["list", "items"]);
    assert!(
        active
            .as_array()
            .is_some_and(|items| items.iter().any(|entry| entry["id"] == card_id.as_str())),
        "(bw list items): expected restored item {card_id} | received: {active}"
    );
    let trash = cli.json(&["list", "items", "--trash"]);
    assert!(
        !trash.as_array().unwrap().iter().any(|entry| entry["id"] == card_id.as_str()),
        "(bw list items --trash): expected {card_id} out of the trash | received: {trash}"
    );
    assert!(cli.item(&card_id)["deletedDate"].is_null(), "(bw item /deletedDate): expected null");
}

/// Creates an item from the official client's template with `parts` set, and returns its id.
fn bw_create(cli: &OfficialCli, parts: Vec<(&str, Value)>) -> String {
    let mut template = cli.json(&["get", "template", "item"]);
    for (name, value) in parts {
        template[name] = value;
    }
    let encoded = STANDARD.encode(template.to_string());
    let created: Value = serde_json::from_str(&cli.run(&["create", "item", &encoded], None, None))
        .unwrap_or_else(|error| {
            panic!("(bw create item): expected the item as JSON | received: {error}")
        });
    bw_text(&created, "/id").to_owned()
}

/// The official client creates a card and an identity; chaveiro reads every field, then
/// edits the card, and the official client still has everything it wrote.
fn official_item_types_read_by_chaveiro(account: &mut LiveAccount, cli: &OfficialCli) {
    let card_id = bw_create(
        cli,
        vec![
            ("type", json!(3)),
            ("name", json!("Card from bw")),
            ("notes", json!("bw card notes")),
            ("reprompt", json!(1)),
            (
                "card",
                json!({
                    "cardholderName": "Rui Costa", "brand": "Mastercard", "number": "5555555555554444",
                    "expMonth": "12", "expYear": "2029", "code": "321",
                }),
            ),
            (
                "fields",
                // A linked field too, which only another client makes: 305 is the number.
                json!([
                    {"name": "limit", "value": "1000", "type": 0},
                    {"name": "PIN", "value": "4321", "type": 1},
                    {"name": "number again", "value": null, "type": 3, "linkedId": 305},
                ]),
            ),
        ],
    );
    let identity_wire = json!({
        "title": "Mr", "firstName": "Rui", "middleName": "Pedro", "lastName": "Costa",
        "address1": "2 Side Road", "address2": "Floor 3", "address3": "Rear",
        "city": "Porto", "state": "Porto district", "postalCode": "4000-001", "country": "PT",
        "company": "Example Lda", "email": "rui@example.com", "phone": "+351 220 000 000",
        "ssn": "987-65-4321", "username": "rui.costa", "passportNumber": "X1234567",
        "licenseNumber": "P-555-666",
    });
    let identity_id = bw_create(
        cli,
        vec![
            ("type", json!(4)),
            ("name", json!("Identity from bw")),
            ("identity", identity_wire.clone()),
        ],
    );

    account.sync().unwrap();
    let vault = account.vault().unwrap();
    let card = vault.card_item(&card_id).unwrap();
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    let secret = |value: &Option<Zeroizing<String>>| {
        value.as_ref().map(|value| value.as_str().to_owned()).unwrap_or_default()
    };
    assert_eq!(
        (
            card.name.as_str(),
            text(&card.cardholder_name),
            text(&card.brand),
            secret(&card.number),
            text(&card.exp_month),
            text(&card.exp_year),
            secret(&card.code),
            secret(&card.notes),
        ),
        (
            "Card from bw",
            "Rui Costa".to_owned(),
            "Mastercard".to_owned(),
            "5555555555554444".to_owned(),
            "12".to_owned(),
            "2029".to_owned(),
            "321".to_owned(),
            "bw card notes".to_owned(),
        ),
        "(card written by bw, read by chaveiro)"
    );
    let identity = vault.identity_item(&identity_id).unwrap();
    for (key, read) in identity.wire_fields() {
        assert_eq!(read, identity_wire[key].as_str(), "(identity.{key} written by bw)");
    }

    assert_eq!(
        card.fields,
        [
            CustomField::text("limit", "1000"),
            CustomField::hidden("PIN", Zeroizing::new("4321".into())),
            CustomField {
                name: Some("number again".into()),
                value: CustomValue::Linked(Some(305))
            },
        ],
        "(card fields written by bw, read by chaveiro)"
    );

    // chaveiro changes the code and the fields: a new PIN, a new checkbox, the linked field
    // first. bw keeps the rest, its reprompt and the linked field's target included.
    std::thread::sleep(Duration::from_millis(1100));
    let mut edited = card;
    edited.code = Some(Zeroizing::new("654".into()));
    edited.fields = vec![
        CustomField { name: Some("number again".into()), value: CustomValue::Linked(Some(305)) },
        CustomField::hidden("PIN", Zeroizing::new("8642".into())),
        CustomField::text("limit", "1000"),
        CustomField::boolean("virtual", true),
    ];
    account.write(VaultWrite::UpdateCard { id: &card_id, item: &edited }).unwrap().synced.unwrap();
    cli.sync();
    let read = cli.item(&card_id);
    for (pointer, expected) in [
        ("/name", "Card from bw"),
        ("/notes", "bw card notes"),
        ("/card/cardholderName", "Rui Costa"),
        ("/card/brand", "Mastercard"),
        ("/card/number", "5555555555554444"),
        ("/card/expMonth", "12"),
        ("/card/expYear", "2029"),
        ("/card/code", "654"),
    ] {
        assert_eq!(bw_text(&read, pointer), expected, "(bw item {pointer} after chaveiro's edit)");
    }
    assert_eq!(read["reprompt"], 1, "(bw item /reprompt): expected bw's 1 kept by chaveiro");
    assert_eq!(
        bw_fields(&read),
        owned(&[
            ("number again", None, 3),
            ("PIN", Some("8642"), 1),
            ("limit", Some("1000"), 0),
            ("virtual", Some("true"), 2),
        ]),
        "(bw item /fields): expected chaveiro's order and values"
    );
    assert_eq!(read["fields"][0]["linkedId"], 305, "(bw item /fields/0/linkedId)");
    // The old PIN is in bw's history of the card, as bw records a changed hidden field.
    let history = bw_history(&read);
    assert!(
        history.iter().any(|entry| entry == "PIN: 4321"),
        "(bw item /passwordHistory): expected \"PIN: 4321\" | received: {history:?}"
    );
}

#[test]
fn the_official_client_and_chaveiro_read_each_others_items() {
    let Some(url) = server_url() else { return };
    let Some(command) = official_cli_command() else { return };
    // The CLI raises PBKDF2 below its minimum to 600,000 on login (its
    // MinimumKdfMigration). That change revokes every other session of the account, the
    // seeding one included, so the account starts at the minimum.
    let seeded = register_with_iterations(&url, OFFICIAL_MINIMUM_ITERATIONS);
    let cli = OfficialCli::login(command, &seeded);
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);
    chaveiro_writes_read_by_the_official_client(&mut account, &cli);
    chaveiro_ssh_key_read_by_the_official_client(&mut account, &cli);
    official_writes_read_by_chaveiro(&seeded, &mut account, &cli);
    seeded_ssh_key_read_by_the_official_client(&seeded, &cli);
    chaveiro_item_types_read_by_the_official_client(&mut account, &cli);
    official_item_types_read_by_chaveiro(&mut account, &cli);
    official_attachment_read_by_chaveiro(&mut account, &cli);
}

/// A file the official client attached is downloaded whole.
fn official_attachment_read_by_chaveiro(account: &mut LiveAccount, cli: &OfficialCli) {
    let id = account.write(VaultWrite::CreateNote(&written_note())).unwrap().item_id;
    cli.sync();
    let content = b"a recovery code from the official client\n";
    let file = cli.profile.0.join("from-bw.txt");
    std::fs::write(&file, content).unwrap();
    cli.run(
        &["create", "attachment", "--file", file.to_str().unwrap(), "--itemid", &id],
        None,
        None,
    );
    assert_eq!(download_attachment(account, &id, "from-bw.txt"), content);
}
