// SPDX-License-Identifier: GPL-3.0-or-later

//! Seeds a real Vaultwarden for end-to-end tests: registers a random account with
//! client-side key generation and creates items in it, as a client that can write would.
//!
//! The tests of the vault client, of the daemon and the secret search of `chaveiro` include
//! this file by path, so each uses a part of it.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup shared by three test crates: a failure should stop the test with its message"
)]

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_vault::account::{SystemRng, system_rng};
use chaveiro_vault::api::{
    ApiClient, Device, DeviceType, HttpRequest, HttpTransport, Method, ServerUrl, UreqTransport,
};
use chaveiro_vault::crypto::cipher::encrypt_field;
use chaveiro_vault::crypto::kdf::{Kdf, MasterKey};
use chaveiro_vault::crypto::keys::SymmetricKey;
use chaveiro_vault::crypto::{ContentFormat, EncString};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// The PBKDF2 iterations of every seeded account: the recommended count, the lowest a
/// first login takes without asking.
pub(crate) const ITERATIONS: u32 = 600_000;

/// The server under test, or `None` with a note when the variable is unset.
pub(crate) fn server_url() -> Option<String> {
    match std::env::var("CHAVEIRO_TEST_VAULTWARDEN_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url.trim().trim_end_matches('/').to_owned()),
        _ => {
            eprintln!(
                "skipped: set CHAVEIRO_TEST_VAULTWARDEN_URL (see crates/chaveiro-vault/tests/vaultwarden/README.md)"
            );
            None
        }
    }
}

pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).unwrap();
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One RSA key pair for every account the tests register: (PKCS#8 DER, SPKI base64).
/// Generating it once keeps the tests fast; sharing it between test accounts is harmless.
pub(crate) fn rsa_key() -> &'static (Vec<u8>, String) {
    static KEY: OnceLock<(Vec<u8>, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = rsa::PrivateKey::new(&mut system_rng(), 2048).unwrap();
        let private = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let public = STANDARD.encode(key.to_public_key().to_public_key_der().unwrap().as_bytes());
        (private, public)
    })
}

/// A registered account, with what the seeding calls need.
pub(crate) struct Seeded {
    pub(crate) url: String,
    pub(crate) email: String,
    pub(crate) password: String,
    pub(crate) user_id: String,
    pub(crate) user_key: SymmetricKey,
    /// The key derived from the password, which wraps the user key once stretched.
    pub(crate) master_key: MasterKey,
    pub(crate) password_hash: Zeroizing<String>,
    pub(crate) access_token: Zeroizing<String>,
}

/// Sends one JSON request and returns status and parsed body (`null` when empty).
pub(crate) fn call(
    url: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut headers = vec![
        ("Content-Type", Zeroizing::new("application/json".to_owned())),
        ("Accept", Zeroizing::new("application/json".to_owned())),
    ];
    if let Some(token) = token {
        headers.push(("Authorization", Zeroizing::new(format!("Bearer {token}"))));
    }
    let request = HttpRequest {
        method,
        url: format!("{url}{path}"),
        headers,
        body: Zeroizing::new(body.map(|body| body.to_string().into_bytes()).unwrap_or_default()),
        response_limit: 1 << 20,
    };
    let response = UreqTransport::new().send(request).unwrap();
    let value = if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&response.body).into_owned()))
    };
    (response.status, value)
}

pub(crate) fn call_ok(
    url: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &Value,
) -> Value {
    let (status, value) = call(url, method, path, token, Some(body));
    assert!(
        (200..300).contains(&status),
        "({} {path}): expected 2xx | received: {status} {value}",
        method.as_str()
    );
    value
}

/// Reads `key` from a JSON object in either casing.
pub(crate) fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let mut pascal = key.to_owned();
    if let Some(first) = pascal.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    value.get(key).or_else(|| value.get(&pascal)).unwrap_or(&Value::Null)
}

pub(crate) fn test_device() -> Device {
    Device {
        identifier: format!(
            "{}-{}-4{}-8{}-{}",
            random_hex(4),
            random_hex(2),
            &random_hex(2)[1..],
            &random_hex(2)[1..],
            random_hex(6)
        ),
        name: "chaveiro integration test".into(),
        device_type: DeviceType::current(),
    }
}

/// Registers a random account with PBKDF2 at [`ITERATIONS`] and logs it in for seeding.
pub(crate) fn register(url: &str) -> Seeded {
    register_with_iterations(url, ITERATIONS)
}

/// Registers a random account with PBKDF2 at `iterations` and logs it in for seeding.
pub(crate) fn register_with_iterations(url: &str, iterations: u32) -> Seeded {
    let email = format!("chaveiro-{}@example.com", random_hex(6));
    let password = format!("pw-{}", random_hex(12));
    let kdf = Kdf::Pbkdf2 { iterations };
    let master_key = MasterKey::derive(&password, &email, &kdf).unwrap();
    let password_hash = master_key.server_password_hash(&password);
    let mut rng = system_rng();
    let user_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
    let wrapped_user_key = user_key.wrap_with(&master_key.stretch(), &mut rng).unwrap().to_string();
    let (private_der, public_b64) = rsa_key();
    let encrypted_private_key =
        EncString::encrypt(&user_key, private_der, ContentFormat::OctetStream, &mut rng)
            .unwrap()
            .to_string();

    let (status, token) = call(
        url,
        Method::Post,
        "/identity/accounts/register/send-verification-email",
        None,
        Some(&json!({"email": email, "name": "chaveiro test", "receiveMarketingEmails": false})),
    );
    assert!(
        (200..300).contains(&status),
        "(send-verification-email): expected 2xx | received: {status} {token}"
    );
    let kdf_json =
        json!({"kdfType": 0, "iterations": iterations, "memory": null, "parallelism": null});
    let keys = json!({"publicKey": public_b64, "encryptedPrivateKey": encrypted_private_key});
    // The current registration shape. Mixing in the older flat fields makes Vaultwarden
    // answer 422, as some of them are aliases of each other.
    let body = json!({
        "email": email,
        "emailVerificationToken": token.as_str().unwrap_or_default(),
        "masterPasswordAuthentication": {"kdf": kdf_json, "salt": email, "masterPasswordAuthenticationHash": password_hash.as_str()},
        "masterPasswordUnlock": {"kdf": kdf_json, "salt": email, "masterKeyWrappedUserKey": wrapped_user_key},
        "userAsymmetricKeys": keys,
    });
    call_ok(url, Method::Post, "/identity/accounts/register/finish", None, &body);

    let client =
        ApiClient::new(UreqTransport::new(), ServerUrl::parse(url).unwrap(), test_device());
    let tokens = client.login_with_password(&email, &password_hash, None).unwrap();
    let profile = call_ok(
        url,
        Method::Get,
        "/api/accounts/profile",
        Some(&tokens.access_token),
        &Value::Null,
    );
    let user_id = field(&profile, "id").as_str().unwrap().to_owned();
    Seeded {
        url: url.to_owned(),
        email,
        password,
        user_id,
        user_key,
        master_key,
        password_hash,
        access_token: tokens.access_token,
    }
}

impl Seeded {
    /// Creates a personal item: `secret` (name, notes, fields, type object) in plaintext,
    /// every string encrypted under the user key. Returns the item's id.
    pub(crate) fn create_item(&self, item_type: i64, secret: &Value) -> String {
        let mut rng = system_rng();
        let mut body = encrypt_strings(secret, &self.user_key, &mut rng);
        let object = body.as_object_mut().unwrap();
        object.insert("type".into(), json!(item_type));
        object.insert("favorite".into(), json!(false));
        object.insert("reprompt".into(), json!(0));
        object.insert("folderId".into(), Value::Null);
        object.insert("organizationId".into(), Value::Null);
        object.insert("encryptedFor".into(), json!(self.user_id));
        let created =
            call_ok(&self.url, Method::Post, "/api/ciphers", Some(&self.access_token), &body);
        field(&created, "id").as_str().unwrap().to_owned()
    }

    /// Creates a folder named `name`, encrypted under the user key. Returns its id.
    pub(crate) fn create_folder(&self, name: &str) -> String {
        let body = json!({"name": encrypt_field(&self.user_key, name, &mut system_rng()).unwrap()});
        let created =
            call_ok(&self.url, Method::Post, "/api/folders", Some(&self.access_token), &body);
        field(&created, "id").as_str().unwrap().to_owned()
    }

    /// Item `id` as the server stores and returns it.
    pub(crate) fn cipher(&self, id: &str) -> Value {
        call_ok(
            &self.url,
            Method::Get,
            &format!("/api/ciphers/{id}"),
            Some(&self.access_token),
            &Value::Null,
        )
    }
}

fn encrypt_strings(template: &Value, key: &SymmetricKey, rng: &mut SystemRng) -> Value {
    match template {
        Value::String(text) => Value::String(encrypt_field(key, text, rng).unwrap()),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| encrypt_strings(item, key, rng)).collect())
        }
        Value::Object(entries) => Value::Object(
            entries
                .iter()
                .map(|(name, item)| (name.clone(), encrypt_strings(item, key, rng)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// A hidden custom field of an item.
pub(crate) fn hidden(name: &str, value: &str) -> Value {
    json!({"type": 1, "name": name, "value": value, "linkedId": null})
}

/// A text custom field of an item.
pub(crate) fn text(name: &str, value: &str) -> Value {
    json!({"type": 0, "name": name, "value": value, "linkedId": null})
}
