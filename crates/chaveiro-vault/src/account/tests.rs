// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::fs;
use std::sync::Arc;

use chaveiro_core::policy::Gate;
use serde_json::{Value, json};

use super::cache::tests::TestDir;
use super::token_store::{FailingTokenStore, ManualClock};
use super::*;
use crate::api::scripted_server::{BASE, ScriptedServer};
use crate::api::{Method, TwoFactorProvider};
use crate::crypto::cipher::encrypt_field;
use crate::crypto::keys::SymmetricKey;
use crate::crypto::test_rng::HashRng;
use crate::crypto::test_support::{
    TEST_ACCOUNT_SIGNING_KEY, TestAccountKeys, TestSigningKey, test_account_keys,
    test_public_key_spki,
};
use crate::crypto::{ContentFormat, EncString};
use crate::model::SecretField;

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct horse battery";
const PRELOGIN: &str = "/identity/accounts/prelogin";
const TOKEN: &str = "/identity/connect/token";
const SYNC: &str = "/api/sync?excludeDomains=true";
const NOW: u64 = 1_800_000_000;

type TestAccount<'a> = Account<Arc<ScriptedServer>, &'a MemoryTokenStore, &'a ManualClock, HashRng>;

/// The account as the server holds it.
struct ServerAccount {
    rng: HashRng,
    kdf: Kdf,
    user_key: SymmetricKey,
    wrapped_user_key: String,
    keys: TestAccountKeys,
    security_stamp: String,
    /// The user id the sync profile names.
    user_id: String,
    /// The email the sync profile names.
    profile_email: String,
    ssh_item: Value,
}

impl ServerAccount {
    fn new() -> Self {
        Self::with_user_key(SymmetricKey::generate_aes256_cbc_hmac)
    }

    /// A V2 account: XAES-256-GCM user key, signing key and signed objects.
    fn new_v2() -> Self {
        Self::with_user_key(SymmetricKey::generate_xaes256_gcm)
    }

    fn with_user_key(generate: fn(&mut HashRng) -> SymmetricKey) -> Self {
        let mut rng = HashRng::new(42);
        let user_key = generate(&mut rng);
        let keys = test_account_keys(&user_key, &mut rng);
        let mut account = Self {
            rng,
            kdf: Kdf::Pbkdf2 { iterations: 5000 },
            user_key,
            wrapped_user_key: String::new(),
            keys,
            security_stamp: "stamp-1".into(),
            user_id: "user-1".into(),
            profile_email: EMAIL.into(),
            ssh_item: Value::Null,
        };
        account.set_iterations(5000);
        let mut encrypt =
            |text: &str| encrypt_field(&account.user_key, text, &mut account.rng).unwrap();
        account.ssh_item = json!({
            "id": "ssh-1", "type": 5, "name": encrypt("Deploy key"),
            "sshKey": {"privateKey": encrypt("PRIVATE"), "publicKey": null, "keyFingerprint": null},
            "fields": [{"name": encrypt("chaveiro.gate"), "value": encrypt("none"), "type": 0}],
        });
        account
    }

    /// Re-wraps the user key under a master key with PBKDF2 `iterations`.
    fn set_iterations(&mut self, iterations: u32) {
        self.set_kdf(Kdf::Pbkdf2 { iterations });
    }

    /// Re-wraps the user key under a master key derived with `kdf`, as a KDF change does.
    fn set_kdf(&mut self, kdf: Kdf) {
        self.kdf = kdf;
        let master_key = MasterKey::derive(PASSWORD, EMAIL, &kdf).unwrap();
        self.wrapped_user_key =
            self.user_key.wrap_with(&master_key.stretch(), &mut self.rng).unwrap().to_string();
    }

    fn prelogin(&self) -> String {
        prelogin_answer_for(self.kdf, None)
    }

    fn sync(&self) -> String {
        let (kdf_type, iterations, memory, parallelism) = kdf_wire(self.kdf);
        // V2 accounts send their keys under `accountKeys`, as the server does.
        let account_keys = match &self.keys.wrapped_signing_key {
            None => Value::Null,
            Some(signing_key) => json!({
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": self.keys.wrapped_private_key,
                    "signedPublicKey": self.keys.signed_public_key,
                },
                "signatureKeyPair": {"wrappedSigningKey": signing_key},
                "securityState": {"securityState": self.keys.security_state, "securityVersion": 2},
            }),
        };
        json!({
            "object": "sync",
            "profile": {
                "id": self.user_id, "email": self.profile_email, "securityStamp": self.security_stamp,
                "key": self.wrapped_user_key, "privateKey": self.keys.wrapped_private_key,
                "accountKeys": account_keys, "organizations": [],
            },
            "userDecryption": {"masterPasswordUnlock": {
                "kdf": {"kdfType": kdf_type, "iterations": iterations, "memory": memory, "parallelism": parallelism},
                "salt": EMAIL, "masterKeyEncryptedUserKey": self.wrapped_user_key,
            }},
            "folders": [], "collections": [], "ciphers": [self.ssh_item],
        })
        .to_string()
    }
}

/// A prelogin answer with PBKDF2 `iterations` and `salt` (the email when `None`).
fn prelogin_answer(iterations: u32, salt: Option<&str>) -> String {
    prelogin_answer_for(Kdf::Pbkdf2 { iterations }, salt)
}

/// A prelogin answer with `kdf` and `salt` (the email when `None`).
fn prelogin_answer_for(kdf: Kdf, salt: Option<&str>) -> String {
    let (kdf_type, iterations, memory, parallelism) = kdf_wire(kdf);
    json!({"kdf": kdf_type, "kdfIterations": iterations, "kdfMemory": memory, "kdfParallelism": parallelism, "salt": salt}).to_string()
}

/// `kdf` as the wire's type, iterations, memory and parallelism.
fn kdf_wire(kdf: Kdf) -> (u8, u32, Option<u32>, Option<u32>) {
    match kdf {
        Kdf::Pbkdf2 { iterations } => (0, iterations, None, None),
        Kdf::Argon2id { iterations, memory_mib, parallelism } => {
            (1, iterations, Some(memory_mib), Some(parallelism))
        }
    }
}

/// PBKDF2 iterations above the test account's 5,000, for tests that only need settings
/// stronger than those. The recommended 600,000 took seconds to derive in each test.
const STRONGER_ITERATIONS: u32 = 10_000;

/// What a first login of the test account passes. Its PBKDF2 count is below the
/// recommended one to keep tests fast, which a first login refuses unless accepted; with
/// no settings known on the device, accepting changes nothing else.
const FIRST_LOGIN: KdfChange = KdfChange::AcceptAny;

/// The cheapest Argon2id accepted, to keep tests fast.
const ARGON2ID: Kdf = Kdf::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 };

fn tokens(access: &str, refresh: Option<&str>) -> String {
    json!({"access_token": access, "expires_in": 3600, "token_type": "Bearer", "refresh_token": refresh, "scope": "api offline_access"}).to_string()
}

struct Harness {
    server: Arc<ScriptedServer>,
    store: MemoryTokenStore,
    clock: ManualClock,
    dir: TestDir,
    /// Changed by tests while an account borrows the harness.
    remote: RefCell<ServerAccount>,
}

impl Harness {
    fn new(label: &str) -> Self {
        Self::serving(label, ServerAccount::new())
    }

    fn new_v2(label: &str) -> Self {
        Self::serving(label, ServerAccount::new_v2())
    }

    fn serving(label: &str, remote: ServerAccount) -> Self {
        Self {
            server: Arc::new(ScriptedServer::new()),
            store: MemoryTokenStore::new(),
            clock: ManualClock::new(NOW),
            dir: TestDir::new(label),
            remote: RefCell::new(remote),
        }
    }

    fn remote(&self) -> std::cell::Ref<'_, ServerAccount> {
        self.remote.borrow()
    }

    fn open(&self) -> TestAccount<'_> {
        self.open_for(BASE)
    }

    fn open_for(&self, server: &str) -> TestAccount<'_> {
        Account::open(
            Arc::clone(&self.server),
            ServerUrl::parse(server).unwrap(),
            &self.dir.0,
            &self.store,
            &self.clock,
            HashRng::new(7),
        )
        .unwrap()
    }

    fn script_password_login(&self, access: &str) {
        self.server
            .expect(Method::Post, PRELOGIN, 200, &self.remote().prelogin())
            .expect(Method::Post, TOKEN, 200, &tokens(access, Some("refresh-1")))
            .expect(Method::Get, SYNC, 200, &self.remote().sync());
    }

    fn logged_in(&self) -> TestAccount<'_> {
        self.script_password_login("access-1");
        let mut account = self.open();
        account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap();
        account
    }
}

fn locked(login_required: bool) -> AccountStatus {
    AccountStatus::Locked { email: EMAIL.into(), login_required }
}

fn unlocked(login_required: bool) -> AccountStatus {
    AccountStatus::Unlocked { email: EMAIL.into(), login_required }
}

#[test]
fn accounts_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TestAccount<'static>>();
    assert_send_sync::<Account<crate::api::UreqTransport, MemoryTokenStore, SystemClock, SystemRng>>(
    );
}

#[test]
fn login_caches_the_account_and_a_reopened_cache_unlocks_offline() {
    let harness = Harness::new("login");
    harness.script_password_login("access-1");
    let mut account = harness.open();
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    let report = account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: 5000 }]);
    assert_eq!(account.status(), unlocked(false));
    let form = harness.server.requests()[1].clone();
    assert_eq!(form.form_field("grant_type").as_deref(), Some("password"));
    assert_eq!(
        form.form_field("deviceIdentifier").as_deref(),
        Some(account.device().identifier.as_str())
    );
    assert_eq!(
        account.vault().unwrap().reveal("ssh-1", SecretField::SshPrivateKey).unwrap().as_str(),
        "PRIVATE"
    );
    harness.server.assert_done();

    account.lock();
    assert_eq!(account.status(), locked(false));
    assert!(account.vault().is_none());
    let keys = account.ssh_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!((keys[0].id.as_str(), keys[0].name.as_str()), ("ssh-1", "Deploy key"));
    let device = account.device().identifier.clone();
    drop(account);

    // Nothing derived from the password reaches the disk.
    let master_key = MasterKey::derive(PASSWORD, EMAIL, &Kdf::Pbkdf2 { iterations: 5000 }).unwrap();
    let hash = master_key.server_password_hash(PASSWORD);
    for entry in fs::read_dir(&harness.dir.0).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!text.contains(PASSWORD) && !text.contains(hash.as_str()));
        assert!(
            !text.contains("access-1") && !text.contains("refresh-1"),
            "tokens stay in the store"
        );
    }

    let mut reopened = harness.open();
    assert_eq!(reopened.status(), locked(false));
    assert_eq!(reopened.device().identifier, device, "the device id is kept");
    assert_eq!(reopened.ssh_keys(), keys);
    assert_eq!(
        reopened.unlock("wrong password").unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    assert_eq!(reopened.status(), locked(false));
    let report = reopened.unlock(PASSWORD).unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: 5000 }]);
    let item = reopened.vault().unwrap().item("ssh-1").unwrap();
    assert_eq!(item.name, "Deploy key");
    assert_eq!(item.ssh_key.as_ref().unwrap().policy.gate, Gate::None);
    assert!(harness.server.requests().len() == 3, "offline unlock makes no request");
}

/// Regression: the SSH key list and its policy came from the cleartext index even after
/// unlock, so another process could edit the index and loosen a key's policy.
#[test]
fn unlock_lists_ssh_keys_from_the_decrypted_vault_not_the_index() {
    let harness = Harness::new("index-edit");
    drop(harness.logged_in());
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.ssh_keys[0].name = "Edited".into();
    index.ssh_keys.push(CachedSshKey {
        id: "planted".into(),
        name: "Planted".into(),
        public_key: None,
        fingerprint: None,
    });
    cache.store_index(&index).unwrap();

    let mut account = harness.open();
    let names = |account: &TestAccount<'_>| -> Vec<String> {
        account.ssh_keys().into_iter().map(|key| key.name).collect()
    };
    assert_eq!(names(&account), ["Edited", "Planted"], "the locked list is the index's");
    account.unlock(PASSWORD).unwrap();
    assert_eq!(names(&account), ["Deploy key"], "the unlocked list is the vault's");
    account.lock();
    assert_eq!(names(&account), ["Deploy key"], "locking keeps the vault's list");
}

#[test]
fn a_lock_ends_the_session_the_vault_keys_are_sealed_under() {
    let harness = Harness::new("sealed-keys-lock");
    let mut account = harness.logged_in();
    let sealed = account.vault().unwrap().keys().seal_secret(b"retained key").unwrap();
    assert_eq!(sealed.unseal().unwrap().expose(), b"retained key");

    account.lock();
    let error = sealed.unseal().unwrap_err();
    assert!(
        matches!(error, chaveiro_core::seal::SealError::SessionEnded { .. }),
        "(sealed secret after a lock): expected SessionEnded | received: {error}"
    );

    // A new unlock seals under a new session, which the old value is not of.
    account.unlock(PASSWORD).unwrap();
    assert!(sealed.unseal().is_err(), "(sealed secret after a new unlock): expected no opening");
}

#[test]
fn a_derived_key_comes_from_the_user_key_and_exists_only_while_unlocked() {
    let harness = Harness::new("derived-key");
    let mut account = harness.logged_in();

    let first = account.derived_key(b"label one").expect("(unlocked account): expected a key");
    assert_ne!(first.as_slice(), [0u8; 32], "(derived key): expected key bytes | received: zeros");
    assert_eq!(
        account.derived_key(b"label one").as_deref(),
        Some(&*first),
        "(same label twice): expected the same key"
    );
    assert_ne!(
        account.derived_key(b"label two").as_deref(),
        Some(&*first),
        "(another label): expected another key"
    );

    account.lock();
    assert!(account.derived_key(b"label one").is_none(), "(locked account): expected no key");

    account.unlock(PASSWORD).unwrap();
    assert_eq!(
        account.derived_key(b"label one").as_deref(),
        Some(&*first),
        "(after an unlock): expected the key to be the same"
    );
    let user_key_bytes = account.vault().unwrap().keys().user_key().unwrap().material().to_vec();
    assert!(
        !first.windows(8).any(|window| user_key_bytes.windows(8).any(|bytes| bytes == window)),
        "(derived key): expected no run of the user key's bytes"
    );
}

#[test]
fn a_key_derived_from_the_password_is_the_one_the_unlocked_account_holds() {
    let harness = Harness::new("derived-from-password");
    let mut account = harness.logged_in();
    let held = account.derived_key(b"label one").expect("(unlocked account): expected a key");

    let from_password = account.derived_key_for_password(PASSWORD, b"label one").unwrap();
    assert_eq!(
        &*from_password, &*held,
        "(key of the right password, unlocked): expected the key the account holds"
    );
    assert_ne!(
        account.derived_key_for_password(PASSWORD, b"label two").unwrap().as_slice(),
        held.as_slice(),
        "(another label): expected another key"
    );
    assert_eq!(
        account.derived_key_for_password("nope", b"label one").unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword),
        "(wrong password): expected no key"
    );
    assert_eq!(account.status(), unlocked(false), "a derivation must not change the state");

    // A locked account holds no key, and its password still names the same one.
    account.lock();
    assert_eq!(
        &*account.derived_key_for_password(PASSWORD, b"label one").unwrap(),
        &*held,
        "(key of the right password, locked): expected the key the account held"
    );
    assert_eq!(account.status(), locked(false), "a derivation must not unlock the account");

    let never_logged_in = Harness::new("derived-from-password-logged-out");
    assert_eq!(
        never_logged_in.open().derived_key_for_password(PASSWORD, b"l").unwrap_err().to_string(),
        "(derive a key): expected the account locked or unlocked | received: logged out"
    );
}

#[test]
fn check_password_proves_the_password_and_changes_nothing() {
    let harness = Harness::new("check-password");
    let mut account = harness.logged_in();

    account.check_password(PASSWORD).unwrap();
    assert_eq!(
        account.check_password("nope").unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    assert_eq!(account.status(), unlocked(false), "a wrong password must not lock the vault");

    account.lock();
    account.check_password(PASSWORD).unwrap();
    assert_eq!(account.status(), locked(false), "a right password must not unlock it");

    let never_logged_in = Harness::new("check-password-logged-out");
    assert_eq!(
        never_logged_in.open().check_password(PASSWORD).unwrap_err().to_string(),
        "(check password): expected the account locked or unlocked | received: logged out"
    );
}

#[test]
fn a_wrong_password_and_a_second_factor_request_pass_through() {
    let harness = Harness::new("wrong");
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#)
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#);
    let mut account = harness.open();
    assert_eq!(
        account.login_with_password(EMAIL, "nope", None, FIRST_LOGIN).unwrap_err(),
        AccountError::Api(ApiError::WrongCredentials)
    );
    assert!(matches!(
        account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap_err(),
        AccountError::Api(ApiError::TwoFactorRequired { .. })
    ));
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert!(harness.store.names().is_empty());
}

#[test]
fn remember_tokens_are_kept_reused_and_dropped_when_refused() {
    let harness = Harness::new("remember");
    let with_remember = json!({"access_token": "a", "expires_in": 3600, "refresh_token": "r", "TwoFactorToken": "remember-me"}).to_string();
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 200, &with_remember)
        .expect(Method::Get, SYNC, 200, &harness.remote().sync())
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"]}"#);
    let mut account = harness.open();
    let code = SecondFactor::Code {
        provider: TwoFactorProvider::Authenticator,
        code: Zeroizing::new("123456".into()),
        remember: true,
    };
    account.login_with_password(EMAIL, PASSWORD, Some(code), FIRST_LOGIN).unwrap();
    assert_eq!(harness.store.get(REMEMBER).unwrap().unwrap().as_slice(), b"remember-me");

    let error =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap_err();
    assert!(matches!(error, AccountError::Api(ApiError::TwoFactorRequired { .. })), "{error}");
    let sent = harness.server.last_request();
    assert_eq!(sent.form_field("twoFactorToken").as_deref(), Some("remember-me"));
    assert_eq!(sent.form_field("twoFactorProvider").as_deref(), Some("5"));
    assert_eq!(harness.store.get(REMEMBER).unwrap(), None, "a refused token is dropped");
}

#[test]
fn sync_renews_an_expiring_token_first() {
    let harness = Harness::new("refresh");
    let mut account = harness.logged_in();
    harness.clock.advance(3600 - 30);
    harness.server.expect(Method::Post, TOKEN, 200, &tokens("access-2", None)).expect(
        Method::Get,
        SYNC,
        200,
        &harness.remote().sync(),
    );
    account.sync().unwrap();
    let requests = harness.server.requests();
    let refresh = &requests[3];
    assert_eq!(refresh.form_field("grant_type").as_deref(), Some("refresh_token"));
    assert_eq!(refresh.form_field("refresh_token").as_deref(), Some("refresh-1"));
    assert_eq!(requests[4].header("Authorization"), Some("Bearer access-2"));
    let session: Value =
        serde_json::from_slice(&harness.store.get(SESSION).unwrap().unwrap()).unwrap();
    assert_eq!(
        session["refreshToken"], "refresh-1",
        "the old refresh token is kept when none comes back"
    );
    assert_eq!(session["expiresAt"], NOW + 3600 - 30 + 3600);
    harness.server.assert_done();
}

#[test]
fn a_401_renews_once_and_a_refused_renewal_requires_login() {
    let harness = Harness::new("unauthorized");
    let mut account = harness.logged_in();
    harness
        .server
        .expect(Method::Get, SYNC, 401, "")
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2")))
        .expect(Method::Get, SYNC, 200, &harness.remote().sync())
        .expect(Method::Get, SYNC, 401, "")
        .expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_grant"}"#);
    account.sync().unwrap();
    assert_eq!(account.status(), unlocked(false));

    let error = account.sync().unwrap_err();
    assert_eq!(
        error,
        AccountError::LoginRequired { reason: "the server refused to renew the session".into() }
    );
    assert_eq!(account.status(), unlocked(true), "the vault stays open");
    assert_eq!(harness.store.get(SESSION).unwrap(), None);
    assert!(matches!(account.sync(), Err(AccountError::LoginRequired { .. })));
    harness.server.assert_done();
}

#[test]
fn a_security_stamp_change_ends_the_session_and_locks() {
    let harness = Harness::new("stamp");
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().security_stamp = "stamp-2".into();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let error = account.sync().unwrap_err();
    assert_eq!(error, AccountError::LoginRequired { reason: "the security stamp changed".into() });
    assert_eq!(account.status(), locked(true));
    assert_eq!(harness.store.get(SESSION).unwrap(), None);
    // The cache was not replaced: its stamp is still the old one.
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.security_stamp.as_deref(), Some("stamp-1"));
}

#[test]
fn a_kdf_change_is_reported_and_the_next_offline_unlock_uses_it() {
    let harness = Harness::new("kdf");
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let report = account.sync().unwrap();
    assert_eq!(
        report.warnings,
        [
            AccountWarning::KdfBelowRecommended { iterations: STRONGER_ITERATIONS },
            AccountWarning::KdfChanged,
        ]
    );
    account.lock();
    // Unlocked with the new settings: the change is not reported again.
    let report = account.unlock(PASSWORD).unwrap();
    assert_eq!(
        report.warnings,
        [AccountWarning::KdfBelowRecommended { iterations: STRONGER_ITERATIONS }]
    );
    assert_eq!(account.status(), unlocked(false));
}

/// Regression: a prelogin below the minimum was refused only as a generic incompatible
/// answer; it now has its own error, and nothing follows the prelogin.
#[test]
fn a_prelogin_below_the_minimum_is_refused_before_anything_is_sent() {
    let harness = Harness::new("kdf-floor");
    harness.server.expect(Method::Post, PRELOGIN, 200, &prelogin_answer(1000, None));
    let mut account = harness.open();
    let error =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::AcceptAny).unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfBelowMinimum(KdfShortfall {
            what: "PBKDF2 iterations",
            offered: 1000,
            minimum: 5000
        })
    );
    assert_eq!(
        error.to_string(),
        "(PBKDF2 iterations): expected at least 5000 | received: 1000 in the prelogin KDF; \
         refused before deriving or sending the password hash"
    );
    harness.server.assert_done();
}

/// Regression (#87): a first login took any settings above the minimum with only a
/// warning, so a server answering prelogin with 5,000 PBKDF2 iterations received a hash
/// about 120 times cheaper to guess than one at the recommended count.
#[test]
fn a_first_login_below_the_recommended_kdf_is_refused_before_the_hash_is_sent() {
    let harness = Harness::new("kdf-weak-first-login");
    harness.server.expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin());
    let mut account = harness.open();
    let error =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfWeakAtFirstLogin { offered: Kdf::Pbkdf2 { iterations: 5000 } }
    );
    assert_eq!(
        error.to_string(),
        "(server KDF): expected the recommended settings at a first login on this device | \
         received: PBKDF2-SHA256 with 5000 iterations; refused before deriving or sending the \
         password hash, accept them only if the account really uses them"
    );
    harness.server.assert_done();
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });

    // The same refusal stops the code an email second step would send.
    harness.server.expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin());
    let error = account
        .start_login()
        .unwrap()
        .send_two_factor_email(EMAIL, PASSWORD, KdfChange::RefuseWeaker)
        .unwrap_err();
    assert!(matches!(error, AccountError::KdfWeakAtFirstLogin { .. }), "received: {error}");
    harness.server.assert_done();
}

/// Once accepted, the device knows the settings: a later login that keeps them is not
/// refused again, and only warns.
#[test]
fn a_known_account_that_keeps_its_weak_kdf_logs_in_again_with_a_warning() {
    let harness = Harness::new("kdf-weak-known");
    let mut account = harness.logged_in();
    harness.script_password_login("access-2");
    let report =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: 5000 }]);
    harness.server.assert_done();
}

/// Regression: a server could answer prelogin with a cheaper KDF than the cached one and
/// receive a hash derived with it, without a warning.
#[test]
fn a_weaker_prelogin_kdf_than_the_cached_one_is_refused_before_the_hash_is_sent() {
    let harness = Harness::new("kdf-downgrade");
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    let sent_before = harness.server.requests().len();

    harness.server.expect(Method::Post, PRELOGIN, 200, &prelogin_answer(5000, None));
    let error =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfDowngrade {
            known: Kdf::Pbkdf2 { iterations: STRONGER_ITERATIONS },
            offered: Kdf::Pbkdf2 { iterations: 5000 },
            salt_changed: false,
            in_sync: false,
        }
    );
    assert_eq!(
        error.to_string(),
        "(server KDF): expected PBKDF2-SHA256 with 10000 iterations or stronger, with the \
         cached salt | received: PBKDF2-SHA256 with 5000 iterations; refused, accept the \
         change only if the account's KDF was changed on purpose"
    );
    harness.server.assert_done();
    assert_eq!(harness.server.requests().len(), sent_before + 1, "only the prelogin went out");

    // The two-factor email request carries the hash too.
    harness.server.expect(Method::Post, PRELOGIN, 200, &prelogin_answer(5000, None));
    assert!(matches!(
        account.send_two_factor_email(EMAIL, PASSWORD, KdfChange::RefuseWeaker),
        Err(AccountError::KdfDowngrade { .. })
    ));
    harness.server.assert_done();
}

#[test]
fn another_salt_is_refused_unless_the_change_is_accepted() {
    let harness = Harness::new("kdf-salt");
    let mut account = harness.logged_in();
    harness.server.expect(Method::Post, PRELOGIN, 200, &prelogin_answer(5000, Some("other")));
    assert_eq!(
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap_err(),
        AccountError::KdfDowngrade {
            known: Kdf::Pbkdf2 { iterations: 5000 },
            offered: Kdf::Pbkdf2 { iterations: 5000 },
            salt_changed: true,
            in_sync: false,
        }
    );
    harness.server.assert_done();

    // Accepted, the hash goes out; this server's sync still names the old salt, which is
    // the two-answers case.
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &prelogin_answer(5000, Some("other")))
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2")))
        .expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let error =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::AcceptAny).unwrap_err();
    assert!(matches!(error, AccountError::Inconsistent { what: "sync KDF", .. }), "{error}");
}

#[test]
fn a_stronger_kdf_at_login_is_accepted_and_reported() {
    let harness = Harness::new("kdf-upgrade");
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    harness.script_password_login("access-2");
    let report =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap();
    assert_eq!(
        report.warnings,
        [
            AccountWarning::KdfBelowRecommended { iterations: STRONGER_ITERATIONS },
            AccountWarning::KdfChanged,
        ]
    );
}

/// Regression: when prelogin and sync named different KDFs, the client re-derived with the
/// sync one, and the warnings looked at it instead of the KDF that protected the hash.
#[test]
fn a_sync_kdf_other_than_the_prelogin_one_fails_the_login() {
    let harness = Harness::new("kdf-two-answers");
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &prelogin_answer(5000, None))
        .expect(Method::Post, TOKEN, 200, &tokens("access-1", Some("refresh-1")))
        .expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let mut account = harness.open();
    let error = account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(sync KDF): expected the KDF and salt prelogin offered (PBKDF2-SHA256 with 5000 \
         iterations) | received: PBKDF2-SHA256 with 10000 iterations; the server gave two \
         different answers"
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
}

#[test]
fn a_sync_with_a_weaker_kdf_is_refused_and_leaves_the_cache() {
    let harness = Harness::new("kdf-sync-downgrade");
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().set_iterations(5000);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let error = account.sync().unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfDowngrade {
            known: Kdf::Pbkdf2 { iterations: STRONGER_ITERATIONS },
            offered: Kdf::Pbkdf2 { iterations: 5000 },
            salt_changed: false,
            in_sync: true,
        }
    );
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.kdf.iterations, STRONGER_ITERATIONS);
}

/// Regression: a sync refused a weaker KDF with a message that said to accept the change,
/// which a sync cannot do, and left the account looking as if no login were needed.
#[test]
fn a_sync_kdf_downgrade_asks_for_a_new_login() {
    let harness = Harness::new("kdf-sync-login");
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().set_iterations(5000);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let error = account.sync().unwrap_err();
    assert_eq!(
        error.to_string(),
        "(server KDF): expected PBKDF2-SHA256 with 10000 iterations or stronger, with the \
         cached salt | received: PBKDF2-SHA256 with 5000 iterations; refused, log in again to \
         accept it only if the account's KDF was changed on purpose"
    );
    assert_eq!(account.status(), unlocked(true));
}

#[test]
fn an_argon2id_account_logs_in_unlocks_offline_and_syncs() {
    let harness = Harness::new("argon2id");
    harness.remote.borrow_mut().set_kdf(ARGON2ID);
    let mut account = harness.logged_in();
    account.lock();
    let report = account.unlock(PASSWORD).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let report = account.sync().unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.kdf.to_kdf().unwrap(), ARGON2ID);
}

/// A key that reuses the V2 test account's signing key id but is not its key.
fn forger() -> TestSigningKey {
    TestSigningKey::with_id(0x52, TestSigningKey::new(TEST_ACCOUNT_SIGNING_KEY).id())
}

/// The verified security version of the unlocked account, if any.
fn security_version(account: &TestAccount<'_>) -> Option<u64> {
    account.vault()?.keys().security_state().map(|state| state.version())
}

#[test]
fn a_v2_account_logs_in_unlocks_offline_and_syncs_with_verified_signatures() {
    let harness = Harness::new_v2("v2");
    let account = harness.logged_in();
    assert_eq!(security_version(&account), Some(2));
    drop(account);
    let mut account = harness.open();
    account.unlock(PASSWORD).unwrap();
    assert_eq!(security_version(&account), Some(2));
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    assert_eq!(security_version(&account), Some(2));
    assert_eq!(
        account.vault().unwrap().reveal("ssh-1", SecretField::SshPrivateKey).unwrap().as_str(),
        "PRIVATE"
    );
}

#[test]
fn a_v2_login_whose_security_state_does_not_verify_fails_and_caches_nothing() {
    let harness = Harness::new_v2("v2-forged-login");
    harness.remote.borrow_mut().keys.security_state = Some(forger().sign_security_state(3));
    harness.script_password_login("access-1");
    let mut account = harness.open();
    let error = account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap_err();
    assert_eq!(error, AccountError::Crypto(CryptoError::BadSignature { what: "securityState" }));
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert!(account.vault().is_none());
    assert!(CacheDir::open(&harness.dir.0).unwrap().load().is_err(), "nothing was cached");
    assert_eq!(harness.store.get(SESSION).unwrap(), None);
}

/// The cache index is cleartext; a signed object swapped in it must not unlock.
#[test]
fn a_cached_signed_public_key_that_does_not_verify_does_not_unlock() {
    let harness = Harness::new_v2("v2-forged-cache");
    drop(harness.logged_in());
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.account_keys.signed_public_key = Some(forger().sign_public_key(&test_public_key_spki()));
    cache.store_index(&index).unwrap();

    let mut account = harness.open();
    assert_eq!(
        account.unlock(PASSWORD).unwrap_err().to_string(),
        "(signedPublicKey): expected a signature that verifies under the signing key | received: a signature that does not"
    );
    assert_eq!(account.status(), locked(false));
    assert!(account.vault().is_none());
}

#[test]
fn a_v2_sync_whose_signed_public_key_does_not_verify_locks_and_keeps_the_cache() {
    let harness = Harness::new_v2("v2-forged-sync");
    let mut account = harness.logged_in();
    let cached = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0.account_keys;
    harness.remote.borrow_mut().keys.signed_public_key =
        Some(forger().sign_public_key(&test_public_key_spki()));
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert_eq!(
        account.sync().unwrap_err(),
        AccountError::Crypto(CryptoError::BadSignature { what: "signedPublicKey" })
    );
    assert_eq!(account.status(), locked(false));
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.account_keys, cached, "the cache keeps the verified keys");
}

/// A security state of `version`, signed by the V2 test account's own key.
fn genuine_security_state(version: i64) -> String {
    TestSigningKey::new(TEST_ACCOUNT_SIGNING_KEY).sign_security_state(version)
}

/// Regression (#30): a server could hand back an older security state the account did
/// sign, and the sync accepted it.
#[test]
fn a_v2_sync_that_brings_back_an_older_security_state_is_refused_and_keeps_the_cache() {
    let harness = Harness::new_v2("v2-state-rollback-sync");
    harness.remote.borrow_mut().keys.security_state = Some(genuine_security_state(3));
    let mut account = harness.logged_in();
    let cached = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0.account_keys;

    harness.remote.borrow_mut().keys.security_state = Some(genuine_security_state(2));
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert_eq!(
        account.sync().unwrap_err().to_string(),
        "(security state): expected version 3 or later, the last one verified on this device | received: version 2"
    );
    assert_eq!(security_version(&account), Some(3), "the unlocked vault keeps version 3");
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.account_keys, cached, "the cache keeps the verified keys");

    harness.remote.borrow_mut().keys.security_state = Some(genuine_security_state(4));
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    assert_eq!(security_version(&account), Some(4), "a newer state is taken");
}

/// Regression (#30): the same rollback through a login, checked against the state the
/// locked device cached.
#[test]
fn a_login_that_brings_back_an_older_security_state_than_the_cache_is_refused() {
    let harness = Harness::new_v2("v2-state-rollback-login");
    harness.remote.borrow_mut().keys.security_state = Some(genuine_security_state(3));
    let mut account = harness.logged_in();
    account.lock();
    let cached = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0.account_keys;

    harness.remote.borrow_mut().keys.security_state = Some(genuine_security_state(2));
    harness.script_password_login("access-2");
    assert_eq!(
        account
            .login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker)
            .unwrap_err()
            .to_string(),
        "(security state): expected version 3 or later, the last one verified on this device | received: version 2"
    );
    assert_eq!(account.status(), locked(false));
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.account_keys, cached, "the cache keeps the verified keys");
}

/// After a logout the device keeps nothing to compare with, so any verified state is taken.
#[test]
fn a_login_after_a_logout_takes_any_verified_security_state() {
    let harness = Harness::new_v2("v2-state-after-logout");
    harness.remote.borrow_mut().keys.security_state = Some(genuine_security_state(3));
    let mut account = harness.logged_in();
    account.logout().unwrap();

    harness.remote.borrow_mut().keys.security_state = Some(genuine_security_state(2));
    harness.script_password_login("access-2");
    account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap();
    assert_eq!(security_version(&account), Some(2));
}

#[test]
fn check_security_state_refuses_an_older_state_and_none_once_one_was_verified() {
    let state = SecurityState::with_version;
    check_security_state(None, None).unwrap();
    check_security_state(None, Some(state(1))).unwrap();
    check_security_state(Some(state(2)), Some(state(2))).unwrap();
    check_security_state(Some(state(2)), Some(state(5))).unwrap();
    assert_eq!(
        check_security_state(Some(state(2)), Some(state(1))).unwrap_err().to_string(),
        "(security state): expected version 2 or later, the last one verified on this device | received: version 1"
    );
    assert_eq!(
        check_security_state(Some(state(2)), None).unwrap_err().to_string(),
        "(security state): expected version 2 or later, the last one verified on this device | received: none: an account without signatures"
    );
}

/// Regression: Argon2id counted as stronger than any PBKDF2, so a server could move a
/// strong PBKDF2 account to the cheapest Argon2id at login without consent.
#[test]
fn another_kdf_algorithm_at_login_is_refused_unless_the_change_is_accepted() {
    let harness = Harness::new("kdf-algorithm-login");
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    let mut account = harness.logged_in();
    let sent_before = harness.server.requests().len();
    harness.server.expect(Method::Post, PRELOGIN, 200, &prelogin_answer_for(ARGON2ID, None));
    let error =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfAlgorithmChanged {
            known: Kdf::Pbkdf2 { iterations: STRONGER_ITERATIONS },
            offered: ARGON2ID,
            in_sync: false,
        }
    );
    assert_eq!(
        error.to_string(),
        "(server KDF algorithm): expected PBKDF2-SHA256 with 10000 iterations | received: \
         Argon2id with 2 iterations, 16 MiB and parallelism 1; refused, another algorithm is \
         not comparable; retry the login accepting any KDF change to accept it, only if the \
         account's KDF was changed on purpose"
    );
    assert_eq!(harness.server.requests().len(), sent_before + 1, "only the prelogin went out");
    harness.server.assert_done();

    harness.remote.borrow_mut().set_kdf(ARGON2ID);
    harness.script_password_login("access-2");
    let report = account.login_with_password(EMAIL, PASSWORD, None, KdfChange::AcceptAny).unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfChanged]);
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.kdf.to_kdf().unwrap(), ARGON2ID);
}

#[test]
fn another_kdf_algorithm_in_a_sync_is_refused_and_requires_a_login() {
    let harness = Harness::new("kdf-algorithm-sync");
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().set_kdf(ARGON2ID);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let error = account.sync().unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfAlgorithmChanged {
            known: Kdf::Pbkdf2 { iterations: STRONGER_ITERATIONS },
            offered: ARGON2ID,
            in_sync: true,
        }
    );
    assert!(error.to_string().contains("; log in again to accept it, only if"), "{error}");
    assert_eq!(account.status(), unlocked(true));
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.kdf.to_kdf().unwrap(), Kdf::Pbkdf2 { iterations: STRONGER_ITERATIONS });
}

/// Regression: a sync could rename the cached email under the same security stamp; the
/// next login, looking the cached KDF up by the typed email, then found none and accepted
/// a weaker prelogin.
#[test]
fn a_sync_with_another_email_is_refused_and_the_downgrade_check_still_applies() {
    let harness = Harness::new("sync-email");
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().profile_email = "mallory@example.com".into();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let error = account.sync().unwrap_err();
    assert_eq!(
        error.to_string(),
        "(sync profile email): expected alice@example.com under an unchanged security stamp \
         | received: mallory@example.com"
    );
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.email, EMAIL, "the cache keeps the original email");
    assert_eq!(account.status(), unlocked(false));

    let sent_before = harness.server.requests().len();
    harness.server.expect(Method::Post, PRELOGIN, 200, &prelogin_answer(5000, None));
    let error =
        account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap_err();
    assert!(matches!(error, AccountError::KdfDowngrade { .. }), "{error}");
    let sent: Vec<String> = harness.server.requests()[sent_before..]
        .iter()
        .map(|request| request.path.clone())
        .collect();
    assert_eq!(sent, [PRELOGIN], "expected only the prelogin, no token request");
    harness.server.assert_done();
}

#[test]
fn a_sync_email_differing_only_in_case_and_blanks_is_the_same_email() {
    let harness = Harness::new("sync-email-case");
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().profile_email = " Alice@Example.com ".into();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
}

#[test]
fn an_api_key_login_refuses_a_weaker_sync_kdf_than_the_cached_one() {
    let harness = Harness::new("apikey-kdf-downgrade");
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().set_iterations(5000);
    harness.server.expect(Method::Post, TOKEN, 200, &tokens("access-2", None)).expect(
        Method::Get,
        SYNC,
        200,
        &harness.remote().sync(),
    );
    let error =
        account.login_with_api_key(api_key(), PASSWORD, KdfChange::RefuseWeaker).unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfDowngrade {
            known: Kdf::Pbkdf2 { iterations: STRONGER_ITERATIONS },
            offered: Kdf::Pbkdf2 { iterations: 5000 },
            salt_changed: false,
            in_sync: false,
        }
    );
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.kdf.iterations, STRONGER_ITERATIONS, "the cache keeps the stronger KDF");
}

/// Regression: the session was written into a fixed 4096-byte buffer; a larger session
/// made it grow and left an unwiped copy of the tokens behind.
#[test]
fn a_large_session_is_written_without_growing_its_buffer() {
    // Control characters are the worst case: JSON writes each as six bytes.
    let token = "\u{1}".repeat(8000);
    let session = Session {
        access_token: PinnedToken::new(&token),
        expires_at: u64::MAX,
        refresh_token: Some(PinnedToken::new(&token)),
    };
    let bytes = session.to_json().unwrap();
    assert_eq!(
        bytes.capacity(),
        session.json_capacity(),
        "expected a buffer that never grew | received: {} bytes of JSON in a capacity of {}",
        bytes.len(),
        bytes.capacity()
    );
    let parsed: Session = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.access_token.len(), 8000);
}

#[test]
fn a_stored_api_key_is_written_without_growing_its_buffer_and_read_back() {
    let key = ApiKey::new(API_CLIENT_ID, &"s".repeat(1024)).unwrap();
    let bytes = StoredApiKey::to_json(&key).unwrap();
    let capacity = json_capacity(&[key.client_id().len(), key.client_secret().len()]);
    assert_eq!(bytes.capacity(), capacity, "expected a buffer that never grew");
    let read = StoredApiKey::from_json(&bytes).unwrap();
    assert_eq!((read.client_id(), read.client_secret()), (key.client_id(), key.client_secret()));
    assert!(
        StoredApiKey::from_json(b"{\"clientId\":\"organization.1\",\"clientSecret\":\"s\"}")
            .is_none()
    );
    assert!(StoredApiKey::from_json(b"not json").is_none());
}

/// Regression guard: a session stored before the key had an entry of its own carried
/// `clientId` and `clientSecret`; it must still read.
#[test]
fn a_session_stored_with_the_key_inside_still_reads() {
    let old = br#"{"accessToken":"a","expiresAt":5,"refreshToken":null,"clientId":"user.1","clientSecret":"s"}"#;
    let session: Session = serde_json::from_slice(old).unwrap();
    assert_eq!((session.access_token.as_str(), session.expires_at), ("a", 5));
}

#[test]
fn a_pinned_token_reads_and_writes_as_the_text_it_holds() {
    let token = PinnedToken::new("eyJhbGciOi.token");
    assert_eq!(token.as_str(), "eyJhbGciOi.token");
    assert_eq!(token.len(), 16);
    assert_eq!(token.clone().as_str(), token.as_str(), "(a clone): expected the same text");
    assert_eq!(serde_json::to_string(&token).unwrap(), "\"eyJhbGciOi.token\"");
    let read: PinnedToken = serde_json::from_str("\"refresh-2\"").unwrap();
    assert_eq!(read.as_str(), "refresh-2");
    assert!(serde_json::from_str::<PinnedToken>("7").is_err(), "(a number): expected no token");
}

const API_CLIENT_ID: &str = "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f";
const API_CLIENT_SECRET: &str = "secret1secret1secret1secret1se";

fn api_key() -> ApiKey {
    ApiKey::new(API_CLIENT_ID, API_CLIENT_SECRET).unwrap()
}

impl Harness {
    /// Scripts the token grant (`refresh` as its refresh token) and the sync of an API
    /// key login.
    fn script_api_key_login(&self, access: &str, refresh: Option<&str>) {
        self.server.expect(Method::Post, TOKEN, 200, &tokens(access, refresh)).expect(
            Method::Get,
            SYNC,
            200,
            &self.remote().sync(),
        );
    }

    /// An account logged in with [`api_key`], on a server that gives no refresh token.
    fn logged_in_with_api_key(&self) -> TestAccount<'_> {
        self.script_api_key_login("access-1", None);
        let mut account = self.open();
        account.login_with_api_key(api_key(), PASSWORD, KdfChange::RefuseWeaker).unwrap();
        account
    }

    fn stored_api_key(&self) -> Option<ApiKey> {
        self.store.get(API_KEY).unwrap().and_then(|bytes| StoredApiKey::from_json(&bytes))
    }
}

#[test]
fn api_key_logins_renew_with_the_key() {
    let harness = Harness::new("apikey");
    let mut account = harness.logged_in_with_api_key();
    let grant = &harness.server.requests()[0];
    assert_eq!(grant.form_field("grant_type").as_deref(), Some("client_credentials"));
    assert_eq!(grant.form_field("scope").as_deref(), Some("api"));
    assert_eq!(account.status(), unlocked(false));
    assert_eq!(account.login_method(), Some(LoginMethod::ApiKey));
    assert_eq!(harness.stored_api_key().unwrap().client_id(), API_CLIENT_ID);

    harness.clock.advance(4000);
    harness.script_api_key_login("access-2", None);
    account.sync().unwrap();
    let renewal = &harness.server.requests()[2];
    assert_eq!(renewal.form_field("grant_type").as_deref(), Some("client_credentials"));
    assert_eq!(renewal.form_field("client_secret").as_deref(), Some(API_CLIENT_SECRET));
    harness.server.assert_done();
}

#[test]
fn a_wrong_master_password_leaves_the_key_login_open_for_another_try() {
    let harness = Harness::new("apikey-retry");
    harness.script_api_key_login("access-1", None);
    let mut account = harness.open();
    let login = account.start_api_key_login(api_key()).unwrap();
    assert_eq!(login.email(), EMAIL);
    assert!(!format!("{login:?}").contains(API_CLIENT_SECRET), "(Debug): expected no secret");
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });

    assert_eq!(
        account.finish_api_key_login(&login, "wrong", KdfChange::RefuseWeaker).unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert!(harness.stored_api_key().is_none(), "(wrong password): expected no key stored");

    // The second try needs nothing more from the server.
    account.finish_api_key_login(&login, PASSWORD, KdfChange::RefuseWeaker).unwrap();
    assert_eq!(account.status(), unlocked(false));
    harness.server.assert_done();
    assert_eq!(harness.server.requests().len(), 2);
}

#[test]
fn a_key_the_server_refuses_fails_before_the_password_is_needed() {
    let harness = Harness::new("apikey-refused");
    harness.server.expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_client"}"#);
    let account = harness.open();
    let error = account.start_api_key_login(api_key()).unwrap_err();
    assert_eq!(error, AccountError::Api(ApiError::WrongCredentials));
    assert!(!error.to_string().contains(API_CLIENT_SECRET));
}

#[test]
fn a_key_of_another_account_does_not_replace_the_one_on_the_device() {
    let harness = Harness::new("apikey-other-account");
    let mut account = harness.logged_in();
    harness.remote.borrow_mut().user_id = "user-2".into();
    harness.remote.borrow_mut().profile_email = "bob@example.com".into();
    harness.script_api_key_login("access-2", None);

    let login = account.start_api_key_login(api_key()).unwrap();
    let error =
        account.finish_api_key_login(&login, PASSWORD, KdfChange::RefuseWeaker).unwrap_err();

    assert_eq!(
        error.to_string(),
        "(downloaded account): expected alice@example.com, the account on this device; log out \
         first | received: bob@example.com"
    );
    let index = CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0;
    assert_eq!(index.user_id, "user-1", "the cache keeps the account it had");
    assert_eq!(account.login_method(), Some(LoginMethod::Password));
}

#[test]
fn a_single_sign_on_is_unlocked_with_the_master_password_and_renews_with_its_refresh_token() {
    let harness = Harness::new("sso");
    harness
        .server
        .expect(Method::Get, "/identity/sso/prevalidate", 200, r#"{"token":"t"}"#)
        .expect(Method::Post, TOKEN, 200, &tokens("access-1", Some("refresh-1")))
        .expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let mut account = harness.open();
    let sign_in = account
        .start_login()
        .unwrap()
        .start_sso_login(None, "http://localhost:8065".to_owned())
        .unwrap();
    assert!(sign_in.authorize_url().contains("code_challenge="));
    assert!(!sign_in.state().is_empty());

    let login = sign_in.redeem("the-code", None).unwrap();
    assert_eq!(login.email(), EMAIL);
    account.finish_api_key_login(&login, PASSWORD, KdfChange::RefuseWeaker).unwrap();

    assert_eq!(account.status(), unlocked(false));
    assert_eq!(account.login_method(), Some(LoginMethod::Password));
    assert!(harness.stored_api_key().is_none(), "(single sign-on): expected no key stored");
    harness.server.assert_done();
}

#[test]
fn an_account_without_a_master_password_is_refused_before_one_is_asked() {
    for key in [Value::Null, Value::from("")] {
        let harness = Harness::new("sso-no-password");
        let mut sync: Value = serde_json::from_str(&harness.remote().sync()).unwrap();
        sync.as_object_mut().unwrap().remove("userDecryption");
        sync["profile"]["key"] = key.clone();
        harness
            .server
            .expect(Method::Get, "/identity/sso/prevalidate", 200, r#"{"token":"t"}"#)
            .expect(Method::Post, TOKEN, 200, &tokens("access-1", None))
            .expect(Method::Get, SYNC, 200, &sync.to_string());
        let sign_in = harness
            .open()
            .start_login()
            .unwrap()
            .start_sso_login(None, "http://localhost:8065".to_owned())
            .unwrap();

        let error = sign_in.redeem("the-code", None).unwrap_err();

        assert_eq!(
            error.to_string(),
            "(downloaded account): expected an account with a master password | received: \
             one without, as with trusted devices or Key Connector, which chaveiro cannot open",
            "(profile key {key})"
        );
    }
}

#[test]
fn a_refused_refresh_token_falls_back_to_the_key() {
    let harness = Harness::new("apikey-refresh-dies");
    harness.script_api_key_login("access-1", Some("refresh-1"));
    let mut account = harness.open();
    account.login_with_api_key(api_key(), PASSWORD, KdfChange::RefuseWeaker).unwrap();

    harness.clock.advance(4000);
    harness
        .server
        .expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_grant"}"#)
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", None))
        .expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();

    let grants: Vec<Option<String>> = harness.server.requests()[2..4]
        .iter()
        .map(|request| request.form_field("grant_type"))
        .collect();
    assert_eq!(grants, [Some("refresh_token".into()), Some("client_credentials".into())]);
    let stored: Session =
        serde_json::from_slice(&harness.store.get(SESSION).unwrap().unwrap()).unwrap();
    assert_eq!(stored.access_token.as_str(), "access-2");
    assert!(stored.refresh_token.is_none(), "(dead refresh token): expected it dropped");
    assert_eq!(account.status(), unlocked(false));
    harness.server.assert_done();
}

#[test]
fn a_password_login_whose_refresh_token_dies_still_needs_a_login() {
    let harness = Harness::new("password-refresh-dies");
    let mut account = harness.logged_in();
    harness.clock.advance(8000);
    harness.server.expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_grant"}"#);
    let error = account.sync().unwrap_err();
    assert!(matches!(error, AccountError::LoginRequired { .. }), "received: {error}");
    assert_eq!(account.status(), unlocked(true));
}

#[test]
fn the_key_gets_a_new_session_when_the_old_one_is_gone_and_after_a_restart() {
    let harness = Harness::new("apikey-session-gone");
    drop(harness.logged_in_with_api_key());
    harness.store.delete(SESSION).unwrap();

    let mut account = harness.open();
    assert_eq!(account.status(), locked(false), "(key, no session): expected no login due");
    assert_eq!(account.login_method(), Some(LoginMethod::ApiKey));
    account.unlock(PASSWORD).unwrap();
    harness.script_api_key_login("access-2", None);
    account.sync().unwrap();
    assert!(harness.store.get(SESSION).unwrap().is_some(), "expected a new session stored");
    harness.server.assert_done();
}

#[test]
fn a_key_the_store_fails_to_read_at_open_is_not_taken_for_a_password_login() {
    let harness = Harness::new("apikey-unreadable-at-open");
    drop(harness.logged_in_with_api_key());
    // The restart: the session reads back, the key's read fails once (issue #39).
    let store = FailingTokenStore::new(&harness.store, &[API_KEY]);
    let account = Account::open(
        Arc::clone(&harness.server),
        ServerUrl::parse(BASE).unwrap(),
        &harness.dir.0,
        &store,
        &harness.clock,
        HashRng::new(7),
    )
    .unwrap();
    let mut account = account;
    assert_ne!(
        account.login_method(),
        Some(LoginMethod::Password),
        "(login method, API key unreadable): expected not a password login | received: \
         password while the key is still stored"
    );
    assert_eq!(account.login_method(), None, "(login method, store failed): expected unknown");
    assert_eq!(account.status(), locked(false), "(unreadable key): expected no login due");
    assert_eq!(
        account.token_store_problem(),
        Some(
            "(token store, api-key): expected the stored login to read back | received: \
             injected read failure of api-key"
        )
    );

    // The store answers again: the next sync finds the key and the problem is gone.
    store.heal();
    account.unlock(PASSWORD).unwrap();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    assert_eq!(account.login_method(), Some(LoginMethod::ApiKey));
    assert_eq!(account.token_store_problem(), None, "(after a sync): expected no problem");
    harness.server.assert_done();
}

#[test]
fn a_key_the_server_no_longer_takes_ends_the_session_and_says_so() {
    let harness = Harness::new("apikey-revoked");
    let mut account = harness.logged_in_with_api_key();
    harness.clock.advance(4000);
    harness.server.expect(Method::Post, TOKEN, 400, r#"{"error":"invalid_client"}"#);
    let error = account.sync().unwrap_err();
    assert_eq!(
        error.to_string(),
        "(session): expected a valid login | received: the server refused the API key; log in \
         again"
    );
    assert_eq!(account.status(), unlocked(true));
}

#[test]
fn logout_wipes_the_key_and_a_password_login_replaces_it() {
    let harness = Harness::new("apikey-logout");
    let mut account = harness.logged_in_with_api_key();
    account.logout().unwrap();
    assert!(harness.stored_api_key().is_none(), "(logout): expected the key wiped");
    assert_eq!(account.login_method(), None);

    let mut account = harness.logged_in_with_api_key();
    harness.script_password_login("access-3");
    account.lock();
    account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap();
    assert!(harness.stored_api_key().is_none(), "(password login): expected the key removed");
    assert_eq!(account.login_method(), Some(LoginMethod::Password));
    drop(account);
    assert_eq!(harness.open().login_method(), Some(LoginMethod::Password));
}

#[test]
fn corrupt_or_foreign_caches_read_as_logged_out() {
    let harness = Harness::new("corrupt");
    drop(harness.logged_in());
    let foreign = harness.open_for("https://other.test");
    assert_eq!(
        foreign.status(),
        AccountStatus::LoggedOut {
            reason: Some(
                "(cache server): expected https://other.test | received: https://vault.test".into()
            )
        }
    );
    assert!(foreign.ssh_keys().is_empty());

    fs::write(harness.dir.0.join("index.json"), b"{ not json").unwrap();
    let account = harness.open();
    let AccountStatus::LoggedOut { reason: Some(reason) } = account.status() else {
        panic!("expected LoggedOut with a reason | received: {:?}", account.status());
    };
    assert!(reason.starts_with("(cache index): expected the index JSON"), "{reason}");
}

/// Swaps the cached file `name` for a directory, which no read opens, and gives back what
/// undoes it.
fn make_unreadable(harness: &Harness, name: &str) -> impl FnOnce() + use<> {
    let path = harness.dir.0.join(name);
    let aside = harness.dir.0.join("aside");
    fs::rename(&path, &aside).unwrap();
    fs::create_dir(&path).unwrap();
    move || {
        fs::remove_dir(&path).unwrap();
        fs::rename(&aside, &path).unwrap();
    }
}

/// Regression: one failed read of the cache at an unlock logged the account out.
#[test]
fn a_cache_that_fails_to_read_once_leaves_the_account_locked() {
    let harness = Harness::new("unreadable-once");
    let mut account = harness.logged_in();
    account.lock();
    for name in ["index.json".to_owned(), cached_index(&harness).sync_file] {
        let restore = make_unreadable(&harness, &name);

        let error = account.unlock(PASSWORD).unwrap_err();

        assert!(
            matches!(&error, AccountError::Cache { detail } if detail.contains("a readable file")),
            "(unlock, {name} unreadable): expected a cache error | received: {error}"
        );
        assert_eq!(account.status(), locked(false), "({name} unreadable): expected still locked");
        restore();
        account.unlock(PASSWORD).unwrap();
        account.lock();
    }
}

/// An account whose cache does not read does not open, instead of opening as logged out.
#[test]
fn a_cache_that_fails_to_read_at_open_is_an_error_and_not_a_logout() {
    let harness = Harness::new("unreadable-at-open");
    drop(harness.logged_in());
    for name in ["index.json", "device-id"] {
        let restore = make_unreadable(&harness, name);
        let error = Account::open(
            Arc::clone(&harness.server),
            ServerUrl::parse(BASE).unwrap(),
            &harness.dir.0,
            &harness.store,
            &harness.clock,
            HashRng::new(7),
        )
        .map(|account| account.status())
        .unwrap_err();
        assert!(
            matches!(error, AccountError::Cache { .. }),
            "(open, {name} unreadable): expected a cache error | received: {error}"
        );
        restore();
        assert_eq!(harness.open().status(), locked(false), "({name} readable again)");
    }
}

/// Regression: an old cache file that could not be deleted failed a login whose result was
/// already on disk, and its session was never stored.
#[test]
fn a_leftover_cache_file_that_stays_does_not_fail_a_login_or_a_sync() {
    let harness = Harness::new("leftover-stays");
    // A directory is not deleted as a file is, like a file another program holds.
    fs::create_dir_all(harness.dir.0.join(".held.tmp")).unwrap();

    let mut account = harness.logged_in();

    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-1"));
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    assert_eq!(account.status(), unlocked(false));
    assert!(account.logout().is_err(), "(logout): expected the file left behind reported");
}

#[test]
fn logout_deletes_cache_and_tokens_but_keeps_the_device() {
    let harness = Harness::new("logout");
    let mut account = harness.logged_in();
    let device = account.device().identifier.clone();
    harness.store.set(REMEMBER, b"r").unwrap();
    account.logout().unwrap();
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert!(harness.store.names().is_empty());
    let names: Vec<String> = fs::read_dir(&harness.dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["device-id"]);
    assert_eq!(harness.open().device().identifier, device);
}

#[test]
fn operations_name_the_state_they_need() {
    let harness = Harness::new("states");
    let mut account = harness.open();
    assert_eq!(
        account.unlock(PASSWORD).unwrap_err().to_string(),
        "(unlock): expected the account locked | received: logged out"
    );
    assert_eq!(
        account.sync().unwrap_err().to_string(),
        "(sync): expected the account unlocked | received: logged out"
    );
    account.lock();
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert!(format!("{account:?}").starts_with("Account { client: ApiClient"));
}

/// The access token of the stored session, if any.
fn stored_access_token(harness: &Harness) -> Option<String> {
    let bytes = harness.store.get(SESSION).unwrap()?;
    let session: Value = serde_json::from_slice(&bytes).unwrap();
    Some(session["accessToken"].as_str().expect("accessToken is a string").to_owned())
}

/// When the cache last stored a sync, and its file name and digest. The name and digest
/// follow the content, so only the time tells two stores of the same vault apart.
fn cached_sync_record(harness: &Harness) -> Option<(u64, String, String)> {
    let (index, _) = CacheDir::open(&harness.dir.0).unwrap().load().ok()?;
    Some((index.last_sync, index.sync_file, index.sync_sha256))
}

/// Finishes `fetched`, expects it refused as stale with `received`, and checks that the
/// status, the stored session and the cache did not change.
fn assert_refused_as_stale(
    harness: &Harness,
    account: &mut TestAccount<'_>,
    fetched: FetchedSync,
    received: &str,
) {
    let status = account.status();
    let session = harness.store.get(SESSION).unwrap();
    let cache = cached_sync_record(harness);
    let error = account.finish_sync(fetched).unwrap_err();
    assert_eq!(
        error,
        AccountError::StaleSync { user_id: "user-1".into(), received: received.into() },
        "(finish_sync): expected a stale sync refused | received: {error}"
    );
    assert_eq!(account.status(), status, "a stale sync changed the status");
    assert_eq!(harness.store.get(SESSION).unwrap(), session, "a stale sync changed the session");
    assert_eq!(cached_sync_record(harness), cache, "a stale sync changed the cache");
}

#[test]
fn sync_tickets_and_their_results_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<SyncTicket<Arc<ScriptedServer>>>();
    assert_send::<SyncTicket<crate::api::UreqTransport>>();
    assert_send::<FetchedSync>();
}

#[test]
fn a_split_sync_fetches_without_the_account_and_applies_like_sync() {
    let harness = Harness::new("split-sync");
    let mut account = harness.logged_in();
    let cache_before = cached_sync_record(&harness);
    harness.clock.advance(3600 - 30);
    harness.server.expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2"))).expect(
        Method::Get,
        SYNC,
        200,
        &harness.remote().sync(),
    );

    let ticket = account.start_sync().unwrap();
    let ticket_debug = format!("{ticket:?}");
    assert!(
        !ticket_debug.contains("access-1") && !ticket_debug.contains("refresh-1"),
        "(SyncTicket debug): expected no token | received: {ticket_debug}"
    );
    let fetched = ticket.fetch();
    let fetched_debug = format!("{fetched:?}");
    assert!(
        !fetched_debug.contains("access-2") && !fetched_debug.contains("refresh-2"),
        "(FetchedSync debug): expected no token | received: {fetched_debug}"
    );
    assert_eq!(
        stored_access_token(&harness).as_deref(),
        Some("access-1"),
        "the fetch must leave the token store to finish_sync"
    );
    assert_eq!(cached_sync_record(&harness), cache_before, "the fetch must leave the cache");

    let report = account.finish_sync(fetched).unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: 5000 }]);
    assert_eq!(account.status(), unlocked(false));
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-2"));
    assert_ne!(cached_sync_record(&harness), cache_before, "the cache holds the new sync");
    harness.server.assert_done();
}

#[test]
fn the_time_of_the_last_sync_follows_logins_and_syncs_and_survives_a_lock() {
    let harness = Harness::new("last-sync");
    let mut account = harness.logged_in();
    let at_login = harness.clock.now_unix();
    assert_eq!(account.last_sync(), Some(at_login));

    harness.clock.advance(120);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    assert_eq!(account.last_sync(), Some(at_login + 120));

    // A sync that fails brings nothing, so the time stays.
    harness.clock.advance(60);
    harness.server.expect(Method::Get, SYNC, 500, "");
    account.sync().unwrap_err();
    assert_eq!(account.last_sync(), Some(at_login + 120));

    account.lock();
    assert_eq!(account.last_sync(), Some(at_login + 120));
    account.logout().unwrap();
    assert_eq!(account.last_sync(), None);
    harness.server.assert_done();
}

#[test]
fn a_sync_result_is_refused_after_the_account_locks_or_logs_out() {
    let harness = Harness::new("stale-lock");
    let mut account = harness.logged_in();
    for _ in 0..3 {
        harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    }

    let fetched = account.start_sync().unwrap().fetch();
    account.lock();
    assert_refused_as_stale(&harness, &mut account, fetched, "the account locked, changed since");

    // Unlocking again does not bring a result from before the lock back to life.
    account.unlock(PASSWORD).unwrap();
    let fetched = account.start_sync().unwrap().fetch();
    account.lock();
    account.unlock(PASSWORD).unwrap();
    let error = account.finish_sync(fetched).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(sync result): expected the account of user id user-1 unchanged since the sync \
         started | received: the account unlocked, changed since; nothing applied, sync again"
    );

    let fetched = account.start_sync().unwrap().fetch();
    account.logout().unwrap();
    assert_refused_as_stale(&harness, &mut account, fetched, "the account logged out");
    harness.server.assert_done();
}

#[test]
fn a_sync_result_is_refused_after_a_new_login_of_the_same_or_another_user() {
    let harness = Harness::new("stale-login");
    let mut account = harness.logged_in();

    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let fetched = account.start_sync().unwrap().fetch();
    harness.script_password_login("access-2");
    account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap();
    assert_refused_as_stale(&harness, &mut account, fetched, "the account unlocked, changed since");
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-2"));

    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let fetched = account.start_sync().unwrap().fetch();
    harness.remote.borrow_mut().user_id = "user-2".into();
    harness.script_password_login("access-3");
    account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap();
    assert_refused_as_stale(&harness, &mut account, fetched, "the account of user id user-2");
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-3"));
    harness.server.assert_done();
}

#[test]
fn of_two_syncs_in_flight_only_the_first_to_finish_applies() {
    let harness = Harness::new("stale-concurrent");
    let mut account = harness.logged_in();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync()).expect(
        Method::Get,
        SYNC,
        200,
        &harness.remote().sync(),
    );
    let first = account.start_sync().unwrap();
    let second = account.start_sync().unwrap();
    let first = first.fetch();
    let second = second.fetch();
    account.finish_sync(second).unwrap();
    assert_refused_as_stale(&harness, &mut account, first, "the account unlocked, changed since");
    harness.server.assert_done();
}

#[test]
fn a_stale_result_neither_ends_nor_replaces_the_session() {
    let harness = Harness::new("stale-session");
    let mut account = harness.logged_in();

    harness.server.expect(Method::Get, SYNC, 401, "").expect(
        Method::Post,
        TOKEN,
        400,
        r#"{"error":"invalid_grant"}"#,
    );
    let ended = account.start_sync().unwrap().fetch();
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-1"));
    account.lock();
    assert_refused_as_stale(&harness, &mut account, ended, "the account locked, changed since");
    assert_eq!(account.status(), locked(false), "a stale session end must not require a login");

    account.unlock(PASSWORD).unwrap();
    harness.clock.advance(3600 - 30);
    // Two syncs renew the same session: the one that finishes first stores its tokens,
    // and the other's do not replace them.
    harness
        .server
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2")))
        .expect(Method::Get, SYNC, 200, &harness.remote().sync())
        .expect(Method::Post, TOKEN, 200, &tokens("access-3", Some("refresh-3")))
        .expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let first = account.start_sync().unwrap();
    let second = account.start_sync().unwrap();
    let first = first.fetch();
    let second = second.fetch();
    account.finish_sync(first).unwrap();
    assert_refused_as_stale(&harness, &mut account, second, "the account unlocked, changed since");
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-2"));
    harness.server.assert_done();
}

/// Regression: a lock while a sync was on the network threw away the tokens the sync had
/// renewed. A server that rotates refresh tokens then refused the stored one, and the
/// next sync asked for a login.
#[test]
fn a_stale_result_keeps_the_tokens_it_renewed_when_the_stored_session_is_the_one_it_renewed() {
    let harness = Harness::new("stale-renewed");
    let mut account = harness.logged_in();
    harness.clock.advance(3600 - 30);
    harness.server.expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2"))).expect(
        Method::Get,
        SYNC,
        200,
        &harness.remote().sync(),
    );
    let renewed = account.start_sync().unwrap().fetch();
    account.lock();
    let cache = cached_sync_record(&harness);

    let error = account.finish_sync(renewed).unwrap_err();

    assert!(
        matches!(error, AccountError::StaleSync { .. }),
        "(finish_sync): expected a stale sync refused | received: {error}"
    );
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-2"));
    assert_eq!(account.status(), locked(false), "a stale sync changed the status");
    assert_eq!(cached_sync_record(&harness), cache, "a stale sync changed the cache");
    harness.server.assert_done();
}

#[test]
fn a_session_ended_during_a_split_sync_ends_it_at_finish() {
    let harness = Harness::new("split-session-end");
    let mut account = harness.logged_in();
    harness
        .server
        .expect(Method::Get, SYNC, 401, "")
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2")))
        .expect(Method::Get, SYNC, 401, "");
    let fetched = account.start_sync().unwrap().fetch();
    assert_eq!(account.status(), unlocked(false), "the fetch must leave the account");
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-1"));
    assert_eq!(
        account.finish_sync(fetched).unwrap_err(),
        AccountError::LoginRequired { reason: "the server refused a fresh access token".into() }
    );
    assert_eq!(account.status(), unlocked(true));
    assert_eq!(harness.store.get(SESSION).unwrap(), None);
    harness.server.assert_done();
}

#[test]
fn login_tickets_and_their_results_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<LoginTicket<Arc<ScriptedServer>>>();
    assert_send::<LoginTicket<crate::api::UreqTransport>>();
    assert_send::<FetchedLogin>();
    assert_send::<DownloadedLogin>();
}

/// The cached index as it is on disk.
fn cached_index(harness: &Harness) -> CacheIndex {
    CacheDir::open(&harness.dir.0).unwrap().load().unwrap().0
}

#[test]
fn a_split_login_runs_without_the_account_and_applies_like_login() {
    let harness = Harness::new("split-login");
    let mut account = harness.logged_in();
    account.lock();
    let cache_before = cached_sync_record(&harness);
    harness.clock.advance(60);
    harness.script_password_login("access-2");

    let ticket = account.start_login().unwrap();
    let fetched = ticket.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker);
    let fetched_debug = format!("{fetched:?}");
    assert!(
        !fetched_debug.contains("access-2") && !fetched_debug.contains("refresh-1"),
        "(FetchedLogin debug): expected no token | received: {fetched_debug}"
    );
    // Nothing changed on the device, and the account is free for anything meanwhile.
    assert_eq!(account.status(), locked(false), "the network half must leave the account");
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-1"));
    assert_eq!(cached_sync_record(&harness), cache_before, "the network half must leave the cache");
    assert_eq!(account.ssh_keys().len(), 1);
    account.lock();

    let report = account.finish_login(fetched).unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: 5000 }]);
    assert_eq!(account.status(), unlocked(false));
    assert_eq!(account.login_method(), Some(LoginMethod::Password));
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-2"));
    assert_ne!(cached_sync_record(&harness), cache_before, "the cache holds the new login");
    harness.server.assert_done();
}

/// A login is applied as if it ran when it finishes: the cached KDF it is checked against
/// is the one cached then, not the one cached when it started.
#[test]
fn a_login_that_finishes_after_another_cached_a_stronger_kdf_is_refused() {
    // Both settings are recommended ones, so neither first login needs accepting.
    let stronger = Kdf::Argon2id { iterations: 3, memory_mib: 16, parallelism: 1 };
    let harness = Harness::new("split-login-kdf");
    harness.remote.borrow_mut().set_kdf(ARGON2ID);
    let mut account = harness.open();
    harness.script_password_login("access-1");
    let slow = account.start_login().unwrap().login_with_password(
        EMAIL,
        PASSWORD,
        None,
        KdfChange::RefuseWeaker,
    );

    // Meanwhile another login takes the account's stronger settings.
    harness.remote.borrow_mut().set_kdf(stronger);
    harness.script_password_login("access-2");
    account.login_with_password(EMAIL, PASSWORD, None, KdfChange::RefuseWeaker).unwrap();

    let error = account.finish_login(slow).unwrap_err();
    assert_eq!(
        error,
        AccountError::KdfDowngrade {
            known: stronger,
            offered: ARGON2ID,
            salt_changed: false,
            in_sync: false,
        },
        "(late login with the older KDF): expected a downgrade refused | received: {error}"
    );
    assert_eq!(cached_index(&harness).kdf.iterations, 3, "the cache keeps the stronger KDF");
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-2"));
}

#[test]
fn an_api_key_login_that_finishes_after_another_account_logged_in_is_refused() {
    let harness = Harness::new("split-login-api-key-other");
    let mut account = harness.open();
    harness.script_api_key_login("access-1", None);
    let pending = account.start_api_key_login(api_key()).unwrap();
    // Unlocked on the logged-out device it started on, before anything else happened.
    let unlocked_early = pending.unlock(PASSWORD, KdfChange::RefuseWeaker);

    // Meanwhile a password login brings another account to the device.
    harness.remote.borrow_mut().user_id = "user-2".into();
    harness.remote.borrow_mut().profile_email = "bob@example.com".into();
    harness.script_password_login("access-2");
    account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap();

    let expected = "(downloaded account): expected bob@example.com, the account on this device; \
                    log out first | received: alice@example.com";
    assert_eq!(account.finish_login(unlocked_early).unwrap_err().to_string(), expected);
    // So is a later try: the device holds bob now.
    let error =
        account.finish_api_key_login(&pending, PASSWORD, KdfChange::RefuseWeaker).unwrap_err();
    assert_eq!(error.to_string(), expected);
    assert_eq!(cached_index(&harness).user_id, "user-2", "the cache keeps the account it had");
    assert_eq!(account.login_method(), Some(LoginMethod::Password));
    assert!(harness.stored_api_key().is_none(), "(refused key login): expected no key stored");
}

/// A logout while a login is on the network wins: it is the user's later action, and the
/// login must not bring back the session and cache it just removed.
#[test]
fn a_login_that_finishes_after_a_logout_is_refused_and_stores_nothing() {
    let harness = Harness::new("split-login-after-logout");
    let mut account = harness.logged_in();
    let with_remember = json!({"access_token": "access-2", "expires_in": 3600, "refresh_token": "r", "TwoFactorToken": "remember-me"}).to_string();
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 200, &with_remember)
        .expect(Method::Get, SYNC, 200, &harness.remote().sync());
    let fetched = account.start_login().unwrap().login_with_password(
        EMAIL,
        PASSWORD,
        None,
        KdfChange::RefuseWeaker,
    );

    account.logout().unwrap();
    let error = account.finish_login(fetched).unwrap_err();

    assert_eq!(
        error.to_string(),
        "(login): expected the device as the login found it | received: logged out since the \
         login started; log in again"
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert!(
        harness.store.names().is_empty(),
        "(refused login): expected no token stored | received: {:?}",
        harness.store.names()
    );
    assert!(CacheDir::open(&harness.dir.0).unwrap().load().is_err(), "expected no cache");
    harness.server.assert_done();
}

#[test]
fn an_api_key_login_started_before_a_logout_is_refused_and_stores_nothing() {
    let harness = Harness::new("split-login-api-key-after-logout");
    let mut account = harness.logged_in();
    harness.script_api_key_login("access-2", None);
    let pending = account.start_api_key_login(api_key()).unwrap();

    account.logout().unwrap();
    assert_eq!(
        account.finish_api_key_login(&pending, PASSWORD, KdfChange::RefuseWeaker).unwrap_err(),
        AccountError::LoggedOutDuringLogin
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert!(harness.store.names().is_empty(), "(refused key login): expected no token stored");
}

/// Only a logout refuses a late login: the token a sync renewed meanwhile does not.
#[test]
fn a_login_that_finishes_after_a_sync_renewed_the_session_applies() {
    let harness = Harness::new("split-login-after-sync");
    let mut account = harness.logged_in();
    harness.script_password_login("access-3");
    let fetched = account.start_login().unwrap().login_with_password(
        EMAIL,
        PASSWORD,
        None,
        KdfChange::RefuseWeaker,
    );
    harness.clock.advance(3600);
    harness.server.expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2"))).expect(
        Method::Get,
        SYNC,
        200,
        &harness.remote().sync(),
    );
    account.sync().unwrap();

    account.finish_login(fetched).unwrap();
    assert_eq!(stored_access_token(&harness).as_deref(), Some("access-3"));
    harness.server.assert_done();
}

#[test]
fn a_refused_remember_token_is_deleted_only_while_it_is_still_the_stored_one() {
    let harness = Harness::new("split-login-remember");
    let mut account = harness.open();
    harness.store.set(REMEMBER, b"remember-me").unwrap();
    let two_factor = r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"]}"#;
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 400, two_factor)
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 400, two_factor);

    let refused =
        account.start_login().unwrap().login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN);
    // Meanwhile another login stored a newer token.
    harness.store.set(REMEMBER, b"newer").unwrap();
    let error = account.finish_login(refused).unwrap_err();
    assert!(matches!(error, AccountError::Api(ApiError::TwoFactorRequired { .. })), "{error}");
    assert_eq!(
        harness.store.get(REMEMBER).unwrap().as_deref().map(Vec::as_slice),
        Some(b"newer".as_slice()),
        "(remember token stored since): expected it kept"
    );

    let refused =
        account.start_login().unwrap().login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN);
    account.finish_login(refused).unwrap_err();
    assert_eq!(harness.store.get(REMEMBER).unwrap(), None, "a refused token is dropped");
    harness.server.assert_done();
}

#[test]
fn a_known_account_gives_its_kdf_only_to_a_login_of_the_same_account() {
    let known = KnownAccount {
        user_id: "user-1".into(),
        email: EMAIL.into(),
        kdf: Some((Kdf::Pbkdf2 { iterations: 600_000 }, EMAIL.into())),
    };
    let same_user = |known: &KnownAccount| known.user_id == "user-1";
    assert_eq!(
        known_kdf(Some(&known), same_user),
        Some((Kdf::Pbkdf2 { iterations: 600_000 }, EMAIL.into()))
    );
    assert_eq!(known_kdf(Some(&known), |known| known.user_id == "user-2"), None);
    assert_eq!(known_kdf(None, same_user), None);

    check_downloaded_account(None, "user-2", "bob@example.com").unwrap();
    check_downloaded_account(Some(&known), "user-1", EMAIL).unwrap();
    assert_eq!(
        check_downloaded_account(Some(&known), "user-2", "bob@example.com")
            .unwrap_err()
            .to_string(),
        "(downloaded account): expected alice@example.com, the account on this device; log out \
         first | received: bob@example.com"
    );
}

mod write;

mod quick_unlock_flow;

/// #301: opening an account leaves only its device id, which the agent does not count as
/// a trace of an earlier run; a login leaves more.
#[test]
fn only_a_login_leaves_more_than_the_device_id() {
    let harness = Harness::new("trace-of-a-login");
    let names = || -> Vec<String> {
        fs::read_dir(&harness.dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    };
    drop(harness.open());
    assert_eq!(names(), [DEVICE_ID_FILE], "(opened only): expected the device id alone");
    let _account = harness.logged_in();
    assert!(names().len() > 1, "(logged in): expected more | received: {:?}", names());
}

/// #301, fourth review of #310: a cached account is bound to the server it logged in to.
/// Opened for another server, as when the configuration file names one, it reads as
/// logged out: no unlock from the cache, no sync, no token refresh, so nothing of the
/// session goes to the server the file names now. Only a login does, and its dialog warns.
#[test]
fn a_cache_opened_for_another_server_sends_that_server_nothing() {
    let harness = Harness::new("cache-other-server");
    drop(harness.logged_in());
    let sent_before = harness.server.requests().len();

    let mut account = harness.open_for("https://vault.attacker.example");
    assert!(
        matches!(account.status(), AccountStatus::LoggedOut { reason: Some(_) }),
        "(opened for another server): expected logged out with the reason | received: {:?}",
        account.status()
    );
    assert!(account.unlock(PASSWORD).is_err(), "(unlock from the cache): expected refused");
    assert!(account.sync().is_err(), "(sync): expected refused");
    assert_eq!(
        harness.server.requests().len(),
        sent_before,
        "(requests to any server): expected none | received: {:?}",
        &harness.server.requests()[sent_before..]
    );
}

const ATTACHMENT: &str = "/api/ciphers/ssh-1/attachment/att-1";
const FILE: &str = "/attachments/ssh-1/att-1?token=t";

/// Puts one attachment on the account's item, saying its sealed file is `size` bytes, and
/// returns the sealed file holding `content`.
fn attach(harness: &Harness, content: &[u8], size: u64) -> Vec<u8> {
    let mut remote = harness.remote.borrow_mut();
    let remote = &mut *remote;
    let key = SymmetricKey::generate_aes256_cbc_hmac(&mut remote.rng);
    let wrapped = key.wrap_with(&remote.user_key, &mut remote.rng).unwrap().to_string();
    let name = encrypt_field(&remote.user_key, "report.pdf", &mut remote.rng).unwrap();
    remote.ssh_item["attachments"] =
        json!([{"id": "att-1", "fileName": name, "key": wrapped, "size": size.to_string()}]);
    let sealed =
        EncString::encrypt(&key, content, ContentFormat::OctetStream, &mut remote.rng).unwrap();
    let EncString::AesCbc256HmacSha256 { iv, mac, data } = sealed else {
        panic!("(sealed file): expected a type 2 value");
    };
    [&[2][..], &iv, &mac, &data].concat()
}

#[test]
fn an_attachment_is_downloaded_and_opened_without_the_session_token() {
    let harness = Harness::new("attachment");
    let sealed = attach(&harness, b"\x00\xffcontent", 100);
    let mut account = harness.logged_in();
    let names: Vec<String> =
        account.vault().unwrap().attachments("ssh-1").into_iter().map(|a| a.name).collect();
    assert_eq!(names, ["report.pdf"]);

    harness
        .server
        .expect(Method::Get, ATTACHMENT, 200, &json!({"url": format!("{BASE}{FILE}")}).to_string())
        .expect_bytes(Method::Get, FILE, sealed);
    let ticket = account.start_attachment("ssh-1", "att-1").unwrap();
    let content = account.finish_attachment(ticket.fetch()).unwrap();

    assert_eq!(content.as_slice(), b"\x00\xffcontent");
    let download = harness.server.last_request();
    assert_eq!(download.header("Authorization"), None);
    assert_eq!(download.response_limit, 100);
    harness.server.assert_done();
}

#[test]
fn a_changed_attachment_an_oversized_one_and_a_plain_http_address_are_refused() {
    let harness = Harness::new("attachment-refused");
    let mut sealed = attach(&harness, b"content", 100);
    *sealed.last_mut().unwrap() ^= 1;
    let mut account = harness.logged_in();

    harness
        .server
        .expect(Method::Get, ATTACHMENT, 200, &json!({"url": format!("{BASE}{FILE}")}).to_string())
        .expect_bytes(Method::Get, FILE, sealed);
    let ticket = account.start_attachment("ssh-1", "att-1").unwrap();
    let error = account.finish_attachment(ticket.fetch()).unwrap_err().to_string();
    assert!(error.to_lowercase().contains("mac"), "(changed file): received: {error}");

    let elsewhere = json!({"url": "http://elsewhere.test/file"}).to_string();
    harness.server.expect(Method::Get, ATTACHMENT, 200, &elsewhere);
    let ticket = account.start_attachment("ssh-1", "att-1").unwrap();
    let error = account.finish_attachment(ticket.fetch()).unwrap_err().to_string();
    assert!(error.contains("an https address"), "(http address): received: {error}");

    harness.server.assert_done();
    let missing = account.start_attachment("ssh-1", "att-2").unwrap_err().to_string();
    assert!(missing.contains("att-2"), "(no such attachment): received: {missing}");

    let large = Harness::new("attachment-large");
    attach(&large, b"content", MAX_ATTACHMENT_SIZE as u64 + 1000);
    let mut account = large.logged_in();
    let error = account.start_attachment("ssh-1", "att-1").unwrap_err().to_string();
    assert!(error.contains("at most 10485760"), "(too large): received: {error}");
    large.server.assert_done();
}

/// Regression: a lock while an attachment was downloading threw away the tokens the
/// download had renewed, and the next sync asked for a login.
#[test]
fn a_stale_attachment_download_keeps_the_tokens_it_renewed() {
    let harness = Harness::new("attachment-stale-renewed");
    let sealed = attach(&harness, b"content", 100);
    let mut account = harness.logged_in();
    harness.clock.advance(3600 - 30);
    harness
        .server
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2")))
        .expect(Method::Get, ATTACHMENT, 200, &json!({"url": format!("{BASE}{FILE}")}).to_string())
        .expect_bytes(Method::Get, FILE, sealed);
    let fetched = account.start_attachment("ssh-1", "att-1").unwrap().fetch();
    account.lock();

    let error = account.finish_attachment(fetched).unwrap_err();

    assert!(
        matches!(error, AccountError::StaleSync { .. }),
        "(finish_attachment): expected a stale download refused | received: {error}"
    );
    let stored = stored_access_token(&harness);
    assert_eq!(
        stored.as_deref(),
        Some("access-2"),
        "(stored access token): expected the renewed one | received: {stored:?}"
    );
    harness.server.assert_done();
}

/// Regression: the key of the file was held in the clear during the download, also through a
/// lock, and the file was opened with it after the lock.
#[test]
fn an_attachment_whose_vault_locks_during_the_download_is_not_opened() {
    let harness = Harness::new("attachment-locked");
    let sealed = attach(&harness, b"content", 100);
    let mut account = harness.logged_in();
    harness
        .server
        .expect(Method::Get, ATTACHMENT, 200, &json!({"url": format!("{BASE}{FILE}")}).to_string())
        .expect_bytes(Method::Get, FILE, sealed);
    let ticket = account.start_attachment("ssh-1", "att-1").unwrap();
    account.lock();

    let fetched = ticket.fetch();

    let debug = format!("{fetched:?}");
    assert!(
        debug.contains("downloaded: false"),
        "(download over a lock): expected the file left sealed | received: {debug}"
    );
    let error = account.finish_attachment(fetched).unwrap_err();
    assert!(
        matches!(error, AccountError::StaleSync { .. }),
        "(finish_attachment): expected a stale download refused | received: {error}"
    );
    harness.server.assert_done();
}

/// Regression: a download whose renewed access token was refused too reported a plain
/// failure, and the account went on as if it were logged in.
#[test]
fn an_attachment_download_refused_twice_ends_the_session() {
    let harness = Harness::new("attachment-session-end");
    attach(&harness, b"content", 100);
    let mut account = harness.logged_in();
    harness
        .server
        .expect(Method::Get, ATTACHMENT, 401, "")
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2")))
        .expect(Method::Get, ATTACHMENT, 401, "");
    let fetched = account.start_attachment("ssh-1", "att-1").unwrap().fetch();

    assert_eq!(
        account.finish_attachment(fetched).unwrap_err(),
        AccountError::LoginRequired { reason: "the server refused a fresh access token".into() }
    );
    assert_eq!(account.status(), unlocked(true));
    assert_eq!(harness.store.get(SESSION).unwrap(), None, "the ended session must be deleted");
    harness.server.assert_done();
}
