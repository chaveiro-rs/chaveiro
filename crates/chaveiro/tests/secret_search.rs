// SPDX-License-Identifier: GPL-3.0-or-later

//! A whole run of the agent and the `chaveiro` commands, once per kind of vault, with known
//! secrets: unlock (and log in, for an account), sync, read and edit an item, import and sign
//! with an SSH key, fail an unlock with a wrong master password, lock. Then every place the
//! run wrote to is searched for each secret, as it is and encoded (see `search`): the
//! agent's log and audit log, every file of the sandbox but the run's inputs (the state,
//! cache, configuration, runtime and home directories), the entries the agent kept in the
//! credential store, its standard output and error, and those of every command, but for a
//! value the command was asked to print.
//!
//! The KeePass run needs nothing outside the test and runs everywhere. The Vaultwarden run
//! needs `CHAVEIRO_TEST_VAULTWARDEN_URL`, as the other tests against a real server do (see
//! `crates/chaveiro-vault/tests/vaultwarden/README.md`), and prints a note otherwise.

// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup: a failure should stop the test with its message"
)]

#[path = "secret_search/run.rs"]
mod run;
#[path = "secret_search/search.rs"]
mod search;
// The seeding the other tests against a real Vaultwarden use.
#[path = "../../chaveiro-vault/tests/vaultwarden/seed.rs"]
mod seed;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_kdbx::CompositeKey;
use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestField, TestGroup, database_xml};
use chaveiro_ssh_parse::wire::Reader;
use chaveiro_vault::api::Method;
use serde_json::json;

use crate::run::SecretSearchRun;
use crate::search::{Finding, KnownSecret};

/// The test this program runs as when it is the agent of a run.
const AGENT_CHILD_TEST: &str = "agent_process_of_a_secret_search_run";

/// Serves as the agent of a run when [`run::SecretSearchRun::start_agent`] started this
/// program for that; passes at once in any other test run.
#[test]
fn agent_process_of_a_secret_search_run() {
    run::run_agent_child();
}

// The labels a failure names.
const MASTER_PASSWORD: &str = "master password";
const WRONG_MASTER_PASSWORD: &str = "wrong master password";
const MASTER_PASSWORD_HASH: &str = "master password hash";
const ITEM_PASSWORD: &str = "item password";
const EDITED_ITEM_PASSWORD: &str = "edited item password";
const TOTP_SECRET: &str = "TOTP secret";
const HIDDEN_FIELD: &str = "hidden field";
const API_KEY: &str = "API key";
const SSH_PRIVATE_KEY: &str = "SSH private key";

// The values. Long enough that no encoding of one turns up by chance.
const KEEPASS_MASTER_PASSWORD_VALUE: &str = "kp-master-Vt7qL2xR9wNc";
const WRONG_MASTER_PASSWORD_VALUE: &str = "wrong-master-Yp3dF8sKa1";
const ITEM_PASSWORD_VALUE: &str = "item-password-Hd4kS8mQ1zPa";
const EDITED_ITEM_PASSWORD_VALUE: &str = "edited-password-Ub6nY3cJ5tWe";
/// Base32, as authenticator apps take it.
const TOTP_SECRET_VALUE: &str = "N5ZGQ2LUMVZW63LFORUGS3THONSWG4TF";
const HIDDEN_FIELD_VALUE: &str = "hidden-field-Gm2pX7vK4rLs";
/// KeePass has no account and so no API key: one is kept in an entry, as users do.
const KEEPASS_API_KEY_VALUE: &str = "api-key-Qf9wE1tB6yHn3jZc";

/// The unencrypted Ed25519 key the runs import, from the fixtures of `chaveiro-ssh`.
fn ssh_key_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures/id_ed25519_plain")
}

/// The 32-byte seed of the unencrypted OpenSSH Ed25519 key in `pem`: the secret every
/// form of the key carries, whether the file, its base64 body or the bytes.
fn ed25519_private_seed(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    let bytes = STANDARD.decode(body.trim()).unwrap();
    let mut reader = Reader::new(&bytes);
    let magic = reader.bytes(15, "magic").unwrap();
    assert_eq!(magic, b"openssh-key-v1\0", "(key file): expected an OpenSSH private key");
    assert_eq!(reader.utf8("cipher").unwrap(), "none", "(key file): expected no passphrase");
    reader.string("kdf").unwrap();
    reader.string("kdf options").unwrap();
    assert_eq!(reader.u32("key count").unwrap(), 1, "(key file): expected one key");
    reader.string("public key").unwrap();
    let private = reader.string("private section").unwrap();
    let mut reader = Reader::new(private);
    reader.u32("check 1").unwrap();
    reader.u32("check 2").unwrap();
    assert_eq!(reader.utf8("key type").unwrap(), "ssh-ed25519", "(key file): expected Ed25519");
    reader.string("public").unwrap();
    // Ed25519's private key is the seed followed by the public key.
    let private_key = reader.string("private").unwrap();
    assert_eq!(private_key.len(), 64, "(Ed25519 private key): expected 64 bytes");
    private_key[..32].to_vec()
}

fn ssh_key_secret() -> KnownSecret {
    let pem = fs::read_to_string(ssh_key_fixture()).unwrap();
    KnownSecret::new(SSH_PRIVATE_KEY, ed25519_private_seed(&pem))
}

/// Fails with every finding, each naming the label, the place and the encoding.
fn assert_no_finding(findings: &BTreeSet<Finding>) {
    let lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert!(findings.is_empty(), "{} secrets found:\n{}", lines.len(), lines.join("\n"));
}

/// The steps both kinds of vault share, from an unlocked vault: read and edit the item
/// `GitHub`, import and sign with a key, lock, sign again (which unlocks), lock, and the
/// commands that print the state and the audit log.
fn read_edit_sign_and_lock(run: &mut SecretSearchRun) {
    run.chaveiro_expecting(0, &["vault", "list"], None, &[]);
    let password = run.chaveiro_expecting(0, &["vault", "get", "GitHub"], None, &[ITEM_PASSWORD]);
    assert!(
        password.trim_end() == ITEM_PASSWORD_VALUE,
        "(vault get GitHub): expected the item's password | received: another value"
    );
    let hidden =
        run.chaveiro_expecting(0, &["vault", "get", "GitHub", "Recovery"], None, &[HIDDEN_FIELD]);
    assert!(
        hidden.trim_end() == HIDDEN_FIELD_VALUE,
        "(vault get GitHub Recovery): expected the hidden field | received: another value"
    );
    let code = run.chaveiro_expecting(0, &["vault", "get", "GitHub", "totp"], None, &[]);
    assert!(
        code.trim_end().len() == 6 && code.trim_end().bytes().all(|b| b.is_ascii_digit()),
        "(vault get GitHub totp): expected a 6-digit code | received: {code:?}"
    );
    let edited_password = format!("{EDITED_ITEM_PASSWORD_VALUE}\n");
    run.chaveiro_expecting(
        0,
        &["vault", "edit", "GitHub", "--password-stdin"],
        Some(&edited_password),
        &[],
    );
    let password =
        run.chaveiro_expecting(0, &["vault", "get", "GitHub"], None, &[EDITED_ITEM_PASSWORD]);
    assert!(
        password.trim_end() == EDITED_ITEM_PASSWORD_VALUE,
        "(vault get GitHub after the edit): expected the new password | received: another value"
    );

    // A copy only the user can read: `ssh import` refuses a key file group or others can
    // read, which a checkout's file can be (a Windows drive mounted in WSL shows 0777).
    let key_copy = run.outside_the_search("id_ed25519");
    fs::copy(ssh_key_fixture(), &key_copy).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let key_file = key_copy.display().to_string();
    run.chaveiro_expecting(0, &["ssh", "import", &key_file, "--name", "deploy"], None, &[]);
    run.chaveiro_expecting(0, &["ssh", "keys"], None, &[]);
    assert_eq!(run.sign_with_every_key(), 1, "(signatures with the imported key): expected 1");
    run.chaveiro_expecting(0, &["vault", "lock"], None, &[]);
    // A signature with a key of the locked vault asks for the master password.
    assert_eq!(run.sign_with_every_key(), 1, "(signature that unlocks): expected 1");
    run.chaveiro_expecting(0, &["vault", "lock"], None, &[]);
    run.chaveiro_expecting(0, &["vault"], None, &[]);
    run.chaveiro_expecting(0, &["status"], None, &[]);
    run.chaveiro_expecting(0, &["log"], None, &[]);
}

/// Fails an unlock with a wrong master password, then unlocks with `master_password`.
fn fail_an_unlock_then_unlock(run: &mut SecretSearchRun, master_password: &str) {
    run.dialog_types(WRONG_MASTER_PASSWORD_VALUE);
    run.chaveiro_expecting(1, &["vault", "unlock"], None, &[]);
    run.dialog_types(master_password);
    run.chaveiro_expecting(0, &["vault", "unlock"], None, &[]);
}

/// A KDBX 4 database under [`KEEPASS_MASTER_PASSWORD_VALUE`] with the login `GitHub` (its
/// password, a TOTP secret and a hidden field) and the entry `Cloud`, which holds an API
/// key. Two rounds of AES-KDF: the configuration accepts the weak settings.
fn keepass_database() -> Vec<u8> {
    let protected = |key: &str, value: &str| TestField {
        key: key.into(),
        value: value.into(),
        protected: true,
    };
    let mut github = TestEntry::login(2, "GitHub", "ana", ITEM_PASSWORD_VALUE);
    github.fields.push(protected(
        "otp",
        &format!("otpauth://totp/GitHub:ana?secret={TOTP_SECRET_VALUE}&period=30&digits=6"),
    ));
    github.fields.push(protected("Recovery", HIDDEN_FIELD_VALUE));
    let mut cloud = TestEntry::login(3, "Cloud", "ops", "");
    cloud.fields.push(protected("api-key", KEEPASS_API_KEY_VALUE));
    let root = TestGroup {
        uuid: [1; 16],
        name: "Root".into(),
        entries: vec![github, cloud],
        groups: Vec::new(),
    };
    let writer = Kdbx4Writer::new();
    let xml = database_xml("Secret search", None, &root, &mut writer.protector());
    writer.write(&CompositeKey::new(Some(KEEPASS_MASTER_PASSWORD_VALUE), None).unwrap(), &xml)
}

#[test]
fn a_keepass_run_writes_no_secret_where_it_was_not_asked_to() {
    let database_name = "work.kdbx";
    let mut run = SecretSearchRun::new("keepass", "");
    let database = run.outside_the_search(database_name);
    fs::write(&database, keepass_database()).unwrap();
    let path = database.display().to_string().replace('\\', "/");
    let config =
        format!("[vault]\nkind = \"keepass\"\npath = \"{path}\"\naccept_weak_kdf = true\n");
    fs::write(run.paths.config_file(), config).unwrap();

    run.start_agent(AGENT_CHILD_TEST);
    run.chaveiro_expecting(0, &["vault"], None, &[]);
    fail_an_unlock_then_unlock(&mut run, KEEPASS_MASTER_PASSWORD_VALUE);
    // A database has no server: the agent reads the file again by itself, and refuses a sync.
    run.chaveiro_expecting(1, &["vault", "sync"], None, &[]);
    read_edit_sign_and_lock(&mut run);
    run.stop_agent();

    let secrets = [
        KnownSecret::new(MASTER_PASSWORD, KEEPASS_MASTER_PASSWORD_VALUE),
        KnownSecret::new(WRONG_MASTER_PASSWORD, WRONG_MASTER_PASSWORD_VALUE),
        KnownSecret::new(ITEM_PASSWORD, ITEM_PASSWORD_VALUE),
        KnownSecret::new(EDITED_ITEM_PASSWORD, EDITED_ITEM_PASSWORD_VALUE),
        KnownSecret::new(TOTP_SECRET, TOTP_SECRET_VALUE),
        KnownSecret::new(HIDDEN_FIELD, HIDDEN_FIELD_VALUE),
        KnownSecret::new(API_KEY, KEEPASS_API_KEY_VALUE),
        ssh_key_secret(),
    ];
    assert_no_finding(&run.search(&secrets, &[]));
}

#[test]
fn a_vaultwarden_run_writes_no_secret_where_it_was_not_asked_to() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let answer = seed::call_ok(
        &url,
        Method::Post,
        "/api/accounts/api-key",
        Some(&seeded.access_token),
        &json!({"masterPasswordHash": seeded.password_hash.as_str()}),
    );
    let client_id = format!("user.{}", seeded.user_id);
    let client_secret = seed::field(&answer, "apiKey").as_str().unwrap().to_owned();
    seeded.create_item(
        1,
        &json!({
            "name": "GitHub",
            "login": {"username": "ana", "password": ITEM_PASSWORD_VALUE, "totp": TOTP_SECRET_VALUE},
            "fields": [seed::hidden("Recovery", HIDDEN_FIELD_VALUE)],
        }),
    );

    let mut run = SecretSearchRun::new("vaultwarden", &format!("[vault]\nserver = \"{url}\"\n"));
    run.start_agent(AGENT_CHILD_TEST);
    run.chaveiro_expecting(0, &["vault"], None, &[]);
    run.dialog_types(&seeded.password);
    let api_key = format!("{client_id}\n{client_secret}\n");
    run.chaveiro_expecting(0, &["vault", "login", "--api-key"], Some(&api_key), &[]);
    run.chaveiro_expecting(0, &["vault", "lock"], None, &[]);
    fail_an_unlock_then_unlock(&mut run, &seeded.password);
    run.chaveiro_expecting(0, &["vault", "sync"], None, &[]);
    read_edit_sign_and_lock(&mut run);
    run.stop_agent();

    let secrets = [
        KnownSecret::new(MASTER_PASSWORD, seeded.password.as_str()),
        KnownSecret::new(WRONG_MASTER_PASSWORD, WRONG_MASTER_PASSWORD_VALUE),
        KnownSecret::new(MASTER_PASSWORD_HASH, seeded.password_hash.as_str()),
        KnownSecret::new(ITEM_PASSWORD, ITEM_PASSWORD_VALUE),
        KnownSecret::new(EDITED_ITEM_PASSWORD, EDITED_ITEM_PASSWORD_VALUE),
        KnownSecret::new(TOTP_SECRET, TOTP_SECRET_VALUE),
        KnownSecret::new(HIDDEN_FIELD, HIDDEN_FIELD_VALUE),
        KnownSecret::new(API_KEY, client_secret.as_str()),
        ssh_key_secret(),
    ];
    // The API key is kept in the credential store, as docs/security.md says: Credential
    // Manager or the Keychain, and where no system store is used (Linux without a Secret
    // Service, and every test run there) a file under the state directory.
    let kept_on_purpose =
        [(API_KEY, "credential store/api-key"), (API_KEY, "sandbox/state/credentials/api-key")];
    assert_no_finding(&run.search(&secrets, &kept_on_purpose));
}

#[test]
fn the_ed25519_seed_is_found_in_the_key_file_it_came_from() {
    let pem = fs::read_to_string(ssh_key_fixture()).unwrap();
    let secrets = [ssh_key_secret()];
    let found = search::findings_in("id_ed25519_plain", pem.as_bytes(), &secrets, &[]);
    let labels: BTreeSet<&str> = found.iter().map(|finding| finding.label).collect();
    assert_eq!(
        labels,
        BTreeSet::from([SSH_PRIVATE_KEY]),
        "(search of the key file itself): expected the seed found in its base64 body"
    );
}
