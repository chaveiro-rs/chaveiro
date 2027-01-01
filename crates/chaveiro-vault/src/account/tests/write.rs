// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes against the scripted server: request shapes, conflicts, stale tickets and the
//! refusals.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::*;
use crate::account::{ItemContent, MAX_DELETED_AT_ONCE};
use crate::api::{ApiError, TransportError};
use crate::crypto::cipher::decrypt_field;
use crate::crypto::test_support::encrypt_to_test_private_key;
use crate::model::login::tests::sample_login;
use crate::model::ssh::tests::{FINGERPRINT, PRIVATE_BODY, sample_ssh_key};
use crate::model::{CustomField, CustomValue, ItemType, LoginItem, SshKeyItem, VaultError};

const CIPHERS: &str = "/api/ciphers";
const LOGIN_ID: &str = "0a1b2c3d-login-0001";
const REVISION: &str = "2026-12-01T10:00:00.000000Z";
/// Plaintext of the stored login, none of which may show up in a request.
const STORED_PASSWORD: &str = "old-password-value";
/// The stored hidden field `pin`.
const STORED_PIN: &str = "old-pin-value-1111";
const STORED_PASSWORD_DATE: &str = "2026-02-02T00:00:00Z";
/// [`NOW`] as the history and revision dates carry it.
const NOW_STAMP: &str = "2027-01-15T08:00:00.000Z";

/// `remote`'s sync with `extra` items after its SSH key item.
fn sync_with(remote: &ServerAccount, extra: &[Value]) -> String {
    let mut sync: Value = serde_json::from_str(&remote.sync()).unwrap();
    let ciphers = sync["ciphers"].as_array_mut().unwrap();
    ciphers.extend(extra.iter().cloned());
    sync["folders"] = json!([{"id": "folder-1", "name": null}]);
    sync.to_string()
}

/// A personal login with its own item key, a passkey, password history and a linked
/// field, as an official client stores one. Returns the item and its item key.
fn stored_login(remote: &mut ServerAccount, organization: Option<&str>) -> (Value, SymmetricKey) {
    let item_key = SymmetricKey::generate_aes256_cbc_hmac(&mut remote.rng);
    let wrapped = item_key.wrap_with(&remote.user_key, &mut remote.rng).unwrap().to_string();
    let mut encrypt = |text: &str| encrypt_field(&item_key, text, &mut remote.rng).unwrap();
    let item = json!({
        "id": LOGIN_ID, "type": 1, "organizationId": organization, "folderId": null,
        "key": wrapped, "name": encrypt("Old name"), "notes": null, "favorite": false,
        "reprompt": 1, "revisionDate": REVISION, "deletedDate": null, "archivedDate": null,
        "passwordHistory": [{"password": encrypt("older"), "lastUsedDate": "2026-01-01T00:00:00Z"}],
        "fields": [
            {"type": 0, "name": encrypt("old field"), "value": encrypt("x"), "linkedId": null},
            {"type": 3, "name": encrypt("linked"), "value": null, "linkedId": 100},
            {"type": 1, "name": encrypt("pin"), "value": encrypt(STORED_PIN), "linkedId": null},
        ],
        "login": {
            "username": encrypt("old-user"), "password": encrypt(STORED_PASSWORD), "totp": null,
            "uris": [], "autofillOnPageLoad": true, "passwordRevisionDate": STORED_PASSWORD_DATE,
            "fido2Credentials": [{"credentialId": encrypt("cred"), "keyValue": encrypt("passkey")}],
            "httpAuthenticationEnabled": true, "aFieldFromTheFuture": {"kept": 1},
        },
    });
    (item, item_key)
}

/// Logs in with `extra` items in the vault.
pub(super) fn logged_in_with<'a>(harness: &'a Harness, extra: &[Value]) -> TestAccount<'a> {
    let sync = sync_with(&harness.remote(), extra);
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 200, &tokens("access-1", Some("refresh-1")))
        .expect(Method::Get, SYNC, 200, &sync);
    let mut account = harness.open();
    account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap();
    account
}

fn text(key: &SymmetricKey, value: &Value) -> String {
    let enc = value.as_str().unwrap_or_else(|| panic!("expected an EncString | received: {value}"));
    decrypt_field(key, enc).unwrap().to_string()
}

/// Panics when any of `plaintexts` appears in `body`.
fn assert_no_plaintext(body: &str, plaintexts: &[&str]) {
    for plain in plaintexts {
        assert!(
            !body.contains(plain),
            "(request body): expected no plaintext | received: {plain:?}"
        );
    }
}

#[test]
fn create_encrypts_under_a_fresh_item_key_and_syncs() {
    let harness = Harness::new("write-create");
    let mut account = logged_in_with(&harness, &[]);
    let (server_copy, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let after = sync_with(&harness.remote(), &[server_copy]);
    harness
        .server
        .expect(
            Method::Post,
            CIPHERS,
            200,
            &json!({"id": "new-1", "object": "cipherDetails"}).to_string(),
        )
        .expect(Method::Get, SYNC, 200, &after);
    let mut item = sample_login();
    item.folder_id = Some("folder-1".into());

    let outcome = account.write(VaultWrite::CreateLogin(&item)).unwrap();
    assert_eq!(outcome.item_id, "new-1");
    assert!(outcome.synced.is_ok(), "{:?}", outcome.synced);
    harness.server.assert_done();

    let request = harness.server.requests()[3].clone();
    assert_eq!(request.header("Authorization"), Some("Bearer access-1"));
    assert_no_plaintext(
        &request.body,
        &[
            "Mail account",
            "note text",
            "ana.user",
            "hunter2-secret",
            "JBSWY3DPEHPK3PXP",
            "mail.example",
            "pin-43210987",
        ],
    );
    let body = request.json();
    assert_eq!(body["encryptedFor"], "user-1");
    assert_eq!((body["type"].as_i64(), body["reprompt"].as_i64()), (Some(1), Some(0)));
    assert_eq!(body["folderId"], "folder-1");
    assert_eq!(body["favorite"], true);
    assert!(body["organizationId"].is_null() && body["lastKnownRevisionDate"].is_null());
    // The item key opens with the user key; the fields open with the item key only.
    let user_key = harness.remote().user_key.duplicate();
    let item_key = crate::crypto::cipher::item_key(&user_key, body["key"].as_str()).unwrap();
    assert!(item_key.is_item_key());
    assert_eq!(text(&item_key, &body["name"]), "Mail account");
    assert_eq!(text(&item_key, &body["login"]["password"]), "hunter2-secret");
    assert_eq!(text(&item_key, &body["fields"][0]["value"]), "pin-43210987");
    assert!(decrypt_field(&user_key, body["name"].as_str().unwrap()).is_err());

    // The vault and the cache now hold the server's sync after the write.
    assert_eq!(account.vault().unwrap().item(LOGIN_ID).unwrap().name, "Old name");
    account.lock();
    account.unlock(PASSWORD).unwrap();
    assert_eq!(account.vault().unwrap().item(LOGIN_ID).unwrap().item_type, ItemType::Login);
}

#[test]
fn an_ssh_key_item_is_created_under_a_fresh_item_key_as_type_5() {
    let harness = Harness::new("write-create-ssh");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 200, r#"{"id":"new-ssh-1"}"#).expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    let item = sample_ssh_key();

    let outcome = account.write(VaultWrite::CreateSshKey(&item)).unwrap();

    assert_eq!(outcome.item_id, "new-ssh-1");
    harness.server.assert_done();
    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(&request.body, &[PRIVATE_BODY, "deploy key", "ssh notes", FINGERPRINT]);
    let body = request.json();
    assert_eq!(body["type"], 5, "(item type): expected an SSH key item");
    assert_eq!(body["encryptedFor"], "user-1");
    assert_eq!((body["favorite"].as_bool(), body["reprompt"].as_i64()), (Some(true), Some(0)));
    assert!(body["folderId"].is_null() && body["organizationId"].is_null());
    assert!(body.get("login").is_none(), "(body): expected no login object | received: {body}");
    let user_key = harness.remote().user_key.duplicate();
    let item_key = crate::crypto::cipher::item_key(&user_key, body["key"].as_str()).unwrap();
    assert!(item_key.is_item_key());
    assert_eq!(text(&item_key, &body["sshKey"]["privateKey"]), item.private_key.as_str());
    assert_eq!(text(&item_key, &body["sshKey"]["publicKey"]), item.public_key);
    assert_eq!(text(&item_key, &body["sshKey"]["keyFingerprint"]), FINGERPRINT);
    assert_eq!(text(&item_key, &body["fields"][0]["value"]), "none");
}

#[test]
fn an_ssh_key_item_is_created_in_the_folder_it_names() {
    let harness = Harness::new("write-create-ssh-folder");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 200, r#"{"id":"new-ssh-2"}"#).expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    // `folder-1` is the folder `sync_with` gives the vault.
    let item = SshKeyItem { folder_id: Some("folder-1".into()), ..sample_ssh_key() };

    let outcome = account.write(VaultWrite::CreateSshKey(&item)).unwrap();

    assert_eq!(outcome.item_id, "new-ssh-2");
    let body = harness.server.requests()[3].json();
    assert_eq!(
        body["folderId"], "folder-1",
        "(new SSH key body): expected the folder id | received: {body}"
    );
    assert_eq!(body["type"], 5, "(item type): expected an SSH key item");
}

#[test]
fn an_ssh_key_item_goes_to_the_trash_but_is_not_edited() {
    let harness = Harness::new("write-trash-ssh");
    let ssh_item = harness.remote().ssh_item.clone();
    let mut account = logged_in_with(&harness, &[]);
    let vault = account.vault().unwrap();
    assert!(check_trashable(vault, "ssh-1").is_ok(), "(SSH key item): expected it trashable");
    let edit = check_editable(vault, "ssh-1").unwrap_err().to_string();
    assert!(
        edit.ends_with(
            "expected a login, secure note, card or identity item (type 1, 2, 3 or 4) | received: \
             a type 5 item"
        ),
        "{edit}"
    );
    // The write a KeePass database takes is refused here, with the same words and no request.
    let details = crate::model::NoteItem {
        name: "renamed".into(),
        notes: None,
        fields: Vec::new(),
        favorite: false,
        folder_id: None,
    };
    let refused = account
        .write(VaultWrite::UpdateSshKey { id: "ssh-1", item: &details })
        .unwrap_err()
        .to_string();
    assert!(
        refused.ends_with(
            "expected a login, secure note, card or identity item (type 1, 2, 3 or 4) | received: \
             a type 5 item"
        ),
        "(SSH key item edit on an account): expected the edit's refusal | received: {refused}"
    );
    let mut trashed = ssh_item;
    trashed["deletedDate"] = json!("2026-12-09T00:00:00Z");
    let mut after: Value = serde_json::from_str(&harness.remote().sync()).unwrap();
    after["ciphers"] = json!([trashed]);
    harness.server.expect(Method::Put, &format!("{CIPHERS}/ssh-1/delete"), 200, "").expect(
        Method::Get,
        SYNC,
        200,
        &after.to_string(),
    );

    account.write(VaultWrite::Trash { id: "ssh-1" }).unwrap();

    assert!(account.vault().unwrap().item("ssh-1").unwrap().deleted);
}

#[test]
fn update_keeps_the_item_key_and_what_it_does_not_model() {
    let harness = Harness::new("write-update");
    let (stored, item_key) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let after = sync_with(&harness.remote(), std::slice::from_ref(&stored));
    harness
        .server
        .expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}"), 200, &stored.to_string())
        .expect(Method::Get, SYNC, 200, &after);
    // An edit starts from the item as read back: the linked field comes with it.
    let mut item = account.vault().unwrap().login_item(LOGIN_ID).unwrap();
    item.name = "New name".into();
    item.username = None;
    item.password = Some(Zeroizing::new("new-password".into()));
    item.fields.retain(|field| matches!(field.value, CustomValue::Linked(_)));
    item.fields.insert(0, CustomField::boolean("flag", false));

    let outcome = account.write(VaultWrite::UpdateLogin { id: LOGIN_ID, item: &item }).unwrap();
    assert_eq!(outcome.item_id, LOGIN_ID);
    harness.server.assert_done();
    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(
        &request.body,
        &["New name", "new-password", "flag", STORED_PASSWORD, STORED_PIN],
    );
    let body = request.json();
    assert_eq!(body["encryptedFor"], "user-1");
    assert_eq!(body["lastKnownRevisionDate"], REVISION);
    assert_eq!(body["key"], stored["key"], "the item key is kept");
    assert_eq!(body["reprompt"], 1);
    // The removed hidden field, then the changed password, go to the front, newest first,
    // as the clients add them; the older entry stays behind them.
    let history = body["passwordHistory"].as_array().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(text(&item_key, &history[0]["password"]), format!("pin: {STORED_PIN}"));
    assert_eq!(text(&item_key, &history[1]["password"]), STORED_PASSWORD);
    assert_eq!(
        (&history[0]["lastUsedDate"], &history[1]["lastUsedDate"]),
        (&json!(NOW_STAMP), &json!(NOW_STAMP))
    );
    assert_eq!(history[2], stored["passwordHistory"][0]);
    assert_eq!(body["login"]["passwordRevisionDate"], NOW_STAMP);
    // The stored login is the base: what chaveiro does not model survives.
    assert_eq!(body["login"]["fido2Credentials"], stored["login"]["fido2Credentials"]);
    assert_eq!(body["login"]["autofillOnPageLoad"], true);
    assert_eq!(body["login"]["httpAuthenticationEnabled"], true);
    assert_eq!(body["login"]["aFieldFromTheFuture"], json!({"kept": 1}));
    assert_eq!(text(&item_key, &body["name"]), "New name");
    assert_eq!(text(&item_key, &body["login"]["password"]), "new-password");
    assert!(body["login"]["username"].is_null());
    let fields = body["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 2, "the caller's field, then the kept linked field");
    assert_eq!(
        (fields[0]["type"].as_i64(), text(&item_key, &fields[0]["value"])),
        (Some(2), "false".into())
    );
    assert_eq!((fields[1]["type"].as_i64(), fields[1]["linkedId"].as_i64()), (Some(3), Some(100)));
    assert_eq!(text(&item_key, &fields[1]["name"]), "linked");
    assert!(fields[1]["value"].is_null(), "{}", fields[1]);
}

#[test]
fn an_edit_that_changes_nothing_writes_back_nulls_and_links_where_they_were() {
    let harness = Harness::new("write-nulls");
    let (mut stored, item_key) = stored_login(&mut harness.remote.borrow_mut(), None);
    let encrypt =
        |text: &str| encrypt_field(&item_key, text, &mut harness.remote.borrow_mut().rng).unwrap();
    stored["fields"] = json!([
        {"type": 3, "name": encrypt("linked"), "value": null, "linkedId": 101},
        {"type": 0, "name": null, "value": encrypt("unnamed"), "linkedId": null},
        {"type": 1, "name": encrypt("empty"), "value": null, "linkedId": null},
    ]);
    stored["login"]["uris"] = json!([{"uri": null, "uriChecksum": null, "match": 5}]);
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let after = sync_with(&harness.remote(), std::slice::from_ref(&stored));
    harness
        .server
        .expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}"), 200, &stored.to_string())
        .expect(Method::Get, SYNC, 200, &after);
    let item = account.vault().unwrap().login_item(LOGIN_ID).unwrap();

    account.write(VaultWrite::UpdateLogin { id: LOGIN_ID, item: &item }).unwrap();

    let body = harness.server.requests()[3].json();
    let fields = body["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 3, "{fields:?}");
    assert_eq!((fields[0]["type"].as_i64(), fields[0]["linkedId"].as_i64()), (Some(3), Some(101)));
    assert!(
        fields[1]["name"].is_null(),
        "(unnamed field): expected a null name | received: {}",
        fields[1]
    );
    assert_eq!(text(&item_key, &fields[1]["value"]), "unnamed");
    assert!(
        fields[2]["value"].is_null(),
        "(empty field): expected a null value | received: {}",
        fields[2]
    );
    let uri = &body["login"]["uris"][0];
    assert!(uri["uri"].is_null() && uri["uriChecksum"].is_null(), "{uri}");
    assert_eq!(uri["match"], 5);
}

#[test]
fn a_newer_item_on_the_server_is_a_conflict_not_an_overwrite() {
    let harness = Harness::new("write-conflict");
    let (stored, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, &[stored]);
    let message = r#"{"message":"The client copy of this cipher is out of date. Resync the client and try again.","object":"error"}"#;
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}"), 400, message);
    let item = LoginItem { name: "Mine".into(), ..LoginItem::default() };

    let error = account.write(VaultWrite::UpdateLogin { id: LOGIN_ID, item: &item }).unwrap_err();
    assert_eq!(error, AccountError::WriteConflict { id: LOGIN_ID.into() });
    assert!(error.to_string().starts_with(&format!("(item {LOGIN_ID}): expected the revision")));
    harness.server.assert_done();
    assert_eq!(account.vault().unwrap().item(LOGIN_ID).unwrap().name, "Old name");
}

#[test]
fn the_official_servers_out_of_date_message_is_a_conflict_too() {
    let harness = Harness::new("write-conflict-official");
    let (stored, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, &[stored]);
    let message = r#"{"message":"The item cannot be saved because it is out of date. To edit this item, first sync your vault, or log out and back in.","validationErrors":null,"object":"error"}"#;
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}"), 400, message);
    let item = LoginItem { name: "Mine".into(), ..LoginItem::default() };
    assert_eq!(
        account.write(VaultWrite::UpdateLogin { id: LOGIN_ID, item: &item }).unwrap_err(),
        AccountError::WriteConflict { id: LOGIN_ID.into() }
    );
}

#[test]
fn an_item_deleted_elsewhere_is_named_not_an_incompatible_server() {
    let harness = Harness::new("write-404");
    let (stored, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, &[stored]);
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}/delete"), 404, "");
    let error = account.write(VaultWrite::Trash { id: LOGIN_ID }).unwrap_err();
    assert_eq!(error, AccountError::WriteItemMissing { id: LOGIN_ID.into() });
    assert_eq!(
        error.to_string(),
        format!(
            "(vault write): expected item {LOGIN_ID} on the server | received: none; it was \
             deleted elsewhere, sync and try again"
        )
    );
    harness.server.assert_done();
}

/// Nothing changed that the clients record: the history is the stored one and the
/// password revision date stays. A history at its cap drops its oldest entry.
#[test]
fn history_grows_only_on_a_change_and_keeps_the_five_newest() {
    let harness = Harness::new("write-history");
    let (mut stored, item_key) = stored_login(&mut harness.remote.borrow_mut(), None);
    let full: Vec<Value> = (0..5)
        .map(|n| json!({"password": format!("2.old-{n}"), "lastUsedDate": "2026-01-01T00:00:00Z"}))
        .collect();
    stored["passwordHistory"] = Value::Array(full.clone());
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let path = format!("{CIPHERS}/{LOGIN_ID}");
    let after = sync_with(&harness.remote(), std::slice::from_ref(&stored));
    harness
        .server
        .expect(Method::Put, &path, 200, "{}")
        .expect(Method::Get, SYNC, 200, &after)
        .expect(Method::Put, &path, 200, "{}")
        .expect(Method::Get, SYNC, 200, &after);
    let same = LoginItem {
        name: "Same".into(),
        password: Some(Zeroizing::new(STORED_PASSWORD.into())),
        fields: vec![CustomField::hidden("pin", Zeroizing::new(STORED_PIN.into()))],
        ..LoginItem::default()
    };
    account.write(VaultWrite::UpdateLogin { id: LOGIN_ID, item: &same }).unwrap();
    let body = harness.server.requests()[3].json();
    assert_eq!(body["passwordHistory"], Value::Array(full.clone()));
    assert_eq!(body["login"]["passwordRevisionDate"], STORED_PASSWORD_DATE);

    // Removing the password records it; the oldest entry falls off.
    let no_password = LoginItem { password: None, ..same };
    account.write(VaultWrite::UpdateLogin { id: LOGIN_ID, item: &no_password }).unwrap();
    let body = harness.server.requests()[5].json();
    let history = body["passwordHistory"].as_array().unwrap();
    assert_eq!(history.len(), 5);
    assert_eq!(text(&item_key, &history[0]["password"]), STORED_PASSWORD);
    assert_eq!(history[1..], full[..4]);
    assert_eq!(body["login"]["passwordRevisionDate"], NOW_STAMP);
}

/// A merge that keeps the item's own password still remembers the one it did not keep: it
/// goes to the front of the history, and the password's revision date stays.
#[test]
fn an_earlier_password_goes_to_the_history_without_changing_the_password() {
    let harness = Harness::new("write-earlier-password");
    let (stored, item_key) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let path = format!("{CIPHERS}/{LOGIN_ID}");
    let after = sync_with(&harness.remote(), std::slice::from_ref(&stored));
    harness.server.expect(Method::Put, &path, 200, "{}").expect(Method::Get, SYNC, 200, &after);
    let same = LoginItem {
        name: "Same".into(),
        password: Some(Zeroizing::new(STORED_PASSWORD.into())),
        fields: vec![CustomField::hidden("pin", Zeroizing::new(STORED_PIN.into()))],
        ..LoginItem::default()
    };

    account
        .write(VaultWrite::UpdateLoginWithEarlierPassword {
            id: LOGIN_ID,
            item: &same,
            earlier_password: "the-password-that-lost",
        })
        .unwrap();

    let body = harness.server.requests()[3].json();
    let history = body["passwordHistory"].as_array().unwrap();
    assert_eq!(history.len(), 2, "(history): expected the earlier password + the stored entry");
    assert_eq!(text(&item_key, &history[0]["password"]), "the-password-that-lost");
    assert_eq!(history[0]["lastUsedDate"], json!(NOW_STAMP));
    assert_eq!(history[1], stored["passwordHistory"][0]);
    assert_eq!(text(&item_key, &body["login"]["password"]), STORED_PASSWORD);
    assert_eq!(body["login"]["passwordRevisionDate"], STORED_PASSWORD_DATE);
    assert_no_plaintext(&harness.server.requests()[3].body, &["the-password-that-lost"]);
}

#[test]
fn trash_is_put_never_post_on_the_delete_path() {
    let harness = Harness::new("write-trash-method");
    let (stored, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}/delete"), 200, "").expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[stored]),
    );
    account.write(VaultWrite::Trash { id: LOGIN_ID }).unwrap();
    let request = harness.server.requests()[3].clone();
    // POST on this path erases the item for good on Vaultwarden.
    assert_eq!(
        (request.method, request.path.as_str()),
        (Method::Put, "/api/ciphers/0a1b2c3d-login-0001/delete")
    );
}

#[test]
fn trash_is_the_soft_delete_and_syncs() {
    let harness = Harness::new("write-trash");
    let (stored, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let mut trashed = stored;
    trashed["deletedDate"] = json!("2026-12-09T00:00:00Z");
    let after = sync_with(&harness.remote(), &[trashed]);
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}/delete"), 200, "").expect(
        Method::Get,
        SYNC,
        200,
        &after,
    );

    let outcome = account.write(VaultWrite::Trash { id: LOGIN_ID }).unwrap();
    assert_eq!(outcome.item_id, LOGIN_ID);
    assert!(harness.server.requests()[3].body.is_empty());
    assert!(account.vault().unwrap().item(LOGIN_ID).unwrap().deleted);
}

/// A lock between the ticket and the result: the write went through, but its sync is not
/// applied to a vault that is no longer there.
#[test]
fn a_lock_while_the_write_is_out_leaves_the_vault_alone() {
    let harness = Harness::new("write-stale");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 200, r#"{"id":"new-1"}"#).expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    let ticket = account.start_write(VaultWrite::CreateLogin(&sample_login())).unwrap();
    account.lock();
    let outcome = account.finish_write(ticket.send()).unwrap();
    assert_eq!(outcome.item_id, "new-1");
    assert!(
        matches!(outcome.synced, Err(AccountError::StaleSync { .. })),
        "(synced): expected StaleSync | received: {:?}",
        outcome.synced
    );
    assert_eq!(account.status(), locked(false));
}

#[test]
fn a_locked_or_logged_out_account_cannot_write() {
    let harness = Harness::new("write-locked");
    let mut account = logged_in_with(&harness, &[]);
    account.lock();
    let item = sample_login();
    assert_eq!(
        account.start_write(VaultWrite::CreateLogin(&item)).unwrap_err(),
        AccountError::WrongState {
            operation: "vault write",
            expected: "unlocked",
            received: "locked"
        }
    );
    account.logout().unwrap();
    assert!(matches!(
        account.write(VaultWrite::Trash { id: LOGIN_ID }).unwrap_err(),
        AccountError::WrongState { received: "logged out", .. }
    ));
    assert_eq!(harness.server.requests().len(), 3, "nothing sent after the login");
}

#[test]
fn accounts_that_write_sealed_blobs_are_refused() {
    let harness = Harness::new_v2("write-v2");
    let mut account = logged_in_with(&harness, &[]);
    let error = account.write(VaultWrite::CreateLogin(&sample_login())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(vault write): expected an account whose items are written field by field (security \
         version below 2) | received: security version 2"
    );
    assert_eq!(harness.server.requests().len(), 3, "nothing sent after the login");
}

#[test]
fn writes_this_client_cannot_make_are_refused_before_sending() {
    let harness = Harness::new("write-refused");
    let (organization_item, _) = stored_login(&mut harness.remote.borrow_mut(), Some("org-1"));
    let (mut trashed, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    trashed["id"] = json!("trashed-1");
    trashed["deletedDate"] = json!("2026-12-05T09:00:00Z");
    let mut account =
        logged_in_with(&harness, &[organization_item, trashed, harness.remote().ssh_item.clone()]);
    let named = LoginItem { name: "Named".into(), ..LoginItem::default() };
    let in_folder = LoginItem { folder_id: Some("folder-9".into()), ..named.clone() };
    let unnamed = LoginItem { name: "  ".into(), ..LoginItem::default() };
    let unnamed_key = SshKeyItem { name: " ".into(), ..sample_ssh_key() };
    let pem_key = SshKeyItem {
        private_key: Zeroizing::new("-----BEGIN RSA PRIVATE KEY-----\nx".into()),
        ..sample_ssh_key()
    };
    let key_in_unknown_folder =
        SshKeyItem { folder_id: Some("folder-9".into()), ..sample_ssh_key() };
    let cases: [(VaultWrite<'_>, &str); 12] = [
        (
            VaultWrite::CreateSshKey(&key_in_unknown_folder),
            "expected the id of one of the vault's folders | received: \"folder-9\"",
        ),
        (
            VaultWrite::UpdateLogin { id: "trashed-1", item: &named },
            "expected an item outside the trash | received: an item moved to the trash on \
             2026-12-05T09:00:00Z; restore it first",
        ),
        (
            VaultWrite::Trash { id: "trashed-1" },
            "expected an item outside the trash | received: an item moved to the trash",
        ),
        (VaultWrite::CreateSshKey(&unnamed_key), "expected an item name | received: an empty one"),
        (
            VaultWrite::CreateSshKey(&pem_key),
            "expected an SSH key item as the official clients store one | received: (SSH \
             private key): expected an OpenSSH PEM",
        ),
        (
            VaultWrite::Trash { id: "folder-1" },
            "(item): expected an item with id folder-1 | received: none",
        ),
        (VaultWrite::CreateLogin(&unnamed), "expected an item name | received: an empty one"),
        (
            VaultWrite::CreateLogin(&in_folder),
            "expected the id of one of the vault's folders | received: \"folder-9\"",
        ),
        (
            VaultWrite::Trash { id: LOGIN_ID },
            "expected an item this account may change | received: an item of organization org-1 \
             without the right to delete it",
        ),
        (
            VaultWrite::UpdateLogin { id: "ssh-1", item: &named },
            "expected a login item (type 1) | received: a type 5 item",
        ),
        (
            VaultWrite::Trash { id: "../sync" },
            "expected an item id of letters, digits and dashes | received: \"../sync\"",
        ),
        (
            VaultWrite::UpdateLogin { id: "missing-1", item: &named },
            "(item): expected an item with id missing-1 | received: none",
        ),
    ];
    for (write, expected) in cases {
        let error = account.write(write).unwrap_err().to_string();
        assert!(error.contains(expected), "(refusal): expected {expected:?} | received: {error}");
    }
    assert!(matches!(
        account.start_write(VaultWrite::Trash { id: "missing-1" }).unwrap_err(),
        AccountError::Vault(VaultError::ItemNotFound { .. })
    ));
    assert_eq!(harness.server.requests().len(), 3, "nothing sent after the login");
}

#[test]
fn writability_is_checked_without_writing_as_the_write_would_refuse() {
    let harness = Harness::new("write-checks");
    let (organization_item, _) = stored_login(&mut harness.remote.borrow_mut(), Some("org-1"));
    let (mut personal, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    personal["id"] = json!("personal-1");
    let mut sealed = personal.clone();
    sealed["id"] = json!("sealed-1");
    sealed["data"] = json!(r#"{"format_version":1}"#);
    let account = logged_in_with(&harness, &[organization_item, personal, sealed]);
    let vault = account.vault().unwrap();

    assert!(
        check_editable(vault, "personal-1").is_ok() && check_trashable(vault, "personal-1").is_ok()
    );
    let organization = check_editable(vault, LOGIN_ID).unwrap_err().to_string();
    assert!(
        organization
            .ends_with("received: an item of organization org-1 without the right to edit it"),
        "(organization item): expected a refusal naming it | received: {organization}"
    );
    assert!(check_trashable(vault, LOGIN_ID).is_err());
    // A sealed blob can go to the trash; its content is not rewritten field by field.
    assert!(check_trashable(vault, "sealed-1").is_ok());
    let sealed = check_editable(vault, "sealed-1").unwrap_err().to_string();
    assert!(sealed.ends_with("| received: a sealed-blob item"), "{sealed}");
    assert!(matches!(
        check_trashable(vault, "missing-1"),
        Err(AccountError::Vault(VaultError::ItemNotFound { .. }))
    ));
    assert_eq!(harness.server.requests().len(), 3, "nothing sent after the login");
}

#[test]
fn writability_checks_refuse_sealed_blob_accounts() {
    let harness = Harness::new_v2("write-checks-v2");
    let account = logged_in_with(&harness, &[]);
    let error = check_trashable(account.vault().unwrap(), "any-1").unwrap_err().to_string();
    assert!(error.ends_with("| received: security version 2"), "{error}");
}

#[test]
fn an_expired_session_is_renewed_before_the_write_and_kept() {
    let harness = Harness::new("write-renew");
    let mut account = logged_in_with(&harness, &[]);
    harness.clock.advance(7200);
    harness
        .server
        .expect(Method::Post, TOKEN, 200, &tokens("access-2", None))
        .expect(Method::Post, CIPHERS, 200, r#"{"id":"new-1"}"#)
        .expect(Method::Get, SYNC, 200, &sync_with(&harness.remote(), &[]));
    account.write(VaultWrite::CreateLogin(&sample_login())).unwrap();
    let requests = harness.server.requests();
    assert_eq!(requests[3].form_field("grant_type").as_deref(), Some("refresh_token"));
    assert_eq!(requests[4].header("Authorization"), Some("Bearer access-2"));
    assert_eq!(requests[5].header("Authorization"), Some("Bearer access-2"));
}

const NOTE_ID: &str = "0a1b2c3d-note-0001";
/// The stored note's hidden field `door`.
const STORED_DOOR_CODE: &str = "old-door-code-5150";

/// A personal secure note with its own item key, a hidden field and a key in `secureNote`
/// this client does not know, as a newer client might store one.
fn stored_note(remote: &mut ServerAccount) -> (Value, SymmetricKey) {
    let item_key = SymmetricKey::generate_aes256_cbc_hmac(&mut remote.rng);
    let wrapped = item_key.wrap_with(&remote.user_key, &mut remote.rng).unwrap().to_string();
    let mut encrypt = |text: &str| encrypt_field(&item_key, text, &mut remote.rng).unwrap();
    let item = json!({
        "id": NOTE_ID, "type": 2, "organizationId": null, "folderId": "folder-1",
        "key": wrapped, "name": encrypt("House"), "notes": encrypt("alarm is in the hall"),
        "favorite": true, "reprompt": 0, "revisionDate": REVISION, "deletedDate": null,
        "passwordHistory": null,
        "fields": [
            {"type": 1, "name": encrypt("door"), "value": encrypt(STORED_DOOR_CODE), "linkedId": null},
            {"type": 0, "name": encrypt("floor"), "value": null, "linkedId": null},
        ],
        "secureNote": {"type": 0, "aFieldFromTheFuture": 7},
    });
    (item, item_key)
}

#[test]
fn a_note_is_created_as_type_2_with_its_type_in_plain() {
    let harness = Harness::new("write-create-note");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 200, r#"{"id":"new-note-1"}"#).expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    let item = crate::model::note::tests::sample_note();

    let outcome = account.write(VaultWrite::CreateNote(&item)).unwrap();

    assert_eq!(outcome.item_id, "new-note-1");
    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(&request.body, &["Wifi at home", "network passphrase", "pin-90817"]);
    let body = request.json();
    assert_eq!(body["type"], 2, "(item type): expected a secure note");
    assert_eq!(body["secureNote"], json!({"type": 0}));
    assert!(body.get("login").is_none(), "(body): expected no login object | received: {body}");
    assert!(body["lastKnownRevisionDate"].is_null() && body["passwordHistory"].is_null());
    let user_key = harness.remote().user_key.duplicate();
    let item_key = crate::crypto::cipher::item_key(&user_key, body["key"].as_str()).unwrap();
    assert_eq!(text(&item_key, &body["notes"]), "network passphrase lives here");
}

#[test]
fn a_note_update_keeps_what_it_does_not_model_and_records_a_changed_hidden_field() {
    let harness = Harness::new("write-update-note");
    let (stored, item_key) = stored_note(&mut harness.remote.borrow_mut());
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let after = sync_with(&harness.remote(), std::slice::from_ref(&stored));
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{NOTE_ID}"), 200, "{}").expect(
        Method::Get,
        SYNC,
        200,
        &after,
    );
    let mut item = account.vault().unwrap().note_item(NOTE_ID).unwrap();
    // Read back as stored: the null value stays a null, the folder and the flag come too.
    assert_eq!(item.name, "House");
    assert_eq!(item.notes.as_deref().map(String::as_str), Some("alarm is in the hall"));
    assert_eq!(item.fields[1].value, CustomValue::Text(None));
    assert_eq!((item.favorite, item.folder_id.as_deref()), (true, Some("folder-1")));
    item.notes = Some(Zeroizing::new("alarm moved to the garage".into()));
    item.fields[0].value = CustomValue::Hidden(Some(Zeroizing::new("new-door-code".into())));

    account.write(VaultWrite::UpdateNote { id: NOTE_ID, item: &item }).unwrap();

    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(&request.body, &["alarm", "new-door-code", STORED_DOOR_CODE]);
    let body = request.json();
    assert_eq!(body["type"], 2);
    assert_eq!(body["lastKnownRevisionDate"], REVISION);
    assert_eq!(body["key"], stored["key"], "the item key is kept");
    assert_eq!(body["secureNote"], json!({"type": 0, "aFieldFromTheFuture": 7}));
    assert!(body.get("login").is_none(), "(body): expected no login object | received: {body}");
    let history = body["passwordHistory"].as_array().unwrap();
    assert_eq!(history.len(), 1, "(history): expected the changed hidden field | {history:?}");
    assert_eq!(text(&item_key, &history[0]["password"]), format!("door: {STORED_DOOR_CODE}"));
    assert_eq!(text(&item_key, &body["notes"]), "alarm moved to the garage");
    assert!(body["fields"][1]["value"].is_null(), "{}", body["fields"][1]);
}

#[test]
fn an_update_of_one_type_is_refused_on_an_item_of_another() {
    let harness = Harness::new("write-type-mismatch");
    let (note, _) = stored_note(&mut harness.remote.borrow_mut());
    let (login, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, &[note, login]);
    let as_note = crate::model::note::tests::sample_note();
    let as_login = sample_login();
    let cases = [
        (
            VaultWrite::UpdateNote { id: LOGIN_ID, item: &as_note },
            "expected a secure note item (type 2) | received: a type 1 item",
        ),
        (
            VaultWrite::UpdateLogin { id: NOTE_ID, item: &as_login },
            "expected a login item (type 1) | received: a type 2 item",
        ),
    ];
    for (write, expected) in cases {
        let error = account.write(write).unwrap_err().to_string();
        assert!(error.ends_with(expected), "(refusal): expected {expected:?} | received: {error}");
    }
    let read = account.vault().unwrap().note_item(LOGIN_ID).unwrap_err().to_string();
    assert!(read.ends_with("expected a secure note (2) | received: type 1"), "{read}");
    assert_eq!(harness.server.requests().len(), 3, "nothing sent after the login");
}

const CARD_ID: &str = "0a1b2c3d-card-0001";
const STORED_CARD_NUMBER: &str = "5555444433331111";

/// A personal card with its own item key and a key in `card` this client does not know.
fn stored_card(remote: &mut ServerAccount) -> (Value, SymmetricKey) {
    let item_key = SymmetricKey::generate_aes256_cbc_hmac(&mut remote.rng);
    let wrapped = item_key.wrap_with(&remote.user_key, &mut remote.rng).unwrap().to_string();
    let mut encrypt = |text: &str| encrypt_field(&item_key, text, &mut remote.rng).unwrap();
    let item = json!({
        "id": CARD_ID, "type": 3, "organizationId": null, "folderId": null,
        "key": wrapped, "name": encrypt("Work card"), "notes": null,
        "favorite": false, "reprompt": 1, "revisionDate": REVISION, "deletedDate": null,
        "passwordHistory": null, "fields": [],
        "card": {
            "cardholderName": encrypt("Ana Silva"), "brand": encrypt("Mastercard"),
            "number": encrypt(STORED_CARD_NUMBER), "expMonth": encrypt("12"),
            "expYear": encrypt("2029"), "code": null, "aFieldFromTheFuture": [1, 2],
        },
    });
    (item, item_key)
}

#[test]
fn a_card_is_created_with_every_field_encrypted() {
    let harness = Harness::new("write-create-card");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 200, r#"{"id":"new-card-1"}"#).expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    let item = crate::model::card::tests::sample_card();

    account.write(VaultWrite::CreateCard(&item)).unwrap();

    let request = harness.server.requests()[3].clone();
    let number = crate::model::card::tests::CARD_NUMBER;
    assert_no_plaintext(&request.body, &[number, "Ana Silva", "2031", "call the bank"]);
    let body = request.json();
    assert_eq!(body["type"], 3, "(item type): expected a card");
    let user_key = harness.remote().user_key.duplicate();
    let item_key = crate::crypto::cipher::item_key(&user_key, body["key"].as_str()).unwrap();
    assert_eq!(text(&item_key, &body["card"]["number"]), number);
    assert_eq!(text(&item_key, &body["card"]["expMonth"]), "3");
    assert_eq!(text(&item_key, &body["card"]["brand"]), "Visa");
}

#[test]
fn a_card_update_starts_from_the_stored_card() {
    let harness = Harness::new("write-update-card");
    let (stored, item_key) = stored_card(&mut harness.remote.borrow_mut());
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let after = sync_with(&harness.remote(), std::slice::from_ref(&stored));
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{CARD_ID}"), 200, "{}").expect(
        Method::Get,
        SYNC,
        200,
        &after,
    );
    let mut item = account.vault().unwrap().card_item(CARD_ID).unwrap();
    assert_eq!(item.number.as_deref().map(String::as_str), Some(STORED_CARD_NUMBER));
    assert_eq!((item.brand.as_deref(), item.code.as_ref()), (Some("Mastercard"), None));
    item.code = Some(Zeroizing::new("123".into()));
    item.exp_year = Some("2030".into());

    account.write(VaultWrite::UpdateCard { id: CARD_ID, item: &item }).unwrap();

    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(&request.body, &[STORED_CARD_NUMBER, "Ana Silva", "2030"]);
    let body = request.json();
    let card = &body["card"];
    assert_eq!(card["aFieldFromTheFuture"], json!([1, 2]), "(card): expected the unknown key");
    assert_eq!(text(&item_key, &card["code"]), "123");
    assert_eq!(text(&item_key, &card["expYear"]), "2030");
    assert_eq!(text(&item_key, &card["number"]), STORED_CARD_NUMBER);
    assert_eq!(body["reprompt"], 1);
    assert!(body["passwordHistory"].is_null(), "(history): expected none | {body}");
    assert!(card.get("passwordRevisionDate").is_none(), "{card}");
}

#[test]
fn restore_is_a_put_without_a_body_and_brings_the_item_back() {
    let harness = Harness::new("write-restore");
    let (mut trashed, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    trashed["deletedDate"] = json!("2026-12-05T09:00:00Z");
    let mut account = logged_in_with(&harness, std::slice::from_ref(&trashed));
    assert!(check_restorable(account.vault().unwrap(), LOGIN_ID).is_ok());
    let mut restored = trashed.clone();
    restored["deletedDate"] = Value::Null;
    harness
        .server
        .expect(Method::Put, &format!("{CIPHERS}/{LOGIN_ID}/restore"), 200, &restored.to_string())
        .expect(Method::Get, SYNC, 200, &sync_with(&harness.remote(), &[restored]));

    let outcome = account.write(VaultWrite::Restore { id: LOGIN_ID }).unwrap();

    assert_eq!(outcome.item_id, LOGIN_ID);
    let request = harness.server.requests()[3].clone();
    assert_eq!(
        (request.method, request.path.as_str(), request.body.is_empty()),
        (Method::Put, "/api/ciphers/0a1b2c3d-login-0001/restore", true)
    );
    assert!(!account.vault().unwrap().item(LOGIN_ID).unwrap().deleted);
}

#[test]
fn restore_wants_an_item_in_the_trash_that_the_account_may_bring_back() {
    let harness = Harness::new("write-restore-refused");
    let (active, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let (mut organization, _) = stored_login(&mut harness.remote.borrow_mut(), Some("org-1"));
    organization["id"] = json!("org-item-1");
    organization["deletedDate"] = json!("2026-12-05T09:00:00Z");
    let mut account = logged_in_with(&harness, &[active, organization]);
    let cases = [
        (LOGIN_ID, "expected an item in the trash | received: an item outside it"),
        ("org-item-1", "received: an item of organization org-1 without the right to restore it"),
        ("ssh-1", "expected an item in the trash | received: an item outside it"),
    ];
    for (id, expected) in cases {
        let checked = check_restorable(account.vault().unwrap(), id).unwrap_err().to_string();
        assert!(checked.contains(expected), "({id}): expected {expected:?} | received: {checked}");
        let error = account.write(VaultWrite::Restore { id }).unwrap_err().to_string();
        assert!(error.contains(expected), "({id}): expected {expected:?} | received: {error}");
    }
    assert_eq!(harness.server.requests().len(), 3, "nothing sent after the login");
}

#[test]
fn a_permanent_delete_sends_the_ids_with_delete_and_syncs() {
    let harness = Harness::new("write-delete");
    let (mut trashed, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    trashed["deletedDate"] = json!("2026-12-05T09:00:00Z");
    let mut account = logged_in_with(&harness, std::slice::from_ref(&trashed));
    harness.server.expect(Method::Delete, CIPHERS, 200, "").expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );

    let ids = [LOGIN_ID.to_owned()];
    account.write(VaultWrite::Delete { ids: &ids }).unwrap();

    let request = harness.server.requests()[3].clone();
    assert_eq!((request.method, request.path.as_str()), (Method::Delete, CIPHERS));
    let body: Value = serde_json::from_str(&request.body).unwrap();
    assert_eq!(body, json!({"ids": [LOGIN_ID]}));
    assert!(account.vault().unwrap().item(LOGIN_ID).is_none());
}

#[test]
fn a_permanent_delete_wants_personal_items_in_the_trash_and_no_more_than_the_server_takes() {
    let harness = Harness::new("write-delete-refused");
    let (active, _) = stored_login(&mut harness.remote.borrow_mut(), None);
    let mut account = logged_in_with(&harness, std::slice::from_ref(&active));
    let too_many = vec![LOGIN_ID.to_owned(); MAX_DELETED_AT_ONCE + 1];
    let cases = [
        (vec![LOGIN_ID.to_owned()], "expected an item in the trash"),
        (Vec::new(), "expected from 1 to 500 items to delete | received: 0"),
        (too_many, "expected from 1 to 500 items to delete | received: 501"),
    ];
    for (ids, expected) in cases {
        let error = account.write(VaultWrite::Delete { ids: &ids }).unwrap_err().to_string();
        assert!(error.contains(expected), "(delete): expected {expected:?} | received: {error}");
    }
    assert_eq!(harness.server.requests().len(), 3, "nothing sent after the login");
}

/// A member who may trash and restore an organization's item still cannot erase it for all.
#[test]
fn an_organization_item_is_never_deleted_for_good() {
    let harness = Harness::new("write-delete-shared");
    let may = json!({
        "edit": true,
        "viewPassword": true,
        "permissions": {"delete": true, "restore": true},
        "deletedDate": REVISION,
    });
    let (sync, _) = shared_login(&mut harness.remote.borrow_mut(), &may);
    let mut account = logged_in_to(&harness, &sync);
    check_restorable(account.vault().unwrap(), LOGIN_ID).unwrap();
    let sent = harness.server.requests().len();

    let ids = [LOGIN_ID.to_owned()];
    let error = account.write(VaultWrite::Delete { ids: &ids }).unwrap_err().to_string();

    assert!(
        error.contains("expected a personal item | received: an item of organization org-1"),
        "(delete): received: {error}"
    );
    assert_eq!(harness.server.requests().len(), sent, "(delete): expected nothing sent");
}

const IDENTITY_ID: &str = "0a1b2c3d-identity-0001";

#[test]
fn an_identity_is_created_with_its_secrets_encrypted() {
    let harness = Harness::new("write-identity");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 200, r#"{"id":"new-identity-1"}"#).expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    let item = crate::model::identity::tests::sample_identity();

    account.write(VaultWrite::CreateIdentity(&item)).unwrap();

    let request = harness.server.requests()[3].clone();
    let secrets = [
        crate::model::identity::tests::SSN,
        crate::model::identity::tests::PASSPORT,
        crate::model::identity::tests::LICENCE,
    ];
    assert_no_plaintext(&request.body, &secrets);
    assert_no_plaintext(&request.body, &["ana@example.com", "Lisbon", "Silva"]);
    let body = request.json();
    assert_eq!(body["type"], 4, "(item type): expected an identity");
    let user_key = harness.remote().user_key.duplicate();
    let item_key = crate::crypto::cipher::item_key(&user_key, body["key"].as_str()).unwrap();
    assert_eq!(text(&item_key, &body["identity"]["ssn"]), secrets[0]);
    assert_eq!(text(&item_key, &body["identity"]["postalCode"]), "1000-001");
}

#[test]
fn an_identity_update_keeps_unknown_keys_and_a_changed_value() {
    let harness = Harness::new("write-update-identity");
    let item = crate::model::identity::tests::sample_identity();
    let mut stored = {
        let remote = &mut *harness.remote.borrow_mut();
        let item_key = SymmetricKey::generate_aes256_cbc_hmac(&mut remote.rng);
        let wrapped = item_key.wrap_with(&remote.user_key, &mut remote.rng).unwrap().to_string();
        let mut body =
            crate::model::identity::encrypt_identity(&item, &item_key, &mut remote.rng).unwrap();
        body.insert("key".into(), json!(wrapped));
        Value::Object(body)
    };
    stored["id"] = json!(IDENTITY_ID);
    stored["type"] = json!(4);
    stored["revisionDate"] = json!(REVISION);
    stored["identity"]["aFieldFromTheFuture"] = json!("kept");
    let mut account = logged_in_with(&harness, std::slice::from_ref(&stored));
    let after = sync_with(&harness.remote(), std::slice::from_ref(&stored));
    harness.server.expect(Method::Put, &format!("{CIPHERS}/{IDENTITY_ID}"), 200, "{}").expect(
        Method::Get,
        SYNC,
        200,
        &after,
    );
    let mut edited = account.vault().unwrap().identity_item(IDENTITY_ID).unwrap();
    assert_eq!(edited, item, "(identity): expected all 18 fields read back as written");
    edited.email = Some("ana@work.example".into());
    edited.ssn = None;

    account.write(VaultWrite::UpdateIdentity { id: IDENTITY_ID, item: &edited }).unwrap();

    let body = harness.server.requests()[3].json();
    let identity = &body["identity"];
    assert_eq!(identity["aFieldFromTheFuture"], "kept");
    assert!(identity["ssn"].is_null(), "(ssn): expected it cleared | {identity}");
    let user_key = harness.remote().user_key.duplicate();
    let item_key = crate::crypto::cipher::item_key(&user_key, body["key"].as_str()).unwrap();
    assert_eq!(text(&item_key, &identity["email"]), "ana@work.example");
    assert_eq!(text(&item_key, &identity["licenseNumber"]), item.license_number.unwrap().as_str());
}

#[test]
fn a_refused_write_reports_the_server_and_sends_no_sync() {
    let harness = Harness::new("write-422");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 422, r#"{"message":"Invalid user cipher"}"#);
    assert_eq!(
        account.write(VaultWrite::CreateLogin(&sample_login())).unwrap_err(),
        AccountError::Api(ApiError::Rejected {
            status: 422,
            message: "Invalid user cipher".into()
        })
    );
    harness.server.assert_done();
    assert_eq!(account.status(), unlocked(false));
}

/// A sync of `base` that also holds the item of the create sent last, as the server stores
/// it: the request's own fields, under `id`.
fn sync_echoing_the_create(
    base: String,
    id: &'static str,
) -> impl Fn(&[crate::api::scripted_server::RecordedRequest]) -> String + Send + 'static {
    move |requests| {
        let sent = requests.iter().find(|request| request.path == CIPHERS).unwrap();
        let mut item = sent.json();
        item["id"] = json!(id);
        item["revisionDate"] = json!(REVISION);
        item["creationDate"] = json!(REVISION);
        item["deletedDate"] = Value::Null;
        let mut sync: Value = serde_json::from_str(&base).unwrap();
        sync["ciphers"].as_array_mut().unwrap().push(item);
        sync.to_string()
    }
}

#[test]
fn a_create_with_a_lost_answer_is_found_in_the_sync_that_follows() {
    let harness = Harness::new("write-create-lost-answer");
    let mut account = logged_in_with(&harness, &[]);
    let base = sync_with(&harness.remote(), &[]);
    harness.server.expect_failure(Method::Post, CIPHERS, TransportError::Timeout).expect_echo(
        Method::Get,
        SYNC,
        sync_echoing_the_create(base, "new-9"),
    );

    let outcome = account.write(VaultWrite::CreateLogin(&sample_login())).unwrap();

    assert_eq!(outcome.item_id, "new-9", "(lost answer): expected the item found");
    assert!(outcome.synced.is_ok(), "{:?}", outcome.synced);
    assert!(account.vault().unwrap().item("new-9").is_some());
    harness.server.assert_done();
}

#[test]
fn a_new_folder_with_a_lost_answer_is_found_in_the_sync_that_follows() {
    let harness = Harness::new("write-folder-lost-answer");
    let mut account = logged_in_with(&harness, &[]);
    let base = sync_with(&harness.remote(), &[]);
    harness.server.expect_failure(Method::Post, "/api/folders", TransportError::Timeout);
    harness.server.expect_echo(Method::Get, SYNC, move |requests| {
        let sent = requests.iter().find(|request| request.path == "/api/folders").unwrap();
        let mut sync: Value = serde_json::from_str(&base).unwrap();
        let folder = json!({"id": "folder-9", "name": sent.json()["name"]});
        sync["folders"].as_array_mut().unwrap().push(folder);
        sync.to_string()
    });

    let fetched = account.start_folder_write(FolderChange::Create { name: "Mail" }).unwrap().send();
    let outcome = account.finish_write(fetched).unwrap();

    assert_eq!(outcome.item_id, "folder-9", "(lost answer): expected the folder found");
    assert!(outcome.synced.is_ok(), "{:?}", outcome.synced);
    harness.server.assert_done();
}

#[test]
fn a_new_folder_the_server_does_not_hold_after_a_server_error_fails_with_that_error() {
    let harness = Harness::new("write-folder-not-there");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, "/api/folders", 502, "").expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );

    let fetched = account.start_folder_write(FolderChange::Create { name: "Mail" }).unwrap().send();
    let error = account.finish_write(fetched).unwrap_err();

    assert!(
        matches!(error, AccountError::Api(ApiError::Rejected { status: 502, .. })),
        "(not in the sync): expected the write's own error | received: {error}"
    );
    harness.server.assert_done();
}

#[test]
fn a_create_the_server_does_not_hold_after_a_server_error_fails_with_that_error() {
    let harness = Harness::new("write-create-not-there");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, CIPHERS, 502, "").expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );

    let error = account.write(VaultWrite::CreateLogin(&sample_login())).unwrap_err();

    assert!(
        matches!(error, AccountError::Api(ApiError::Rejected { status: 502, .. })),
        "(not in the sync): expected the write's own error | received: {error}"
    );
    harness.server.assert_done();
}

#[test]
fn a_write_with_a_lost_answer_and_no_sync_says_it_may_have_been_saved() {
    for trash in [false, true] {
        let harness = Harness::new(if trash { "write-unknown-trash" } else { "write-unknown" });
        let extra = stored_login(&mut harness.remote.borrow_mut(), None).0;
        let mut account = logged_in_with(&harness, &[extra]);
        let (method, path) = if trash {
            (Method::Put, format!("{CIPHERS}/{LOGIN_ID}/delete"))
        } else {
            (Method::Post, CIPHERS.to_owned())
        };
        harness.server.expect_failure(method, &path, TransportError::Timeout).expect_failure(
            Method::Get,
            SYNC,
            TransportError::Timeout,
        );
        let login = sample_login();
        let write = if trash {
            VaultWrite::Trash { id: LOGIN_ID }
        } else {
            VaultWrite::CreateLogin(&login)
        };

        let error = account.write(write).unwrap_err();

        assert!(
            matches!(&error, AccountError::WriteOutcomeUnknown { .. })
                && error.to_string().contains("may have been saved"),
            "(trash: {trash}): expected the outcome unknown | received: {error:?}"
        );
        harness.server.assert_done();
    }
}

/// A renewal that gets no answer says nothing about the write, which was not sent: no sync
/// looks for it, and the error does not say it may have been saved.
#[test]
fn a_renewal_with_a_lost_answer_leaves_the_write_unsent() {
    let harness = Harness::new("write-renew-timeout");
    let mut account = logged_in_with(&harness, &[]);
    harness.clock.advance(7200);
    harness.server.expect_failure(Method::Post, TOKEN, TransportError::Timeout);

    let error = account.write(VaultWrite::CreateLogin(&sample_login())).unwrap_err();

    assert_eq!(error, AccountError::Api(ApiError::Timeout), "(write): received: {error}");
    harness.server.assert_done();
}

#[test]
fn folders_are_made_renamed_and_deleted_with_their_names_encrypted() {
    let harness = Harness::new("write-folders");
    let mut account = logged_in_with(&harness, &[]);
    let sync = sync_with(&harness.remote(), &[]);
    let user_key = harness.remote().user_key.duplicate();
    let cases = [
        (FolderChange::Create { name: "Work/Mail" }, Method::Post, "/api/folders", "new-folder"),
        (
            FolderChange::Rename { id: "folder-1", name: "Work/Mail" },
            Method::Put,
            "/api/folders/folder-1",
            "folder-1",
        ),
        (
            FolderChange::Delete { id: "folder-1" },
            Method::Delete,
            "/api/folders/folder-1",
            "folder-1",
        ),
    ];
    for (change, method, path, id) in cases {
        harness.server.expect(method, path, 200, r#"{"id":"new-folder"}"#).expect(
            Method::Get,
            SYNC,
            200,
            &sync,
        );

        let fetched = account.start_folder_write(change).unwrap().send();
        let outcome = account.finish_write(fetched).unwrap();

        assert_eq!(outcome.item_id, id, "({change:?})");
        let sent = harness.server.requests();
        let body = sent[sent.len() - 2].body.clone();
        if method == Method::Delete {
            assert!(body.is_empty(), "({change:?}): expected no body | received: {body}");
        } else {
            assert_no_plaintext(&body, &["Work", "Mail"]);
            let body: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(text(&user_key, &body["name"]), "Work/Mail", "({change:?})");
        }
    }
}

#[test]
fn an_import_is_one_request_with_every_item_encrypted_and_each_folder_once() {
    let harness = Harness::new("write-import");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, "/api/ciphers/import", 200, "").expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    let login = sample_login();
    let note = crate::model::note::tests::sample_note();
    let items = [
        ImportCipher {
            write: VaultWrite::CreateLogin(&login),
            folder: Some("Imported secrets"),
            reprompt: true,
            history: &[],
        },
        ImportCipher {
            write: VaultWrite::CreateNote(&note),
            folder: Some("Imported secrets"),
            reprompt: false,
            history: &[],
        },
    ];

    account.write(VaultWrite::Import { items: &items }).unwrap();

    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(&request.body, &["Imported secrets", "network passphrase", "pin-90817"]);
    let body = request.json();
    assert_eq!(body["folders"].as_array().map(Vec::len), Some(1), "(folders): {body}");
    assert_eq!(
        body["folderRelationships"],
        json!([{"key": 0, "value": 0}, {"key": 1, "value": 0}])
    );
    assert_eq!(body["ciphers"][0]["reprompt"], 1);
    assert_eq!(
        (&body["ciphers"][1]["reprompt"], &body["ciphers"][1]["type"]),
        (&json!(0), &json!(2))
    );
    let user_key = harness.remote().user_key.duplicate();
    assert_eq!(text(&user_key, &body["folders"][0]["name"]), "Imported secrets");
    let item_key =
        crate::crypto::cipher::item_key(&user_key, body["ciphers"][1]["key"].as_str()).unwrap();
    assert_eq!(text(&item_key, &body["ciphers"][1]["notes"]), "network passphrase lives here");
}

#[test]
fn an_import_sends_the_newest_earlier_passwords_under_the_item_key() {
    let harness = Harness::new("write-import-history");
    let mut account = logged_in_with(&harness, &[]);
    harness.server.expect(Method::Post, "/api/ciphers/import", 200, "").expect(
        Method::Get,
        SYNC,
        200,
        &sync_with(&harness.remote(), &[]),
    );
    let login = sample_login();
    let passwords: Vec<String> = (1..=7).map(|number| format!("old-{number}")).collect();
    let history: Vec<PastPassword<'_>> = passwords
        .iter()
        .map(|password| PastPassword { password, used: Some("2026-01-01T00:00:00.000Z") })
        .collect();
    let items = [ImportCipher {
        write: VaultWrite::CreateLogin(&login),
        folder: None,
        reprompt: false,
        history: &history,
    }];

    account.write(VaultWrite::Import { items: &items }).unwrap();

    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(&request.body, &["old-"]);
    let cipher = request.json()["ciphers"][0].clone();
    let user_key = harness.remote().user_key.duplicate();
    let key = crate::crypto::cipher::item_key(&user_key, cipher["key"].as_str()).unwrap();
    let sent: Vec<String> = cipher["passwordHistory"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| text(&key, &entry["password"]))
        .collect();
    assert_eq!(sent, ["old-7", "old-6", "old-5", "old-4", "old-3"]);
}

#[test]
fn an_import_of_nothing_is_refused_before_anything_is_sent() {
    let harness = Harness::new("write-import-nothing");
    let mut account = logged_in_with(&harness, &[]);
    let before = harness.server.requests().len();

    let error = account.write(VaultWrite::Import { items: &[] }).unwrap_err();

    assert!(error.to_string().contains("items to import"), "{error}");
    assert_eq!(harness.server.requests().len(), before);
}

#[test]
fn a_folder_write_without_a_name_or_a_folder_is_refused_before_sending() {
    let harness = Harness::new("write-folders-refused");
    let mut account = logged_in_with(&harness, &[]);
    let sent = harness.server.requests().len();

    for change in [
        FolderChange::Create { name: " " },
        FolderChange::Rename { id: "folder-1", name: "" },
        FolderChange::Rename { id: "folder-9", name: "Home" },
        FolderChange::Delete { id: "folder-9" },
    ] {
        let refused = account.start_folder_write(change).map(|_| ()).unwrap_err();
        assert!(matches!(refused, AccountError::WriteRefused { .. }), "({change:?}): {refused}");
    }

    assert_eq!(harness.server.requests().len(), sent);
}

/// The organization of the shared items below.
const ORGANIZATION: &str = "org-1";

/// A login of [`ORGANIZATION`] under its own item key, wrapped by the organization key, with
/// what the server says this member may do; and the sync that holds it and that key.
fn shared_login(remote: &mut ServerAccount, may: &Value) -> (String, SymmetricKey) {
    let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut remote.rng);
    let (mut item, item_key) = stored_login(remote, Some(ORGANIZATION));
    item["key"] =
        json!(item_key.wrap_with(&organization_key, &mut remote.rng).unwrap().to_string());
    item["collectionIds"] = json!(["col-1"]);
    for (name, value) in may.as_object().unwrap() {
        item[name] = value.clone();
    }
    let wrapped = encrypt_to_test_private_key(organization_key.expose_for_tests(), &mut remote.rng);
    let mut sync: Value = serde_json::from_str(&sync_with(remote, &[item])).unwrap();
    sync["profile"]["organizations"] =
        json!([{"id": ORGANIZATION, "name": "Acme", "key": wrapped}]);
    (sync.to_string(), item_key)
}

fn logged_in_to<'a>(harness: &'a Harness, sync: &str) -> TestAccount<'a> {
    harness
        .server
        .expect(Method::Post, PRELOGIN, 200, &harness.remote().prelogin())
        .expect(Method::Post, TOKEN, 200, &tokens("access-1", Some("refresh-1")))
        .expect(Method::Get, SYNC, 200, sync);
    let mut account = harness.open();
    account.login_with_password(EMAIL, PASSWORD, None, FIRST_LOGIN).unwrap();
    account
}

/// A sync of [`ORGANIZATION`] with a collection of each kind of access, and one of an
/// organization this account holds no key of. Returns it with the organization key.
fn organization_with_collections(remote: &mut ServerAccount) -> (String, SymmetricKey) {
    let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut remote.rng);
    let wrapped = encrypt_to_test_private_key(organization_key.expose_for_tests(), &mut remote.rng);
    let mut name = |text: &str| encrypt_field(&organization_key, text, &mut remote.rng).unwrap();
    let collections = json!([
        {"id": "col-1", "organizationId": ORGANIZATION, "name": name("Shared"), "readOnly": false},
        {"id": "col-2", "organizationId": ORGANIZATION, "name": name("Ops"), "readOnly": false},
        {"id": "col-read", "organizationId": ORGANIZATION, "name": name("Seen"), "readOnly": true},
        {"id": "col-unsent", "organizationId": ORGANIZATION, "name": name("Unsaid")},
        {"id": "col-elsewhere", "organizationId": "org-2", "name": null, "readOnly": false},
    ]);
    let mut sync: Value = serde_json::from_str(&sync_with(remote, &[])).unwrap();
    sync["profile"]["organizations"] =
        json!([{"id": ORGANIZATION, "name": "Acme", "key": wrapped}]);
    sync["collections"] = collections;
    (sync.to_string(), organization_key)
}

#[test]
fn a_shared_item_is_created_in_collections_under_the_organizations_key() {
    let harness = Harness::new("write-shared-create");
    let (sync, organization_key) = organization_with_collections(&mut harness.remote.borrow_mut());
    let mut account = logged_in_to(&harness, &sync);
    let writable: Vec<(&str, bool)> = account
        .vault()
        .unwrap()
        .collections()
        .iter()
        .map(|collection| (collection.id.as_str(), collection.writable))
        .collect();
    assert_eq!(
        writable,
        [
            ("col-1", true),
            ("col-2", true),
            ("col-read", false),
            ("col-unsent", false),
            ("col-elsewhere", true),
        ],
        "(collections): expected only the ones sent as not read-only writable"
    );
    harness
        .server
        .expect(Method::Post, "/api/ciphers/create", 200, &json!({"id": "new-1"}).to_string())
        .expect(Method::Get, SYNC, 200, &sync);
    let item = sample_login();
    let collections = ["col-1".to_owned(), "col-2".to_owned()];

    let outcome = account
        .write(VaultWrite::CreateShared {
            content: ItemContent::Login(&item),
            organization_id: ORGANIZATION,
            collection_ids: &collections,
        })
        .unwrap();

    assert_eq!(outcome.item_id, "new-1");
    harness.server.assert_done();
    let request = harness.server.requests()[3].clone();
    assert_no_plaintext(&request.body, &["Mail account", "ana.user", "hunter2-secret"]);
    let body = request.json();
    assert_eq!(body["collectionIds"], json!(["col-1", "col-2"]));
    let cipher = &body["cipher"];
    assert_eq!(cipher["organizationId"], ORGANIZATION);
    assert_eq!(cipher["encryptedFor"], "user-1");
    let item_key =
        crate::crypto::cipher::item_key(&organization_key, cipher["key"].as_str()).unwrap();
    assert!(item_key.is_item_key(), "(shared create): expected an item key of its own");
    assert_eq!(text(&item_key, &cipher["name"]), "Mail account");
    assert_eq!(text(&item_key, &cipher["login"]["password"]), "hunter2-secret");
    let user_key = harness.remote().user_key.duplicate();
    assert!(
        crate::crypto::cipher::item_key(&user_key, cipher["key"].as_str()).is_err(),
        "(shared create): expected the item key closed to the user key"
    );
}

#[test]
fn a_collection_this_account_may_not_add_to_is_refused_before_sending() {
    let harness = Harness::new("write-shared-refused");
    let (sync, _) = organization_with_collections(&mut harness.remote.borrow_mut());
    let mut account = logged_in_to(&harness, &sync);
    let item = sample_login();
    let cases: [(&str, &[&str], &str); 6] = [
        (ORGANIZATION, &[], "received: none"),
        (ORGANIZATION, &["col-read"], "which it may only read"),
        (ORGANIZATION, &["col-unsent"], "which it may only read"),
        (ORGANIZATION, &["col-1", "col-read"], "which it may only read"),
        (ORGANIZATION, &["col-elsewhere"], "expected a collection of organization org-1"),
        ("org-2", &["col-elsewhere"], "org-2"),
    ];
    for (organization_id, collections, expected) in cases {
        let collection_ids: Vec<String> = collections.iter().map(|&id| id.to_owned()).collect();
        let error = account
            .write(VaultWrite::CreateShared {
                content: ItemContent::Login(&item),
                organization_id,
                collection_ids: &collection_ids,
            })
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(expected),
            "({collections:?}): expected {expected:?} | received: {error}"
        );
    }
    assert_eq!(harness.server.requests().len(), 3, "(refused): expected nothing sent");
}

#[test]
fn a_shared_create_with_a_lost_answer_is_found_in_the_sync_that_follows() {
    let harness = Harness::new("write-shared-lost-answer");
    let (sync, _) = organization_with_collections(&mut harness.remote.borrow_mut());
    let mut account = logged_in_to(&harness, &sync);
    harness.server.expect_failure(Method::Post, "/api/ciphers/create", TransportError::Timeout);
    harness.server.expect_echo(Method::Get, SYNC, move |requests| {
        let sent = requests.iter().find(|request| request.path == "/api/ciphers/create").unwrap();
        let mut made = sent.json()["cipher"].clone();
        made["id"] = json!("new-9");
        let mut sync: Value = serde_json::from_str(&sync).unwrap();
        sync["ciphers"].as_array_mut().unwrap().push(made);
        sync.to_string()
    });
    let collections = ["col-1".to_owned()];

    let outcome = account
        .write(VaultWrite::CreateShared {
            content: ItemContent::Login(&sample_login()),
            organization_id: ORGANIZATION,
            collection_ids: &collections,
        })
        .unwrap();

    assert_eq!(outcome.item_id, "new-9", "(lost answer): expected the item found");
    harness.server.assert_done();
}

#[test]
fn an_organization_login_is_edited_as_the_organizations() {
    let harness = Harness::new("write-shared-edit");
    let may = json!({"edit": true, "viewPassword": true, "permissions": {"delete": true}});
    let (sync, item_key) = shared_login(&mut harness.remote.borrow_mut(), &may);
    let mut account = logged_in_to(&harness, &sync);
    let vault = account.vault().unwrap();
    assert_eq!(vault.organization_name(ORGANIZATION), Some("Acme"));
    let mut login = vault.login_item(LOGIN_ID).unwrap();
    login.password = Some(Zeroizing::new("rotated".to_owned()));

    harness.server.expect(Method::Put, &format!("/api/ciphers/{LOGIN_ID}"), 200, "{}").expect(
        Method::Get,
        SYNC,
        200,
        &sync,
    );
    account.write(VaultWrite::UpdateLogin { id: LOGIN_ID, item: &login }).unwrap();

    let sent = harness.server.requests();
    let body: Value = serde_json::from_str(&sent[sent.len() - 2].body).unwrap();
    assert_eq!(body["organizationId"], ORGANIZATION, "(shared edit): kept its organization");
    assert_eq!(text(&item_key, &body["login"]["password"]), "rotated");
    assert_eq!(body["login"]["aFieldFromTheFuture"], json!({"kept": 1}));
    assert!(body.get("collectionIds").is_none(), "(shared edit): collections are the server's");
}

#[test]
fn what_an_organization_item_allows_is_what_the_server_sent_with_it() {
    let may = |edit: bool, view: bool, delete: bool, restore: bool| {
        json!({
            "edit": edit,
            "viewPassword": view,
            "permissions": {"delete": delete, "restore": restore},
        })
    };
    let cases = [
        // (what the server sent, may edit, may trash, may restore)
        (may(true, true, true, true), true, true, true),
        (may(false, true, false, false), false, false, false),
        // "Edit, except passwords": the official clients let such a member delete.
        (may(true, false, true, true), false, true, true),
        // Deletion limited to managers.
        (may(true, true, false, false), true, false, false),
        // The two rights are read one by one.
        (may(true, true, false, true), true, false, true),
        // A server that says nothing gives nothing.
        (json!({}), false, false, false),
    ];
    for (may, edits, trashes, restores) in cases {
        for in_the_trash in [false, true] {
            let harness = Harness::new("write-shared-permissions");
            let mut item = may.clone();
            if in_the_trash {
                item["deletedDate"] = json!(REVISION);
            }
            let (sync, _) = shared_login(&mut harness.remote.borrow_mut(), &item);
            let account = logged_in_to(&harness, &sync);
            let vault = account.vault().unwrap();
            let allowed = [
                ("edit", check_editable(vault, LOGIN_ID).is_ok(), edits && !in_the_trash),
                ("trash", check_trashable(vault, LOGIN_ID).is_ok(), trashes && !in_the_trash),
                ("restore", check_restorable(vault, LOGIN_ID).is_ok(), restores && in_the_trash),
            ];
            for (change, allowed, expected) in allowed {
                assert_eq!(
                    allowed, expected,
                    "({change} with {item}): expected allowed = {expected}"
                );
            }
        }
    }
}
