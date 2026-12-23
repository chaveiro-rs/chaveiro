// SPDX-License-Identifier: GPL-3.0-or-later

//! Seeds an organization with one collection in a real Vaultwarden: its owner, members with
//! the rights a test gives them, and items in the collection. Included next to `seed.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup: a failure should stop the test with its message"
)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_vault::account::system_rng;
use chaveiro_vault::api::Method;
use chaveiro_vault::crypto::cipher::encrypt_field;
use chaveiro_vault::crypto::keys::SymmetricKey;
use chaveiro_vault::crypto::{ContentFormat, EncString};
use rsa::pkcs8::DecodePublicKey;
use serde_json::{Value, json};

use super::seed::{Seeded, call_ok, field, rsa_key};

/// An organization and its one collection.
pub(crate) struct Organization {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) key: SymmetricKey,
    collection_id: String,
    /// The organization key encrypted to the test accounts' public key, which they share.
    wrapped_key: String,
}

impl Organization {
    /// Creates the organization `name` owned by `owner`.
    pub(crate) fn create(owner: &Seeded, name: &str) -> Self {
        let mut rng = system_rng();
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let (private_der, public_b64) = rsa_key();
        let public =
            rsa::PublicKey::from_public_key_der(&STANDARD.decode(public_b64).unwrap()).unwrap();
        let sealed =
            public.encrypt(&mut rng, rsa::Oaep::<sha1::Sha1>::new(), &key.to_bytes()).unwrap();
        let wrapped_key = format!("4.{}", STANDARD.encode(sealed));
        let private =
            EncString::encrypt(&key, private_der, ContentFormat::OctetStream, &mut rng).unwrap();
        let body = json!({
            "name": name,
            "billingEmail": owner.email,
            "collectionName": encrypt_field(&key, "Shared", &mut rng).unwrap(),
            "key": wrapped_key,
            "keys": {"publicKey": public_b64, "encryptedPrivateKey": private.to_string()},
            "planType": 0,
        });
        let token = Some(owner.access_token.as_str());
        let created = call_ok(&owner.url, Method::Post, "/api/organizations", token, &body);
        let id = field(&created, "id").as_str().unwrap().to_owned();
        let collections = call_ok(
            &owner.url,
            Method::Get,
            &format!("/api/organizations/{id}/collections"),
            token,
            &Value::Null,
        );
        let collection_id =
            field(&field(&collections, "data")[0], "id").as_str().unwrap().to_owned();
        Self { id, name: name.to_owned(), key, collection_id, wrapped_key }
    }

    /// Makes `member` a confirmed user of the collection, with these restrictions.
    pub(crate) fn add_member(
        &self,
        owner: &Seeded,
        member: &Seeded,
        read_only: bool,
        hide_passwords: bool,
    ) {
        let token = Some(owner.access_token.as_str());
        let users = format!("/api/organizations/{}/users", self.id);
        let invite = json!({
            "emails": [member.email],
            "type": 2,
            "collections": [{
                "id": self.collection_id,
                "readOnly": read_only,
                "hidePasswords": hide_passwords,
                "manage": false,
            }],
            "groups": [],
            "accessAll": false,
            "permissions": {},
        });
        call_ok(&owner.url, Method::Post, &format!("{users}/invite"), token, &invite);
        let listed = call_ok(&owner.url, Method::Get, &users, token, &Value::Null);
        let membership = field(&listed, "data")
            .as_array()
            .unwrap()
            .iter()
            .find(|user| field(user, "email").as_str() == Some(member.email.as_str()))
            .map(|user| field(user, "id").as_str().unwrap().to_owned())
            .unwrap();
        call_ok(
            &owner.url,
            Method::Post,
            &format!("{users}/{membership}/confirm"),
            token,
            &json!({"key": self.wrapped_key}),
        );
    }

    /// Creates a login in the collection, under its own item key when `item_key` is given,
    /// else under the organization key. Returns its id.
    pub(crate) fn create_login(
        &self,
        owner: &Seeded,
        name: &str,
        password: &str,
        item_key: Option<&SymmetricKey>,
    ) -> String {
        let mut rng = system_rng();
        let key = item_key.unwrap_or(&self.key);
        let mut encrypt = |text: &str| encrypt_field(key, text, &mut rng).unwrap();
        let cipher = json!({
            "type": 1,
            "organizationId": self.id,
            "name": encrypt(name),
            "login": {"username": encrypt("shared"), "password": encrypt(password)},
            "key": item_key.map(|item| {
                item.wrap_with(&self.key, &mut system_rng()).unwrap().to_string()
            }),
            "favorite": false,
            "reprompt": 0,
            "encryptedFor": owner.user_id,
        });
        let created = call_ok(
            &owner.url,
            Method::Post,
            "/api/ciphers/create",
            Some(&owner.access_token),
            &json!({"cipher": cipher, "collectionIds": [self.collection_id]}),
        );
        field(&created, "id").as_str().unwrap().to_owned()
    }
}
