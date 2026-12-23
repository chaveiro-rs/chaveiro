// SPDX-License-Identifier: GPL-3.0-or-later

//! Serde shapes of the sync response, read after
//! [`crate::api::camel_case_keys`] so PascalCase and camelCase servers read alike.
//! Unknown fields are ignored; `null` reads as absent or empty everywhere.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::crypto::CryptoError;
use crate::crypto::cipher::decrypt_field;
use crate::crypto::kdf::Kdf;
use crate::crypto::keys::SymmetricKey;
use crate::crypto::unlock::WrappedAccountKeys;

/// Reads `null` as the type's default (an empty list, `false`).
fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Reads an integer sent as a number or as a numeric string.
fn lenient_int<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(Value::Number(number)) => number.as_i64(),
        Some(Value::String(text)) => text.trim().parse().ok(),
        _ => None,
    })
}

/// The parts of `GET /api/sync` this client reads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SyncResponse {
    pub(crate) profile: Profile,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) folders: Vec<FolderWire>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) collections: Vec<CollectionWire>,
    /// Items stay as JSON until each is read on its own, so one item the client cannot
    /// read does not fail the sync.
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) ciphers: Vec<Value>,
    #[serde(default)]
    pub(crate) user_decryption: Option<UserDecryption>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) security_stamp: Option<String>,
    /// Legacy place of the master-key-wrapped user key.
    #[serde(default)]
    pub(crate) key: Option<String>,
    /// Legacy place of the wrapped private key.
    #[serde(default)]
    pub(crate) private_key: Option<String>,
    #[serde(default)]
    pub(crate) account_keys: Option<AccountKeys>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) organizations: Vec<OrganizationWire>,
}

/// The account keys of the sync profile. The server also sends the public key and the
/// verifying key in plain, unsigned fields (`publicKey`, `verifyingKey`). They are not
/// read on purpose: the client trusts only the signed public key and the verifying key it
/// derives from the signing key, both checked at unlock, and has no use for the copies.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccountKeys {
    #[serde(default)]
    pub(crate) public_key_encryption_key_pair: Option<PublicKeyPair>,
    #[serde(default)]
    pub(crate) signature_key_pair: Option<SignatureKeyPair>,
    #[serde(default)]
    pub(crate) security_state: Option<SecurityState>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicKeyPair {
    #[serde(default)]
    pub(crate) wrapped_private_key: Option<String>,
    #[serde(default)]
    pub(crate) signed_public_key: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignatureKeyPair {
    #[serde(default)]
    pub(crate) wrapped_signing_key: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecurityState {
    #[serde(default)]
    pub(crate) security_state: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UserDecryption {
    #[serde(default)]
    pub(crate) master_password_unlock: Option<MasterPasswordUnlockWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MasterPasswordUnlockWire {
    pub(crate) kdf: KdfRecord,
    #[serde(default)]
    pub(crate) salt: Option<String>,
    // Servers send the same value under either name.
    #[serde(default)]
    pub(crate) master_key_encrypted_user_key: Option<String>,
    #[serde(default)]
    pub(crate) master_key_wrapped_user_key: Option<String>,
}

/// KDF settings as on the wire, and as kept in the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KdfRecord {
    pub(crate) kdf_type: i64,
    pub(crate) iterations: u32,
    #[serde(default)]
    pub(crate) memory: Option<u32>,
    #[serde(default)]
    pub(crate) parallelism: Option<u32>,
}

impl KdfRecord {
    /// The validated settings.
    pub(crate) fn to_kdf(self) -> Result<Kdf, CryptoError> {
        Kdf::from_wire(self.kdf_type, self.iterations, self.memory, self.parallelism)
    }

    /// The record of `kdf`.
    pub(crate) fn from_kdf(kdf: Kdf) -> Self {
        match kdf {
            Kdf::Pbkdf2 { iterations } => {
                Self { kdf_type: 0, iterations, memory: None, parallelism: None }
            }
            Kdf::Argon2id { iterations, memory_mib, parallelism } => Self {
                kdf_type: 1,
                iterations,
                memory: Some(memory_mib),
                parallelism: Some(parallelism),
            },
        }
    }
}

/// The wrapped account keys, owned, as kept in the cache.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccountKeyRecord {
    pub(crate) wrapped_private_key: Option<String>,
    pub(crate) wrapped_signing_key: Option<String>,
    pub(crate) signed_public_key: Option<String>,
    pub(crate) security_state: Option<String>,
}

impl AccountKeyRecord {
    /// The record as the unlock functions take it.
    pub(crate) fn as_wrapped(&self) -> WrappedAccountKeys<'_> {
        WrappedAccountKeys {
            wrapped_private_key: self.wrapped_private_key.as_deref(),
            wrapped_signing_key: self.wrapped_signing_key.as_deref(),
            signed_public_key: self.signed_public_key.as_deref(),
            security_state: self.security_state.as_deref(),
        }
    }
}

impl Profile {
    /// The wrapped account keys, from `accountKeys` or the legacy `privateKey`.
    pub(crate) fn account_key_record(&self) -> AccountKeyRecord {
        let keys = self.account_keys.as_ref();
        let pair = keys.and_then(|keys| keys.public_key_encryption_key_pair.as_ref());
        AccountKeyRecord {
            wrapped_private_key: pair
                .and_then(|pair| pair.wrapped_private_key.clone())
                .or_else(|| self.private_key.clone()),
            wrapped_signing_key: keys
                .and_then(|keys| keys.signature_key_pair.as_ref())
                .and_then(|pair| pair.wrapped_signing_key.clone()),
            signed_public_key: pair.and_then(|pair| pair.signed_public_key.clone()),
            security_state: keys
                .and_then(|keys| keys.security_state.as_ref())
                .and_then(|state| state.security_state.clone()),
        }
    }
}

impl SyncResponse {
    /// KDF, salt and master-key-wrapped user key from `userDecryption`, when the server
    /// sends them. The salt falls back to the email.
    pub(crate) fn master_password_unlock(&self) -> Option<(KdfRecord, String, String)> {
        let unlock = self.user_decryption.as_ref()?.master_password_unlock.as_ref()?;
        let wrapped = unlock
            .master_key_encrypted_user_key
            .clone()
            .or_else(|| unlock.master_key_wrapped_user_key.clone())
            .or_else(|| self.profile.key.clone())?;
        let salt = unlock.salt.clone().unwrap_or_else(|| self.profile.email.clone());
        Some((unlock.kdf, salt, wrapped))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OrganizationWire {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
    /// The organization key, RSA-encrypted to this account; null until the membership is
    /// confirmed.
    #[serde(default)]
    pub(crate) key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FolderWire {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CollectionWire {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) organization_id: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    /// When set, shown instead of the decrypted name.
    #[serde(default)]
    pub(crate) default_user_collection_email: Option<String>,
    /// Whether this member may only read it. `None` when the server did not say.
    #[serde(default)]
    pub(crate) read_only: Option<bool>,
}

/// One item of the sync response.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CipherWire {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) organization_id: Option<String>,
    #[serde(default)]
    pub(crate) folder_id: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "lenient_int")]
    pub(crate) item_type: Option<i64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) notes: Option<String>,
    /// The item key wrapped by the owner key.
    #[serde(default)]
    pub(crate) key: Option<String>,
    /// A sealed blob as a JSON string, or absent. Older servers sent an object here.
    #[serde(default)]
    pub(crate) data: Option<Value>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) favorite: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) collection_ids: Vec<String>,
    #[serde(default)]
    pub(crate) revision_date: Option<String>,
    #[serde(default)]
    pub(crate) deleted_date: Option<String>,
    #[serde(default)]
    pub(crate) archived_date: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) fields: Vec<FieldWire<String>>,
    #[serde(default)]
    pub(crate) login: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) card: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) identity: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) ssh_key: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) bank_account: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) drivers_license: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) passport: Option<TypeFields<String>>,
}

impl CipherWire {
    /// `data` when it holds a sealed blob.
    pub(crate) fn sealed_blob(&self) -> Option<&str> {
        match &self.data {
            Some(Value::String(text)) if crate::crypto::cipher::is_sealed_blob(text) => Some(text),
            _ => None,
        }
    }
}

/// The value of one item field: an EncString (`String`) in field-level items, or the
/// decrypted text ([`SecretText`]) inside a sealed blob.
pub(crate) trait FieldText: Default {
    /// The plaintext, decrypting with `key` when needed.
    fn text(&self, key: &SymmetricKey) -> Result<Zeroizing<String>, CryptoError>;
    /// True when there is nothing in it.
    fn is_blank(&self) -> bool;
}

impl FieldText for String {
    fn text(&self, key: &SymmetricKey) -> Result<Zeroizing<String>, CryptoError> {
        decrypt_field(key, self)
    }

    fn is_blank(&self) -> bool {
        self.is_empty()
    }
}

/// Decrypted text from a sealed blob. The string kept here is wiped on drop; `serde_json`
/// reads text with escape sequences through a scratch buffer of its own, which is not
/// wiped, so such a field can leave a copy in freed memory.
#[derive(Default, Deserialize)]
#[serde(transparent)]
pub(crate) struct SecretText(Zeroizing<String>);

impl FieldText for SecretText {
    fn text(&self, _key: &SymmetricKey) -> Result<Zeroizing<String>, CryptoError> {
        Ok(Zeroizing::new(String::from(self.0.as_str())))
    }

    fn is_blank(&self) -> bool {
        self.0.is_empty()
    }
}

/// The per-type fields this client reads, as one flat struct: legacy items keep them in
/// `login`, `card`, … and blobs in `typeData`, with the same names except the SSH
/// fingerprint (`keyFingerprint` in legacy items).
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "S: Deserialize<'de>"))]
pub(crate) struct TypeFields<S> {
    pub(crate) username: Option<S>,
    pub(crate) password: Option<S>,
    pub(crate) totp: Option<S>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) uris: Vec<UriFields<S>>,
    pub(crate) cardholder_name: Option<S>,
    pub(crate) brand: Option<S>,
    pub(crate) number: Option<S>,
    pub(crate) exp_month: Option<S>,
    pub(crate) exp_year: Option<S>,
    pub(crate) code: Option<S>,
    pub(crate) title: Option<S>,
    pub(crate) first_name: Option<S>,
    pub(crate) middle_name: Option<S>,
    pub(crate) last_name: Option<S>,
    pub(crate) address1: Option<S>,
    pub(crate) address2: Option<S>,
    pub(crate) address3: Option<S>,
    pub(crate) city: Option<S>,
    pub(crate) state: Option<S>,
    pub(crate) postal_code: Option<S>,
    pub(crate) country: Option<S>,
    pub(crate) company: Option<S>,
    pub(crate) email: Option<S>,
    pub(crate) phone: Option<S>,
    pub(crate) surname: Option<S>,
    pub(crate) given_name: Option<S>,
    pub(crate) ssn: Option<S>,
    pub(crate) passport_number: Option<S>,
    pub(crate) license_number: Option<S>,
    pub(crate) bank_name: Option<S>,
    pub(crate) account_number: Option<S>,
    pub(crate) pin: Option<S>,
    pub(crate) private_key: Option<S>,
    pub(crate) public_key: Option<S>,
    #[serde(alias = "keyFingerprint")]
    pub(crate) fingerprint: Option<S>,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "S: Deserialize<'de>"))]
pub(crate) struct UriFields<S> {
    pub(crate) uri: Option<S>,
    /// How a client matches the URI; `None` for the user's default.
    #[serde(rename = "match", default, deserialize_with = "lenient_int")]
    pub(crate) match_type: Option<i64>,
}

/// A custom field.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "S: Deserialize<'de>"))]
pub(crate) struct FieldWire<S> {
    #[serde(rename = "type", default, deserialize_with = "lenient_int")]
    pub(crate) kind: Option<i64>,
    pub(crate) name: Option<S>,
    pub(crate) value: Option<S>,
    /// The item field a linked field (type 3) shows, e.g. 100 for the username.
    #[serde(default, deserialize_with = "lenient_int")]
    pub(crate) linked_id: Option<i64>,
}

/// The content of a sealed blob (`CipherBlobV1`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BlobCipher {
    pub(crate) name: Option<SecretText>,
    pub(crate) notes: Option<SecretText>,
    #[serde(default)]
    pub(crate) type_data: Option<TypeFields<SecretText>>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) fields: Vec<FieldWire<SecretText>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nulls_and_numeric_strings_read_leniently() {
        let cipher: CipherWire = serde_json::from_str(
            r#"{"id":"c1","type":"5","favorite":null,"collectionIds":null,"fields":null,"sshKey":{"privateKey":"2.a","keyFingerprint":"2.f","uris":null}}"#,
        )
        .unwrap();
        assert_eq!(cipher.item_type, Some(5));
        assert!(!cipher.favorite);
        assert!(cipher.collection_ids.is_empty() && cipher.fields.is_empty());
        assert!(cipher.sealed_blob().is_none());
        let ssh = cipher.ssh_key.unwrap();
        assert_eq!(ssh.fingerprint.as_deref(), Some("2.f"));
        assert!(ssh.uris.is_empty());
    }

    #[test]
    fn sealed_blobs_are_recognised_only_as_strings() {
        let blob: CipherWire =
            serde_json::from_str(r#"{"id":"c","data":"{\"format_version\":1}"}"#).unwrap();
        assert_eq!(blob.sealed_blob(), Some(r#"{"format_version":1}"#));
        let object: CipherWire =
            serde_json::from_str(r#"{"id":"c","data":{"format_version":1}}"#).unwrap();
        assert!(object.sealed_blob().is_none());
    }

    #[test]
    fn null_lists_in_the_sync_response_read_as_empty() {
        let sync: SyncResponse = serde_json::from_str(
            r#"{"profile":{"organizations":null},"folders":null,"collections":null,"ciphers":null}"#,
        )
        .unwrap();
        assert!(sync.profile.organizations.is_empty() && sync.ciphers.is_empty());
        assert!(sync.folders.is_empty() && sync.collections.is_empty());
    }

    #[test]
    fn unlock_fields_prefer_user_decryption_and_fall_back_to_the_email() {
        let sync: SyncResponse = serde_json::from_str(
            r#"{"profile":{"id":"u","email":"a@b.c","key":"2.legacy"},"userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":5000,"memory":null,"parallelism":null},"salt":null,"masterKeyWrappedUserKey":"2.wrapped"}}}"#,
        )
        .unwrap();
        let (kdf, salt, wrapped) = sync.master_password_unlock().unwrap();
        assert_eq!(kdf.to_kdf().unwrap(), Kdf::Pbkdf2 { iterations: 5000 });
        assert_eq!(KdfRecord::from_kdf(Kdf::Pbkdf2 { iterations: 5000 }), kdf);
        assert_eq!((salt.as_str(), wrapped.as_str()), ("a@b.c", "2.wrapped"));

        let legacy: SyncResponse =
            serde_json::from_str(r#"{"profile":{"id":"u","privateKey":"2.p"}}"#).unwrap();
        assert!(legacy.master_password_unlock().is_none());
        assert_eq!(legacy.profile.account_key_record().wrapped_private_key.as_deref(), Some("2.p"));
    }

    #[test]
    fn account_keys_read_from_the_nested_objects() {
        let profile: Profile = serde_json::from_str(
            r#"{"id":"u","privateKey":"2.old","accountKeys":{"publicKeyEncryptionKeyPair":{"wrappedPrivateKey":"7.p","signedPublicKey":"s"},"signatureKeyPair":{"wrappedSigningKey":"7.k"},"securityState":{"securityState":"st"}}}"#,
        )
        .unwrap();
        let record = profile.account_key_record();
        assert_eq!(
            record,
            AccountKeyRecord {
                wrapped_private_key: Some("7.p".into()),
                wrapped_signing_key: Some("7.k".into()),
                signed_public_key: Some("s".into()),
                security_state: Some("st".into()),
            }
        );
        assert_eq!(record.as_wrapped().wrapped_signing_key, Some("7.k"));
    }
}
