// SPDX-License-Identifier: GPL-3.0-or-later

//! Writers the library does not need but its tests do: sealed blobs, signing keys and the
//! objects they sign, RSA-encrypted organization keys and whole test accounts. They are built from
//! the crate's own primitives so fixtures for both item formats can be made in tests.

use rand_core::CryptoRng;
use rsa::pkcs8::DecodePrivateKey;
use serde_json::Value;

use super::cbor::write;
use super::cose::{enc_structure, encode_encrypt0};
use super::encoding::{b64_decode, b64_encode};
use super::keys::{SymmetricAlgorithm, SymmetricKey};
use super::primitives::{aes256_gcm_encrypt, pad_to_minimum};
use super::signing::sig_structure;
use super::test_vectors::v2;
use super::unlock::{UnlockedAccount, WrappedAccountKeys, unlock_with_user_key};
use super::{ContentFormat, EncString};

/// The bytes `text` spells in hexadecimal digits, with any white space between them.
pub(crate) fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u32> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| {
            c.to_digit(16)
                .unwrap_or_else(|| panic!("(hex {text:?}): expected digits | received: {c:?}"))
        })
        .collect();
    let (pairs, rest) = digits.as_chunks();
    assert!(rest.is_empty(), "(hex {text:?}): expected an even number of digits");
    pairs.iter().map(|[high, low]| u8::try_from(high * 16 + low).unwrap()).collect()
}

/// An ML-DSA-44 signing key built from a fixed seed, writing what the SDK writes: the
/// wrapped COSE_Key and signed objects. Signatures are deterministic, so every run makes
/// the same bytes.
pub(crate) struct TestSigningKey {
    seed: [u8; 32],
    id: [u8; 16],
}

impl TestSigningKey {
    /// A key whose seed bytes and id bytes are all `byte`.
    pub(crate) fn new(byte: u8) -> Self {
        Self { seed: [byte; 32], id: [byte; 16] }
    }

    /// The same key material under another key id.
    pub(crate) fn with_id(byte: u8, id: [u8; 16]) -> Self {
        Self { seed: [byte; 32], id }
    }

    pub(crate) fn id(&self) -> [u8; 16] {
        self.id
    }

    fn expanded(&self) -> ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44> {
        ml_dsa::ExpandedSigningKey::from_seed(&ml_dsa::B32::from(self.seed))
    }

    /// The encoded verifying key.
    pub(crate) fn verifying_key_bytes(&self) -> Vec<u8> {
        self.expanded().verifying_key().encode().to_vec()
    }

    /// The signing key COSE_Key in the SDK's label order: kty, kid, alg, key_ops, pub, priv.
    pub(crate) fn cose_key(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write::map(&mut out, 6);
        write::int(&mut out, 1);
        write::int(&mut out, 7);
        write::int(&mut out, 2);
        write::bytes(&mut out, &self.id);
        write::int(&mut out, 3);
        write::int(&mut out, -48);
        write::int(&mut out, 4);
        write::array(&mut out, 1);
        write::int(&mut out, 1);
        write::int(&mut out, -1);
        write::bytes(&mut out, &self.verifying_key_bytes());
        write::int(&mut out, -2);
        write::bytes(&mut out, &self.seed);
        out
    }

    /// The COSE_Key wrapped under `user_key`, as `signatureKeyPair.wrappedSigningKey`.
    pub(crate) fn wrapped(&self, user_key: &SymmetricKey, rng: &mut impl CryptoRng) -> String {
        EncString::encrypt(user_key, &self.cose_key(), ContentFormat::CoseKey, rng)
            .unwrap()
            .to_string()
    }

    /// The protected header `{1: -48, 3: 60, 4: kid, -80000: namespace}`.
    pub(crate) fn protected_header(&self, namespace: i64) -> Vec<u8> {
        let mut out = Vec::new();
        write::map(&mut out, 4);
        write::int(&mut out, 1);
        write::int(&mut out, -48);
        write::int(&mut out, 3);
        write::int(&mut out, 60);
        write::int(&mut out, 4);
        write::bytes(&mut out, &self.id);
        write::int(&mut out, -80_000);
        write::int(&mut out, namespace);
        out
    }

    /// The ML-DSA-44 signature over the `Sig_structure` of `protected` and `payload`.
    pub(crate) fn signature(&self, protected: &[u8], payload: &[u8]) -> Vec<u8> {
        let message = sig_structure(protected, payload);
        self.expanded().sign_deterministic(&message, &[]).unwrap().encode().to_vec()
    }

    /// A COSE_Sign1 over `payload` in `namespace`, as raw bytes.
    pub(crate) fn sign_raw(&self, namespace: i64, payload: &[u8]) -> Vec<u8> {
        let protected = self.protected_header(namespace);
        let signature = self.signature(&protected, payload);
        encode_sign1(&protected, payload, &signature)
    }

    /// A public-key ownership claim over `spki_der`, base64 as the server sends it.
    pub(crate) fn sign_public_key(&self, spki_der: &[u8]) -> String {
        b64_encode(&self.sign_raw(1, &public_key_claim(spki_der)))
    }

    /// A security state of `version`, base64 as the server sends it.
    pub(crate) fn sign_security_state(&self, version: i64) -> String {
        let mut payload = Vec::new();
        write::map(&mut payload, 1);
        write::text(&mut payload, "version");
        write::int(&mut payload, version);
        b64_encode(&self.sign_raw(2, &payload))
    }
}

/// The CBOR claim `{"algorithm": 0, "contentFormat": 0, "publicKey": spki_der}`.
pub(crate) fn public_key_claim(spki_der: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write::map(&mut out, 3);
    write::text(&mut out, "algorithm");
    write::int(&mut out, 0);
    write::text(&mut out, "contentFormat");
    write::int(&mut out, 0);
    write::text(&mut out, "publicKey");
    write::bytes(&mut out, spki_der);
    out
}

/// An untagged COSE_Sign1 with an empty unprotected header.
pub(crate) fn encode_sign1(protected: &[u8], payload: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write::array(&mut out, 4);
    write::bytes(&mut out, protected);
    write::map(&mut out, 0);
    write::bytes(&mut out, payload);
    write::bytes(&mut out, signature);
    out
}

/// The SPKI DER of the test private key's public half.
pub(crate) fn test_public_key_spki() -> Vec<u8> {
    use rsa::pkcs8::EncodePublicKey as _;
    let private = rsa::PrivateKey::from_pkcs8_der(&test_private_key_der()).unwrap();
    private.to_public_key().to_public_key_der().unwrap().as_bytes().to_vec()
}

/// The PKCS#8 DER of the V2 test vector's RSA key. Test accounts re-wrap it, so no test
/// has to generate an RSA key.
pub(crate) fn test_private_key_der() -> Vec<u8> {
    let user_key = SymmetricKey::from_bytes(&b64_decode("t", v2::USER_KEY).unwrap()).unwrap();
    let wrapped: EncString = v2::WRAPPED_PRIVATE_KEY.parse().unwrap();
    wrapped.decrypt(&user_key).unwrap().bytes.expose().to_vec()
}

/// The PKCS#8 DER of a 4098-bit RSA key from `openssl genpkey`: just over the sizes an
/// account key may have. Generating one in a test takes too long.
pub(crate) const TEST_PRIVATE_KEY_4098_BITS_DER: &[u8] =
    include_bytes!("rsa_oaep/test_key_4098.der");

/// Encrypts `plaintext` to the public half of the test private key as a type 4 EncString
/// (RSA-OAEP-SHA1), the way the server hands out organization keys.
pub(crate) fn encrypt_to_test_private_key(plaintext: &[u8], rng: &mut impl CryptoRng) -> String {
    let private = rsa::PrivateKey::from_pkcs8_der(&test_private_key_der()).unwrap();
    let data = private.to_public_key().encrypt(rng, rsa::Oaep::<sha1::Sha1>::new(), plaintext);
    EncString::RsaOaepSha1 { data: data.unwrap() }.to_string()
}

/// The wrapped keys of a test account, owned.
pub(crate) struct TestAccountKeys {
    pub(crate) wrapped_private_key: String,
    pub(crate) wrapped_signing_key: Option<String>,
    pub(crate) signed_public_key: Option<String>,
    pub(crate) security_state: Option<String>,
}

impl TestAccountKeys {
    pub(crate) fn as_wrapped(&self) -> WrappedAccountKeys<'_> {
        WrappedAccountKeys {
            wrapped_private_key: Some(&self.wrapped_private_key),
            wrapped_signing_key: self.wrapped_signing_key.as_deref(),
            signed_public_key: self.signed_public_key.as_deref(),
            security_state: self.security_state.as_deref(),
        }
    }
}

/// The signing key of V2 test accounts.
pub(crate) const TEST_ACCOUNT_SIGNING_KEY: u8 = 0x51;

/// Wrapped keys of an account with `user_key` and the test private key: V1 (type 2
/// private key) for an AES-CBC-HMAC user key, V2 (type 7 private key, the signing key
/// [`TEST_ACCOUNT_SIGNING_KEY`] and objects it signed) for an XAES-256-GCM one.
pub(crate) fn test_account_keys(
    user_key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> TestAccountKeys {
    let der = test_private_key_der();
    if user_key.algorithm() == SymmetricAlgorithm::Aes256CbcHmac {
        let wrapped = EncString::encrypt(user_key, &der, ContentFormat::OctetStream, rng);
        TestAccountKeys {
            wrapped_private_key: wrapped.unwrap().to_string(),
            wrapped_signing_key: None,
            signed_public_key: None,
            security_state: None,
        }
    } else {
        let wrapped = EncString::encrypt(user_key, &der, ContentFormat::Pkcs8PrivateKey, rng);
        let signing_key = TestSigningKey::new(TEST_ACCOUNT_SIGNING_KEY);
        TestAccountKeys {
            wrapped_private_key: wrapped.unwrap().to_string(),
            wrapped_signing_key: Some(signing_key.wrapped(user_key, rng)),
            signed_public_key: Some(signing_key.sign_public_key(&test_public_key_spki())),
            security_state: Some(signing_key.sign_security_state(2)),
        }
    }
}

/// An unlocked test account with `user_key` (see [`test_account_keys`]).
pub(crate) fn test_account(user_key: &SymmetricKey, rng: &mut impl CryptoRng) -> UnlockedAccount {
    let keys = test_account_keys(user_key, rng);
    unlock_with_user_key(user_key.duplicate(), &keys.as_wrapped()).unwrap()
}

/// Seals `content` (a `CipherBlobV1` as JSON) into a blob under `item_key`, as a writer
/// would: a fresh A256GCM content key wrapped by the item key, and a padded CBOR envelope
/// with both namespaces set.
pub(crate) fn seal_blob(
    item_key: &SymmetricKey,
    content: &Value,
    rng: &mut impl CryptoRng,
) -> String {
    let mut kid = [0u8; 16];
    rng.fill_bytes(&mut kid);
    let mut key_bytes = [0u8; 32];
    rng.fill_bytes(&mut key_bytes);
    let mut cose_key = Vec::new();
    write::map(&mut cose_key, 5);
    write::int(&mut cose_key, 1); // kty: Symmetric
    write::int(&mut cose_key, 4);
    write::int(&mut cose_key, 2); // kid
    write::bytes(&mut cose_key, &kid);
    write::int(&mut cose_key, 3); // alg: A256GCM
    write::int(&mut cose_key, 3);
    write::int(&mut cose_key, 4); // key_ops: decrypt
    write::array(&mut cose_key, 1);
    write::int(&mut cose_key, 4);
    write::int(&mut cose_key, -1); // k
    write::bytes(&mut cose_key, &key_bytes);
    let content_key = SymmetricKey::from_cose_key(&cose_key).unwrap();
    let wrapped_cek = content_key.wrap_with(item_key, rng).unwrap().to_string();

    let mut plaintext = Vec::new();
    write::map(&mut plaintext, 2);
    write::text(&mut plaintext, "version");
    write::text(&mut plaintext, "1");
    write::text(&mut plaintext, "content");
    json_to_cbor(content, &mut plaintext);
    pad_to_minimum(&mut plaintext, 64);

    let mut protected = Vec::new();
    write::map(&mut protected, 5);
    write::int(&mut protected, 1);
    write::int(&mut protected, 3);
    write::int(&mut protected, 3);
    write::text(&mut protected, "application/x.bitwarden.cbor-padded");
    write::int(&mut protected, 4);
    write::bytes(&mut protected, &kid);
    write::int(&mut protected, -80_002);
    write::int(&mut protected, 2);
    write::int(&mut protected, -80_001);
    write::int(&mut protected, 1);
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);
    let sealed =
        aes256_gcm_encrypt(&key_bytes, &nonce, &enc_structure(&protected), &plaintext).unwrap();
    serde_json::json!({
        "format_version": 1,
        "wrapped_cek": wrapped_cek,
        "envelope": b64_encode(&encode_encrypt0(&protected, &nonce, &sealed)),
    })
    .to_string()
}

fn json_to_cbor(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(number) => write::int(out, number.as_i64().unwrap()),
        Value::String(text) => write::text(out, text),
        Value::Array(items) => {
            write::array(out, items.len());
            items.iter().for_each(|item| json_to_cbor(item, out));
        }
        Value::Object(entries) => {
            write::map(out, entries.len());
            for (key, item) in entries {
                write::text(out, key);
                json_to_cbor(item, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::cipher::{ItemKey, open_sealed_blob};
    use crate::crypto::test_rng::{HashRng, ScriptedRng};
    use crate::crypto::unlock::{AccountVersion, decrypt_organization_key};

    #[test]
    fn sealed_blobs_open_with_the_reader() {
        let mut rng = ScriptedRng::new(&[]);
        let item_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let content = serde_json::json!({
            "name": "n",
            "notes": null,
            "typeData": {"type": "login", "username": "u", "uris": [{"uri": "https://x", "match": 3}]},
            "fields": [{"name": "f", "value": "v", "type": 1, "linkedId": null}],
        });
        let sealed = seal_blob(&item_key, &content, &mut rng);
        let opened = open_sealed_blob(&ItemKey::Item(item_key), &sealed).unwrap();
        let parsed: Value = serde_json::from_str(opened.json()).unwrap();
        assert_eq!(parsed, content);
    }

    #[test]
    fn test_accounts_of_both_versions_open_organization_keys() {
        let mut rng = HashRng::new(1);
        for (user_key, version) in [
            (SymmetricKey::generate_aes256_cbc_hmac(&mut rng), AccountVersion::V1),
            (SymmetricKey::generate_xaes256_gcm(&mut rng), AccountVersion::V2),
        ] {
            let account = test_account(&user_key, &mut rng);
            assert_eq!(account.version(), version);
            let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
            let wrapped =
                encrypt_to_test_private_key(organization_key.expose_for_tests(), &mut rng);
            assert!(wrapped.starts_with("4."), "expected a type 4 EncString | received: {wrapped}");
            let opened =
                decrypt_organization_key(account.private_key().unwrap(), &wrapped, &mut rng)
                    .unwrap();
            assert_eq!(opened.id(), organization_key.id());
        }
    }
}
