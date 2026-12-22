// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::crypto::encoding::b64_decode;
use crate::crypto::kdf::Kdf;
use crate::crypto::test_rng::ScriptedRng;
use crate::crypto::test_support::{
    TEST_PRIVATE_KEY_4098_BITS_DER, TestSigningKey, test_public_key_spki,
};
use crate::crypto::test_vectors::{PASSWORD, legacy, sha256_hex, signing as upstream, v1, v2};

/// What a master password unlocks an account from.
struct MasterPasswordUnlock<'a> {
    kdf: Kdf,
    salt: &'a str,
    master_key_wrapped_user_key: &'a str,
}

/// The steps of an unlock from the password, as the account takes them: derive the master
/// key, decrypt the user key, open the account's keys.
fn unlock_with_master_password(
    password: &str,
    unlock: &MasterPasswordUnlock<'_>,
    keys: &WrappedAccountKeys<'_>,
) -> Result<UnlockedAccount, CryptoError> {
    let master_key = MasterKey::derive(password, unlock.salt, &unlock.kdf)?;
    let user_key = decrypt_user_key(&master_key, unlock.master_key_wrapped_user_key)?;
    unlock_with_user_key(user_key, keys)
}

/// The SDK's V2 test account with its genuine signed objects.
fn genuine_v2_keys() -> WrappedAccountKeys<'static> {
    v2_keys(v2::SIGNED_PUBLIC_KEY, v2::SECURITY_STATE)
}

/// The V2 test account's private key with the self-made signing key 0x33 as the account's,
/// and objects `signer` signed: the account's key itself, or a forger.
struct SelfSignedV2 {
    wrapped_signing_key: String,
    signed_public_key: String,
    security_state: String,
}

impl SelfSignedV2 {
    fn new(signer: &TestSigningKey, claimed_spki: &[u8]) -> Self {
        let mut rng = ScriptedRng::new(&[]);
        Self {
            wrapped_signing_key: TestSigningKey::new(0x33).wrapped(&v2_user_key(), &mut rng),
            signed_public_key: signer.sign_public_key(claimed_spki),
            security_state: signer.sign_security_state(2),
        }
    }

    fn keys(&self) -> WrappedAccountKeys<'_> {
        WrappedAccountKeys {
            wrapped_private_key: Some(v2::WRAPPED_PRIVATE_KEY),
            wrapped_signing_key: Some(&self.wrapped_signing_key),
            signed_public_key: Some(&self.signed_public_key),
            security_state: Some(&self.security_state),
        }
    }
}

fn v2_keys<'a>(signed_public_key: &'a str, security_state: &'a str) -> WrappedAccountKeys<'a> {
    WrappedAccountKeys {
        wrapped_private_key: Some(v2::WRAPPED_PRIVATE_KEY),
        wrapped_signing_key: Some(v2::WRAPPED_SIGNING_KEY),
        signed_public_key: Some(signed_public_key),
        security_state: Some(security_state),
    }
}

fn v2_user_key() -> SymmetricKey {
    SymmetricKey::from_bytes(&b64_decode("t", v2::USER_KEY).unwrap()).unwrap()
}

/// The one test at realistic KDF cost: PBKDF2 with 600000 iterations.
#[test]
fn v1_account_unlocks_and_opens_its_organization_key() {
    let unlock = MasterPasswordUnlock {
        kdf: Kdf::Pbkdf2 { iterations: 600_000 },
        salt: v1::EMAIL,
        master_key_wrapped_user_key: v1::WRAPPED_USER_KEY,
    };
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        ..Default::default()
    };
    let account = unlock_with_master_password(PASSWORD, &unlock, &keys).unwrap();

    assert_eq!(account.version(), AccountVersion::V1);
    assert_eq!(sha256_hex(account.user_key().expose_for_tests()), v1::USER_KEY_SHA256);
    assert_eq!(account.user_key().id().to_string(), v1::USER_KEY_ID);
    let private_key = account.private_key().unwrap();
    assert_eq!(sha256_hex(private_key.pkcs8_der()), v1::PRIVATE_KEY_SHA256);

    let mut rng = ScriptedRng::new(&[]);
    for wrapped in [v1::ORGANIZATION_KEY, v1::ORGANIZATION_KEY_TYPE3, v1::ORGANIZATION_KEY_TYPE6] {
        let organization_key = decrypt_organization_key(private_key, wrapped, &mut rng).unwrap();
        assert_eq!(organization_key.algorithm(), SymmetricAlgorithm::Aes256CbcHmac);
        assert_eq!(
            sha256_hex(organization_key.expose_for_tests()),
            v1::ORGANIZATION_KEY_SHA256,
            "{}",
            &wrapped[..2]
        );
    }

    let master_key = MasterKey::derive(PASSWORD, v1::EMAIL, &unlock.kdf).unwrap();
    assert_eq!(master_key.server_password_hash(PASSWORD).as_str(), v1::SERVER_PASSWORD_HASH);
}

#[test]
fn a_wrong_password_is_reported_as_such() {
    let unlock = MasterPasswordUnlock {
        kdf: Kdf::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 },
        salt: v1::EMAIL,
        master_key_wrapped_user_key: v2::WRAPPED_USER_KEY_ARGON2,
    };
    let error =
        unlock_with_master_password("not the password", &unlock, &WrappedAccountKeys::default())
            .unwrap_err();
    assert_eq!(error, CryptoError::WrongPassword);
}

#[test]
fn legacy_type0_user_key_opens_with_the_unstretched_master_key() {
    // SDK vector: a raw master key and a type 0 user key it wraps.
    let master_key: [u8; 32] = b64_decode("t", "hvBMMb1t79YssFZkpetYsM3deyVuQv4r88Uj9gvYe08=")
        .unwrap()
        .try_into()
        .unwrap();
    let user_key = decrypt_user_key(
        &MasterKey::from_bytes(master_key),
        "0.tn/heK4HLbbEe+yEkC+kvw==|8QM94f7aVTtjm/bmvRdVxOxiLiiZtHYYO7+oBdjFCkilncesx0iVrXPl+tMKqW+Jo7+FtZdPNsTrL6RdoG7i5QbCRVwK+9010+xm7MTQY8s=",
    )
    .unwrap();
    assert_eq!(
        &user_key.expose_for_tests()[..8],
        &[116, 170, 187, 43, 80, 212, 193, 202],
        "first bytes of the expected enc key"
    );
    assert_eq!(&user_key.expose_for_tests()[32..40], &[40, 245, 106, 140, 2, 225, 138, 213]);

    let error =
        decrypt_user_key(&MasterKey::from_bytes([1; 32]), legacy::WRAPPED_USER_KEY).unwrap_err();
    assert_eq!(error, CryptoError::WrongPassword);
}

#[test]
fn legacy_user_key_rewrapped_as_type0_reads_back() {
    // The legacy test account needs a second 600000-iteration derivation; instead its known
    // user key is wrapped as type 0 under a fixed master key.
    let master_key = [9u8; 32];
    let iv = [3u8; 16];
    let data =
        crate::crypto::primitives::aes256_cbc_encrypt(&master_key, &iv, &legacy::USER_KEY).unwrap();
    let wrapped = EncString::AesCbc256 { iv, data }.to_string();
    let user_key = decrypt_user_key(&MasterKey::from_bytes(master_key), &wrapped).unwrap();
    assert_eq!(user_key.expose_for_tests(), &legacy::USER_KEY);
}

#[test]
fn v2_account_unlocks_with_an_argon2id_master_key() {
    let unlock = MasterPasswordUnlock {
        kdf: Kdf::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 },
        salt: " Test@Bitwarden.com ",
        master_key_wrapped_user_key: v2::WRAPPED_USER_KEY_ARGON2,
    };
    let account = unlock_with_master_password(PASSWORD, &unlock, &genuine_v2_keys()).unwrap();
    assert_eq!(account.version(), AccountVersion::V2);
    assert_eq!(account.user_key().algorithm(), SymmetricAlgorithm::XAes256Gcm);
    assert_eq!(account.user_key().id().to_string(), "b16642850e9a7bd0fe6658f98e8dfdf1");
    assert!(account.private_key().unwrap().pkcs8_der().len() > 1000);
    assert_eq!(
        account.verifying_key().unwrap().id().to_string(),
        "e14faa66808d056522225362167e4941"
    );
    assert_eq!(account.public_key().unwrap().spki_der(), test_public_key_spki().as_slice());
    assert_eq!(account.security_state().unwrap().version(), 2);
}

#[test]
fn v2_fields_must_all_be_present() {
    let mut keys = genuine_v2_keys();
    keys.security_state = None;
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &keys).unwrap_err().to_string(),
        "(securityState.securityState): expected a value on a V2 account (type 7 private key) | received: null"
    );
}

#[test]
fn v1_accounts_must_not_carry_v2_fields() {
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        security_state: Some("x"),
        ..Default::default()
    };
    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    assert_eq!(
        unlock_with_user_key(user_key, &keys).unwrap_err().to_string(),
        "(securityState): expected null on a V1 account (type 2 private key) | received: a value"
    );
}

#[test]
fn user_key_algorithm_must_match_the_account_version() {
    let cbc_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    assert_eq!(
        unlock_with_user_key(cbc_key, &genuine_v2_keys()).unwrap_err().to_string(),
        "(V2 user key): expected XAES-256-GCM | received: AES-256-CBC-HMAC"
    );
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        ..Default::default()
    };
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &keys).unwrap_err().to_string(),
        "(V1 user key): expected AES-256-CBC-HMAC | received: XAES-256-GCM"
    );
}

#[test]
fn swapped_signed_objects_are_refused() {
    let swapped = v2_keys(v2::SECURITY_STATE, v2::SIGNED_PUBLIC_KEY);
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &swapped).unwrap_err().to_string(),
        "(signedPublicKey): expected a signed object of namespace 1 (public key) | received: integer 2"
    );
}

/// Upstream data: another account's genuine security state in place of this account's.
#[test]
fn a_security_state_of_another_signing_key_does_not_unlock() {
    let keys = v2_keys(v2::SIGNED_PUBLIC_KEY, upstream::SECURITY_STATE);
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &keys).unwrap_err().to_string(),
        "(securityState): expected a signature by signing key e14faa66808d056522225362167e4941 | received: key id 94b5f73d215545a1abfb7f5beaa27358"
    );
}

/// Self-made: objects carrying the account's key id but signed by another key.
#[test]
fn forged_signatures_do_not_unlock_and_name_the_object() {
    let forger = TestSigningKey::with_id(0x44, TestSigningKey::new(0x33).id());
    let mut account = SelfSignedV2::new(&TestSigningKey::new(0x33), &test_public_key_spki());
    account.security_state = forger.sign_security_state(2);
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &account.keys()).unwrap_err(),
        CryptoError::BadSignature { what: "securityState" }
    );
    let account = SelfSignedV2::new(&forger, &test_public_key_spki());
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &account.keys()).unwrap_err(),
        CryptoError::BadSignature { what: "signedPublicKey" }
    );
}

/// A claim the account's own key signed, over a public key that is not the account's.
#[test]
fn a_claim_on_another_public_key_does_not_unlock() {
    let other = b64_decode("t", upstream::OTHER_RSA_PUBLIC_KEY).unwrap();
    let account = SelfSignedV2::new(&TestSigningKey::new(0x33), &other);
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &account.keys()).unwrap_err().to_string(),
        "(signedPublicKey): expected a claim on the public half of the account's private key | received: a claim on another public key"
    );
    let own = SelfSignedV2::new(&TestSigningKey::new(0x33), &test_public_key_spki());
    let unlocked = unlock_with_user_key(v2_user_key(), &own.keys()).unwrap();
    assert_eq!(unlocked.security_state().unwrap().version(), 2);
}

#[test]
fn v1_accounts_have_no_signatures() {
    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    let account = unlock_with_user_key(user_key, &WrappedAccountKeys::default()).unwrap();
    assert!(account.verifying_key().is_none());
    assert!(account.public_key().is_none());
    assert!(account.security_state().is_none());
}

#[test]
fn v1_account_without_a_usable_private_key_still_unlocks() {
    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    let account = unlock_with_user_key(user_key, &WrappedAccountKeys::default()).unwrap();
    assert_eq!(
        account.private_key().unwrap_err().to_string(),
        "(wrappedPrivateKey): expected a wrapped private key | received: null"
    );

    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        ..Default::default()
    };
    let account = unlock_with_user_key(user_key, &keys).unwrap();
    assert_eq!(
        account.private_key().unwrap_err(),
        CryptoError::Unauthentic { what: "type 2 EncString" }
    );
}

const OVER_4096_BITS: &str =
    "(RSA private key): expected a modulus of 1024 to 4096 bits | received: 4098 bits";

#[test]
fn a_v1_account_with_a_private_key_over_4096_bits_unlocks_and_says_why_it_has_none() {
    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[3; 64]);
    let mut rng = ScriptedRng::new(&[]);
    let wrapped = EncString::encrypt(
        &user_key,
        TEST_PRIVATE_KEY_4098_BITS_DER,
        ContentFormat::OctetStream,
        &mut rng,
    )
    .unwrap()
    .to_string();
    let keys = WrappedAccountKeys { wrapped_private_key: Some(&wrapped), ..Default::default() };
    let account = unlock_with_user_key(user_key, &keys).unwrap();
    assert_eq!(account.private_key().unwrap_err().to_string(), OVER_4096_BITS);
}

#[test]
fn a_v2_account_with_a_private_key_over_4096_bits_does_not_unlock() {
    let user_key = v2_user_key();
    let mut rng = ScriptedRng::new(&[]);
    let signer = TestSigningKey::new(0x33);
    let wrapped_private_key = EncString::encrypt(
        &user_key,
        TEST_PRIVATE_KEY_4098_BITS_DER,
        ContentFormat::Pkcs8PrivateKey,
        &mut rng,
    )
    .unwrap()
    .to_string();
    let wrapped_signing_key = signer.wrapped(&user_key, &mut rng);
    // A claim on the key's own public half, so that only its size stops the unlock.
    let spki = {
        use rsa::pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};
        let private = rsa::PrivateKey::from_pkcs8_der(TEST_PRIVATE_KEY_4098_BITS_DER).unwrap();
        private.to_public_key().to_public_key_der().unwrap()
    };
    let signed_public_key = signer.sign_public_key(spki.as_bytes());
    let security_state = signer.sign_security_state(2);
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(&wrapped_private_key),
        wrapped_signing_key: Some(&wrapped_signing_key),
        signed_public_key: Some(&signed_public_key),
        security_state: Some(&security_state),
    };
    let error = unlock_with_user_key(user_key, &keys).unwrap_err();
    assert_eq!(error.to_string(), OVER_4096_BITS);
}

#[test]
fn type7_master_key_wrapped_user_keys_are_refused() {
    let error =
        decrypt_user_key(&MasterKey::from_bytes([0; 32]), v2::WRAPPED_PRIVATE_KEY).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(master-key-wrapped user key): expected a type 2 or legacy type 0 EncString | received: type 7"
    );
}

#[test]
fn sealed_account_keys_open_to_the_keys_they_sealed() {
    let account = unlock_with_user_key(v2_user_key(), &genuine_v2_keys()).unwrap();
    let private_der = account.private_key().unwrap().pkcs8_der().to_vec();
    let organization = SymmetricKey::from_bytes(&[7; 64]).unwrap();
    let keys = SealedAccountKeys::seal(
        account,
        HashMap::from([("org-1".to_owned(), organization.duplicate())]),
    )
    .unwrap();

    assert_eq!(keys.version(), AccountVersion::V2);
    assert_eq!(keys.security_state().unwrap().version(), 2);
    assert_eq!(keys.user_key().unwrap().expose_for_tests(), v2_user_key().expose_for_tests());
    assert_eq!(keys.private_key().unwrap().pkcs8_der(), private_der.as_slice());
    assert_eq!(
        keys.owner_key(Some("org-1")).unwrap().expose_for_tests(),
        organization.expose_for_tests()
    );
    assert_eq!(keys.owner_key(None).unwrap().expose_for_tests(), v2_user_key().expose_for_tests());
    assert_eq!(
        keys.owner_key(Some("org-2")).unwrap_err().to_string(),
        "(organization item): expected the key of organization org-2 | received: no key for it"
    );
}

#[test]
fn a_secret_sealed_with_the_account_keys_stops_opening_when_they_are_dropped() {
    let account = unlock_with_user_key(v2_user_key(), &genuine_v2_keys()).unwrap();
    let keys = SealedAccountKeys::seal(account, HashMap::new()).unwrap();
    let sealed = keys.seal_secret(b"ssh private key").unwrap();
    assert_eq!(sealed.unseal().unwrap().expose(), b"ssh private key");

    // What a lock does to the vault that holds them.
    drop(keys);
    let error = sealed.unseal().unwrap_err();
    assert!(
        matches!(error, SealError::SessionEnded { .. }),
        "(sealed secret after the keys were dropped): expected SessionEnded | received: {error}"
    );
}

#[test]
fn a_v1_account_without_a_private_key_still_seals_and_says_why_it_has_none() {
    let mut keys = genuine_v2_keys();
    keys.wrapped_private_key = None;
    keys.wrapped_signing_key = None;
    keys.signed_public_key = None;
    keys.security_state = None;
    let user_key = SymmetricKey::from_bytes(&[9; 64]).unwrap();
    let account = unlock_with_user_key(user_key, &keys).unwrap();
    let reason = account.private_key().unwrap_err().clone();
    // Sealed in one batch after the user key, with no private key between them.
    let first = SymmetricKey::from_bytes(&[1; 64]).unwrap();
    let second = SymmetricKey::from_bytes(&[2; 64]).unwrap();
    let organizations = HashMap::from([
        ("org-1".to_owned(), first.duplicate()),
        ("org-2".to_owned(), second.duplicate()),
    ]);
    let sealed = SealedAccountKeys::seal(account, organizations).unwrap();
    assert_eq!(sealed.private_key().unwrap_err(), reason);
    assert!(sealed.security_state().is_none());
    assert_eq!(sealed.user_key().unwrap().expose_for_tests(), [9; 64].as_slice());
    for (id, key) in [("org-1", &first), ("org-2", &second)] {
        assert_eq!(
            sealed.owner_key(Some(id)).unwrap().expose_for_tests(),
            key.expose_for_tests(),
            "(key of {id}): expected the one given for it"
        );
    }
}
