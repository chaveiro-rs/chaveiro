// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::crypto::encoding::b64_decode;
use crate::crypto::keys::RsaPrivateKey;
use crate::crypto::test_rng::ScriptedRng;
use crate::crypto::test_vectors::{self, v2};

fn key_0_to_64() -> SymmetricKey {
    SymmetricKey::aes256_cbc_hmac_from_array(&std::array::from_fn(|i| i as u8))
}

fn v2_user_key() -> SymmetricKey {
    SymmetricKey::from_bytes(&b64_decode("t", v2::USER_KEY).unwrap()).unwrap()
}

#[test]
fn every_type_round_trips_through_text() {
    let samples = [
        "0.AAAAAAAAAAAAAAAAAAAAAA==|AQID",
        test_vectors::TYPE2_ENC_STRING,
        "3.AQID",
        "4.AQID",
        "5.AQID|BAU=",
        "6.AQID|BAU=",
        "7.gwECAw==",
    ];
    for text in samples {
        let parsed: EncString = text.parse().unwrap();
        assert_eq!(parsed.to_string(), text);
        assert_eq!(parsed.type_number(), text.as_bytes()[0] - b'0');
    }
}

#[test]
fn headerless_strings_are_legacy() {
    let parsed: EncString = "AAAAAAAAAAAAAAAAAAAAAA==|AQID".parse().unwrap();
    assert_eq!(parsed.type_number(), 0);
    let error = "AAAAAAAAAAAAAAAAAAAAAA==|AQID|AQID".parse::<EncString>().unwrap_err();
    assert_eq!(
        error.to_string(),
        "(EncString): expected type 0 | 2 | 3 | 4 | 5 | 6 | 7 | received: type 1 (AES-128-CBC, removed)"
    );
}

#[test]
fn unpadded_base64_parses() {
    let parsed: EncString = "4.AQI".parse().unwrap();
    assert_eq!(parsed, EncString::RsaOaepSha1 { data: vec![1, 2] });
    assert_eq!(parsed.to_string(), "4.AQI=");
}

#[test]
fn malformed_strings_are_errors() {
    let cases = [
        ("x.AQID", "(EncString): expected a numeric type before the '.' | received: 1 characters"),
        ("2.AA==|AQID|AQID", "(EncString iv): expected 16 bytes | received: 1 bytes"),
        (
            "2.AAAAAAAAAAAAAAAAAAAAAA==|AQID|AQID",
            "(EncString mac): expected 32 bytes | received: 3 bytes",
        ),
        (
            "2.AAAAAAAAAAAAAAAAAAAAAA==|AQID",
            "(EncString): expected iv|data|mac for type 2 | received: type 2 with 2 parts",
        ),
        (
            "4.AQID|AQID",
            "(EncString): expected data for types 3 and 4 | received: type 4 with 2 parts",
        ),
        ("7.AQ.ID", "(EncString): expected one '.' after the type | received: more than one"),
        ("8.AQID", "(EncString): expected type 0 | 2 | 3 | 4 | 5 | 6 | 7 | received: type 8"),
        (
            "1.AQID|AQID|AQID",
            "(EncString): expected type 0 | 2 | 3 | 4 | 5 | 6 | 7 | received: type 1 (AES-128-CBC, removed)",
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(input.parse::<EncString>().unwrap_err().to_string(), expected, "input {input}");
    }
    let error = "7.@@@@".parse::<EncString>().unwrap_err().to_string();
    assert!(error.starts_with("(EncString data): expected standard base64"), "{error}");
}

#[test]
fn type2_encryption_matches_an_independent_implementation() {
    // The fake RNG yields 01..10, the IV the vector was computed with.
    let mut rng = ScriptedRng::new(&[]);
    let key = key_0_to_64();
    let encrypted = EncString::encrypt_text(&key, test_vectors::TYPE2_PLAINTEXT, &mut rng).unwrap();
    assert_eq!(encrypted.to_string(), test_vectors::TYPE2_ENC_STRING);
    let parsed: EncString = test_vectors::TYPE2_ENC_STRING.parse().unwrap();
    assert_eq!(parsed.decrypt_text(&key).unwrap().as_str(), test_vectors::TYPE2_PLAINTEXT);
    let decrypted = parsed.decrypt(&key).unwrap();
    assert_eq!(decrypted.format, None);
}

#[test]
fn type2_mac_is_checked_before_decryption() {
    let key = key_0_to_64();
    let EncString::AesCbc256HmacSha256 { iv, data, mut mac } =
        test_vectors::TYPE2_ENC_STRING.parse().unwrap()
    else {
        unreachable!()
    };
    mac[0] ^= 1;
    let tampered = EncString::AesCbc256HmacSha256 { iv, data, mac };
    assert_eq!(
        tampered.decrypt(&key).unwrap_err(),
        CryptoError::Unauthentic { what: "type 2 EncString" }
    );

    let other = SymmetricKey::aes256_cbc_hmac_from_array(&[7; 64]);
    let parsed: EncString = test_vectors::TYPE2_ENC_STRING.parse().unwrap();
    assert_eq!(
        parsed.decrypt(&other).unwrap_err(),
        CryptoError::Unauthentic { what: "type 2 EncString" }
    );
}

#[test]
fn type2_needs_an_aes_cbc_hmac_key() {
    let parsed: EncString = test_vectors::TYPE2_ENC_STRING.parse().unwrap();
    assert_eq!(
        parsed.decrypt(&v2_user_key()).unwrap_err().to_string(),
        "(type 2 EncString): expected AES-256-CBC-HMAC | received: XAES-256-GCM"
    );
}

#[test]
fn type7_cbc_hmac_aead_vector_decrypts() {
    let parsed: EncString = test_vectors::CBC_HMAC_COSE_ENC_STRING.parse().unwrap();
    let text = parsed.decrypt_text(&key_0_to_64()).unwrap();
    assert_eq!(text.as_str(), test_vectors::CBC_HMAC_COSE_PLAINTEXT);
}

#[test]
fn type7_with_another_key_id_is_a_wrong_key() {
    let parsed: EncString = test_vectors::CBC_HMAC_COSE_ENC_STRING.parse().unwrap();
    let other = SymmetricKey::aes256_cbc_hmac_from_array(&[7; 64]);
    let error = parsed.decrypt(&other).unwrap_err();
    assert!(matches!(error, CryptoError::WrongKey { what: "type 7 EncString", .. }), "{error}");
    assert!(error.to_string().starts_with(
        "(type 7 EncString): expected key ac4ecffb2e087a59180d1dd19950b8e9 | received: key "
    ));
}

#[test]
fn type7_alg_must_match_the_key() {
    let parsed: EncString = test_vectors::CBC_HMAC_COSE_ENC_STRING.parse().unwrap();
    assert_eq!(
        parsed.decrypt(&v2_user_key()).unwrap_err().to_string(),
        "(type 7 EncString): expected a key for alg -70011 | received: XAes256Gcm"
    );
}

#[test]
fn v2_private_key_decrypts_as_pkcs8() {
    let parsed: EncString = v2::WRAPPED_PRIVATE_KEY.parse().unwrap();
    let decrypted = parsed.decrypt(&v2_user_key()).unwrap();
    assert_eq!(decrypted.format, Some(ContentFormat::Pkcs8PrivateKey));
    RsaPrivateKey::from_pkcs8_der(decrypted.bytes).unwrap();

    let signing: EncString = v2::WRAPPED_SIGNING_KEY.parse().unwrap();
    assert_eq!(signing.decrypt(&v2_user_key()).unwrap().format, Some(ContentFormat::CoseKey));
}

/// Re-encrypting the vector's plaintext with the vector's nonce must give the vector back
/// byte for byte: header layout, AAD, XAES derivation and encoding all agree with the
/// reference writer.
#[test]
fn type7_encryption_reproduces_the_reference_bytes() {
    let key = v2_user_key();
    let parsed: EncString = v2::WRAPPED_PRIVATE_KEY.parse().unwrap();
    let EncString::CoseEncrypt0 { data } = &parsed else { unreachable!() };
    let nonce = Encrypt0::parse("t", data).unwrap().nonce.to_vec();
    let plaintext = parsed.decrypt(&key).unwrap();

    let mut rng = ScriptedRng::new(&nonce);
    let again = EncString::encrypt(
        &key,
        plaintext.bytes.expose(),
        ContentFormat::Pkcs8PrivateKey,
        &mut rng,
    )
    .unwrap();
    assert_eq!(again.to_string(), v2::WRAPPED_PRIVATE_KEY);
}

#[test]
fn type7_text_is_padded_and_round_trips() {
    let mut rng = ScriptedRng::new(&[]);
    let key = v2_user_key();
    for text in ["", "a", &"x".repeat(31), &"y".repeat(32), "héllo wörld"] {
        let encrypted = EncString::encrypt_text(&key, text, &mut rng).unwrap();
        let EncString::CoseEncrypt0 { data } = &encrypted else { unreachable!() };
        let message = Encrypt0::parse("t", data).unwrap();
        // ciphertext = padded plaintext + 16-byte tag, padded to the next multiple of 32.
        assert_eq!(
            message.ciphertext.len() - 16,
            32 * (1 + text.len() / 32),
            "text of {} bytes",
            text.len()
        );
        assert_eq!(encrypted.decrypt_text(&key).unwrap().as_str(), text);
    }
}

#[test]
fn decrypt_text_refuses_other_content_formats() {
    let parsed: EncString = v2::WRAPPED_SIGNING_KEY.parse().unwrap();
    assert_eq!(
        parsed.decrypt_text(&v2_user_key()).unwrap_err().to_string(),
        "(EncString text): expected content type application/x.bitwarden.utf8-padded | received: CoseKey"
    );
}

#[test]
fn type7_tampering_is_detected() {
    let key = v2_user_key();
    let EncString::CoseEncrypt0 { mut data } = v2::WRAPPED_PRIVATE_KEY.parse().unwrap() else {
        unreachable!()
    };
    let last = data.len() - 1;
    data[last] ^= 1;
    assert_eq!(
        EncString::CoseEncrypt0 { data }.decrypt(&key).unwrap_err(),
        CryptoError::Unauthentic { what: "type 7 EncString" }
    );
}

/// Which part of a type 7 message a tampering case changes.
#[derive(Debug, Clone, Copy)]
enum Tamper {
    FirstCiphertextByte,
    LastByte,
    FirstNonceByte,
    /// Re-encodes the protected header's first label (`01`, alg) in the two-byte form
    /// `18 01`. The header parses to the same values, so only an AAD over the raw header
    /// bytes notices.
    HeaderEncoding,
}

/// Rebuilds the type 7 `text` with one change.
fn tampered_type7(text: &str, tamper: Tamper) -> EncString {
    let EncString::CoseEncrypt0 { data } = text.parse().unwrap() else { unreachable!() };
    let message = Encrypt0::parse("t", &data).unwrap();
    let mut protected = message.protected_raw.to_vec();
    let mut nonce = message.nonce.to_vec();
    let mut ciphertext = message.ciphertext.to_vec();
    match tamper {
        Tamper::FirstCiphertextByte => ciphertext[0] ^= 1,
        Tamper::LastByte => *ciphertext.last_mut().unwrap() ^= 1,
        Tamper::FirstNonceByte => nonce[0] ^= 1,
        Tamper::HeaderEncoding => {
            assert_eq!(protected[1], 0x01, "expected label 1 first in the header");
            protected.splice(1..2, [0x18, 0x01]);
        }
    }
    EncString::CoseEncrypt0 { data: cose::encode_encrypt0(&protected, &nonce, &ciphertext) }
}

/// Every part of an AES-256-CBC-HMAC AEAD message (alg -70011) is authenticated: the
/// ciphertext, the MAC at its end, the nonce and the raw protected header.
#[test]
fn type7_cbc_hmac_aead_detects_every_kind_of_tampering() {
    let key = key_0_to_64();
    for tamper in [
        Tamper::FirstCiphertextByte,
        Tamper::LastByte,
        Tamper::FirstNonceByte,
        Tamper::HeaderEncoding,
    ] {
        let tampered = tampered_type7(test_vectors::CBC_HMAC_COSE_ENC_STRING, tamper);
        assert_eq!(
            tampered.decrypt(&key).unwrap_err(),
            CryptoError::Unauthentic { what: "type 7 EncString" },
            "{tamper:?}"
        );
    }
}

/// The XAES-256-GCM tag covers the ciphertext, the nonce and the raw protected header.
#[test]
fn type7_xaes_detects_every_kind_of_tampering() {
    let key = v2_user_key();
    for tamper in [Tamper::FirstCiphertextByte, Tamper::FirstNonceByte, Tamper::HeaderEncoding] {
        let tampered = tampered_type7(v2::WRAPPED_PRIVATE_KEY, tamper);
        assert_eq!(
            tampered.decrypt(&key).unwrap_err(),
            CryptoError::Unauthentic { what: "type 7 EncString" },
            "{tamper:?}"
        );
    }
}

#[test]
fn encrypting_needs_the_encrypt_operation() {
    let mut rng = ScriptedRng::new(&[]);
    let key = SymmetricKey::generate_xaes256_gcm(&mut rng);
    let bytes = key.cose_key_bytes().unwrap();
    // Rewrite key_ops [3, 4, 5, 6] as [4]: decrypt only.
    let position =
        bytes.windows(6).position(|w| w == [0x04, 0x84, 0x03, 0x04, 0x05, 0x06]).unwrap();
    let decrypt_only = [&bytes[..position], &[0x04, 0x81, 0x04], &bytes[position + 6..]].concat();
    let decrypt_only = SymmetricKey::from_cose_key(&decrypt_only).unwrap();
    assert_eq!(
        EncString::encrypt_text(&decrypt_only, "x", &mut rng).unwrap_err().to_string(),
        "(type 7 encryption): expected a key that lists the encrypt operation | received: a key without it"
    );
    // It still decrypts what the full key wrote.
    let encrypted = EncString::encrypt_text(&key, "x", &mut rng).unwrap();
    assert_eq!(encrypted.decrypt_text(&decrypt_only).unwrap().as_str(), "x");
}

#[test]
fn rsa_and_type0_values_refuse_symmetric_decryption() {
    let key = key_0_to_64();
    let rsa: EncString = "4.AQID".parse().unwrap();
    assert_eq!(
        rsa.decrypt(&key).unwrap_err().to_string(),
        "(RSA EncString): expected an RSA private key | received: a symmetric key for type 4"
    );
    let legacy: EncString = "0.AAAAAAAAAAAAAAAAAAAAAA==|AQID".parse().unwrap();
    assert!(matches!(legacy.decrypt(&key).unwrap_err(), CryptoError::Unsupported { .. }));
}

#[test]
fn debug_shows_type_and_length_only() {
    let parsed: EncString = test_vectors::TYPE2_ENC_STRING.parse().unwrap();
    assert_eq!(format!("{parsed:?}"), "EncString(type 2, 32 bytes)");
}
