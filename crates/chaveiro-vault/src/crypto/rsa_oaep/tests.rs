// SPDX-License-Identifier: GPL-3.0-or-later

use rand_core::Rng as _;
use rsa::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use rsa::traits::PublicKeyParts as _;
use sha1::Sha1;
use sha2::Sha256;

use super::*;
use crate::crypto::keys::RsaPrivateKey;
use crate::crypto::test_rng::HashRng;
use crate::crypto::test_support::test_private_key_der;

fn hex_decode(text: &str) -> Vec<u8> {
    assert!(
        text.len().is_multiple_of(2),
        "(hex): expected an even number of digits | received: {text:?}"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    crate::crypto::encoding::hex_encode(bytes)
}

/// Decrypts with the PKCS#8 key `der` and hash `D`, as [`decrypt`] does for an EncString.
fn decrypt_with_der<D: Digest>(
    der: &[u8],
    ciphertext: &[u8],
    label: &[u8],
    seed: u64,
) -> Result<Vec<u8>, CryptoError> {
    let key = RsaPrivateKey::from_pkcs8_der(SecretBytes::new(der.to_vec()))?;
    let fields = crate::crypto::keys::rsa_key_fields(key.pkcs8_der())?;
    decrypt::<D>(&fields, ciphertext, label, &mut HashRng::new(seed))
        .map(|plaintext| plaintext.expose().to_vec())
}

/// `rsa`'s decryption of the same ciphertext, the reference the tests compare against.
fn rsa_crate_decrypt<D: Digest + sha2::digest::FixedOutputReset>(
    key: &rsa::PrivateKey,
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    key.decrypt_blinded(&mut HashRng::new(0), rsa::Oaep::<D>::new(), ciphertext).ok()
}

/// Whether `result` is what a Wycheproof case whose result is `expected` allows: the
/// message for a valid case, `Unauthentic` for an invalid one, either for an acceptable
/// one. Any other refusal fails, since it would be about the key, not the ciphertext.
fn wycheproof_case_passes(
    expected: &str,
    result: &Result<Vec<u8>, CryptoError>,
    message: &[u8],
) -> bool {
    match (expected, result) {
        ("valid" | "acceptable", Ok(plaintext)) => plaintext == message,
        ("invalid" | "acceptable", Err(CryptoError::Unauthentic { .. })) => true,
        _ => false,
    }
}

#[test]
fn wycheproof_cases_pass_only_with_the_message_or_an_unauthentic_ciphertext() {
    type Outcome = Result<Vec<u8>, CryptoError>;
    let message = b"message".to_vec();
    let unauthentic = || Err(CryptoError::Unauthentic { what: WHAT });
    let malformed = || Err(CryptoError::malformed("RSA private key", "an odd modulus", "even"));
    let unsupported = || Err(CryptoError::unsupported("RSA private key", "1024 bits", "8200"));
    let cases: [(&str, Outcome, bool); 10] = [
        ("valid", Ok(message.clone()), true),
        ("valid", Ok(b"other".to_vec()), false),
        ("valid", unauthentic(), false),
        ("invalid", unauthentic(), true),
        ("invalid", Ok(message.clone()), false),
        ("invalid", malformed(), false),
        ("acceptable", Ok(message.clone()), true),
        ("acceptable", unauthentic(), true),
        ("acceptable", malformed(), false),
        ("acceptable", unsupported(), false),
    ];
    for (expected, result, passes) in cases {
        assert_eq!(
            wycheproof_case_passes(expected, &result, &message),
            passes,
            "({expected} case, result {result:?}): expected it to pass: {passes}"
        );
    }
}

/// Runs the Wycheproof RSA-OAEP cases of the groups `select` picks by hash and key size,
/// and checks that there are `expected_cases` of them. Split over several tests because an
/// unoptimized test build takes about 0.1 s per 2048-bit decryption and 0.65 s per 4096-bit
/// one.
fn check_wycheproof_vectors(select: impl Fn(&str, u64) -> bool, expected_cases: usize) {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("wycheproof_rsa_oaep.json")).unwrap();
    let mut failures = Vec::new();
    let mut checked = 0;
    for group in vectors["testGroups"].as_array().unwrap() {
        let sha = group["sha"].as_str().unwrap();
        if !select(sha, group["keySize"].as_u64().unwrap()) {
            continue;
        }
        let der = hex_decode(group["privateKeyPkcs8"].as_str().unwrap());
        for case in group["tests"].as_array().unwrap() {
            let id = case["tcId"].as_u64().unwrap();
            let comment = case["comment"].as_str().unwrap();
            let ciphertext = hex_decode(case["ct"].as_str().unwrap());
            let label = hex_decode(case["label"].as_str().unwrap());
            let message = hex_decode(case["msg"].as_str().unwrap());
            let result = match sha {
                "SHA-1" => decrypt_with_der::<Sha1>(&der, &ciphertext, &label, id),
                "SHA-256" => decrypt_with_der::<Sha256>(&der, &ciphertext, &label, id),
                other => panic!("(vector hash): expected SHA-1 | SHA-256 | received: {other}"),
            };
            let expected = case["result"].as_str().unwrap();
            if !wycheproof_case_passes(expected, &result, &message) {
                failures.push(format!(
                    "{} {sha} {}-bit tcId {id} ({comment}): expected {expected} | received: {:?}",
                    group["file"].as_str().unwrap(),
                    group["keySize"],
                    result.map(|plaintext| hex(&plaintext)),
                ));
            }
            checked += 1;
        }
    }
    assert_eq!(checked, expected_cases, "(Wycheproof cases run)");
    assert!(failures.is_empty(), "(Wycheproof RSA-OAEP):\n{}", failures.join("\n"));
}

#[test]
fn decrypts_the_wycheproof_sha1_vectors_of_keys_up_to_2048_bits() {
    check_wycheproof_vectors(|sha, bits| sha == "SHA-1" && bits <= 2048, 42);
}

#[test]
fn decrypts_the_wycheproof_sha256_vectors_of_keys_up_to_2048_bits() {
    check_wycheproof_vectors(|sha, bits| sha == "SHA-256" && bits <= 2048, 46);
}

#[test]
fn decrypts_the_wycheproof_vectors_of_keys_over_2048_up_to_3072_bits() {
    check_wycheproof_vectors(|_, bits| (2049..=3072).contains(&bits), 15);
}

#[test]
fn decrypts_the_wycheproof_vectors_of_keys_over_3072_bits() {
    check_wycheproof_vectors(|_, bits| bits > 3072, 13);
}

/// The modulus of `key`, big-endian without leading zeros.
fn modulus_bytes(key: &rsa::PrivateKey) -> Vec<u8> {
    without_leading_zeros(&key.n().to_be_bytes()).to_vec()
}

/// A raw RSA encryption of `encoded`, which must be below the modulus, so a test can
/// build a ciphertext of any padding. Takes keys of up to 4096 bits.
fn raw_encrypt(key: &rsa::PrivateKey, encoded: &[u8]) -> Vec<u8> {
    let modulus = modulus_bytes(key);
    let exponent = key.e().to_be_bytes();
    let params = FixedMontyParams::new_vartime(
        Odd::new(uint_from_be_bytes::<{ U4096::LIMBS }>(&modulus).unwrap()).unwrap(),
    );
    let message = uint_from_be_bytes::<{ U4096::LIMBS }>(encoded).unwrap();
    assert_eq!(
        message.cmp_vartime(params.modulus().as_ref()),
        Ordering::Less,
        "(raw encryption): expected an encoding below the modulus | received: {}",
        hex(encoded)
    );
    let exponent =
        uint_from_be_bytes::<{ U4096::LIMBS }>(without_leading_zeros(&exponent)).unwrap();
    let ciphertext = FixedMontyForm::new(&message, &params).pow_vartime(&exponent).retrieve();
    let mut out = vec![0; modulus.len()];
    write_be_bytes(&ciphertext, &mut out);
    out
}

/// EME-OAEP encoding (RFC 8017 section 7.1.1 step 2) of `message` with an empty label.
fn oaep_encode<D: Digest>(message: &[u8], seed: &[u8], modulus_length: usize) -> Vec<u8> {
    let hash_length = <D as Digest>::output_size();
    let mut data_block = D::digest([]).to_vec();
    data_block.resize(modulus_length - message.len() - hash_length - 2, 0);
    data_block.push(1);
    data_block.extend_from_slice(message);
    let mut seed = seed.to_vec();
    mgf1_xor::<D>(&mut data_block, &seed);
    mgf1_xor::<D>(&mut seed, &data_block);
    let mut encoded = vec![0];
    encoded.extend(seed);
    encoded.extend(data_block);
    encoded
}

/// Undoes the masking of an encoding from [`oaep_encode`], applies `damage` to the data
/// block `lHash || PS || 0x01 || M`, and masks it again.
fn damage_data_block<D: Digest>(encoded: &mut [u8], damage: impl FnOnce(&mut [u8])) {
    let hash_length = <D as Digest>::output_size();
    let (seed, data_block) = encoded[1..].split_at_mut(hash_length);
    mgf1_xor::<D>(seed, data_block);
    mgf1_xor::<D>(data_block, seed);
    damage(data_block);
    mgf1_xor::<D>(data_block, seed);
    mgf1_xor::<D>(seed, data_block);
}

/// The ways an encoding can be wrong, each applied to a valid encoding of a 32-byte
/// message: the RFC's checks one at a time.
fn damaged_encodings<D: Digest>(valid: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let hash_length = <D as Digest>::output_size();
    let damaged = |damage: &dyn Fn(&mut [u8])| {
        let mut encoded = valid.to_vec();
        damage_data_block::<D>(&mut encoded, damage);
        encoded
    };
    let mut leading_byte_one = valid.to_vec();
    leading_byte_one[0] = 1;
    vec![
        ("leading byte 1", leading_byte_one),
        ("first byte of lHash changed", damaged(&|block| block[0] ^= 1)),
        ("last byte of lHash changed", damaged(&|block| block[hash_length - 1] ^= 0x80)),
        ("a nonzero byte in PS", damaged(&|block| block[hash_length + 3] = 2)),
        (
            "PS ends in 0x02, not 0x01",
            damaged(&|block| {
                let one = block.len() - 33;
                block[one] = 2;
            }),
        ),
        (
            "no 0x01 at all",
            damaged(&|block| {
                let one = block.len() - 33;
                block[one] = 0;
                block[one + 1..].fill(0);
            }),
        ),
    ]
}

/// Compares this decryption with `rsa`'s on keys of `bits` bits for hash `D`: ciphertexts
/// `rsa` made of messages of every size class, the same ciphertexts damaged, random values
/// below the modulus, and hand-made encodings with one thing wrong each. `bits` need not
/// be a multiple of 8.
fn compare_with_the_rsa_crate<D: Digest + sha2::digest::FixedOutputReset>(bits: usize, keys: u64) {
    let hash_length = <D as Digest>::output_size();
    for key_seed in 0..keys {
        let mut rng = HashRng::new(key_seed);
        let key = rsa::PrivateKey::new(&mut rng, bits).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let der = der.as_bytes();
        let modulus = modulus_bytes(&key);
        assert_eq!(bit_length(&modulus), bits, "(generated key seed {key_seed}): modulus bits");
        let modulus_length = modulus.len();
        let longest = modulus_length - 2 * hash_length - 2;
        let context = |what: &str, ciphertext: &[u8]| {
            format!("({what}, {bits}-bit key seed {key_seed}, ciphertext {})", hex(ciphertext))
        };

        for (index, length) in [0, 1, 16, 32, 33, 47, longest - 1, longest].into_iter().enumerate()
        {
            let message: Vec<u8> = (0..length).map(|at| (at * 7 + index) as u8).collect();
            let ciphertext =
                key.to_public_key().encrypt(&mut rng, rsa::Oaep::<D>::new(), &message).unwrap();
            let ours = decrypt_with_der::<D>(der, &ciphertext, &[], key_seed).ok();
            assert_eq!(
                ours.as_deref(),
                Some(message.as_slice()),
                "{}: expected the message rsa encrypted",
                context("valid ciphertext", &ciphertext)
            );
            assert_eq!(ours, rsa_crate_decrypt::<D>(&key, &ciphertext));

            let mut damaged = ciphertext.clone();
            damaged[index * 13 % modulus_length] ^= 0x10;
            let ours = decrypt_with_der::<D>(der, &damaged, &[], key_seed);
            assert!(
                matches!(ours, Err(CryptoError::Unauthentic { .. })),
                "{}: expected Unauthentic | received: {ours:?}",
                context("damaged ciphertext", &damaged)
            );
            assert_eq!(rsa_crate_decrypt::<D>(&key, &damaged), None);
        }

        for round in 0..8_u8 {
            let mut random = vec![0; modulus_length];
            rng.fill_bytes(&mut random);
            // Below the modulus whatever its top byte: under half of it.
            random[0] &= modulus[0] >> 1;
            let ours = decrypt_with_der::<D>(der, &random, &[], key_seed).ok();
            assert_eq!(
                ours,
                rsa_crate_decrypt::<D>(&key, &random),
                "{}: expected the rsa crate's result",
                context(&format!("random value {round}"), &random)
            );
        }

        let message = [0x5a; 32];
        let mut seed = vec![0; hash_length];
        rng.fill_bytes(&mut seed);
        let valid = oaep_encode::<D>(&message, &seed, modulus_length);
        let ciphertext = raw_encrypt(&key, &valid);
        assert_eq!(
            decrypt_with_der::<D>(der, &ciphertext, &[], key_seed).ok().as_deref(),
            Some(message.as_slice()),
            "{}: expected the hand-made encoding to decrypt",
            context("hand-made encoding", &ciphertext)
        );
        for (what, encoded) in damaged_encodings::<D>(&valid) {
            // A leading byte of 1 can reach the modulus when its top byte is 1 too (a key of
            // 8k + 1 bits); no ciphertext carries such an encoding.
            if encoded.as_slice() >= modulus.as_slice() {
                assert_eq!(what, "leading byte 1", "(hand-made encoding at or over the modulus)");
                continue;
            }
            let ciphertext = raw_encrypt(&key, &encoded);
            let ours = decrypt_with_der::<D>(der, &ciphertext, &[], key_seed);
            assert!(
                matches!(ours, Err(CryptoError::Unauthentic { .. })),
                "{}: expected Unauthentic | received: {ours:?}",
                context(what, &ciphertext)
            );
            // `rsa` 0.10 skips the leading byte and opens this one; RFC 8017 section 7.1.2
            // step 3g requires it to be zero, and so does Wycheproof ("First byte is 1").
            let rsa_crate_opens = what == "leading byte 1";
            assert_eq!(
                rsa_crate_decrypt::<D>(&key, &ciphertext).is_some(),
                rsa_crate_opens,
                "({what}): expected the rsa crate to open it: {rsa_crate_opens}"
            );
        }
    }
}

#[test]
fn agrees_with_the_rsa_crate_on_random_2048_bit_keys_with_sha1() {
    compare_with_the_rsa_crate::<Sha1>(2048, 3);
}

#[test]
fn agrees_with_the_rsa_crate_on_random_2048_bit_keys_with_sha256() {
    compare_with_the_rsa_crate::<Sha256>(2048, 1);
}

#[test]
fn agrees_with_the_rsa_crate_on_random_1024_bit_keys() {
    compare_with_the_rsa_crate::<Sha1>(1024, 8);
    compare_with_the_rsa_crate::<Sha256>(1024, 8);
}

#[test]
fn agrees_with_the_rsa_crate_on_keys_of_a_bit_more_than_whole_bytes() {
    // A top byte of 1: the ciphertext has a byte more than the modulus' bits fill.
    compare_with_the_rsa_crate::<Sha1>(1025, 2);
    compare_with_the_rsa_crate::<Sha256>(2049, 1);
}

#[test]
fn agrees_with_the_rsa_crate_on_keys_of_a_bit_less_than_whole_bytes() {
    // A top byte of at most 0x7f: the leading byte of an encoding never reaches it.
    compare_with_the_rsa_crate::<Sha1>(2047, 1);
    compare_with_the_rsa_crate::<Sha256>(2047, 1);
}

#[test]
fn a_key_the_decryption_would_refuse_is_refused_when_it_is_loaded() {
    use crate::crypto::test_support::TEST_PRIVATE_KEY_4098_BITS_DER;
    // `rsa` takes it, so without the check an unlock would too.
    let reference = rsa::PrivateKey::from_pkcs8_der(TEST_PRIVATE_KEY_4098_BITS_DER).unwrap();
    assert_eq!(bit_length(&modulus_bytes(&reference)), 4098, "(fixture modulus bits)");
    let error =
        RsaPrivateKey::from_pkcs8_der(SecretBytes::new(TEST_PRIVATE_KEY_4098_BITS_DER.to_vec()))
            .unwrap_err();
    assert_eq!(
        error.to_string(),
        "(RSA private key): expected a modulus of 1024 to 4096 bits | received: 4098 bits"
    );
}

#[test]
fn opens_the_ciphertexts_the_rsa_crate_makes_for_3072_and_4096_bit_keys() {
    for (seed, bits) in [(30, 3072), (40, 4096)] {
        let mut rng = HashRng::new(seed);
        let key = rsa::PrivateKey::new(&mut rng, bits).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let message = b"an organization key";
        let ciphertext =
            key.to_public_key().encrypt(&mut rng, rsa::Oaep::<Sha1>::new(), message).unwrap();
        let opened = decrypt_with_der::<Sha1>(der.as_bytes(), &ciphertext, &[], seed);
        assert_eq!(
            opened.as_deref().ok(),
            Some(message.as_slice()),
            "({bits}-bit key seed {seed}): expected the message | received: {opened:?}"
        );
    }
}

#[test]
fn refuses_ciphertexts_of_the_wrong_size_or_not_below_the_modulus() {
    let der = test_private_key_der();
    let key = rsa::PrivateKey::from_pkcs8_der(&der).unwrap();
    let modulus = key.n().to_be_bytes();
    let modulus = without_leading_zeros(&modulus).to_vec();
    for (what, ciphertext) in [
        ("empty", Vec::new()),
        ("one byte short", vec![1; modulus.len() - 1]),
        ("one byte long", vec![1; modulus.len() + 1]),
        ("the modulus itself", modulus.clone()),
        ("all ones", vec![0xff; modulus.len()]),
    ] {
        let error = decrypt_with_der::<Sha1>(&der, &ciphertext, &[], 1).unwrap_err();
        assert_eq!(
            error.to_string(),
            CryptoError::Unauthentic { what: WHAT }.to_string(),
            "({what} ciphertext): expected Unauthentic"
        );
    }
}

#[test]
fn refuses_keys_outside_the_sizes_it_takes_and_keys_that_do_not_fit_together() {
    let der = test_private_key_der();
    let key = RsaPrivateKey::from_pkcs8_der(SecretBytes::new(der)).unwrap();
    let fields = crate::crypto::keys::rsa_key_fields(key.pkcs8_der()).unwrap();
    let ciphertext = vec![1; 256];
    let attempt = |fields: &RsaPrivateKeyRef<'_>, ciphertext: &[u8]| {
        decrypt::<Sha1>(fields, ciphertext, &[], &mut HashRng::new(2)).unwrap_err().to_string()
    };

    let small_modulus = [0xc3; 127];
    let large_modulus = [0xc3; 513];
    let even_modulus = [0xc2; 256];
    let mut other_exponent = fields.private_exponent.as_bytes().to_vec();
    other_exponent[100] ^= 1;
    let cases: [(&str, RsaPrivateKeyRef<'_>, &str); 4] = [
        (
            "1016-bit modulus",
            RsaPrivateKeyRef {
                modulus: rsa::pkcs1::UintRef::new(&small_modulus).unwrap(),
                ..fields.clone()
            },
            "(RSA private key): expected a modulus of 1024 to 4096 bits | received: 1016 bits",
        ),
        (
            "4104-bit modulus",
            RsaPrivateKeyRef {
                modulus: rsa::pkcs1::UintRef::new(&large_modulus).unwrap(),
                ..fields.clone()
            },
            "(RSA private key): expected a modulus of 1024 to 4096 bits | received: 4104 bits",
        ),
        (
            "even modulus",
            RsaPrivateKeyRef {
                modulus: rsa::pkcs1::UintRef::new(&even_modulus).unwrap(),
                ..fields.clone()
            },
            "(RSA private key): expected an odd modulus | received: an even one",
        ),
        (
            "private exponent of another key",
            RsaPrivateKeyRef {
                private_exponent: rsa::pkcs1::UintRef::new(&other_exponent).unwrap(),
                ..fields.clone()
            },
            "(RSA private key): expected a private exponent that matches the public key | received: another one",
        ),
    ];
    for (what, fields, expected) in cases {
        assert_eq!(attempt(&fields, &ciphertext), expected, "({what})");
    }
}

#[test]
fn integers_read_and_write_big_endian_bytes_and_refuse_longer_ones() {
    let bytes: Vec<u8> = (1..=20).collect();
    let value = uint_from_be_bytes::<{ U2048::LIMBS }>(&bytes).unwrap();
    assert_eq!(
        value.as_words()[0],
        Word::from_be_bytes(bytes[20 - Limb::BYTES..].try_into().unwrap())
    );
    let mut out = vec![0xee; 24];
    write_be_bytes(&value, &mut out);
    assert_eq!(&out[..4], &[0; 4], "(written integer): expected zeros above its value");
    assert_eq!(
        &out[4..],
        bytes.as_slice(),
        "(written integer): expected the bytes it was read from"
    );

    assert!(uint_from_be_bytes::<{ U2048::LIMBS }>(&[1; 256]).is_some(), "(256 bytes)");
    assert!(
        uint_from_be_bytes::<{ U2048::LIMBS }>(&[0; 257]).is_none(),
        "(257 bytes): expected None for more bytes than 2048 bits hold"
    );
    assert_eq!(uint_from_be_bytes::<{ U2048::LIMBS }>(&[]), Some(Uint::ZERO), "(no bytes)");
}

#[test]
fn leading_zeros_and_bit_lengths_of_big_endian_integers() {
    assert_eq!(without_leading_zeros(&[0, 0, 1, 0]), &[1, 0]);
    assert_eq!(without_leading_zeros(&[0, 0]), &[] as &[u8]);
    assert_eq!(bit_length(&[]), 0);
    assert_eq!(bit_length(&[1]), 1);
    assert_eq!(bit_length(&[0x80, 0]), 16);
    assert_eq!(bit_length(&[0x7f; 256]), 2047);
}

#[test]
fn mgf1_masks_with_the_rfc_8017_construction() {
    // The MGF1 examples of Wikipedia's "Mask generation function" article. The 50-byte
    // masks are longer than one hash, so the counter moves past 0.
    let sha1_cases = [
        ("foo", "1ac907"),
        ("foo", "1ac9075cd4"),
        ("bar", "bc0c655e01"),
        (
            "bar",
            "bc0c655e016bc2931d85a2e675181adcef7f581f76df2739da74faac41627be2f7f415c89e983fd0ce80ced9878641cb4876",
        ),
    ];
    for (seed, expected) in sha1_cases {
        let mut mask = vec![0; expected.len() / 2];
        mgf1_xor::<Sha1>(&mut mask, seed.as_bytes());
        assert_eq!(hex(&mask), expected, "(MGF1-SHA-1 of {seed}, {} bytes)", mask.len());
    }
    let mut mask = vec![0; 50];
    mgf1_xor::<Sha256>(&mut mask, b"bar");
    assert_eq!(
        hex(&mask),
        "382576a7841021cc28fc4c0948753fb8312090cea942ea4c4e735d10dc724b155f9f6069f289d61daca0cb814502ef04eae1",
        "(MGF1-SHA-256 of bar, 50 bytes)"
    );
}
