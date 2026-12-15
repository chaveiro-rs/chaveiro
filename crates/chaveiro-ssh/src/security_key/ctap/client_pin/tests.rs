// SPDX-License-Identifier: GPL-3.0-or-later

//! The PIN/UV auth protocols against published known answers (NIST SP 800-38A, RFC 4231,
//! RFC 5903, the SHA-256 of "1234"), and the commands and answers against bytes written out
//! from the CTAP 2.1 specification. The specification itself carries no test vectors, so the
//! primitives are checked one by one and the protocol by an independent derivation.

use super::*;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(pair, 16).unwrap()
        })
        .collect()
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().unwrap_or_else(|_| panic!("expected {N} bytes | received: {}", bytes.len()))
}

/// A secret with `key` as the AES key, for the primitives' known answers.
fn secret_with_key(protocol: Protocol, key: &[u8]) -> SharedSecret {
    SharedSecret { protocol, aes_key: Zeroizing::new(array(key)) }
}

fn answer_with(status: u8, entries: Vec<(Value, Value)>) -> Vec<u8> {
    let mut answer = vec![status];
    answer.extend_from_slice(&cbor::encode(&Value::Map(entries)));
    answer
}

const NIST_KEY: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
const NIST_IV: &str = "000102030405060708090a0b0c0d0e0f";
const NIST_PLAINTEXT: &str = "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51";
const NIST_CIPHERTEXT: &str = "f58c4c04d6e5f1ba779eabfb5f7bfbd6 9cfc4e967edb808d679f777bc6702c7d";

#[test]
fn aes_256_cbc_matches_nist_sp_800_38a_f_2_5_in_both_protocols() {
    let plaintext = hex(NIST_PLAINTEXT);
    let ciphertext = hex(NIST_CIPHERTEXT);

    // Protocol 2 sends the IV in front of the ciphertext.
    let two = secret_with_key(Protocol::Two, &hex(NIST_KEY));
    let sealed = two.encrypt_with_iv(&plaintext, array(&hex(NIST_IV))).unwrap();
    assert_eq!(sealed, [hex(NIST_IV), ciphertext.clone()].concat(), "(protocol 2 encrypt)");
    assert_eq!(&*two.decrypt(&sealed).unwrap(), &plaintext, "(protocol 2 decrypt)");

    // Protocol 1 has no IV on the wire and uses zeros, whatever the caller offers: its
    // known answer is protocol 2's with a zero IV, minus the IV.
    let one = secret_with_key(Protocol::One, &hex(NIST_KEY));
    let zero_iv_ciphertext = two.encrypt_with_iv(&plaintext, [0; 16]).unwrap().split_off(16);
    assert_eq!(one.encrypt_with_iv(&plaintext, array(&hex(NIST_IV))).unwrap(), zero_iv_ciphertext);
    assert_eq!(&*one.decrypt(&zero_iv_ciphertext).unwrap(), &plaintext, "(protocol 1 decrypt)");
}

#[test]
fn encryption_takes_whole_blocks_and_decryption_whole_blocks_after_the_iv() {
    let one = secret_with_key(Protocol::One, &[7; 32]);
    let two = secret_with_key(Protocol::Two, &[7; 32]);
    for length in [0, 1, 15, 17] {
        let error = one.encrypt(&vec![0; length]).unwrap_err();
        assert!(
            matches!(&error, AuthenticatorError::Failed(message) if message.contains("whole 16-byte blocks") && message.contains(&format!("{length} bytes"))),
            "(encrypt {length}) received: {error:?}"
        );
    }
    // Protocol 2: nothing, an IV alone and a partial block are all malformed.
    for length in [0, 8, 16, 17, 40] {
        let error = two.decrypt(&vec![0; length]).unwrap_err();
        assert!(
            matches!(&error, AuthenticatorError::Failed(message) if message.contains("(PIN/UV auth decryption)") && message.contains(&format!("{length} bytes"))),
            "(decrypt {length}) received: {error:?}"
        );
    }
    assert!(one.decrypt(&[0; 17]).is_err() && one.decrypt(&[]).is_err());
}

#[test]
fn a_random_iv_makes_protocol_2_ciphertexts_differ_and_protocol_1_ones_equal() {
    let two = secret_with_key(Protocol::Two, &[9; 32]);
    let one = secret_with_key(Protocol::One, &[9; 32]);
    let block = [0x42u8; 16];
    assert_ne!(two.encrypt(&block).unwrap(), two.encrypt(&block).unwrap());
    assert_eq!(two.encrypt(&block).unwrap().len(), 32, "(protocol 2): expected IV and one block");
    assert_eq!(one.encrypt(&block).unwrap(), one.encrypt(&block).unwrap());
    assert_eq!(one.encrypt(&block).unwrap().len(), 16, "(protocol 1): expected one block");
}

#[test]
fn protocol_1_derives_the_key_as_the_sha256_of_the_point() {
    // SHA-256 of 32 zero bytes.
    let expected = hex("66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925");
    let secret = SharedSecret::derive(Protocol::One, &[0; 32]).unwrap();
    assert_eq!(&*secret.aes_key, expected.as_slice());
}

#[test]
fn protocol_2_derives_the_aes_key_with_hkdf_sha256_over_a_zero_salt() {
    // RFC 5869 written out with HMAC: PRK = HMAC(salt, IKM), T(1) = HMAC(PRK, info | 0x01).
    let point = [0x5a; 32];
    let hmac = |key: &[u8], data: &[u8]| {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    };
    let pseudo_random_key = hmac(&[0; 32], &point);
    let expected = hmac(&pseudo_random_key, &[b"CTAP2 AES key".as_slice(), &[1]].concat());

    let secret = SharedSecret::derive(Protocol::Two, &point).unwrap();

    assert_eq!(&*secret.aes_key, expected.as_slice());
}

#[test]
fn authenticate_is_hmac_sha256_cut_to_16_bytes_for_protocol_1_and_whole_for_protocol_2() {
    // RFC 4231, test case 2.
    let expected = hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    let message = b"what do ya want for nothing?";
    assert_eq!(Protocol::Two.authenticate(b"Jefe", message).unwrap(), expected);
    assert_eq!(Protocol::One.authenticate(b"Jefe", message).unwrap(), expected[..16]);
}

#[test]
fn the_ecdh_point_matches_rfc_5903_section_8_1() {
    let i = hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
    let responder_x = hex("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63");
    let responder_y = hex("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");
    let shared_x = hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");
    let device = PublicKey::from_sec1_bytes(&[vec![4], responder_x, responder_y].concat()).unwrap();

    let point = PlatformKey::from_scalar(&i).unwrap().point_x(&device);

    assert_eq!(&*point, shared_x.as_slice());
}

#[test]
fn both_sides_of_a_key_agreement_reach_the_same_keys_in_both_protocols() {
    for protocol in [Protocol::One, Protocol::Two] {
        let platform = PlatformKey::generate().unwrap();
        let device = PlatformKey::generate().unwrap();
        let platform_secret = platform.agree(protocol, &device.secret.public_key()).unwrap();
        let device_secret = device.agree(protocol, &platform.secret.public_key()).unwrap();

        assert_eq!(platform_secret.aes_key, device_secret.aes_key, "({protocol:?})");
        let sealed = platform_secret.encrypt(&[3; 16]).unwrap();
        assert_eq!(&*device_secret.decrypt(&sealed).unwrap(), &[3; 16], "({protocol:?})");
    }
}

#[test]
fn a_scalar_that_is_not_a_p256_key_is_refused_by_name() {
    for scalar in [&[0u8; 32][..], &[1u8; 5][..], &[0xff; 32][..]] {
        let error = PlatformKey::from_scalar(scalar).unwrap_err();
        assert!(
            matches!(&error, AuthenticatorError::Failed(message) if message.contains("P-256 scalar")),
            "({} bytes) received: {error:?}",
            scalar.len()
        );
    }
}

#[test]
fn the_platform_key_is_the_cose_key_of_the_specification() {
    let platform = PlatformKey::generate().unwrap();
    let encoded = cbor::encode(&platform.cose_key());
    // A map of 5: 1 -> 2 (EC2), 3 -> -25, -1 -> 1 (P-256), -2 and -3 the 32-byte coordinates.
    let expected_start = [0xa5, 0x01, 0x02, 0x03, 0x38, 0x18, 0x20, 0x01, 0x21, 0x58, 0x20];
    assert_eq!(encoded.get(..expected_start.len()), Some(expected_start.as_slice()));
    // What a device reads back out of it is the same point.
    let answer = answer_with(0, vec![(Value::Unsigned(1), platform.cose_key())]);
    assert_eq!(parse_key_agreement(&answer).unwrap(), platform.secret.public_key());
}

#[test]
fn a_key_agreement_answer_without_a_p256_point_says_what_it_lacks() {
    let key = |entries: Vec<(Value, Value)>| {
        answer_with(0, vec![(Value::Unsigned(1), Value::Map(entries))])
    };
    let coordinate =
        |index: u64, length: usize| (Value::Negative(index), Value::Bytes(vec![1; length]));
    let cases = [
        ("no key", answer_with(0, vec![]), "none"),
        (
            "short x",
            key(vec![coordinate(1, 31), coordinate(2, 32)]),
            "a key without 32-byte x and y",
        ),
        ("no y", key(vec![coordinate(1, 32)]), "a key without 32-byte x and y"),
        (
            "off the curve",
            key(vec![coordinate(1, 32), coordinate(2, 32)]),
            "a point that is not on the curve",
        ),
    ];
    for (label, answer, received) in cases {
        let error = parse_key_agreement(&answer).unwrap_err();
        assert!(
            matches!(&error, AuthenticatorError::Failed(message) if message.contains("(CTAP2 key agreement)") && message.ends_with(received)),
            "({label}) expected {received:?} | received: {error:?}"
        );
    }
    assert_eq!(parse_key_agreement(&[0x7f]).unwrap_err(), Status(0x7f).into_error());
}

#[test]
fn the_pin_hash_is_the_first_16_bytes_of_its_sha256() {
    // SHA-256("1234") is 03ac6742 16f3e15c 761ee1a5 e255f067 953623c8 b388b445 9e13f978 d7c846f4.
    assert_eq!(&*pin_hash_left(b"1234"), hex("03ac674216f3e15c761ee1a5e255f067").as_slice());
}

#[test]
fn a_pin_that_cannot_be_right_is_not_sent_and_the_reason_never_holds_it() {
    let short = Err("The PIN has at least 4 characters.".to_owned());
    assert_eq!(check_pin_length(b"123", None), short);
    assert_eq!(
        check_pin_length(&[b'1'; 64], None),
        Err("The PIN has at most 63 bytes.".to_owned())
    );
    assert_eq!(check_pin_length(b"1234", None), Ok(()));
    assert_eq!(check_pin_length(&[b'1'; 63], None), Ok(()));
}

#[test]
fn the_minimum_is_counted_in_code_points_not_bytes() {
    // Two characters in four bytes: too short, though the byte count reaches 4.
    assert_eq!(
        check_pin_length("éé".as_bytes(), None),
        Err("The PIN has at least 4 characters.".to_owned()),
        "(PIN \"éé\"): expected 2 code points to be too short"
    );
    // One emoji is four bytes and one code point.
    assert!(check_pin_length("😀".as_bytes(), None).is_err(), "(PIN of one emoji)");
    assert_eq!(check_pin_length("éééé".as_bytes(), None), Ok(()));
    assert_eq!(
        check_pin_length(&[0xff, 0xfe, 0xfd, 0xfc], None),
        Err("The PIN is not text.".to_owned())
    );
}

#[test]
fn a_minimum_the_device_reports_raises_the_floor_and_a_lower_one_does_not_lower_it() {
    assert_eq!(
        check_pin_length(b"123456", Some(8)),
        Err("The PIN has at least 8 characters.".to_owned())
    );
    assert_eq!(check_pin_length(b"12345678", Some(8)), Ok(()));
    assert_eq!(
        check_pin_length(b"123", Some(2)),
        Err("The PIN has at least 4 characters.".to_owned()),
        "(device minimum 2): expected the CTAP floor of 4 to stand"
    );
}

#[test]
fn the_protocol_is_the_first_the_device_lists_that_the_agent_speaks() {
    assert_eq!(Protocol::preferred(&[2, 1]), Some(Protocol::Two));
    assert_eq!(Protocol::preferred(&[1, 2]), Some(Protocol::One));
    assert_eq!(Protocol::preferred(&[3, 2]), Some(Protocol::Two));
    assert_eq!(Protocol::preferred(&[]), Some(Protocol::One), "(no list): expected protocol 1");
    assert_eq!(Protocol::preferred(&[3, 4]), None);
    assert_eq!((Protocol::One.number(), Protocol::Two.number()), (1, 2));
}

#[test]
fn the_subcommands_are_the_maps_of_the_specification() {
    // 06, then a map of 2: 1 -> protocol, 2 -> subcommand.
    assert_eq!(encode_get_pin_retries(Protocol::One), [0x06, 0xa2, 0x01, 0x01, 0x02, 0x01]);
    assert_eq!(encode_get_key_agreement(Protocol::Two), [0x06, 0xa2, 0x01, 0x02, 0x02, 0x02]);

    let key = Value::Map(vec![(Value::Unsigned(1), Value::Unsigned(2))]);
    let pin_hash_enc = [0xee; 16];
    let token = encode_get_pin_token(Protocol::One, key.clone(), &pin_hash_enc);
    let mut expected = vec![0x06, 0xa4, 0x01, 0x01, 0x02, 0x05, 0x03, 0xa1, 0x01, 0x02];
    expected.extend_from_slice(&[0x06, 0x50]);
    expected.extend_from_slice(&pin_hash_enc);
    assert_eq!(token, expected);

    let permitted = encode_get_token_with_permissions(
        Protocol::Two,
        key,
        &pin_hash_enc,
        PERMISSION_GET_ASSERTION,
        "ssh:",
    );
    let mut expected = vec![0x06, 0xa6, 0x01, 0x02, 0x02, 0x09, 0x03, 0xa1, 0x01, 0x02];
    expected.extend_from_slice(&[0x06, 0x50]);
    expected.extend_from_slice(&pin_hash_enc);
    // 9 -> permissions (ga is 0x02), 10 -> the relying party.
    expected.extend_from_slice(&[0x09, 0x02, 0x0a, 0x64, b's', b's', b'h', b':']);
    assert_eq!(permitted, expected);
}

#[test]
fn the_pin_retries_are_key_3_and_a_missing_one_is_named() {
    let answer = answer_with(0, vec![(Value::Unsigned(3), Value::Unsigned(8))]);
    assert_eq!(parse_pin_retries(&answer).unwrap(), 8);
    // The count of 0x04 power-cycle state beside it does not matter.
    let both = answer_with(
        0,
        vec![(Value::Unsigned(3), Value::Unsigned(2)), (Value::Unsigned(4), Value::Bool(true))],
    );
    assert_eq!(parse_pin_retries(&both).unwrap(), 2);
    for answer in
        [answer_with(0, vec![]), answer_with(0, vec![(Value::Unsigned(3), Value::Unsigned(300))])]
    {
        let error = parse_pin_retries(&answer).unwrap_err();
        assert!(
            matches!(&error, AuthenticatorError::Failed(message) if message.contains("(CTAP2 PIN retries)")),
            "received: {error:?}"
        );
    }
}

#[test]
fn a_token_answer_is_decrypted_and_makes_the_param_of_each_protocol() {
    for (protocol, param_length) in [(Protocol::One, 16), (Protocol::Two, 32)] {
        let secret = secret_with_key(protocol, &[0x21; 32]);
        let token_bytes = [0x77u8; 32];
        let answer = answer_with(
            0,
            vec![(Value::Unsigned(2), Value::Bytes(secret.encrypt(&token_bytes).unwrap()))],
        );

        let TokenAnswer::Token(token) = parse_token_answer(&answer, &secret).unwrap() else {
            panic!("({protocol:?}): expected a token");
        };

        let param = token.param(protocol, &[0x99; 32]).unwrap();
        assert_eq!(param.len(), param_length, "({protocol:?})");
        assert_eq!(param, protocol.authenticate(&token_bytes, &[0x99; 32]).unwrap());
    }
}

#[test]
fn the_pin_statuses_of_a_token_request_are_answers_and_any_other_status_is_an_error() {
    let secret = secret_with_key(Protocol::Two, &[1; 32]);
    assert!(matches!(parse_token_answer(&[0x31], &secret), Ok(TokenAnswer::Invalid)));
    assert!(matches!(parse_token_answer(&[0x32], &secret), Ok(TokenAnswer::Blocked)));
    assert!(matches!(parse_token_answer(&[0x34], &secret), Ok(TokenAnswer::AuthBlocked)));
    assert!(matches!(parse_token_answer(&[0x35], &secret), Ok(TokenAnswer::NotSet)));
    assert_eq!(parse_token_answer(&[0x7f], &secret).unwrap_err(), Status(0x7f).into_error());
    for answer in [vec![0x00], answer_with(0, vec![(Value::Unsigned(2), Value::Bytes(vec![1; 5]))])]
    {
        let error = parse_token_answer(&answer, &secret).unwrap_err();
        assert!(matches!(&error, AuthenticatorError::Failed(_)), "received: {error:?}");
    }
    let no_token = parse_token_answer(&[0x00], &secret).unwrap_err();
    assert!(
        matches!(&no_token, AuthenticatorError::Failed(message) if message.contains("(CTAP2 PIN token)")),
        "received: {no_token:?}"
    );
}

#[test]
fn nothing_secret_is_printed_by_the_debug_of_a_key_a_secret_or_a_token() {
    let secret = secret_with_key(Protocol::Two, &[0xab; 32]);
    let answer = answer_with(
        0,
        vec![(Value::Unsigned(2), Value::Bytes(secret.encrypt(&[0xcd; 32]).unwrap()))],
    );
    let TokenAnswer::Token(token) = parse_token_answer(&answer, &secret).unwrap() else {
        panic!("expected a token");
    };
    let platform = PlatformKey::from_scalar(&[0x11; 32]).unwrap();

    let printed = format!("{secret:?} {token:?} {platform:?}");

    assert_eq!(
        printed,
        "SharedSecret { protocol: Two, .. } PinUvAuthToken(32 bytes) PlatformKey { .. }"
    );
}
