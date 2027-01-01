// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_ssh_parse::wire::Reader;
use ssh_key::Signature;

use super::testing::FakeEnclaveKeys;
use super::*;
use crate::device::ECDSA_P256_ALGORITHM;
use crate::device::ssh_keygen_interop::assert_ssh_keygen_accepts;

const ENTRY: &str = "laptop";

/// A source for a key just made in `keys`, and the key as the configuration would list it.
fn source_over(keys: Arc<dyn EnclaveKeys>) -> (EnclaveKeySource, CreatedEnclaveSshKey) {
    let created = create_enclave_key(keys.as_ref(), EnclaveAccess::UserPresence).unwrap();
    let blob = decode_blob(&created.blob).unwrap();
    let source = EnclaveKeySource::listing(keys, ENTRY, blob, created.public.clone());
    (source, created)
}

fn fake_source() -> (EnclaveKeySource, Arc<FakeEnclaveKeys>, CreatedEnclaveSshKey) {
    let keys = Arc::new(FakeEnclaveKeys::new());
    let (source, created) = source_over(keys.clone());
    (source, keys, created)
}

/// The `r` and `s` of an SSH ECDSA signature, as the bodies of their two `mpint`s.
fn mpints_of(signature: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut outer = Reader::new(signature);
    assert_eq!(outer.string("name").unwrap(), ECDSA_P256_ALGORITHM.as_bytes());
    let inner = outer.string("signature").unwrap();
    outer.finish("signature").unwrap();
    let mut inner = Reader::new(inner);
    let r = inner.string("r").unwrap().to_vec();
    let s = inner.string("s").unwrap().to_vec();
    inner.finish("r and s").unwrap();
    (r, s)
}

/// A DER `SEQUENCE { INTEGER r, INTEGER s }` made by hand from the bodies of its integers.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut content = vec![0x02, r.len().try_into().unwrap()];
    content.extend_from_slice(r);
    content.extend([0x02, s.len().try_into().unwrap()]);
    content.extend_from_slice(s);
    let mut sequence = vec![0x30, content.len().try_into().unwrap()];
    sequence.extend(content);
    sequence
}

// --- the signature encoding, against a fixed vector ---

/// The vector: an `r` of 32 bytes `C3` (top bit set, so DER gives it a zero byte in front) and
/// an `s` of the single byte 05. The wire form is written out, not built with the writer the
/// code under test uses.
#[test]
fn a_der_signature_with_the_top_bit_set_and_a_short_s_encodes_to_the_fixed_wire_vector() {
    let mut der_signature = vec![0x30, 0x26, 0x02, 0x21, 0x00];
    der_signature.extend([0xC3; 32]);
    der_signature.extend([0x02, 0x01, 0x05]);

    let mut expected = vec![0, 0, 0, 19];
    expected.extend(b"ecdsa-sha2-nistp256");
    expected.extend([0, 0, 0, 42]); // 4 + 33 for r, 4 + 1 for s
    expected.extend([0, 0, 0, 33, 0x00]);
    expected.extend([0xC3; 32]);
    expected.extend([0, 0, 0, 1, 0x05]);

    assert_eq!(
        ssh_signature_from_der(&der_signature).unwrap(),
        expected,
        "(DER r with the top bit set and a one-byte s): expected the fixed SSH wire vector"
    );
}

#[test]
fn an_r_without_its_top_bit_stays_short_and_a_non_minimal_der_zero_is_dropped() {
    // 31 bytes with the top bit clear: an mpint of 31 bytes, no zero byte in front.
    let r = [0x41; 31];
    let (encoded_r, encoded_s) =
        mpints_of(&ssh_signature_from_der(&der(&r, &[0x00, 0x01])).unwrap());
    assert_eq!(encoded_r, r, "(31-byte r, top bit clear): expected the bytes as they are");
    assert_eq!(encoded_s, [0x01], "(s of 00 01, a zero in front it need not have): expected [01]");
}

#[test]
fn a_der_signature_that_is_not_two_positive_integers_is_refused_with_what_it_is() {
    let cases: [(&str, Vec<u8>, &str); 9] = [
        ("empty", Vec::new(), "nothing where a DER element should be"),
        ("an INTEGER where the SEQUENCE is", vec![0x02, 0x01, 0x01], "tag 0x02 where 0x30"),
        ("a sequence cut short", vec![0x30, 0x10, 0x02, 0x01], "16 bytes of content in 2"),
        ("trailing bytes", [der(&[1], &[2]), vec![0]].concat(), "1 bytes after the sequence"),
        ("a negative r", der(&[0x80], &[2]), "r is a negative INTEGER"),
        ("an empty s", der(&[1], &[]), "s is an INTEGER of no bytes"),
        ("one integer only", vec![0x30, 0x03, 0x02, 0x01, 0x01], "nothing where a DER element"),
        ("a third element", vec![0x30, 0x09, 0x02, 1, 1, 0x02, 1, 2, 0x02, 1, 3], "bytes after s"),
        ("a length of 0x82", vec![0x30, 0x82, 0x00, 0x04], "a DER length byte 0x82"),
    ];
    for (label, bytes, expected) in cases {
        let error = ssh_signature_from_der(&bytes).unwrap_err();
        assert!(
            matches!(&error, DeviceError::Failed(reason)
                if reason.starts_with("(Secure Enclave signature): expected a DER SEQUENCE of two positive INTEGERs | received: ")
                    && reason.contains(expected)),
            "({label}): expected Failed naming {expected:?} | received: {error:?}"
        );
    }
}

// --- the blob and the public key ---

#[test]
fn a_blob_round_trips_as_base64_and_a_bad_one_says_what_is_wrong() {
    let blob: Vec<u8> = (0..=255).collect();
    assert_eq!(decode_blob(&encode_blob(&blob)).unwrap(), blob);
    assert_eq!(decode_blob(&format!("  {}\n", encode_blob(&blob))).unwrap(), blob);
    for (label, text, expected) in [
        ("not base64", "not base64!", "expected base64"),
        ("nothing", "", "expected 1 to 4096 bytes | received: 0 bytes"),
        ("too long", &encode_blob(&vec![1; MAX_BLOB_LENGTH + 1]), "received: 4097 bytes"),
    ] {
        let error = decode_blob(text).unwrap_err();
        assert!(
            error.starts_with("(Secure Enclave blob): ") && error.contains(expected),
            "({label}): expected a refusal naming {expected:?} | received: {error}"
        );
    }
}

#[test]
fn only_a_p256_point_is_a_public_key_of_the_enclave() {
    let (_, _, created) = fake_source();
    let KeyDataPoint(point) = KeyDataPoint::of(&created.public);
    assert_eq!(public_key_of_point(&point).unwrap(), created.public);
    for (label, bytes) in
        [("empty", vec![]), ("a short point", vec![4; 33]), ("compressed", vec![2; 33])]
    {
        let error = public_key_of_point(&bytes).unwrap_err();
        assert!(
            matches!(&error, KeyError::Malformed(reason)
                if reason.starts_with("(Secure Enclave public key): expected a P-256 point | received: ")),
            "({label}): expected Malformed in the form `(what): expected X | received: Y` | received: {error:?}"
        );
    }
}

/// The SEC1 point a listed key holds, read back from its SSH blob.
struct KeyDataPoint(Vec<u8>);

impl KeyDataPoint {
    fn of(public: &PublicKeyInfo) -> Self {
        let mut reader = Reader::new(&public.blob);
        assert_eq!(reader.string("type").unwrap(), b"ecdsa-sha2-nistp256");
        assert_eq!(reader.string("curve").unwrap(), b"nistp256");
        Self(reader.string("point").unwrap().to_vec())
    }
}

// --- create ---

#[test]
fn a_key_is_made_with_the_access_asked_and_listed_by_its_public_half() {
    let keys = FakeEnclaveKeys::new();
    for access in [EnclaveAccess::UserPresence, EnclaveAccess::BiometryCurrentSet] {
        let created = create_enclave_key(&keys, access).unwrap();
        assert_eq!(created.public.algorithm, "ECDSA P-256");
        assert!(!created.blob.is_empty(), "(blob): expected the base64 of the wrapped key");
    }
    assert_eq!(
        keys.accesses(),
        [EnclaveAccess::UserPresence, EnclaveAccess::BiometryCurrentSet],
        "(access controls of the keys made): expected the ones asked for, in order"
    );
}

#[test]
fn a_key_whose_blob_gives_back_another_key_is_refused_and_not_stored() {
    let keys = FakeEnclaveKeys::new();
    keys.make_blobs_that_give_back_another_key();
    let error = create_enclave_key(&keys, EnclaveAccess::UserPresence).unwrap_err();
    assert!(
        matches!(&error, EnclaveFailure::Failed(reason)
            if reason.contains("expected the blob to give back the key that was made | received: another key")),
        "(a blob that loads another key): expected Failed | received: {error:?}"
    );
}

#[test]
fn a_mac_without_an_enclave_refuses_to_make_a_key_with_the_reason() {
    let reason =
        "(Secure Enclave): expected to create a key in the Secure Enclave | received: error -4";
    let error =
        create_enclave_key(&FakeEnclaveKeys::without_enclave(reason), EnclaveAccess::UserPresence)
            .unwrap_err();
    assert_eq!(error, EnclaveFailure::NoEnclave(reason.to_owned()));
}

// --- sign ---

#[test]
fn a_signature_verifies_against_the_listed_key_and_carries_the_nistp256_name() {
    let (source, keys, created) = fake_source();
    let data = b"session identifier and login request";
    let signature = source.sign(data, SignFlags(0), &|| false).unwrap();
    verify_as_sshd_does(&created.public, data, &signature)
        .expect("(login signature): expected it to verify");
    assert!(
        verify_as_sshd_does(&created.public, b"other data", &signature).is_err(),
        "(other data): expected it not to verify"
    );
    let parsed = Signature::try_from(signature.as_slice()).unwrap();
    assert_eq!(parsed.algorithm().as_str(), ECDSA_P256_ALGORITHM);
    let signed = keys.signed();
    assert_eq!(signed.len(), 1);
    // The enclave hashes the data itself, so it is handed the request's bytes, not a digest.
    assert_eq!(signed[0].1, data, "(data the enclave signed): expected the request's bytes");
}

#[test]
fn a_cancelled_or_failed_prompt_is_a_refusal_and_the_next_request_signs() {
    for failure in [
        EnclaveFailure::Cancelled("(Secure Enclave signature): expected the prompt answered | received: -128".into()),
        EnclaveFailure::NotAuthenticated("(Secure Enclave signature): expected the user's fingerprint accepted | received: -25293".into()),
    ] {
        let (source, keys, _created) = fake_source();
        keys.fail_the_next_signature_with(failure.clone());
        let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
        assert!(
            matches!(&error, DeviceError::Refused(reason) if reason.contains(ENTRY)),
            "({failure:?}): expected Refused naming the key | received: {error:?}"
        );
        assert!(
            source.sign(b"data", SignFlags(0), &|| false).is_ok(),
            "({failure:?}): expected the next request to sign"
        );
    }
}

#[test]
fn a_mac_without_an_enclave_is_a_missing_device_with_the_reason() {
    let reason =
        "(Secure Enclave key): expected a Mac with a Secure Enclave | received: none on test";
    let (_, _, created) = fake_source();
    let keys = Arc::new(FakeEnclaveKeys::without_enclave(reason));
    let source = EnclaveKeySource::listing(keys, ENTRY, vec![1], created.public);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert_eq!(error, DeviceError::Missing(reason.to_owned()), "(no enclave)");
}

#[test]
fn a_blob_this_enclave_does_not_take_is_unavailable_and_nothing_is_signed() {
    let (source, keys, _created) = fake_source();
    keys.reject_every_blob();
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyUnavailable(reason)
            if reason.contains(ENTRY) && reason.contains("made on another Mac")),
        "(rejected blob): expected KeyUnavailable naming the key | received: {error:?}"
    );
    assert!(keys.signed().is_empty(), "(rejected blob): expected nothing signed");
}

/// Regression: a blob the system calls corrupted was reported as a device that failed, with
/// no word about the blob.
#[test]
fn a_blob_that_may_be_corrupted_is_unavailable_and_says_so() {
    let (source, keys, _created) = fake_source();
    let reason = "(Secure Enclave): expected to load the key from its blob | received: error -3: corrupted objectID detected";
    keys.fail_every_load_with(EnclaveFailure::BlobUnreadable(reason.to_owned()));
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyUnavailable(said)
            if said.contains(ENTRY) && said.contains(reason) && said.contains("may be corrupted")),
        "(corrupted blob): expected KeyUnavailable with the system's reason | received: {error:?}"
    );
    assert!(keys.signed().is_empty(), "(corrupted blob): expected nothing signed");

    // A failure that says nothing of the blob is not blamed on it.
    keys.fail_every_load_with(EnclaveFailure::Failed("the token daemon is not ready".to_owned()));
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Failed(said) if !said.contains("corrupted")),
        "(load that failed): expected Failed | received: {error:?}"
    );
}

#[test]
fn a_blob_that_loads_another_key_than_the_listed_one_is_refused_before_any_prompt() {
    let keys = Arc::new(FakeEnclaveKeys::new());
    let listed = create_enclave_key(keys.as_ref(), EnclaveAccess::UserPresence).unwrap();
    let other = create_enclave_key(keys.as_ref(), EnclaveAccess::UserPresence).unwrap();
    // The entry lists the first key's public half beside the second key's blob.
    let source = EnclaveKeySource::listing(
        keys.clone(),
        ENTRY,
        decode_blob(&other.blob).unwrap(),
        listed.public,
    );
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyChanged(reason) if reason.contains("expected the key that was listed")),
        "(blob of another key): expected KeyChanged | received: {error:?}"
    );
    assert!(keys.signed().is_empty(), "(blob of another key): expected nothing signed");
}

#[test]
fn a_client_that_left_gets_no_signature() {
    let (source, keys, _created) = fake_source();
    let error = source.sign(b"data", SignFlags(0), &|| true).unwrap_err();
    assert!(
        matches!(error, DeviceError::Refused(_)),
        "(client left before): expected Refused | received: {error:?}"
    );
    assert!(keys.signed().is_empty(), "(client left): expected the enclave never asked");
    // A client that leaves while the prompt is open: the enclave signs, the answer is dropped.
    let asked = std::cell::Cell::new(0);
    let leaves_during_the_prompt = || {
        asked.set(asked.get() + 1);
        asked.get() > 1
    };
    let error = source.sign(b"data", SignFlags(0), &leaves_during_the_prompt).unwrap_err();
    assert!(
        matches!(error, DeviceError::Refused(_)),
        "(client left during the prompt): expected Refused | received: {error:?}"
    );
    assert_eq!(keys.signed().len(), 1, "(client left during the prompt): the enclave had signed");
}

#[test]
fn a_signature_by_another_key_is_refused_before_it_is_returned() {
    let (source, keys, _created) = fake_source();
    keys.sign_with_another_key();
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyChanged(reason) if reason.contains("expected one the listed key")),
        "(signature by another key): expected KeyChanged | received: {error:?}"
    );
}

#[test]
fn bytes_that_are_not_a_signature_are_refused_with_what_they_are() {
    let (source, keys, _created) = fake_source();
    keys.answer_signatures_with(&[0x30, 0x00]);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Failed(reason) if reason.contains("expected a DER SEQUENCE")),
        "(a sequence of nothing): expected Failed naming the DER form | received: {error:?}"
    );
}

#[test]
fn the_debug_of_a_source_names_the_key_and_no_blob() {
    let (source, _keys, created) = fake_source();
    let text = format!("{source:?}");
    assert!(text.contains(ENTRY) && text.contains(&created.public.fingerprint), "{text}");
    assert!(!text.contains(&created.blob), "(debug): expected no blob | received: {text}");
}

// --- the system's enclave ---

#[test]
fn the_platform_enclave_is_the_secure_enclave_or_refuses_with_a_reason_in_the_expected_form() {
    match platform_enclave() {
        Ok(_) if cfg!(target_os = "macos") => {}
        Ok(_) => panic!("(an enclave off macOS): expected a refusal | received: an enclave"),
        Err(EnclaveFailure::NoEnclave(reason)) => {
            assert!(
                reason.starts_with('(')
                    && reason.contains("): expected ")
                    && reason.contains(" | received: "),
                "(no enclave): expected (what): expected X | received: Y | received: {reason}"
            );
            assert!(
                reason.contains("macOS only"),
                "(enclave off macOS): expected it to say so | received: {reason}"
            );
        }
        Err(other) => {
            panic!("(platform enclave): expected an enclave or NoEnclave | received: {other:?}")
        }
    }
}

// --- OpenSSH as the judge ---

/// `ssh-keygen -Y verify` accepts what the source signs and refuses it for other data. The
/// enclave is the fake, whose keys are software P-256 keys, so what this checks is the
/// encoding of `r` and `s`, which is the part that is this crate's.
#[test]
fn ssh_keygen_verifies_a_signature_made_through_the_source() {
    let (source, _keys, created) = fake_source();
    assert_ssh_keygen_accepts("Secure Enclave fake", &source, &created.public, 40);
}

/// The real enclave of the Mac the test runs on, from a binary with no entitlement: a key
/// made without a prompt (the only kind a runner can use), served through the source, signs a
/// login that the `ssh-key` check sshd uses accepts, and `ssh-keygen -Y verify` accepts its
/// commit signatures. Where the enclave gives no key, the test says why and passes, unless
/// `CHAVEIRO_TEST_SECURE_ENCLAVE` is set.
#[cfg(target_os = "macos")]
#[test]
fn the_secure_enclave_of_this_mac_signs_what_sshd_and_ssh_keygen_accept() {
    let keys = platform_enclave().unwrap();
    let created = match create_enclave_key(keys.as_ref(), EnclaveAccess::Unprompted) {
        Ok(created) => created,
        Err(failure) => {
            println!("::notice title=Secure Enclave SSH source::no key from this Mac: {failure}");
            assert!(
                std::env::var_os("CHAVEIRO_TEST_SECURE_ENCLAVE").is_none(),
                "(CHAVEIRO_TEST_SECURE_ENCLAVE set): expected a Secure Enclave key | received: {failure}"
            );
            return;
        }
    };
    let blob = decode_blob(&created.blob).unwrap();
    let source = EnclaveKeySource::listing(keys, ENTRY, blob, created.public.clone());
    let data = b"session identifier and login request";
    let signature = source.sign(data, SignFlags(0), &|| false).unwrap();
    verify_as_sshd_does(&created.public, data, &signature)
        .expect("(login signature of the real enclave): expected it to verify");
    let (r, s) = mpints_of(&signature);
    assert!(
        r.len() <= 33 && s.len() <= 33,
        "(mpints of the real signature): expected at most 33 bytes each | received: {} and {}",
        r.len(),
        s.len()
    );
    assert_ssh_keygen_accepts("Secure Enclave", &source, &created.public, 10);
    println!(
        "::notice title=Secure Enclave SSH source::a key made without a prompt signed 11 requests that ssh-key and ssh-keygen verified; r is {} bytes and s {} bytes in the last login signature",
        r.len(),
        s.len()
    );
}
