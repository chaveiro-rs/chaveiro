// SPDX-License-Identifier: GPL-3.0-or-later

//! The real Secure Enclave, from a test binary that carries no entitlement and only the
//! linker's ad hoc signature. Where it gives no key, the tests print a `::notice::` with the
//! system's reason and pass, unless the variable below says this Mac must have one.

use std::time::Instant;

use super::*;

/// Set to `1` to make the tests fail, instead of noting the reason, where this Mac's
/// Secure Enclave gives no key.
const REQUIRE_VARIABLE: &str = "CHAVEIRO_TEST_SECURE_ENCLAVE";

/// A key made without a prompt, or why this Mac gives none (printed for the CI log).
fn unprompted_key(test: &str) -> Option<CreatedEnclaveKey> {
    match SystemEnclaveKeys.create_key(EnclaveAccess::Unprompted) {
        Ok(created) => Some(created),
        Err(failure) => {
            println!(
                "::notice title=Secure Enclave SSH key::{test}: no key from this Mac: {failure}"
            );
            assert!(
                std::env::var_os(REQUIRE_VARIABLE).is_none(),
                "({REQUIRE_VARIABLE} set): expected a Secure Enclave key | received: {failure}"
            );
            None
        }
    }
}

/// A DER `SEQUENCE { INTEGER r, INTEGER s }`, as X9.62 writes an ECDSA signature.
fn is_der_ecdsa_signature(der: &[u8]) -> bool {
    der.first() == Some(&0x30)
        && usize::from(der.get(1).copied().unwrap_or(0)) + 2 == der.len()
        && der.get(2) == Some(&0x02)
}

#[test]
fn a_key_made_without_a_prompt_comes_back_from_its_blob_and_signs() {
    let started = Instant::now();
    let Some(created) = unprompted_key("create") else { return };
    let created_in = started.elapsed();
    assert_eq!(created.public_point.len(), P256_POINT_LENGTH, "(public point length)");
    assert_eq!(created.public_point.first(), Some(&0x04), "(public point): expected 0x04 first");
    assert!(!created.blob.is_empty(), "(blob): expected the key's wrapped blob | received: none");

    let again = SystemEnclaveKeys.public_point(&created.blob).unwrap();
    assert_eq!(
        again, created.public_point,
        "(public half of the key loaded from its blob): expected the key that was made"
    );
    let started = Instant::now();
    let signature =
        SystemEnclaveKeys.sign(&created.blob, b"data the client asked to sign").unwrap();
    let signed_in = started.elapsed();
    assert!(
        is_der_ecdsa_signature(&signature),
        "(signature): expected a DER SEQUENCE of two INTEGERs | received: {signature:02x?}"
    );
    println!(
        "::notice title=Secure Enclave SSH key::made in {created_in:?} with a blob of {} bytes; \
         loaded and signed again from the blob in {signed_in:?}",
        created.blob.len()
    );
}

#[test]
fn two_keys_have_two_blobs_and_each_blob_gives_back_its_own_key() {
    let (Some(first), Some(second)) = (unprompted_key("first"), unprompted_key("second")) else {
        return;
    };
    assert_ne!(first.blob, second.blob, "(blobs of two keys): expected them to differ");
    assert_ne!(first.public_point, second.public_point, "(public halves of two keys)");
    assert_eq!(SystemEnclaveKeys.public_point(&second.blob).unwrap(), second.public_point);
    assert_eq!(SystemEnclaveKeys.public_point(&first.blob).unwrap(), first.public_point);
}

#[test]
fn a_secret_encrypted_to_a_key_comes_back_only_through_that_key() {
    let (Some(first), Some(second)) = (unprompted_key("first"), unprompted_key("second")) else {
        return;
    };
    let secret = [0x5c_u8; 32];
    let sealed = SystemEnclaveKeys.encrypt(&first.blob, &secret).unwrap();
    assert!(
        !sealed.windows(secret.len()).any(|window| window == secret),
        "(ciphertext): expected the secret hidden | received: it in the clear"
    );
    let again = SystemEnclaveKeys.encrypt(&first.blob, &secret).unwrap();
    assert_ne!(sealed, again, "(two encryptions): expected an ephemeral key each time");

    let opened = SystemEnclaveKeys.decrypt(&first.blob, &sealed).unwrap();
    assert_eq!(opened.expose(), secret, "(decryption with the key's own blob)");
    assert_eq!(SystemEnclaveKeys.decrypt(&first.blob, &again).unwrap().expose(), secret);

    // Another key cannot open it: the failure is the framework's, whatever its code.
    assert!(
        SystemEnclaveKeys.decrypt(&second.blob, &sealed).is_err(),
        "(decryption with another key): expected a failure"
    );
    let mut damaged = sealed.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    assert!(
        SystemEnclaveKeys.decrypt(&first.blob, &damaged).is_err(),
        "(decryption of a damaged ciphertext): expected a failure"
    );
}

#[test]
fn a_blob_that_is_not_a_key_neither_encrypts_nor_decrypts() {
    let Some(created) = unprompted_key("encrypt refusal") else { return };
    let sealed = SystemEnclaveKeys.encrypt(&created.blob, b"x").unwrap();

    // No bytes at all is refused before the framework is asked.
    let encrypted = SystemEnclaveKeys.encrypt(&[], b"x");
    assert!(
        matches!(encrypted, Err(EnclaveFailure::BlobRejected(_))),
        "(encryption with an empty blob): expected BlobRejected | received: {encrypted:?}"
    );
    let decrypted = SystemEnclaveKeys.decrypt(&[], &sealed);
    assert!(
        matches!(decrypted, Err(EnclaveFailure::BlobRejected(_))),
        "(decryption with an empty blob): expected BlobRejected | received: {decrypted:?}"
    );

    // Bytes of an unknown format are the framework's to judge. The runner answers `-3` for
    // them, which is too general a code to delete an envelope for, so it is
    // `BlobUnreadable`; a framework that answers with a code that says the blob is no key
    // gives BlobRejected. Either way it is a refusal, and never a key.
    let garbage = vec![0x5a; 40];
    let encrypted = SystemEnclaveKeys.encrypt(&garbage, b"x");
    assert!(
        matches!(
            encrypted,
            Err(EnclaveFailure::BlobRejected(_)
                | EnclaveFailure::BlobUnreadable(_)
                | EnclaveFailure::Failed(_))
        ),
        "(encryption with a blob of 40 bytes that is no key): expected a refusal | received: {encrypted:?}"
    );
    let decrypted = SystemEnclaveKeys.decrypt(&garbage, &sealed);
    assert!(
        matches!(
            decrypted,
            Err(EnclaveFailure::BlobRejected(_)
                | EnclaveFailure::BlobUnreadable(_)
                | EnclaveFailure::Failed(_))
        ),
        "(decryption with a blob of 40 bytes that is no key): expected a refusal | received: {decrypted:?}"
    );
}

/// A blob the enclave does not take is refused, not turned into a new key: the call that
/// loads a key makes one when it is not given the blob's attribute.
#[test]
fn a_blob_that_is_not_one_of_this_enclave_is_refused_not_replaced_by_a_new_key() {
    let Some(created) = unprompted_key("refusal") else { return };
    let mut corrupted = created.blob.clone();
    for byte in corrupted.iter_mut().rev().take(8) {
        *byte ^= 0xff;
    }
    for (label, blob) in [
        ("garbage", vec![0x5a; 40]),
        ("empty", Vec::new()),
        ("the blob with its last bytes flipped", corrupted),
    ] {
        match SystemEnclaveKeys.public_point(&blob) {
            // Which of the three depends on the framework's code, as above.
            Err(
                EnclaveFailure::BlobRejected(reason)
                | EnclaveFailure::BlobUnreadable(reason)
                | EnclaveFailure::Failed(reason),
            ) => assert!(
                reason.starts_with("(Secure Enclave"),
                "({label}): expected a refusal worded `(what): expected X | received: Y` | received: {reason}"
            ),
            // A framework that loads a damaged blob must still give the key it was made as.
            Ok(point) => assert_eq!(
                point, created.public_point,
                "({label}): expected a refusal, or the original key | received: another key"
            ),
            Err(other) => panic!("({label}): expected a refusal | received: {other:?}"),
        }
    }
    let signed = SystemEnclaveKeys.sign(&[], b"x");
    assert!(
        matches!(signed, Err(EnclaveFailure::BlobRejected(_))),
        "(signature with an empty blob): expected BlobRejected | received: {signed:?}"
    );
}

/// Regression: signing and reading the public half reported every failed load as a blob that
/// is no key. The same load must mean the same to every call that makes it.
#[test]
fn a_failed_load_means_the_same_to_every_call() {
    let Some(created) = unprompted_key("failed load") else { return };
    let sealed = SystemEnclaveKeys.encrypt(&created.blob, b"x").unwrap();
    let garbage = vec![0x5a; 40];
    let expected = SystemEnclaveKeys.decrypt(&garbage, &sealed).map(drop).unwrap_err();
    let signed = SystemEnclaveKeys.sign(&garbage, b"x").map(drop);
    assert_eq!(signed, Err(expected.clone()), "(signature)");
    let public = SystemEnclaveKeys.public_point(&garbage).map(drop);
    assert_eq!(public, Err(expected), "(public half)");
}
