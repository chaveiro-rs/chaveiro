// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn every_code_the_framework_answers_to_a_signature_maps_to_the_failure_the_agent_acts_on() {
    let table: [(Option<isize>, &str); 8] = [
        (Some(-128), "Cancelled"),
        (Some(-2), "Cancelled"),
        (Some(-25_293), "NotAuthenticated"),
        (Some(-1), "NotAuthenticated"),
        (Some(-8), "NotAuthenticated"),
        (Some(-25_308), "Failed"),
        (Some(-4), "Failed"),
        (None, "Failed"),
    ];
    for (code, expected) in table {
        let failure = signing_failure(code, "error text");
        let kind = match failure {
            EnclaveFailure::Cancelled(_) => "Cancelled",
            EnclaveFailure::NotAuthenticated(_) => "NotAuthenticated",
            EnclaveFailure::Failed(_) => "Failed",
            EnclaveFailure::NoEnclave(_)
            | EnclaveFailure::BlobRejected(_)
            | EnclaveFailure::BlobUnreadable(_) => "Other",
        };
        assert_eq!(kind, expected, "(code {code:?}): expected the failure the table names");
    }
}

#[test]
fn every_code_the_framework_answers_to_a_decryption_maps_to_the_failure_quick_unlock_acts_on() {
    // A key that is gone or no longer opens (fingerprints enrolled since, another Mac) is a
    // blob the enclave does not take; a prompt the user failed is retried.
    let table: [(Option<isize>, &str); 9] = [
        (Some(-128), "Cancelled"),
        (Some(-2), "Cancelled"),
        (Some(-25_293), "NotAuthenticated"),
        (Some(-8), "NotAuthenticated"),
        (Some(-25_300), "BlobRejected"),
        (Some(-7), "BlobRejected"),
        (Some(-25_308), "Failed"),
        (Some(-50), "Failed"),
        (None, "Failed"),
    ];
    for (code, expected) in table {
        let kind = match decryption_failure(code, "error text") {
            EnclaveFailure::Cancelled(_) => "Cancelled",
            EnclaveFailure::NotAuthenticated(_) => "NotAuthenticated",
            EnclaveFailure::BlobRejected(_) => "BlobRejected",
            EnclaveFailure::BlobUnreadable(_) => "BlobUnreadable",
            EnclaveFailure::Failed(_) => "Failed",
            EnclaveFailure::NoEnclave(_) => "NoEnclave",
        };
        assert_eq!(
            kind, expected,
            "(decryption code {code:?}): expected the failure the table names"
        );
    }
}

#[test]
fn only_the_codes_of_a_blob_that_is_no_key_make_a_load_failure_a_rejected_blob() {
    // A rejected blob costs the caller its envelope, so a load that fails for a reason that
    // may pass (the token daemon not ready, an XPC error, no code at all) stays `Failed`.
    let table: [(Option<isize>, &str); 10] = [
        (Some(-50), "BlobRejected"),
        // CryptoTokenKit's TKErrorCodeCorruptedData ("corrupted objectID detected"), as a
        // garbage blob gets on macOS: the code comes without its domain, so it is not enough
        // to delete anything for, and the user is told that the blob may be corrupted.
        (Some(-3), "BlobUnreadable"),
        (Some(-26_275), "BlobRejected"),
        (Some(-25_300), "BlobRejected"),
        (Some(-25_308), "Failed"),
        (Some(-128), "Failed"),
        (Some(-108), "Failed"),
        (Some(-4), "Failed"),
        (Some(1), "Failed"),
        (None, "Failed"),
    ];
    for (code, expected) in table {
        let kind = match load_failure(
            code,
            "(Secure Enclave): expected to load | received: x".into(),
        ) {
            EnclaveFailure::BlobRejected(_) => "BlobRejected",
            EnclaveFailure::BlobUnreadable(_) => "BlobUnreadable",
            EnclaveFailure::Failed(_) => "Failed",
            other => panic!(
                "(load code {code:?}): expected BlobRejected | BlobUnreadable | Failed | received: {other:?}"
            ),
        };
        assert_eq!(kind, expected, "(load code {code:?}): expected the failure the table names");
    }
}

#[test]
fn a_blob_of_no_bytes_or_more_than_the_callers_store_is_refused_before_the_framework() {
    for length in [0, 65_536, 100_000] {
        let blob = vec![1; length];
        let Some(EnclaveFailure::BlobRejected(reason)) = blob_shape_failure(&blob) else {
            panic!(
                "(blob of {length} bytes): expected BlobRejected | received: {:?}",
                blob_shape_failure(&blob)
            );
        };
        assert!(
            reason.starts_with("(Secure Enclave key blob): expected 1 to 65535 bytes")
                && reason.ends_with(&format!("received: {length} bytes")),
            "(blob of {length} bytes): expected the limits and the length | received: {reason}"
        );
    }
    for length in [1, 40, 65_535] {
        assert_eq!(
            blob_shape_failure(&vec![1; length]),
            None,
            "(blob of {length} bytes): expected it left to the framework"
        );
    }
}

#[test]
fn a_decryption_failure_names_what_was_expected_and_what_the_system_said() {
    for code in [Some(-128), Some(-25_293), Some(-25_300), Some(-25_308), Some(-50), None] {
        let text = decryption_failure(code, "OSStatus -50 - the text").to_string();
        assert!(
            text.starts_with("(Secure Enclave decryption): expected ")
                && text.contains("| received: OSStatus -50 - the text"),
            "(code {code:?}): expected the form `(what): expected X | received: Y` | received: {text}"
        );
    }
}

#[test]
fn a_signature_failure_names_what_was_expected_and_what_the_system_said() {
    for code in [Some(-128), Some(-25_293), Some(-25_308), Some(-50), None] {
        let text = signing_failure(code, "OSStatus -50 - the text").to_string();
        assert!(
            text.starts_with("(Secure Enclave signature): expected ")
                && text.ends_with("| received: OSStatus -50 - the text"),
            "(code {code:?}): expected the form `(what): expected X | received: Y` | received: {text}"
        );
    }
}

#[test]
fn a_created_key_prints_its_lengths_and_never_its_blob() {
    let created = CreatedEnclaveKey { blob: vec![0xAB; 3], public_point: vec![4; 65] };
    let shown = format!("{created:?}");
    assert!(
        shown.contains("blob_length: 3") && shown.contains("public_point_length: 65"),
        "(Debug of a created key): expected the lengths | received: {shown}"
    );
    // 0xAB is 171 in the Debug of a byte vector.
    assert!(!shown.contains("171"), "(Debug of a created key): the blob leaked: {shown}");
}
