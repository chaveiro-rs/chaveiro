// SPDX-License-Identifier: GPL-3.0-or-later

use std::time::{Duration, Instant};

use chaveiro_core::seal::{SESSION_KEY_LEN, SealingSession};

use super::*;
use crate::sealing::detect_memory_sealer;

/// Set to `1` to make the test fail, instead of noting the reason, where this Mac's
/// Secure Enclave gives no key.
const REQUIRE_VARIABLE: &str = "CHAVEIRO_TEST_SECURE_ENCLAVE";

/// How many unwraps the cost is measured over.
const MEASURED_UNWRAPS: usize = 50;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDictionaryGetValue(dictionary: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    fn CFEqual(first: CFTypeRef, second: CFTypeRef) -> u8;
    fn CFRetain(object: CFTypeRef) -> CFTypeRef;
}

/// `SecretData` wipes the immutable `CFData` it holds, as `SecKeyCreateDecryptedData`
/// returns, through its read-only byte pointer rather than asking for mutable bytes.
#[test]
fn secret_data_wipes_an_immutable_cfdata_before_releasing_it() {
    let immutable = data(&[0x5a; SESSION_KEY_LEN], "test data").unwrap();
    // SAFETY: a valid CFData; the extra reference keeps it alive to be read after the drop,
    // and `Owned` releases it.
    let witness = Owned(unsafe { CFRetain(immutable.0) });
    drop(SecretData(immutable));
    assert_eq!(
        bytes(&witness),
        [0; SESSION_KEY_LEN],
        "(an immutable CFData after SecretData's drop): expected zeroes"
    );
}

#[test]
fn secret_data_copy_of_holds_the_secret_and_wipes_it() {
    let copy = SecretData::copy_of(&[0xa5; SESSION_KEY_LEN]).unwrap();
    assert_eq!(bytes(&copy.0), [0xa5; SESSION_KEY_LEN], "(the copy): expected the secret");
    // SAFETY: as above.
    let witness = Owned(unsafe { CFRetain(copy.0.0) });
    drop(copy);
    assert_eq!(bytes(&witness), [0; SESSION_KEY_LEN], "(the copy after its drop)");
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeyCopyAttributes(key: SecKeyRef) -> CFDictionaryRef;
    fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;
}

/// Checks that `key` lives in the enclave, not in software: its attributes name the
/// Secure Enclave token, its private half refuses to be exported (a software key gives its
/// bytes), and its public half exports. Returns the system's refusal.
fn assert_bound_to_the_enclave(key: &SystemEnclaveKey) -> String {
    // SAFETY: `key.private` is a valid SecKey; the result follows the Copy rule.
    let attributes = unsafe { SecKeyCopyAttributes(key.private.0) };
    let attributes = Owned::new(attributes, "copy the key's attributes", ptr::null()).unwrap();
    // SAFETY: `attributes` is a valid dictionary and the key a framework constant; the
    // value, if any, is borrowed from the dictionary, which outlives its use here.
    let token = unsafe { CFDictionaryGetValue(attributes.0, kSecAttrTokenID) };
    // SAFETY: both are valid CFStrings; `CFEqual` only reads them.
    let in_enclave =
        !token.is_null() && unsafe { CFEqual(token, kSecAttrTokenIDSecureEnclave) } != 0;
    assert!(in_enclave, "(the key's kSecAttrTokenID): expected kSecAttrTokenIDSecureEnclave");

    let mut error: CFErrorRef = ptr::null();
    // SAFETY: a valid SecKey and a writable out pointer; the result and an error follow
    // the Create rule.
    let exported = unsafe { SecKeyCopyExternalRepresentation(key.private.0, &raw mut error) };
    // `Owned::new` reads and releases the error on a refusal; it must not be read again.
    let refusal = match Owned::new(exported, "export the private key", error) {
        Ok(exported) => panic!(
            "(export of the enclave private key): expected a refusal | received: {} bytes",
            bytes(&exported).len()
        ),
        Err(refusal) => refusal.to_string(),
    };

    let mut error: CFErrorRef = ptr::null();
    // SAFETY: as above, with the public half.
    let exported = unsafe { SecKeyCopyExternalRepresentation(key.public.0, &raw mut error) };
    let exported = Owned::new(exported, "export the public key", error).unwrap();
    assert_eq!(bytes(&exported).len(), 65, "(public key): expected an uncompressed P-256 point");
    refusal
}

/// The real enclave, from a test binary that carries no entitlement and only the linker's
/// ad hoc signature. Where it gives no key, detection must fall back with the same
/// reason; where it does, a session seals through it and one unwrap is timed. Both
/// outcomes print a `::notice::` line for the CI log.
#[test]
fn the_secure_enclave_of_this_mac_seals_or_detection_says_why_not() {
    let started = Instant::now();
    let key = match SystemEnclaveKey::create() {
        Ok(key) => key,
        Err(error) => {
            println!(
                "::notice title=Secure Enclave::no key from this Mac's Secure Enclave: {error}"
            );
            assert!(
                std::env::var_os(REQUIRE_VARIABLE).is_none(),
                "({REQUIRE_VARIABLE} set): expected a Secure Enclave key | received: {error}"
            );
            let reason = detect_memory_sealer().map(|sealer| sealer.backend()).unwrap_err();
            assert_eq!(reason, error.to_string(), "(detection without an enclave key)");
            return;
        }
    };
    let created_in = started.elapsed();
    let refusal = assert_bound_to_the_enclave(&key);

    let sealer = detect_memory_sealer().unwrap();
    assert_eq!(sealer.backend(), BACKEND);
    let session = SealingSession::with_sealer(sealer).unwrap();
    let sealed = session.seal(b"vault user key").unwrap();
    assert_eq!(sealed.unseal().unwrap().expose(), b"vault user key");
    drop(session);
    assert!(sealed.unseal().is_err(), "(a value after its enclave key was released)");

    let wrapped = key.wrap(&[7; SESSION_KEY_LEN]).unwrap();
    let mut times: Vec<Duration> = (0..MEASURED_UNWRAPS)
        .map(|_| {
            let started = Instant::now();
            assert_eq!(key.unwrap(&wrapped).unwrap().expose(), [7; SESSION_KEY_LEN]);
            started.elapsed()
        })
        .collect();
    times.sort();
    println!(
        "::notice title=Secure Enclave::ephemeral key created in {created_in:?}, its token \
         the Secure Enclave, its private half refusing export ({refusal}); one unwrap (the \
         cost each seal and open adds): median {:?}, fastest {:?}, slowest {:?} over \
         {MEASURED_UNWRAPS}",
        times[MEASURED_UNWRAPS / 2],
        times[0],
        times[MEASURED_UNWRAPS - 1]
    );
}
