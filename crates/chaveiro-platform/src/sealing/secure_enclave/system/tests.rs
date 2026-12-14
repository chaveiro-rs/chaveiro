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

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFTypeRef;
    fn CFStringCreateWithCString(
        allocator: CFTypeRef,
        text: *const c_char,
        encoding: u32,
    ) -> CFStringRef;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
}

/// Set by the CI step that locks the runner's screen, to run
/// [`an_enclave_key_unwraps_while_the_screen_is_locked`].
const SCREEN_LOCK_VARIABLE: &str = "CHAVEIRO_TEST_SCREEN_LOCK";

/// Whether the login session's screen is locked: `CGSSessionScreenIsLocked` true in
/// `CGSessionCopyCurrentDictionary`. `None` without a window server session.
fn screen_is_locked() -> Option<bool> {
    // SAFETY: no arguments; the result follows the Copy rule.
    let session = unsafe { CGSessionCopyCurrentDictionary() };
    let session = Owned::new(session, "copy the window server session", ptr::null()).ok()?;
    // SAFETY: a NUL-terminated literal; the result follows the Create rule.
    let key = unsafe {
        CFStringCreateWithCString(
            ptr::null(),
            c"CGSSessionScreenIsLocked".as_ptr(),
            CF_STRING_ENCODING_UTF8,
        )
    };
    let key = Owned::new(key, "make the lock key", ptr::null()).ok()?;
    // SAFETY: a valid dictionary and key; the value is borrowed from the dictionary.
    let value = unsafe { CFDictionaryGetValue(session.0, key.0) };
    // SAFETY: both are valid CoreFoundation objects; `CFEqual` only reads them.
    Some(!value.is_null() && unsafe { CFEqual(value, kCFBooleanTrue) } != 0)
}

/// Locks the screen with `pmset displaysleepnow` and waits up to a minute for the window
/// server to say so. False when the runner's session did not lock.
fn lock_the_screen() -> bool {
    let status = std::process::Command::new("pmset").arg("displaysleepnow").status().unwrap();
    assert!(status.success(), "(pmset displaysleepnow): expected success | received {status}");
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if screen_is_locked() == Some(true) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

/// An enclave key made without access control, as each session's is, must keep unwrapping
/// while the screen is locked: the agent seals and opens on a locked Mac (a key added by a
/// timer, a vault synced in the background). A key made during the lock must work too.
/// Runs only where the CI step that locks the screen sets [`SCREEN_LOCK_VARIABLE`].
#[test]
fn an_enclave_key_unwraps_while_the_screen_is_locked() {
    if std::env::var_os(SCREEN_LOCK_VARIABLE).is_none() {
        return;
    }
    let key = match SystemEnclaveKey::create() {
        Ok(key) => key,
        Err(error) => {
            println!("::notice title=Secure Enclave, locked screen::no enclave key: {error}");
            return;
        }
    };
    let wrapped = key.wrap(&[9; SESSION_KEY_LEN]).unwrap();
    assert_eq!(key.unwrap(&wrapped).unwrap().expose(), [9; SESSION_KEY_LEN], "(unlocked)");
    if !lock_the_screen() {
        println!(
            "::warning::pmset displaysleepnow did not lock the session (CGSSessionScreenIsLocked \
             never true); the enclave unwrap while locked went unchecked"
        );
        return;
    }
    let unwrapped = key.unwrap(&wrapped).map(|key| key.expose() == [9; SESSION_KEY_LEN]);
    let created = SystemEnclaveKey::create().and_then(|new_key| {
        let wrapped = new_key.wrap(&[3; SESSION_KEY_LEN])?;
        new_key.unwrap(&wrapped).map(|key| key.expose() == [3; SESSION_KEY_LEN])
    });
    println!(
        "::notice title=Secure Enclave, locked screen::with the screen locked, unwrap with a \
         key made before the lock: {unwrapped:?}; a key made, wrapped and unwrapped during \
         the lock: {created:?}"
    );
    assert_eq!(unwrapped, Ok(true), "(unwrap of a key made before the lock, screen locked)");
    assert_eq!(created, Ok(true), "(a key made and used while the screen is locked)");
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

