// SPDX-License-Identifier: GPL-3.0-or-later

use std::time::{Duration, Instant};

use chaveiro_core::seal::{SESSION_KEY_LEN, SealingSession, SessionKey};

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

/// The environment variables that make [`memory_image_child`] the child of
/// [`a_child_holding_an_enclave_session_has_no_copy_of_its_key_in_memory`]. The key comes
/// as two hex shares whose XOR is the key, so neither the environment nor the search's
/// own memory holds the key's bytes.
const CHILD_MASK_VARIABLE: &str = "CHAVEIRO_TEST_SEALING_CHILD_MASK";
const CHILD_MASKED_KEY_VARIABLE: &str = "CHAVEIRO_TEST_SEALING_CHILD_MASKED_KEY";
const CHILD_MODE_VARIABLE: &str = "CHAVEIRO_TEST_SEALING_CHILD_MODE";
const CHILD_FOUND: &str = "chaveiro sealing child found the key:";
const CHILD_TEST: &str = "sealing::secure_enclave::system::tests::memory_image_child";

#[link(name = "System")]
unsafe extern "C" {
    static mach_task_self_: u32;
    fn mach_vm_region(
        task: u32,
        address: *mut u64,
        size: *mut u64,
        flavor: i32,
        info: *mut i32,
        count: *mut u32,
        object_name: *mut u32,
    ) -> i32;
    fn mach_vm_read_overwrite(task: u32, address: u64, size: u64, data: u64, read: *mut u64)
    -> i32;
}

/// `VM_REGION_BASIC_INFO_64` and its `VM_REGION_BASIC_INFO_COUNT_64`, in 32-bit words; the
/// info's first word is the region's current protection, its fourth whether it is shared.
const VM_REGION_BASIC_INFO_64: i32 = 9;
const VM_REGION_BASIC_INFO_COUNT_64: u32 = 9;
const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;
const INFO_SHARED: usize = 3;

/// Whether the search reads a region with this basic info: readable, and not a read-only
/// shared mapping (the dyld shared cache, mapped files), which the process cannot have
/// written a key into and which take most of the search's time.
fn region_may_hold_a_copy(info: &[i32]) -> bool {
    let readable = info[0] & VM_PROT_READ != 0;
    let read_only_shared = info[0] & VM_PROT_WRITE == 0 && info[INFO_SHARED] != 0;
    readable && !read_only_shared
}

#[test]
fn the_search_skips_read_only_shared_regions_only() {
    let info = |protection: i32, shared: i32| [protection, 7, 0, shared, 0, 0, 0, 0, 0];
    assert!(region_may_hold_a_copy(&info(VM_PROT_READ | VM_PROT_WRITE, 0)), "(private rw)");
    assert!(region_may_hold_a_copy(&info(VM_PROT_READ | VM_PROT_WRITE, 1)), "(shared rw)");
    assert!(region_may_hold_a_copy(&info(VM_PROT_READ, 0)), "(private read-only)");
    assert!(!region_may_hold_a_copy(&info(VM_PROT_READ, 1)), "(shared read-only)");
    assert!(!region_may_hold_a_copy(&info(0, 0)), "(unreadable)");
}

fn decode_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|digits| u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap())
        .collect()
}

/// Where `haystack` holds `mask XOR masked`, if it does, compared byte by byte so the key
/// itself is never put together in memory.
fn find_masked(haystack: &[u8], mask: &[u8], masked: &[u8]) -> Option<usize> {
    let first = mask[0] ^ masked[0];
    let mut from = 0;
    while from + mask.len() <= haystack.len() {
        // SAFETY: the range `from..` is within `haystack`; `memchr` only reads it.
        let found = unsafe {
            libc::memchr(haystack[from..].as_ptr().cast(), i32::from(first), haystack.len() - from)
        };
        if found.is_null() {
            return None;
        }
        let at = from + (found as usize - haystack[from..].as_ptr() as usize);
        if at + mask.len() > haystack.len() {
            return None;
        }
        if haystack[at..at + mask.len()]
            .iter()
            .zip(mask.iter().zip(masked))
            .all(|(byte, (mask, masked))| byte ^ mask == *masked)
        {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// Where this process's readable memory holds `mask XOR masked`, if it does: the address,
/// and the region's bounds and protection. Read region by region with `mach_vm_region` and
/// `mach_vm_read_overwrite` on its own task. The window the regions are copied into is
/// skipped: it only ever holds what was read before.
fn find_masked_in_own_memory(mask: &[u8], masked: &[u8]) -> Option<String> {
    const WINDOW: u64 = 1 << 20;
    let overlap = mask.len() as u64 - 1;
    let mut window = vec![0u8; (WINDOW + overlap) as usize];
    let window_start = window.as_ptr() as u64;
    let window_end = window_start + window.len() as u64;
    // SAFETY: a static the system library defines, read once.
    let task = unsafe { mach_task_self_ };
    let mut address: u64 = 0;
    loop {
        let mut size: u64 = 0;
        let mut info = [0i32; VM_REGION_BASIC_INFO_COUNT_64 as usize];
        let mut count = VM_REGION_BASIC_INFO_COUNT_64;
        let mut object_name: u32 = 0;
        // SAFETY: every out pointer is writable and `info` holds `count` words.
        let result = unsafe {
            mach_vm_region(
                task,
                &raw mut address,
                &raw mut size,
                VM_REGION_BASIC_INFO_64,
                info.as_mut_ptr(),
                &raw mut count,
                &raw mut object_name,
            )
        };
        if result != 0 {
            // KERN_INVALID_ADDRESS: no region at or after `address`.
            return None;
        }
        let end = address + size;
        if region_may_hold_a_copy(&info) {
            let mut offset = address;
            while offset < end {
                let length = (end - offset).min(WINDOW + overlap);
                let chunk_end = offset + length;
                if chunk_end <= window_start || offset >= window_end {
                    let mut read: u64 = 0;
                    // SAFETY: the destination is `window`, writable for `length` bytes,
                    // and the source range is not part of it.
                    let result = unsafe {
                        mach_vm_read_overwrite(
                            task,
                            offset,
                            length,
                            window.as_mut_ptr() as u64,
                            &raw mut read,
                        )
                    };
                    let found = (result == 0)
                        .then(|| find_masked(&window[..read as usize], mask, masked))
                        .flatten();
                    if let Some(at) = found {
                        return Some(format!(
                            "at {:#x}, in the region {address:#x}..{end:#x} (protection {})",
                            offset + at as u64,
                            info[0]
                        ));
                    }
                }
                if chunk_end >= end {
                    break;
                }
                // Overlap the windows by less than the key, so none is cut in two.
                offset = chunk_end - overlap;
            }
        }
        address = end;
    }
}

#[test]
fn find_masked_finds_the_xor_of_the_shares_only() {
    let mask = [0x0f, 0xf0, 0x55];
    let masked = [0x01 ^ 0x0f, 0x02 ^ 0xf0, 0x03 ^ 0x55];
    assert_eq!(find_masked(&[9, 1, 1, 2, 3, 9], &mask, &masked), Some(2), "(key at offset 2)");
    assert_eq!(find_masked(&[1, 2, 9, 1, 2], &mask, &masked), None, "(key never whole)");
    assert_eq!(find_masked(&[1, 2], &mask, &masked), None, "(haystack shorter than the key)");
}

/// The child: puts the key together from the two shares and holds it in an enclave
/// session (mode `enclave`), wiping its own copy after one seal and open, or in its own
/// memory (`in-process`, the search's control). Then searches its own memory and prints
/// whether it found the key. Does nothing when run as an ordinary test.
#[test]
fn memory_image_child() {
    let (Ok(mask), Ok(masked), Ok(mode)) = (
        std::env::var(CHILD_MASK_VARIABLE),
        std::env::var(CHILD_MASKED_KEY_VARIABLE),
        std::env::var(CHILD_MODE_VARIABLE),
    ) else {
        return;
    };
    let (mask, masked) = (decode_hex(&mask), decode_hex(&masked));
    let mut key = SecretBytes::new(vec![0; SESSION_KEY_LEN]);
    for (byte, (mask, masked)) in key.expose_mut().iter_mut().zip(mask.iter().zip(&masked)) {
        *byte = mask ^ masked;
    }
    let held: (Option<super::super::WrappedSessionKey>, Option<SecretBytes>) = match mode.as_str() {
        "enclave" => {
            let enclave_key = SystemEnclaveKey::create().unwrap();
            let session =
                super::super::WrappedSessionKey::wrap(Box::new(enclave_key), key.expose()).unwrap();
            drop(key);
            // Where a copy is found says which step left it: the wrap or a seal and open.
            if let Some(place) = find_masked_in_own_memory(&mask, &masked) {
                println!("{CHILD_FOUND} true, after the wrap, {place}");
                return;
            }
            let nonce = [1; chaveiro_core::seal::SEAL_NONCE_LEN];
            let sealed = session.seal(&nonce, b"", b"in use").unwrap();
            assert_eq!(session.open(&nonce, b"", &sealed).unwrap().expose(), b"in use");
            (Some(session), None)
        }
        _ => (None, Some(key)),
    };
    match find_masked_in_own_memory(&mask, &masked) {
        Some(place) => println!("{CHILD_FOUND} true, {place}"),
        None => println!("{CHILD_FOUND} false"),
    }
    drop(held);
}

/// Where a child that holds a random key as `mode` says it found the key's bytes in its own
/// readable memory, if it did.
fn key_in_child_memory(mode: &str) -> Option<String> {
    let mut mask = [0u8; SESSION_KEY_LEN];
    let mut masked = [0u8; SESSION_KEY_LEN];
    chaveiro_core::seal::random_bytes("test", &mut mask).unwrap();
    chaveiro_core::seal::random_bytes("test", &mut masked).unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD_MASK_VARIABLE, hex(&mask))
        .env(CHILD_MASKED_KEY_VARIABLE, hex(&masked))
        .env(CHILD_MODE_VARIABLE, mode)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "(child {mode}): expected success | received: {} {stdout} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let report = stdout.split(CHILD_FOUND).nth(1).and_then(|rest| rest.lines().next());
    match report.map(str::trim) {
        Some(found) if found.starts_with("true") => Some(found.to_owned()),
        Some("false") => None,
        other => panic!(
            "(child {mode}): expected \"{CHILD_FOUND} true|false\" | received: {other:?} in \
             {stdout}"
        ),
    }
}

/// A child holding an enclave session must have no copy of the session key in its memory;
/// one holding the key itself must, or the search proves nothing.
#[test]
fn a_child_holding_an_enclave_session_has_no_copy_of_its_key_in_memory() {
    if let Err(error) = SystemEnclaveKey::create() {
        println!("::notice title=Secure Enclave memory image::no enclave key: {error}");
        assert!(
            std::env::var_os(REQUIRE_VARIABLE).is_none(),
            "({REQUIRE_VARIABLE} set): expected a Secure Enclave key | received: {error}"
        );
        return;
    }
    assert!(
        key_in_child_memory("in-process").is_some(),
        "(control, a key held in the child's memory): expected the search to find it"
    );
    let found = key_in_child_memory("enclave");
    assert_eq!(
        found, None,
        "(a key held in an enclave session): expected no copy in the child's memory"
    );
}
