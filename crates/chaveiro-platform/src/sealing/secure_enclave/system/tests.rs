// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::c_char;
use std::ptr;
use std::time::{Duration, Instant};

use chaveiro_core::seal::{SESSION_KEY_LEN, SealingSession, SessionKey};

use super::*;
use crate::corefoundation::{
    CF_STRING_ENCODING_UTF8, CFDataRef, CFDictionaryRef, CFErrorRef, CFStringRef, CFTypeRef,
    SecretData, bytes,
};
use crate::sealing::detect_memory_sealer;
use crate::sec_key::SecKeyRef;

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
    let copy = SecretData::copy_of(&[0xa5; SESSION_KEY_LEN], "copy a test secret").unwrap();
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

/// How long `pmset displaysleepnow` may take to return.
const PMSET_DEADLINE: Duration = Duration::from_secs(5);
/// How long the window server may take to report the lock.
const LOCK_DEADLINE: Duration = Duration::from_secs(20);
/// How long one enclave step (an unwrap, or a key made, wrapped and unwrapped) may take
/// with the screen locked. An unlocked unwrap takes milliseconds.
const ENCLAVE_STEP_DEADLINE: Duration = Duration::from_secs(10);

/// Runs `work` on its own thread and waits up to `limit` for it. A step that does not
/// return in time gives the time waited; its thread is left behind, still blocked.
fn within<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Duration> {
    let started = Instant::now();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // The receiver is gone once the wait gave up; nothing is left to tell.
        let _ = sender.send(work());
    });
    receiver.recv_timeout(limit).map_err(|_| started.elapsed())
}

#[test]
fn within_returns_what_the_work_returned_or_the_time_waited() {
    assert_eq!(within(Duration::from_secs(5), || 7), Ok(7), "(quick work)");
    let waited = within(Duration::from_millis(100), || {
        std::thread::sleep(Duration::from_secs(2));
    })
    .expect_err("(work slower than its limit): expected the time waited | received: Ok");
    assert!(
        waited >= Duration::from_millis(100) && waited < Duration::from_secs(2),
        "(time waited for slow work): expected 100 ms to 2 s | received: {waited:?}"
    );
}

/// Why [`lock_the_screen`] did not lock: which wait ran out, or what failed.
#[derive(Debug, PartialEq)]
enum ScreenLockMissed {
    /// `pmset displaysleepnow` did not return within [`PMSET_DEADLINE`].
    PmsetHung,
    /// The window server never reported `CGSSessionScreenIsLocked` within [`LOCK_DEADLINE`].
    NeverLocked,
}

/// Locks the screen with `pmset displaysleepnow` and waits for the window server to say
/// so. Each wait has its own deadline, well under nextest's limit for the test.
fn lock_the_screen() -> Result<(), ScreenLockMissed> {
    let mut pmset = std::process::Command::new("pmset").arg("displaysleepnow").spawn().unwrap();
    let pmset_deadline = Instant::now() + PMSET_DEADLINE;
    let status = loop {
        if let Some(status) = pmset.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= pmset_deadline {
            let _ = pmset.kill();
            return Err(ScreenLockMissed::PmsetHung);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success(), "(pmset displaysleepnow): expected success | received {status}");
    let lock_deadline = Instant::now() + LOCK_DEADLINE;
    while Instant::now() < lock_deadline {
        if screen_is_locked() == Some(true) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(ScreenLockMissed::NeverLocked)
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
    match lock_the_screen() {
        Ok(()) => {}
        Err(ScreenLockMissed::PmsetHung) => {
            println!(
                "::warning::pmset displaysleepnow did not return within {PMSET_DEADLINE:?}; the \
                 enclave unwrap while locked went unchecked"
            );
            return;
        }
        Err(ScreenLockMissed::NeverLocked) => {
            println!(
                "::warning::pmset displaysleepnow did not lock the session \
                 (CGSSessionScreenIsLocked not true within {LOCK_DEADLINE:?}); the enclave \
                 unwrap while locked went unchecked"
            );
            return;
        }
    }
    // An unwrap that blocks while the screen is locked would hang the agent's seals on a
    // locked Mac: that is a failure of the property under test, not a flaky runner.
    let unwrapped = within(ENCLAVE_STEP_DEADLINE, move || {
        key.unwrap(&wrapped).map(|key| key.expose() == [9; SESSION_KEY_LEN])
    })
    .unwrap_or_else(|waited| {
        panic!(
            "(unwrap of a key made before the lock, screen locked): expected a result within \
             {ENCLAVE_STEP_DEADLINE:?} | received: still blocked after {waited:?}"
        )
    });
    let created = within(ENCLAVE_STEP_DEADLINE, || {
        SystemEnclaveKey::create().and_then(|new_key| {
            let wrapped = new_key.wrap(&[3; SESSION_KEY_LEN])?;
            new_key.unwrap(&wrapped).map(|key| key.expose() == [3; SESSION_KEY_LEN])
        })
    })
    .unwrap_or_else(|waited| {
        panic!(
            "(a key made, wrapped and unwrapped while the screen is locked): expected a result \
             within {ENCLAVE_STEP_DEADLINE:?} | received: still blocked after {waited:?}"
        )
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
/// Separates the found flag from the search's cost in the child's report line.
const SCAN_COST: &str = "; scanned";
const CHILD_TEST: &str = "sealing::secure_enclave::system::tests::memory_image_child";

#[link(name = "System")]
unsafe extern "C" {
    static mach_task_self_: u32;
    fn mach_vm_region_recurse(
        task: u32,
        address: *mut u64,
        size: *mut u64,
        depth: *mut u32,
        info: *mut i32,
        count: *mut u32,
    ) -> i32;
    fn mach_vm_read_overwrite(task: u32, address: u64, size: u64, data: u64, read: *mut u64)
    -> i32;
}

/// `VM_REGION_SUBMAP_INFO_COUNT_64`: `vm_region_submap_info_64`, packed to 4 bytes, in
/// 32-bit words. The word indexes below follow its fields: protection, max_protection,
/// inheritance, offset (two words), user_tag, pages_resident, pages_shared_now_private,
/// pages_swapped_out, pages_dirtied, ref_count, then shadow_depth (u16), external_pager
/// (u8) and share_mode (u8) in one word, then is_submap.
const VM_REGION_SUBMAP_INFO_COUNT_64: u32 = 19;
const SUBMAP_PROTECTION: usize = 0;
const SUBMAP_PAGES_RESIDENT: usize = 6;
const SUBMAP_PAGES_SWAPPED_OUT: usize = 8;
const SUBMAP_SHARE_MODE_WORD: usize = 11;
const SUBMAP_IS_SUBMAP: usize = 12;
const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;
/// `SM_SHARED`, `SM_TRUESHARED` and `SM_SHARED_ALIASED`: memory shared with another
/// process or a file, such as the dyld shared cache's writable pages.
const SHARED_MODES: [u8; 3] = [4, 5, 7];

/// The share mode, the top byte of its word on a little-endian Mac.
fn share_mode(info: &[i32]) -> u8 {
    info[SUBMAP_SHARE_MODE_WORD].to_le_bytes()[3]
}

/// Whether the search reads a leaf region with this submap info: readable and writable,
/// private to the process (copy-on-write data and anonymous memory: the heap, the malloc
/// zones, the stacks), and with a page in memory or swapped out. Code, `__TEXT`, read-only
/// file mappings, the dyld shared cache and untouched reservations cannot hold a key the
/// process wrote, and reading them made the search's time depend on the runner (#306).
fn region_may_hold_a_copy(info: &[i32]) -> bool {
    let protection = info[SUBMAP_PROTECTION];
    let writable = protection & VM_PROT_READ != 0 && protection & VM_PROT_WRITE != 0;
    let private = !SHARED_MODES.contains(&share_mode(info));
    let populated = info[SUBMAP_PAGES_RESIDENT] != 0 || info[SUBMAP_PAGES_SWAPPED_OUT] != 0;
    writable && private && populated
}

/// Submap info for the filter's test: a leaf region with the given protection, share mode
/// and resident pages.
fn submap_info(protection: i32, share_mode: u8, resident: i32) -> [i32; 19] {
    let mut info = [0; VM_REGION_SUBMAP_INFO_COUNT_64 as usize];
    info[SUBMAP_PROTECTION] = protection;
    info[SUBMAP_PAGES_RESIDENT] = resident;
    info[SUBMAP_SHARE_MODE_WORD] = i32::from_le_bytes([0, 0, 0, share_mode]);
    info
}

#[test]
fn the_search_reads_populated_writable_private_regions_only() {
    let read_write = VM_PROT_READ | VM_PROT_WRITE;
    let (cow, private, empty, shared, true_shared, private_aliased) = (1, 2, 3, 4, 5, 6);
    assert!(region_may_hold_a_copy(&submap_info(read_write, private, 4)), "(private rw)");
    assert!(region_may_hold_a_copy(&submap_info(read_write, cow, 4)), "(copy-on-write rw)");
    assert!(region_may_hold_a_copy(&submap_info(read_write, private_aliased, 4)), "(aliased)");
    assert!(!region_may_hold_a_copy(&submap_info(read_write, shared, 4)), "(shared rw)");
    assert!(!region_may_hold_a_copy(&submap_info(read_write, true_shared, 4)), "(true shared)");
    assert!(!region_may_hold_a_copy(&submap_info(VM_PROT_READ, private, 4)), "(read-only)");
    assert!(!region_may_hold_a_copy(&submap_info(VM_PROT_READ, cow, 4)), "(read-only cow)");
    assert!(!region_may_hold_a_copy(&submap_info(0, private, 4)), "(unreadable)");
    assert!(!region_may_hold_a_copy(&submap_info(read_write, empty, 0)), "(untouched)");
    let mut swapped = submap_info(read_write, private, 0);
    swapped[SUBMAP_PAGES_SWAPPED_OUT] = 2;
    assert!(region_may_hold_a_copy(&swapped), "(swapped out)");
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

/// What a search of the process's own memory found and what it cost.
struct OwnMemoryScan {
    /// The address, and the region's bounds and protection, of the first copy found.
    found: Option<String>,
    bytes_scanned: u64,
    elapsed: Duration,
}

impl OwnMemoryScan {
    /// The child's report line after [`CHILD_FOUND`]: `true, <place>` or `false`, then
    /// what the search read and how long it took.
    fn report(&self) -> String {
        let cost = format!("{SCAN_COST} {} bytes in {:?}", self.bytes_scanned, self.elapsed);
        match &self.found {
            Some(place) => format!("true, {place}{cost}"),
            None => format!("false{cost}"),
        }
    }
}

/// Where this process's writable private memory holds `mask XOR masked`, if it does.
/// Walks the regions with `mach_vm_region_recurse`, descending into submaps, reads the
/// ones [`region_may_hold_a_copy`] keeps with `mach_vm_read_overwrite`, and stops at the
/// first copy. The window the regions are copied into is skipped: it only ever holds
/// what was read before.
fn find_masked_in_own_memory(mask: &[u8], masked: &[u8]) -> OwnMemoryScan {
    const WINDOW: u64 = 1 << 20;
    let started = Instant::now();
    let mut bytes_scanned: u64 = 0;
    let overlap = mask.len() as u64 - 1;
    let mut window = vec![0u8; (WINDOW + overlap) as usize];
    let window_start = window.as_ptr() as u64;
    let window_end = window_start + window.len() as u64;
    let finish = |found: Option<String>, bytes_scanned: u64| OwnMemoryScan {
        found,
        bytes_scanned,
        elapsed: started.elapsed(),
    };
    // SAFETY: a static the system library defines, read once.
    let task = unsafe { mach_task_self_ };
    let mut address: u64 = 0;
    let mut depth: u32 = 0;
    loop {
        let mut size: u64 = 0;
        let mut info = [0i32; VM_REGION_SUBMAP_INFO_COUNT_64 as usize];
        let mut count = VM_REGION_SUBMAP_INFO_COUNT_64;
        // SAFETY: every out pointer is writable and `info` holds `count` words.
        let result = unsafe {
            mach_vm_region_recurse(
                task,
                &raw mut address,
                &raw mut size,
                &raw mut depth,
                info.as_mut_ptr(),
                &raw mut count,
            )
        };
        if result != 0 {
            // KERN_INVALID_ADDRESS: no region at or after `address`.
            return finish(None, bytes_scanned);
        }
        if info[SUBMAP_IS_SUBMAP] != 0 {
            // A submap (the shared region holds the dyld cache): ask again one level down
            // for the leaf regions at the same address.
            depth += 1;
            continue;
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
                    if result == 0 {
                        bytes_scanned += read;
                    }
                    let found = (result == 0)
                        .then(|| find_masked(&window[..read as usize], mask, masked))
                        .flatten();
                    if let Some(at) = found {
                        let place = format!(
                            "at {:#x}, in the region {address:#x}..{end:#x} (protection {}, \
                             share mode {})",
                            offset + at as u64,
                            info[SUBMAP_PROTECTION],
                            share_mode(&info)
                        );
                        return finish(Some(place), bytes_scanned);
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
            let after_wrap = find_masked_in_own_memory(&mask, &masked);
            if after_wrap.found.is_some() {
                println!("{CHILD_FOUND} {} (after the wrap)", after_wrap.report());
                return;
            }
            let nonce = [1; chaveiro_core::seal::SEAL_NONCE_LEN];
            let sealed = session.seal(&nonce, b"", b"in use").unwrap();
            assert_eq!(session.open(&nonce, b"", &sealed).unwrap().expose(), b"in use");
            (Some(session), None)
        }
        _ => (None, Some(key)),
    };
    // The control's key sits in `key`'s heap buffer, a writable private malloc region the
    // search reads.
    println!("{CHILD_FOUND} {}", find_masked_in_own_memory(&mask, &masked).report());
    drop(held);
}

/// A child's answer: where it found the key's bytes, if it did, and what its search read
/// and how long it took.
struct ChildSearch {
    found: Option<String>,
    cost: String,
}

/// Parses the child's report line after [`CHILD_FOUND`].
fn parse_child_report(line: &str) -> Option<ChildSearch> {
    let (flag, cost) = line.trim().rsplit_once(SCAN_COST)?;
    let cost = format!("scanned{cost}");
    match flag {
        "false" => Some(ChildSearch { found: None, cost }),
        found if found.starts_with("true") => {
            Some(ChildSearch { found: Some(found.to_owned()), cost })
        }
        _ => None,
    }
}

#[test]
fn parse_child_report_reads_the_flag_and_the_cost() {
    let scan = |found: Option<&str>| OwnMemoryScan {
        found: found.map(str::to_owned),
        bytes_scanned: 4096,
        elapsed: Duration::from_millis(3),
    };
    let missed = parse_child_report(&scan(None).report()).unwrap();
    assert_eq!(missed.found, None, "(a search that found nothing)");
    assert_eq!(missed.cost, "scanned 4096 bytes in 3ms");
    let hit = parse_child_report(&scan(Some("at 0x10")).report()).unwrap();
    assert_eq!(hit.found.as_deref(), Some("true, at 0x10"), "(a search that found the key)");
    assert_eq!(hit.cost, "scanned 4096 bytes in 3ms");
    assert!(parse_child_report("maybe").is_none(), "(a line without the cost)");
}

/// What a child that holds a random key as `mode` says its search of its own memory found.
fn key_in_child_memory(mode: &str) -> ChildSearch {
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
    report.and_then(parse_child_report).unwrap_or_else(|| {
        panic!(
            "(child {mode}): expected \"{CHILD_FOUND} true, <place>|false{SCAN_COST} <n> bytes \
             in <time>\" | received: {report:?} in {stdout}"
        )
    })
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
    let control = key_in_child_memory("in-process");
    let enclave = key_in_child_memory("enclave");
    println!(
        "::notice title=Secure Enclave memory image::the control's search {} and found the \
         key: {:?}; the enclave session's search {}",
        control.cost, control.found, enclave.cost
    );
    assert!(
        control.found.is_some(),
        "(control, a key held in the child's memory): expected the search to find it | \
         received: none, {}",
        control.cost
    );
    assert_eq!(
        enclave.found, None,
        "(a key held in an enclave session): expected no copy in the child's memory | {}",
        enclave.cost
    );
}
