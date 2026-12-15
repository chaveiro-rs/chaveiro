// SPDX-License-Identifier: GPL-3.0-or-later

//! An account unlocks, its keys are sealed, its private key is opened once and opens an
//! organization key, and no memory block freed on the way still holds a piece of the
//! account's RSA private key: neither the PKCS#8 bytes nor a big integer's limbs of `d`,
//! `p` or `q`.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target. It also wipes every block it frees, and checks that no
//! block it hands out holds a piece of the key: that would be a free the wipe missed, and
//! the piece could then turn up in the unwritten capacity of a vector the code under test
//! frees, and be counted against it.

// The allocator wraps `System`, and reads and wipes the blocks it hands out and frees.
#![allow(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    reason = "windows of a 2048-bit key's components, and one counter per needle"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use chaveiro_vault::account::system_rng;
use chaveiro_vault::crypto::keys::SymmetricKey;
use chaveiro_vault::crypto::unlock::{
    SealedAccountKeys, WrappedAccountKeys, decrypt_organization_key, unlock_with_user_key,
};
use chaveiro_vault::crypto::{ContentFormat, EncString};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PrivateKeyParts;
use zeroize::Zeroize;

/// How many bytes of a key component make one needle: long enough that no other value
/// matches by chance, short enough to fit in a part of a split or resized limb buffer.
const NEEDLE_LENGTH: usize = 24;

/// How many needles there are at most: one bit each in what [`needles_in`] returns.
const MAX_NEEDLES: usize = 16;

/// Pieces of the private key, by name, that no freed block may hold.
static NEEDLES: OnceLock<Vec<(String, Vec<u8>)>> = OnceLock::new();
/// Freed blocks that held each needle, in the order of [`NEEDLES`].
static UNWIPED_FREES: [AtomicUsize; MAX_NEEDLES] = [const { AtomicUsize::new(0) }; MAX_NEEDLES];
/// Blocks that held a needle when they were handed out, from the time the needles are set.
static STALE_ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);

/// Which needles the `size` bytes at `block` hold: bit `i` for `NEEDLES[i]`.
///
/// Each byte is read with a volatile read. A block just handed out, and the spare capacity
/// of one about to be freed, hold bytes nobody wrote, and the compiler may assume anything
/// of those when it sees where the block came from (`malloc`, inlined here). Allocates
/// nothing.
fn needles_in(block: *const u8, size: usize) -> u16 {
    let Some(needles) = NEEDLES.get() else { return 0 };
    if size < NEEDLE_LENGTH {
        return 0;
    }
    // `wrapping_add` stays in the block: every `at` below is less than `size`.
    // SAFETY: callers pass a block of `size` bytes they may read.
    let byte_at = |at: usize| unsafe { std::ptr::read_volatile(block.wrapping_add(at)) };
    let mut found = 0_u16;
    for start in 0..=size - NEEDLE_LENGTH {
        let first = byte_at(start);
        for (index, (_, needle)) in needles.iter().enumerate() {
            if found & (1 << index) == 0
                && needle[0] == first
                && (1..NEEDLE_LENGTH).all(|offset| needle[offset] == byte_at(start + offset))
            {
                found |= 1 << index;
            }
        }
    }
    found
}

/// Counts the freed blocks that still hold a needle while `ARMED` is set, wipes every block
/// it frees, and counts the blocks handed out that already hold one.
struct KeyScanningAllocator;

// SAFETY: every call goes to `System` with the arguments it was given. `alloc` reads the
// block it just got; `dealloc` reads and wipes the block it is about to free, which the
// caller hands over as `layout.size()` bytes.
unsafe impl GlobalAlloc for KeyScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is `System`'s.
        let block = unsafe { System.alloc(layout) };
        // Every free wipes its block, so a block handed out holds nothing of the key. If one
        // does, a wipe did not happen, and what the test counts at the frees means nothing.
        if !block.is_null() && needles_in(block, layout.size()) != 0 {
            STALE_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::Relaxed) {
            let found = needles_in(block, layout.size());
            for (index, count) in UNWIPED_FREES.iter().enumerate() {
                if found & (1 << index) != 0 {
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // Wiped once looked at, armed or not, so that the stale bytes of a block reused
        // later are never a piece of the key that an earlier free left: the key generation
        // and the test's own encodings of the key, freed before arming, otherwise show up
        // in the unwritten capacity of a vector allocated under test. A block that holds
        // the key when its owner frees it is still counted above, at that free.
        // `zeroize` writes with volatile writes: a plain `write_bytes` right before `free`
        // is a dead store, which an optimized build drops (#332).
        // SAFETY: `block` holds `layout.size()` bytes the caller hands over to be freed, and
        // `MaybeUninit` takes any of them, written or not.
        unsafe { std::slice::from_raw_parts_mut(block.cast::<MaybeUninit<u8>>(), layout.size()) }
            .zeroize();
        // SAFETY: the caller's contract for `dealloc` is `System`'s.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: KeyScanningAllocator = KeyScanningAllocator;

/// A window from the middle of `big_endian` as it is, and two windows of it byte-reversed:
/// how a big integer's little-endian limbs hold it. The first reversed window skips the
/// lowest limbs, so `p - 1` and the like match as well as `p`.
fn needles_of(name: &str, big_endian: &[u8]) -> Vec<(String, Vec<u8>)> {
    let middle = big_endian.len() / 2 - NEEDLE_LENGTH / 2;
    let mut little_endian = big_endian.to_vec();
    little_endian.reverse();
    vec![
        (format!("{name}, big-endian"), big_endian[middle..middle + NEEDLE_LENGTH].to_vec()),
        (format!("{name}, little-endian low"), little_endian[16..16 + NEEDLE_LENGTH].to_vec()),
        (
            format!("{name}, little-endian middle"),
            little_endian[middle..middle + NEEDLE_LENGTH].to_vec(),
        ),
    ]
}

#[test]
fn unlocking_an_account_and_opening_an_organization_key_leave_no_unwiped_copy_of_its_rsa_key() {
    let mut rng = system_rng();
    // The key and its encodings are made before the allocator watches: what generating
    // it frees is not the code under test.
    let user_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
    let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
    let (wrapped_private_key, wrapped_organization_key) = {
        let key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let mut needles = needles_of("PKCS#8 DER", der.as_bytes());
        needles.extend(needles_of("d", &key.d().to_be_bytes()));
        needles.extend(needles_of("p", &key.primes()[0].to_be_bytes()));
        needles.extend(needles_of("q", &key.primes()[1].to_be_bytes()));
        assert!(
            needles.len() <= MAX_NEEDLES,
            "(needles): expected at most {MAX_NEEDLES} | received: {}",
            needles.len()
        );
        NEEDLES.set(needles).unwrap();
        // Type 4, RSA-OAEP with SHA-1: how the server hands out organization keys.
        let organization_ciphertext = key
            .to_public_key()
            .encrypt(&mut rng, rsa::Oaep::<sha1::Sha1>::new(), &organization_key.to_bytes())
            .unwrap();
        (
            EncString::encrypt(&user_key, der.as_bytes(), ContentFormat::OctetStream, &mut rng)
                .unwrap()
                .to_string(),
            EncString::RsaOaepSha1 { data: organization_ciphertext }.to_string(),
        )
    };

    ARMED.store(true, Ordering::Relaxed);
    {
        let keys = WrappedAccountKeys {
            wrapped_private_key: Some(&wrapped_private_key),
            ..WrappedAccountKeys::default()
        };
        let account = unlock_with_user_key(user_key, &keys).unwrap();
        let sealed = SealedAccountKeys::seal(account, HashMap::new()).unwrap();
        let opened = sealed.private_key().unwrap();
        assert!(opened.pkcs8_der().len() > 1000, "(opened private key): expected its PKCS#8");
        let opened_organization_key =
            decrypt_organization_key(&opened, &wrapped_organization_key, &mut rng).unwrap();
        assert_eq!(
            opened_organization_key.id(),
            organization_key.id(),
            "(opened organization key): expected the key it was made from"
        );
    }
    ARMED.store(false, Ordering::Relaxed);

    // First, as without the wipe the count below can blame the code under test for a piece
    // the test itself left.
    let stale = STALE_ALLOCATIONS.load(Ordering::Relaxed);
    assert_eq!(
        stale, 0,
        "(allocated memory): expected no block handed out to hold a piece of the RSA private \
         key, as every free wipes its block | received: {stale} blocks"
    );
    let unwiped: Vec<String> = NEEDLES
        .get()
        .unwrap()
        .iter()
        .zip(&UNWIPED_FREES)
        .filter(|(_, count)| count.load(Ordering::Relaxed) > 0)
        .map(|((name, _), count)| format!("{name}: {} blocks", count.load(Ordering::Relaxed)))
        .collect();
    assert!(
        unwiped.is_empty(),
        "(freed memory): expected no freed block to hold a piece of the RSA private key | received: {}",
        unwiped.join(", ")
    );
}
