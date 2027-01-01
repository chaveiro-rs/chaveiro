// SPDX-License-Identifier: MIT OR Apache-2.0

//! The allocator counts an unwiped copy freed during a watch, not a wiped one, and not a
//! copy that the test freed before the watch and whose block the watch reuses.
//!
//! The counts are process-wide, so the cases run one after another in one test.

use std::hint::black_box;

use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, allocated_bytes, assert_no_unwiped_copy, reset_counts,
    stale_allocations, unwiped_frees, watch, watch_for,
};
use zeroize::Zeroizing;

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

const SECRET: &[u8] = b"a secret the allocator looks for";

/// Room for the secret and more, so the block has spare capacity nobody writes.
const CAPACITY: usize = 256;

#[test]
fn counts_unwiped_copies_freed_during_a_watch_and_nothing_else() {
    watch_for(vec![Needle::new("secret", SECRET)]);

    // Freed before the watch: the allocator wipes it, so a block of the same size that the
    // watch takes and leaves mostly unwritten does not hold the secret. The secret sits past
    // the start of the block, where the system allocator writes its own free-list pointers.
    let mut before = Vec::with_capacity(CAPACITY);
    before.extend_from_slice(&[b'.'; 64]);
    before.extend_from_slice(SECRET);
    drop(black_box(before));
    watch(|| {
        let mut reused: Vec<u8> = Vec::with_capacity(CAPACITY);
        reused.push(b'x');
        drop(black_box(reused));
    });
    assert_no_unwiped_copy("the secret");

    // Freed during the watch as it is: counted.
    reset_counts();
    watch(|| drop(black_box(SECRET.to_vec())));
    let plain = unwiped_frees();
    assert_eq!(
        plain,
        [("secret".to_owned(), 1)],
        "(plain Vec freed): expected one unwiped copy | received: {plain:?}"
    );

    // Wiped by its owner first: not counted.
    reset_counts();
    watch(|| drop(black_box(Zeroizing::new(SECRET.to_vec()))));
    let wiped = unwiped_frees();
    assert!(wiped.is_empty(), "(Zeroizing Vec freed): expected none | received: {wiped:?}");

    // A wiped buffer that grows leaves its old block as it was: counted.
    reset_counts();
    watch(|| {
        let mut grown = Zeroizing::new(Vec::with_capacity(SECRET.len()));
        grown.extend_from_slice(SECRET);
        grown.reserve(CAPACITY);
        drop(black_box(grown));
    });
    let grown = unwiped_frees();
    assert_eq!(
        grown,
        [("secret".to_owned(), 1)],
        "(wiped Vec grown): expected its old block | received: {grown:?}"
    );

    // What a watch allocates is added up, freed or not, and nothing outside it is.
    reset_counts();
    drop(black_box(vec![0u8; CAPACITY]));
    watch(|| {
        drop(black_box(vec![0u8; CAPACITY]));
        drop(black_box(vec![0u8; CAPACITY]));
    });
    let allocated = allocated_bytes();
    assert_eq!(
        allocated,
        2 * CAPACITY,
        "(bytes allocated in a watch): expected two blocks of {CAPACITY} | received: {allocated}"
    );

    let stale = stale_allocations();
    assert_eq!(
        stale, 0,
        "(allocated memory): expected no block to hold the secret | received: {stale}"
    );
}
