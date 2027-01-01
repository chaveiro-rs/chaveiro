// SPDX-License-Identifier: MIT OR Apache-2.0

//! The global allocator of the tests that look for secrets left in freed memory.
//!
//! A test binary installs [`SecretScanningAllocator`], names what it looks for with
//! [`watch_for`], runs the code under test inside [`watch`], and ends with
//! [`assert_no_unwiped_copy`]:
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;
//!
//! watch_for(vec![Needle::new("the password", SECRET.as_bytes())]);
//! watch(|| code_under_test(SECRET));
//! assert_no_unwiped_copy("the password");
//! ```
//!
//! The allocator does three things:
//! - While a [`watch`] runs, it counts each freed block that holds a needle: a copy of the
//!   secret that its owner did not wipe.
//! - It wipes every block it frees, watched or not. Otherwise a secret the test itself
//!   freed before the watch stays in the heap, turns up in the unwritten capacity of a
//!   vector the code under test frees later, and is counted against that code. The wipe
//!   goes through `zeroize`'s volatile writes: a plain `write_bytes` right before `free` is
//!   a dead store, which an optimized build drops.
//! - From [`watch_for`] on, it counts each block it hands out that already holds a needle.
//!   Since every free wipes, such a block means a wipe did not happen, and the count of
//!   unwiped frees can no longer be trusted. [`assert_no_unwiped_copy`] checks this first.
//!
//! It also adds up the bytes handed out during a watch ([`allocated_bytes`]).
//!
//! A reallocation keeps `GlobalAlloc`'s default, which allocates, copies and frees the old
//! block here, so a copy left behind by a buffer that grew is counted too.
//!
//! The counts are process-wide: a test binary that uses this allocator has one test, or
//! runs its tests one at a time.

#![allow(unsafe_code, reason = "a global allocator is unsafe to implement")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::MaybeUninit;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use zeroize::Zeroize;

/// How many needles [`watch_for`] takes at most: one bit each in a scan's result.
pub const MAX_NEEDLES: usize = 16;

/// A piece of a secret that no freed block may hold, and the name a failure gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needle {
    name: String,
    bytes: Vec<u8>,
}

impl Needle {
    /// The needle `bytes`, called `name` in a failure. A needle should be long enough that
    /// nothing else in the heap matches it by chance: a dozen bytes or more.
    #[must_use]
    pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), bytes: bytes.into() }
    }

    /// The name a failure gives it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

static NEEDLES: OnceLock<Vec<Needle>> = OnceLock::new();
static WATCHING: AtomicBool = AtomicBool::new(false);
/// Freed blocks that held each needle while a watch ran, in the order of [`NEEDLES`].
static UNWIPED_FREES: [AtomicUsize; MAX_NEEDLES] = [const { AtomicUsize::new(0) }; MAX_NEEDLES];
/// Blocks that held a needle when they were handed out.
static STALE_ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
/// Bytes handed out while a watch ran.
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Sets what the allocator looks for, once per test binary.
///
/// # Panics
/// When the needles are set already, when there are more than [`MAX_NEEDLES`], or when one
/// is empty, at the caller's line.
#[track_caller]
pub fn watch_for(needles: Vec<Needle>) {
    assert!(
        needles.len() <= MAX_NEEDLES,
        "(needles): expected at most {MAX_NEEDLES} | received: {}",
        needles.len()
    );
    let empty: Vec<&str> =
        needles.iter().filter(|needle| needle.bytes.is_empty()).map(Needle::name).collect();
    assert!(empty.is_empty(), "(needles): expected none empty | received: empty {empty:?}");
    let set = NEEDLES.set(needles);
    assert!(
        set.is_ok(),
        "(needles): expected to be set once per test binary | received: a second set"
    );
}

/// Runs `run` while the allocator counts the freed blocks that hold a needle, and returns
/// what it returns.
pub fn watch<R>(run: impl FnOnce() -> R) -> R {
    WATCHING.store(true, Ordering::Relaxed);
    let result = run();
    WATCHING.store(false, Ordering::Relaxed);
    result
}

/// Sets the counts back to zero, for a test binary that checks more than one run.
pub fn reset_counts() {
    for count in &UNWIPED_FREES {
        count.store(0, Ordering::Relaxed);
    }
    STALE_ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOCATED_BYTES.store(0, Ordering::Relaxed);
}

/// How many bytes were handed out while a watch ran, freed since or not: what shows that
/// the code under test does not copy something large.
#[must_use]
pub fn allocated_bytes() -> usize {
    ALLOCATED_BYTES.load(Ordering::Relaxed)
}

/// How many freed blocks held each needle while a watch ran, by name, for the needles that
/// some block held.
#[must_use]
pub fn unwiped_frees() -> Vec<(String, usize)> {
    NEEDLES
        .get()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .zip(&UNWIPED_FREES)
        .map(|(needle, count)| (needle.name.clone(), count.load(Ordering::Relaxed)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// How many blocks held a needle when they were handed out.
#[must_use]
pub fn stale_allocations() -> usize {
    STALE_ALLOCATIONS.load(Ordering::Relaxed)
}

/// Fails when a block was handed out with a needle in it, then when a freed block held one
/// while a watch ran. `what` names the secret in the failure.
///
/// # Panics
/// On either of those, at the caller's line.
#[track_caller]
pub fn assert_no_unwiped_copy(what: &str) {
    // First: without the wipe, the count of frees can blame the code under test for a copy
    // the test itself left.
    let stale = stale_allocations();
    assert_eq!(
        stale, 0,
        "(allocated memory): expected no block handed out to hold a piece of {what}, as every \
         free wipes its block | received: {stale} blocks"
    );
    let unwiped: Vec<String> = unwiped_frees()
        .into_iter()
        .map(|(name, count)| format!("{name}: {count} blocks"))
        .collect();
    assert!(
        unwiped.is_empty(),
        "(freed memory): expected no freed block to hold a piece of {what} | received: {}",
        unwiped.join(", ")
    );
}

/// Whether the `size` bytes at `block` hold `needle` anywhere. An empty needle is never
/// held. For an allocator of its own that looks at blocks as [`SecretScanningAllocator`]
/// does.
///
/// Each byte is read with a volatile read. A block just handed out, and the spare capacity
/// of one about to be freed, hold bytes nobody wrote, and the compiler may assume anything
/// of those when it sees where the block came from (`malloc`, inlined into the allocator).
/// Allocates nothing.
///
/// # Safety
/// `block` is valid for reads of `size` bytes, written or not.
pub unsafe fn block_holds(block: *const u8, size: usize, needle: &[u8]) -> bool {
    // `wrapping_add` stays in the block: every `at` below is less than `size`.
    // SAFETY: the caller hands over a block of `size` bytes it may read.
    let byte_at = |at: usize| unsafe { std::ptr::read_volatile(block.wrapping_add(at)) };
    let Some((&first, rest)) = needle.split_first() else { return false };
    let Some(last_start) = size.checked_sub(needle.len()) else { return false };
    (0..=last_start).any(|start| {
        byte_at(start) == first
            && rest.iter().zip(start + 1..).all(|(&expected, at)| byte_at(at) == expected)
    })
}

/// Zeroes the `size` bytes at `block` with volatile writes, which the compiler keeps even
/// right before the block is freed. For an allocator of its own that wipes blocks as
/// [`SecretScanningAllocator`] does.
///
/// # Safety
/// `block` is valid for writes of `size` bytes, written or not.
pub unsafe fn wipe_block(block: *mut u8, size: usize) {
    // SAFETY: the caller hands over `size` writable bytes, and `MaybeUninit` takes any of
    // them, written or not.
    unsafe { std::slice::from_raw_parts_mut(block.cast::<MaybeUninit<u8>>(), size) }.zeroize();
}

/// Which of `needles` the `size` bytes at `block` hold: bit `i` for `needles[i]`.
///
/// # Safety
/// As [`block_holds`].
unsafe fn needles_in(needles: &[Needle], block: *const u8, size: usize) -> u16 {
    let mut found = 0_u16;
    for (index, needle) in needles.iter().enumerate().take(MAX_NEEDLES) {
        // SAFETY: the caller's contract is `block_holds`'s.
        if unsafe { block_holds(block, size, &needle.bytes) } {
            found |= 1 << index;
        }
    }
    found
}

/// Forwards to [`System`], wipes every block it frees, and counts the blocks that held a
/// needle: freed while a [`watch`] ran, or handed out. See the [crate] documentation.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecretScanningAllocator;

// SAFETY: every call goes to `System` with the arguments it was given. `alloc` reads the
// block it just got; `dealloc` reads and wipes the block it is about to free, which the
// caller hands over as `layout.size()` bytes.
unsafe impl GlobalAlloc for SecretScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is `System`'s.
        let block = unsafe { System.alloc(layout) };
        if WATCHING.load(Ordering::Relaxed) {
            ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        if !block.is_null()
            && let Some(needles) = NEEDLES.get()
            // SAFETY: `System` just handed over `layout.size()` bytes at `block`.
            && unsafe { needles_in(needles, block, layout.size()) } != 0
        {
            STALE_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::Relaxed)
            && let Some(needles) = NEEDLES.get()
        {
            // SAFETY: `block` holds `layout.size()` bytes the caller hands over to be freed.
            let found = unsafe { needles_in(needles, block, layout.size()) };
            for (index, count) in UNWIPED_FREES.iter().enumerate() {
                if found & (1 << index) != 0 {
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // SAFETY: as above, the caller hands these bytes over to be freed.
        unsafe { wipe_block(block, layout.size()) };
        // SAFETY: the caller's contract for `dealloc` is `System`'s.
        unsafe { System.dealloc(block, layout) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needles() -> Vec<Needle> {
        vec![Needle::new("first", *b"needle one"), Needle::new("second", *b"needle two")]
    }

    /// `needles_in` over all of `bytes`.
    fn needles_in_bytes(needles: &[Needle], bytes: &[u8]) -> u16 {
        // SAFETY: `bytes` is a live slice of `bytes.len()` bytes.
        unsafe { needles_in(needles, bytes.as_ptr(), bytes.len()) }
    }

    /// `block_holds` over all of `bytes`.
    fn bytes_hold(bytes: &[u8], needle: &[u8]) -> bool {
        // SAFETY: `bytes` is a live slice of `bytes.len()` bytes.
        unsafe { block_holds(bytes.as_ptr(), bytes.len(), needle) }
    }

    #[test]
    fn a_scan_finds_each_needle_anywhere_in_the_block_and_nothing_else() {
        let needles = needles();
        assert_eq!(needles_in_bytes(&needles, b"..needle two....needle one"), 0b11);
        assert_eq!(needles_in_bytes(&needles, b"xxneedle one"), 0b01);
        let found = needles_in_bytes(&needles, b"needle on");
        assert_eq!(
            found, 0,
            "(a block shorter than the needle): expected no match | received: {found:#b}"
        );
        let found = needles_in_bytes(&needles, b"needle onX needle twX");
        assert_eq!(found, 0, "(near misses): expected no match | received: {found:#b}");
    }

    #[test]
    fn an_empty_needle_is_never_held() {
        assert!(bytes_hold(b"needle", b"needle"), "(whole block): expected a match");
        assert!(!bytes_hold(b"needle", b""), "(empty needle): expected no match");
        assert!(!bytes_hold(b"", b"n"), "(empty block): expected no match");
    }

    #[test]
    fn a_wiped_block_is_all_zeros() {
        let mut block = *b"a secret in a block";
        // SAFETY: `block` is a live array of `block.len()` writable bytes.
        unsafe { wipe_block(block.as_mut_ptr(), block.len()) };
        assert!(
            block.iter().all(|&byte| byte == 0),
            "(wiped block): expected zeros | received: {block:?}"
        );
    }
}
