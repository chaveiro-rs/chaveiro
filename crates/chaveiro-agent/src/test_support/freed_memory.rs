// SPDX-License-Identifier: GPL-3.0-or-later

//! The allocator of this crate's tests, which can look at each block as it is freed: a
//! test runs some code and learns whether it left a secret in memory that nothing wiped.
//!
//! A `Zeroizing` buffer is wiped before it is freed, so it is never counted. A plain
//! `String` or `Vec` holding the secret is, and so is the old block of one that grew,
//! because a reallocation here always moves and frees the old block.
//!
//! Only blocks freed on the thread that watches are looked at. Every free, on any thread,
//! is wiped once looked at, as `chaveiro-test-alloc`'s allocator does: otherwise a secret
//! freed before the watch stays in the heap, turns up in the unwritten capacity of a block
//! the watched code frees, and is counted against that code. A block handed out on the
//! watching thread that already holds the secret means a wipe did not happen, and
//! [`unwiped_copies_freed`] fails on it.

#![allow(unsafe_code, reason = "a global allocator is unsafe to implement")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use chaveiro_test_alloc::{block_holds, wipe_block};

/// Forwards to the system allocator, looks at the blocks it hands out and frees while a
/// watch runs, and wipes every block it frees.
struct WatchingAllocator;

#[global_allocator]
static ALLOCATOR: WatchingAllocator = WatchingAllocator;

thread_local! {
    /// The bytes being looked for, as a pointer and a length: `(null, 0)` while nobody
    /// watches. Const-initialised and without a destructor, so reading it never allocates.
    static WATCHED: Cell<(*const u8, usize)> = const { Cell::new((std::ptr::null(), 0)) };
    /// How many freed blocks held them since the watch started.
    static FOUND: Cell<usize> = const { Cell::new(0) };
    /// How many blocks held them when they were handed out since the watch started.
    static STALE: Cell<usize> = const { Cell::new(0) };
}

/// Adds one to `counter` when the block of `size` bytes at `block` holds the bytes this
/// thread watches for.
///
/// # Safety
/// `block` is valid for reads of `size` bytes, written or not.
unsafe fn count_if_watched(
    counter: &'static std::thread::LocalKey<Cell<usize>>,
    block: *const u8,
    size: usize,
) {
    let _ = WATCHED.try_with(|watched| {
        let (needle, len) = watched.get();
        if needle.is_null() {
            return;
        }
        // SAFETY: `unwiped_copies_freed` keeps the needle borrowed, and so alive, for as
        // long as its pointer is set here, and clears it before returning.
        let needle = unsafe { std::slice::from_raw_parts(needle, len) };
        // SAFETY: the caller's contract is `block_holds`'s.
        if unsafe { block_holds(block, size, needle) } {
            let _ = counter.try_with(|count| count.set(count.get() + 1));
        }
    });
}

// SAFETY: every allocation and free is the system allocator's, with the caller's layout.
// A block is read once `System` hands it over, and read and wiped before it is freed,
// while it is still the caller's.
unsafe impl GlobalAlloc for WatchingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received; the caller upholds `alloc`'s contract.
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            // SAFETY: `System` just handed over `layout.size()` bytes at `block`.
            unsafe { count_if_watched(&STALE, block, layout.size()) };
        }
        block
    }

    // Zeroed memory holds no secret, so it is not looked at.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received; the caller upholds `alloc_zeroed`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a live block of `layout.size()` bytes until it is freed below.
        unsafe { count_if_watched(&FOUND, ptr, layout.size()) };
        // SAFETY: as above; the caller hands the block over to be freed.
        unsafe { wipe_block(ptr, layout.size()) };
        // SAFETY: forwarded as received; the caller upholds `dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) }
    }

    // `realloc` keeps the default: allocate, copy, `dealloc` the old block, which is then
    // looked at. A system realloc that grows in place would hide a copy left behind.
}

/// How many blocks freed on this thread while `run` ran held `secret`, not wiped.
///
/// # Panics
/// When a block handed out on this thread while `run` ran already held `secret`: every
/// free wipes, so the count could then blame `run` for a copy freed before it. A watch
/// already running is replaced, and the counts start again.
#[track_caller]
pub(crate) fn unwiped_copies_freed(secret: &[u8], run: impl FnOnce()) -> usize {
    FOUND.with(|found| found.set(0));
    STALE.with(|stale| stale.set(0));
    WATCHED.with(|watched| watched.set((secret.as_ptr(), secret.len())));
    run();
    WATCHED.with(|watched| watched.set((std::ptr::null(), 0)));
    let stale = STALE.with(Cell::get);
    assert_eq!(
        stale, 0,
        "(allocated memory): expected no block handed out to hold the watched secret, as \
         every free wipes its block | received: {stale} blocks"
    );
    FOUND.with(Cell::get)
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn a_plain_string_freed_with_a_secret_is_counted_and_a_wiped_one_is_not() {
        let secret = b"4111111111111111";
        let plain = unwiped_copies_freed(secret, || {
            drop(String::from_utf8_lossy(secret).into_owned());
        });
        assert_eq!(plain, 1, "(plain String dropped): expected one unwiped copy | {plain}");

        let wiped = unwiped_copies_freed(secret, || {
            drop(Zeroizing::new(String::from_utf8_lossy(secret).into_owned()));
        });
        assert_eq!(wiped, 0, "(Zeroizing String dropped): expected none | received: {wiped}");
    }

    #[test]
    fn the_old_block_of_a_buffer_that_grew_is_counted() {
        let secret = b"a secret that moves";
        let grown = unwiped_copies_freed(secret, || {
            let mut buffer = Zeroizing::new(Vec::with_capacity(secret.len()));
            buffer.extend_from_slice(secret);
            // Growing moves it; the old block is freed as it was, secret and all.
            buffer.reserve(1024);
        });
        assert_eq!(grown, 1, "(buffer grown): expected the old block | received: {grown}");
    }

    #[test]
    fn a_copy_freed_before_the_watch_is_not_blamed_on_a_block_the_watch_reuses() {
        let secret = b"a secret freed before the watch";
        // Past the start of the block, where the system allocator writes its own free-list
        // pointers, so that without the wipe the secret would survive the free.
        let mut before = Vec::with_capacity(256);
        before.extend_from_slice(&[b'.'; 64]);
        before.extend_from_slice(secret);
        drop(std::hint::black_box(before));
        let reused = unwiped_copies_freed(secret, || {
            // A block of the same size, mostly unwritten: the freed one, where the system
            // allocator hands it back.
            let mut block: Vec<u8> = Vec::with_capacity(256);
            block.push(b'x');
            drop(std::hint::black_box(block));
        });
        assert_eq!(
            reused, 0,
            "(block reused after a wiped free): expected none | received: {reused}"
        );
    }
}
