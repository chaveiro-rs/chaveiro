// SPDX-License-Identifier: GPL-3.0-or-later

//! The allocator of this crate's tests, which can look at each block as it is freed: a
//! test runs some code and learns whether it left a secret in memory that nothing wiped.
//!
//! A `Zeroizing` buffer is wiped before it is freed, so it is never counted. A plain
//! `String` or `Vec` holding the secret is, and so is the old block of one that grew,
//! because a reallocation here always moves and frees the old block.
//!
//! Only blocks freed on the thread that watches are looked at. Every other free costs one
//! read of a thread-local.

#![allow(unsafe_code, reason = "a global allocator is unsafe to implement")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// Forwards to the system allocator, and looks at the blocks it frees while a watch runs.
struct WatchingAllocator;

#[global_allocator]
static ALLOCATOR: WatchingAllocator = WatchingAllocator;

thread_local! {
    /// The bytes being looked for, as a pointer and a length: `(null, 0)` while nobody
    /// watches. Const-initialised and without a destructor, so reading it never allocates.
    static WATCHED: Cell<(*const u8, usize)> = const { Cell::new((std::ptr::null(), 0)) };
    /// How many freed blocks held them since the watch started.
    static FOUND: Cell<usize> = const { Cell::new(0) };
}

/// Counts the block of `size` bytes at `block` when it holds the watched bytes.
///
/// The block may hold bytes never written (the spare capacity of a `Vec`), so it is read
/// byte by byte with volatile reads, never as a slice the compiler may reason about.
fn look_at(block: *const u8, size: usize) {
    let _ = WATCHED.try_with(|watched| {
        let (needle, len) = watched.get();
        if needle.is_null() || len == 0 || size < len {
            return;
        }
        // SAFETY: `unwiped_copies_freed` keeps the needle borrowed, and so alive, for as
        // long as its pointer is set here, and clears it before returning.
        let needle = unsafe { std::slice::from_raw_parts(needle, len) };
        let holds = (0..=size - len).any(|start| {
            needle.iter().enumerate().all(|(offset, expected)| {
                // `wrapping_add` stays in the block: `start + offset < size`.
                let at = block.wrapping_add(start + offset);
                // SAFETY: `at` is inside the block of `size` bytes the caller still owns.
                let byte = unsafe { std::ptr::read_volatile(at) };
                byte == *expected
            })
        });
        if holds {
            let _ = FOUND.try_with(|found| found.set(found.get() + 1));
        }
    });
}

// SAFETY: every allocation and free is the system allocator's, with the caller's layout;
// the look at a block happens before it is freed, while it is still the caller's to read.
unsafe impl GlobalAlloc for WatchingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received; the caller upholds `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received; the caller upholds `alloc_zeroed`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // `ptr` is a live block of `layout.size()` bytes until it is freed below.
        look_at(ptr, layout.size());
        // SAFETY: forwarded as received; the caller upholds `dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) }
    }

    // `realloc` keeps the default: allocate, copy, `dealloc` the old block, which is then
    // looked at. A system realloc that grows in place would hide a copy left behind.
}

/// How many blocks freed on this thread while `run` ran held `secret`, not wiped.
///
/// # Panics
/// Never: a watch already running is replaced, and the count starts again.
pub(crate) fn unwiped_copies_freed(secret: &[u8], run: impl FnOnce()) -> usize {
    FOUND.with(|found| found.set(0));
    WATCHED.with(|watched| watched.set((secret.as_ptr(), secret.len())));
    run();
    WATCHED.with(|watched| watched.set((std::ptr::null(), 0)));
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
}
