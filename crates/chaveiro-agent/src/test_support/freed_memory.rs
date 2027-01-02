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
//!
//! A test can also ask what is held at one moment, such as while a dialog is open:
//! [`following_live_blocks`] keeps a list of the blocks its thread allocates until they are
//! freed, on any thread, and [`live_copies`] counts those that hold a secret.

#![allow(unsafe_code, reason = "a global allocator is unsafe to implement")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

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

/// The most blocks followed at once.
const MAX_LIVE_BLOCKS: usize = 1 << 14;

/// The blocks followed by [`following_live_blocks`]: each slot is a block and its size, or
/// null. Changed and read with [`LIVE_LOCK`] held.
static LIVE_BLOCKS: [AtomicPtr<u8>; MAX_LIVE_BLOCKS] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; MAX_LIVE_BLOCKS];
static LIVE_SIZES: [AtomicUsize; MAX_LIVE_BLOCKS] =
    [const { AtomicUsize::new(0) }; MAX_LIVE_BLOCKS];
/// How many slots were ever used: the rest need no look.
static LIVE_SLOTS: AtomicUsize = AtomicUsize::new(0);
/// Whether a block found no slot, which makes every count wrong.
static LIVE_OVERFLOWED: AtomicBool = AtomicBool::new(false);
/// Whether any thread follows its blocks, so that a free has to look for its block.
static FOLLOWING: AtomicBool = AtomicBool::new(false);
/// A spin lock: a `Mutex` may allocate, which an allocator must not do.
static LIVE_LOCK: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Whether the blocks this thread allocates are followed.
    static FOLLOWED: Cell<bool> = const { Cell::new(false) };
}

/// Runs `with` with [`LIVE_LOCK`] held. `with` must not allocate, free or panic.
fn with_live_blocks<R>(with: impl FnOnce() -> R) -> R {
    while LIVE_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
    let result = with();
    LIVE_LOCK.store(false, Ordering::Release);
    result
}

/// The slots in use, some of them empty again.
fn live_slots() -> impl Iterator<Item = (&'static AtomicPtr<u8>, &'static AtomicUsize)> {
    LIVE_BLOCKS.iter().zip(&LIVE_SIZES).take(LIVE_SLOTS.load(Ordering::Relaxed))
}

/// Follows `block` when this thread's blocks are followed.
fn follow(block: *mut u8, size: usize) {
    if block.is_null() || !FOLLOWED.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    with_live_blocks(|| {
        let empty = live_slots().find(|(held, _)| held.load(Ordering::Relaxed).is_null());
        let (slot, length) = match empty {
            Some(slot) => slot,
            None => {
                let next = LIVE_SLOTS.load(Ordering::Relaxed);
                let (Some(slot), Some(length)) = (LIVE_BLOCKS.get(next), LIVE_SIZES.get(next))
                else {
                    LIVE_OVERFLOWED.store(true, Ordering::Relaxed);
                    return;
                };
                LIVE_SLOTS.store(next + 1, Ordering::Relaxed);
                (slot, length)
            }
        };
        length.store(size, Ordering::Relaxed);
        slot.store(block, Ordering::Relaxed);
    });
}

/// Stops following `block`, about to be freed.
fn unfollow(block: *mut u8) {
    if !FOLLOWING.load(Ordering::Relaxed) {
        return;
    }
    with_live_blocks(|| {
        if let Some((slot, _)) =
            live_slots().find(|(held, _)| held.load(Ordering::Relaxed) == block)
        {
            slot.store(std::ptr::null_mut(), Ordering::Relaxed);
        }
    });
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
        follow(block, layout.size());
        block
    }

    // Zeroed memory holds no secret, so it is not looked at.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received; the caller upholds `alloc_zeroed`'s contract.
        let block = unsafe { System.alloc_zeroed(layout) };
        follow(block, layout.size());
        block
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unfollow(ptr);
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

/// Runs `run` while the blocks this thread allocates are followed, for [`live_copies`].
pub(crate) fn following_live_blocks<R>(run: impl FnOnce() -> R) -> R {
    /// One test at a time: the list is the process's.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// Ends the following, also when `run` panics.
    struct EndOnDrop;
    impl Drop for EndOnDrop {
        fn drop(&mut self) {
            FOLLOWED.with(|followed| followed.set(false));
            FOLLOWING.store(false, Ordering::Relaxed);
        }
    }

    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    with_live_blocks(|| {
        for (slot, _) in live_slots() {
            slot.store(std::ptr::null_mut(), Ordering::Relaxed);
        }
        LIVE_SLOTS.store(0, Ordering::Relaxed);
        LIVE_OVERFLOWED.store(false, Ordering::Relaxed);
    });
    FOLLOWING.store(true, Ordering::Relaxed);
    FOLLOWED.with(|followed| followed.set(true));
    let _end = EndOnDrop;
    run()
}

/// How many blocks allocated on this thread since [`following_live_blocks`] began, and not
/// freed yet, hold `secret`.
///
/// # Panics
/// Outside [`following_live_blocks`], and when there were too many blocks to follow.
#[track_caller]
pub(crate) fn live_copies(secret: &[u8]) -> usize {
    assert!(
        FOLLOWED.with(Cell::get),
        "(live blocks): expected a call inside following_live_blocks, on its thread"
    );
    let copies = with_live_blocks(|| {
        live_slots()
            .filter(|(slot, length)| {
                let block = slot.load(Ordering::Relaxed);
                // SAFETY: a block in the list is not freed while the lock is held: its free
                // takes it off the list first. It has `length` bytes.
                !block.is_null()
                    && unsafe { block_holds(block, length.load(Ordering::Relaxed), secret) }
            })
            .count()
    });
    assert!(
        !LIVE_OVERFLOWED.load(Ordering::Relaxed),
        "(live blocks): expected at most {MAX_LIVE_BLOCKS} at once | received: more"
    );
    copies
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

    #[test]
    fn a_live_copy_is_counted_until_it_is_freed_on_any_thread() {
        let secret = b"a secret held for a while";
        following_live_blocks(|| {
            assert_eq!(live_copies(secret), 0, "(before): expected no copy");
            let plain = secret.to_vec();
            let wiped_on_drop = Zeroizing::new(secret.to_vec());
            assert_eq!(live_copies(secret), 2, "(two copies held)");
            drop(wiped_on_drop);
            assert_eq!(live_copies(secret), 1, "(one of them dropped)");
            std::thread::spawn(move || drop(plain)).join().unwrap();
            assert_eq!(live_copies(secret), 0, "(the other freed on another thread)");
        });
    }
}
