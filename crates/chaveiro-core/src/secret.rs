// SPDX-License-Identifier: GPL-3.0-or-later

//! Byte buffers for key material: wiped on drop, never printed, and pinned in RAM when the
//! platform layer registers a way to do it.

use std::fmt;
use std::sync::OnceLock;

use zeroize::Zeroize;

/// Pins and unpins memory so it is not written to swap or a crash dump.
///
/// `chaveiro-core` has no operating system code. The daemon registers an implementation
/// from the platform layer at startup with [`set_memory_guard`]; without one, buffers are
/// only wiped on drop.
pub trait MemoryGuard: Send + Sync {
    /// Pins the pages holding `region`. Failure is not fatal: the buffer still works and is
    /// still wiped, so the implementation reports it through its own logging.
    fn lock(&self, region: &[u8]);
    /// Releases what [`MemoryGuard::lock`] pinned. Called after the region was wiped.
    fn unlock(&self, region: &[u8]);
}

static MEMORY_GUARD: OnceLock<&'static dyn MemoryGuard> = OnceLock::new();

/// Registers the process-wide memory guard. Only the first call has an effect; it returns
/// false when a guard was already registered.
pub fn set_memory_guard(guard: &'static dyn MemoryGuard) -> bool {
    MEMORY_GUARD.set(guard).is_ok()
}

/// A secret byte buffer of fixed size.
///
/// The contents are wiped when the value is dropped, `Debug` prints only the length, and
/// the type is deliberately not `Clone`: every copy of a secret is one more place to wipe,
/// so a copy has to be asked for with [`SecretBytes::duplicate`].
pub struct SecretBytes {
    // A boxed slice never reallocates, so the bytes stay where the guard pinned them.
    bytes: Box<[u8]>,
}

impl SecretBytes {
    /// Takes ownership of `bytes`. The vector's spare capacity is dropped first, which may
    /// move the bytes; build the vector with its final capacity to avoid that.
    #[must_use]
    pub fn new(mut bytes: Vec<u8>) -> Self {
        let boxed = if bytes.len() == bytes.capacity() {
            bytes.into_boxed_slice()
        } else {
            // Shrinking can reallocate and leave the old allocation behind unwiped, so
            // copy into an exact allocation and wipe the original instead.
            let exact: Box<[u8]> = bytes.as_slice().into();
            bytes.zeroize();
            exact
        };
        if let Some(guard) = MEMORY_GUARD.get() {
            guard.lock(&boxed);
        }
        Self { bytes: boxed }
    }

    /// The secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }

    /// The secret bytes, to change in place: for a platform call that encrypts a buffer
    /// where it lies, such as `CryptProtectMemory`. The length is fixed.
    #[must_use]
    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Number of bytes held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// True when the buffer holds no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Makes a second, independently wiped copy.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::new(self.bytes.to_vec())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if let Some(guard) = MEMORY_GUARD.get() {
            guard.unlock(&self.bytes);
        }
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<{} bytes redacted>)", self.bytes.len())
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<String> for SecretBytes {
    fn from(text: String) -> Self {
        Self::new(text.into_bytes())
    }
}

/// How much of the stack [`scrub_stack`] wipes: well past the deepest a request goes
/// while it decrypts (a vault read reaches about 40 KiB below the connection's loop), and
/// far inside [`SCRUBBING_THREAD_STACK_BYTES`].
pub const STACK_SCRUB_BYTES: usize = 128 * 1024;

/// The stack size of a thread that calls [`scrub_stack`], set explicitly because std's
/// default follows `RUST_MIN_STACK`, which can make it smaller than the scrub itself.
/// It is the size std uses when nothing lowers it.
pub const SCRUBBING_THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;

// Room for the scrub and, above it, the deepest request of the thread.
const _: () = assert!(SCRUBBING_THREAD_STACK_BYTES >= 4 * STACK_SCRUB_BYTES);

/// A builder for a thread named `name` that calls [`scrub_stack`]: its stack is
/// [`SCRUBBING_THREAD_STACK_BYTES`], whatever `RUST_MIN_STACK` says.
pub fn scrubbing_thread(name: impl Into<String>) -> std::thread::Builder {
    std::thread::Builder::new().name(name.into()).stack_size(SCRUBBING_THREAD_STACK_BYTES)
}

/// Wipes the [`STACK_SCRUB_BYTES`] of the calling thread's stack below its frame.
///
/// Wiping a key on drop does not reach the copies a crypto library leaves on the stack
/// while it works, such as the AES key schedule built before it moves into the cipher:
/// they stay in the dead part of the stack until something overwrites them. A full
/// memory dump of the agent found the vault's user key there after a read. A loop that
/// serves requests calls this after each one, from its own frame, so the calls the
/// request made lie in the wiped area. The thread needs a stack from
/// [`scrubbing_thread`].
#[inline(never)]
pub fn scrub_stack() {
    scrub_stack_then::<STACK_SCRUB_BYTES>(|_| {});
}

/// How much of the stack [`scrub_call_stack`] wipes: past what one seal or open with a key
/// in the clear goes below its caller, and small enough for any thread's stack.
pub const CALL_STACK_SCRUB_BYTES: usize = 64 * 1024;

/// Wipes the [`CALL_STACK_SCRUB_BYTES`] of the calling thread's stack below its frame.
///
/// A backend that has a session key in the clear for one call (AES-GCM with a key the
/// Secure Enclave just unwrapped) calls this right after, from the frame that made the
/// call, so the key schedule the call left does not wait for the request loop's
/// [`scrub_stack`], or stay for good on a thread that never runs one. Any thread can call
/// it.
#[inline(never)]
pub fn scrub_call_stack() {
    scrub_stack_then::<CALL_STACK_SCRUB_BYTES>(|_| {});
}

/// Wipes `BYTES` of the stack below the caller's frame, handing the wiped area to
/// `inspect` while it is still in place, so a test can tell where it lies and read it
/// without touching dead memory.
#[inline(never)]
fn scrub_stack_then<const BYTES: usize>(inspect: impl FnOnce(&[u8])) {
    let mut area = [0_u8; BYTES];
    // Volatile writes: the compiler may not drop them as dead stores.
    area.zeroize();
    inspect(std::hint::black_box(&area));
}

/// Runs `work` on a rayon pool of its own, of up to `threads` threads named `name-N`, and
/// wipes every thread's stack with [`scrub_stack`] before it returns.
///
/// Parallel iterators inside `work`, such as Argon2's lanes, run on this pool instead of
/// rayon's global one, whose threads live as long as the process and never wipe what the
/// work left on their stacks. The pool goes away when this returns. `threads` is held to
/// the processors there are, so a parameter a file chose cannot start thousands of threads.
///
/// # Errors
///
/// The pool's threads could not start. `work` did not run.
pub fn on_scrubbing_pool<R: Send>(
    name: &str,
    threads: usize,
    work: impl FnOnce() -> R + Send,
) -> std::io::Result<R> {
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    on_pool_then_scrub(name, threads.clamp(1, processors), work, scrub_stack)
}

/// [`on_scrubbing_pool`] with exactly `threads` threads, and `scrub` run on each of them
/// after `work`, so a test can look at what the scrub wiped.
fn on_pool_then_scrub<R: Send>(
    name: &str,
    threads: usize,
    work: impl FnOnce() -> R + Send,
    scrub: impl Fn() + Sync,
) -> std::io::Result<R> {
    let name = name.to_owned();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(SCRUBBING_THREAD_STACK_BYTES)
        .thread_name(move |index| format!("{name}-{index}"))
        .build()
        .map_err(std::io::Error::other)?;
    let result = pool.install(work);
    // Every thread runs the broadcast from its idle loop, the frame the work ran below.
    pool.broadcast(|_| scrub());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Leaves a 4 KiB marker `levels` frames of at least 1 KiB below the caller's, as a
    /// crypto library leaves a key schedule while a request runs. Returns the addresses
    /// the marker took.
    #[inline(never)]
    fn leave_a_marker_below(levels: u8) -> std::ops::Range<usize> {
        // Through references, so an unoptimized build makes no extra copies: the frames
        // stay about this size in both profiles.
        let padding = [levels; 1024];
        std::hint::black_box(&padding);
        if levels == 0 {
            let marker = [0xA5_u8; 4096];
            std::hint::black_box(&marker);
            let start = marker.as_ptr().addr();
            return start..start + marker.len();
        }
        let marker = leave_a_marker_below(levels - 1);
        // Used after the call, so this frame stays under the deeper ones.
        std::hint::black_box(&padding);
        marker
    }

    #[test]
    fn scrubbing_wipes_the_stack_a_deeper_call_left_behind() {
        let thread = scrubbing_thread("scrub-coverage-test");
        assert_a_scrub_wipes_a_deeper_marker::<STACK_SCRUB_BYTES>(thread, 16, "scrub_stack");
    }

    #[test]
    fn a_call_scrub_wipes_what_one_call_left_on_a_small_thread_stack() {
        // Far smaller than a scrubbing thread's stack: any thread can call it. A seal or
        // open goes a few frames down, not a whole request's sixteen.
        let thread =
            std::thread::Builder::new().name("call-scrub-test".into()).stack_size(256 * 1024);
        assert_a_scrub_wipes_a_deeper_marker::<CALL_STACK_SCRUB_BYTES>(
            thread,
            4,
            "scrub_call_stack",
        );
    }

    /// On a thread from `thread`, leaves a marker `levels` frames below and checks that a
    /// scrub of `BYTES`, as `scrub` does, covers and zeroes it.
    fn assert_a_scrub_wipes_a_deeper_marker<const BYTES: usize>(
        thread: std::thread::Builder,
        levels: u8,
        scrub: &'static str,
    ) {
        thread
            .spawn(move || {
                let caller = std::hint::black_box(0_u8);
                let caller_at = std::ptr::from_ref(&caller).addr();
                let marker = leave_a_marker_below(levels);
                assert!(
                    marker.end <= caller_at,
                    "(marker): expected below the caller's frame at {caller_at:#x} | received: {marker:#x?}"
                );
                // The marker's frames are dead now: their memory is read only through the
                // live area that took their place.
                scrub_stack_then::<BYTES>(|area| {
                    let start = area.as_ptr().addr();
                    let wiped = start..start + area.len();
                    assert!(
                        wiped.start <= marker.start && marker.end <= wiped.end,
                        "(area {scrub} wiped): expected to cover the marker at {marker:#x?} | received: {wiped:#x?}"
                    );
                    let offset = marker.start - wiped.start;
                    let left = &area[offset..offset + marker.len()];
                    let kept = left.iter().filter(|byte| **byte != 0).count();
                    assert_eq!(
                        kept, 0,
                        "(marker bytes after {scrub}): expected 0 not zero | received: {kept}"
                    );
                });
            })
            .expect("(thread for the scrub): expected it to start")
            .join()
            .expect("(scrub): expected it to return | received: a panic");
    }

    #[test]
    fn a_scrubbing_pool_wipes_what_the_work_left_on_every_thread() {
        const THREADS: usize = 3;
        let markers = Mutex::new(std::collections::HashMap::new());
        let wiped_on = Mutex::new(Vec::new());
        let answer = on_pool_then_scrub(
            "scrub-pool-test",
            THREADS,
            || {
                // As Argon2's lanes do, the work leaves something on each thread's stack.
                rayon::broadcast(|context| {
                    let marker = leave_a_marker_below(16);
                    markers.lock().unwrap().insert(context.index(), marker);
                });
                42
            },
            || {
                let index = rayon::current_thread_index()
                    .expect("(scrub): expected it to run on a thread of the pool");
                let marker = markers.lock().unwrap()[&index].clone();
                scrub_stack_then::<STACK_SCRUB_BYTES>(|area| {
                    let start = area.as_ptr().addr();
                    let wiped = start..start + area.len();
                    assert!(
                        wiped.start <= marker.start && marker.end <= wiped.end,
                        "(wiped area of thread {index}): expected to cover the marker at {marker:#x?} | received: {wiped:#x?}"
                    );
                    let offset = marker.start - wiped.start;
                    let kept = area[offset..offset + marker.len()]
                        .iter()
                        .filter(|byte| **byte != 0)
                        .count();
                    assert_eq!(
                        kept, 0,
                        "(marker bytes of thread {index} after the scrub): expected 0 not zero | received: {kept}"
                    );
                });
                wiped_on.lock().unwrap().push(index);
            },
        )
        .expect("(scrubbing pool): expected its threads to start");

        assert_eq!(answer, 42, "(work's result): expected it returned as it was");
        let mut wiped_on = wiped_on.into_inner().unwrap();
        wiped_on.sort_unstable();
        assert_eq!(
            wiped_on,
            (0..THREADS).collect::<Vec<_>>(),
            "(threads scrubbed): expected every thread of the pool once | received: {wiped_on:?}"
        );
    }

    #[test]
    fn a_scrubbing_pool_runs_on_named_threads_and_never_more_than_the_processors() {
        let processors = std::thread::available_parallelism().unwrap().get();
        let (threads, name) = on_scrubbing_pool("argon2-test", usize::MAX, || {
            (rayon::current_num_threads(), std::thread::current().name().map(str::to_owned))
        })
        .unwrap();
        assert_eq!(
            threads, processors,
            "(pool asked for usize::MAX threads): expected the {processors} processors | received: {threads}"
        );
        assert!(
            name.as_deref().is_some_and(|name| name.starts_with("argon2-test-")),
            "(thread the work ran on): expected a name starting with argon2-test- | received: {name:?}"
        );
        let (threads, _) =
            on_scrubbing_pool("argon2-test", 0, || (rayon::current_num_threads(), ())).unwrap();
        assert_eq!(threads, 1, "(pool asked for 0 threads): expected 1 | received: {threads}");
    }

    /// Set for the child process of
    /// [`a_scrubbing_thread_scrubs_with_a_small_rust_min_stack`].
    const SMALL_MIN_STACK_CHILD_VARIABLE: &str = "CHAVEIRO_TEST_SCRUB_SMALL_MIN_STACK_CHILD";

    /// The child's half: a scrub on a scrubbing thread. Does nothing outside the child.
    #[test]
    fn scrubbing_thread_child_scrubs() {
        if std::env::var_os(SMALL_MIN_STACK_CHILD_VARIABLE).is_none() {
            return;
        }
        scrubbing_thread("scrub-small-min-stack")
            .spawn(|| {
                std::hint::black_box(leave_a_marker_below(16));
                scrub_stack();
            })
            .expect("(scrubbing thread): expected it to start")
            .join()
            .expect("(scrub with a small RUST_MIN_STACK): expected it to return");
    }

    #[test]
    fn a_scrubbing_thread_scrubs_with_a_small_rust_min_stack() {
        // std reads RUST_MIN_STACK once per process, so the small value goes to a child.
        // Below the scrub's 128 KiB, a thread with std's default stack overflows.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "secret::tests::scrubbing_thread_child_scrubs",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SMALL_MIN_STACK_CHILD_VARIABLE, "1")
            .env("RUST_MIN_STACK", "65536")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "(scrub with RUST_MIN_STACK=65536): expected the child's one test to pass | received: {} with stdout {stdout:?} and stderr {:?}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Records what the buffer asked the platform to pin, standing in for mlock.
    struct RecordingMemoryGuard {
        calls: Mutex<Vec<(&'static str, usize, bool)>>,
    }

    impl MemoryGuard for RecordingMemoryGuard {
        fn lock(&self, region: &[u8]) {
            self.calls.lock().unwrap().push(("lock", region.len(), false));
        }

        fn unlock(&self, region: &[u8]) {
            let wiped = region.iter().all(|byte| *byte == 0);
            self.calls.lock().unwrap().push(("unlock", region.len(), wiped));
        }
    }

    static GUARD: RecordingMemoryGuard = RecordingMemoryGuard { calls: Mutex::new(Vec::new()) };

    #[test]
    fn exposes_bytes_and_redacts_debug() {
        let secret = SecretBytes::from("hunter2".to_owned());
        assert_eq!(secret.expose(), b"hunter2");
        assert_eq!(secret.len(), 7);
        assert!(!secret.is_empty());
        assert_eq!(format!("{secret:?}"), "SecretBytes(<7 bytes redacted>)");
        assert!(SecretBytes::new(Vec::new()).is_empty());
    }

    #[test]
    fn spare_capacity_is_dropped_without_changing_contents() {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(b"key material");
        let secret = SecretBytes::new(bytes);
        assert_eq!(secret.expose(), b"key material");
    }

    #[test]
    fn expose_mut_changes_the_bytes_in_place() {
        let mut secret = SecretBytes::from(vec![1, 2, 3]);
        let before = secret.expose().as_ptr();
        secret.expose_mut().copy_from_slice(&[7, 8, 9]);
        assert_eq!(secret.expose(), [7, 8, 9]);
        assert_eq!(secret.expose().as_ptr(), before, "(buffer address): expected it unchanged");
    }

    #[test]
    fn duplicate_is_an_independent_copy() {
        let original = SecretBytes::from(vec![1, 2, 3]);
        let copy = original.duplicate();
        drop(original);
        assert_eq!(copy.expose(), [1, 2, 3]);
    }

    #[test]
    fn registered_guard_sees_a_lock_and_an_unlock_of_wiped_memory() {
        // The guard is process-wide and other tests in this binary create secrets too, so
        // this test looks only for its own distinctive length.
        const LENGTH: usize = 4099;
        assert!(set_memory_guard(&GUARD) || MEMORY_GUARD.get().is_some());
        drop(SecretBytes::new(vec![0xAB; LENGTH]));

        let calls = GUARD.calls.lock().unwrap();
        let mine: Vec<_> = calls.iter().filter(|(_, length, _)| *length == LENGTH).collect();
        assert_eq!(
            mine,
            [&("lock", LENGTH, false), &("unlock", LENGTH, true)],
            "expected lock then unlock of wiped bytes"
        );
    }
}
