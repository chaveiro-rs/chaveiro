// SPDX-License-Identifier: MIT OR Apache-2.0

//! A response whose secrets have every character JSON escapes is written and read back, and
//! no memory block freed on the way still holds their text.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target.

// The allocator wraps `System` and reads each block before it is freed.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use chaveiro_prompt_proto::{
    Decision, PromptResponse, QuickUnlockAnswer, Secret, read_message, write_message,
};
use zeroize::Zeroizing;

/// A quote, a backslash, a slash, a newline, a tab and a control character: each is
/// escaped on the wire, so the decoded text appears nowhere in a line.
const SECRET: &str = "s3cr3t \"quoted\" back\\slash/ new\nline\ttab \u{1}ctl";

/// Counts the freed blocks that still hold [`SECRET`] while `ARMED` is set.
struct SecretScanningAllocator;

static ARMED: AtomicBool = AtomicBool::new(false);
static UNWIPED_FREES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to `System` with the arguments it was given; `dealloc` only reads
// the block it is about to free.
unsafe impl GlobalAlloc for SecretScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is `System`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::Relaxed) {
            // SAFETY: `block` was allocated with `layout` and is not freed yet. Bytes past
            // what the owner wrote were never initialized; they are only compared, which is
            // as much as this test needs to see. Reading allocates nothing.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            if bytes.windows(SECRET.len()).any(|window| window == SECRET.as_bytes()) {
                UNWIPED_FREES.fetch_add(1, Ordering::Relaxed);
            }
        }
        // SAFETY: the caller's contract for `dealloc` is `System`'s.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

#[test]
fn secrets_with_escapes_leave_no_unwiped_copy() {
    ARMED.store(true, Ordering::Relaxed);
    {
        // The answer of a password and the signature of a quick unlock, which sits in an
        // internally tagged enum.
        let response = PromptResponse {
            id: "1".into(),
            decision: Decision::Approve,
            secret: Some(Secret::new(SECRET.to_owned())),
            retention: None,
            burst: false,
            quick_unlock: Some(QuickUnlockAnswer::Signed {
                signature: Secret::new(SECRET.to_owned()),
            }),
        };
        let mut stream = Zeroizing::new(Vec::with_capacity(4096));
        write_message(&mut *stream, &response).unwrap();
        let read = read_message::<PromptResponse>(&mut &stream[..]).unwrap();
        assert!(read == Some(response), "(response): expected it back unchanged");
    }
    ARMED.store(false, Ordering::Relaxed);
    let unwiped = UNWIPED_FREES.load(Ordering::Relaxed);
    assert_eq!(
        unwiped, 0,
        "(freed memory): expected no freed block to hold the secret | received: {unwiped} blocks"
    );
}
