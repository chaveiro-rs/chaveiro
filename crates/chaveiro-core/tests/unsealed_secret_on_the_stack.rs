// SPDX-License-Identifier: GPL-3.0-or-later

//! A secret sealed or opened leaves nothing of itself in the stack below the caller.
//!
//! Regression: AES-GCM works on the last bytes of a value, when they are no whole block, in a
//! block of its own on the stack, and wipes nothing there. Opened by the in-process sealer, a
//! secret of up to 15 bytes stayed there whole, and a later move of an unrelated struct
//! carried it to the heap in the struct's unused bytes, where no wipe of the stack reaches.

#![allow(unsafe_code, reason = "reads the dead part of the stack")]

use std::hint::black_box;
use std::mem::MaybeUninit;

use chaveiro_core::seal::{InProcessSealer, SealingSession};
use chaveiro_test_alloc::block_holds;

/// Shorter than a block, so the cipher handles all of it as the last bytes.
const SECRET: &[u8] = b"Y7654321-short";

/// How far below the caller to look: less than what the sealer wipes.
const LOOK_BYTES: usize = 32 * 1024;

/// Whether the stack below the caller's frame holds `needle`, left by a call that returned.
#[inline(never)]
fn dead_stack_holds(needle: &[u8]) -> bool {
    let area = MaybeUninit::<[u8; LOOK_BYTES]>::uninit();
    // SAFETY: `area` is a live local of `LOOK_BYTES` bytes, which `block_holds` takes written
    // or not.
    unsafe { block_holds(black_box(&area).as_ptr().cast(), LOOK_BYTES, needle) }
}

/// Leaves [`SECRET`] in a frame that is dead when it returns.
#[inline(never)]
fn leave_the_secret() {
    let mut copy = [0_u8; 1024];
    for (slot, byte) in copy.iter_mut().skip(512).zip(SECRET) {
        *slot = *byte;
    }
    black_box(&copy);
}

/// Runs `call` on a thread of its own and says whether the stack below holds [`SECRET`] after.
fn left_by(call: impl FnOnce() + Send) -> bool {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                call();
                dead_stack_holds(SECRET)
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

#[test]
fn a_secret_sealed_or_opened_is_not_left_on_the_stack() {
    // Without this the test could pass because it looks in the wrong place.
    assert!(left_by(leave_the_secret), "(a call that leaves the secret): expected it found");

    let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
    let sealed = session.seal(SECRET).unwrap();
    for (what, left) in [
        ("seal", left_by(|| drop(black_box(session.seal(SECRET).unwrap())))),
        ("seal_all", left_by(|| drop(black_box(session.seal_all(&[SECRET]).unwrap())))),
        ("unseal", left_by(|| drop(black_box(sealed.unseal().unwrap())))),
    ] {
        assert!(
            !left,
            "({what}): expected nothing of the secret on the stack | received: all of it"
        );
    }
}
