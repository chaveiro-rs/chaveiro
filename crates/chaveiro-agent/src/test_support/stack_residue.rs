// SPDX-License-Identifier: GPL-3.0-or-later

//! What a call leaves in the dead part of the stack, for the tests of the code that has to
//! wipe it: [`leave_a_key_schedule`] leaves a marker as a crypto library leaves a key
//! schedule, and [`residue_below`] looks for it.

#![allow(unsafe_code, reason = "reading the dead part of the stack is unsafe")]

use std::hint::black_box;

/// The byte of the marker. Runs of it are looked for, so a stray one does not count.
const MARKER: u8 = 0xA5;
const MARKER_BYTES: usize = 4096;
const SHORTEST_RUN: usize = 32;

/// How far below its caller [`residue_below`] looks: past the marker, and less than
/// `chaveiro_core::secret::scrub_stack` wipes.
const LOOKED_AT_BYTES: usize = 112 * 1024;

/// Leaves a marker more than 68 KiB below the caller, past the 64 KiB that
/// `chaveiro_core::secret::scrub_call_stack` wipes: opening an organization key with a
/// 4096-bit account key goes about 60 KiB below its call, and a request is already deep then.
pub(crate) fn leave_a_key_schedule() {
    leave_below(68);
}

/// Leaves a marker more than 12 KiB below the caller, as one cipher call or the derivation of
/// a key from a password does.
pub(crate) fn leave_a_shallow_key_schedule() {
    leave_below(12);
}

#[inline(never)]
fn leave_below(levels: u8) {
    let padding = [levels; 1024];
    black_box(&padding);
    if levels == 0 {
        leave_the_marker();
    } else {
        leave_below(levels - 1);
    }
    // Used after the call, so this frame stays under the deeper ones.
    black_box(&padding);
}

/// In a frame of its own: the frames above it would otherwise each have room for a marker.
#[inline(never)]
fn leave_the_marker() {
    let marker = [MARKER; MARKER_BYTES];
    black_box(&marker);
}

/// How many bytes of a marker are left in the stack below the caller.
#[inline(never)]
pub(crate) fn residue_below() -> usize {
    let here = 0_u8;
    // Down from this frame. Not an array of this frame that is left unwritten: what the
    // compiler puts in one is its own choice, and an unoptimized build fills it.
    let top = black_box(&raw const here);
    let (mut residue, mut run) = (0, 0);
    for at in 1..=LOOKED_AT_BYTES {
        // SAFETY: the address is in this thread's stack, whose size is well over what is
        // looked at, and is read in order from a live frame down, as a growing stack is
        // touched. No live value is there: the bytes are what earlier calls left, which is
        // what is asked. The volatile read and `black_box` keep the compiler from assuming
        // anything of them.
        if unsafe { top.wrapping_sub(at).read_volatile() } == MARKER {
            run += 1;
            continue;
        }
        residue += if run >= SHORTEST_RUN { run } else { 0 };
        run = 0;
    }
    residue + if run >= SHORTEST_RUN { run } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marker_is_found_until_the_stack_is_wiped() {
        leave_a_key_schedule();
        let left = residue_below();
        assert!(
            left >= MARKER_BYTES / 2,
            "(marker left): expected most of {MARKER_BYTES} bytes | received: {left}"
        );

        leave_a_key_schedule();
        chaveiro_core::secret::scrub_stack();
        let wiped = residue_below();
        assert_eq!(wiped, 0, "(after a wipe): expected none | received: {wiped} bytes");
    }
}
