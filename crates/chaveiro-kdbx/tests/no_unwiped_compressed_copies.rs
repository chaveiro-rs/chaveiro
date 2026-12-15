// SPDX-License-Identifier: GPL-3.0-or-later

//! The gzip member a save builds from its payload is a reversible encoding of the payload,
//! so a copy of it left in freed memory leaks what the payload held. The plaintext scan of
//! the agent's tests cannot see it: deflate codes the bytes in bits, so nothing in the
//! stream reads as the text. This test learns the stream first, compresses a known payload
//! once outside the watch, then looks for a slice of it in the blocks freed while the same
//! payload is compressed again.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use chaveiro_kdbx::test_support::{TestRng, gzip_member};
use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, assert_no_unwiped_copy, watch, watch_for,
};

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

/// Where in the member the needle starts and how long it is: past the 10-byte header and
/// well inside the first half, which every buffer the member passed through holds.
const NEEDLE_AT: usize = 1000;
const NEEDLE_LEN: usize = 32;

/// 8000 bytes of 6 bits of entropy each: deflate shrinks them to about three quarters, in
/// codes that do not fall on byte boundaries, so the stream shares no run of bytes with the
/// payload. It is also more than the half of the payload that a buffer sized for typical
/// text holds, so the member has to grow past its first block.
fn payload() -> Vec<u8> {
    let mut rng = TestRng::new(0x5eed);
    (0..8000).map(|_| b'0' + rng.below(64) as u8).collect()
}

#[test]
fn a_gzip_member_built_from_a_payload_leaves_no_unwiped_copy_of_its_stream() {
    let payload = payload();
    let learned = gzip_member(&payload);
    assert!(
        learned.len() > NEEDLE_AT + NEEDLE_LEN,
        "(compressed payload): expected more than {} bytes | received: {}",
        NEEDLE_AT + NEEDLE_LEN,
        learned.len()
    );
    let needle = learned[NEEDLE_AT..NEEDLE_AT + NEEDLE_LEN].to_vec();
    assert!(
        !payload.windows(NEEDLE_LEN).any(|window| window == needle.as_slice()),
        "(compressed slice): expected bytes the payload does not hold | received: a run of the payload"
    );
    drop(learned);

    watch_for(vec![Needle::new("a slice of the compressed stream", needle)]);
    watch(|| drop(std::hint::black_box(gzip_member(&payload))));
    assert_no_unwiped_copy("the compressed stream");
}
