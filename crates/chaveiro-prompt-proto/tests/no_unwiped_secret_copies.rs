// SPDX-License-Identifier: MIT OR Apache-2.0

//! A response whose secrets have every character JSON escapes is written and read back, and
//! no memory block freed on the way still holds their text.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target.

use chaveiro_prompt_proto::{
    Decision, MAX_LINE_LENGTH, PromptResponse, QuickUnlockAnswer, Secret, read_message,
    write_message,
};
use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, assert_no_unwiped_copy, watch, watch_for,
};
use zeroize::Zeroizing;

/// A quote, a backslash, a slash, a newline, a tab and a control character: each is
/// escaped on the wire, so the decoded text appears nowhere in a line.
const SECRET: &str = "s3cr3t \"quoted\" back\\slash/ new\nline\ttab \u{1}ctl";

/// A line of a secret longer than the writer's first buffer: its newline is an escape, so
/// the line reaches that buffer in pieces, and the buffer holds some when it has to grow.
const PASTED_LINE: &str = "s3cr3t pasted line of a long secret\n";

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

#[test]
fn secrets_with_escapes_leave_no_unwiped_copy() {
    watch_for(vec![
        Needle::new("the secret", SECRET),
        Needle::new("the pasted secret", PASTED_LINE.trim_end()),
    ]);
    watch(|| {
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
            sign_session: false,
        };
        let mut stream = Zeroizing::new(Vec::with_capacity(4096));
        write_message(&mut *stream, &response).unwrap();
        let read = read_message::<PromptResponse>(&mut &stream[..]).unwrap();
        assert!(read == Some(response), "(response): expected it back unchanged");
    });
    assert_no_unwiped_copy("the secret");

    // More than the reader takes, which the writer must still not leave behind.
    let pasted = PASTED_LINE.repeat(MAX_LINE_LENGTH / PASTED_LINE.len() + 1);
    let mut sink = Zeroizing::new(Vec::with_capacity(4 * MAX_LINE_LENGTH));
    watch(|| {
        let response = PromptResponse {
            id: "2".into(),
            decision: Decision::Approve,
            secret: Some(Secret::new(pasted)),
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        write_message(&mut *sink, &response).unwrap();
    });
    assert!(sink.len() > MAX_LINE_LENGTH, "(long line): received {} bytes", sink.len());
    assert_no_unwiped_copy("the pasted secret");
}
