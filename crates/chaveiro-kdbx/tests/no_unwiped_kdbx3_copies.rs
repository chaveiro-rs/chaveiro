// SPDX-License-Identifier: GPL-3.0-or-later

//! A KDBX 3.1 save writes its attachments into the document as base64 text, and writes
//! every value it does not protect into the document as it is. No block freed on the way
//! holds the attachment, its base64 text, or an unprotected value.
//!
//! The base64 of a gzip member is no run of the attachment, so the test learns the member
//! first, as `no_unwiped_compressed_copies` does, and looks for the base64 of a slice of it.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chaveiro_kdbx::test_support::{
    Kdbx3Writer, TestEntry, TestField, TestGroup, TestRng, database_xml, gzip_member,
    with_header_hash,
};
use chaveiro_kdbx::{CompositeKey, Editor, Header, ParseLimits, TransformLimits};
use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, assert_no_unwiped_copy, watch, watch_for,
};

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

/// The start of an unprotected note. The note runs for 8 KiB, which is longer than the room a
/// document that has just taken the attachment has left, so it is written across a growth
/// of the document's buffer.
const NOTE_START: &str = "an unprotected note that the document holds as plain text";

fn note() -> String {
    format!("{NOTE_START}{}", ". more of the note".repeat(450))
}

/// A slice of the learned member that starts on a multiple of three bytes, so its base64 is
/// a run of the base64 of the whole member, and long enough that nothing else matches it.
const MEMBER_SLICE: std::ops::Range<usize> = 300..348;
/// A run of the attachment itself, which no copy of the save may hold either.
const ATTACHMENT_SLICE: std::ops::Range<usize> = 100..148;

/// 6000 bytes of 6 bits of entropy each: a member of about 4500 bytes, and an XML document
/// of 6000 characters or more, which is several growths of a buffer that starts small.
fn attachment() -> Vec<u8> {
    let mut rng = TestRng::new(0x5eed);
    (0..6000).map(|_| b'0' + rng.below(64) as u8).collect()
}

#[test]
fn a_kdbx_3_save_leaves_no_unwiped_copy_of_an_attachment_or_an_unprotected_value() {
    let attachment = attachment();
    let member = gzip_member(&attachment);
    assert!(
        member.len() > MEMBER_SLICE.end,
        "(gzip member): expected more than {} bytes | received: {}",
        MEMBER_SLICE.end,
        member.len()
    );
    let member_base64 = STANDARD.encode(&member[MEMBER_SLICE]);

    let writer = Kdbx3Writer::new();
    let key = CompositeKey::new(Some("kdbx 3 freed memory"), None).unwrap();
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    entry.fields.push(TestField { key: "Notes".into(), value: note(), protected: false });
    entry.attachments.push(("deploy.key".into(), 0));
    let root =
        TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![entry], groups: vec![] };
    let xml = with_header_hash(&database_xml("Freed", None, &root, &mut writer.protector()))
        .replacen(
            "</Meta>",
            &format!(
                "<Binaries><Binary ID=\"0\" Compressed=\"True\">{}</Binary></Binaries></Meta>",
                STANDARD.encode(&*member)
            ),
            1,
        );
    let bytes = writer.write(&key, &xml);

    let header = Header::parse(&bytes).unwrap();
    let transformed = header.transform(&key, &TransformLimits::default()).unwrap();
    let editor = Editor::open(&bytes, &header, &transformed, &ParseLimits::default()).unwrap();

    watch_for(vec![
        Needle::new("a slice of the attachment", attachment[ATTACHMENT_SLICE].to_vec()),
        Needle::new("the base64 of a slice of its gzip member", member_base64),
        Needle::new("the start of an unprotected value", NOTE_START),
    ]);
    // A counter is a poor random source and a fine one here: the seeds only have to differ
    // from the file's own.
    let mut counter = 0x40_u8;
    let mut fill = |buffer: &mut [u8]| {
        for byte in buffer {
            counter = counter.wrapping_add(1);
            *byte = counter;
        }
        Ok(())
    };
    let saved = watch(|| editor.save(&key, &TransformLimits::default(), &mut fill).unwrap());
    assert!(!saved.bytes.is_empty(), "(saved file): expected bytes");
    assert_no_unwiped_copy("a KDBX 3.1 save");
}
