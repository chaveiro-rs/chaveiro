// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening a database does not copy the attachments of history entries, which the reader
//! drops: old versions of an entry usually share one attachment, and a copy for each would
//! cost the size of it every time the file opens.
//!
//! The global allocator of this test binary counts what an open allocates, so this is its
//! own test target.

#![allow(clippy::unwrap_used)]

use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestGroup, database_xml};
use chaveiro_kdbx::{CompositeKey, Compression, Database, Header, TransformLimits};
use chaveiro_test_alloc::{SecretScanningAllocator, allocated_bytes, reset_counts, watch};

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

const ATTACHMENT_BYTES: usize = 1 << 20;

/// What opening a file allocates whose one entry has `versions` old versions, all with the
/// same attachment.
fn bytes_allocated_by_an_open(versions: usize) -> usize {
    let mut writer = Kdbx4Writer::new();
    writer.compression = Compression::None;
    writer.binaries.push(vec![7; ATTACHMENT_BYTES]);
    let old = TestEntry {
        attachments: vec![("scan.pdf".to_owned(), 0)],
        ..TestEntry::login(2, "Passport", "ana", "a password")
    };
    let entry = TestEntry { history: vec![old.clone(); versions], ..old };
    let root =
        TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![entry], groups: vec![] };
    let xml = database_xml("History", None, &root, &mut writer.protector());
    let key = CompositeKey::new(Some("history attachments"), None).unwrap();
    let file = writer.write(&key, &xml);
    let header = Header::parse(&file).unwrap();
    let transformed = header.transform(&key, &TransformLimits::HARD).unwrap();

    reset_counts();
    let database = watch(|| Database::open(&file, &header, &transformed).unwrap());
    drop(database);
    allocated_bytes()
}

#[test]
fn history_entries_do_not_copy_the_attachment_they_share() {
    let (none, ten) = (bytes_allocated_by_an_open(0), bytes_allocated_by_an_open(10));
    let more = ten.saturating_sub(none);
    assert!(
        more < ATTACHMENT_BYTES,
        "(open with 10 old versions sharing {ATTACHMENT_BYTES} bytes): expected less than one \
         copy allocated more than with none | received: {more} bytes more"
    );
}
