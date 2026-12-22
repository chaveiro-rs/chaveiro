// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening a database decrypts it into buffers of its own. No block freed on the way holds
//! what they held.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target, and its one test runs the cases in turn.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chaveiro_kdbx::test_support::{
    Kdbx3Writer, TestEntry, TestField, TestGroup, database_xml, with_header_hash,
};
use chaveiro_kdbx::{
    CompositeKey, Compression, Database, Editor, Header, ParseLimits, TransformLimits,
    TransformedKey,
};
use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, assert_no_unwiped_copy, reset_counts, watch, watch_for,
};

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

/// The start of an unprotected note, which the document holds as plain text.
const NOTE_START: &str = "an unprotected note in the hashed blocks";

/// Writes an uncompressed KDBX 3.1 file of `entry`, its document changed by `edit`, and
/// watches `open` of it.
fn watch_a_kdbx_3_file<T>(
    entry: TestEntry,
    edit: impl FnOnce(String) -> String,
    open: impl FnOnce(&[u8], &Header, &TransformedKey) -> T,
) {
    let mut writer = Kdbx3Writer::new();
    writer.compression = Compression::None;
    let key = CompositeKey::new(Some("kdbx 3 freed memory"), None).unwrap();
    let root =
        TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![entry], groups: vec![] };
    let xml = edit(with_header_hash(&database_xml("Freed", None, &root, &mut writer.protector())));
    let bytes = writer.write(&key, &xml);
    let header = Header::parse(&bytes).unwrap();
    let transformed = header.transform(&key, &TransformLimits::default()).unwrap();

    let opened = watch(|| open(&bytes, &header, &transformed));
    drop(opened);
}

/// Watches the editor's open of the file [`watch_a_kdbx_3_file`] writes.
fn watch_a_kdbx_3_open(entry: TestEntry, edit: impl FnOnce(String) -> String) {
    watch_a_kdbx_3_file(entry, edit, |bytes, header, key| {
        Editor::open(bytes, header, key, &ParseLimits::default()).unwrap()
    });
}

/// Watches the reader's open of the file [`watch_a_kdbx_3_file`] writes.
fn watch_a_kdbx_3_read(entry: TestEntry, edit: impl FnOnce(String) -> String) {
    watch_a_kdbx_3_file(entry, edit, |bytes, header, key| {
        Database::open(bytes, header, key).unwrap()
    });
}

/// Puts `binaries` at the end of the document's `Meta`.
fn in_meta(binaries: String) -> impl FnOnce(String) -> String {
    move |xml| xml.replacen("</Meta>", &format!("{binaries}</Meta>"), 1)
}

/// The payload spans several hashed blocks, so the buffer that joins them has to hold more
/// than the first one.
fn joined_hashed_blocks() {
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    let value = format!("{NOTE_START}{}", ". more of the note".repeat(450));
    entry.fields.push(TestField { key: "Notes".into(), value, protected: false });
    watch_a_kdbx_3_open(entry, |xml| xml);
    assert_no_unwiped_copy("an open of several hashed blocks");
    reset_counts();
}

/// The first 24 hex digits of a key file's key, as they read once the layout is taken out.
const KEY_FILE_DIGITS: &str = "F1E2D3C4B5A6978879685A4B";

/// A version 2.0 key file groups the hex of its key, so the reader takes the spaces out.
fn key_file_digits_compacted() {
    // Grouped as KeePassXC writes it, so the file itself never holds the needle. The hash
    // is the first 4 bytes of the key's SHA-256.
    let key_file = "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"335E22A4\">\
                    F1E2D3C4 B5A69788 79685A4B 3C2D1E0F F1E2D3C4 B5A69788 79685A4B 3C2D1E0F\
                    </Data></Key></KeyFile>";
    let key = watch(|| CompositeKey::new(None, Some(key_file.as_bytes())));
    drop(key.unwrap());
    assert_no_unwiped_copy("the key of a key file");
    reset_counts();
}

/// The base64 of an attachment of 600 bytes that repeats no run long enough to matter.
/// `seed` keeps one case's attachment out of another's needle.
fn attachment_base64(seed: u32) -> String {
    let bytes: Vec<u8> = (0..600).map(|at| ((at * at + seed * at) % 251) as u8).collect();
    STANDARD.encode(bytes)
}

/// Where a line of the wrapped attachment ends, and the piece of its base64 around that
/// break, which only reads as one run once the break is taken out.
const LINE: usize = 64;
const AROUND_A_BREAK: std::ops::Range<usize> = 40..88;

/// Base64 broken into lines is compacted before it is decoded.
fn attachment_base64_compacted() {
    let base64 = attachment_base64(1);
    let lines: Vec<&str> =
        base64.as_bytes().chunks(LINE).map(|line| std::str::from_utf8(line).unwrap()).collect();
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    entry.attachments.push(("deploy.key".into(), 0));
    let binaries = format!("<Binaries><Binary ID=\"0\">{}</Binary></Binaries>", lines.join("\n"));
    watch_a_kdbx_3_open(entry, in_meta(binaries));
    assert_no_unwiped_copy("an attachment whose base64 is broken into lines");
    reset_counts();
}

/// The base64 of an attachment the file does not protect or compress is the attachment.
fn attachment_base64_taken_from_the_tree() {
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    entry.attachments.push(("deploy.key".into(), 0));
    let binaries =
        format!("<Binaries><Binary ID=\"0\">{}</Binary></Binaries>", attachment_base64(2));
    watch_a_kdbx_3_open(entry, in_meta(binaries));
    assert_no_unwiped_copy("an attachment's base64");
    reset_counts();
}

/// The two pieces of a note that comments split in three. The third makes a buffer that
/// grows with the pieces move once more, with the first two in it.
const SPLIT_NOTE: [&str; 3] = [
    "the first piece of a split note, then ",
    "the second piece of it, ",
    "and the third, which does not fit in what doubling the first left",
];

/// The text of an element that the document splits, here with comments, is joined.
fn text_split_by_comments() {
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    let value = SPLIT_NOTE.concat();
    entry.fields.push(TestField { key: "Notes".into(), value: value.clone(), protected: false });
    watch_a_kdbx_3_open(entry, |xml| {
        let split = xml.replacen(&value, &SPLIT_NOTE.join("<!---->"), 1);
        assert_ne!(split, xml, "(the note): expected it in the document, to split");
        split
    });
    assert_no_unwiped_copy("an open of text split by comments");
    reset_counts();
}

/// The text of an element that holds child elements is several pieces, joined when read.
fn text_split_by_elements() {
    let base64 = attachment_base64(3);
    let pieces: Vec<&str> =
        base64.as_bytes().chunks(LINE).map(|line| std::str::from_utf8(line).unwrap()).collect();
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    entry.attachments.push(("deploy.key".into(), 0));
    let binaries =
        format!("<Binaries><Binary ID=\"0\">{}</Binary></Binaries>", pieces.join("<x/>"));
    watch_a_kdbx_3_open(entry, in_meta(binaries));
    assert_no_unwiped_copy("an attachment's base64 split by elements");
    reset_counts();
}

/// A note the reader meets in three pieces, split by comments.
const READ_NOTE: [&str; 3] = [
    "a note the reader meets in pieces, part one, ",
    "part two, ",
    "and a part three too long for the room the first two left",
];

/// The reader joins the pieces of a split text.
fn read_text_split_by_comments() {
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    let value = READ_NOTE.concat();
    entry.fields.push(TestField { key: "Notes".into(), value: value.clone(), protected: false });
    watch_a_kdbx_3_read(entry, |xml| {
        let split = xml.replacen(&value, &READ_NOTE.join("<!---->"), 1);
        assert_ne!(split, xml, "(the note): expected it in the document, to split");
        split
    });
    assert_no_unwiped_copy("a read of text split by comments");
    reset_counts();
}

/// A note written in a CDATA section with Windows line ends, and as it reads.
const CDATA_NOTE: &str = "a note in a CDATA section, first line\nand the second line of it";

/// The line ends of a CDATA section are normalised.
fn cdata_line_ends_normalised() {
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    entry.fields.push(TestField {
        key: "Notes".into(),
        value: CDATA_NOTE.into(),
        protected: false,
    });
    watch_a_kdbx_3_open(entry, |xml| {
        let cdata = format!("<![CDATA[{}]]>", CDATA_NOTE.replace('\n', "\r\n"));
        let changed = xml.replacen(CDATA_NOTE, &cdata, 1);
        assert_ne!(changed, xml, "(the note): expected it in the document, to wrap");
        changed
    });
    assert_no_unwiped_copy("an open of CDATA with Windows line ends");
    reset_counts();
}

/// Base64 broken into Windows lines is rewritten with line feeds as the XML is read, and the
/// reader drops that text once it is decoded.
fn rewritten_text_dropped_by_the_reader() {
    let base64 = attachment_base64(4);
    let lines: Vec<&str> =
        base64.as_bytes().chunks(LINE).map(|line| std::str::from_utf8(line).unwrap()).collect();
    let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
    entry.attachments.push(("deploy.key".into(), 0));
    let binaries = format!("<Binaries><Binary ID=\"0\">{}</Binary></Binaries>", lines.join("\r\n"));
    watch_a_kdbx_3_read(entry, in_meta(binaries));
    assert_no_unwiped_copy("a read of base64 broken into Windows lines");
    reset_counts();
}

/// The base64 around the first line break, as it reads with a line feed there.
fn around_a_line_feed(base64: &str) -> String {
    format!("{}\n{}", &base64[AROUND_A_BREAK.start..LINE], &base64[LINE..AROUND_A_BREAK.end])
}

/// A protected value whose `?` the test turns into a byte no UTF-8 holds.
const NOT_UTF8: &str = "a protected value that is not all text? and what follows the bad byte";

/// XORs the ciphertext of [`NOT_UTF8`], the value of the field `Recovery`, so that its `?`
/// decrypts to `0xFF`.
fn spoil_the_recovery_value(xml: String) -> String {
    let before = "<Key>Recovery</Key><Value Protected=\"True\">";
    let start = xml.find(before).unwrap() + before.len();
    let end = start + xml[start..].find('<').unwrap();
    let mut bytes = STANDARD.decode(&xml[start..end]).unwrap();
    bytes[NOT_UTF8.find('?').unwrap()] ^= b'?' ^ 0xFF;
    format!("{}{}{}", &xml[..start], STANDARD.encode(bytes), &xml[end..])
}

/// A protected value that is not UTF-8 reads with replacement characters, which take more
/// room than the bytes they stand for.
fn protected_value_that_is_not_utf_8() {
    let entry = || {
        let mut entry = TestEntry::login(2, "Deploy key", "deploy", "a password");
        let value = NOT_UTF8.into();
        entry.fields.push(TestField { key: "Recovery".into(), value, protected: true });
        entry
    };
    watch_a_kdbx_3_open(entry(), spoil_the_recovery_value);
    assert_no_unwiped_copy("an open of a protected value that is not UTF-8");
    reset_counts();
    watch_a_kdbx_3_read(entry(), spoil_the_recovery_value);
    assert_no_unwiped_copy("a read of a protected value that is not UTF-8");
    reset_counts();
}

#[test]
fn opening_a_database_leaves_no_unwiped_copy_of_what_it_decrypts() {
    watch_for(vec![
        Needle::new("the start of an unprotected note", NOTE_START),
        Needle::new("the digits of a key file's key", KEY_FILE_DIGITS),
        Needle::new("base64 around a line break", &attachment_base64(1)[AROUND_A_BREAK]),
        Needle::new("a slice of an attachment's base64", &attachment_base64(2)[AROUND_A_BREAK]),
        Needle::new("a split note around its first split", &SPLIT_NOTE.concat()[20..55]),
        Needle::new("base64 around a split by elements", &attachment_base64(3)[AROUND_A_BREAK]),
        Needle::new("a note the reader joins", &READ_NOTE.concat()[25..52]),
        Needle::new("a CDATA note around its line end", &CDATA_NOTE[22..52]),
        Needle::new("base64 around a line feed", around_a_line_feed(&attachment_base64(4))),
        Needle::new("the start of a value that is not UTF-8", &NOT_UTF8[..30]),
    ]);
    joined_hashed_blocks();
    key_file_digits_compacted();
    attachment_base64_compacted();
    attachment_base64_taken_from_the_tree();
    text_split_by_comments();
    text_split_by_elements();
    read_text_split_by_comments();
    cdata_line_ends_normalised();
    rewritten_text_dropped_by_the_reader();
    protected_value_that_is_not_utf_8();
}
