// SPDX-License-Identifier: GPL-3.0-or-later

//! The editor on every layout the reader opens: KDBX 3.1 with its pool in `Meta/Binaries`,
//! attachments stored inside an entry, and the test writer's framing checked against the
//! real one.

use super::*;
use crate::gzip::gzip_compress;
use crate::kdf::Kdf;
use crate::test_support::{Kdbx3Writer, with_header_hash};
use crate::time::format_iso;

fn v3_writer() -> Kdbx3Writer {
    Kdbx3Writer { rounds: 3, ..Kdbx3Writer::new() }
}

/// The rich database as KDBX 3.1: its pool in `Meta/Binaries` (one binary protected, one
/// compressed, one no entry uses) and `Meta/HeaderHash` filled in by the writer.
fn v3_bytes(writer: &Kdbx3Writer, key: &CompositeKey, meta: &str) -> Vec<u8> {
    writer.write(key, &with_header_hash(&v3_xml(writer, meta)))
}

/// The document of [`v3_bytes`], without a header hash.
fn v3_xml(writer: &Kdbx3Writer, meta: &str) -> String {
    let mut protector = writer.protector();
    // Meta comes before Root: its protected binary takes the first keystream bytes.
    let binaries = format!(
        "<Binaries><Binary ID=\"0\" Protected=\"True\">{}</Binary><Binary ID=\"1\">{}</Binary>\
         <Binary ID=\"2\" Compressed=\"True\">{}</Binary></Binaries>",
        protector.protect(b"alpha"),
        STANDARD.encode(b"unused"),
        STANDARD.encode(gzip_compress(b"alpha")),
    );
    rich_xml(&mut protector, &format!("{meta}{binaries}"))
}

/// The document without `Meta/HeaderHash`, which every save rewrites.
fn without_header_hash(editor: &Editor) -> Element {
    let mut root = renumbered_root(editor);
    if let Some(meta) = root.child_mut("Meta") {
        meta.remove_children("HeaderHash");
    }
    root
}

fn mail_entry(database: &Database) -> &crate::model::Entry {
    database.entries().iter().find(|entry| entry.uuid == uuid(MAIL)).unwrap()
}

#[test]
fn a_kdbx_3_file_saves_as_kdbx_3_with_everything_kept() {
    let key = composite();
    let writer = v3_writer();
    let bytes = v3_bytes(&writer, &key, &bin_enabled());
    let editor = open_editor(&bytes, &key);
    assert_eq!(editor.version(), Version { major: 3, minor: 1 });

    let saved = save(&editor, &key, 1);
    let (before, after) = (Header::parse(&bytes).unwrap(), Header::parse(&saved.bytes).unwrap());
    assert_eq!(
        (after.version(), after.cipher(), after.compression(), after.kdf()),
        (before.version(), before.cipher(), before.compression(), before.kdf()),
        "(header after a save): expected KDBX 3.1 with the same cipher, compression and KDF"
    );
    assert_ne!(after.kdf_digest(), before.kdf_digest(), "(transform seed): expected a new one");
    let (old, new) = (before.legacy.as_ref().unwrap(), after.legacy.as_ref().unwrap());
    assert_ne!(old.stream_start_bytes, new.stream_start_bytes, "(stream start bytes)");
    assert_ne!(*old.protected_stream_key, *new.protected_stream_key, "(protected stream key)");
    assert_eq!(new.inner_stream_id, old.inner_stream_id, "(inner stream): expected Salsa20 kept");

    let reopened = open_saved(&saved);
    assert_eq!(
        without_header_hash(&reopened),
        without_header_hash(&editor),
        "(document after a KDBX 3 save): expected every element except the header hash unchanged"
    );
    assert_eq!(
        read_database(&saved.bytes, &key),
        read_database(&bytes, &key),
        "(database read from the saved KDBX 3 file): expected the same groups, entries and \
         attachments"
    );
}

#[test]
fn a_kdbx_3_save_writes_the_header_hash_and_the_pool_into_meta() {
    let key = composite();
    let editor = open_editor(&v3_bytes(&v3_writer(), &key, &bin_enabled()), &key);
    let saved = save(&editor, &key, 1);
    let header = Header::parse(&saved.bytes).unwrap();
    let decrypted =
        decrypt_file(&saved.bytes, &header, &saved.transformed, &ParseLimits::default()).unwrap();
    let xml = decrypted.xml().unwrap();
    assert!(
        xml.contains(&format!(
            "<HeaderHash>{}</HeaderHash>",
            STANDARD.encode(header.header_digest())
        )),
        "(Meta HeaderHash): expected the SHA-256 of the new header"
    );
    // The two copies of "alpha" are one, the binary no entry used is gone, and the protected
    // one stays protected. KeePass 2 never decompresses a protected binary, so it is written
    // uncompressed even in a gzip database.
    assert_eq!(xml.matches("<Binary ID=").count(), 1, "(Meta Binaries): expected one binary");
    assert!(
        xml.contains("<Binary ID=\"0\" Protected=\"True\">"),
        "(protected Meta binary): expected Protected and no Compressed attribute | received: {:?}",
        binary_tags(xml)
    );
    assert!(decrypted.binaries.is_empty(), "(KDBX 3): expected no inner header pool");
    let mail = mail_entry(&read_database(&saved.bytes, &key)).clone();
    assert_eq!(mail.attachment("a.txt").unwrap().data.expose(), b"alpha");
    assert_eq!(mail.attachment("b.txt").unwrap().data.expose(), b"alpha");
}

/// The opening `<Binary ...>` tags of `xml`, for a failure message.
fn binary_tags(xml: &str) -> Vec<&str> {
    xml.match_indices("<Binary ID=")
        .map(|(at, _)| &xml[at..at + xml[at..].find('>').map_or(0, |end| end + 1)])
        .collect()
}

#[test]
fn a_kdbx_3_save_compresses_only_the_binaries_that_are_not_protected() {
    let key = composite();
    let writer = v3_writer();
    // b.txt gets its own unprotected binary instead of a second copy of "alpha".
    let xml = v3_xml(&writer, &bin_enabled()).replace(
        &STANDARD.encode(gzip_compress(b"alpha")),
        &STANDARD.encode(gzip_compress(b"delta")),
    );
    let editor = open_editor(&writer.write(&key, &with_header_hash(&xml)), &key);
    let saved = save(&editor, &key, 1);
    let header = Header::parse(&saved.bytes).unwrap();
    let decrypted =
        decrypt_file(&saved.bytes, &header, &saved.transformed, &ParseLimits::default()).unwrap();
    let xml = decrypted.xml().unwrap();
    assert_eq!(
        binary_tags(xml),
        ["<Binary ID=\"0\" Protected=\"True\">", "<Binary ID=\"1\" Compressed=\"True\">"],
        "(Meta binaries of a gzip KDBX 3 file): expected the protected one uncompressed"
    );
    let mail = mail_entry(&read_database(&saved.bytes, &key)).clone();
    assert_eq!(mail.attachment("a.txt").unwrap().data.expose(), b"alpha");
    assert_eq!(mail.attachment("b.txt").unwrap().data.expose(), b"delta");
}

#[test]
fn a_kdbx_3_save_asks_for_the_stream_start_bytes_too() {
    let key = composite();
    let editor = open_editor(&v3_bytes(&v3_writer(), &key, &bin_enabled()), &key);
    let mut fill = SequentialFill::new(0);
    editor.save(&key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer)).unwrap();
    assert_eq!(
        fill.lengths,
        vec![32, 16, 32, 32, 32],
        "(random buffers for KDBX 3): expected master seed, IV, transform seed, protected \
         stream key, stream start bytes"
    );
}

#[test]
fn every_kdbx_3_cipher_compression_and_inner_stream_survives_a_save() {
    let key = composite();
    for cipher in [Cipher::Aes256Cbc, Cipher::Twofish256Cbc, Cipher::ChaCha20] {
        for compression in [Compression::None, Compression::Gzip] {
            for inner_stream in [InnerStreamChoice::Salsa20, InnerStreamChoice::ChaCha20] {
                let writer = Kdbx3Writer {
                    cipher,
                    encryption_iv: vec![0x33; cipher.iv_length()],
                    compression,
                    inner_stream,
                    ..v3_writer()
                };
                let bytes = v3_bytes(&writer, &key, &bin_enabled());
                let label = format!("{cipher:?} {compression:?} {inner_stream:?}");
                let mut editor = open_editor(&bytes, &key);
                editor.apply(&password_edit("v3-password"), &context()).unwrap();
                let saved = save(&editor, &key, 5);
                let header = Header::parse(&saved.bytes).unwrap();
                assert_eq!(
                    (header.version().major, header.cipher(), header.compression()),
                    (3, cipher, compression),
                    "(header) {label}"
                );
                let database = read_database(&saved.bytes, &key);
                let mail = mail_entry(&database);
                assert_eq!(mail.password().unwrap().expose(), "v3-password", "{label}");
                assert_eq!(mail.attachment("b.txt").unwrap().data.expose(), b"alpha", "{label}");
            }
        }
    }
}

#[test]
fn changes_to_a_kdbx_3_file_spell_times_as_kdbx_3_does_and_record_no_previous_parent() {
    let key = composite();
    let mut editor = open_editor(&v3_bytes(&v3_writer(), &key, &bin_enabled()), &key);
    editor.apply(&password_edit("fresh"), &context()).unwrap();
    editor.apply(&Change::Remove { uuid: uuid(BANK) }, &context()).unwrap();
    assert_eq!(times_text(&editor, MAIL, "LastModificationTime"), Some(format_iso(NOW)));
    assert_eq!(times_text(&editor, BANK, "LocationChanged"), Some(format_iso(NOW)));
    assert!(
        editor.entry(uuid(BANK)).unwrap().child("PreviousParentGroup").is_none(),
        "(entry moved to the bin in KDBX 3.1): expected no PreviousParentGroup, a KDBX 4.1 element"
    );
    assert_eq!(editor.needs_kdbx4(), None);
    let database = read_database(&save(&editor, &key, 2).bytes, &key);
    assert_eq!(mail_entry(&database).times.last_modification, Some(NOW));
}

#[test]
fn content_only_kdbx_4_can_hold_is_named_and_refused_for_a_kdbx_3_file() {
    let key = composite();
    let bytes = v3_bytes(&v3_writer(), &key, &bin_enabled());
    let mut editor = open_editor(&bytes, &key);
    // The file already has entry and group custom data and a previous parent: it was read
    // with them, so they are written back.
    assert_eq!(editor.needs_kdbx4(), None, "(content the file had): expected it accepted");
    save(&editor, &key, 1);

    let work = editor.group_path(uuid(WORK)).unwrap();
    editor.element_at_mut(&work).unwrap().set_child_text("Tags", "new-tag");
    assert_eq!(editor.needs_kdbx4().as_deref(), Some("tags of a group"));
    let mut fill = SequentialFill::new(0);
    let error =
        editor.save(&key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(content of a KDBX 3.1 file): expected what KDBX 3.1 can hold | received: tags of a \
         group, which needs KDBX 4; save the file as KDBX 4 in KeePassXC or KeePass 2 first"
    );
    assert!(fill.lengths.is_empty(), "(refused save): expected no random bytes drawn");

    // The same content in a KDBX 4 file needs nothing.
    let mut v4 = fixture().editor();
    let work = v4.group_path(uuid(WORK)).unwrap();
    v4.element_at_mut(&work).unwrap().set_child_text("Tags", "new-tag");
    assert_eq!(v4.needs_kdbx4(), None);
}

#[test]
fn a_saved_file_saved_again_with_the_same_seeds_is_the_same_bytes() {
    let key = composite();
    let v4 = fixture();
    let v3 = v3_bytes(&v3_writer(), &key, &bin_enabled());
    for (label, bytes, key) in [("KDBX 4", &v4.bytes, &v4.key), ("KDBX 3.1", &v3, &key)] {
        let mut editor = open_editor(bytes, key);
        editor.apply(&password_edit("again"), &context()).unwrap();
        let saved = save(&editor, key, 7);
        let again = save(&open_saved(&saved), key, 7);
        assert!(
            again.bytes == saved.bytes,
            "({label} file saved twice): expected the second save to change nothing"
        );
    }
}

#[test]
fn each_kind_of_kdbx_4_content_added_to_a_kdbx_3_file_is_named() {
    let key = composite();
    let writer = v3_writer();
    let root = crate::test_support::TestGroup {
        uuid: [ROOT; 16],
        name: "Root".into(),
        entries: vec![crate::test_support::TestEntry::login(MAIL, "Mail", "user", "pw")],
        groups: Vec::new(),
    };
    let xml = crate::test_support::database_xml("plain", None, &root, &mut writer.protector());
    let plain = open_editor(&writer.write(&key, &with_header_hash(&xml)), &key);
    assert_eq!(plain.needs_kdbx4(), None, "(plain KDBX 3.1 file): expected nothing to name");

    let mut custom_data = Element::new("CustomData");
    custom_data.push(Element::new("Item"));
    let mut previous_parent = plain.clone();
    let path = previous_parent.entry_path(uuid(MAIL)).unwrap();
    previous_parent.element_at_mut(&path).unwrap().set_child_text("PreviousParentGroup", &b64(1));
    let mut entry_data = plain.clone();
    entry_data.element_at_mut(&path).unwrap().push(custom_data.clone());
    let mut group_data = plain.clone();
    group_data.root_group_mut().unwrap().push(custom_data);
    let mut empty_data = plain.clone();
    empty_data.element_at_mut(&path).unwrap().push(Element::new("CustomData"));
    for (editor, expected) in [
        (&previous_parent, Some("the group an item was in before the recycle bin")),
        (&entry_data, Some("custom data of an entry")),
        (&group_data, Some("custom data of a group")),
        (&empty_data, None),
    ] {
        assert_eq!(editor.needs_kdbx4().as_deref(), expected);
    }
}

#[test]
fn a_kdbx_3_file_whose_header_hash_does_not_match_is_refused_by_the_editor_too() {
    let key = composite();
    let writer = v3_writer();
    let xml = v3_xml(&writer, &bin_enabled()).replace(
        "<Meta>",
        "<Meta><HeaderHash>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</HeaderHash>",
    );
    let bytes = writer.write(&key, &xml);
    let header = Header::parse(&bytes).unwrap();
    let transformed = header.transform(&key, &TransformLimits::HARD).unwrap();
    let error = Editor::open(&bytes, &header, &transformed, &ParseLimits::default()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(Meta HeaderHash): expected the SHA-256 of the file header | received: a different digest"
    );
}

#[test]
fn attachments_stored_inside_entries_move_to_the_pool_and_survive_a_save() {
    let key = composite();
    let writer = Kdbx4Writer::new();
    let mut protector = writer.protector();
    let protected = protector.protect(b"inline protected");
    let compressed = STANDARD.encode(gzip_compress(b"inline compressed"));
    let xml = format!(
        "<KeePassFile><Meta><RecycleBinEnabled>False</RecycleBinEnabled></Meta><Root><Group>\
         <UUID>{root}</UUID><Name>Root</Name><Entry><UUID>{mail}</UUID>\
         <String><Key>Title</Key><Value>Mail</Value></String>\
         <Binary><Key>p.bin</Key><Value Protected=\"True\">{protected}</Value></Binary>\
         <Binary><Key>c.bin</Key><Value Compressed=\"True\">{compressed}</Value></Binary>\
         <String><Key>Password</Key><Value Protected=\"True\">{password}</Value></String>\
         </Entry></Group></Root></KeePassFile>",
        root = b64(ROOT),
        mail = b64(MAIL),
        password = protector.protect(b"after the attachments"),
    );
    let bytes = writer.write(&key, &xml);
    let editor = open_editor(&bytes, &key);
    assert_eq!(editor.pool.len(), 2, "(pool): expected the two inline attachments in it");
    let saved = save(&editor, &key, 1);
    let database = read_database(&saved.bytes, &key);
    let mail = mail_entry(&database);
    assert_eq!(mail.attachment("p.bin").unwrap().data.expose(), b"inline protected");
    assert_eq!(mail.attachment("c.bin").unwrap().data.expose(), b"inline compressed");
    assert_eq!(mail.password().unwrap().expose(), "after the attachments");
    assert_eq!(read_database(&bytes, &key), database, "(database): expected the same content");
}

#[test]
fn a_kdbx_4_file_with_meta_binaries_moves_them_to_the_inner_header() {
    let key = composite();
    let writer = rich_writer();
    let mut protector = writer.protector();
    // Meta binary "2" replaces inner header binary 2, as the reader takes it.
    let meta = format!(
        "{}<Binaries><Binary ID=\"2\">{}</Binary></Binaries>",
        bin_enabled(),
        STANDARD.encode(b"from meta")
    );
    let bytes = writer.write(&key, &rich_xml(&mut protector, &meta));
    let before = read_database(&bytes, &key);
    assert_eq!(mail_entry(&before).attachment("b.txt").unwrap().data.expose(), b"from meta");
    let saved = save(&open_editor(&bytes, &key), &key, 1);
    assert_eq!(read_database(&saved.bytes, &key), before);
    let header = Header::parse(&saved.bytes).unwrap();
    let decrypted =
        decrypt_file(&saved.bytes, &header, &saved.transformed, &ParseLimits::default()).unwrap();
    assert!(!decrypted.xml().unwrap().contains("<Binaries"), "(KDBX 4 Meta): expected no pool");
    assert_eq!(decrypted.binaries.len(), 2, "(inner header pool): alpha and the Meta binary");
}

/// The test writers build files from any document with chosen seeds. Fed the document and
/// the seeds of a real save, they must produce the same bytes: the framing a test builds is
/// the framing the editor writes.
#[test]
fn the_test_writers_frame_a_document_byte_for_byte_as_the_editor_does() {
    let key = composite();
    let rich = fixture();
    let mut fill = SequentialFill::new(1);
    let saved = rich
        .editor()
        .save(&rich.key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer))
        .unwrap();
    let header = Header::parse(&saved.bytes).unwrap();
    let decrypted =
        decrypt_file(&saved.bytes, &header, &saved.transformed, &ParseLimits::default()).unwrap();
    let [master, iv, kdf_seed, inner_key] = <[Vec<u8>; 4]>::try_from(fill.drawn).unwrap();
    let writer = Kdbx4Writer {
        master_seed: master.try_into().unwrap(),
        kdf_seed,
        encryption_iv: iv,
        inner_stream_key: inner_key,
        binaries: decrypted.binaries.iter().map(|binary| binary.expose().to_vec()).collect(),
        block_size: BLOCK_SIZE_FOR_TEST,
        ..rich.writer.clone()
    };
    assert!(
        writer.write(&rich.key, decrypted.xml().unwrap()) == saved.bytes,
        "(KDBX 4 file from the test writer): expected the bytes of the real save"
    );

    let v3 = v3_writer();
    let editor = open_editor(&v3_bytes(&v3, &key, &bin_enabled()), &key);
    let mut fill = SequentialFill::new(1);
    let saved = editor.save(&key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer)).unwrap();
    let header = Header::parse(&saved.bytes).unwrap();
    let decrypted =
        decrypt_file(&saved.bytes, &header, &saved.transformed, &ParseLimits::default()).unwrap();
    let [master, iv, transform_seed, stream_key, start] =
        <[Vec<u8>; 5]>::try_from(fill.drawn).unwrap();
    let writer = Kdbx3Writer {
        master_seed: master.try_into().unwrap(),
        transform_seed: transform_seed.try_into().unwrap(),
        encryption_iv: iv,
        protected_stream_key: stream_key,
        stream_start_bytes: start.try_into().unwrap(),
        block_size: BLOCK_SIZE_FOR_TEST,
        ..v3
    };
    assert!(
        writer.write(&key, decrypted.xml().unwrap()) == saved.bytes,
        "(KDBX 3.1 file from the test writer): expected the bytes of the real save"
    );
}

#[test]
fn a_save_draws_a_full_length_inner_stream_key_whatever_the_file_had() {
    let key = composite();
    // A file whose inner stream key is a single byte, as a careless or hostile writer could
    // make it: the save draws the length KeePass draws for the stream, not the file's.
    for (stream, expected) in [(InnerStreamChoice::Salsa20, 32), (InnerStreamChoice::ChaCha20, 64)]
    {
        let v4 = Kdbx4Writer { inner_stream: stream, inner_stream_key: vec![7], ..rich_writer() };
        let mut protector = v4.protector();
        let bytes = v4.write(&key, &rich_xml(&mut protector, &bin_enabled()));
        let mut fill = SequentialFill::new(0);
        let saved = open_editor(&bytes, &key)
            .save(&key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer))
            .unwrap();
        assert_eq!(
            fill.lengths.get(3),
            Some(&expected),
            "(KDBX 4 {stream:?} inner key): expected {expected} bytes | received: {:?}",
            fill.lengths
        );
        open_saved(&saved);

        let v3 = Kdbx3Writer { inner_stream: stream, protected_stream_key: vec![7], ..v3_writer() };
        let bytes = v3.write(&key, &with_header_hash(&v3_xml(&v3, &bin_enabled())));
        let mut fill = SequentialFill::new(0);
        let saved = open_editor(&bytes, &key)
            .save(&key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer))
            .unwrap();
        assert_eq!(
            fill.lengths.get(3),
            Some(&expected),
            "(KDBX 3 {stream:?} inner key): expected {expected} bytes | received: {:?}",
            fill.lengths
        );
        open_saved(&saved);
    }
}

#[test]
fn a_save_draws_a_full_length_argon2_salt_whatever_the_file_had() {
    let key = composite();
    // Argon2 allows a salt of 8 bytes; KeePass draws 32 and so does a save.
    let writer = Kdbx4Writer {
        kdf: WriterKdf::Argon2 {
            variant: Argon2Variant::Id,
            version: 0x13,
            memory_bytes: 64 * 1024,
            iterations: 1,
            parallelism: 1,
        },
        kdf_seed: vec![0x22; 8],
        ..rich_writer()
    };
    let mut protector = writer.protector();
    let bytes = writer.write(&key, &rich_xml(&mut protector, &bin_enabled()));
    let mut fill = SequentialFill::new(0);
    let saved = open_editor(&bytes, &key)
        .save(&key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer))
        .unwrap();
    let header = Header::parse(&saved.bytes).unwrap();
    let salt = header.kdf_dictionary.as_ref().unwrap().require_bytes("S").unwrap().len();
    assert_eq!(salt, 32, "(saved Argon2 salt): expected 32 bytes | received: {salt}");
    open_saved(&saved);
}

#[test]
fn a_kdbx_3_document_without_meta_saves_its_inline_attachments_in_a_new_meta() {
    let key = composite();
    let writer = v3_writer();
    let mut protector = writer.protector();
    let xml = format!(
        "<KeePassFile><Root><Group><UUID>{root}</UUID><Name>Root</Name><Entry>\
         <UUID>{mail}</UUID><String><Key>Title</Key><Value>Mail</Value></String>\
         <Binary><Key>p.bin</Key><Value Protected=\"True\">{protected}</Value></Binary>\
         </Entry></Group></Root></KeePassFile>",
        root = b64(ROOT),
        mail = b64(MAIL),
        protected = protector.protect(b"inline protected"),
    );
    let editor = open_editor(&writer.write(&key, &xml), &key);
    let saved = save(&editor, &key, 1);
    let database = read_database(&saved.bytes, &key);
    assert_eq!(
        mail_entry(&database).attachment("p.bin").map(|attachment| attachment.data.expose()),
        Some(&b"inline protected"[..]),
        "(attachment of a KDBX 3 document without Meta): expected it to read back"
    );
    let reopened = open_saved(&saved);
    assert!(
        reopened.meta_text("HeaderHash").is_some(),
        "(Meta HeaderHash): expected the new Meta to carry it"
    );
}

#[test]
fn a_kdbx_3_file_takes_new_aes_kdf_rounds_but_not_argon2() {
    let writer = v3_writer();
    let key = composite();
    let mut editor = open_editor(&v3_bytes(&writer, &key, &bin_enabled()), &key);
    let argon2 = Kdf::Argon2 {
        variant: Argon2Variant::Id,
        version: 0x13,
        memory_bytes: 64 << 10,
        iterations: 1,
        parallelism: 1,
    };
    let refused = editor.set_kdf(&argon2, &TransformLimits::default()).unwrap_err();
    assert!(
        refused.to_string().contains("needs KDBX 4"),
        "(Argon2 for a KDBX 3.1 file): expected a refusal naming KDBX 4 | received: {refused}"
    );
    editor.set_kdf(&Kdf::AesKdf { rounds: 7 }, &TransformLimits::default()).unwrap();
    let saved = save(&editor, &key, 1);
    let header = Header::parse(&saved.bytes).unwrap();
    assert_eq!((header.version().major, header.kdf()), (3, Kdf::AesKdf { rounds: 7 }));
}
