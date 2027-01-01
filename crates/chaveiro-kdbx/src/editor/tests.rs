// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::database::decrypt_file;
use crate::kdf::{Argon2Variant, TransformLimits};
use crate::key::CompositeKey;
use crate::model::Database;
use crate::save::Saved;
use crate::test_support::{InnerStreamChoice, Kdbx4Writer, Protector, WriterKdf, escape};
use crate::time::format_binary;
use crate::variant::{Variant, encode};

mod digest;
mod formats;
mod groups;
mod settings;

const NOW: i64 = 1_800_000_000;
const CREATED: i64 = 1_700_000_000;

const ROOT: u8 = 1;
const BIN: u8 = 2;
const WORK: u8 = 3;
const MAIL: u8 = 10;
const BANK: u8 = 11;
const OLD: u8 = 12;

fn uuid(byte: u8) -> Uuid {
    Uuid::from_bytes([byte; 16])
}

fn b64(byte: u8) -> String {
    STANDARD.encode([byte; 16])
}

fn stamp(unix: i64) -> String {
    format_binary(unix)
}

fn context() -> Context {
    Context { now: NOW, spare_uuid: uuid(0x99) }
}

fn composite() -> CompositeKey {
    CompositeKey::new(Some("editor test password"), None).unwrap()
}

struct EntrySpec<'a> {
    id: u8,
    title: &'a str,
    password: &'a str,
    history: &'a [(&'a str, &'a str)],
    attachments: &'a [(&'a str, usize)],
    unknown: &'a str,
    previous_parent: Option<u8>,
}

/// An entry as KeePassXC writes it, protected values encrypted in document order: the
/// password, the PIN, then the passwords of the history items.
fn entry_xml(protector: &mut Protector, spec: &EntrySpec<'_>) -> String {
    let mut out = format!(
        "<Entry><UUID>{}</UUID><IconID>3</IconID><CustomIconUUID>{}</CustomIconUUID>",
        b64(spec.id),
        b64(0x77)
    );
    if let Some(parent) = spec.previous_parent {
        out += &format!("<PreviousParentGroup>{}</PreviousParentGroup>", b64(parent));
    }
    let created = stamp(CREATED);
    out += &format!(
        "<Times><CreationTime>{created}</CreationTime><LastModificationTime>{created}\
         </LastModificationTime><LastAccessTime>{created}</LastAccessTime><ExpiryTime>{created}\
         </ExpiryTime><Expires>False</Expires><UsageCount>7</UsageCount><LocationChanged>{created}\
         </LocationChanged></Times>"
    );
    out += &format!(
        "<String><Key>Title</Key><Value>{}</Value></String>\
         <String><Key>UserName</Key><Value>user</Value></String>",
        escape(spec.title)
    );
    out += &format!(
        "<String><Key>Password</Key><Value Protected=\"True\">{}</Value></String>",
        protector.protect(spec.password.as_bytes())
    );
    out += "<String><Key>Notes</Key><Value>a note</Value></String>";
    out += &format!(
        "<String><Key>Pin</Key><Value Protected=\"True\">{}</Value></String>",
        protector.protect(b"1234")
    );
    out += "<String><Key>Plain</Key><Value>x</Value></String>";
    for (name, index) in spec.attachments {
        out += &format!("<Binary><Key>{name}</Key><Value Ref=\"{index}\"/></Binary>");
    }
    out += "<CustomData><Item><Key>entry-plugin</Key><Value>v</Value></Item></CustomData>";
    out += spec.unknown;
    out += "<AutoType><Enabled>True</Enabled></AutoType>";
    if !spec.history.is_empty() {
        out += "<History>";
        for (title, password) in spec.history {
            out += &format!(
                "<Entry><UUID>{}</UUID><String><Key>Title</Key><Value>{title}</Value></String>\
                 <String><Key>Password</Key><Value Protected=\"True\">{}</Value></String>\
                 <Times><LastModificationTime>{created}</LastModificationTime></Times></Entry>",
                b64(spec.id),
                protector.protect(password.as_bytes())
            );
        }
        out += "</History>";
    }
    out + "</Entry>"
}

fn bin_enabled() -> String {
    format!(
        "<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{}</RecycleBinUUID>\
         <HistoryMaxItems>10</HistoryMaxItems><HistoryMaxSize>6291456</HistoryMaxSize>",
        b64(BIN)
    )
}

/// A database with a root group holding "Mail" (history, attachments, unknown element), a
/// group "Work" holding "Bank", and a recycle bin holding "Old" that came from "Work".
fn rich_xml(protector: &mut Protector, meta: &str) -> String {
    let mail = entry_xml(
        protector,
        &EntrySpec {
            id: MAIL,
            title: "Mail",
            password: "mail-pw",
            history: &[("Mail v1", "pw-1"), ("Mail v2", "pw-2")],
            attachments: &[("a.txt", 0), ("b.txt", 2)],
            unknown: "<Unknown Mark=\"yes\"><Inner>keep me</Inner></Unknown>",
            previous_parent: None,
        },
    );
    let bank = entry_xml(
        protector,
        &EntrySpec {
            id: BANK,
            title: "Bank",
            password: "bank-pw",
            history: &[],
            attachments: &[],
            unknown: "",
            previous_parent: None,
        },
    );
    let old = entry_xml(
        protector,
        &EntrySpec {
            id: OLD,
            title: "Old",
            password: "old-pw",
            history: &[],
            attachments: &[],
            unknown: "",
            previous_parent: Some(WORK),
        },
    );
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile><Meta>\
         <Generator>KeePassXC</Generator><DatabaseName>Fixture</DatabaseName>\
         <MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False\
         </ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL>\
         <ProtectNotes>False</ProtectNotes></MemoryProtection>\
         <CustomIcons><Icon><UUID>{icon}</UUID><Data>AAAA</Data></Icon></CustomIcons>{meta}\
         <CustomData><Item><Key>FDO:Secret</Key><Value>x</Value></Item></CustomData>\
         <PluginSettings Version=\"2\"><Flag a=\"b\"/></PluginSettings></Meta><Root>\
         <Group><UUID>{root}</UUID><Name>Root</Name><Notes>group note</Notes><IconID>48</IconID>\
         <IsExpanded>True</IsExpanded>\
         <CustomData><Item><Key>group-plugin</Key><Value>g</Value></Item></CustomData>{mail}\
         <Group><UUID>{work}</UUID><Name>Work</Name>{bank}</Group>\
         <Group><UUID>{bin}</UUID><Name>Recycle Bin</Name>{old}</Group></Group>\
         <DeletedObjects><DeletedObject><UUID>{gone}</UUID><DeletionTime>{created}\
         </DeletionTime></DeletedObject></DeletedObjects></Root></KeePassFile>",
        icon = b64(0x77),
        root = b64(ROOT),
        work = b64(WORK),
        bin = b64(BIN),
        gone = b64(0x66),
        created = stamp(CREATED),
    )
}

fn rich_writer() -> Kdbx4Writer {
    Kdbx4Writer {
        minor: 1,
        binaries: vec![b"alpha".to_vec(), b"unused".to_vec(), b"alpha".to_vec()],
        extra_fields: vec![
            (1, b"a comment".to_vec()),
            (12, encode(&[("plugin", Variant::U32(7))])),
        ],
        ..Kdbx4Writer::new()
    }
}

struct Fixture {
    writer: Kdbx4Writer,
    key: CompositeKey,
    bytes: Vec<u8>,
}

impl Fixture {
    fn with(writer: Kdbx4Writer, meta: &str) -> Self {
        let key = composite();
        let mut protector = writer.protector();
        let xml = rich_xml(&mut protector, meta);
        let bytes = writer.write(&key, &xml);
        Self { writer, key, bytes }
    }

    fn editor(&self) -> Editor {
        open_editor(&self.bytes, &self.key)
    }
}

fn fixture() -> Fixture {
    Fixture::with(rich_writer(), &bin_enabled())
}

fn open_editor(bytes: &[u8], key: &CompositeKey) -> Editor {
    let header = Header::parse(bytes).unwrap();
    let transformed = header.transform(key, &TransformLimits::HARD).unwrap();
    Editor::open(bytes, &header, &transformed, &ParseLimits::default()).unwrap()
}

fn open_saved(saved: &Saved) -> Editor {
    let header = Header::parse(&saved.bytes).unwrap();
    Editor::open(&saved.bytes, &header, &saved.transformed, &ParseLimits::default()).unwrap()
}

fn read_database(bytes: &[u8], key: &CompositeKey) -> Database {
    let header = Header::parse(bytes).unwrap();
    let transformed = header.transform(key, &TransformLimits::HARD).unwrap();
    Database::open(bytes, &header, &transformed).unwrap()
}

/// A named fake random source: bytes counting up from `start`, so two saves with different
/// starts differ and a test can see what was asked for and what it got.
struct SequentialFill {
    next: u8,
    lengths: Vec<usize>,
    drawn: Vec<Vec<u8>>,
}

impl SequentialFill {
    fn new(start: u8) -> Self {
        Self { next: start, lengths: Vec::new(), drawn: Vec::new() }
    }

    fn fill(&mut self, buffer: &mut [u8]) -> std::io::Result<()> {
        self.lengths.push(buffer.len());
        for byte in buffer.iter_mut() {
            *byte = self.next;
            self.next = self.next.wrapping_add(1);
        }
        self.drawn.push(buffer.to_vec());
        Ok(())
    }
}

fn save(editor: &Editor, key: &CompositeKey, start: u8) -> Saved {
    let mut fill = SequentialFill::new(start);
    editor.save(key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer)).unwrap()
}

fn string_of(editor: &Editor, id: u8, key: &str) -> Option<(String, bool)> {
    let entry = editor.entry(uuid(id))?;
    let content = editor.content_of(entry);
    content.string(key).map(|(value, protected)| (value.to_owned(), protected))
}

fn element_string(element: &Element, key: &str) -> Option<String> {
    element
        .elements()
        .filter(|child| child.name == "String")
        .find(|child| child.child_text("Key").as_deref() == Some(key))
        .and_then(|child| child.child_text("Value"))
}

fn history_items(editor: &Editor, id: u8) -> Vec<&Element> {
    editor
        .entry(uuid(id))
        .and_then(|entry| entry.child("History"))
        .map(|history| history.elements().collect())
        .unwrap_or_default()
}

fn times_text(editor: &Editor, id: u8, name: &str) -> Option<String> {
    editor.entry(uuid(id))?.child("Times")?.child_text(name)
}

fn find_all<'a>(element: &'a Element, name: &str, out: &mut Vec<&'a Element>) {
    if element.name == name {
        out.push(element);
    }
    for child in element.elements() {
        find_all(child, name, out);
    }
}

fn count_named(editor: &Editor, name: &str) -> usize {
    let mut found = Vec::new();
    find_all(&editor.root, name, &mut found);
    found.len()
}

fn password_edit(value: &str) -> Change {
    Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_fields: vec![NewField::new("Password", value)],
            ..EntryEdit::default()
        },
    }
}

/// The document of `editor` as a save writes it: with the attachment references of the
/// renumbered pool.
fn renumbered_root(editor: &Editor) -> Element {
    fn remap(element: &mut Element, parent_is_binary: bool, mapping: &HashMap<String, String>) {
        if parent_is_binary
            && element.name == "Value"
            && let Some(new) = element.attribute("Ref").and_then(|old| mapping.get(old))
        {
            let new = new.clone();
            element.set_attribute("Ref", &new);
        }
        let is_binary = element.name == "Binary";
        for child in element.elements_mut() {
            remap(child, is_binary, mapping);
        }
    }
    let (_, mapping) = editor.compact_pool();
    let mut root = editor.root.clone();
    remap(&mut root, false, &mapping);
    root
}

fn path_names(database: &Database, id: u8) -> Vec<String> {
    database
        .entries()
        .iter()
        .find(|entry| entry.uuid == uuid(id))
        .map(|entry| entry.group_path.clone())
        .unwrap_or_default()
}

// ----- saving -----

#[test]
fn a_saved_file_opens_with_every_element_the_reader_knows_and_the_ones_it_does_not() {
    let fixture = fixture();
    let editor = fixture.editor();
    let saved = save(&editor, &fixture.key, 1);

    let reopened = open_saved(&saved);
    assert_eq!(
        reopened.root,
        renumbered_root(&editor),
        "(document after a save): expected every element, attribute and value unchanged"
    );
    assert_eq!(
        open_saved(&save(&reopened, &fixture.key, 9)).root,
        reopened.root,
        "(document after a second save): expected the numbering to be stable"
    );
    assert_eq!(
        read_database(&saved.bytes, &fixture.key),
        read_database(&fixture.bytes, &fixture.key),
        "(database read from the saved file): expected the same groups, entries and attachments"
    );
    for (name, expected) in [
        ("Unknown", 1),
        ("PluginSettings", 1),
        ("CustomIcons", 1),
        ("DeletedObjects", 1),
        // The database, the root group and the three entries.
        ("CustomData", 5),
        ("History", 1),
    ] {
        assert_eq!(count_named(&reopened, name), expected, "(count of <{name}> after a save)");
    }
}

#[test]
fn a_save_keeps_the_header_settings_and_fields_it_does_not_read() {
    let fixture = fixture();
    let saved = save(&fixture.editor(), &fixture.key, 1);
    let before = Header::parse(&fixture.bytes).unwrap();
    let after = Header::parse(&saved.bytes).unwrap();
    assert_eq!(after.version(), Version { major: 4, minor: 1 });
    assert_eq!(after.cipher(), before.cipher());
    assert_eq!(after.compression(), before.compression());
    assert_eq!(after.kdf(), before.kdf());
    assert_eq!(
        after.extra_fields, fixture.writer.extra_fields,
        "(header fields the reader does not know): expected the comment and public custom data"
    );
}

#[test]
fn every_save_draws_new_seeds_and_a_new_inner_stream_key() {
    let fixture = fixture();
    let editor = fixture.editor();
    let first = save(&editor, &fixture.key, 1);
    let second = save(&editor, &fixture.key, 100);

    let seeds = |bytes: &[u8]| {
        let header = Header::parse(bytes).unwrap();
        let salt = header.kdf_dictionary.as_ref().unwrap().require_bytes("S").unwrap().to_vec();
        (header.master_seed, header.encryption_iv.clone(), salt)
    };
    let original = seeds(&fixture.bytes);
    let (one, two) = (seeds(&first.bytes), seeds(&second.bytes));
    for (index, name) in ["master seed", "IV", "KDF seed"].iter().enumerate() {
        let values = [
            [original.0.as_slice(), original.1.as_slice(), original.2.as_slice()][index],
            [one.0.as_slice(), one.1.as_slice(), one.2.as_slice()][index],
            [two.0.as_slice(), two.1.as_slice(), two.2.as_slice()][index],
        ];
        assert!(
            values[0] != values[1] && values[1] != values[2] && values[0] != values[2],
            "(new {name} per save): expected three different values | received: a repeat"
        );
    }

    let inner_key = |bytes: &[u8], transformed: &TransformedKey| {
        let header = Header::parse(bytes).unwrap();
        decrypt_file(bytes, &header, transformed, &ParseLimits::default())
            .unwrap()
            .stream_key
            .to_vec()
    };
    let key_of_original = {
        let header = Header::parse(&fixture.bytes).unwrap();
        let transformed = header.transform(&fixture.key, &TransformLimits::HARD).unwrap();
        inner_key(&fixture.bytes, &transformed)
    };
    let (a, b) = (
        inner_key(&first.bytes, &first.transformed),
        inner_key(&second.bytes, &second.transformed),
    );
    assert_eq!(a.len(), key_of_original.len(), "(inner stream key length): expected it kept");
    assert!(a != key_of_original && b != a, "(inner stream key): expected a new one per save");
}

#[test]
fn a_save_asks_for_random_bytes_of_the_lengths_the_format_needs() {
    for (cipher, iv_length) in
        [(Cipher::Aes256Cbc, 16), (Cipher::Twofish256Cbc, 16), (Cipher::ChaCha20, 12)]
    {
        let fixture = Fixture::with(rich_writer().with_cipher(cipher), &bin_enabled());
        let mut fill = SequentialFill::new(0);
        fixture
            .editor()
            .save(&fixture.key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer))
            .unwrap();
        assert_eq!(
            fill.lengths,
            vec![32, iv_length, 32, 64],
            "(random buffers for {cipher:?}): expected master seed, IV, KDF seed, inner key"
        );
    }
}

#[test]
fn every_cipher_kdf_compression_and_inner_stream_survives_a_save() {
    let kdfs = [
        WriterKdf::Aes { rounds: 3 },
        WriterKdf::Argon2 {
            variant: Argon2Variant::D,
            version: 0x13,
            memory_bytes: 64 << 10,
            iterations: 1,
            parallelism: 1,
        },
        WriterKdf::Argon2 {
            variant: Argon2Variant::Id,
            version: 0x13,
            memory_bytes: 64 << 10,
            iterations: 2,
            parallelism: 2,
        },
    ];
    for kdf in kdfs {
        for cipher in [Cipher::Aes256Cbc, Cipher::ChaCha20, Cipher::Twofish256Cbc] {
            for compression in [Compression::None, Compression::Gzip] {
                for inner_stream in [InnerStreamChoice::Salsa20, InnerStreamChoice::ChaCha20] {
                    let writer = Kdbx4Writer {
                        kdf,
                        compression,
                        inner_stream,
                        ..rich_writer().with_cipher(cipher)
                    };
                    let fixture = Fixture::with(writer, &bin_enabled());
                    let editor = fixture.editor();
                    let saved = save(&editor, &fixture.key, 7);
                    let label = format!("{kdf:?} {cipher:?} {compression:?} {inner_stream:?}");

                    let header = Header::parse(&saved.bytes).unwrap();
                    assert_eq!(header.cipher(), cipher, "(cipher kept) {label}");
                    assert_eq!(header.compression(), compression, "(compression kept) {label}");
                    assert_eq!(
                        header.kdf(),
                        Header::parse(&fixture.bytes).unwrap().kdf(),
                        "(KDF kept) {label}"
                    );
                    assert_eq!(
                        open_saved(&saved).root,
                        renumbered_root(&editor),
                        "(document) {label}"
                    );
                    // The key derived on save is the one the file opens with from scratch.
                    assert_eq!(
                        read_database(&saved.bytes, &fixture.key),
                        read_database(&fixture.bytes, &fixture.key),
                        "(database) {label}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_save_over_a_megabyte_is_framed_in_several_hmac_blocks_and_opens() {
    let writer = Kdbx4Writer { compression: Compression::None, ..rich_writer() };
    let fixture = Fixture::with(writer, &bin_enabled());
    let mut editor = fixture.editor();
    let big: Vec<u8> = (0..(2 * BLOCK_SIZE_FOR_TEST + 12_345)).map(|n| (n % 251) as u8).collect();
    let attach = Change::Edit {
        uuid: uuid(BANK),
        edit: EntryEdit {
            set_attachments: vec![NewAttachment {
                name: "big.bin".into(),
                data: Zeroizing::new(big.clone()),
            }],
            ..EntryEdit::default()
        },
    };
    editor.apply(&attach, &context()).unwrap();
    let saved = save(&editor, &fixture.key, 3);
    assert!(saved.bytes.len() > 2 * BLOCK_SIZE_FOR_TEST, "(file size): expected over 2 MiB");
    let database = read_database(&saved.bytes, &fixture.key);
    let bank = database.entries().iter().find(|entry| entry.uuid == uuid(BANK)).unwrap();
    assert_eq!(bank.attachment("big.bin").unwrap().data.expose(), big.as_slice());
}

const BLOCK_SIZE_FOR_TEST: usize = 1 << 20;

#[test]
fn a_kdf_above_the_limits_is_refused_before_anything_is_written() {
    let fixture = fixture();
    let limits = TransformLimits { max_aes_rounds: 1, ..TransformLimits::HARD };
    let mut fill = SequentialFill::new(0);
    let error =
        fixture.editor().save(&fixture.key, &limits, &mut |buffer| fill.fill(buffer)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(AES-KDF rounds): expected at most 1 | received: 2",
        "(save with a KDF above the limits)"
    );
}

#[test]
fn a_random_source_that_fails_stops_the_save_and_is_named() {
    let fixture = fixture();
    let error = fixture
        .editor()
        .save(&fixture.key, &TransformLimits::HARD, &mut |_| {
            Err(std::io::Error::other("injected: the random source is closed"))
        })
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "(random bytes for the new seeds): expected the system's random source to answer | \
         received: injected: the random source is closed"
    );
}

#[test]
fn the_pool_drops_unused_binaries_merges_identical_ones_and_renumbers() {
    let fixture = fixture();
    let saved = save(&fixture.editor(), &fixture.key, 1);
    let header = Header::parse(&saved.bytes).unwrap();
    let decrypted =
        decrypt_file(&saved.bytes, &header, &saved.transformed, &ParseLimits::default()).unwrap();
    assert_eq!(
        decrypted.binaries.iter().map(|binary| binary.expose().to_vec()).collect::<Vec<_>>(),
        vec![b"alpha".to_vec()],
        "(attachment pool after a save): expected the unused binary gone and the copies merged"
    );
    assert_eq!(decrypted.binary_flags, vec![1]);
    let database = read_database(&saved.bytes, &fixture.key);
    let mail = database.entries().iter().find(|entry| entry.uuid == uuid(MAIL)).unwrap();
    assert_eq!(mail.attachment("a.txt").unwrap().data.expose(), b"alpha");
    assert_eq!(mail.attachment("b.txt").unwrap().data.expose(), b"alpha");
}

#[test]
fn text_that_needs_escaping_and_characters_xml_cannot_hold_round_trip() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let title = "a <b> & \"c\" 'd' \u{1F511} ünï\u{1}x";
    let change = Change::Edit {
        uuid: uuid(BANK),
        edit: EntryEdit {
            set_fields: vec![
                NewField::new("Title", title),
                NewField::new("Notes", "line1\r\nline2"),
            ],
            ..EntryEdit::default()
        },
    };
    editor.apply(&change, &context()).unwrap();
    let saved = save(&editor, &fixture.key, 1);
    let database = read_database(&saved.bytes, &fixture.key);
    let bank = database.entries().iter().find(|entry| entry.uuid == uuid(BANK)).unwrap();
    assert_eq!(bank.title(), Some("a <b> & \"c\" 'd' \u{1F511} ünïx"));
    assert_eq!(bank.notes().unwrap().expose(), "line1\r\nline2");
}

// ----- refusals when opening -----

#[test]
fn an_attachment_that_is_not_in_the_pool_is_refused_when_opening() {
    let key = composite();
    let writer = Kdbx4Writer::new();
    let xml = format!(
        "<KeePassFile><Meta/><Root><Group><UUID>{}</UUID><Entry><UUID>{}</UUID>\
         <Binary><Key>a</Key><Value Ref=\"4\"/></Binary></Entry></Group></Root></KeePassFile>",
        b64(1),
        b64(2)
    );
    let bytes = writer.write(&key, &xml);
    let header = Header::parse(&bytes).unwrap();
    let transformed = header.transform(&key, &TransformLimits::HARD).unwrap();
    let error = Editor::open(&bytes, &header, &transformed, &ParseLimits::default()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(attachment reference): expected the ID of a binary in the pool | received: 4"
    );
}

#[test]
fn a_document_without_a_root_group_is_refused() {
    let key = composite();
    let bytes = Kdbx4Writer::new().write(&key, "<KeePassFile><Meta/></KeePassFile>");
    let header = Header::parse(&bytes).unwrap();
    let transformed = header.transform(&key, &TransformLimits::HARD).unwrap();
    let error = Editor::open(&bytes, &header, &transformed, &ParseLimits::default()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(XML root): expected KeePassFile with a Root group | received: KeePassFile"
    );
}

#[test]
fn an_editor_never_prints_secrets() {
    let fixture = fixture();
    let editor = fixture.editor();
    let printed = format!("{editor:?} {:?}", NewField::new("Password", "hunter2"));
    assert!(!printed.contains("mail-pw") && !printed.contains("hunter2"), "{printed}");
    let attachment = NewAttachment { name: "k".into(), data: Zeroizing::new(b"secret".to_vec()) };
    assert!(!format!("{attachment:?}").contains("secret"));
}

// ----- edits -----

#[test]
fn an_edit_sets_the_field_in_place_keeps_its_protection_and_pushes_the_old_entry_to_history() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let applied = editor.apply(&password_edit("fresh-pw"), &context()).unwrap();
    assert_eq!(applied, Applied::Changed);
    assert_eq!(string_of(&editor, MAIL, "Password"), Some(("fresh-pw".into(), true)));

    let history = history_items(&editor, MAIL);
    assert_eq!(history.len(), 3, "(history items after an edit): expected 2 old ones + 1");
    let newest = history.last().unwrap();
    assert_eq!(element_string(newest, "Password").as_deref(), Some("mail-pw"));
    assert!(newest.child("History").is_none(), "(history item): expected no history of its own");
    assert_eq!(times_text(&editor, MAIL, "LastModificationTime"), Some(stamp(NOW)));
    assert_eq!(times_text(&editor, MAIL, "CreationTime"), Some(stamp(CREATED)));

    // The rest of the entry stays, in its place.
    let entry = editor.entry(uuid(MAIL)).unwrap();
    assert!(entry.child("Unknown").is_some());
    assert_eq!(editor.content_of(entry).attachments.len(), 2);

    let saved = save(&editor, &fixture.key, 1);
    let database = read_database(&saved.bytes, &fixture.key);
    let mail = database.entries().iter().find(|entry| entry.uuid == uuid(MAIL)).unwrap();
    assert_eq!(mail.password().unwrap().expose(), "fresh-pw");
}

#[test]
fn an_edit_adds_new_fields_after_the_others_and_can_choose_their_protection() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let change = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_fields: vec![
                NewField::new("Extra", "e"),
                NewField::new("Plain", "x2").protected(true),
                NewField::new("URL", "https://example.test"),
            ],
            remove_fields: vec!["Notes".into(), "Absent".into()],
            tags: Some(vec!["one".into(), "two".into()]),
            ..EntryEdit::default()
        },
    };
    editor.apply(&change, &context()).unwrap();
    let saved = save(&editor, &fixture.key, 1);
    let database = read_database(&saved.bytes, &fixture.key);
    let mail = database.entries().iter().find(|entry| entry.uuid == uuid(MAIL)).unwrap();
    let keys: Vec<&str> = mail.fields.iter().map(|field| field.key.as_str()).collect();
    assert_eq!(keys, ["Title", "UserName", "Password", "Pin", "Plain", "Extra", "URL"]);
    assert!(mail.field("Plain").unwrap().protected, "(Plain after being set protected)");
    assert!(!mail.field("Extra").unwrap().protected, "(a custom field's default protection)");
    assert!(!mail.field("URL").unwrap().protected, "(URL under the database's setting)");
    assert_eq!(mail.tags, ["one", "two"]);
}

#[test]
fn a_new_standard_field_takes_the_protection_the_database_asks_for() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    editor
        .root
        .child_mut("Meta")
        .and_then(|meta| meta.child_mut("MemoryProtection"))
        .unwrap()
        .set_child_text("ProtectURL", "True");
    let change = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_fields: vec![NewField::new("URL", "https://example.test")],
            ..EntryEdit::default()
        },
    };
    editor.apply(&change, &context()).unwrap();
    assert_eq!(string_of(&editor, MAIL, "URL"), Some(("https://example.test".into(), true)));
}

#[test]
fn an_edit_that_changes_nothing_leaves_no_history_item_and_no_new_time() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let before = editor.clone();
    let same = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_fields: vec![NewField::new("Title", "Mail")],
            remove_fields: vec!["Nothing".into()],
            ..EntryEdit::default()
        },
    };
    assert_eq!(editor.apply(&same, &context()).unwrap(), Applied::Unchanged);
    assert_eq!(editor.root, before.root);
    assert_eq!(editor.pool.len(), before.pool.len());
}

#[test]
fn an_earlier_password_joins_the_history_before_the_entrys_own_state() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let items_before = history_items(&editor, MAIL).len();
    let change = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_fields: vec![NewField::new("Extra", "e")],
            earlier_passwords: vec![NewField::new("Password", "merged-away")],
            ..EntryEdit::default()
        },
    };
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed);

    let history = history_items(&editor, MAIL);
    assert_eq!(history.len(), items_before + 2, "(history items): expected the earlier + the old");
    let (earlier, old) = (history[history.len() - 2], history[history.len() - 1]);
    assert_eq!(element_string(earlier, "Password").as_deref(), Some("merged-away"));
    assert_eq!(element_string(old, "Password").as_deref(), Some("mail-pw"));
    // The earlier item is the entry as it was, with that password and nothing else changed.
    assert_eq!(element_string(earlier, "Pin"), element_string(old, "Pin"));
    assert_eq!(string_of(&editor, MAIL, "Password"), Some(("mail-pw".into(), true)));
    // Kept protected, as the entry's own password is.
    let protected = earlier
        .elements()
        .filter(|child| child.name == "String")
        .find(|child| child.child_text("Key").as_deref() == Some("Password"))
        .and_then(|child| child.child("Value").map(|value| value.flag("Protected")));
    assert_eq!(protected, Some(true), "(earlier password): expected it protected");
}

#[test]
fn an_earlier_password_alone_adds_one_history_item_and_no_copy_of_the_entry() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let items_before = history_items(&editor, MAIL).len();
    let change = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            earlier_passwords: vec![NewField::new("Password", "merged-away")],
            ..EntryEdit::default()
        },
    };
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed);

    let history = history_items(&editor, MAIL);
    assert_eq!(history.len(), items_before + 1, "(history items): expected exactly one more");
    assert_eq!(element_string(history.last().unwrap(), "Password").as_deref(), Some("merged-away"));
    assert_eq!(string_of(&editor, MAIL, "Password"), Some(("mail-pw".into(), true)));
}

#[test]
fn an_edit_changes_attachments_by_name_and_history_keeps_the_old_ones() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let change = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_attachments: vec![
                NewAttachment { name: "c.bin".into(), data: Zeroizing::new(b"gamma".to_vec()) },
                NewAttachment { name: "b.txt".into(), data: Zeroizing::new(b"beta".to_vec()) },
            ],
            remove_attachments: vec!["a.txt".into()],
            ..EntryEdit::default()
        },
    };
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed);
    let saved = save(&editor, &fixture.key, 1);
    let database = read_database(&saved.bytes, &fixture.key);
    let mail = database.entries().iter().find(|entry| entry.uuid == uuid(MAIL)).unwrap();
    let names: Vec<&str> = mail.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["b.txt", "c.bin"]);
    assert_eq!(mail.attachment("b.txt").unwrap().data.expose(), b"beta");
    assert_eq!(mail.attachment("c.bin").unwrap().data.expose(), b"gamma");
    // The history item still lists the two attachments the entry had.
    let reopened = open_saved(&saved);
    let newest = history_items(&reopened, MAIL).into_iter().last().unwrap().clone();
    assert_eq!(reopened.content_of(&newest).attachments.len(), 2);
    let pool: Vec<Vec<u8>> =
        reopened.pool.iter().map(|binary| binary.data.expose().to_vec()).collect();
    // Numbered by first reference in the document: the entry's own attachments come before
    // those of its history.
    assert_eq!(pool, vec![b"beta".to_vec(), b"gamma".to_vec(), b"alpha".to_vec()]);
}

#[test]
fn history_is_cut_to_the_items_the_database_allows() {
    for (limit, expected) in [("0", 0), ("1", 1), ("2", 2), ("-1", 3), ("100", 3)] {
        let meta = format!(
            "<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{}</RecycleBinUUID>\
             <HistoryMaxItems>{limit}</HistoryMaxItems>",
            b64(BIN)
        );
        let fixture = Fixture::with(rich_writer(), &meta);
        let mut editor = fixture.editor();
        editor.apply(&password_edit("fresh"), &context()).unwrap();
        let titles: Vec<String> =
            editor.history_of(uuid(MAIL)).into_iter().map(|(title, _)| title).collect();
        assert_eq!(titles.len(), expected, "(history items with HistoryMaxItems {limit})");
        // The oldest go first: what stays ends with the entry as it was before the edit.
        if expected > 0 {
            assert_eq!(titles.last().map(String::as_str), Some("Mail"));
        }
        if limit == "1" {
            assert_eq!(titles, ["Mail"]);
        }
        if limit == "2" {
            assert_eq!(titles, ["Mail v2", "Mail"]);
        }
    }
}

#[test]
fn an_entry_reads_its_title_and_when_it_was_modified() {
    let fixture = fixture();
    let editor = fixture.editor();
    let mail = editor.entry(uuid(MAIL)).unwrap();
    assert_eq!((title_of(mail), modified_at(mail)), ("Mail".to_owned(), Some(CREATED)));
    let bare = Element::new("Entry");
    assert_eq!((title_of(&bare), modified_at(&bare)), (String::new(), None));
}

#[test]
fn an_entry_counts_for_the_history_size_as_its_strings_and_attachments() {
    let fixture = fixture();
    let editor = fixture.editor();
    let strings = [
        ("Title", "Mail"),
        ("UserName", "user"),
        ("Password", "mail-pw"),
        ("Notes", "a note"),
        ("Pin", "1234"),
        ("Plain", "x"),
    ];
    // Keys and values, then "a.txt" and "b.txt", which both hold "alpha".
    let expected: usize =
        strings.iter().map(|(key, value)| key.len() + value.len()).sum::<usize>() + 2 * 5;
    assert_eq!(editor.entry_size(editor.entry(uuid(MAIL)).unwrap()), expected);
}

#[test]
fn history_is_cut_to_the_size_the_database_allows_dropping_the_oldest_first() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    editor.apply(&password_edit("fresh"), &context()).unwrap();
    let sizes: Vec<usize> =
        history_items(&editor, MAIL).iter().map(|item| editor.entry_size(item)).collect();
    assert_eq!(sizes.len(), 3);

    // Room for the two newest items only.
    let limit = sizes[1] + sizes[2];
    let meta = format!(
        "<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{}</RecycleBinUUID>\
         <HistoryMaxSize>{limit}</HistoryMaxSize>",
        b64(BIN)
    );
    let limited = Fixture::with(rich_writer(), &meta);
    let mut editor = limited.editor();
    editor.apply(&password_edit("fresh"), &context()).unwrap();
    let titles: Vec<String> =
        editor.history_of(uuid(MAIL)).into_iter().map(|(title, _)| title).collect();
    assert_eq!(titles, ["Mail v2", "Mail"], "(history within HistoryMaxSize {limit})");

    let none = Fixture::with(
        rich_writer(),
        &format!("<RecycleBinUUID>{}</RecycleBinUUID><HistoryMaxSize>1</HistoryMaxSize>", b64(BIN)),
    );
    let mut editor = none.editor();
    editor.apply(&password_edit("fresh"), &context()).unwrap();
    assert!(editor.history_of(uuid(MAIL)).is_empty(), "(history with HistoryMaxSize 1)");
}

/// What [`Editor::edit_keeps_old_values`] says, against what an edit then leaves.
#[test]
fn an_edit_keeps_the_old_values_when_the_entry_fits_in_the_history_limits() {
    let size = {
        let editor = fixture().editor();
        editor.entry_size(editor.entry(uuid(MAIL)).unwrap())
    };
    for (items, bytes, expected) in [
        (10, size.to_string(), true),
        (10, (size - 1).to_string(), false),
        (10, "-1".to_owned(), true),
        (-1, size.to_string(), true),
        (1, size.to_string(), true),
        (0, "-1".to_owned(), false),
    ] {
        let meta = format!(
            "<HistoryMaxItems>{items}</HistoryMaxItems><HistoryMaxSize>{bytes}</HistoryMaxSize>"
        );
        let mut editor = Fixture::with(rich_writer(), &meta).editor();
        let said = editor.edit_keeps_old_values(uuid(MAIL), None);
        editor.apply(&password_edit("fresh"), &context()).unwrap();
        let kept = editor.history_of(uuid(MAIL)).last().is_some_and(|(title, _)| title == "Mail");
        assert_eq!(
            (said, kept),
            (expected, expected),
            "(HistoryMaxItems {items}, HistoryMaxSize {bytes}, entry of {size} bytes)"
        );
    }
    let missing = fixture().editor().edit_keeps_old_values(uuid(0x55), None);
    assert!(!missing, "(entry that is not there)");
}

/// The same with an earlier password: it goes before the old state, so a limit drops it
/// first.
#[test]
fn an_edit_keeps_an_earlier_password_when_the_limits_have_room_for_it_and_the_old_state() {
    const EARLIER: &str = "merged-away";
    let size = {
        let editor = fixture().editor();
        let old = editor.entry_size(editor.entry(uuid(MAIL)).unwrap());
        2 * old - "mail-pw".len() + EARLIER.len()
    };
    for (items, bytes, expected) in [
        (10, size.to_string(), true),
        (10, (size - 1).to_string(), false),
        (2, "-1".to_owned(), true),
        (1, "-1".to_owned(), false),
        (0, "-1".to_owned(), false),
    ] {
        let meta = format!(
            "<HistoryMaxItems>{items}</HistoryMaxItems><HistoryMaxSize>{bytes}</HistoryMaxSize>"
        );
        let mut editor = Fixture::with(rich_writer(), &meta).editor();
        let said = editor.edit_keeps_old_values(uuid(MAIL), Some(EARLIER));
        let change = Change::Edit {
            uuid: uuid(MAIL),
            edit: EntryEdit {
                set_fields: vec![NewField::new("Extra", "e")],
                earlier_passwords: vec![NewField::new("Password", EARLIER)],
                ..EntryEdit::default()
            },
        };
        editor.apply(&change, &context()).unwrap();
        let held: Vec<String> = history_items(&editor, MAIL)
            .iter()
            .filter_map(|item| element_string(item, "Password"))
            .collect();
        let kept = held.ends_with(&[EARLIER.to_owned(), "mail-pw".to_owned()]);
        assert_eq!(
            (said, kept),
            (expected, expected),
            "(HistoryMaxItems {items}, HistoryMaxSize {bytes}, both versions {size} bytes)"
        );
    }
}

#[test]
fn an_edit_of_an_entry_that_is_not_there_is_named() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let change = Change::Edit { uuid: uuid(0x55), edit: EntryEdit::default() };
    let error = editor.apply(&change, &context()).unwrap_err();
    assert_eq!(
        error,
        EditError::NotFound(
            "(entry 55555555-5555-5555-5555-555555555555): expected an entry of the database | \
             received: none"
                .into()
        )
    );
}

/// Regression: an entry without an identifier reads as the nil one, and a change asked for it
/// landed on another entry whose identifier is written as all zeros.
#[test]
fn a_change_of_the_nil_id_reaches_no_entry() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let path = editor.entry_path(uuid(BANK)).unwrap();
    editor.element_at_mut(&path).unwrap().set_child_text("UUID", &uuid_text(uuid(0)));

    let change = Change::Edit { uuid: uuid(0), edit: EntryEdit::default() };
    let result = editor.apply(&change, &context());

    assert!(
        matches!(result, Err(EditError::Invalid(_))),
        "(nil id): expected the change refused | received: {result:?}"
    );
}

/// Regression: a change of an identifier two entries have landed on the first, and moving or
/// removing that one made the identifier name the other.
#[test]
fn a_change_of_an_entry_whose_id_another_has_is_refused_here_and_over_their_save() {
    let base = fixture().editor();
    let mut theirs = base.clone();
    let path = theirs.entry_path(uuid(BANK)).unwrap();
    theirs.element_at_mut(&path).unwrap().set_child_text("UUID", &b64(MAIL));
    for change in [
        password_edit("fresh"),
        Change::Remove { uuid: uuid(MAIL) },
        Change::Restore { uuid: uuid(MAIL) },
        Change::MoveEntry { uuid: uuid(MAIL), group: uuid(WORK) },
        Change::RestoreHistory { uuid: uuid(MAIL), index: 0 },
        Change::RemoveHistory { uuid: uuid(MAIL), index: None },
    ] {
        let mut changed = theirs.clone();
        for (how, result) in [
            ("alone", changed.apply(&change, &context())),
            ("over their save", changed.apply_over(&base, &change, &context())),
        ] {
            let Err(EditError::Invalid(reason)) = result else {
                panic!("({change:?}, {how}): expected a refusal | received: {result:?}");
            };
            assert!(reason.contains("received: one that 2 entries have"), "({how}): {reason}");
        }
        assert!(changed.root == theirs.root, "({change:?}): expected nothing changed");
    }
}

#[test]
fn the_history_counts_are_those_of_each_entry() {
    let mut editor = fixture().editor();
    editor.apply(&password_edit("fresh"), &context()).unwrap();
    let counts = editor.history_counts();
    for id in editor.entry_uuids() {
        let expected = editor.history_of(id).len();
        assert_eq!(counts.get(&id), Some(&expected), "(history of {id})");
    }
    assert!(counts.get(&uuid(MAIL)).is_some_and(|count| *count > 0), "received: {counts:?}");
}

// ----- removing and restoring -----

#[test]
fn removing_moves_the_entry_to_the_recycle_bin_and_remembers_where_it_was() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let remove = Change::Remove { uuid: uuid(BANK) };
    assert_eq!(editor.apply(&remove, &context()).unwrap(), Applied::Changed);
    assert_eq!(times_text(&editor, BANK, "LocationChanged"), Some(stamp(NOW)));
    assert_eq!(
        editor.entry(uuid(BANK)).unwrap().child_text("PreviousParentGroup"),
        Some(b64(WORK))
    );
    // History and the modification time are for edits, not for moves.
    assert_eq!(times_text(&editor, BANK, "LastModificationTime"), Some(stamp(CREATED)));

    let saved = save(&editor, &fixture.key, 1);
    let database = read_database(&saved.bytes, &fixture.key);
    let bank = database.entries().iter().find(|entry| entry.uuid == uuid(BANK)).unwrap();
    assert!(bank.in_recycle_bin);
    assert_eq!(count_named(&open_saved(&saved), "DeletedObject"), 1);
}

#[test]
fn a_kdbx_4_0_file_records_no_previous_parent() {
    let fixture = Fixture::with(Kdbx4Writer { minor: 0, ..rich_writer() }, &bin_enabled());
    let mut editor = fixture.editor();
    editor.apply(&Change::Remove { uuid: uuid(BANK) }, &context()).unwrap();
    assert!(editor.entry(uuid(BANK)).unwrap().child("PreviousParentGroup").is_none());
    // Without it a restore goes to the root group.
    editor.apply(&Change::Restore { uuid: uuid(BANK) }, &context()).unwrap();
    let database = read_database(&save(&editor, &fixture.key, 1).bytes, &fixture.key);
    assert_eq!(path_names(&database, BANK), Vec::<String>::new());
}

#[test]
fn a_missing_recycle_bin_is_created_and_named_in_the_meta() {
    let meta = format!(
        "<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{}</RecycleBinUUID>",
        b64(0)
    );
    let fixture = Fixture::with(rich_writer(), &meta);
    let mut editor = fixture.editor();
    editor.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();

    let saved = save(&editor, &fixture.key, 1);
    let database = read_database(&saved.bytes, &fixture.key);
    assert_eq!(database.recycle_bin_uuid(), Some(uuid(0x99)));
    let mail = database.entries().iter().find(|entry| entry.uuid == uuid(MAIL)).unwrap();
    assert!(mail.in_recycle_bin);
    assert_eq!(mail.group_path, ["Recycle Bin"]);
    let meta = open_saved(&saved).root.child("Meta").unwrap().clone();
    assert_eq!(meta.child_text("RecycleBinChanged"), Some(stamp(NOW)));
}

#[test]
fn remove_deletes_for_good_exactly_when_the_recycle_bin_is_off() {
    let with_bin = fixture().editor();
    assert!(
        !with_bin.remove_deletes_for_good(),
        "(remove with a bin): expected a move to the bin | received: a delete for good"
    );
    let without_bin =
        Fixture::with(rich_writer(), "<RecycleBinEnabled>False</RecycleBinEnabled>").editor();
    assert!(
        without_bin.remove_deletes_for_good(),
        "(remove without a bin): expected a delete for good | received: a move to the bin"
    );
    // What it says is what a remove does: the entry is gone, not in the bin.
    let mut editor = without_bin;
    editor.apply(&Change::Remove { uuid: uuid(BANK) }, &context()).unwrap();
    assert!(editor.entry(uuid(BANK)).is_none());
}

#[test]
fn a_database_without_a_recycle_bin_deletes_and_records_a_deleted_object() {
    let fixture = Fixture::with(rich_writer(), "<RecycleBinEnabled>False</RecycleBinEnabled>");
    let mut editor = fixture.editor();
    editor.apply(&Change::Remove { uuid: uuid(BANK) }, &context()).unwrap();
    assert!(editor.entry(uuid(BANK)).is_none());

    let saved = save(&editor, &fixture.key, 1);
    let reopened = open_saved(&saved);
    let mut deleted = Vec::new();
    find_all(&reopened.root, "DeletedObject", &mut deleted);
    let uuids: Vec<Option<String>> = deleted.iter().map(|d| d.child_text("UUID")).collect();
    assert_eq!(
        uuids,
        [Some(b64(0x66)), Some(b64(BANK))],
        "(deleted objects): expected the old one kept"
    );
    assert_eq!(deleted[1].child_text("DeletionTime"), Some(stamp(NOW)));
    let database = read_database(&saved.bytes, &fixture.key);
    assert!(database.entries().iter().all(|entry| entry.uuid != uuid(BANK)));
}

#[test]
fn deleting_creates_the_deleted_objects_list_when_the_file_has_none() {
    let fixture = Fixture::with(rich_writer(), "<RecycleBinEnabled>False</RecycleBinEnabled>");
    let mut editor = fixture.editor();
    editor.root.child_mut("Root").unwrap().remove_children("DeletedObjects");
    editor.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();
    assert_eq!(count_named(&editor, "DeletedObject"), 1);
}

#[test]
fn an_entry_already_in_the_bin_is_not_removed_again() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let error = editor.apply(&Change::Remove { uuid: uuid(OLD) }, &context()).unwrap_err();
    assert_eq!(
        error,
        EditError::Invalid(
            "(entry 0c0c0c0c-0c0c-0c0c-0c0c-0c0c0c0c0c0c): expected an entry outside the \
             recycle bin | received: one in it"
                .into()
        )
    );
}

#[test]
fn restoring_returns_the_entry_to_the_group_it_came_from() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    editor.apply(&Change::Restore { uuid: uuid(OLD) }, &context()).unwrap();
    assert!(editor.entry(uuid(OLD)).unwrap().child("PreviousParentGroup").is_none());
    assert_eq!(times_text(&editor, OLD, "LocationChanged"), Some(stamp(NOW)));
    let database = read_database(&save(&editor, &fixture.key, 1).bytes, &fixture.key);
    let old = database.entries().iter().find(|entry| entry.uuid == uuid(OLD)).unwrap();
    assert!(!old.in_recycle_bin);
    assert_eq!(old.group_path, ["Work"]);
}

#[test]
fn restoring_to_a_group_that_is_gone_or_in_the_bin_goes_to_the_root() {
    let fixture = fixture();
    for parent in [0x55, BIN] {
        let mut editor = fixture.editor();
        let entry = editor
            .root
            .child_mut("Root")
            .and_then(|root| root.child_mut("Group"))
            .and_then(|group| {
                group.elements_mut().find(|child| {
                    child.name == "Group"
                        && child.child_text("Name").as_deref() == Some("Recycle Bin")
                })
            })
            .and_then(|bin| bin.child_mut("Entry"))
            .unwrap();
        entry.set_child_text("PreviousParentGroup", &b64(parent));
        editor.apply(&Change::Restore { uuid: uuid(OLD) }, &context()).unwrap();
        let database = read_database(&save(&editor, &fixture.key, 1).bytes, &fixture.key);
        assert_eq!(path_names(&database, OLD), Vec::<String>::new(), "(restore under {parent})");
    }
}

#[test]
fn an_entry_outside_the_bin_is_not_restored() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let error = editor.apply(&Change::Restore { uuid: uuid(MAIL) }, &context()).unwrap_err();
    assert!(
        matches!(&error, EditError::Invalid(text) if text.contains("expected an entry in the recycle bin")),
        "(restore of an entry outside the bin): {error:?}"
    );
}

// ----- adding -----

fn new_entry(id: u8, group: Option<u8>) -> NewEntry {
    NewEntry {
        uuid: uuid(id),
        group: group.map(uuid),
        fields: vec![
            NewField::new("Title", "Fresh"),
            NewField::new("UserName", "me"),
            NewField::new("Password", "s3cret"),
            NewField::new("Custom", "c"),
        ],
        tags: vec!["t1".into(), "t2".into()],
        attachments: vec![NewAttachment {
            name: "n.txt".into(),
            data: Zeroizing::new(b"note".to_vec()),
        }],
        history: Vec::new(),
    }
}

#[test]
fn an_added_entry_keeps_its_earlier_passwords_as_dated_history() {
    let mut editor = fixture().editor();
    let earlier = |password, saved| EarlierVersion {
        password: NewField::new("Password", password),
        saved: Some(saved),
    };
    let entry = NewEntry {
        history: vec![earlier("first", 1_700_000_000), earlier("second", 1_750_000_000)],
        ..new_entry(0x30, None)
    };

    editor.apply(&Change::Add(entry), &context()).unwrap();

    assert_eq!(
        editor.history_of(uuid(0x30)),
        [("Fresh".to_owned(), Some(1_700_000_000)), ("Fresh".to_owned(), Some(1_750_000_000))],
    );
}

#[test]
fn an_added_entry_goes_before_the_subgroups_with_times_protection_and_attachments() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    editor.apply(&Change::Add(new_entry(0x30, None)), &context()).unwrap();
    let group = editor.root_group().unwrap();
    let names: Vec<&str> = group.elements().map(|child| child.name.as_str()).collect();
    let new_at =
        group.elements().position(|child| element_uuid(child) == Some(uuid(0x30))).unwrap();
    let first_subgroup = names.iter().position(|name| *name == "Group").unwrap();
    assert!(new_at < first_subgroup, "(position of the new entry): expected before the subgroups");

    assert_eq!(string_of(&editor, 0x30, "Password"), Some(("s3cret".into(), true)));
    assert_eq!(string_of(&editor, 0x30, "Title"), Some(("Fresh".into(), false)));
    assert_eq!(times_text(&editor, 0x30, "CreationTime"), Some(stamp(NOW)));

    let database = read_database(&save(&editor, &fixture.key, 1).bytes, &fixture.key);
    let fresh = database.entries().iter().find(|entry| entry.uuid == uuid(0x30)).unwrap();
    assert_eq!(fresh.tags, ["t1", "t2"]);
    assert_eq!(fresh.attachment("n.txt").unwrap().data.expose(), b"note");
    assert_eq!(fresh.times.creation, Some(NOW));
    assert!(fresh.group_path.is_empty());
}

#[test]
fn an_entry_can_be_added_to_a_named_group() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    editor.apply(&Change::Add(new_entry(0x31, Some(WORK))), &context()).unwrap();
    let database = read_database(&save(&editor, &fixture.key, 1).bytes, &fixture.key);
    assert_eq!(path_names(&database, 0x31), ["Work"]);
}

#[test]
fn an_add_that_cannot_be_made_is_refused_by_name() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    assert!(matches!(
        editor.apply(&Change::Add(new_entry(MAIL, None)), &context()),
        Err(EditError::Invalid(text)) if text.contains("expected a new identifier")
    ));
    assert!(matches!(
        editor.apply(&Change::Add(new_entry(0x32, Some(0x55))), &context()),
        Err(EditError::NotFound(text)) if text.contains("expected a group of the database")
    ));
    assert!(matches!(
        editor.apply(&Change::Add(new_entry(0x33, Some(BIN))), &context()),
        Err(EditError::Invalid(text)) if text.contains("outside the recycle bin")
    ));
    assert_eq!(editor.entry_uuids().len(), 3, "(entries after refused adds): expected no change");
}

// ----- a file another client saved meanwhile -----

fn note_edit(id: u8, value: &str) -> Change {
    Change::Edit {
        uuid: uuid(id),
        edit: EntryEdit { set_fields: vec![NewField::new("Notes", value)], ..EntryEdit::default() },
    }
}

#[test]
fn an_edit_applies_over_another_clients_change_to_a_different_field() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs = base.clone();
    theirs.apply(&note_edit(MAIL, "their note"), &context()).unwrap();

    let applied = theirs.apply_over(&base, &password_edit("my-pw"), &context()).unwrap();
    assert_eq!(applied, Applied::Changed);
    assert_eq!(string_of(&theirs, MAIL, "Password"), Some(("my-pw".into(), true)));
    assert_eq!(
        string_of(&theirs, MAIL, "Notes"),
        Some(("their note".into(), false)),
        "(their edit of another field): expected it kept"
    );
    // Both states are in the history, the other client's last.
    assert_eq!(history_items(&theirs, MAIL).len(), 4);
}

#[test]
fn an_edit_is_refused_over_another_clients_change_to_the_same_field() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs = base.clone();
    theirs.apply(&password_edit("their-pw"), &context()).unwrap();
    let before = theirs.clone();

    let error = theirs.apply_over(&base, &password_edit("my-pw"), &context()).unwrap_err();
    let EditError::Conflict(text) = error else { panic!("expected a conflict, got {error:?}") };
    assert_eq!(
        text,
        "(entry \"Mail\" (0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a)): expected the fields this edit \
         changes to be as they were when the file was read | received: Password changed in the \
         file since; read it again and repeat the edit"
    );
    assert_eq!(theirs.root, before.root, "(document after a refused change): expected no change");
}

#[test]
fn an_edit_that_asks_for_what_the_other_client_already_set_is_not_a_conflict() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs = base.clone();
    theirs.apply(&password_edit("same-pw"), &context()).unwrap();
    let applied = theirs.apply_over(&base, &password_edit("same-pw"), &context()).unwrap();
    assert_eq!(applied, Applied::Unchanged);
}

#[test]
fn attachment_and_tag_conflicts_are_named_too() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs = base.clone();
    let change_theirs = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_attachments: vec![NewAttachment {
                name: "a.txt".into(),
                data: Zeroizing::new(b"theirs".to_vec()),
            }],
            tags: Some(vec!["their-tag".into()]),
            ..EntryEdit::default()
        },
    };
    theirs.apply(&change_theirs, &context()).unwrap();
    let mine = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            remove_attachments: vec!["a.txt".into()],
            tags: Some(vec!["my-tag".into()]),
            ..EntryEdit::default()
        },
    };
    let EditError::Conflict(text) = theirs.apply_over(&base, &mine, &context()).unwrap_err() else {
        panic!("expected a conflict");
    };
    assert!(text.contains("attachment a.txt, tags"), "(conflict text): {text}");
}

#[test]
fn an_edit_of_an_entry_the_other_client_deleted_is_a_conflict() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs =
        Fixture::with(rich_writer(), "<RecycleBinEnabled>False</RecycleBinEnabled>").editor();
    theirs.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();
    let error = theirs.apply_over(&base, &password_edit("x"), &context()).unwrap_err();
    assert!(
        matches!(&error, EditError::Conflict(text) if text.contains("another program deleted it")),
        "{error:?}"
    );
}

#[test]
fn an_edit_is_refused_when_the_other_client_moved_the_entry_to_the_recycle_bin() {
    let fixture = fixture();
    let base = fixture.editor();
    // Moving an entry to the bin changes where it is, not what it holds.
    let mut theirs = base.clone();
    theirs.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();
    assert!(theirs.entry_is_in_bin(uuid(MAIL)), "(setup): expected the entry in the bin");
    let before = theirs.clone();

    let error = theirs.apply_over(&base, &password_edit("my-pw"), &context()).unwrap_err();

    assert!(
        matches!(&error, EditError::Conflict(text)
            if text.contains("another program moved to the recycle bin")),
        "(edit of a binned entry): expected a conflict naming the bin | received: {error:?}"
    );
    assert_eq!(theirs.root, before.root, "(document after a refused change): expected no change");
}

#[test]
fn a_removal_is_refused_when_the_other_client_already_moved_the_entry_to_the_bin() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs = base.clone();
    theirs.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();

    let error = theirs.apply_over(&base, &Change::Remove { uuid: uuid(MAIL) }, &context());

    assert!(
        matches!(&error, Err(EditError::Conflict(text))
            if text.contains("another program moved to the recycle bin")),
        "(removal of a binned entry): expected a conflict naming the bin | received: {error:?}"
    );
}

#[test]
fn an_edit_of_an_entry_that_was_in_the_bin_when_the_file_was_read_is_not_a_conflict() {
    let fixture = fixture();
    let base = fixture.editor();
    assert!(base.entry_is_in_bin(uuid(OLD)), "(setup): expected the entry in the bin");
    let mut theirs = base.clone();

    let edit = Change::Edit {
        uuid: uuid(OLD),
        edit: EntryEdit { set_fields: vec![NewField::new("Notes", "n")], ..EntryEdit::default() },
    };
    let applied = theirs.apply_over(&base, &edit, &context()).unwrap();

    assert_eq!(applied, Applied::Changed);
}

#[test]
fn a_removal_is_refused_when_the_other_client_edited_the_entry_and_goes_ahead_when_not() {
    let fixture = fixture();
    let base = fixture.editor();

    let mut edited = base.clone();
    edited.apply(&note_edit(BANK, "their note"), &context()).unwrap();
    let error = edited.apply_over(&base, &Change::Remove { uuid: uuid(BANK) }, &context());
    assert!(
        matches!(&error, Err(EditError::Conflict(text)) if text.contains("another program edited since")),
        "{error:?}"
    );
    assert!(edited.entry(uuid(BANK)).is_some());

    let mut other = base.clone();
    other.apply(&note_edit(MAIL, "their note"), &context()).unwrap();
    other.apply_over(&base, &Change::Remove { uuid: uuid(BANK) }, &context()).unwrap();
    assert_eq!(string_of(&other, MAIL, "Notes"), Some(("their note".into(), false)));
}

#[test]
fn a_restore_is_refused_when_the_other_client_already_restored_the_entry() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs = base.clone();
    theirs.apply(&Change::Restore { uuid: uuid(OLD) }, &context()).unwrap();
    let error = theirs.apply_over(&base, &Change::Restore { uuid: uuid(OLD) }, &context());
    assert!(
        matches!(&error, Err(EditError::Conflict(text)) if text.contains("another program restored it")),
        "{error:?}"
    );
}

#[test]
fn an_added_entry_goes_in_next_to_the_other_clients_entries() {
    let fixture = fixture();
    let base = fixture.editor();
    let mut theirs = base.clone();
    theirs.apply(&Change::Add(new_entry(0x40, None)), &context()).unwrap();
    theirs.apply_over(&base, &Change::Add(new_entry(0x41, Some(WORK))), &context()).unwrap();
    let ids = theirs.entry_uuids();
    assert!(ids.contains(&uuid(0x40)) && ids.contains(&uuid(0x41)));
}

#[test]
fn the_settings_of_an_entry_say_whether_it_expires_and_has_its_own_auto_type() {
    let editor = fixture().editor();
    assert_eq!(editor.settings_of(uuid(MAIL)), EntrySettings::default(), "(Mail as written)");
    assert_eq!(editor.settings_of(uuid(0x55)), EntrySettings::default(), "(no such entry)");

    // Mail is the first entry of the file: its times and its auto-type come first.
    let writer = rich_writer();
    let key = composite();
    let xml = rich_xml(&mut writer.protector(), &bin_enabled())
        .replacen("<Expires>False</Expires>", "<Expires>True</Expires>", 1)
        .replacen(
            "<AutoType><Enabled>True</Enabled></AutoType>",
            "<AutoType><Enabled>True</Enabled><DefaultSequence>{USERNAME}{ENTER}</DefaultSequence></AutoType>",
            1,
        );
    let editor = open_editor(&writer.write(&key, &xml), &key);
    assert_eq!(
        editor.settings_of(uuid(MAIL)),
        EntrySettings { expires: true, auto_type_customized: true },
        "(Mail with an expiry and a sequence of its own)"
    );
    assert_eq!(editor.settings_of(uuid(BANK)), EntrySettings::default(), "(Bank, untouched)");
}

#[test]
fn the_customized_elements_of_an_entry_are_named_and_the_defaults_are_not() {
    let editor = fixture().editor();
    assert_eq!(
        editor.customized_elements(uuid(BANK)),
        ["IconID", "CustomIconUUID", "CustomData"],
        "(Bank: an icon, a custom icon and plugin data)"
    );
    assert_eq!(
        editor.customized_elements(uuid(MAIL)),
        ["IconID", "CustomIconUUID", "CustomData", "Unknown"],
        "(Mail: an element this crate does not know is named too)"
    );
    assert!(editor.customized_elements(uuid(0x55)).is_empty(), "(no such entry)");

    let writer = rich_writer();
    let key = composite();
    let xml = rich_xml(&mut writer.protector(), &bin_enabled())
        .replace("<IconID>3</IconID>", "<IconID>0</IconID>")
        .replace(&format!("<CustomIconUUID>{}</CustomIconUUID>", b64(0x77)), "")
        .replace("<CustomData><Item><Key>entry-plugin</Key><Value>v</Value></Item></CustomData>", "<CustomData/><QualityCheck>True</QualityCheck><ForegroundColor></ForegroundColor><OverrideURL>cmd://x</OverrideURL>");
    let editor = open_editor(&writer.write(&key, &xml), &key);
    assert_eq!(
        editor.customized_elements(uuid(BANK)),
        ["OverrideURL"],
        "(Bank with default icon, empty plugin data and colour, and an override URL)"
    );
}
