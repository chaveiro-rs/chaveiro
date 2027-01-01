// SPDX-License-Identifier: GPL-3.0-or-later

//! The editor under changes a caller could ask for: a small KDBX 3.1 or KDBX 4 database
//! (attachments, history, a recycle bin) takes a run of changes the input chooses (entries,
//! groups, moves, history, the bin, settings), is saved, and is opened again. A third base is
//! a database the editor creates, and a run may change the cipher, compression and KDF. The
//! saved file must open with the reader and the editor, hold the entries, groups and
//! histories the editor had, and save again to the same bytes: a save of a saved file
//! changes nothing.

#![no_main]

use std::sync::OnceLock;

use chaveiro_kdbx::test_support::{
    Kdbx3Writer, Kdbx4Writer, TestEntry, TestGroup, database_xml, with_header_hash,
};
use chaveiro_kdbx::{
    Argon2Variant, Change, Cipher, CompositeKey, Compression, Context, Database, EarlierVersion,
    Editor, EntryEdit, GroupEdit, Header, Kdf, NewAttachment, NewDatabase, NewEntry, NewField,
    NewGroup, ParseLimits, SettingsEdit, TransformLimits, Uuid,
};
use libfuzzer_sys::fuzz_target;

/// The KDF the base files ask for, and no more.
const SMALL: TransformLimits = TransformLimits {
    max_aes_rounds: 16,
    max_argon2_memory_bytes: 64 * 1024,
    max_argon2_iterations: 2,
    max_argon2_parallelism: 2,
};

/// KDFs within [`SMALL`], for a run that changes the KDF.
const SMALL_KDFS: [Kdf; 3] = [
    Kdf::AesKdf { rounds: 3 },
    Kdf::Argon2 {
        variant: Argon2Variant::Id,
        version: 0x13,
        memory_bytes: 64 * 1024,
        iterations: 1,
        parallelism: 2,
    },
    Kdf::Argon2 {
        variant: Argon2Variant::D,
        version: 0x10,
        memory_bytes: 32 * 1024,
        iterations: 2,
        parallelism: 1,
    },
];

const FIELD_KEYS: [&str; 6] = ["Title", "UserName", "Password", "URL", "Notes", "Custom"];

struct Base {
    key: CompositeKey,
    bytes: Vec<u8>,
}

fn tree() -> TestGroup {
    let mut first = TestEntry::login(1, "alpha", "alice", "pw-alice");
    first.attachments = vec![("a.txt".into(), 0), ("b.txt".into(), 1)];
    first.history = vec![TestEntry::login(1, "alpha", "old", "pw-old")];
    let mut binned = TestEntry::login(3, "gone", "carol", "pw-carol");
    binned.attachments = vec![("c.txt".into(), 1)];
    TestGroup {
        uuid: [1; 16],
        name: "Root".into(),
        entries: vec![first],
        groups: vec![
            TestGroup {
                uuid: [2; 16],
                name: "Work".into(),
                entries: vec![TestEntry::login(2, "beta", "bob", "pw-bob")],
                groups: Vec::new(),
            },
            TestGroup {
                uuid: [9; 16],
                name: "Recycle Bin".into(),
                entries: vec![binned],
                groups: Vec::new(),
            },
        ],
    }
}

/// Base 0 is KDBX 4 (inner header pool, ChaCha20 inner stream); base 1 is KDBX 3.1 (pool in
/// `Meta/Binaries`, Salsa20).
fn bases() -> &'static [Base; 2] {
    static BASES: OnceLock<[Base; 2]> = OnceLock::new();
    BASES.get_or_init(|| {
        let key = || CompositeKey::new(Some("fuzz"), None).unwrap();
        let v4 = Kdbx4Writer {
            binaries: vec![b"first".to_vec(), b"second".to_vec()],
            ..Kdbx4Writer::new()
        };
        let v4_xml = database_xml("v4", Some([9; 16]), &tree(), &mut v4.protector());
        let v3 = Kdbx3Writer::new();
        let v3_xml = database_xml("v3", Some([9; 16]), &tree(), &mut v3.protector()).replace(
            "</Meta>",
            "<Binaries><Binary ID=\"0\">Zmlyc3Q=</Binary><Binary ID=\"1\">c2Vjb25k</Binary>\
             </Binaries></Meta>",
        );
        [
            Base { key: key(), bytes: v4.write(&key(), &v4_xml) },
            Base { key: key(), bytes: v3.write(&key(), &with_header_hash(&v3_xml)) },
        ]
    })
}

/// Reads the fuzz input as a run of small choices.
struct Choices<'a> {
    input: &'a [u8],
}

impl Choices<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.input.split_first()?;
        self.input = rest;
        Some(first)
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let length = usize::from(self.byte()? % 32).min(self.input.len());
        let (taken, rest) = self.input.split_at(length);
        self.input = rest;
        Some(taken.to_vec())
    }

    /// Any text, characters XML cannot hold included: the editor drops those when it saves.
    fn text(&mut self) -> Option<String> {
        Some(String::from_utf8_lossy(&self.bytes()?).into_owned())
    }

    /// Text XML can hold, for what the comparison after a save reads (titles, group names):
    /// other characters are dropped by the save, as KeePass does, and would not read back.
    fn xml_text(&mut self) -> Option<String> {
        let text = self.text()?;
        Some(
            text.chars()
                .filter(|c| {
                    matches!(c, '\t' | '\n' | '\r')
                        || (*c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
                })
                .collect(),
        )
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        from.get(usize::from(self.byte()?) % from.len().max(1)).copied()
    }

    fn field(&mut self) -> Option<NewField> {
        let key = self.pick(&FIELD_KEYS)?;
        let protected = self.byte()?;
        let value = if key == "Title" { self.xml_text()? } else { self.text()? };
        let field = NewField::new(key, value);
        Some(if protected % 3 == 2 { field } else { field.protected(protected % 3 == 1) })
    }

    fn attachment(&mut self) -> Option<NewAttachment> {
        let name = self.pick(&["a.txt", "b.txt", "new.bin"])?.to_owned();
        Some(NewAttachment { name, data: self.bytes()?.into() })
    }

    fn change(&mut self, editor: &Editor) -> Option<Change> {
        let mut entries = editor.entry_uuids();
        // An identifier no entry has, so the refusals run too.
        entries.push(Uuid::from_bytes([0x42; 16]));
        let uuid = self.pick(&entries)?;
        let mut groups: Vec<Uuid> = editor.groups().iter().map(|group| group.uuid).collect();
        groups.push(Uuid::from_bytes([0x43; 16]));
        let group = self.pick(&groups)?;
        let other_group = self.pick(&groups)?;
        Some(match self.byte()? % 14 {
            13 => Change::EditSettings(SettingsEdit {
                name: if self.byte()? % 2 == 0 { None } else { Some(self.xml_text()?) },
                description: self.pick(&[None, Some("about")])?.map(str::to_owned),
                recycle_bin: self.pick(&[None, Some(false), Some(true)])?,
                recycle_bin_group: self.pick(&[None, Some(group)])?,
                history_max_items: self.pick(&[None, Some(-1), Some(0), Some(2)])?,
                history_max_size: self.pick(&[None, Some(-1), Some(10)])?,
                ..SettingsEdit::default()
            }),
            4 => Change::MoveEntry { uuid, group },
            5 => Change::RestoreHistory { uuid, index: usize::from(self.byte()? % 4) },
            6 => Change::RemoveHistory {
                uuid,
                index: self.pick(&[None, Some(0), Some(1), Some(5)])?,
            },
            7 => Change::AddGroup(NewGroup {
                uuid: Uuid::from_bytes([self.byte()?; 16]),
                parent: self.pick(&[None, Some(group)])?,
                name: self.xml_text()?,
                notes: self.text()?,
                icon: self.pick(&[None, Some(1), Some(48)])?,
            }),
            8 => Change::EditGroup {
                uuid: group,
                edit: GroupEdit {
                    name: Some(self.xml_text()?),
                    notes: self.pick(&[None, Some("")])?.map(str::to_owned),
                    icon: None,
                },
            },
            9 => Change::MoveGroup { uuid: group, parent: other_group },
            10 => Change::RemoveGroup { uuid: group },
            11 => Change::RestoreGroup { uuid: group },
            12 => Change::EmptyRecycleBin,
            0 => Change::Add(NewEntry {
                uuid: Uuid::from_bytes([self.byte()?; 16]),
                group: self.pick(&[None, Some(Uuid::from_bytes([2; 16])), Some(uuid)])?,
                fields: vec![self.field()?, self.field()?],
                tags: vec![self.text()?],
                attachments: vec![self.attachment()?],
                history: match self.pick(&[None, Some(None), Some(Some(1_700_000_000))])? {
                    Some(saved) => vec![EarlierVersion {
                        password: NewField::new("Password", self.text()?).protected(true),
                        saved,
                    }],
                    None => Vec::new(),
                },
            }),
            1 => {
                let mut edit = EntryEdit::default();
                match self.byte()? % 5 {
                    0 => edit.set_fields.push(self.field()?),
                    1 => edit.remove_fields.push(self.pick(&FIELD_KEYS)?.to_owned()),
                    2 => edit.set_attachments.push(self.attachment()?),
                    3 => edit.remove_attachments.push(self.attachment()?.name),
                    _ => edit.tags = Some(vec![self.text()?, self.text()?]),
                }
                Change::Edit { uuid, edit }
            }
            2 => Change::Remove { uuid },
            _ => Change::Restore { uuid },
        })
    }
}

/// Fills buffers from a counter: the seeds only have to be the same for the two saves that
/// are compared.
fn counter_fill() -> impl FnMut(&mut [u8]) -> std::io::Result<()> {
    let mut next = 0u8;
    move |buffer| {
        for byte in buffer {
            next = next.wrapping_add(1);
            *byte = next;
        }
        Ok(())
    }
}

fuzz_target!(|input: &[u8]| {
    let mut choices = Choices { input };
    let Some(which) = choices.byte() else { return };
    let base = &bases()[usize::from(which % 2)];
    let mut editor = if which % 3 == 2 {
        let new = NewDatabase {
            kdf: SMALL_KDFS[1],
            ..NewDatabase::new("new", Uuid::from_bytes([1; 16]))
        };
        Editor::create(&new, 1_800_000_000, &SMALL).unwrap()
    } else {
        let header = Header::parse(&base.bytes).unwrap();
        let transformed = header.transform(&base.key, &SMALL).unwrap();
        Editor::open(&base.bytes, &header, &transformed, &ParseLimits::default()).unwrap()
    };
    let version = editor.version();
    if which & 0x80 != 0 {
        let Some(settings) = choices.byte() else { return };
        editor.set_cipher(
            [Cipher::Aes256Cbc, Cipher::ChaCha20, Cipher::Twofish256Cbc][usize::from(settings % 3)],
        );
        editor.set_compression(if settings & 4 == 0 {
            Compression::Gzip
        } else {
            Compression::None
        });
        // Argon2 for a KDBX 3.1 file is refused and leaves the KDF as it was.
        let _ = editor.set_kdf(&SMALL_KDFS[usize::from(settings >> 3) % 3], &SMALL);
    }
    let mut now = 1_800_000_000;
    while let Some(change) = choices.change(&editor) {
        now += 1;
        let context = Context { now, spare_uuid: Uuid::from_bytes([0x99; 16]) };
        // A refused change leaves the editor as it was; the run goes on.
        let _ = editor.apply(&change, &context);
    }

    let saved = editor.save(&base.key, &SMALL, &mut counter_fill()).unwrap();
    let saved_header = Header::parse(&saved.bytes).unwrap();
    assert_eq!(saved_header.version(), version, "(saved file): expected its version");
    assert_eq!(
        (saved_header.cipher(), saved_header.compression(), saved_header.kdf()),
        (editor.cipher(), editor.compression(), editor.kdf().unwrap()),
        "(saved file): expected the editor's cipher, compression and KDF"
    );
    Database::open(&saved.bytes, &saved_header, &saved.transformed)
        .unwrap_or_else(|error| panic!("(saved file, reader): expected it to open | {error}"));
    let reopened =
        Editor::open(&saved.bytes, &saved_header, &saved.transformed, &ParseLimits::default())
            .unwrap_or_else(|error| panic!("(saved file, editor): expected it to open | {error}"));
    assert_eq!(reopened.entry_uuids(), editor.entry_uuids(), "(entries after a save)");
    assert_eq!(reopened.groups(), editor.groups(), "(groups after a save)");
    for uuid in editor.entry_uuids() {
        assert_eq!(reopened.history_of(uuid), editor.history_of(uuid), "(history of {uuid})");
    }
    let again = reopened.save(&base.key, &SMALL, &mut counter_fill()).unwrap();
    assert!(again.bytes == saved.bytes, "(a save of the saved file): expected the same bytes");
});
