// SPDX-License-Identifier: GPL-3.0-or-later

//! New databases, settings changes, and new master keys.

use super::*;
use crate::header::{Cipher, Compression};
use crate::kdf::Kdf;

const NEW_ROOT: u8 = 0x70;

/// Argon2id cheap enough for a test to run it many times.
const CHEAP_ARGON2: Kdf = Kdf::Argon2 {
    variant: Argon2Variant::Id,
    version: 0x13,
    memory_bytes: 64 << 10,
    iterations: 1,
    parallelism: 1,
};

fn cheap_database(name: &str) -> NewDatabase {
    NewDatabase { kdf: CHEAP_ARGON2, ..NewDatabase::new(name, uuid(NEW_ROOT)) }
}

fn created(new: &NewDatabase) -> Editor {
    Editor::create(new, NOW, &TransformLimits::default()).unwrap()
}

fn other_key() -> CompositeKey {
    CompositeKey::new(Some("another password"), Some(b"key file bytes")).unwrap()
}

fn settings(edit: SettingsEdit) -> Change {
    Change::EditSettings(edit)
}

#[test]
fn keepassxc_defaults_are_argon2id_64_mib_and_10_passes() {
    assert_eq!(
        Kdf::KEEPASSXC_DEFAULT,
        Kdf::Argon2 {
            variant: Argon2Variant::Id,
            version: 0x13,
            memory_bytes: 64 << 20,
            iterations: 10,
            parallelism: 2,
        }
    );
    let new = NewDatabase::new("Passwords", uuid(NEW_ROOT));
    assert_eq!(
        (new.cipher, new.compression, new.root_group_name.as_str()),
        (Cipher::Aes256Cbc, Compression::Gzip, "Passwords")
    );
}

#[test]
fn a_new_database_saves_and_opens_with_its_root_its_settings_and_the_bin_on() {
    let editor = Editor::create(
        &NewDatabase::new("Passwords", uuid(NEW_ROOT)),
        NOW,
        &TransformLimits::default(),
    )
    .unwrap();
    let key = composite();
    let saved = save(&editor, &key, 1);
    let header = Header::parse(&saved.bytes).unwrap();
    assert_eq!(
        (header.version(), header.cipher(), header.compression(), header.kdf()),
        (
            Version { major: 4, minor: 0 },
            Cipher::Aes256Cbc,
            Compression::Gzip,
            Kdf::KEEPASSXC_DEFAULT
        )
    );
    let database = read_database(&saved.bytes, &key);
    assert_eq!(database.name(), "Passwords");
    assert!(database.recycle_bin_enabled(), "(recycle bin): expected on | received: off");
    assert!(database.entries().is_empty(), "(entries): expected none");
    let groups = open_saved(&saved).groups();
    assert_eq!(groups.len(), 1, "(groups): expected the root only | received: {groups:?}");
    assert_eq!((groups[0].uuid, groups[0].name.as_str()), (uuid(NEW_ROOT), "Passwords"));
    assert_eq!(
        open_saved(&saved).meta_text("MasterKeyChanged").as_deref(),
        Some(stamp(NOW).as_str())
    );
}

#[test]
fn a_new_database_takes_the_cipher_kdf_compression_and_root_name_given() {
    let kdf = Kdf::Argon2 {
        variant: Argon2Variant::D,
        version: 0x10,
        memory_bytes: 128 << 10,
        iterations: 2,
        parallelism: 2,
    };
    let new = NewDatabase {
        name: "Team".into(),
        root_group_name: "Shared".into(),
        root_group: uuid(NEW_ROOT),
        cipher: Cipher::ChaCha20,
        kdf,
        compression: Compression::None,
    };
    let editor = created(&new);
    assert_eq!(
        (editor.cipher(), editor.compression(), editor.kdf().unwrap()),
        (Cipher::ChaCha20, Compression::None, kdf)
    );
    let saved = save(&editor, &composite(), 1);
    let header = Header::parse(&saved.bytes).unwrap();
    assert_eq!(
        (header.cipher(), header.compression(), header.kdf()),
        (Cipher::ChaCha20, Compression::None, kdf)
    );
    assert_eq!(open_saved(&saved).groups()[0].name, "Shared");
}

#[test]
fn a_new_database_with_a_kdf_it_cannot_run_is_refused_by_name() {
    let limits =
        TransformLimits { max_argon2_memory_bytes: 32 << 10, ..TransformLimits::default() };
    let refused = Editor::create(&cheap_database("Passwords"), NOW, &limits).unwrap_err();
    assert!(
        refused.to_string().contains("Argon2 memory bytes"),
        "(KDF above the limits): expected the Argon2 memory named | received: {refused}"
    );
    let no_lanes = NewDatabase {
        kdf: Kdf::Argon2 {
            variant: Argon2Variant::Id,
            version: 0x13,
            memory_bytes: 64 << 10,
            iterations: 1,
            parallelism: 0,
        },
        ..cheap_database("Passwords")
    };
    let refused = Editor::create(&no_lanes, NOW, &TransformLimits::default()).unwrap_err();
    assert!(
        refused.to_string().contains("1 lane"),
        "(Argon2 with no lane): expected at least 1 lane asked for | received: {refused}"
    );
    let unknown_version = NewDatabase {
        kdf: Kdf::Argon2 {
            variant: Argon2Variant::Id,
            version: 0x12,
            memory_bytes: 64 << 10,
            iterations: 1,
            parallelism: 1,
        },
        ..cheap_database("Passwords")
    };
    assert!(matches!(
        Editor::create(&unknown_version, NOW, &TransformLimits::default()),
        Err(KdbxError::Unsupported { .. })
    ));
}

#[test]
fn the_first_removal_from_a_new_database_makes_the_bin() {
    let mut editor = created(&cheap_database("Passwords"));
    editor.apply(&Change::Add(new_entry(0x31, None)), &context()).unwrap();
    editor.apply(&Change::Remove { uuid: uuid(0x31) }, &context()).unwrap();
    let bin = editor.recycle_bin_group().expect("(recycle bin): expected one after a removal");
    assert_eq!(bin, context().spare_uuid);
    assert_eq!(editor.group_of(uuid(0x31)), Some(bin));
    let reopened = open_saved(&save(&editor, &composite(), 1));
    assert_eq!(reopened.recycle_bin_group(), Some(bin));
}

#[test]
fn an_opened_file_saves_with_a_new_kdf_cipher_and_compression_and_all_else_kept() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    editor.set_kdf(&CHEAP_ARGON2, &TransformLimits::default()).unwrap();
    editor.set_cipher(Cipher::Twofish256Cbc);
    editor.set_compression(Compression::None);
    let saved = save(&editor, &fixture.key, 1);
    let header = Header::parse(&saved.bytes).unwrap();
    assert_eq!(
        (header.cipher(), header.compression(), header.kdf()),
        (Cipher::Twofish256Cbc, Compression::None, CHEAP_ARGON2)
    );
    assert_eq!(renumbered_root(&open_saved(&saved)), renumbered_root(&fixture.editor()));
}

#[test]
fn a_kdf_change_above_the_limits_leaves_the_kdf_as_it_was() {
    let mut editor = fixture().editor();
    let before = editor.kdf().unwrap();
    let limits = TransformLimits { max_aes_rounds: 10, ..TransformLimits::default() };
    let refused = editor.set_kdf(&Kdf::AesKdf { rounds: 11 }, &limits).unwrap_err();
    assert!(
        refused.to_string().contains("AES-KDF rounds"),
        "(rounds above the limits): expected the AES-KDF rounds named | received: {refused}"
    );
    assert_eq!(editor.kdf().unwrap(), before);
}

#[test]
fn a_new_key_opens_the_saved_file_and_the_old_one_does_not() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let mut fill = SequentialFill::new(1);
    let saved = editor
        .save_with_new_key(&other_key(), NOW, &TransformLimits::HARD, &mut |buffer| {
            fill.fill(buffer)
        })
        .unwrap();
    let header = Header::parse(&saved.bytes).unwrap();
    let from_new_key = header.transform(&other_key(), &TransformLimits::HARD).unwrap();
    assert_eq!(
        from_new_key.as_bytes(),
        saved.transformed.as_bytes(),
        "(transformed key): expected the new key's"
    );
    let reopened = open_saved(&saved);
    assert_eq!(reopened.meta_text("MasterKeyChanged").as_deref(), Some(stamp(NOW).as_str()));
    let from_old_key = header.transform(&fixture.key, &TransformLimits::HARD).unwrap();
    assert!(
        Editor::open(&saved.bytes, &header, &from_old_key, &ParseLimits::default()).is_err(),
        "(old key): expected it to open nothing written under the new key"
    );
    for key in [
        CompositeKey::new(Some("password only"), None).unwrap(),
        CompositeKey::new(None, Some(b"key file only")).unwrap(),
    ] {
        let saved = editor
            .save_with_new_key(&key, NOW, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer))
            .unwrap();
        assert_eq!(
            read_database(&saved.bytes, &key).name(),
            read_database(&fixture.bytes, &fixture.key).name()
        );
    }
}

#[test]
fn a_new_key_save_that_fails_leaves_the_key_change_time_as_it_was() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let before = editor.meta_text("MasterKeyChanged");
    let failed = editor.save_with_new_key(&other_key(), NOW, &TransformLimits::HARD, &mut |_| {
        Err(std::io::Error::other("no entropy"))
    });
    assert!(failed.is_err(), "(failing random source): expected the save to fail");
    assert_eq!(editor.meta_text("MasterKeyChanged"), before);
}

#[test]
fn settings_change_name_description_bin_and_history_limits_with_their_times() {
    let mut editor = fixture().editor();
    let edit = SettingsEdit {
        name: Some("Renamed".into()),
        description: Some("For the team".into()),
        recycle_bin: Some(false),
        history_max_items: Some(3),
        history_max_size: Some(-1),
        ..SettingsEdit::default()
    };
    assert_eq!(editor.apply(&settings(edit.clone()), &context()).unwrap(), Applied::Changed);
    for (name, value) in [
        ("DatabaseName", "Renamed"),
        ("DatabaseDescription", "For the team"),
        ("RecycleBinEnabled", "False"),
        ("HistoryMaxItems", "3"),
        ("HistoryMaxSize", "-1"),
        ("DatabaseNameChanged", &stamp(NOW)),
        ("DatabaseDescriptionChanged", &stamp(NOW)),
        ("RecycleBinChanged", &stamp(NOW)),
        ("SettingsChanged", &stamp(NOW)),
    ] {
        assert_eq!(editor.meta_text(name).as_deref(), Some(value), "(Meta {name})");
    }
    assert!(editor.remove_deletes_for_good(), "(bin off): expected removals to delete for good");
    assert_eq!(editor.apply(&settings(edit), &context()).unwrap(), Applied::Unchanged);
    let database = read_database(&save(&editor, &fixture().key, 1).bytes, &fixture().key);
    assert_eq!((database.name(), database.recycle_bin_enabled()), ("Renamed", false));
}

#[test]
fn a_bin_turned_on_again_is_used_by_the_next_removal() {
    let mut editor = fixture().editor();
    editor
        .apply(
            &settings(SettingsEdit { recycle_bin: Some(false), ..SettingsEdit::default() }),
            &context(),
        )
        .unwrap();
    editor
        .apply(
            &settings(SettingsEdit { recycle_bin: Some(true), ..SettingsEdit::default() }),
            &context(),
        )
        .unwrap();
    editor.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();
    assert_eq!(editor.group_of(uuid(MAIL)), Some(uuid(BIN)));
}

#[test]
fn a_setting_they_changed_to_something_else_is_a_conflict() {
    let base = fixture().editor();
    let mut theirs = base.clone();
    let their_name = SettingsEdit { name: Some("Theirs".into()), ..SettingsEdit::default() };
    theirs.apply(&settings(their_name), &context()).unwrap();

    let our_name = settings(SettingsEdit { name: Some("Ours".into()), ..SettingsEdit::default() });
    let conflict = theirs.clone().apply_over(&base, &our_name, &context()).unwrap_err();
    assert!(
        matches!(&conflict, EditError::Conflict(text) if text.contains("the name another program changed")),
        "(name changed on both sides): expected a conflict naming the name | received: {conflict:?}"
    );
    let same_name =
        settings(SettingsEdit { name: Some("Theirs".into()), ..SettingsEdit::default() });
    assert_eq!(
        theirs.clone().apply_over(&base, &same_name, &context()).unwrap(),
        Applied::Unchanged
    );
    let other_setting =
        settings(SettingsEdit { history_max_items: Some(4), ..SettingsEdit::default() });
    assert_eq!(theirs.apply_over(&base, &other_setting, &context()).unwrap(), Applied::Changed);
}

#[test]
fn argon2_memory_below_8_kib_per_lane_is_refused_before_any_save() {
    let argon2 = |memory_bytes: u64, parallelism: u32| Kdf::Argon2 {
        variant: Argon2Variant::Id,
        version: 0x13,
        memory_bytes,
        iterations: 1,
        parallelism,
    };
    for (kdf, what) in
        [(argon2(4 << 10, 1), "4 KiB, 1 lane"), (argon2(15 << 10, 2), "15 KiB, 2 lanes")]
    {
        let new = NewDatabase { kdf, ..cheap_database("Passwords") };
        let refused = Editor::create(&new, NOW, &TransformLimits::default()).unwrap_err();
        assert!(
            refused.to_string().contains("expected at least 8 KiB per lane"),
            "({what}, create): expected the minimum named | received: {refused}"
        );
        let mut editor = created(&cheap_database("Passwords"));
        let before = editor.kdf().unwrap();
        let refused = editor.set_kdf(&kdf, &TransformLimits::default()).unwrap_err();
        assert!(
            refused.to_string().contains("expected at least 8 KiB per lane"),
            "({what}, set_kdf): expected the minimum named | received: {refused}"
        );
        assert_eq!(editor.kdf().unwrap(), before, "({what}): expected the KDF unchanged");
    }
    // Exactly 8 KiB per lane derives and saves.
    let mut editor = created(&cheap_database("Passwords"));
    editor.set_kdf(&argon2(16 << 10, 2), &TransformLimits::default()).unwrap();
    open_saved(&save(&editor, &composite(), 1));
}

fn header_edit(
    kdf: Option<Kdf>,
    cipher: Option<Cipher>,
    compression: Option<Compression>,
) -> Change {
    settings(SettingsEdit { kdf, cipher, compression, ..SettingsEdit::default() })
}

#[test]
fn the_settings_of_a_database_are_read_whole_and_hold_no_seed() {
    let editor = created(&NewDatabase {
        cipher: Cipher::ChaCha20,
        compression: Compression::None,
        ..cheap_database("Passwords")
    });
    assert_eq!(
        editor.settings().unwrap(),
        DatabaseSettings {
            version: Version { major: 4, minor: 0 },
            name: "Passwords".into(),
            description: String::new(),
            cipher: Cipher::ChaCha20,
            compression: Compression::None,
            kdf: CHEAP_ARGON2,
            recycle_bin: true,
            recycle_bin_group: None,
            history_max_items: 10,
            history_max_size: 6 * 1024 * 1024,
        }
    );
    // A file without the elements reads as KeePass reads it: the bin on, the default limits.
    let bare = fixture().editor().settings().unwrap();
    assert!(bare.recycle_bin && bare.history_max_items == 10, "(defaults): {bare:?}");
}

#[test]
fn a_settings_change_sets_the_kdf_cipher_and_compression_and_saves_them() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let change = header_edit(Some(CHEAP_ARGON2), Some(Cipher::ChaCha20), Some(Compression::None));
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed);
    assert_eq!(editor.meta_text("SettingsChanged").as_deref(), Some(stamp(NOW).as_str()));
    let saved = save(&editor, &fixture.key, 1);
    let header = Header::parse(&saved.bytes).unwrap();
    assert_eq!(
        (header.cipher(), header.compression(), header.kdf()),
        (Cipher::ChaCha20, Compression::None, CHEAP_ARGON2)
    );
    // The entries and groups are as they were; only Meta records the change.
    let reopened = open_saved(&saved);
    assert_eq!(reopened.entry_uuids(), fixture.editor().entry_uuids());
    assert_eq!(reopened.groups(), fixture.editor().groups());
    // Again, the same: nothing to save.
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Unchanged);
}

#[test]
fn a_kdf_the_editor_refuses_changes_nothing_else_in_the_same_edit() {
    let mut editor = fixture().editor();
    let before = editor.settings().unwrap();
    let past_the_ceiling = Kdf::AesKdf { rounds: TransformLimits::HARD.max_aes_rounds + 1 };
    let change = settings(SettingsEdit {
        kdf: Some(past_the_ceiling),
        cipher: Some(Cipher::ChaCha20),
        name: Some("Renamed".into()),
        ..SettingsEdit::default()
    });
    let refused = editor.apply(&change, &context()).unwrap_err();
    assert!(
        matches!(&refused, EditError::Invalid(text) if text.contains("(key derivation)") && text.contains("AES-KDF rounds")),
        "(rounds above the ceiling): expected the key derivation and the rounds named | received: {refused:?}"
    );
    assert_eq!(editor.settings().unwrap(), before, "(settings): expected them as they were");
}

#[test]
fn a_header_setting_they_changed_to_something_else_is_a_conflict() {
    let base = fixture().editor();
    for (label, theirs, ours, same_as_theirs) in [
        (
            "cipher",
            header_edit(None, Some(Cipher::ChaCha20), None),
            header_edit(None, Some(Cipher::Twofish256Cbc), None),
            header_edit(None, Some(Cipher::ChaCha20), None),
        ),
        (
            "compression",
            header_edit(None, None, Some(Compression::None)),
            header_edit(None, None, Some(Compression::Gzip)),
            header_edit(None, None, Some(Compression::None)),
        ),
        (
            "key derivation",
            header_edit(Some(CHEAP_ARGON2), None, None),
            header_edit(Some(Kdf::AesKdf { rounds: 70_000 }), None, None),
            header_edit(Some(CHEAP_ARGON2), None, None),
        ),
    ] {
        let mut file = base.clone();
        file.apply(&theirs, &context()).unwrap();
        let conflict = file.clone().apply_over(&base, &ours, &context()).unwrap_err();
        assert!(
            matches!(&conflict, EditError::Conflict(text) if text.contains(&format!("the {label} another program changed"))),
            "({label} changed on both sides): expected a conflict naming it | received: {conflict:?}"
        );
        assert_eq!(
            file.clone().apply_over(&base, &same_as_theirs, &context()).unwrap(),
            Applied::Unchanged,
            "({label} set to what they set): expected nothing to add"
        );
        // A different setting of theirs is not in the way.
        let name = settings(SettingsEdit { name: Some("Ours".into()), ..SettingsEdit::default() });
        assert_eq!(file.apply_over(&base, &name, &context()).unwrap(), Applied::Changed);
    }
}

/// A group that is no bin, directly under the root.
const ARCHIVE: u8 = 0x71;
/// Another one.
const SHELF: u8 = 0x72;
/// A group made under `ARCHIVE`.
const INNER: u8 = 0x73;

fn bin_group_edit(group: u8) -> Change {
    settings(SettingsEdit { recycle_bin_group: Some(uuid(group)), ..SettingsEdit::default() })
}

fn add_group_under_root(editor: &mut Editor, id: u8, name: &str) {
    let change = Change::AddGroup(NewGroup {
        uuid: uuid(id),
        parent: Some(uuid(ROOT)),
        name: name.to_owned(),
        notes: String::new(),
        icon: None,
    });
    editor.apply(&change, &context()).unwrap();
}

/// The fixture with the groups `ARCHIVE` and `SHELF` under the root.
fn with_archive_and_shelf() -> Editor {
    let mut editor = fixture().editor();
    add_group_under_root(&mut editor, ARCHIVE, "Archive");
    add_group_under_root(&mut editor, SHELF, "Shelf");
    editor
}

fn refusal_text(result: Result<Applied, EditError>, what: &str) -> String {
    match result {
        Err(EditError::Invalid(text) | EditError::NotFound(text) | EditError::Conflict(text)) => {
            text
        }
        other => panic!("({what}): expected a refusal | received: {other:?}"),
    }
}

#[test]
fn another_group_becomes_the_bin_and_what_the_old_bin_holds_stays_in_it() {
    let mut editor = with_archive_and_shelf();
    assert!(editor.entry_is_in_bin(uuid(OLD)), "(setup): expected Old in the bin");

    let applied = editor.apply(&bin_group_edit(ARCHIVE), &context()).unwrap();

    assert_eq!(applied, Applied::Changed);
    let settings = editor.settings().unwrap();
    assert_eq!(settings.recycle_bin_group, Some(uuid(ARCHIVE)));
    for (name, value) in [("RecycleBinChanged", stamp(NOW)), ("SettingsChanged", stamp(NOW))] {
        assert_eq!(editor.meta_text(name).as_deref(), Some(value.as_str()), "(Meta {name})");
    }
    // As KeePassXC leaves it: the old bin is a group like any other, with its entry.
    assert_eq!(editor.group_of(uuid(OLD)), Some(uuid(BIN)));
    assert!(!editor.entry_is_in_bin(uuid(OLD)), "(Old): expected it out of the bin now");
    let old_bin = editor.groups().into_iter().find(|group| group.uuid == uuid(BIN)).unwrap();
    assert!(!old_bin.in_recycle_bin, "(old bin group): expected it an ordinary group");
    // The next removal goes to the new bin.
    editor.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();
    assert_eq!(editor.group_of(uuid(MAIL)), Some(uuid(ARCHIVE)));
    // The change is saved: the file opens with the new bin, and names it again for nothing.
    let mut reopened = open_saved(&save(&editor, &fixture().key, 1));
    assert_eq!(reopened.settings().unwrap().recycle_bin_group, Some(uuid(ARCHIVE)));
    assert_eq!(reopened.apply(&bin_group_edit(ARCHIVE), &context()).unwrap(), Applied::Unchanged);
}

#[test]
fn a_file_that_names_no_bin_takes_the_group_and_makes_none() {
    let nothing_named = "<RecycleBinEnabled>True</RecycleBinEnabled>\
                         <HistoryMaxItems>10</HistoryMaxItems>\
                         <HistoryMaxSize>6291456</HistoryMaxSize>";
    let mut editor = Fixture::with(rich_writer(), nothing_named).editor();
    assert_eq!(editor.settings().unwrap().recycle_bin_group, None);
    let groups_before = editor.groups().len();

    // `WORK` is a group of the fixture below the root.
    assert_eq!(editor.apply(&bin_group_edit(WORK), &context()).unwrap(), Applied::Changed);

    assert_eq!(editor.settings().unwrap().recycle_bin_group, Some(uuid(WORK)));
    assert_eq!(editor.groups().len(), groups_before, "(groups): expected none made");
    assert_eq!(editor.meta_text("RecycleBinChanged").as_deref(), Some(stamp(NOW).as_str()));
}

#[test]
fn a_group_that_cannot_be_the_bin_is_refused_and_nothing_else_in_the_edit_changes() {
    let mut inside_the_bin = with_archive_and_shelf();
    // `Work` goes to the bin with `Bank` in it.
    inside_the_bin.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()).unwrap();

    for (label, mut editor, group, expected) in [
        (
            "the root group",
            with_archive_and_shelf(),
            uuid(ROOT),
            format!(
                "(recycle bin group {}): expected a group below the root | received: the root \
                 group",
                uuid(ROOT)
            ),
        ),
        (
            "a group the database does not have",
            with_archive_and_shelf(),
            uuid(0x55),
            "expected a group of the database | received: none".to_owned(),
        ),
        (
            "the nil identifier",
            with_archive_and_shelf(),
            Uuid::default(),
            "expected a group of the database | received: none".to_owned(),
        ),
        (
            "a group inside the current bin",
            inside_the_bin,
            uuid(WORK),
            "expected a group outside the current recycle bin | received: one inside it".to_owned(),
        ),
    ] {
        let before = editor.settings().unwrap();
        let change = settings(SettingsEdit {
            recycle_bin_group: Some(group),
            name: Some("Not renamed".into()),
            ..SettingsEdit::default()
        });

        let text = refusal_text(editor.apply(&change, &context()), label);

        assert!(text.contains(&expected), "({label}): expected {expected:?} | received: {text}");
        assert_eq!(editor.settings().unwrap(), before, "({label}): expected nothing changed");
        assert_eq!(editor.meta_text("RecycleBinChanged"), None, "({label}): expected no time");
    }
}

#[test]
fn the_group_that_is_the_bin_already_and_a_group_above_it_are_told_apart() {
    let mut editor = with_archive_and_shelf();
    // Naming the bin it has changes nothing.
    assert_eq!(editor.apply(&bin_group_edit(BIN), &context()).unwrap(), Applied::Unchanged);
    // A bin below `Archive`: `Inner`.
    let inner = Change::AddGroup(NewGroup {
        uuid: uuid(INNER),
        parent: Some(uuid(ARCHIVE)),
        name: "Inner".into(),
        notes: String::new(),
        icon: None,
    });
    editor.apply(&inner, &context()).unwrap();
    assert_eq!(editor.apply(&bin_group_edit(INNER), &context()).unwrap(), Applied::Changed);
    assert_eq!(editor.apply(&bin_group_edit(INNER), &context()).unwrap(), Applied::Unchanged);
    // `Archive` holds the bin, which is no group inside it: it may take the bin's place.
    assert_eq!(editor.apply(&bin_group_edit(ARCHIVE), &context()).unwrap(), Applied::Changed);
    assert_eq!(editor.settings().unwrap().recycle_bin_group, Some(uuid(ARCHIVE)));
}

#[test]
fn a_bin_group_they_set_to_something_else_is_a_conflict_and_to_the_same_adds_nothing() {
    let base = with_archive_and_shelf();
    let mut file = base.clone();
    file.apply(&bin_group_edit(SHELF), &context()).unwrap();

    let conflict = file.clone().apply_over(&base, &bin_group_edit(ARCHIVE), &context());
    let text = refusal_text(conflict, "the bin group set to another group on both sides");
    assert!(
        text.contains("the recycle bin group another program changed"),
        "(conflict): expected the bin group named | received: {text}"
    );
    assert_eq!(
        file.clone().apply_over(&base, &bin_group_edit(SHELF), &context()).unwrap(),
        Applied::Unchanged,
        "(set to what they set): expected nothing to add"
    );
    // Whether the bin is used is another setting of theirs: no conflict with the group.
    let their_switch =
        settings(SettingsEdit { recycle_bin: Some(false), ..SettingsEdit::default() });
    let mut switched = base.clone();
    switched.apply(&their_switch, &context()).unwrap();
    assert_eq!(
        switched.apply_over(&base, &bin_group_edit(ARCHIVE), &context()).unwrap(),
        Applied::Changed
    );
}

#[test]
fn a_group_they_deleted_or_put_in_the_bin_cannot_be_made_the_bin() {
    let base = with_archive_and_shelf();

    // Moved to the bin since the file was read.
    let mut binned = base.clone();
    binned.apply(&Change::RemoveGroup { uuid: uuid(ARCHIVE) }, &context()).unwrap();
    let text = refusal_text(
        binned.apply_over(&base, &bin_group_edit(ARCHIVE), &context()),
        "a group they binned",
    );
    assert!(
        text.contains("a group another program moved to the recycle bin since"),
        "(binned): expected the move named | received: {text}"
    );

    // Deleted for good: the bin is off for them, so the group goes with no copy.
    let mut deleted = base.clone();
    let off = settings(SettingsEdit { recycle_bin: Some(false), ..SettingsEdit::default() });
    deleted.apply(&off, &context()).unwrap();
    deleted.apply(&Change::RemoveGroup { uuid: uuid(ARCHIVE) }, &context()).unwrap();
    let text = refusal_text(
        deleted.apply_over(&base, &bin_group_edit(ARCHIVE), &context()),
        "a group they deleted",
    );
    assert!(
        text.contains("no such group; another program deleted it after the file was read"),
        "(deleted): expected the deletion named | received: {text}"
    );
}

#[test]
fn a_bin_group_change_still_applies_over_their_unrelated_save() {
    let base = with_archive_and_shelf();
    let mut file = base.clone();
    let their_name = SettingsEdit { name: Some("Theirs".into()), ..SettingsEdit::default() };
    file.apply(&settings(their_name), &context()).unwrap();

    assert_eq!(
        file.apply_over(&base, &bin_group_edit(ARCHIVE), &context()).unwrap(),
        Applied::Changed
    );

    assert_eq!(file.settings().unwrap().recycle_bin_group, Some(uuid(ARCHIVE)));
    assert_eq!(file.settings().unwrap().name, "Theirs", "(their name): expected it kept");
}
