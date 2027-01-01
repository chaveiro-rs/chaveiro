// SPDX-License-Identifier: GPL-3.0-or-later

//! Digests of what a delete for good takes.

use super::*;

const KEY: [u8; 32] = [1; 32];

fn applied(change: &Change) -> Editor {
    let mut editor = fixture().editor();
    editor.apply(change, &context()).unwrap();
    editor
}

fn empty_folder_in(group: u8) -> Change {
    Change::AddGroup(NewGroup {
        uuid: uuid(0x40),
        parent: Some(uuid(group)),
        name: "Empty".to_owned(),
        notes: String::new(),
        icon: None,
    })
}

#[test]
fn an_entry_digest_follows_its_content_and_its_key() {
    let read = fixture().editor().entry_digest(uuid(MAIL), &KEY);

    assert!(read.is_some(), "(entry digest): expected one | received: none");
    assert_eq!(fixture().editor().entry_digest(uuid(MAIL), &KEY), read, "(same file)");
    let edited = applied(&password_edit("changed"));
    assert_ne!(edited.entry_digest(uuid(MAIL), &KEY), read, "(edited entry)");
    assert_ne!(fixture().editor().entry_digest(uuid(MAIL), &[2; 32]), read, "(other key)");
    assert_eq!(fixture().editor().entry_digest(uuid(0x55), &KEY), None, "(no such entry)");
}

#[test]
fn a_group_digest_follows_the_entries_and_groups_under_it() {
    let read = fixture().editor().group_digest(uuid(ROOT), &KEY);
    let bank = fixture().editor().group_digest(uuid(WORK), &KEY);

    assert!(read.is_ok(), "(group digest): expected one | received: {read:?}");
    let edited = applied(&password_edit("changed"));
    assert_ne!(edited.group_digest(uuid(ROOT), &KEY), read, "(entry under it edited)");
    assert_eq!(edited.group_digest(uuid(WORK), &KEY), bank, "(entry elsewhere edited)");
    let grown = applied(&empty_folder_in(WORK));
    assert_ne!(grown.group_digest(uuid(WORK), &KEY), bank, "(empty folder added under it)");
    let missing = fixture().editor().group_digest(uuid(0x55), &KEY);
    assert!(matches!(missing, Err(EditError::NotFound(_))), "(no such group): {missing:?}");
}

#[test]
fn a_recycle_bin_digest_is_the_bin_groups() {
    let editor = fixture().editor();

    assert_eq!(editor.recycle_bin_digest(&KEY), editor.group_digest(uuid(BIN), &KEY));
    let trashed = applied(&Change::Remove { uuid: uuid(MAIL) });
    assert_ne!(trashed.recycle_bin_digest(&KEY), editor.recycle_bin_digest(&KEY), "(one more)");
    let none = Fixture::with(rich_writer(), "").editor().recycle_bin_digest(&KEY);
    assert!(matches!(none, Err(EditError::NotFound(_))), "(no bin): {none:?}");
}
