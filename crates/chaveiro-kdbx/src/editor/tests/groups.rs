// SPDX-License-Identifier: GPL-3.0-or-later

//! Groups, moves, the recycle bin as a whole and entry history, alone and over another
//! client's save.

use super::*;

const SPARE: u8 = 0x40;
const OTHER: u8 = 0x41;

fn group(editor: &Editor, id: u8) -> Option<&Element> {
    editor.group_path(uuid(id)).and_then(|path| editor.element_at(&path))
}

fn group_text(editor: &Editor, id: u8, name: &str) -> Option<String> {
    group(editor, id)?.child_text(name)
}

fn group_times_text(editor: &Editor, id: u8, name: &str) -> Option<String> {
    group(editor, id)?.child("Times")?.child_text(name)
}

fn parent_of_group(editor: &Editor, id: u8) -> Option<Uuid> {
    editor.groups().into_iter().find(|group| group.uuid == uuid(id)).and_then(|group| group.parent)
}

fn deleted_uuids(editor: &Editor) -> Vec<Uuid> {
    editor
        .root
        .child("Root")
        .and_then(|root| root.child("DeletedObjects"))
        .map(|objects| {
            objects.elements().filter_map(|object| object.child_text("UUID")).collect::<Vec<_>>()
        })
        .unwrap_or_default()
        .iter()
        .filter_map(|text| parse_uuid_text(text))
        .collect()
}

fn new_group(id: u8, parent: Option<u8>, name: &str) -> Change {
    Change::AddGroup(NewGroup {
        uuid: uuid(id),
        parent: parent.map(uuid),
        name: name.to_owned(),
        notes: String::new(),
        icon: None,
    })
}

fn rename(id: u8, name: &str) -> Change {
    Change::EditGroup {
        uuid: uuid(id),
        edit: GroupEdit { name: Some(name.to_owned()), ..GroupEdit::default() },
    }
}

fn bin_disabled() -> String {
    "<RecycleBinEnabled>False</RecycleBinEnabled>".to_owned()
}

fn conflict_text(result: Result<Applied, EditError>, what: &str) -> String {
    match result {
        Err(EditError::Conflict(reason)) => reason,
        other => panic!("({what}): expected a conflict | received: {other:?}"),
    }
}

fn invalid_text(result: Result<Applied, EditError>, what: &str) -> String {
    match result {
        Err(EditError::Invalid(reason)) => reason,
        other => panic!("({what}): expected the change refused | received: {other:?}"),
    }
}

// ----- the tree -----

#[test]
fn the_group_tree_lists_paths_the_bin_and_each_entrys_group() {
    let editor = fixture().editor();
    let summary = |id: u8, name: &str, parent: Option<u8>, path: &[&str], in_bin: bool| {
        GroupSummary {
            uuid: uuid(id),
            name: name.to_owned(),
            parent: parent.map(uuid),
            path: path.iter().map(|name| (*name).to_owned()).collect(),
            in_recycle_bin: in_bin,
            // Mail, Bank and Old, one in each group: the subgroups' entries are not counted.
            entries: 1,
            change_refusal: None,
        }
    };
    assert_eq!(
        editor.groups(),
        vec![
            summary(ROOT, "Root", None, &[], false),
            summary(WORK, "Work", Some(ROOT), &["Work"], false),
            summary(BIN, "Recycle Bin", Some(ROOT), &["Recycle Bin"], true),
        ]
    );
    assert_eq!(editor.recycle_bin_group(), Some(uuid(BIN)));
    assert_eq!(editor.group_of(uuid(MAIL)), Some(uuid(ROOT)));
    assert_eq!(editor.group_of(uuid(BANK)), Some(uuid(WORK)));
    assert_eq!(editor.group_of(uuid(0x55)), None, "(entry that is not there)");
}

// ----- groups -----

#[test]
fn an_added_group_lands_under_its_parent_with_times_and_survives_a_save() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let applied = editor.apply(&new_group(SPARE, Some(WORK), "Servers"), &context()).unwrap();
    assert_eq!(applied, Applied::Changed);
    assert_eq!(parent_of_group(&editor, SPARE), Some(uuid(WORK)));
    assert_eq!(group_times_text(&editor, SPARE, "CreationTime"), Some(stamp(NOW)));
    assert_eq!(group_text(&editor, SPARE, "IconID").as_deref(), Some("48"));
    let reopened = open_saved(&save(&editor, &fixture.key, 1));
    let servers = reopened.groups().into_iter().find(|group| group.uuid == uuid(SPARE)).unwrap();
    assert_eq!(servers.path, ["Work", "Servers"]);
}

#[test]
fn a_group_that_cannot_be_added_is_refused_by_name() {
    let mut editor = fixture().editor();
    let reason = invalid_text(editor.apply(&new_group(WORK, None, "Again"), &context()), "same id");
    assert!(reason.contains("expected a new identifier"), "{reason}");
    let reason = invalid_text(editor.apply(&new_group(SPARE, Some(BIN), "x"), &context()), "bin");
    assert!(reason.contains("expected a group outside the recycle bin"), "{reason}");
    assert!(matches!(
        editor.apply(&new_group(SPARE, Some(0x55), "x"), &context()),
        Err(EditError::NotFound(_))
    ));
    assert!(editor.group_path(uuid(SPARE)).is_none(), "(refused adds): expected no group");
}

#[test]
fn a_group_edit_renames_and_sets_notes_and_icon_and_a_no_op_changes_nothing() {
    let mut editor = fixture().editor();
    let edit = Change::EditGroup {
        uuid: uuid(WORK),
        edit: GroupEdit { name: Some("Office".into()), notes: Some("desk".into()), icon: Some(7) },
    };
    assert_eq!(editor.apply(&edit, &context()).unwrap(), Applied::Changed);
    assert_eq!(
        ["Name", "Notes", "IconID"].map(|name| group_text(&editor, WORK, name).unwrap()),
        ["Office", "desk", "7"]
    );
    assert_eq!(group_times_text(&editor, WORK, "LastModificationTime"), Some(stamp(NOW)));
    assert_eq!(editor.apply(&edit, &context()).unwrap(), Applied::Unchanged);
}

#[test]
fn a_group_moves_with_its_entries_and_records_the_move() {
    let mut editor = fixture().editor();
    editor.apply(&new_group(SPARE, None, "Archive"), &context()).unwrap();
    let change = Change::MoveGroup { uuid: uuid(WORK), parent: uuid(SPARE) };
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed);
    assert_eq!(parent_of_group(&editor, WORK), Some(uuid(SPARE)));
    assert_eq!(editor.group_of(uuid(BANK)), Some(uuid(WORK)), "(entry of the moved group)");
    assert_eq!(group_times_text(&editor, WORK, "LocationChanged"), Some(stamp(NOW)));
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Unchanged);
}

#[test]
fn moves_that_cannot_be_made_are_refused() {
    let mut editor = fixture().editor();
    editor.apply(&new_group(SPARE, Some(WORK), "Inner"), &context()).unwrap();
    for (change, expected, what) in [
        (
            Change::MoveGroup { uuid: uuid(WORK), parent: uuid(SPARE) },
            "expected a new parent outside the group",
            "a cycle",
        ),
        (
            Change::MoveGroup { uuid: uuid(WORK), parent: uuid(WORK) },
            "expected a new parent outside the group",
            "into itself",
        ),
        (Change::MoveGroup { uuid: uuid(ROOT), parent: uuid(WORK) }, "the root group", "the root"),
        (Change::MoveGroup { uuid: uuid(BIN), parent: uuid(WORK) }, "the recycle bin", "the bin"),
        (
            Change::MoveGroup { uuid: uuid(WORK), parent: uuid(BIN) },
            "remove it instead",
            "into the bin",
        ),
        (
            Change::MoveEntry { uuid: uuid(BANK), group: uuid(BIN) },
            "remove it instead",
            "an entry into the bin",
        ),
        (
            Change::MoveEntry { uuid: uuid(OLD), group: uuid(WORK) },
            "restore it first",
            "an entry out of the bin",
        ),
    ] {
        let reason = invalid_text(editor.apply(&change, &context()), what);
        assert!(reason.contains(expected), "({what}): expected {expected:?} | received: {reason}");
    }
}

#[test]
fn an_entry_moves_to_another_group_and_records_the_move() {
    let mut editor = fixture().editor();
    let change = Change::MoveEntry { uuid: uuid(BANK), group: uuid(ROOT) };
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed);
    assert_eq!(editor.group_of(uuid(BANK)), Some(uuid(ROOT)));
    assert_eq!(times_text(&editor, BANK, "LocationChanged"), Some(stamp(NOW)));
    assert_eq!(history_items(&editor, BANK).len(), 0, "(a move): expected no history item");
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Unchanged);
}

#[test]
fn a_removed_group_goes_to_the_bin_with_its_entries_and_comes_back_where_it_was() {
    let mut editor = fixture().editor();
    editor.apply(&new_group(SPARE, None, "Archive"), &context()).unwrap();
    editor.apply(&Change::MoveGroup { uuid: uuid(WORK), parent: uuid(SPARE) }, &context()).unwrap();
    editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()).unwrap();
    assert_eq!(parent_of_group(&editor, WORK), Some(uuid(BIN)));
    assert!(editor.entry_is_in_bin(uuid(BANK)), "(entry of the removed group): expected binned");
    assert_eq!(group_text(&editor, WORK, "PreviousParentGroup"), Some(b64(SPARE)));
    let reason = invalid_text(
        editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()),
        "removed again",
    );
    assert!(reason.contains("empty the bin"), "{reason}");

    editor.apply(&Change::RestoreGroup { uuid: uuid(WORK) }, &context()).unwrap();
    assert_eq!(parent_of_group(&editor, WORK), Some(uuid(SPARE)));
    assert_eq!(group_text(&editor, WORK, "PreviousParentGroup"), None);
    assert!(!editor.entry_is_in_bin(uuid(BANK)));
    let reason =
        invalid_text(editor.apply(&Change::RestoreGroup { uuid: uuid(WORK) }, &context()), "again");
    assert!(reason.contains("expected a group in the recycle bin"), "{reason}");
}

#[test]
fn a_restored_group_whose_old_parent_is_gone_goes_to_the_root() {
    let mut editor = fixture().editor();
    editor.apply(&new_group(SPARE, None, "Archive"), &context()).unwrap();
    editor.apply(&Change::MoveGroup { uuid: uuid(WORK), parent: uuid(SPARE) }, &context()).unwrap();
    editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()).unwrap();
    editor.apply(&Change::RemoveGroup { uuid: uuid(SPARE) }, &context()).unwrap();
    editor.apply(&Change::RestoreGroup { uuid: uuid(WORK) }, &context()).unwrap();
    assert_eq!(parent_of_group(&editor, WORK), Some(uuid(ROOT)));
}

#[test]
fn a_kdbx_4_0_file_records_no_previous_parent_for_a_group() {
    let fixture = Fixture::with(Kdbx4Writer { minor: 0, ..rich_writer() }, &bin_enabled());
    let mut editor = fixture.editor();
    editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()).unwrap();
    assert_eq!(group_text(&editor, WORK, "PreviousParentGroup"), None);
}

#[test]
fn without_a_bin_a_group_is_deleted_with_a_deleted_object_for_all_it_held() {
    let mut editor = Fixture::with(rich_writer(), &bin_disabled()).editor();
    editor.apply(&new_group(SPARE, Some(WORK), "Inner"), &context()).unwrap();
    editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()).unwrap();
    assert!(editor.group_path(uuid(WORK)).is_none() && editor.entry(uuid(BANK)).is_none());
    let deleted = deleted_uuids(&editor);
    for id in [WORK, BANK, SPARE] {
        assert!(deleted.contains(&uuid(id)), "(deleted objects): expected {id} in {deleted:?}");
    }
}

#[test]
fn the_root_and_the_bin_are_not_removed() {
    let mut editor = fixture().editor();
    for (id, expected) in [(ROOT, "the root group"), (BIN, "empty it instead")] {
        let reason =
            invalid_text(editor.apply(&Change::RemoveGroup { uuid: uuid(id) }, &context()), "x");
        assert!(reason.contains(expected), "{reason}");
    }
}

#[test]
fn a_group_holding_the_recycle_bin_is_refused_and_nothing_changes() {
    // The bin is a group under Work, as a user can arrange it in KeePass.
    let meta = format!(
        "<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{}</RecycleBinUUID>",
        b64(SPARE)
    );
    let mut editor = Fixture::with(rich_writer(), &meta).editor();
    editor.apply(&new_group(SPARE, Some(WORK), "Bin under Work"), &context()).unwrap();
    assert_eq!(editor.recycle_bin_group(), Some(uuid(SPARE)), "(setup): expected the new bin");
    let before = editor.root.clone();
    let deleted_before = deleted_uuids(&editor);
    let reason = invalid_text(
        editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()),
        "removing the group that holds the bin",
    );
    assert!(
        reason.contains("holds the recycle bin"),
        "(refusal): expected it to name the bin inside | received: {reason}"
    );
    assert!(editor.root == before, "(refused removal): expected the document unchanged");
    assert!(group(&editor, WORK).is_some(), "(Work): expected it still in the tree");
    assert_eq!(deleted_uuids(&editor), deleted_before, "(deleted objects): expected no new one");
}

#[test]
fn emptying_the_bin_deletes_what_it_holds_and_records_each_deletion() {
    let mut editor = fixture().editor();
    editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()).unwrap();
    assert_eq!(editor.apply(&Change::EmptyRecycleBin, &context()).unwrap(), Applied::Changed);
    assert!(editor.entry(uuid(OLD)).is_none() && editor.group_path(uuid(WORK)).is_none());
    assert!(editor.group_path(uuid(BIN)).is_some(), "(bin group): expected it kept");
    let deleted = deleted_uuids(&editor);
    for id in [OLD, WORK, BANK] {
        assert!(deleted.contains(&uuid(id)), "(deleted objects): expected {id} in {deleted:?}");
    }
    assert_eq!(editor.apply(&Change::EmptyRecycleBin, &context()).unwrap(), Applied::Unchanged);
}

/// Regression: another client that merges the file deletes whatever has a recorded
/// identifier, so a deletion that recorded one still in use would take what was kept.
#[test]
fn a_deletion_does_not_record_an_id_that_something_kept_still_has() {
    let bin_on = bin_enabled();
    let bin_off = bin_disabled();
    for (case, meta, change, kept, shared, recorded) in [
        ("a folder", &bin_off, Change::RemoveGroup { uuid: uuid(WORK) }, MAIL, BANK, Some(WORK)),
        ("the bin", &bin_on, Change::EmptyRecycleBin, MAIL, OLD, None),
        // An entry of an identifier another entry has is not removed; a group may have it.
        ("an entry", &bin_off, Change::Remove { uuid: uuid(BANK) }, BIN, BANK, None),
    ] {
        let mut editor = Fixture::with(rich_writer(), meta).editor();
        set_id(&mut editor, kept, &b64(shared));
        assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed, "({case})");
        // The file has one record already.
        let expected: Vec<Uuid> = [0x66].into_iter().chain(recorded).map(uuid).collect();
        assert_eq!(
            deleted_uuids(&editor),
            expected,
            "({case}): expected the identifier something kept still has left out"
        );
    }
}

// ----- history -----

#[test]
fn restoring_a_history_item_keeps_the_current_state_in_the_history() {
    let mut editor = fixture().editor();
    let change = Change::RestoreHistory { uuid: uuid(MAIL), index: 0 };
    assert_eq!(editor.apply(&change, &context()).unwrap(), Applied::Changed);
    assert_eq!(string_of(&editor, MAIL, "Title").unwrap().0, "Mail v1");
    assert_eq!(string_of(&editor, MAIL, "Password").unwrap().0, "pw-1");
    let titles: Vec<String> =
        editor.history_of(uuid(MAIL)).into_iter().map(|(title, _)| title).collect();
    assert_eq!(titles, ["Mail v1", "Mail v2", "Mail"], "(history after a restore)");
    assert_eq!(times_text(&editor, MAIL, "LastModificationTime"), Some(stamp(NOW)));
    assert_eq!(times_text(&editor, MAIL, "CreationTime"), Some(stamp(CREATED)));
    assert_eq!(editor.entry_uuids().iter().filter(|id| **id == uuid(MAIL)).count(), 1);
    assert!(matches!(
        editor.apply(&Change::RestoreHistory { uuid: uuid(MAIL), index: 9 }, &context()),
        Err(EditError::NotFound(reason)) if reason.contains("expected an item index below 3")
    ));
}

#[test]
fn history_items_are_removed_one_at_a_time_or_all_at_once() {
    let mut editor = fixture().editor();
    let one = Change::RemoveHistory { uuid: uuid(MAIL), index: Some(0) };
    assert_eq!(editor.apply(&one, &context()).unwrap(), Applied::Changed);
    let titles: Vec<String> =
        editor.history_of(uuid(MAIL)).into_iter().map(|(title, _)| title).collect();
    assert_eq!(titles, ["Mail v2"]);
    let all = Change::RemoveHistory { uuid: uuid(MAIL), index: None };
    assert_eq!(editor.apply(&all, &context()).unwrap(), Applied::Changed);
    assert!(editor.history_of(uuid(MAIL)).is_empty());
    assert_eq!(editor.apply(&all, &context()).unwrap(), Applied::Unchanged);
    assert!(matches!(editor.apply(&one, &context()), Err(EditError::NotFound(_))));
}

fn string_difference(key: &str) -> Difference {
    Difference::String(key.to_owned())
}

#[test]
fn a_history_item_names_each_field_that_differs_from_the_entry_and_none_of_their_values() {
    let editor = fixture().editor();

    let history = editor.history_differences(uuid(MAIL));

    assert_eq!(history.len(), 2, "(history items of Mail): expected two | received: {history:?}");
    // The oldest item only has a title and a password: it differs in those, and lacks the
    // user name, the notes, both custom strings and both attachments the entry has.
    let expected = vec![
        string_difference("Title"),
        string_difference("UserName"),
        string_difference("Password"),
        string_difference("Notes"),
        string_difference("Pin"),
        string_difference("Plain"),
        Difference::Attachment("a.txt".into()),
        Difference::Attachment("b.txt".into()),
    ];
    assert_eq!(history[0].differs, expected, "(oldest item): names in the entry's order");
    assert_eq!(history[1].differs, expected, "(second item)");
    assert_eq!(history[0].modified, Some(CREATED));
    let printed = format!("{history:?}");
    for value in ["pw-1", "pw-2", "mail-pw", "1234", "a note"] {
        assert!(
            !printed.contains(value),
            "(differences printed): expected no value | received: {value} in {printed}"
        );
    }
    assert!(editor.history_differences(uuid(BANK)).is_empty(), "(entry without history)");
    assert!(editor.history_differences(uuid(0x55)).is_empty(), "(entry that is not there)");
}

#[test]
fn a_history_item_that_the_last_edit_pushed_differs_only_in_what_the_edit_changed() {
    let mut editor = fixture().editor();
    editor.apply(&password_edit("changed-pw"), &context()).unwrap();

    let history = editor.history_differences(uuid(MAIL));

    assert_eq!(history.len(), 3);
    assert_eq!(
        history[2].differs,
        vec![string_difference("Password")],
        "(item pushed by the edit): expected the password alone"
    );
    assert_eq!(history[2].modified, Some(CREATED));
}

#[test]
fn a_restored_item_differs_in_nothing_and_the_replaced_state_in_what_it_had() {
    let mut editor = fixture().editor();
    editor.apply(&Change::RestoreHistory { uuid: uuid(MAIL), index: 0 }, &context()).unwrap();

    let history = editor.history_differences(uuid(MAIL));

    assert_eq!(history.len(), 3);
    assert!(
        history[0].differs.is_empty(),
        "(restored item): expected nothing to differ | received: {:?}",
        history[0].differs
    );
    assert!(
        history[2].differs.contains(&string_difference("Password")),
        "(state the restore replaced): expected the password to differ | received: {:?}",
        history[2].differs
    );
}

#[test]
fn a_string_that_differs_only_in_protection_is_named() {
    let mut editor = fixture().editor();
    let unprotect_pin = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            set_fields: vec![NewField::new("Pin", "1234").protected(false)],
            ..EntryEdit::default()
        },
    };
    editor.apply(&unprotect_pin, &context()).unwrap();

    let history = editor.history_differences(uuid(MAIL));

    assert_eq!(
        history[2].differs,
        vec![string_difference("Pin")],
        "(item with the same PIN text, protected): expected the PIN alone"
    );
}

#[test]
fn tags_and_attachments_that_differ_are_named() {
    let mut editor = fixture().editor();
    let change = Change::Edit {
        uuid: uuid(MAIL),
        edit: EntryEdit {
            tags: Some(vec!["work".into()]),
            remove_attachments: vec!["a.txt".into()],
            ..EntryEdit::default()
        },
    };
    editor.apply(&change, &context()).unwrap();

    let history = editor.history_differences(uuid(MAIL));

    assert_eq!(
        history[2].differs,
        vec![Difference::Attachment("a.txt".into()), Difference::Tags],
        "(item before the tags and attachment changed)"
    );
}

#[test]
fn a_difference_outside_the_strings_is_named_as_something_else() {
    let mut editor = fixture().editor();
    editor.apply(&note_edit(MAIL, "changed"), &context()).unwrap();
    editor.apply(&note_edit(MAIL, "a note"), &context()).unwrap();
    assert!(
        editor.history_differences(uuid(MAIL))[2].differs.is_empty(),
        "(item equal to the entry again): expected no difference"
    );
    let path = editor.entry_path(uuid(MAIL)).unwrap();
    editor.element_at_mut(&path).unwrap().set_child_text("IconID", "9");

    let history = editor.history_differences(uuid(MAIL));

    assert_eq!(
        history[2].differs,
        vec![Difference::Other],
        "(item that differs from the entry in its icon alone)"
    );
}

// ----- over another client's save -----

/// The file as read, and the file another client saved since with `other` applied.
fn base_and_other(meta: &str, other: &[Change]) -> (Editor, Editor) {
    let base = Fixture::with(rich_writer(), meta).editor();
    let mut theirs = base.clone();
    for change in other {
        theirs.apply(change, &Context { now: NOW - 10, spare_uuid: uuid(0x98) }).unwrap();
    }
    (base, theirs)
}

#[test]
fn a_rename_on_both_sides_is_a_conflict_unless_both_chose_the_same_name() {
    let (base, mut theirs) = base_and_other(&bin_enabled(), &[rename(WORK, "Theirs")]);
    let reason =
        conflict_text(theirs.clone().apply_over(&base, &rename(WORK, "Mine"), &context()), "x");
    assert!(reason.contains("the name another program changed"), "{reason}");
    assert_eq!(
        theirs.apply_over(&base, &rename(WORK, "Theirs"), &context()).unwrap(),
        Applied::Unchanged
    );
    // Notes changed by them do not stand in the way of a rename.
    let notes = Change::EditGroup {
        uuid: uuid(WORK),
        edit: GroupEdit { notes: Some("theirs".into()), ..GroupEdit::default() },
    };
    let (base, mut theirs) = base_and_other(&bin_enabled(), &[notes]);
    theirs.apply_over(&base, &rename(WORK, "Mine"), &context()).unwrap();
    assert_eq!(group_text(&theirs, WORK, "Name").as_deref(), Some("Mine"));
    assert_eq!(group_text(&theirs, WORK, "Notes").as_deref(), Some("theirs"));
}

#[test]
fn moving_a_group_they_removed_or_into_one_they_removed_is_a_conflict() {
    let remove_work = Change::RemoveGroup { uuid: uuid(WORK) };
    let (base, theirs) = base_and_other(&bin_enabled(), std::slice::from_ref(&remove_work));
    let reason = conflict_text(
        theirs.clone().apply_over(
            &base,
            &Change::MoveGroup { uuid: uuid(WORK), parent: uuid(ROOT) },
            &context(),
        ),
        "move of a binned group",
    );
    assert_eq!(
        reason,
        format!(
            "(group {}): expected it outside the recycle bin as when the file was read | \
             received: a group another program moved to the recycle bin since",
            uuid(WORK)
        )
    );
    let reason = conflict_text(
        theirs.clone().apply_over(
            &base,
            &Change::MoveEntry { uuid: uuid(MAIL), group: uuid(WORK) },
            &context(),
        ),
        "move into a binned group",
    );
    assert!(reason.contains("(group "), "{reason}");

    let (base, theirs) = base_and_other(&bin_disabled(), &[remove_work]);
    let reason = conflict_text(
        theirs.clone().apply_over(&base, &rename(WORK, "Mine"), &context()),
        "rename of a deleted group",
    );
    assert!(reason.contains("another program deleted it"), "{reason}");
}

#[test]
fn any_change_to_an_entry_they_deleted_for_good_says_it_is_gone() {
    let (base, theirs) = base_and_other(&bin_disabled(), &[Change::Remove { uuid: uuid(MAIL) }]);
    let changes = [
        password_edit("mine"),
        Change::Remove { uuid: uuid(MAIL) },
        Change::MoveEntry { uuid: uuid(MAIL), group: uuid(WORK) },
        Change::RestoreHistory { uuid: uuid(MAIL), index: 0 },
        Change::RemoveHistory { uuid: uuid(MAIL), index: None },
    ];
    for change in changes {
        let reason =
            conflict_text(theirs.clone().apply_over(&base, &change, &context()), "deleted entry");
        assert_eq!(
            reason,
            format!(
                "(entry {}): expected it in the file as it is now | received: no such entry; \
                 another program deleted it after the file was read",
                uuid(MAIL)
            ),
            "{change:?}"
        );
    }
}

#[test]
fn a_move_that_their_move_turns_into_a_cycle_is_a_conflict() {
    let mut base = fixture().editor();
    base.apply(&new_group(SPARE, None, "Archive"), &context()).unwrap();
    let mut theirs = base.clone();
    theirs.apply(&Change::MoveGroup { uuid: uuid(SPARE), parent: uuid(WORK) }, &context()).unwrap();
    let reason = conflict_text(
        theirs.apply_over(
            &base,
            &Change::MoveGroup { uuid: uuid(WORK), parent: uuid(SPARE) },
            &context(),
        ),
        "cycle",
    );
    assert!(reason.contains("moved under it since"), "{reason}");
}

#[test]
fn a_move_of_what_they_moved_elsewhere_is_a_conflict() {
    let mut base = fixture().editor();
    base.apply(&new_group(SPARE, None, "Archive"), &context()).unwrap();
    base.apply(&new_group(OTHER, None, "Elsewhere"), &context()).unwrap();
    let mut theirs = base.clone();
    theirs.apply(&Change::MoveEntry { uuid: uuid(BANK), group: uuid(OTHER) }, &context()).unwrap();
    let reason = conflict_text(
        theirs.clone().apply_over(
            &base,
            &Change::MoveEntry { uuid: uuid(BANK), group: uuid(SPARE) },
            &context(),
        ),
        "entry moved on both sides",
    );
    assert!(reason.contains("another program moved since"), "{reason}");
    // The same move on both sides is no conflict.
    let same = Change::MoveEntry { uuid: uuid(BANK), group: uuid(OTHER) };
    assert_eq!(theirs.apply_over(&base, &same, &context()).unwrap(), Applied::Unchanged);
}

#[test]
fn deleting_a_group_for_good_is_refused_when_they_changed_what_is_in_it() {
    let added = Change::Add(NewEntry {
        uuid: uuid(OTHER),
        group: Some(uuid(WORK)),
        fields: vec![NewField::new("Title", "theirs")],
        tags: Vec::new(),
        attachments: Vec::new(),
        history: Vec::new(),
    });
    let (base, theirs) = base_and_other(&bin_disabled(), &[added]);
    let remove = Change::RemoveGroup { uuid: uuid(WORK) };
    let reason = conflict_text(theirs.clone().apply_over(&base, &remove, &context()), "for good");
    assert!(reason.contains("expected what is in it to be as it was"), "{reason}");
    // A move to the bin can be undone, so their entry does not stand in the way.
    let (base, mut theirs) = base_and_other(
        &bin_enabled(),
        &[Change::Add(NewEntry {
            uuid: uuid(OTHER),
            group: Some(uuid(WORK)),
            fields: Vec::new(),
            tags: Vec::new(),
            attachments: Vec::new(),
            history: Vec::new(),
        })],
    );
    theirs.apply_over(&base, &remove, &context()).unwrap();
}

/// Writes `id` as the identifier of the group or entry `of`; the empty text for none.
fn set_id(editor: &mut Editor, of: u8, id: &str) {
    let path = editor.entry_path(uuid(of)).or_else(|| editor.group_path(uuid(of))).unwrap();
    editor.element_at_mut(&path).unwrap().set_child_text("UUID", id);
}

/// Regression: what a delete for good takes was compared by identifier, so a group or entry
/// without one was left out, and of two with the same one only the last was looked at.
#[test]
fn a_delete_for_good_sees_changes_in_children_without_an_id_or_with_a_shared_one() {
    const INNER: u8 = 0x42;
    const LAST: u8 = 0x43;
    const TWIN: u8 = 0x44;
    let titled = |id: u8, group: u8| {
        Change::Add(NewEntry {
            uuid: uuid(id),
            group: Some(uuid(group)),
            fields: vec![NewField::new("Title", "read")],
            tags: Vec::new(),
            attachments: Vec::new(),
            history: Vec::new(),
        })
    };
    let changed = |id: u8| Change::Edit {
        uuid: uuid(id),
        edit: EntryEdit {
            set_fields: vec![NewField::new("Title", "theirs")],
            ..EntryEdit::default()
        },
    };
    for (case, target, id, change) in [
        ("an entry without an id", OTHER, String::new(), changed(OTHER)),
        ("the first of two entries of one id", OTHER, b64(LAST), changed(OTHER)),
        ("an entry in a group without an id", SPARE, String::new(), changed(INNER)),
        ("the first of two groups of one id", SPARE, b64(TWIN), rename(SPARE, "theirs")),
    ] {
        let mut base = Fixture::with(rich_writer(), &bin_disabled()).editor();
        for add in [
            titled(OTHER, WORK),
            titled(LAST, WORK),
            new_group(SPARE, Some(WORK), "inner"),
            new_group(TWIN, Some(WORK), "twin"),
            titled(INNER, SPARE),
        ] {
            base.apply(&add, &context()).unwrap();
        }
        let mut theirs = base.clone();
        theirs.apply(&change, &context()).unwrap();
        // The identifiers last: a change finds what it names by them.
        set_id(&mut base, target, &id);
        set_id(&mut theirs, target, &id);

        let key = [1; 32];
        let (read, now) =
            (base.group_digest(uuid(WORK), &key), theirs.group_digest(uuid(WORK), &key));
        let remove = Change::RemoveGroup { uuid: uuid(WORK) };
        let received = theirs.apply_over(&base, &remove, &context());
        assert!(
            read != now && matches!(received, Err(EditError::Conflict(_))),
            "({case}): expected another digest and a conflict | received: {} digest, {received:?}",
            if read == now { "the same" } else { "another" }
        );
    }
}

/// Regression: a change of a group whose identifier another has landed on the first one.
#[test]
fn a_group_without_an_id_of_its_own_is_not_changed_and_receives_nothing() {
    for (case, id, received) in [
        ("a shared id", uuid(WORK), "received: one that 2 groups have"),
        ("the nil id", uuid(0), "received: none"),
    ] {
        let mut editor = fixture().editor();
        editor.apply(&new_group(SPARE, None, "Spare"), &context()).unwrap();
        editor.apply(&new_group(OTHER, None, "Other"), &context()).unwrap();
        set_id(&mut editor, SPARE, &uuid_text(id));
        let refusal = editor
            .groups()
            .into_iter()
            .find(|group| group.name == "Spare")
            .and_then(|group| group.change_refusal);
        assert!(refusal.is_some_and(|reason| reason.contains(received)), "({case}): listed");
        let before = editor.clone();
        for change in [
            Change::EditGroup {
                uuid: id,
                edit: GroupEdit { name: Some("New".into()), ..GroupEdit::default() },
            },
            Change::MoveGroup { uuid: id, parent: uuid(OTHER) },
            Change::RemoveGroup { uuid: id },
            Change::RestoreGroup { uuid: id },
            Change::MoveGroup { uuid: uuid(OTHER), parent: id },
            Change::MoveEntry { uuid: uuid(MAIL), group: id },
            Change::AddGroup(NewGroup {
                uuid: uuid(0x42),
                parent: Some(id),
                name: "New".into(),
                notes: String::new(),
                icon: None,
            }),
        ] {
            let reason = invalid_text(editor.apply(&change, &context()), case);
            assert!(reason.contains(received), "({case}, {change:?}): {reason}");
            assert!(editor.root == before.root, "({case}, {change:?}): expected no change made");
        }
    }
}

/// Regression: the list left out a group without an identifier and everything under it, so a
/// removal of the group above took them unsaid.
#[test]
fn a_group_without_an_id_is_listed_with_what_it_holds_and_goes_with_the_group_above() {
    for id in [String::new(), b64(BIN)] {
        let mut editor = Fixture::with(rich_writer(), &bin_disabled()).editor();
        editor.apply(&new_group(SPARE, Some(WORK), "Inner"), &context()).unwrap();
        editor.apply(&new_group(OTHER, Some(SPARE), "Deeper"), &context()).unwrap();
        set_id(&mut editor, SPARE, &id);
        let paths: Vec<String> =
            editor.groups().into_iter().map(|group| group.path.join("/")).collect();
        for path in ["Work/Inner", "Work/Inner/Deeper"] {
            assert!(paths.iter().any(|listed| listed == path), "({id:?}, {path}): {paths:?}");
        }
        editor.apply(&Change::RemoveGroup { uuid: uuid(WORK) }, &context()).unwrap();
        let left: Vec<String> = editor.groups().into_iter().map(|group| group.name).collect();
        assert!(!left.iter().any(|name| name == "Deeper"), "({id:?}): received {left:?}");
        assert!(editor.group_path(uuid(BIN)).is_some(), "({id:?}): expected the bin kept");
        let deleted = deleted_uuids(&editor);
        assert!(!deleted.contains(&uuid(BIN)) && !deleted.contains(&uuid(0)), "{deleted:?}");
    }
}

/// Regression: a root group of all zeros, which names it alone, refused every new item.
#[test]
fn a_root_group_of_the_nil_id_takes_changes_unless_another_group_has_it() {
    let mut editor = fixture().editor();
    editor.element_at_mut(&[]).unwrap().set_child_text("UUID", &uuid_text(uuid(0)));
    editor.apply(&new_group(SPARE, Some(0), "Spare"), &context()).unwrap();
    let to_root = Change::MoveEntry { uuid: uuid(BANK), group: uuid(0) };
    assert_eq!(editor.apply(&to_root, &context()).unwrap(), Applied::Changed);

    set_id(&mut editor, SPARE, "");
    let back = Change::MoveEntry { uuid: uuid(BANK), group: uuid(WORK) };
    editor.apply(&back, &context()).unwrap();
    let reason = invalid_text(editor.apply(&to_root, &context()), "two groups of the nil id");
    assert!(reason.contains("received: none"), "{reason}");
}

/// A bin that shares its identifier is not emptied: which group the user saw is unknown.
#[test]
fn a_recycle_bin_of_a_shared_id_is_not_emptied() {
    let mut editor = fixture().editor();
    editor.apply(&new_group(SPARE, None, "Spare"), &context()).unwrap();
    set_id(&mut editor, SPARE, &b64(BIN));
    let reason = invalid_text(editor.apply(&Change::EmptyRecycleBin, &context()), "shared bin");
    assert!(reason.contains("received: one that 2 groups have"), "{reason}");
    assert_eq!(
        editor.recycle_bin_digest(&[1; 32]),
        Err(EditError::Invalid(reason)),
        "(digest before the dialog): expected the same refusal"
    );
}

/// Regression: a removal approved as a move to the recycle bin deleted the entry or group
/// for good when another program had turned the bin off and saved since.
#[test]
fn a_removal_is_a_conflict_when_they_turned_the_recycle_bin_on_or_off() {
    for (meta, turned_on) in [(bin_enabled(), false), (bin_disabled(), true)] {
        let switch = Change::EditSettings(SettingsEdit {
            recycle_bin: Some(turned_on),
            ..SettingsEdit::default()
        });
        let (base, theirs) = base_and_other(&meta, &[switch]);
        for remove in
            [Change::Remove { uuid: uuid(BANK) }, Change::RemoveGroup { uuid: uuid(WORK) }]
        {
            let mut theirs = theirs.clone();
            let what = format!("{remove:?}, bin turned on: {turned_on}");
            let reason = conflict_text(theirs.apply_over(&base, &remove, &context()), &what);
            let received = if turned_on { "received: on" } else { "received: off" };
            assert!(reason.contains(received), "({what}): expected {received} | {reason}");
            assert!(theirs.entry(uuid(BANK)).is_some(), "({what}): expected the entry kept");
        }
    }
}

#[test]
fn emptying_a_bin_that_holds_what_the_user_did_not_see_is_a_conflict() {
    let (base, theirs) = base_and_other(&bin_enabled(), &[Change::Remove { uuid: uuid(MAIL) }]);
    let reason = conflict_text(
        theirs.clone().apply_over(&base, &Change::EmptyRecycleBin, &context()),
        "bin with their entry",
    );
    assert!(reason.contains("(recycle bin)"), "{reason}");
    let (base, mut theirs) = base_and_other(&bin_enabled(), &[password_edit("theirs")]);
    assert_eq!(
        theirs.apply_over(&base, &Change::EmptyRecycleBin, &context()).unwrap(),
        Applied::Changed
    );
}

#[test]
fn a_history_change_over_their_change_to_the_entry_or_its_history_is_a_conflict() {
    let (base, theirs) = base_and_other(&bin_enabled(), &[password_edit("theirs")]);
    let restore = Change::RestoreHistory { uuid: uuid(MAIL), index: 0 };
    let reason = conflict_text(theirs.clone().apply_over(&base, &restore, &context()), "restore");
    assert!(reason.contains("repeat the restore"), "{reason}");

    let drop_first = Change::RemoveHistory { uuid: uuid(MAIL), index: Some(0) };
    let (base, theirs) = base_and_other(&bin_enabled(), std::slice::from_ref(&drop_first));
    let reason =
        conflict_text(theirs.clone().apply_over(&base, &drop_first, &context()), "remove item");
    assert!(reason.contains("(history of entry"), "{reason}");
}

#[test]
fn removing_a_whole_history_they_changed_is_a_conflict() {
    let drop_all = Change::RemoveHistory { uuid: uuid(MAIL), index: None };
    // Their edit added an item the user never saw; their removal took one away.
    for (theirs_did, what) in [
        (password_edit("theirs"), "their edit added an item"),
        (Change::RemoveHistory { uuid: uuid(MAIL), index: Some(0) }, "they removed an item"),
    ] {
        let (base, mut theirs) = base_and_other(&bin_enabled(), &[theirs_did]);
        let before = history_items(&theirs, MAIL).len();
        let reason = conflict_text(theirs.apply_over(&base, &drop_all, &context()), what);
        assert!(reason.contains("(history of entry"), "({what}): {reason}");
        assert_eq!(history_items(&theirs, MAIL).len(), before, "({what}): expected it kept");
    }
    // A change elsewhere leaves the history as the user saw it.
    let (base, mut theirs) = base_and_other(&bin_enabled(), &[rename(WORK, "Theirs")]);
    assert_eq!(theirs.apply_over(&base, &drop_all, &context()).unwrap(), Applied::Changed);
    assert!(history_items(&theirs, MAIL).is_empty());
}

#[test]
fn group_changes_survive_a_save() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    for change in [
        new_group(SPARE, Some(WORK), "Inner"),
        rename(WORK, "Office"),
        Change::MoveEntry { uuid: uuid(MAIL), group: uuid(SPARE) },
        Change::RemoveGroup { uuid: uuid(SPARE) },
        Change::RemoveHistory { uuid: uuid(MAIL), index: Some(0) },
    ] {
        editor.apply(&change, &context()).unwrap();
    }
    let database = read_database(&save(&editor, &fixture.key, 3).bytes, &fixture.key);
    assert_eq!(path_names(&database, MAIL), ["Recycle Bin", "Inner"]);
    assert_eq!(path_names(&database, BANK), ["Office"]);
}

// ----- nesting a reader opens -----

/// The identifier of group `level` of chain `chain`, as many as a test needs.
fn chain_uuid(chain: u8, level: u16) -> Uuid {
    let [high, low] = level.to_be_bytes();
    Uuid::from_bytes([0xC0, chain, high, low, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
}

/// Adds `length` groups, each under the one before, the first under the root.
fn add_chain(editor: &mut Editor, chain: u8, length: u16) {
    for level in 0..length {
        let parent = level.checked_sub(1).map(|above| chain_uuid(chain, above));
        let change = Change::AddGroup(NewGroup {
            uuid: chain_uuid(chain, level),
            parent,
            name: format!("{chain}-{level}"),
            notes: String::new(),
            icon: None,
        });
        editor.apply(&change, &context()).unwrap();
    }
}

#[test]
fn an_add_or_move_that_nests_deeper_than_a_reader_opens_is_refused() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    // KeePassFile > Root > Group root, then 251 groups each with Times > its leaf: 256 levels.
    add_chain(&mut editor, 1, 251);
    let one_more = Change::AddGroup(NewGroup {
        uuid: uuid(SPARE),
        parent: Some(chain_uuid(1, 250)),
        name: "too deep".into(),
        notes: String::new(),
        icon: None,
    });
    let reason = invalid_text(editor.apply(&one_more, &context()), "add past the cap");
    assert!(reason.contains("expected XML nesting of at most 256 levels"), "{reason}");
    assert!(reason.contains("received: 257"), "{reason}");
    assert!(editor.group_path(uuid(SPARE)).is_none(), "(refused add): expected no group");
    open_saved(&save(&editor, &fixture.key, 1));

    // Two chains of 130 that each open, one moved under the other.
    let mut editor = fixture.editor();
    add_chain(&mut editor, 2, 130);
    add_chain(&mut editor, 3, 130);
    let under = Change::MoveGroup { uuid: chain_uuid(3, 0), parent: chain_uuid(2, 129) };
    let reason = invalid_text(editor.apply(&under, &context()), "move past the cap");
    assert!(reason.contains("expected XML nesting of at most 256 levels"), "{reason}");
    assert_eq!(
        editor.groups().into_iter().find(|group| group.uuid == chain_uuid(3, 0)).unwrap().parent,
        Some(uuid(ROOT)),
        "(refused move): expected the group where it was"
    );
    // An entry with history moved to the bottom of a full chain.
    let mut editor = fixture.editor();
    add_chain(&mut editor, 4, 251);
    let entry = Change::MoveEntry { uuid: uuid(MAIL), group: chain_uuid(4, 250) };
    let reason = invalid_text(editor.apply(&entry, &context()), "entry past the cap");
    assert!(reason.contains("expected XML nesting of at most 256 levels"), "{reason}");
    assert_eq!(editor.group_of(uuid(MAIL)), Some(uuid(ROOT)));
}

#[test]
fn a_save_of_a_document_nested_deeper_than_a_reader_opens_is_refused() {
    let fixture = fixture();
    let mut editor = fixture.editor();
    let mut deep = Element::leaf("Deepest", "x");
    for _ in 0..260 {
        let mut above = Element::new("Unknown");
        above.push(deep);
        deep = above;
    }
    editor.element_at_mut(&[]).unwrap().push(deep);
    let mut fill = SequentialFill::new(1);
    let error = editor
        .save(&fixture.key, &TransformLimits::HARD, &mut |buffer| fill.fill(buffer))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "(XML element depth of the document): expected at most 256 | received: 264"
    );
    assert!(fill.lengths.is_empty(), "(refused save): expected no random bytes drawn");
}

// ----- a bin that is not one -----

#[test]
fn a_bin_named_as_the_root_group_is_no_bin_and_emptying_it_deletes_nothing() {
    let meta = format!(
        "<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{}</RecycleBinUUID>",
        b64(ROOT)
    );
    let fixture = Fixture::with(rich_writer(), &meta);
    let mut editor = fixture.editor();
    assert_eq!(editor.recycle_bin_group(), None, "(bin named as the root): expected no bin");
    assert!(editor.groups().iter().all(|group| !group.in_recycle_bin), "(groups in a bin)");
    assert_eq!(editor.apply(&Change::EmptyRecycleBin, &context()).unwrap(), Applied::Unchanged);
    assert!(editor.entry(uuid(MAIL)).is_some(), "(entry after emptying): expected it kept");
    assert_eq!(
        deleted_uuids(&editor),
        [uuid(0x66)],
        "(deleted objects): expected only the old one"
    );
    // A removal makes a real bin under the root.
    editor.apply(&Change::Remove { uuid: uuid(MAIL) }, &context()).unwrap();
    assert_eq!(editor.recycle_bin_group(), Some(context().spare_uuid));
    assert_eq!(editor.group_of(uuid(MAIL)), Some(context().spare_uuid));

    let database = read_database(&fixture.bytes, &fixture.key);
    assert!(
        database.groups.iter().all(|group| !group.in_recycle_bin)
            && database.entries.iter().all(|entry| !entry.in_recycle_bin),
        "(reader, bin named as the root): expected nothing in a bin"
    );
}

#[test]
fn a_new_bin_whose_spare_identifier_is_taken_is_refused_and_nothing_changes() {
    let fixture = Fixture::with(rich_writer(), "<RecycleBinEnabled>True</RecycleBinEnabled>");
    let mut editor = fixture.editor();
    let taken = Context { now: NOW, spare_uuid: uuid(WORK) };
    for change in [Change::Remove { uuid: uuid(MAIL) }, Change::RemoveGroup { uuid: uuid(WORK) }] {
        let reason = invalid_text(editor.apply(&change, &taken), "spare taken");
        assert!(reason.contains("expected a new identifier for the recycle bin"), "{reason}");
    }
    assert_eq!(editor.group_of(uuid(MAIL)), Some(uuid(ROOT)), "(refused removal)");
    assert_eq!(parent_of_group(&editor, WORK), Some(uuid(ROOT)), "(refused group removal)");
    assert_eq!(editor.recycle_bin_group(), None);
}

// ----- what a history restore compares -----

fn set_entry_icon(editor: &mut Editor, id: u8, icon: &str) {
    let path = editor.entry_path(uuid(id)).unwrap();
    editor.element_at_mut(&path).unwrap().set_child_text("IconID", icon);
}

#[test]
fn a_history_item_that_differs_only_beyond_strings_is_restored() {
    let mut editor = fixture().editor();
    let path = editor.entry_path(uuid(MAIL)).unwrap();
    let entry = editor.element_at_mut(&path).unwrap();
    let mut item = entry.clone();
    item.remove_children("History");
    item.set_child_text("IconID", "9");
    entry.child_mut("History").unwrap().push(item);
    let restore = Change::RestoreHistory { uuid: uuid(MAIL), index: 2 };
    assert_eq!(editor.apply(&restore, &context()).unwrap(), Applied::Changed);
    let icon = editor.entry(uuid(MAIL)).and_then(|entry| entry.child_text("IconID"));
    assert_eq!(icon.as_deref(), Some("9"), "(icon after the restore)");
}

#[test]
fn a_restore_over_their_change_beyond_strings_is_a_conflict() {
    let base = fixture().editor();
    let mut theirs = base.clone();
    set_entry_icon(&mut theirs, MAIL, "9");
    let restore = Change::RestoreHistory { uuid: uuid(MAIL), index: 0 };
    let reason = conflict_text(theirs.apply_over(&base, &restore, &context()), "their icon");
    assert!(reason.contains("repeat the restore"), "{reason}");
    // Their visit, which only changes times, does not stand in the way.
    let mut theirs = base.clone();
    let path = theirs.entry_path(uuid(MAIL)).unwrap();
    touch_modified(theirs.element_at_mut(&path).unwrap(), &stamp(NOW - 5));
    assert_eq!(theirs.apply_over(&base, &restore, &context()).unwrap(), Applied::Changed);
}

#[test]
fn a_comparable_element_names_attachments_by_content_and_drops_what_is_skipped() {
    let mut editor = fixture().editor();
    let before = editor.comparable(editor.entry(uuid(MAIL)).unwrap(), &["Times", "History"]);
    // "b.txt" refers to binary 2, the same bytes as binary 0.
    let path = editor.entry_path(uuid(MAIL)).unwrap();
    let entry = editor.element_at_mut(&path).unwrap();
    for binary in entry.elements_mut().filter(|child| child.name == "Binary") {
        binary.child_mut("Value").unwrap().set_attribute("Ref", "0");
    }
    entry.set_child_text("Times", "changed");
    let after = editor.comparable(editor.entry(uuid(MAIL)).unwrap(), &["Times", "History"]);
    assert!(before == after, "(renumbered attachment, other times): expected equal copies");
    assert!(after.child("Times").is_none() && after.child("History").is_none());
    set_entry_icon(&mut editor, MAIL, "9");
    let iconed = editor.comparable(editor.entry(uuid(MAIL)).unwrap(), &["Times", "History"]);
    assert!(iconed != after, "(other icon): expected different copies");
}
