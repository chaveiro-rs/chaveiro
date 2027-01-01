// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{VaultFieldKind, VaultLogin, VaultLoginChanges, VaultNoteChanges};

use super::*;
use crate::vault::write::tests::{field, names, of_kind, summary};

#[test]
fn a_checkbox_set_to_another_value_or_a_linked_field_set_at_all_is_refused_before_asking() {
    let mut item = crate::vault::tests::login_item("login-1", "GitHub");
    item.custom_fields = vec![
        FieldSummary { name: "admin".into(), kind: FieldKind::Boolean },
        FieldSummary { name: "user".into(), kind: FieldKind::Linked },
    ];
    let set = |field: VaultCustomField| VaultLoginChanges {
        fields: vec![field],
        ..VaultLoginChanges::default()
    };
    let refusal = |changes: VaultLoginChanges| {
        check_changes(&item, Changes::Login(&changes)).map_err(|refusal| refusal.error.message)
    };

    assert_eq!(refusal(set(field("admin", "false", None))), Ok(()));
    assert_eq!(refusal(set(field("admin", "on", Some(false)))), Ok(()));
    assert_eq!(
        refusal(set(field("admin", "on", None))),
        Err("(vault edit \"GitHub\") (field \"admin\"): expected true or false for a \
             checkbox | received: another value"
            .to_owned())
    );
    assert_eq!(
        refusal(set(field("user", "x", None))),
        Err("(vault edit \"GitHub\" field \"user\"): expected a field that holds a value | \
             received: a linked field; change it in the web vault"
            .to_owned())
    );
}

#[test]
fn a_kind_no_write_makes_or_that_disagrees_with_hidden_is_refused_before_asking() {
    let login = |field: VaultCustomField| VaultLogin {
        name: "Mail".into(),
        fields: vec![field],
        ..VaultLogin::default()
    };
    let refusal = |field| {
        check_new_item(&NewItem::Login(&login(field))).map_err(|refusal| refusal.error.message)
    };
    let mut conflicting = of_kind("admin", "true", VaultFieldKind::Boolean);
    conflicting.hidden = Some(true);
    let cases = [
        (
            of_kind("user", "x", VaultFieldKind::Linked),
            "(vault add) (field \"user\"): expected the kind text | hidden | boolean | \
             received: linked",
        ),
        (
            of_kind("date", "x", VaultFieldKind::Other),
            "(vault add) (field \"date\"): expected the kind text | hidden | boolean | \
             received: a kind this version does not know",
        ),
        (
            conflicting,
            "(vault add) (field \"admin\"): expected hidden false with the kind boolean | \
             received: hidden true",
        ),
        (
            of_kind("admin", "s3cret", VaultFieldKind::Boolean),
            "(vault add) (field \"admin\"): expected true or false for a checkbox | \
             received: another value",
        ),
    ];
    for (field, expected) in cases {
        assert_eq!(refusal(field), Err(expected.to_owned()));
    }
    assert_eq!(refusal(of_kind("admin", "false", VaultFieldKind::Boolean)), Ok(()));
}

#[test]
fn every_item_kind_has_words() {
    assert_eq!(item_kind(ItemType::SshKey), "an SSH key");
    assert_eq!(item_kind(ItemType::Unknown(9)), "an item of type 9");
    let words =
        |list: &[&str]| join_or(&list.iter().map(|word| (*word).to_owned()).collect::<Vec<_>>());
    assert_eq!(words(&["a"]), "a");
    assert_eq!(words(&["a", "b"]), "a or b");
    assert_eq!(words(&["a", "b", "c"]), "a, b or c");
}

#[test]
fn a_field_order_that_misfits_or_changes_nothing_is_refused_before_asking() {
    let mut item = crate::vault::tests::login_item("note-1", "Router");
    item.item_type = ItemType::SecureNote;
    item.custom_fields = vec![
        summary("team", FieldKind::Text),
        summary("site", FieldKind::Hidden),
        summary("user", FieldKind::Linked),
    ];
    let refusal = |changes: VaultNoteChanges| {
        check_changes(&item, Changes::Note(&changes))
            .map_err(|refusal| (refusal.reason, refusal.error.message))
    };
    let ordered = |order: &[&str]| VaultNoteChanges {
        field_order: Some(names(order)),
        ..VaultNoteChanges::default()
    };

    assert_eq!(refusal(ordered(&["user", "site", "team"])), Ok(()));
    assert_eq!(
        refusal(ordered(&["site", "team"])),
        Err((
            "invalid-item",
            "(vault edit \"Router\"): expected the names of the custom fields after the \
             edit, each once, in their new order: \"team\", \"site\", \"user\" | received: \
             \"site\", \"team\""
                .to_owned()
        ))
    );
    assert_eq!(
        refusal(ordered(&["team", "site", "user"])),
        Err((
            "nothing-to-change",
            "(vault edit \"Router\"): expected at least one field to change | received: \
             the custom fields in the order they have"
                .to_owned()
        ))
    );
    // The same order beside another change is no refusal: the other change is the edit.
    let renamed =
        VaultNoteChanges { name: Some("Modem".into()), ..ordered(&["team", "site", "user"]) };
    assert_eq!(refusal(renamed), Ok(()));
    // The refusals a login edit gets, a note gets too.
    let linked =
        VaultNoteChanges { fields: vec![field("user", "x", None)], ..VaultNoteChanges::default() };
    assert!(
        matches!(refusal(linked), Err(("invalid-item", ref message)) if message.contains("a linked field")),
        "(linked field on a note): expected the login's refusal"
    );
}

/// Fields are addressed by name, so a name two fields share does not say which one to
/// change: removing it took both, and setting it the first. Such an edit is refused
/// before the dialog; an order still places fields of one name among themselves.
#[test]
fn an_edit_of_a_name_two_custom_fields_share_is_refused_before_asking() {
    let mut item = crate::vault::tests::login_item("login-1", "Bank");
    item.custom_fields = vec![
        summary("PIN", FieldKind::Hidden),
        summary("site", FieldKind::Text),
        summary("PIN", FieldKind::Hidden),
        summary("user", FieldKind::Text),
        summary("user", FieldKind::Linked),
    ];
    let refusal = |changes: VaultLoginChanges| {
        check_changes(&item, Changes::Login(&changes))
            .map_err(|refusal| (refusal.reason, refusal.error.message))
    };
    let shared = Err((
        "invalid-item",
        "(vault edit \"Bank\" field \"PIN\"): expected a name one custom field has | \
         received: 2 fields named \"PIN\"; change them in the web vault"
            .to_owned(),
    ));

    let removed =
        VaultLoginChanges { remove_fields: names(&["PIN"]), ..VaultLoginChanges::default() };
    assert_eq!(refusal(removed), shared, "(removal of a shared name)");
    let set = VaultLoginChanges {
        fields: vec![field("PIN", "4321", None)],
        ..VaultLoginChanges::default()
    };
    assert_eq!(refusal(set), shared, "(value of a shared name)");
    // A linked field holds no value, so it shares no name with the one that does.
    let unique = VaultLoginChanges {
        fields: vec![field("user", "ana", None)],
        ..VaultLoginChanges::default()
    };
    assert_eq!(refusal(unique), Ok(()), "(name one field with a value has)");
    let ordered = VaultLoginChanges {
        field_order: Some(names(&["site", "PIN", "PIN", "user", "user"])),
        ..VaultLoginChanges::default()
    };
    assert_eq!(refusal(ordered), Ok(()), "(order of fields that share a name)");
}

/// The write sets the first field of a name that holds a value, so the check must look
/// at that field and not at a linked field of the same name listed before it.
#[test]
fn a_set_of_a_name_a_linked_field_has_before_a_text_field_is_checked_against_the_text_field() {
    let mut item = crate::vault::tests::login_item("login-1", "Bank");
    item.custom_fields = vec![
        summary("user", FieldKind::Linked),
        summary("user", FieldKind::Boolean),
        summary("site", FieldKind::Linked),
        summary("note", FieldKind::Linked),
        summary("note", FieldKind::Text),
    ];
    let refusal = |field: VaultCustomField| {
        let changes = VaultLoginChanges { fields: vec![field], ..VaultLoginChanges::default() };
        check_changes(&item, Changes::Login(&changes)).map_err(|refusal| refusal.error.message)
    };

    assert_eq!(refusal(field("note", "hello", None)), Ok(()), "(text after a linked field)");
    // The checkbox after the linked field is the one the write sets, so its rules apply.
    assert_eq!(refusal(field("user", "true", None)), Ok(()), "(checkbox after a linked field)");
    assert_eq!(
        refusal(field("user", "maybe", None)),
        Err("(vault edit \"Bank\") (field \"user\"): expected true or false for a checkbox | \
             received: another value"
            .to_owned()),
        "(checkbox value after a linked field)"
    );
    // A name only a linked field has still holds no value to set.
    assert_eq!(
        refusal(field("site", "x", None)),
        Err("(vault edit \"Bank\" field \"site\"): expected a field that holds a value | \
             received: a linked field; change it in the web vault"
            .to_owned()),
        "(name only a linked field has)"
    );
}
