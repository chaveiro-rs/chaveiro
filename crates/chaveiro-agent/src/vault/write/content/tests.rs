// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_vault::model::UriMatch;

use super::*;
use crate::vault::write::dialog::new_login_changes;
use crate::vault::write::tests::{ana, field, hidden, named, names, of_kind, summary};

fn github() -> LoginItem {
    LoginItem {
        name: "GitHub".into(),
        username: Some("ana".into()),
        password: Some(Zeroizing::new("hunter2".into())),
        notes: Some(Zeroizing::new("recovery codes in the safe".into())),
        uris: vec![
            LoginUri { uri: Some("https://github.com".into()), match_type: Some(UriMatch::Host) },
            LoginUri { uri: Some("https://gist.github.com".into()), match_type: None },
        ],
        fields: vec![
            CustomField::hidden("pin", Zeroizing::new("1234".into())),
            CustomField::text("team", "infra"),
        ],
        ..LoginItem::default()
    }
}

#[test]
fn an_edit_changes_what_it_sets_and_keeps_the_rest() {
    let changes = VaultLoginChanges {
        username: Some(String::new()),
        password: Some(SecretText::new("correct horse".into())),
        uris: Some(vec!["https://github.com".into(), "https://api.github.com".into()]),
        fields: vec![hidden("team", "platform"), hidden("backup", "5678")],
        remove_fields: vec!["pin".into()],
        favorite: Some(true),
        ..VaultLoginChanges::default()
    };

    let edited = apply_changes(github(), &changes).unwrap();

    assert_eq!(edited.name, "GitHub");
    assert_eq!(edited.username, None, "(empty user name): expected it cleared");
    assert_eq!(edited.password.as_deref().map(String::as_str), Some("correct horse"));
    assert_eq!(
        edited.notes.as_deref().map(String::as_str),
        Some("recovery codes in the safe"),
        "(notes not in the changes): expected them kept"
    );
    assert_eq!(
        edited.uris,
        [
            LoginUri { uri: Some("https://github.com".into()), match_type: Some(UriMatch::Host) },
            LoginUri { uri: Some("https://api.github.com".into()), match_type: None },
        ],
        "(URIs): expected a kept URI to keep how it is matched"
    );
    let fields: Vec<(&str, bool)> = edited
        .fields
        .iter()
        .map(|field| {
            (
                field.name.as_deref().unwrap_or_default(),
                matches!(field.value, CustomValue::Hidden(_)),
            )
        })
        .collect();
    assert_eq!(fields, [("team", true), ("backup", true)]);
    assert!(edited.favorite);
}

/// Regression: `vault edit --field pin=…` on a hidden field turned it into shown text,
/// since the edit replaced the whole field, kind included.
#[test]
fn an_edit_keeps_a_fields_kind_unless_asked_for_another() {
    let mut item = github();
    item.fields.push(CustomField::boolean("admin", false));
    item.fields.insert(
        0,
        CustomField { name: Some("shown-as".into()), value: CustomValue::Linked(Some(100)) },
    );
    let changes = VaultLoginChanges {
        fields: vec![
            field("pin", "9999", None),
            field("admin", "TRUE", None),
            field("team", "platform", Some(true)),
            field("shown-as", "new", None),
        ],
        remove_fields: vec!["shown-as".into()],
        ..VaultLoginChanges::default()
    };

    let edited = apply_changes(item, &changes).unwrap();

    assert_eq!(
        edited.fields,
        [
            // A linked field is neither set nor removed by name, and keeps its place.
            CustomField { name: Some("shown-as".into()), value: CustomValue::Linked(Some(100)) },
            CustomField::hidden("pin", Zeroizing::new("9999".into())),
            CustomField::hidden("team", Zeroizing::new("platform".into())),
            CustomField::boolean("admin", true),
            CustomField::text("shown-as", "new"),
        ]
    );

    let mut item = github();
    item.fields.push(CustomField::boolean("admin", false));
    let not_a_flag =
        VaultLoginChanges { fields: vec![field("admin", "yes", None)], ..Default::default() };
    assert_eq!(
        apply_changes(item.clone(), &not_a_flag).map(drop),
        Err(WriteError::Refused(
            "(field \"admin\"): expected true or false for a checkbox | received: another \
             value"
                .into()
        ))
    );
    // Asked for text, a checkbox becomes text.
    let as_text = VaultLoginChanges {
        fields: vec![field("admin", "yes", Some(false))],
        ..Default::default()
    };
    assert_eq!(apply_changes(item, &as_text).unwrap().fields[2], CustomField::text("admin", "yes"));
}

#[test]
fn an_edit_that_empties_the_name_is_refused() {
    let changes = VaultLoginChanges { name: Some(" ".into()), ..VaultLoginChanges::default() };
    let refused = apply_changes(github(), &changes).map(drop).unwrap_err();
    assert_eq!(
        refused,
        WriteError::Refused("(item name): expected a new name | received: an empty one".into())
    );
}

#[test]
fn a_new_login_takes_its_secrets_and_drops_empty_values() {
    let login = VaultLogin {
        name: "Mail".into(),
        username: Some(String::new()),
        password: Some(SecretText::new("correct horse".into())),
        totp: Some(SecretText::new(String::new())),
        uris: vec!["https://mail.example.com".into(), String::new()],
        fields: vec![VaultCustomField {
            name: "account".into(),
            value: SecretText::new("42".into()),
            hidden: None,
            kind: None,
        }],
        favorite: true,
        ..VaultLogin::default()
    };
    let item = login_of(&login).unwrap();
    assert_eq!(item.username, None);
    assert_eq!(item.password.as_deref().map(String::as_str), Some("correct horse"));
    assert_eq!(item.totp, None);
    assert_eq!(
        item.uris,
        [LoginUri { uri: Some("https://mail.example.com".into()), match_type: None }]
    );
    assert_eq!(item.fields, [CustomField::text("account", "42")]);
    assert!(item.favorite);
}

#[test]
fn a_new_field_takes_the_kind_asked_for_checkbox_included() {
    let login = VaultLogin {
        name: "Mail".into(),
        fields: vec![
            of_kind("team", "infra", VaultFieldKind::Text),
            of_kind("pin", "1234", VaultFieldKind::Hidden),
            of_kind("admin", "TRUE", VaultFieldKind::Boolean),
            // From a client older than kinds.
            field("old", "x", Some(true)),
        ],
        ..VaultLogin::default()
    };
    assert_eq!(
        login_of(&login).unwrap().fields,
        [
            CustomField::text("team", "infra"),
            CustomField::hidden("pin", Zeroizing::new("1234".into())),
            CustomField::boolean("admin", true),
            CustomField::hidden("old", Zeroizing::new("x".into())),
        ]
    );
    assert_eq!(
        new_login_changes(&login)[..3],
        [named("field team"), named("hidden field pin"), named("checkbox admin")]
    );
}

#[test]
fn an_edit_given_a_kind_turns_the_field_into_it() {
    let changes = VaultLoginChanges {
        fields: vec![
            of_kind("pin", "true", VaultFieldKind::Boolean),
            of_kind("team", "platform", VaultFieldKind::Hidden),
        ],
        ..VaultLoginChanges::default()
    };
    let edited = apply_changes(github(), &changes).unwrap();
    assert_eq!(
        edited.fields,
        [
            CustomField::boolean("pin", true),
            CustomField::hidden("team", Zeroizing::new("platform".into())),
        ]
    );
}

#[test]
fn a_new_item_of_every_type_gives_its_name_fields_and_folder() {
    let fields = vec![field("team", "infra", None)];
    let named = |folder: &str| Some(folder.to_owned());
    let login = VaultLogin {
        name: "login".into(),
        fields: fields.clone(),
        folder: named("Work"),
        ..VaultLogin::default()
    };
    let note = VaultNote {
        name: "note".into(),
        fields: fields.clone(),
        folder: named("Work"),
        ..VaultNote::default()
    };
    let card = VaultCard {
        name: "card".into(),
        fields: fields.clone(),
        folder: named("Work"),
        ..VaultCard::default()
    };
    let identity = VaultIdentity {
        name: "identity".into(),
        fields: fields.clone(),
        folder: named(""),
        ..VaultIdentity::default()
    };
    for (item, name, folder) in [
        (NewItem::Login(&login), "login", Some("Work")),
        (NewItem::Note(&note), "note", Some("Work")),
        (NewItem::Card(&card), "card", Some("Work")),
        (NewItem::Identity(&identity), "identity", None),
    ] {
        assert_eq!(item.name(), name);
        assert_eq!(item.fields(), fields, "({name}): its custom fields");
        assert_eq!(item.folder(), folder, "({name}): its folder, none for an empty name");
    }
}

#[test]
fn an_identity_edit_sets_clears_and_keeps_fields() {
    let changes = VaultIdentityChanges {
        identity: VaultIdentityFields {
            city: Some("Porto".into()),
            ssn: Some(SecretText::new(String::new())),
            passport_number: Some(SecretText::new("P1".into())),
            ..VaultIdentityFields::default()
        },
        remove_fields: vec!["team".into()],
        ..VaultIdentityChanges::default()
    };
    let edited = apply_identity_changes(ana(), &changes).unwrap();
    assert_eq!(edited.city.as_deref(), Some("Porto"));
    assert_eq!(edited.ssn, None, "(empty ssn): expected it cleared");
    assert_eq!(edited.passport_number.as_deref().map(String::as_str), Some("P1"));
    assert_eq!(edited.email.as_deref(), Some("ana@example.com"), "(email): expected it kept");
    assert!(edited.fields.is_empty(), "(removed field): received {:?}", edited.fields);
}

#[test]
fn a_card_edit_sets_clears_and_keeps_fields() {
    let card = CardItem {
        name: "Visa".into(),
        brand: Some("Visa".into()),
        number: Some(Zeroizing::new("4111111111111111".into())),
        exp_month: Some("3".into()),
        code: Some(Zeroizing::new("737".into())),
        ..CardItem::default()
    };
    let changes = VaultCardChanges {
        exp_year: Some("2035".into()),
        code: Some(SecretText::new(String::new())),
        brand: Some(String::new()),
        favorite: Some(true),
        ..VaultCardChanges::default()
    };
    let edited = apply_card_changes(card, &changes).unwrap();
    assert_eq!(
        (edited.exp_month.as_deref(), edited.exp_year.as_deref()),
        (Some("3"), Some("2035"))
    );
    assert_eq!((edited.code.is_none(), edited.brand.is_none()), (true, true));
    assert_eq!(edited.number.as_deref().map(String::as_str), Some("4111111111111111"));
    assert!(edited.favorite);
}

#[test]
fn a_note_edit_renames_and_refuses_an_empty_name() {
    let note = NoteItem { name: "Wifi".into(), ..NoteItem::default() };
    let renamed = VaultNoteChanges {
        name: Some("Router".into()),
        notes: Some(SecretText::new("passphrase".into())),
        ..VaultNoteChanges::default()
    };
    let edited = apply_note_changes(note.clone(), &renamed).unwrap();
    assert_eq!(
        (edited.name.as_str(), edited.notes.as_deref().map(String::as_str)),
        ("Router", Some("passphrase"))
    );
    let emptied = VaultNoteChanges { name: Some(" ".into()), ..VaultNoteChanges::default() };
    assert!(matches!(apply_note_changes(note, &emptied), Err(WriteError::Refused(_))));
}

#[test]
fn changes_of_one_type_are_refused_on_an_item_of_another() {
    let changes = VaultCardChanges::default();
    let refused = Changes::Card(&changes).apply(EditableItem::Login(github())).unwrap_err();
    assert_eq!(
        refused,
        WriteError::Refused("(vault edit): expected a card | received: a login".into())
    );
}

#[test]
fn a_named_order_keeps_fields_of_one_name_in_their_order_and_takes_no_misfit() {
    fn name_of(field: &(String, i32)) -> &str {
        &field.0
    }
    let numbered = |list: &[(&str, i32)]| -> Vec<(String, i32)> {
        list.iter().map(|(name, number)| ((*name).to_owned(), *number)).collect()
    };
    let fields = numbered(&[("a", 1), ("b", 2), ("a", 3), ("", 4)]);
    assert_eq!(
        in_named_order(fields.clone(), &names(&["", "a", "b", "a"]), name_of),
        Some(numbered(&[("", 4), ("a", 1), ("b", 2), ("a", 3)])),
        "(two fields named a): expected the first a first"
    );
    for misfit in [&["a", "b", ""][..], &["a", "b", "a", "a"], &["a", "b", "c", ""]] {
        assert_eq!(
            in_named_order(fields.clone(), &names(misfit), name_of),
            None,
            "(order {misfit:?}): expected none for an order that does not name each once"
        );
    }
}

#[test]
fn names_after_an_edit_follow_how_the_edit_sets_and_removes() {
    let listed = [
        summary("shown-as", FieldKind::Linked),
        summary("pin", FieldKind::Hidden),
        summary("team", FieldKind::Text),
        summary("pin", FieldKind::Text),
    ];
    // A removed name takes both pins but not the linked field; a set name the item has
    // stays in place; a new one goes last.
    assert_eq!(
        names_after_edit(
            &listed,
            &[field("team", "x", None), field("new", "y", None)],
            &names(&["pin", "shown-as"])
        ),
        ["shown-as", "team", "new"]
    );
    // A set name only a linked field has is a new field.
    assert_eq!(
        names_after_edit(&listed[..1], &[field("shown-as", "z", None)], &[]),
        ["shown-as", "shown-as"]
    );
}

/// The same fields, the same rules and the same dialog for every type: a card stands in
/// for the three that share the item form.
#[test]
fn a_card_edit_sets_removes_and_reorders_custom_fields_as_a_login_edit_does() {
    let card = CardItem {
        name: "Visa".into(),
        fields: vec![
            CustomField::hidden("PIN", Zeroizing::new("1234".into())),
            CustomField::text("bank", "Example Bank"),
            CustomField::boolean("virtual", false),
            CustomField::text("old", "x"),
        ],
        ..CardItem::default()
    };
    let changes = VaultCardChanges {
        fields: vec![field("PIN", "4321", None), field("virtual", "true", None), {
            VaultCustomField { kind: Some(VaultFieldKind::Boolean), ..field("ok", "false", None) }
        }],
        remove_fields: vec!["old".into()],
        field_order: Some(names(&["ok", "virtual", "PIN", "bank"])),
        ..VaultCardChanges::default()
    };
    let edited = apply_card_changes(card, &changes).unwrap();
    assert_eq!(
        edited.fields,
        [
            CustomField::boolean("ok", false),
            CustomField::boolean("virtual", true),
            CustomField::hidden("PIN", Zeroizing::new("4321".into())),
            CustomField::text("bank", "Example Bank"),
        ],
        "(card fields): expected kinds kept, the removed one gone and the new order"
    );

    let misfit =
        VaultNoteChanges { field_order: Some(names(&["team"])), ..VaultNoteChanges::default() };
    let note = NoteItem {
        name: "Router".into(),
        fields: vec![CustomField::text("team", "a"), CustomField::text("site", "b")],
        ..NoteItem::default()
    };
    assert_eq!(
        apply_note_changes(note, &misfit).map(drop),
        Err(WriteError::Refused(
            "(custom field order): expected the names of the custom fields after the edit, \
             each once, in their new order: \"team\", \"site\" | received: \"team\""
                .into()
        )),
        "(an order the stored item outgrew): expected a refusal naming both"
    );
}

/// The item list names a field stored without a name `""`, and `check_changes` takes
/// `""` as a field to remove: the write must remove that field, and an order sent with
/// the removal must still fit what is left.
#[test]
fn a_field_stored_without_a_name_is_removed_by_the_empty_name_the_list_gives_it() {
    let note = NoteItem {
        name: "Router".into(),
        fields: vec![
            CustomField::text("team", "a"),
            CustomField { name: None, value: CustomValue::Text(Some("stray".into())) },
            CustomField::text("site", "b"),
        ],
        ..NoteItem::default()
    };
    let changes = VaultNoteChanges {
        remove_fields: vec![String::new()],
        field_order: Some(names(&["site", "team"])),
        ..VaultNoteChanges::default()
    };
    let edited = apply_note_changes(note, &changes).map(|note| note.fields);
    assert_eq!(
        edited,
        Ok(vec![CustomField::text("site", "b"), CustomField::text("team", "a")]),
        "(removal of \"\"): expected the unnamed field gone and the rest in the new order"
    );
}
