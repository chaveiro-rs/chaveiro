// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{VaultCard, VaultFieldKind, VaultIdentity, VaultIdentityFields};
use chaveiro_vault::model::{CardItem, FieldSummary, ItemType};

use super::*;
use crate::vault::write::tests::{ana, field, hidden, named, names, summary};

/// The part each name of a save carries in the wire form the dialog reads, and no value.
#[test]
fn every_name_of_a_save_carries_the_part_it_stands_for() {
    let changes = VaultLoginChanges {
        password: Some(SecretText::new("PWSECRET".into())),
        totp: Some(SecretText::new("TOTPSECRET".into())),
        notes: Some(SecretText::new("NOTESSECRET".into())),
        fields: vec![hidden("pin", "PINSECRET")],
        remove_fields: vec!["old".into()],
        favorite: Some(false),
        ..VaultLoginChanges::default()
    };
    let shown = edit_changes(&changes, None);
    let parts: Vec<_> = shown
        .iter()
        .map(|change| match change {
            prompt::LoginChange::Named { what, part } => (what.as_str(), part.clone()),
            other => panic!("(edit): expected only names | received: {other:?}"),
        })
        .collect();
    assert_eq!(
        parts,
        [
            ("password", Some(ItemPart::Password)),
            ("TOTP", Some(ItemPart::Totp)),
            ("notes", Some(ItemPart::Notes)),
            ("hidden field pin", Some(ItemPart::HiddenField { name: "pin".into() })),
            ("removal of field old", Some(ItemPart::FieldRemoval { name: "old".into() })),
            ("no longer a favorite", Some(ItemPart::NoLongerFavorite)),
        ],
        "(parts of an edit)"
    );
    let wire = serde_json::to_string(&shown).unwrap();
    for secret in ["PWSECRET", "TOTPSECRET", "NOTESSECRET", "PINSECRET"] {
        assert!(!wire.contains(secret), "(wire form of an edit): expected no value | {wire}");
    }
}

#[test]
fn the_dialog_is_shown_the_values_written_and_the_secrets_by_name() {
    let login = VaultLogin {
        name: "Mail".into(),
        username: Some("ana".into()),
        password: Some(SecretText::new("s3cret".into())),
        totp: Some(SecretText::new(String::new())),
        uris: vec!["https://mail.example".into(), String::new()],
        fields: vec![field("pin", "1234", Some(true)), field("team", "infra", None)],
        favorite: true,
        ..VaultLogin::default()
    };
    assert_eq!(
        new_login_changes(&login),
        [
            prompt::LoginChange::Username { username: Some("ana".into()) },
            prompt::LoginChange::UriAdded { uri: "https://mail.example".into() },
            named("password"),
            named("hidden field pin"),
            named("field team"),
            named("favorite"),
        ]
    );

    let mut found = crate::vault::tests::login_item("login-1", "GitHub");
    found.uris = vec!["https://github.com".into(), "https://gist.github.com".into()];
    found.custom_fields = vec![FieldSummary { name: "pin".into(), kind: FieldKind::Hidden }];
    let changes = VaultLoginChanges {
        name: Some("GitHub work".into()),
        username: Some(String::new()),
        notes: Some(SecretText::new("new notes".into())),
        uris: Some(vec!["https://github.com".into(), "https://api.github.com".into()]),
        fields: vec![field("pin", "0000", None)],
        remove_fields: vec!["old".into()],
        favorite: Some(false),
        ..VaultLoginChanges::default()
    };
    let shown = edit_changes(&changes, Some(&found));
    assert_eq!(
        shown,
        [
            prompt::LoginChange::Rename { name: "GitHub work".into() },
            prompt::LoginChange::Username { username: None },
            prompt::LoginChange::UriRemoved { uri: "https://gist.github.com".into() },
            prompt::LoginChange::UriAdded { uri: "https://api.github.com".into() },
            named("notes"),
            named("hidden field pin"),
            named("removal of field old"),
            named("no longer a favorite"),
        ]
    );
    let debug = format!("{shown:?}");
    assert!(
        !debug.contains("new notes") && !debug.contains("0000"),
        "(dialog changes): expected no secret value | received: {debug}"
    );
    let reordered = VaultLoginChanges {
        uris: Some(vec!["https://gist.github.com".into(), "https://github.com".into()]),
        ..VaultLoginChanges::default()
    };
    assert_eq!(edit_changes(&reordered, Some(&found)), [named("URI order")]);
}

#[test]
fn the_dialog_says_when_a_field_takes_another_kind_and_marks_a_hidden_one_shown() {
    let mut found = crate::vault::tests::login_item("login-1", "GitHub");
    let summary = |name: &str, kind| FieldSummary { name: name.into(), kind };
    found.custom_fields = vec![summary("PIN", FieldKind::Hidden), summary("team", FieldKind::Text)];
    let of_kind = |name: &str, value: &str, kind| VaultCustomField {
        kind: Some(kind),
        ..field(name, value, None)
    };
    let changes = VaultLoginChanges {
        fields: vec![
            of_kind("PIN", "4417", VaultFieldKind::Text),
            of_kind("team", "true", VaultFieldKind::Boolean),
            of_kind("new", "x", VaultFieldKind::Boolean),
            of_kind("PIN2", "y", VaultFieldKind::Hidden),
        ],
        ..VaultLoginChanges::default()
    };
    let kinds: Vec<_> = edit_changes(&changes, Some(&found))
        .into_iter()
        .filter(|change| matches!(change, prompt::LoginChange::FieldKind { .. }))
        .collect();
    assert_eq!(
        kinds,
        [
            prompt::LoginChange::FieldKind {
                what: "hidden field PIN, now shown".into(),
                caution: true,
                field: Some(prompt::FieldKindChange {
                    was: ItemPart::HiddenField { name: "PIN".into() },
                    now: prompt::FieldBecomes::Shown,
                }),
            },
            prompt::LoginChange::FieldKind {
                what: "field team, now a checkbox".into(),
                caution: false,
                field: Some(prompt::FieldKindChange {
                    was: ItemPart::Field { name: "team".into() },
                    now: prompt::FieldBecomes::Checkbox,
                }),
            },
        ],
        "(kind changes): expected one line per field of the item whose kind changes"
    );
}

#[test]
fn a_card_number_shows_its_last_four_digits_only_when_long_enough() {
    let change = |number: &str| number_change(&SecretText::new(number.into()));
    assert_eq!(
        change("4111 1111 1111 1234"),
        Some(prompt::LoginChange::CardNumber { last_four: Some("1234".into()) })
    );
    assert_eq!(change(""), Some(prompt::LoginChange::CardNumber { last_four: None }));
    // Too short to show four digits of without showing most of it.
    assert_eq!(change("12345"), Some(named("card number")));
    // Regression: letters counted as digits and could be shown as the tail.
    assert_eq!(
        change("4111-1111 1111 12AB"),
        Some(prompt::LoginChange::CardNumber { last_four: Some("1112".into()) })
    );
    assert_eq!(change("ABCDEFGH 12"), Some(named("card number")), "(letters): not digits");
    assert_eq!(change("   "), Some(prompt::LoginChange::CardNumber { last_four: None }));
}

#[test]
fn an_expiry_reads_as_month_and_year_with_unknown_halves_marked() {
    assert_eq!(expiry(Some("3"), Some("2031")), Some("03/2031".into()));
    assert_eq!(expiry(Some("12"), None), Some("12/?".into()));
    assert_eq!(expiry(None, Some("2031")), Some("?/2031".into()));
    assert_eq!(expiry(Some("March"), Some("31")), Some("March/31".into()));
    assert_eq!(expiry(Some(" "), None), None);
}

#[test]
fn every_identity_field_off_the_name_and_email_lines_is_worded_by_both_its_keys() {
    let own_line = [
        "title",
        "first_name",
        "middle_name",
        "last_name",
        "firstName",
        "middleName",
        "lastName",
        "email",
    ];
    let written = VaultIdentityFields::default();
    let stored = IdentityItem::default();
    let written = written.named().map(|(field, _)| field);
    let stored = stored.wire_fields().map(|(field, _)| field);
    for field in written.into_iter().chain(stored) {
        assert_eq!(
            identity_words(field).is_none(),
            own_line.contains(&field),
            "({field}): expected words for a field off the name and email lines, and only it"
        );
    }
}

#[test]
fn a_person_name_takes_the_new_parts_over_the_stored_ones() {
    let fields = VaultIdentityFields {
        first_name: Some("Beatriz".into()),
        middle_name: Some("Maria".into()),
        ..VaultIdentityFields::default()
    };
    assert_eq!(person_name(&fields.named(), Some(&ana())), Some("Dr Beatriz Maria Silva".into()));
    assert_eq!(person_name(&fields.named(), None), Some("Beatriz Maria".into()));
    assert_eq!(person_name(&VaultIdentityFields::default().named(), None), None);
    // An emptied part drops out.
    let cleared =
        VaultIdentityFields { title: Some(String::new()), ..VaultIdentityFields::default() };
    assert_eq!(person_name(&cleared.named(), Some(&ana())), Some("Ana Silva".into()));
}

#[test]
fn the_dialog_of_a_note_card_or_identity_edit_names_its_fields_as_for_a_login() {
    let mut found = crate::vault::tests::login_item("card-1", "Visa");
    found.item_type = ItemType::Card;
    found.custom_fields = vec![summary("PIN", FieldKind::Hidden), summary("bank", FieldKind::Text)];
    let changes = VaultCardChanges {
        fields: vec![
            VaultCustomField { kind: Some(VaultFieldKind::Text), ..field("PIN", "4417", None) },
            field("branch", "0042", Some(true)),
        ],
        remove_fields: vec!["bank".into()],
        field_order: Some(names(&["branch", "PIN"])),
        ..VaultCardChanges::default()
    };
    let action = Changes::Card(&changes).dialog(Some(&found), None);
    assert_eq!(
        action,
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::Card,
            new: false,
            changes: vec![
                prompt::LoginChange::FieldKind {
                    what: "hidden field PIN, now shown".into(),
                    caution: true,
                    field: Some(prompt::FieldKindChange {
                        was: ItemPart::HiddenField { name: "PIN".into() },
                        now: prompt::FieldBecomes::Shown,
                    }),
                },
                named("field PIN"),
                named("hidden field branch"),
                named("removal of field bank"),
                named("custom field order"),
            ],
        }
    );
    let debug = format!("{action:?}");
    assert!(
        !debug.contains("4417") && !debug.contains("0042"),
        "(card dialog): expected no field value | received: {debug}"
    );
    // The order the rest of the edit gives anyway is no change of its own.
    let natural =
        VaultCardChanges { field_order: Some(names(&["PIN", "branch"])), ..changes.clone() };
    let shown = match Changes::Card(&natural).dialog(Some(&found), None) {
        prompt::Action::SaveItem { changes, .. } => changes,
        other => panic!("(card edit): expected SaveItem | received: {other:?}"),
    };
    assert!(!shown.contains(&named("custom field order")), "received: {shown:?}");
}

#[test]
fn the_dialog_of_a_new_card_or_identity_shows_only_what_is_not_secret() {
    let card = VaultCard {
        name: "Visa".into(),
        cardholder_name: Some("Ana Silva".into()),
        brand: Some("Visa".into()),
        number: Some(SecretText::new("4111111111111234".into())),
        exp_month: Some("3".into()),
        exp_year: Some("2031".into()),
        code: Some(SecretText::new("737".into())),
        ..VaultCard::default()
    };
    assert_eq!(
        NewItem::Card(&card).dialog(),
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::Card,
            new: true,
            changes: vec![
                prompt::LoginChange::Brand { brand: Some("Visa".into()) },
                prompt::LoginChange::CardNumber { last_four: Some("1234".into()) },
                prompt::LoginChange::Expiry { expiry: Some("03/2031".into()) },
                named("cardholder name"),
                named("security code"),
            ],
        }
    );
    let identity = VaultIdentity {
        name: "Ana".into(),
        identity: VaultIdentityFields {
            first_name: Some("Ana".into()),
            last_name: Some("Silva".into()),
            email: Some("ana@example.com".into()),
            ssn: Some(SecretText::new("123-45-6789".into())),
            city: Some("Lisbon".into()),
            ..VaultIdentityFields::default()
        },
        ..VaultIdentity::default()
    };
    assert_eq!(
        NewItem::Identity(&identity).dialog(),
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::Identity,
            new: true,
            changes: vec![
                prompt::LoginChange::PersonName { name: Some("Ana Silva".into()) },
                prompt::LoginChange::Email { email: Some("ana@example.com".into()) },
                named("city"),
                named("SSN"),
            ],
        }
    );
}

#[test]
fn the_dialog_of_a_card_edit_completes_the_expiry_from_the_stored_card() {
    let stored = EditableItem::Card(CardItem {
        name: "Visa".into(),
        exp_month: Some("3".into()),
        exp_year: Some("2031".into()),
        ..CardItem::default()
    });
    let changes = VaultCardChanges { exp_year: Some("2035".into()), ..VaultCardChanges::default() };
    assert_eq!(
        Changes::Card(&changes).dialog(None, Some(&stored)),
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::Card,
            new: false,
            changes: vec![prompt::LoginChange::Expiry { expiry: Some("03/2035".into()) }],
        }
    );
}
