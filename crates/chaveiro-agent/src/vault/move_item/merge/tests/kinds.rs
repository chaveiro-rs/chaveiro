// SPDX-License-Identifier: GPL-3.0-or-later

//! #391: the merge of cards, identities and SSH key items. A card and an identity have fixed
//! fields; an SSH key item has only notes and custom fields, and the policy among them has
//! to be equal.

use chaveiro_vault::model::IdentityItem;

use super::*;

const SOURCE_NUMBER: &str = "4111111111111111";
const TARGET_NUMBER: &str = "5500005555555559";
const SOURCE_CODE: &str = "731";
const TARGET_CODE: &str = "942";
const SOURCE_SSN: &str = "078-05-1120";
const TARGET_SSN: &str = "219-09-9999";
const SOURCE_PASSPORT: &str = "X1234567";
const TARGET_PASSPORT: &str = "Y7654321";
const SOURCE_LICENCE: &str = "LIC-SOURCE-55";

fn source_card() -> CardItem {
    CardItem {
        name: "Visa".into(),
        cardholder_name: Some("Ada Source".into()),
        brand: Some("Visa".into()),
        number: secret(SOURCE_NUMBER),
        exp_month: Some("3".into()),
        exp_year: Some("2031".into()),
        code: secret(SOURCE_CODE),
        notes: secret("source card notes"),
        fields: vec![CustomField::text("bank", "Source Bank")],
        ..CardItem::default()
    }
}

fn target_card() -> CardItem {
    CardItem {
        name: "Visa".into(),
        cardholder_name: Some("Ada Target".into()),
        brand: Some("Visa".into()),
        number: secret(TARGET_NUMBER),
        // The same month and year as the source's, written another way.
        exp_month: Some("03".into()),
        exp_year: Some("2031".into()),
        code: secret(TARGET_CODE),
        notes: None,
        fields: vec![CustomField::text("limit", "500")],
        ..CardItem::default()
    }
}

fn source_identity() -> IdentityItem {
    IdentityItem {
        name: "Ada".into(),
        first_name: Some("Ada".into()),
        last_name: Some("Source".into()),
        city: Some("Lisbon".into()),
        email: Some("ada@example.org".into()),
        ssn: secret(SOURCE_SSN),
        passport_number: secret(SOURCE_PASSPORT),
        license_number: secret(SOURCE_LICENCE),
        username: Some("ada-source".into()),
        notes: secret("source identity notes"),
        ..IdentityItem::default()
    }
}

fn target_identity() -> IdentityItem {
    IdentityItem {
        name: "Ada".into(),
        first_name: Some("Ada".into()),
        last_name: Some("Target".into()),
        city: Some("Porto".into()),
        email: Some("ada@example.org".into()),
        ssn: secret(TARGET_SSN),
        passport_number: secret(TARGET_PASSPORT),
        license_number: None,
        username: Some("ada-target".into()),
        ..IdentityItem::default()
    }
}

fn key_item(fields: Vec<CustomField>) -> EditableItem {
    EditableItem::SshKey(NoteItem {
        name: "deploy".into(),
        notes: secret("key notes"),
        fields,
        ..NoteItem::default()
    })
}

fn merged_with(
    source: EditableItem,
    target: EditableItem,
    picks: &[VaultMergePick],
) -> Result<Merged, Refusal> {
    merge(&source, &target, picks, "home", "vault move")
}

/// Every text a merged item holds: its fixed fields, notes and custom fields.
fn texts_of(item: &EditableItem) -> Vec<String> {
    let mut texts: Vec<String> =
        fixed_of(item).into_iter().map(|(_, value)| value.into_owned()).collect();
    let (notes, fields): (&Option<Zeroizing<String>>, &[CustomField]) = match item {
        EditableItem::Card(card) => (&card.notes, &card.fields),
        EditableItem::Identity(identity) => (&identity.notes, &identity.fields),
        EditableItem::Note(note) | EditableItem::SshKey(note) => (&note.notes, &note.fields),
        EditableItem::Login(login) => (&login.notes, &login.fields),
    };
    texts.extend(notes.iter().map(|notes| notes.to_string()));
    for field in fields {
        match &field.value {
            CustomValue::Text(Some(text)) => texts.push(text.clone()),
            CustomValue::Hidden(Some(text)) => texts.push(text.to_string()),
            _ => {}
        }
    }
    texts
}

fn names_of(fields: &[CustomField]) -> Vec<&str> {
    fields.iter().filter_map(|field| field.name.as_deref()).collect()
}

fn field_kind_of<'a>(fields: &'a [CustomField], name: &str) -> &'a CustomValue {
    &fields
        .iter()
        .find(|field| field.is_named(name))
        .unwrap_or_else(|| {
            panic!("(merged fields): expected a field {name:?} | received: {:?}", names_of(fields))
        })
        .value
}

fn card_of(merged: &Merged) -> &CardItem {
    let EditableItem::Card(card) = &merged.item else { panic!("(merged item): expected a card") };
    card
}

fn identity_of(merged: &Merged) -> &IdentityItem {
    let EditableItem::Identity(identity) = &merged.item else {
        panic!("(merged item): expected an identity")
    };
    identity
}

fn summary(rows: &[VaultMergeField]) -> Vec<(&str, bool, bool, bool)> {
    rows.iter().map(|row| (row.field.as_str(), row.in_source, row.in_target, row.same)).collect()
}

const CARD_PICKS: [&str; 3] = ["cardholder", "number", "code"];

fn card_picks(keep: VaultMergeKeep) -> Vec<VaultMergePick> {
    CARD_PICKS.iter().map(|field| pick(field, keep)).collect()
}

#[test]
fn the_rows_of_two_cards_name_each_fixed_field_and_never_a_value() {
    let rows = preview(
        &EditableItem::Card(source_card()),
        &EditableItem::Card(target_card()),
        "vault move",
    )
    .unwrap();
    assert_eq!(
        summary(&rows),
        [
            ("notes", true, false, false),
            ("cardholder", true, true, false),
            ("brand", true, true, true),
            ("number", true, true, false),
            // 3/2031 and 03/2031 are one date.
            ("expiry", true, true, true),
            ("code", true, true, false),
            // The target's fields in its order, then the source's it lacks.
            ("field:limit", false, true, false),
            ("field:bank", true, false, false),
        ]
    );
    let words = format!("{rows:?}");
    for value in [SOURCE_NUMBER, TARGET_NUMBER, SOURCE_CODE, TARGET_CODE, "Ada Source"] {
        assert!(!words.contains(value), "(rows): expected no value | received: {words}");
    }
}

#[test]
fn a_pick_of_source_puts_the_sources_card_values_in_the_target() {
    let merged = merged_with(
        EditableItem::Card(source_card()),
        EditableItem::Card(target_card()),
        &card_picks(VaultMergeKeep::Source),
    )
    .unwrap();
    let card = card_of(&merged);
    assert_eq!(card.cardholder_name.as_deref(), Some("Ada Source"));
    assert_eq!(card.number.as_deref().map(String::as_str), Some(SOURCE_NUMBER));
    assert_eq!(card.code.as_deref().map(String::as_str), Some(SOURCE_CODE));
    assert_eq!(
        merged.changed,
        ["notes", "cardholder name", "card number", "card security code", "field bank"]
    );
    assert!(merged.discarded.is_empty(), "{:?}", merged.discarded);
}

#[test]
fn a_pick_of_target_keeps_the_sources_card_secrets_in_hidden_fields_and_names_the_rest() {
    let merged = merged_with(
        EditableItem::Card(source_card()),
        EditableItem::Card(target_card()),
        &card_picks(VaultMergeKeep::Target),
    )
    .unwrap();
    let card = card_of(&merged);
    assert_eq!(card.cardholder_name.as_deref(), Some("Ada Target"));
    assert_eq!(card.number.as_deref().map(String::as_str), Some(TARGET_NUMBER));
    assert_eq!(card.code.as_deref().map(String::as_str), Some(TARGET_CODE));
    for (name, secret) in [
        ("card number (from home)", SOURCE_NUMBER),
        ("card security code (from home)", SOURCE_CODE),
    ] {
        assert!(
            matches!(field_kind_of(&card.fields, name), CustomValue::Hidden(Some(value)) if value.as_str() == secret),
            "({name}): expected a hidden field holding the source's secret | received: {:?}",
            names_of(&card.fields)
        );
    }
    // The cardholder's name is no secret, but it is the number's: it goes beside the number,
    // shown, and is not named as left out.
    assert_eq!(
        field_kind_of(&card.fields, "cardholder name (from home)"),
        &CustomValue::Text(Some("Ada Source".into()))
    );
    assert!(merged.discarded.is_empty(), "{:?}", merged.discarded);
    assert!(merged.replaced.is_empty(), "{:?}", merged.replaced);
}

#[test]
fn the_expiry_and_the_cardholder_the_pick_leaves_out_go_beside_a_number_set_aside() {
    let mut source = source_card();
    source.exp_month = Some("7".into());
    source.exp_year = Some("2029".into());
    let picks = [
        CARD_PICKS.map(|field| pick(field, VaultMergeKeep::Target)).to_vec(),
        vec![pick("expiry", VaultMergeKeep::Target)],
    ]
    .concat();
    let merged =
        merged_with(EditableItem::Card(source), EditableItem::Card(target_card()), &picks).unwrap();
    let card = card_of(&merged);
    // The target's own expiry stays; the source's is kept as text, with the cardholder.
    assert_eq!((card.exp_month.as_deref(), card.exp_year.as_deref()), (Some("03"), Some("2031")));
    for (name, value) in
        [("expiry date (from home)", "07/2029"), ("cardholder name (from home)", "Ada Source")]
    {
        assert_eq!(
            field_kind_of(&card.fields, name),
            &CustomValue::Text(Some(value.into())),
            "({name}): expected a shown field beside the number's"
        );
    }
    assert!(merged.discarded.is_empty(), "(not moved): {:?}", merged.discarded);
    for name in ["card number (from home)", "card security code (from home)"] {
        assert!(matches!(field_kind_of(&card.fields, name), CustomValue::Hidden(Some(_))));
    }
}

#[test]
fn the_expiry_and_the_cardholder_stay_left_out_when_no_secret_of_the_card_is_set_aside() {
    // The picks of the number and the code take the source's, so none is set aside.
    let picks = [
        pick("cardholder", VaultMergeKeep::Target),
        pick("number", VaultMergeKeep::Source),
        pick("code", VaultMergeKeep::Source),
    ];
    let merged =
        merged_with(EditableItem::Card(source_card()), EditableItem::Card(target_card()), &picks)
            .unwrap();
    assert_eq!(merged.discarded, ["cardholder name"]);
    assert!(!names_of(&card_of(&merged).fields).iter().any(|name| name.ends_with("(from home)")));
}

#[test]
fn the_cardholder_set_aside_beside_a_number_takes_part_in_the_name_collision_check() {
    for side in ["source", "target"] {
        let (mut source, mut target) = (source_card(), target_card());
        let held = if side == "source" { &mut source } else { &mut target };
        held.fields.push(CustomField::text("cardholder name (from home)", "unrelated"));
        let refusal = merged_with(
            EditableItem::Card(source),
            EditableItem::Card(target),
            &card_picks(VaultMergeKeep::Target),
        )
        .unwrap_err();
        assert_eq!(refusal.reason, "not-mergeable", "({side})");
        let message = refusal.error.message;
        assert!(message.contains("\"cardholder name (from home)\""), "({side}) {message}");
        assert!(!message.contains("unrelated"), "({side}): expected no value | {message}");
    }
}

#[test]
fn a_pick_of_source_names_each_secret_of_the_target_it_overwrites_and_no_other() {
    let merged = merged_with(
        EditableItem::Card(source_card()),
        EditableItem::Card(target_card()),
        &card_picks(VaultMergeKeep::Source),
    )
    .unwrap();
    // The cardholder is no secret; the number and the code are.
    assert_eq!(merged.replaced, ["card number", "card security code"]);
    let identity = merged_with(
        EditableItem::Identity(Box::new(source_identity())),
        EditableItem::Identity(Box::new(target_identity())),
        &[
            pick("ssn", VaultMergeKeep::Source),
            pick("passportNumber", VaultMergeKeep::Source),
            pick("lastName", VaultMergeKeep::Target),
            pick("city", VaultMergeKeep::Target),
            pick("username", VaultMergeKeep::Target),
        ],
    )
    .unwrap();
    assert_eq!(identity.replaced, ["social security number", "passport number"]);
    // Nothing is overwritten by a pick of the target or of both, or by a field the target
    // lacks.
    for keep in [VaultMergeKeep::Target, VaultMergeKeep::Both] {
        let merged = merged_with(
            EditableItem::Card(source_card()),
            EditableItem::Card(target_card()),
            &card_picks(keep),
        )
        .unwrap();
        assert!(merged.replaced.is_empty(), "(pick {keep:?}): {:?}", merged.replaced);
    }
    let words = format!("{:?}", identity.replaced);
    for value in [SOURCE_SSN, TARGET_SSN, SOURCE_PASSPORT, TARGET_PASSPORT] {
        assert!(!words.contains(value), "(replaced): expected no value | received: {words}");
    }
}

#[test]
fn a_pick_of_source_names_the_totp_secret_and_the_hidden_field_of_a_login_it_overwrites() {
    let login = |totp: &str, pin: &str| {
        EditableItem::Login(LoginItem {
            name: "GitHub".into(),
            totp: secret(totp),
            fields: vec![CustomField::hidden("pin", Zeroizing::new(pin.to_owned()))],
            ..LoginItem::default()
        })
    };
    let merged = merged_with(
        login("SOURCE-SEED", "1111"),
        login("TARGET-SEED", "2222"),
        &[pick("totp", VaultMergeKeep::Source), pick("field:pin", VaultMergeKeep::Source)],
    )
    .unwrap();
    assert_eq!(merged.replaced, ["TOTP code", "field \u{201c}pin\u{201d}"]);
    let merged = merged_with(
        login("SOURCE-SEED", "1111"),
        login("TARGET-SEED", "2222"),
        &[pick("totp", VaultMergeKeep::Target), pick("field:pin", VaultMergeKeep::Target)],
    )
    .unwrap();
    assert!(merged.replaced.is_empty(), "{:?}", merged.replaced);
}

#[test]
fn a_pick_of_both_keeps_the_card_values_of_each_side_and_the_expiry_whole() {
    let mut source = source_card();
    source.exp_month = Some("7".into());
    source.exp_year = Some("2029".into());
    let mut target = target_card();
    target.exp_month = Some("11".into());
    target.exp_year = Some("2033".into());
    let mut picks = card_picks(VaultMergeKeep::Both);
    picks.push(pick("expiry", VaultMergeKeep::Both));
    let merged =
        merged_with(EditableItem::Card(source), EditableItem::Card(target), &picks).unwrap();
    let card = card_of(&merged);
    // The target's month and year stay together.
    assert_eq!((card.exp_month.as_deref(), card.exp_year.as_deref()), (Some("11"), Some("2033")));
    assert_eq!(
        field_kind_of(&card.fields, "expiry date (from home)"),
        &CustomValue::Text(Some("07/2029".into()))
    );
    assert!(merged.discarded.is_empty());
}

#[test]
fn a_pick_of_source_for_the_expiry_takes_the_month_and_the_year_together() {
    let mut source = source_card();
    source.exp_month = Some("7".into());
    source.exp_year = Some("2029".into());
    let mut target = target_card();
    // The target's year is the source's, so only the month would differ field by field.
    target.exp_month = Some("11".into());
    target.exp_year = Some("2029".into());
    let mut picks = card_picks(VaultMergeKeep::Target);
    picks.push(pick("expiry", VaultMergeKeep::Source));
    let merged =
        merged_with(EditableItem::Card(source), EditableItem::Card(target), &picks).unwrap();
    let card = card_of(&merged);
    assert_eq!(
        (card.exp_month.as_deref(), card.exp_year.as_deref()),
        (Some("7"), Some("2029")),
        "(expiry): expected both halves from the source"
    );
}

#[test]
fn no_pick_loses_a_secret_of_the_source_card() {
    for keep in [VaultMergeKeep::Source, VaultMergeKeep::Target, VaultMergeKeep::Both] {
        let merged = merged_with(
            EditableItem::Card(source_card()),
            EditableItem::Card(target_card()),
            &card_picks(keep),
        )
        .unwrap();
        let held = texts_of(&merged.item);
        for secret in [SOURCE_NUMBER, SOURCE_CODE] {
            assert!(
                held.iter().any(|text| text == secret),
                "(pick {keep:?}): expected the source's secret to stay in the target as a value \
                 or a hidden field | received: {} values, none of it",
                held.len()
            );
        }
        // Only a name is ever put in the lists the dialog and the audit record show.
        let words = format!("{:?} {:?} {merged:?}", merged.changed, merged.discarded);
        for value in [SOURCE_NUMBER, TARGET_NUMBER, SOURCE_CODE, TARGET_CODE] {
            assert!(
                !words.contains(value),
                "(pick {keep:?}): expected no value | received: {words}"
            );
        }
    }
}

#[test]
fn a_card_value_set_aside_under_a_name_an_item_has_is_refused_naming_only_the_name() {
    for side in ["source", "target"] {
        let (mut source, mut target) = (source_card(), target_card());
        let held = if side == "source" { &mut source } else { &mut target };
        held.fields.push(CustomField::text("card number (from home)", "unrelated"));
        let refusal = merged_with(
            EditableItem::Card(source),
            EditableItem::Card(target),
            &card_picks(VaultMergeKeep::Target),
        )
        .unwrap_err();
        assert_eq!(refusal.reason, "not-mergeable", "({side})");
        let message = refusal.error.message;
        assert!(message.contains("\"card number (from home)\""), "({side}) {message}");
        for value in [SOURCE_NUMBER, TARGET_NUMBER, "unrelated"] {
            assert!(!message.contains(value), "({side}): expected no value | received: {message}");
        }
    }
}

#[test]
fn a_card_the_target_lacks_a_value_of_gets_the_sources_without_a_pick() {
    let mut target = target_card();
    target.number = None;
    target.code = None;
    target.cardholder_name = None;
    let merged =
        merged_with(EditableItem::Card(source_card()), EditableItem::Card(target), &[]).unwrap();
    let card = card_of(&merged);
    assert_eq!(card.number.as_deref().map(String::as_str), Some(SOURCE_NUMBER));
    assert_eq!(card.code.as_deref().map(String::as_str), Some(SOURCE_CODE));
    assert_eq!(card.cardholder_name.as_deref(), Some("Ada Source"));
}

#[test]
fn the_rows_of_two_identities_use_the_names_clients_store_them_under() {
    let rows = preview(
        &EditableItem::Identity(Box::new(source_identity())),
        &EditableItem::Identity(Box::new(target_identity())),
        "vault move",
    )
    .unwrap();
    assert_eq!(
        summary(&rows),
        [
            ("username", true, true, false),
            ("notes", true, false, false),
            ("firstName", true, true, true),
            ("lastName", true, true, false),
            ("city", true, true, false),
            ("email", true, true, true),
            ("ssn", true, true, false),
            ("passportNumber", true, true, false),
            ("licenseNumber", true, false, false),
        ]
    );
    let words = format!("{rows:?}");
    for value in [SOURCE_SSN, TARGET_SSN, SOURCE_PASSPORT, SOURCE_LICENCE, "Lisbon"] {
        assert!(!words.contains(value), "(rows): expected no value | received: {words}");
    }
}

fn identity_picks(keep: VaultMergeKeep) -> Vec<VaultMergePick> {
    ["username", "lastName", "city", "ssn", "passportNumber"]
        .iter()
        .map(|field| pick(field, keep))
        .collect()
}

#[test]
fn a_pick_of_target_keeps_the_sources_identity_numbers_in_hidden_fields() {
    let merged = merged_with(
        EditableItem::Identity(Box::new(source_identity())),
        EditableItem::Identity(Box::new(target_identity())),
        &identity_picks(VaultMergeKeep::Target),
    )
    .unwrap();
    let identity = identity_of(&merged);
    assert_eq!(identity.ssn.as_deref().map(String::as_str), Some(TARGET_SSN));
    assert_eq!(identity.last_name.as_deref(), Some("Target"));
    for (name, secret) in [
        ("social security number (from home)", SOURCE_SSN),
        ("passport number (from home)", SOURCE_PASSPORT),
    ] {
        assert!(
            matches!(field_kind_of(&identity.fields, name), CustomValue::Hidden(Some(value)) if value.as_str() == secret),
            "({name}): expected a hidden field holding the source's number"
        );
    }
    // The licence number only the source holds comes over; the plain fields it loses are named.
    assert_eq!(identity.license_number.as_deref().map(String::as_str), Some(SOURCE_LICENCE));
    assert_eq!(merged.discarded, ["user name", "last name", "city"]);
}

#[test]
fn a_pick_of_source_puts_the_sources_identity_values_in_the_target() {
    let merged = merged_with(
        EditableItem::Identity(Box::new(source_identity())),
        EditableItem::Identity(Box::new(target_identity())),
        &identity_picks(VaultMergeKeep::Source),
    )
    .unwrap();
    let identity = identity_of(&merged);
    assert_eq!(identity.username.as_deref(), Some("ada-source"));
    assert_eq!(identity.last_name.as_deref(), Some("Source"));
    assert_eq!(identity.city.as_deref(), Some("Lisbon"));
    assert_eq!(identity.ssn.as_deref().map(String::as_str), Some(SOURCE_SSN));
    assert_eq!(identity.passport_number.as_deref().map(String::as_str), Some(SOURCE_PASSPORT));
    assert_eq!(identity.email.as_deref(), Some("ada@example.org"));
}

#[test]
fn no_pick_loses_a_secret_of_the_source_identity() {
    for keep in [VaultMergeKeep::Source, VaultMergeKeep::Target, VaultMergeKeep::Both] {
        let merged = merged_with(
            EditableItem::Identity(Box::new(source_identity())),
            EditableItem::Identity(Box::new(target_identity())),
            &identity_picks(keep),
        )
        .unwrap();
        let held = texts_of(&merged.item);
        for secret in [SOURCE_SSN, SOURCE_PASSPORT, SOURCE_LICENCE] {
            assert!(
                held.iter().any(|text| text == secret),
                "(pick {keep:?}): expected the source's number to stay in the target | received: \
                 {} values, none of it",
                held.len()
            );
        }
        let words = format!("{:?} {:?} {merged:?}", merged.changed, merged.discarded);
        for value in [SOURCE_SSN, TARGET_SSN, SOURCE_PASSPORT, TARGET_PASSPORT, SOURCE_LICENCE] {
            assert!(
                !words.contains(value),
                "(pick {keep:?}): expected no value | received: {words}"
            );
        }
    }
}

#[test]
fn an_identity_value_set_aside_under_a_name_an_item_has_is_refused() {
    let mut target = target_identity();
    target.fields.push(CustomField::text("social security number (from home)", "x"));
    let refusal = merged_with(
        EditableItem::Identity(Box::new(source_identity())),
        EditableItem::Identity(Box::new(target)),
        &identity_picks(VaultMergeKeep::Both),
    )
    .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
    let message = refusal.error.message;
    assert!(message.contains("\"social security number (from home)\""), "{message}");
    assert!(!message.contains(SOURCE_SSN) && !message.contains(TARGET_SSN), "{message}");
}

#[test]
fn two_ssh_key_items_merge_their_notes_and_fields_and_nothing_else() {
    let source = key_item(vec![
        CustomField::text("chaveiro.gate", "confirm"),
        CustomField::text("owner", "ci"),
    ]);
    let target = key_item(vec![
        CustomField::text("chaveiro.gate", "confirm"),
        CustomField::text("team", "ops"),
    ]);
    let merged = merged_with(source, target, &[]).unwrap();
    let EditableItem::SshKey(key) = &merged.item else { panic!("(merged item): an SSH key item") };
    assert_eq!(names_of(&key.fields), ["chaveiro.gate", "team", "owner"]);
    assert_eq!(merged.changed, ["field owner"]);
}

#[test]
fn two_ssh_key_items_that_hold_a_policy_field_differently_are_refused_naming_the_field_only() {
    let strict = || CustomField::text("chaveiro.gate", "master");
    let loose = || CustomField::text("chaveiro.gate", "none");
    let other_policy = || CustomField::text("chaveiro.max_retain", "3600");
    let cases = [
        (vec![strict()], vec![loose()], "chaveiro.gate"),
        // One side has no policy where the other restricts the key.
        (vec![strict()], vec![], "chaveiro.gate"),
        (vec![], vec![strict()], "chaveiro.gate"),
        (vec![strict(), other_policy()], vec![strict()], "chaveiro.max_retain"),
    ];
    for (source, target, name) in cases {
        let refusal = merged_with(key_item(source), key_item(target), &[]).unwrap_err();
        assert_eq!(refusal.reason, "not-mergeable");
        let message = refusal.error.message;
        assert!(message.contains(&format!("{name:?}")), "{message}");
        for value in ["master", "none", "3600"] {
            assert!(!message.contains(value), "(message): expected no value | received: {message}");
        }
    }
}

#[test]
fn the_preview_refuses_two_ssh_key_items_with_other_policies_as_the_merge_does() {
    let source = key_item(vec![CustomField::text("chaveiro.gate", "master")]);
    let target = key_item(vec![CustomField::text("chaveiro.gate", "none")]);
    let refusal = preview(&source, &target, "vault move").unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
    assert!(refusal.error.message.contains("\"chaveiro.gate\""), "{}", refusal.error.message);
}

#[test]
fn an_ssh_key_item_keeps_its_secret_fields_under_every_pick() {
    for keep in [VaultMergeKeep::Source, VaultMergeKeep::Target, VaultMergeKeep::Both] {
        let source =
            key_item(vec![CustomField::hidden("token", Zeroizing::new("tok-source".into()))]);
        let target =
            key_item(vec![CustomField::hidden("token", Zeroizing::new("tok-target".into()))]);
        let merged = merged_with(source, target, &[pick("field:token", keep)]).unwrap();
        assert!(
            texts_of(&merged.item).iter().any(|text| text == "tok-source"),
            "(pick {keep:?}): expected the source's hidden field to stay"
        );
    }
}
