// SPDX-License-Identifier: GPL-3.0-or-later

//! #328: which fields two items hold, which differ, and what a pick leaves in the target.

use chaveiro_vault::model::{
    CardItem, CustomField, CustomValue, LoginItem, LoginUri, NoteItem, UriMatch,
};
use zeroize::Zeroizing;

use super::*;

const SOURCE_PASSWORD: &str = "source-password-1357";
const TARGET_PASSWORD: &str = "target-password-2468";

fn secret(text: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(text.to_owned()))
}

fn source_login() -> LoginItem {
    LoginItem {
        name: "GitHub".into(),
        username: Some("octo".into()),
        password: secret(SOURCE_PASSWORD),
        totp: secret("JBSWY3DPEHPK3PXP"),
        notes: secret("source notes"),
        uris: vec![LoginUri::new("https://github.com"), LoginUri::new("https://gist.github.com")],
        fields: vec![
            CustomField::hidden("pin", Zeroizing::new("pin-source".into())),
            CustomField::text("team", "platform"),
        ],
        ..LoginItem::default()
    }
}

fn target_login() -> LoginItem {
    LoginItem {
        name: "GitHub".into(),
        username: Some("octo".into()),
        password: secret(TARGET_PASSWORD),
        totp: None,
        notes: secret("target notes"),
        uris: vec![LoginUri::new("https://github.com"), LoginUri::new("https://docs.github.com")],
        fields: vec![
            CustomField::hidden("pin", Zeroizing::new("pin-target".into())),
            CustomField::text("region", "eu"),
        ],
        ..LoginItem::default()
    }
}

fn pick(field: &str, keep: VaultMergeKeep) -> VaultMergePick {
    VaultMergePick { field: field.to_owned(), keep }
}

/// The picks that settle every conflict of [`source_login`] and [`target_login`].
fn all_picks(keep: VaultMergeKeep) -> Vec<VaultMergePick> {
    vec![pick("password", keep), pick("notes", keep), pick("field:pin", keep)]
}

fn merged_login(picks: &[VaultMergePick]) -> (LoginItem, Merged) {
    let merged = merge(
        &EditableItem::Login(source_login()),
        &EditableItem::Login(target_login()),
        picks,
        "home",
        "vault move",
    )
    .unwrap();
    let EditableItem::Login(login) = merged.item.clone() else { panic!("(merged item): a login") };
    (login, merged)
}

fn refusal_of_merge(picks: &[VaultMergePick]) -> Refusal {
    merge(
        &EditableItem::Login(source_login()),
        &EditableItem::Login(target_login()),
        picks,
        "home",
        "vault move",
    )
    .unwrap_err()
}

fn field_named<'a>(login: &'a LoginItem, name: &str) -> &'a CustomField {
    login.fields.iter().find(|field| field.is_named(name)).unwrap_or_else(|| {
        panic!("(merged login): expected a field {name:?} | received: {:?}", login.fields)
    })
}

fn text_of(field: &CustomField) -> Option<String> {
    match &field.value {
        CustomValue::Text(text) => text.clone(),
        CustomValue::Hidden(text) => text.as_ref().map(|text| text.to_string()),
        other => panic!("(field value): expected text | received: {other:?}"),
    }
}

#[test]
fn the_rows_say_where_each_field_is_and_whether_the_values_are_equal_and_never_a_value() {
    let rows = preview(
        &EditableItem::Login(source_login()),
        &EditableItem::Login(target_login()),
        "vault move",
    )
    .unwrap();
    let summary: Vec<(&str, bool, bool, bool)> = rows
        .iter()
        .map(|row| (row.field.as_str(), row.in_source, row.in_target, row.same))
        .collect();
    assert_eq!(
        summary,
        [
            ("username", true, true, true),
            ("password", true, true, false),
            ("totp", true, false, false),
            ("notes", true, true, false),
            // The target's addresses in its order, then the source's the target lacks.
            ("uri:1", true, true, true),
            ("uri:2", false, true, false),
            ("uri:3", true, false, false),
            ("field:pin", true, true, false),
            ("field:region", false, true, false),
            ("field:team", true, false, false),
        ]
    );
    let words = format!("{rows:?}");
    for value in [SOURCE_PASSWORD, TARGET_PASSWORD, "JBSWY3DPEHPK3PXP", "pin-source", "pin-target"]
    {
        assert!(!words.contains(value), "(rows): expected no value | received: {words}");
    }
    assert_eq!(
        rows.iter().filter(|row| row.conflicts()).map(|row| row.field.as_str()).collect::<Vec<_>>(),
        ["password", "notes", "field:pin"]
    );
}

#[test]
fn a_pick_of_source_replaces_the_targets_value_and_names_the_password_history() {
    let (login, merged) = merged_login(&all_picks(VaultMergeKeep::Source));
    assert_eq!(login.password.as_deref().map(String::as_str), Some(SOURCE_PASSWORD));
    assert_eq!(login.notes.as_deref().map(String::as_str), Some("source notes"));
    assert_eq!(text_of(field_named(&login, "pin")).as_deref(), Some("pin-source"));
    // The target's password is replaced: the write puts it in the history by itself.
    assert!(merged.earlier_password.is_none());
    assert!(merged.changed.contains(&"password history".to_owned()), "{:?}", merged.changed);
}

#[test]
fn a_pick_of_target_keeps_the_targets_values_and_hands_the_sources_password_to_the_history() {
    let (login, merged) = merged_login(&all_picks(VaultMergeKeep::Target));
    assert_eq!(login.password.as_deref().map(String::as_str), Some(TARGET_PASSWORD));
    assert_eq!(login.notes.as_deref().map(String::as_str), Some("target notes"));
    assert_eq!(text_of(field_named(&login, "pin")).as_deref(), Some("pin-target"));
    assert_eq!(merged.earlier_password.as_deref().map(String::as_str), Some(SOURCE_PASSWORD));
    assert!(merged.changed.contains(&"password history".to_owned()), "{:?}", merged.changed);
}

#[test]
fn a_pick_of_both_keeps_the_targets_value_and_adds_the_sources_in_a_field_of_its_own() {
    let (login, merged) = merged_login(&all_picks(VaultMergeKeep::Both));
    assert_eq!(login.password.as_deref().map(String::as_str), Some(TARGET_PASSWORD));
    let password = field_named(&login, "password (from home)");
    assert!(
        matches!(&password.value, CustomValue::Hidden(Some(value)) if value.as_str() == SOURCE_PASSWORD),
        "(password field): expected a hidden field holding the source's password"
    );
    assert_eq!(text_of(field_named(&login, "notes (from home)")).as_deref(), Some("source notes"));
    assert!(
        matches!(&field_named(&login, "pin (from home)").value, CustomValue::Hidden(Some(value)) if value.as_str() == "pin-source"),
        "(pin field): expected the hidden kind of the source's field kept"
    );
    // The password stays where it is, and nothing is put in the history.
    assert!(merged.earlier_password.is_none());
    assert!(!merged.changed.contains(&"password history".to_owned()), "{:?}", merged.changed);
}

#[test]
fn what_only_the_source_has_is_added_and_the_rest_of_the_target_is_kept() {
    let (login, merged) = merged_login(&all_picks(VaultMergeKeep::Target));
    assert_eq!(login.totp.as_deref().map(String::as_str), Some("JBSWY3DPEHPK3PXP"));
    let uris: Vec<&str> = login.uris.iter().filter_map(|uri| uri.uri.as_deref()).collect();
    assert_eq!(
        uris,
        ["https://github.com", "https://docs.github.com", "https://gist.github.com"],
        "(addresses): expected the target's, then the source's it lacked"
    );
    assert_eq!(text_of(field_named(&login, "team")).as_deref(), Some("platform"));
    assert_eq!(text_of(field_named(&login, "region")).as_deref(), Some("eu"));
    assert_eq!(login.name, "GitHub");
    assert_eq!(merged.changed, ["TOTP", "URI", "field team", "password history"]);
}

#[test]
fn an_equal_pair_needs_no_pick_and_changes_nothing_in_the_target() {
    let item = EditableItem::Login(target_login());
    let merged = merge(&item, &item, &[], "home", "vault move").unwrap();
    assert_eq!(merged.item, item);
    assert!(merged.changed.is_empty() && merged.earlier_password.is_none());
}

#[test]
fn a_field_the_target_holds_empty_takes_the_sources_without_a_pick() {
    let mut target = target_login();
    target.password = secret("");
    target.fields[0] = CustomField::hidden("pin", Zeroizing::new(String::new()));
    let source = EditableItem::Login(source_login());
    let picks = [pick("notes", VaultMergeKeep::Target)];
    let merged =
        merge(&source, &EditableItem::Login(target), &picks, "home", "vault move").unwrap();
    let EditableItem::Login(login) = merged.item else { panic!("a login") };
    assert_eq!(login.password.as_deref().map(String::as_str), Some(SOURCE_PASSWORD));
    assert_eq!(text_of(field_named(&login, "pin")).as_deref(), Some("pin-source"));
    // The target had no password to give up: no history.
    assert!(!merged.changed.contains(&"password history".to_owned()), "{:?}", merged.changed);
}

#[test]
fn a_conflict_without_a_pick_is_refused_naming_the_fields_and_no_value() {
    let refusal = refusal_of_merge(&[pick("password", VaultMergeKeep::Source)]);
    assert_eq!(refusal.reason, "invalid-pick");
    let message = refusal.error.message;
    assert!(message.contains("none for notes, field:pin"), "{message}");
    for value in [SOURCE_PASSWORD, TARGET_PASSWORD, "source notes", "pin-source"] {
        assert!(!message.contains(value), "(message): expected no value | received: {message}");
    }
}

#[test]
fn a_pick_for_a_field_without_a_conflict_or_one_nobody_holds_or_one_twice_is_refused() {
    let mut picks = all_picks(VaultMergeKeep::Source);
    picks.push(pick("username", VaultMergeKeep::Target));
    let message = refusal_of_merge(&picks).error.message;
    assert!(message.contains("\"username\", which needs none"), "{message}");

    let mut picks = all_picks(VaultMergeKeep::Source);
    picks.push(pick("field:nothing", VaultMergeKeep::Source));
    let message = refusal_of_merge(&picks).error.message;
    assert!(message.contains("\"field:nothing\", which neither item holds"), "{message}");

    let mut picks = all_picks(VaultMergeKeep::Source);
    picks.push(pick("password", VaultMergeKeep::Target));
    let refusal = refusal_of_merge(&picks);
    assert_eq!(refusal.reason, "invalid-pick");
    assert!(
        refusal.error.message.contains("\"password\" picked twice"),
        "{}",
        refusal.error.message
    );

    // An address is a set: it never conflicts, so it takes no pick.
    let mut picks = all_picks(VaultMergeKeep::Source);
    picks.push(pick("uri:3", VaultMergeKeep::Source));
    let message = refusal_of_merge(&picks).error.message;
    assert!(message.contains("\"uri:3\", which needs none"), "{message}");
}

#[test]
fn items_that_do_not_merge_are_refused_as_not_mergeable() {
    let note = EditableItem::Note(NoteItem { name: "n".into(), ..NoteItem::default() });
    let login = EditableItem::Login(source_login());
    let card = EditableItem::Card(CardItem { name: "c".into(), ..CardItem::default() });
    for (source, target, words) in [
        (&login, &note, "a Login item and a SecureNote one"),
        (&card, &card, "the item that moves is a Card item"),
        (&login, &card, "the item it merges into is a Card item"),
    ] {
        let refusal = merge(source, target, &[], "home", "vault move").unwrap_err();
        assert_eq!(refusal.reason, "not-mergeable", "{}", refusal.error.message);
        assert!(refusal.error.message.contains(words), "{}", refusal.error.message);
    }

    let mut doubled = source_login();
    doubled.fields.push(CustomField::text("pin", "again"));
    let refusal = merge(
        &EditableItem::Login(doubled),
        &EditableItem::Login(target_login()),
        &[],
        "home",
        "vault move",
    )
    .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
    assert!(
        refusal.error.message.contains("two fields named \"pin\""),
        "{}",
        refusal.error.message
    );

    let mut unnamed = source_login();
    unnamed.fields.push(CustomField { name: None, value: CustomValue::Text(Some("x".into())) });
    let refusal =
        preview(&EditableItem::Login(unnamed), &EditableItem::Login(target_login()), "vault move")
            .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");

    let mut linked = target_login();
    linked
        .fields
        .push(CustomField { name: Some("team".into()), value: CustomValue::Linked(Some(100)) });
    let refusal =
        preview(&EditableItem::Login(source_login()), &EditableItem::Login(linked), "vault move")
            .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
}

#[test]
fn a_pick_of_both_that_would_reuse_a_name_the_target_has_is_refused() {
    let mut target = target_login();
    target.fields.push(CustomField::text("password (from home)", "taken"));
    let refusal = merge(
        &EditableItem::Login(source_login()),
        &EditableItem::Login(target),
        &all_picks(VaultMergeKeep::Both),
        "home",
        "vault move",
    )
    .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
    assert!(
        refusal.error.message.contains("\"password (from home)\""),
        "{}",
        refusal.error.message
    );
}

#[test]
fn an_address_is_equal_when_the_match_type_is_too() {
    let mut source = source_login();
    source.uris = vec![LoginUri {
        uri: Some("https://github.com".into()),
        match_type: Some(UriMatch::Exact),
    }];
    let rows =
        preview(&EditableItem::Login(source), &EditableItem::Login(target_login()), "vault move")
            .unwrap();
    let uris: Vec<(&str, bool, bool)> = rows
        .iter()
        .filter(|row| row.field.starts_with("uri:"))
        .map(|row| (row.field.as_str(), row.in_source, row.in_target))
        .collect();
    // The same address with another match type is another address.
    assert_eq!(uris, [("uri:1", false, true), ("uri:2", false, true), ("uri:3", true, false)]);
}

#[test]
fn two_notes_merge_their_text_and_fields() {
    let source = EditableItem::Note(NoteItem {
        name: "Wifi".into(),
        notes: secret("source text"),
        fields: vec![CustomField::text("room", "2")],
        ..NoteItem::default()
    });
    let target = EditableItem::Note(NoteItem {
        name: "Wifi".into(),
        notes: secret("target text"),
        fields: vec![CustomField::text("floor", "1")],
        ..NoteItem::default()
    });
    let merged =
        merge(&source, &target, &[pick("notes", VaultMergeKeep::Source)], "home", "vault move")
            .unwrap();
    let EditableItem::Note(note) = merged.item else { panic!("a note") };
    assert_eq!(note.notes.as_deref().map(String::as_str), Some("source text"));
    let names: Vec<&str> = note.fields.iter().filter_map(|field| field.name.as_deref()).collect();
    assert_eq!(names, ["floor", "room"]);
    assert_eq!(merged.changed, ["notes", "field room"]);
    assert!(merged.earlier_password.is_none());
}
