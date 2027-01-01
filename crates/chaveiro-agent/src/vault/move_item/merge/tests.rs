// SPDX-License-Identifier: GPL-3.0-or-later

//! #328: which fields two items hold, which differ, and what a pick leaves in the target.

use chaveiro_vault::model::{
    CardItem, CustomField, CustomValue, LoginItem, LoginUri, NoteItem, UriMatch,
};
use zeroize::Zeroizing;

use super::*;
use crate::vault::write::identity_words;

mod kinds;

#[test]
fn a_merge_and_a_write_word_an_identity_field_the_same_but_the_ssn() {
    let both: Vec<(Fixed, &str, ItemPart)> = Fixed::ALL
        .into_iter()
        .filter_map(|fixed| identity_words(fixed.name()).map(|(words, part)| (fixed, words, part)))
        .collect();
    assert_eq!(both.len(), 12, "(identity fields both word): expected 12 | received: {both:?}");
    for (fixed, words, part) in both {
        assert_eq!(part, fixed.part(), "({}): the part", fixed.name());
        let merged = if fixed == Fixed::Ssn { "social security number" } else { words };
        assert_eq!(fixed.words(), merged, "({}): the words", fixed.name());
    }
}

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

/// [`all_picks`] and a pick for the TOTP, for a target that holds another one.
fn all_picks_with_totp(keep: VaultMergeKeep) -> Vec<VaultMergePick> {
    let mut picks = all_picks(keep);
    picks.push(pick("totp", keep));
    picks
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

/// What the merge calls the password history a changed password joins.
fn password_history_named() -> Named {
    Named::new("password history", ItemPart::PasswordHistory)
}

#[test]
fn every_name_a_merge_gives_a_change_carries_the_part_it_stands_for() {
    let (_, merged) = merged_login(&all_picks(VaultMergeKeep::Source));
    assert_eq!(
        merged.changed,
        [
            Named::new("password", ItemPart::Password),
            Named::new("TOTP", ItemPart::Totp),
            Named::new("notes", ItemPart::Notes),
            Named::new("URI", ItemPart::Uri),
            Named::new("hidden field pin", ItemPart::HiddenField { name: "pin".into() }),
            Named::new("field team", ItemPart::Field { name: "team".into() }),
            password_history_named(),
        ],
        "(merge changes): expected each English name beside its part"
    );
    assert_eq!(
        merged.replaced,
        [
            Named::new("password", ItemPart::Password),
            Named::new("field \u{201c}pin\u{201d}", ItemPart::Field { name: "pin".into() }),
        ],
        "(merge replaced): expected the secrets the picks overwrite, named as the dialog does"
    );
}

#[test]
fn a_custom_field_name_reaches_its_part_as_the_user_wrote_it() {
    let hostile = "team\n\"quoted\" \u{1b}[31m";
    let named = custom_named(&CustomField::text(hostile, "x"));
    assert_eq!(
        named.part,
        ItemPart::Field { name: hostile.to_owned() },
        "(custom field part): expected the name unchanged, for the client to quote"
    );
    let quoted = quoted_field_named(hostile);
    assert_eq!(quoted.part, ItemPart::Field { name: hostile.to_owned() });
}

#[test]
fn what_a_pick_of_target_leaves_out_carries_its_part() {
    let (_, merged) = merged_login(&all_picks(VaultMergeKeep::Target));
    assert_eq!(
        merged.discarded,
        [Named::new("notes", ItemPart::Notes)],
        "(merge discarded): expected the notes, beside their part"
    );
}

#[test]
fn no_part_of_a_merge_holds_a_value() {
    let (_, merged) = merged_login(&all_picks(VaultMergeKeep::Source));
    let (_, kept) = merged_login(&all_picks(VaultMergeKeep::Target));
    let words = format!("{:?} {:?}", merged, kept);
    let parts = format!(
        "{:?} {:?} {:?} {:?} {:?} {:?}",
        merged.changed,
        merged.discarded,
        merged.replaced,
        kept.changed,
        kept.discarded,
        kept.replaced
    );
    for value in [SOURCE_PASSWORD, TARGET_PASSWORD, "JBSWY3DPEHPK3PXP", "pin-source", "pin-target"]
    {
        assert!(
            !words.contains(value) && !parts.contains(value),
            "(merge parts): expected no value | received: {parts}"
        );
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
    assert!(merged.changed.contains(&password_history_named()), "{:?}", merged.changed);
}

#[test]
fn a_pick_of_target_keeps_the_targets_values_and_hands_the_sources_password_to_the_history() {
    let (login, merged) = merged_login(&all_picks(VaultMergeKeep::Target));
    assert_eq!(login.password.as_deref().map(String::as_str), Some(TARGET_PASSWORD));
    assert_eq!(login.notes.as_deref().map(String::as_str), Some("target notes"));
    assert_eq!(text_of(field_named(&login, "pin")).as_deref(), Some("pin-target"));
    assert_eq!(merged.earlier_password.as_deref().map(String::as_str), Some(SOURCE_PASSWORD));
    assert!(merged.changed.contains(&password_history_named()), "{:?}", merged.changed);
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
    assert!(!merged.changed.contains(&password_history_named()), "{:?}", merged.changed);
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
    // The target's pick sets the source's hidden `pin` aside in a field of its own; the notes
    // it leaves out are in `discarded`, and neither is in the other's list.
    assert_eq!(
        merged.changed,
        ["TOTP", "URI", "hidden field pin (from home)", "field team", "password history"]
    );
    assert_eq!(merged.discarded, ["notes"]);
}

#[test]
fn a_pick_of_target_keeps_the_sources_totp_in_a_hidden_field() {
    let mut target = target_login();
    target.totp = secret("TARGETTOTPSECRET");
    let merged = merge(
        &EditableItem::Login(source_login()),
        &EditableItem::Login(target),
        &all_picks_with_totp(VaultMergeKeep::Target),
        "home",
        "vault move",
    )
    .unwrap();
    let EditableItem::Login(login) = merged.item.clone() else { panic!("(merged item): a login") };
    assert_eq!(login.totp.as_deref().map(String::as_str), Some("TARGETTOTPSECRET"));
    let kept = field_named(&login, "totp (from home)");
    assert!(
        matches!(&kept.value, CustomValue::Hidden(Some(value)) if value.as_str() == "JBSWY3DPEHPK3PXP"),
        "(totp field): expected a hidden field holding the source's TOTP | received: {:?}",
        kept.value
    );
    assert!(
        merged.changed.contains(&Named::new(
            "hidden field totp (from home)",
            ItemPart::HiddenField { name: "totp (from home)".to_owned() }
        )),
        "(changed): expected the set-aside TOTP named | received: {:?}",
        merged.changed
    );
    assert!(
        !merged.discarded.iter().any(|named| named.words.contains("totp")),
        "{:?}",
        merged.discarded
    );
}

#[test]
fn a_pick_of_target_names_every_other_value_it_leaves_out_and_keeps_no_text_of_it() {
    let mut source = source_login();
    source.username = Some("source-user".into());
    source.fields.push(CustomField::boolean("active", true));
    let mut target = target_login();
    target.fields.push(CustomField::boolean("active", false));
    let merged = merge(
        &EditableItem::Login(source),
        &EditableItem::Login(target),
        &[
            pick("username", VaultMergeKeep::Target),
            pick("password", VaultMergeKeep::Target),
            pick("notes", VaultMergeKeep::Target),
            pick("field:pin", VaultMergeKeep::Target),
            pick("field:active", VaultMergeKeep::Target),
        ],
        "home",
        "vault move",
    )
    .unwrap();
    assert_eq!(merged.discarded, ["user name", "notes", "field \u{201c}active\u{201d}"]);
    let words = format!("{merged:?}");
    for value in ["source-user", "source notes", SOURCE_PASSWORD, TARGET_PASSWORD, "pin-source"] {
        assert!(!words.contains(value), "(merged debug): expected no value | received: {words}");
    }
}

#[test]
fn a_pick_of_source_or_both_leaves_nothing_out() {
    for keep in [VaultMergeKeep::Source, VaultMergeKeep::Both] {
        let (_, merged) = merged_login(&all_picks(keep));
        assert!(
            merged.discarded.is_empty(),
            "(left out under {keep:?}): expected none | received: {:?}",
            merged.discarded
        );
    }
}

#[test]
fn a_source_field_already_named_like_a_set_aside_value_is_refused_and_nothing_is_lost() {
    // An earlier merge from this vault left `password (from home)` in the source.
    let mut source = source_login();
    // Without the guard the source's field would land on the set-aside password.
    source.fields.push(CustomField::hidden("password (from home)", Zeroizing::new("old".into())));
    let refusal = merge(
        &EditableItem::Login(source),
        &EditableItem::Login(target_login()),
        &all_picks(VaultMergeKeep::Both),
        "home",
        "vault move",
    )
    .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
    assert!(
        refusal.error.message.contains("\"password (from home)\""),
        "(refusal): expected the field named | received: {}",
        refusal.error.message
    );
    // The same name from a pick of target: a TOTP set aside meets a source field of its name.
    let mut target = target_login();
    target.totp = secret("TARGETTOTPSECRET");
    let mut source = source_login();
    source.fields.push(CustomField::text("totp (from home)", "x"));
    let refusal = merge(
        &EditableItem::Login(source),
        &EditableItem::Login(target),
        &all_picks_with_totp(VaultMergeKeep::Target),
        "home",
        "vault move",
    )
    .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
}

#[test]
fn two_values_set_aside_never_share_a_name() {
    // A custom field is named like the other value a pick would set aside under that name.
    let mut source = source_login();
    source.fields = vec![CustomField::text("username", "source-side")];
    let mut target = target_login();
    target.fields = vec![CustomField::text("username", "target-side")];
    source.username = Some("source-user".into());
    let refusal = merge(
        &EditableItem::Login(source),
        &EditableItem::Login(target),
        &[
            pick("username", VaultMergeKeep::Both),
            pick("field:username", VaultMergeKeep::Both),
            pick("password", VaultMergeKeep::Target),
            pick("notes", VaultMergeKeep::Target),
        ],
        "home",
        "vault move",
    )
    .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
    assert!(
        refusal.error.message.contains("\"username (from home)\""),
        "(refusal): expected the shared name | received: {}",
        refusal.error.message
    );
}

#[test]
fn putting_a_field_over_the_name_of_a_set_aside_value_is_refused() {
    let mut fields = vec![CustomField::text("region", "eu")];
    let aside = vec!["password (from home)".to_owned()];
    let refusal = put_field(
        &mut fields,
        CustomField::text("password (from home)", "x"),
        &aside,
        "vault move",
    )
    .unwrap_err();
    assert_eq!(refusal.reason, "not-mergeable");
    assert_eq!(fields.len(), 1, "(fields): expected the list untouched | received: {fields:?}");
    put_field(&mut fields, CustomField::text("region", "us"), &aside, "vault move").unwrap();
    assert_eq!(text_of(&fields[0]).as_deref(), Some("us"));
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
    assert!(!merged.changed.contains(&password_history_named()), "{:?}", merged.changed);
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
    let identity = EditableItem::Identity(Box::default());
    let ssh_key = EditableItem::SshKey(NoteItem { name: "k".into(), ..NoteItem::default() });
    for (source, target, words) in [
        (&login, &note, "a Login item and a SecureNote one"),
        (&card, &identity, "a Card item and a Identity one"),
        (&card, &ssh_key, "a Card item and a SshKey one"),
        (&ssh_key, &note, "a SshKey item and a SecureNote one"),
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
