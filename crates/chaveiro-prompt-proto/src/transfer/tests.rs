// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::action::{Action, LoginChange};
use crate::response::{Rejection, Verdict};

#[test]
fn a_move_has_a_stable_wire_form_that_leaves_out_what_is_unset() {
    let moved = Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: None,
        changes: vec![LoginChange::Named { what: "password".into(), part: None }],
        left_behind: vec![
            LeftBehind::History { count: 3 },
            LeftBehind::Tags { count: 1 },
            LeftBehind::Folder { folder: "Servers".into() },
        ],
        deletes_for_good: true,
        looser: true,
    };
    let json = serde_json::to_value(&moved).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "move-item", "from": "home", "to": "work",
            "changes": [{ "change": "named", "what": "password" }],
            "left-behind": [
                { "type": "history", "count": 3 },
                { "type": "tags", "count": 1 },
                { "type": "folder", "folder": "Servers" },
            ],
            "deletes-for-good": true, "looser": true,
        }),
        "(move action): expected kebab-case names"
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), moved);
    let plain = Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: None,
        changes: Vec::new(),
        left_behind: Vec::new(),
        deletes_for_good: false,
        looser: false,
    };
    assert_eq!(
        serde_json::to_value(&plain).unwrap(),
        serde_json::json!({ "type": "move-item", "from": "home", "to": "work" })
    );
}

#[test]
fn a_merge_names_the_item_it_goes_into_on_the_wire() {
    let merge = Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: Some("GitHub".into()),
        changes: vec![LoginChange::Named { what: "password".into(), part: None }],
        left_behind: Vec::new(),
        deletes_for_good: false,
        looser: false,
    };
    let json = serde_json::to_value(&merge).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "move-item", "from": "home", "to": "work", "into": "GitHub",
            "changes": [{ "change": "named", "what": "password" }],
        }),
        "(merge action): expected the target item next to the vaults"
    );
    assert_eq!(serde_json::from_value::<Action>(json).unwrap(), merge);
}

/// Every part with its name on the wire.
fn every_part_on_the_wire() -> Vec<(ItemPart, serde_json::Value)> {
    let plain = |part, name| (part, serde_json::json!({ "part": name }));
    let named = |part, kind, name: &str| (part, serde_json::json!({ "part": kind, "name": name }));
    vec![
        plain(ItemPart::UserName, "user-name"),
        plain(ItemPart::Uri, "uri"),
        plain(ItemPart::Password, "password"),
        plain(ItemPart::PasswordHistory, "password-history"),
        plain(ItemPart::Totp, "totp"),
        plain(ItemPart::Notes, "notes"),
        plain(ItemPart::Favorite, "favorite"),
        plain(ItemPart::PrivateKey, "private-key"),
        plain(ItemPart::CardNumber, "card-number"),
        plain(ItemPart::CardSecurityCode, "card-security-code"),
        plain(ItemPart::CardholderName, "cardholder-name"),
        plain(ItemPart::Brand, "brand"),
        plain(ItemPart::ExpiryDate, "expiry-date"),
        plain(ItemPart::Title, "title"),
        plain(ItemPart::FirstName, "first-name"),
        plain(ItemPart::MiddleName, "middle-name"),
        plain(ItemPart::LastName, "last-name"),
        plain(ItemPart::AddressLine1, "address-line-1"),
        plain(ItemPart::AddressLine2, "address-line-2"),
        plain(ItemPart::AddressLine3, "address-line-3"),
        plain(ItemPart::City, "city"),
        plain(ItemPart::State, "state"),
        plain(ItemPart::PostalCode, "postal-code"),
        plain(ItemPart::Country, "country"),
        plain(ItemPart::Company, "company"),
        plain(ItemPart::Email, "email"),
        plain(ItemPart::Phone, "phone"),
        plain(ItemPart::SocialSecurityNumber, "social-security-number"),
        plain(ItemPart::PassportNumber, "passport-number"),
        plain(ItemPart::LicenceNumber, "licence-number"),
        named(ItemPart::Field { name: "team".into() }, "field", "team"),
        named(ItemPart::HiddenField { name: "pin".into() }, "hidden-field", "pin"),
        named(ItemPart::Checkbox { name: "ok".into() }, "checkbox", "ok"),
        plain(ItemPart::UriOrder, "uri-order"),
        plain(ItemPart::FieldOrder, "field-order"),
        named(ItemPart::FieldRemoval { name: "old".into() }, "field-removal", "old"),
        plain(ItemPart::NoLongerFavorite, "no-longer-favorite"),
        plain(ItemPart::Policy, "policy"),
    ]
}

#[test]
fn every_part_has_a_stable_wire_form() {
    for (part, json) in every_part_on_the_wire() {
        assert_eq!(serde_json::to_value(&part).unwrap(), json, "(wire form of {part:?})");
        assert_eq!(serde_json::from_value::<ItemPart>(json).unwrap(), part);
    }
}

#[test]
fn a_part_from_a_newer_daemon_reads_as_other_and_the_words_beside_it_stay() {
    let part: ItemPart =
        serde_json::from_value(serde_json::json!({ "part": "attachments", "count": 2 })).unwrap();
    assert_eq!(part, ItemPart::Other, "(unknown part): expected the catch-all variant");
    let change: LoginChange = serde_json::from_value(serde_json::json!({
        "change": "named", "what": "attachments", "part": { "part": "attachments" }
    }))
    .unwrap();
    assert_eq!(
        change,
        LoginChange::Named { what: "attachments".into(), part: Some(ItemPart::Other) },
        "(named change): expected the English words kept beside an unknown part"
    );
}

#[test]
fn a_name_with_a_part_has_a_wire_form_and_one_without_reads_as_before() {
    let with_part = LoginChange::Named {
        what: "hidden field pin".into(),
        part: Some(ItemPart::HiddenField { name: "pin".into() }),
    };
    let json = serde_json::to_value(&with_part).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "change": "named", "what": "hidden field pin",
            "part": { "part": "hidden-field", "name": "pin" }
        }),
        "(named change): expected the part beside the English words"
    );
    assert_eq!(serde_json::from_value::<LoginChange>(json).unwrap(), with_part);

    // What a daemon older than the field sends.
    let older: LoginChange =
        serde_json::from_value(serde_json::json!({ "change": "named", "what": "notes" })).unwrap();
    assert_eq!(older, LoginChange::Named { what: "notes".into(), part: None });
}

#[test]
fn a_field_changing_kind_has_a_wire_form_and_reads_as_before_without_it() {
    let with = LoginChange::FieldKind {
        what: "hidden field pin, now shown".into(),
        caution: true,
        field: Some(FieldKindChange {
            was: ItemPart::HiddenField { name: "pin".into() },
            now: FieldBecomes::Shown,
        }),
    };
    let json = serde_json::to_value(&with).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "change": "field-kind", "what": "hidden field pin, now shown", "caution": true,
            "field": { "was": { "part": "hidden-field", "name": "pin" }, "now": "shown" }
        }),
        "(field-kind change): expected the values beside the English words"
    );
    assert_eq!(serde_json::from_value::<LoginChange>(json).unwrap(), with);

    // What a daemon older than the values sends.
    let older: LoginChange = serde_json::from_value(serde_json::json!({
        "change": "field-kind", "what": "field team, now a checkbox"
    }))
    .unwrap();
    assert_eq!(
        older,
        LoginChange::FieldKind {
            what: "field team, now a checkbox".into(),
            caution: false,
            field: None
        }
    );

    // A kind from a newer daemon reads as `Other`, with the English words beside it.
    let newer: LoginChange = serde_json::from_value(serde_json::json!({
        "change": "field-kind", "what": "field team, now linked",
        "field": { "was": { "part": "field", "name": "team" }, "now": "linked" }
    }))
    .unwrap();
    assert_eq!(
        newer,
        LoginChange::FieldKind {
            what: "field team, now linked".into(),
            caution: false,
            field: Some(FieldKindChange {
                was: ItemPart::Field { name: "team".into() },
                now: FieldBecomes::Other
            }),
        }
    );
}

/// #397, a mixed install: what a prompter written before the parts and the reasons does
/// with the lines of a daemon that sends them. The shapes below are the contract as it
/// stood, with the same `deny_unknown_fields` the real types have.
///
/// - A verdict line is the line it always was: a refusal to try again stays a retry.
/// - A change without a part is the line it always was, so a request that names nothing
///   with a part is read.
/// - A change with a part is refused, which ends the dialog as a denial: the prompter
///   and the daemon ship together, and a daemon older than its prompter sends none.
#[test]
fn a_prompter_before_the_parts_reads_what_it_always_read_and_refuses_a_part() {
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(tag = "verdict", rename_all = "kebab-case", deny_unknown_fields)]
    enum VerdictBefore {
        Accepted,
        Rejected { message: String },
        Cancelled,
    }
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(tag = "change", rename_all = "kebab-case", deny_unknown_fields)]
    enum ChangeBefore {
        Named {
            what: String,
        },
        FieldKind {
            what: String,
            #[serde(default)]
            caution: bool,
        },
    }

    let rejected = Verdict::Rejected {
        message: Rejection::WrongMasterPassword.english().into(),
        reason: Some(Rejection::WrongMasterPassword),
    };
    let line = serde_json::to_string(&rejected).unwrap();
    assert_eq!(
        serde_json::from_str::<VerdictBefore>(&line).unwrap(),
        VerdictBefore::Rejected { message: "Wrong master password. Try again.".into() },
        "(verdict line read by an older prompter): expected a retry"
    );

    let without =
        serde_json::to_string(&LoginChange::Named { what: "notes".into(), part: None }).unwrap();
    assert_eq!(
        serde_json::from_str::<ChangeBefore>(&without).unwrap(),
        ChangeBefore::Named { what: "notes".into() },
        "(change without a part read by an older prompter)"
    );

    let with = serde_json::to_string(&LoginChange::Named {
        what: "notes".into(),
        part: Some(ItemPart::Notes),
    })
    .unwrap();
    let refused = serde_json::from_str::<ChangeBefore>(&with).unwrap_err().to_string();
    assert!(
        refused.contains("unknown field `part`"),
        "(change with a part read by an older prompter): expected it refused for the part | received: {refused}"
    );

    // A field-kind line without its values is the line it always was; with them, it is
    // refused for the new field, as a part is.
    let field_kind = |field| LoginChange::FieldKind {
        what: "field team, now a checkbox".into(),
        caution: false,
        field,
    };
    assert_eq!(
        serde_json::from_str::<ChangeBefore>(&serde_json::to_string(&field_kind(None)).unwrap())
            .unwrap(),
        ChangeBefore::FieldKind { what: "field team, now a checkbox".into(), caution: false },
        "(field-kind change without values read by an older prompter)"
    );
    let refused = serde_json::from_str::<ChangeBefore>(
        &serde_json::to_string(&field_kind(Some(FieldKindChange {
            was: ItemPart::Field { name: "team".into() },
            now: FieldBecomes::Checkbox,
        })))
        .unwrap(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        refused.contains("unknown field `field`"),
        "(field-kind change with values read by an older prompter): expected it refused for the values | received: {refused}"
    );
}

#[test]
fn what_a_merge_leaves_out_or_replaces_has_a_part_on_the_wire() {
    let left_out = LeftBehind::LeftOut {
        what: "field \u{201c}team\u{201d}".into(),
        part: Some(ItemPart::Field { name: "team".into() }),
    };
    let json = serde_json::to_value(&left_out).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "type": "left-out", "what": "field \u{201c}team\u{201d}",
            "part": { "part": "field", "name": "team" }
        })
    );
    assert_eq!(serde_json::from_value::<LeftBehind>(json).unwrap(), left_out);
    let replaced = LeftBehind::Replaced { what: "card number".into(), part: None };
    let json = serde_json::to_value(&replaced).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "type": "replaced", "what": "card number" }),
        "(replaced): expected no part when there is none, as an older daemon sends it"
    );
    assert_eq!(serde_json::from_value::<LeftBehind>(json).unwrap(), replaced);
}

#[test]
fn a_custom_field_name_travels_as_the_user_wrote_it() {
    let name = "team\n\"quoted\" \u{1b}[31m {braces}";
    let part = ItemPart::Field { name: name.into() };
    let json = serde_json::to_string(&part).unwrap();
    assert!(!json.contains('\n') && !json.contains('\u{1b}'), "(wire line): {json}");
    assert_eq!(serde_json::from_str::<ItemPart>(&json).unwrap(), part);
}
