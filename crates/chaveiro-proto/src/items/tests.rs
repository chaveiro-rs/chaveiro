// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::item_writes::VaultIdentityFields;
use crate::request::{AnswerWait, Request};
use crate::response::Response;
use crate::test_support::{request_line, sample_field, sample_item};
use crate::wire::{decode_request, write_response};

#[test]
fn folder_requests_and_their_answers_have_a_stable_wire_form() {
    let line = |response: &Response| {
        let mut line = Vec::new();
        write_response(&mut line, response).unwrap();
        String::from_utf8(line).unwrap()
    };
    assert_eq!(
        request_line(&Request::VaultFolderRename {
            folder: "Work/Bank".into(),
            name: "Money".into()
        }),
        "{\"version\":1,\"request\":\"vault-folder-rename\",\"folder\":\"Work/Bank\",\
         \"name\":\"Money\"}\n"
    );
    assert_eq!(
        request_line(&Request::VaultFolderMove { folder: "Bank".into(), parent: None }),
        "{\"version\":1,\"request\":\"vault-folder-move\",\"folder\":\"Bank\"}\n",
        "(move to the top level): expected no parent on the wire"
    );
    assert_eq!(
        request_line(&Request::VaultFolders { prompt: true }),
        "{\"version\":1,\"request\":\"vault-folders\"}\n",
        "(a list that asks): expected the default left off, as for the item lists"
    );
    assert_eq!(
        line(&Response::VaultFolders {
            folders: vec![
                VaultFolder { path: "Work".into(), items: 3, trashed: false },
                VaultFolder { path: "Old".into(), items: 0, trashed: true },
            ]
        }),
        "{\"response\":\"vault-folders\",\"folders\":[{\"path\":\"Work\",\"items\":3},\
         {\"path\":\"Old\",\"items\":0,\"trashed\":true}]}\n"
    );
    assert_eq!(
        line(&Response::VaultFolderWritten(VaultFolderWritten {
            folder: "Work/Bank".into(),
            now_at: None,
            items: 2,
            deleted_for_good: true,
            items_kept: false,
            sync_problem: None,
        })),
        "{\"response\":\"vault-folder-written\",\"folder\":\"Work/Bank\",\"items\":2,\
         \"deleted_for_good\":true}\n"
    );
}

#[test]
fn emptying_the_trash_and_its_answer_have_a_stable_wire_form() {
    assert_eq!(
        request_line(&Request::VaultTrashEmpty),
        "{\"version\":1,\"request\":\"vault-trash-empty\"}\n"
    );
    assert_eq!(
        Request::VaultTrashEmpty.answer_wait(),
        AnswerWait::OnPerson,
        "(empty the trash): expected a wait on the person, as for the other writes"
    );
    let mut line = Vec::new();
    write_response(
        &mut line,
        &Response::VaultTrashEmptied(VaultTrashEmptied {
            items: 4,
            folders: 1,
            sync_problem: None,
            left: 0,
        }),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault-trash-emptied\",\"items\":4,\"folders\":1}\n"
    );
}

#[test]
fn history_requests_and_their_answers_have_a_stable_wire_form() {
    let line = |response: &Response| {
        let mut line = Vec::new();
        write_response(&mut line, response).unwrap();
        String::from_utf8(line).unwrap()
    };
    assert_eq!(
        request_line(&Request::VaultHistory { item: "GitHub".into(), prompt: false }),
        "{\"version\":1,\"request\":\"vault-history\",\"item\":\"GitHub\",\"prompt\":false}\n"
    );
    assert_eq!(
        request_line(&Request::VaultHistoryRestore { item: "GitHub".into(), number: 2 }),
        "{\"version\":1,\"request\":\"vault-history-restore\",\"item\":\"GitHub\",\
         \"number\":2}\n"
    );
    assert_eq!(
        request_line(&Request::VaultHistoryRemove { item: "GitHub".into(), number: None }),
        "{\"version\":1,\"request\":\"vault-history-remove\",\"item\":\"GitHub\"}\n"
    );
    assert_eq!(
        line(&Response::VaultHistory(VaultHistory {
            id: "0a0a".into(),
            item: "GitHub".into(),
            versions: vec![VaultHistoryVersion {
                number: 1,
                saved: Some("2026-12-01T10:00:00.000Z".into()),
                differs: vec![
                    VaultHistoryField::Password,
                    VaultHistoryField::Custom { name: "Pin".into() },
                ],
            }],
        })),
        "{\"response\":\"vault-history\",\"id\":\"0a0a\",\"item\":\"GitHub\",\"versions\":[{\
         \"number\":1,\"saved\":\"2026-12-01T10:00:00.000Z\",\"differs\":[{\"field\":\"password\"},{\
         \"field\":\"custom\",\"name\":\"Pin\"}]}]}\n"
    );
    assert_eq!(
        line(&Response::VaultHistoryWritten(VaultHistoryWritten {
            item: "GitHub".into(),
            number: None,
            removed: 2,
            versions: 0,
            sync_problem: None,
        })),
        "{\"response\":\"vault-history-written\",\"item\":\"GitHub\",\"removed\":2,\
         \"versions\":0}\n"
    );
    // A field a newer daemon names reads as something else, not as a failure.
    assert_eq!(
        serde_json::from_str::<VaultHistoryField>(r#"{"field":"a-newer-part"}"#).unwrap(),
        VaultHistoryField::Other
    );
    // A prompt is the default, so a client that leaves it out gets the dialog.
    assert_eq!(
        serde_json::from_str::<Request>(r#"{"request":"vault-history","item":"a"}"#).unwrap(),
        Request::VaultHistory { item: "a".into(), prompt: true }
    );
}

#[test]
fn item_requests_have_a_stable_wire_form() {
    assert_eq!(
        request_line(&Request::VaultItems { search: None, prompt: true }),
        "{\"version\":1,\"request\":\"vault-items\"}\n"
    );
    assert_eq!(
        request_line(&Request::VaultItems { search: Some("git".into()), prompt: true }),
        "{\"version\":1,\"request\":\"vault-items\",\"search\":\"git\"}\n"
    );
    assert_eq!(
        request_line(&Request::VaultItems { search: None, prompt: false }),
        "{\"version\":1,\"request\":\"vault-items\",\"prompt\":false}\n"
    );
    assert_eq!(
        request_line(&Request::VaultSearch { search: "pin 90".into(), prompt: true }),
        "{\"version\":1,\"request\":\"vault-search\",\"search\":\"pin 90\"}\n"
    );
    // A client older than the field asks, as it always did.
    let older = decode_request(b"{\"version\":1,\"request\":\"vault-items\"}").unwrap();
    assert_eq!(older.request, Request::VaultItems { search: None, prompt: true });
    let get = |prompt| Request::VaultGet { item: "GitHub".into(), field: "totp".into(), prompt };
    assert_eq!(
        request_line(&get(true)),
        "{\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"totp\"}\n"
    );
    assert_eq!(
        request_line(&get(false)),
        "{\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"totp\",\"prompt\":false}\n"
    );
}

#[test]
fn the_reprompt_flag_is_absent_unless_set_and_an_older_listing_has_none() {
    let older: VaultItem = serde_json::from_str(r#"{"id":"1","name":"a","type":"login"}"#).unwrap();
    assert!(!older.reprompt, "(older agent): expected no re-prompt");
    let wire = serde_json::to_string(&older).unwrap();
    assert!(!wire.contains("reprompt"), "(not set): expected no field | received: {wire}");

    let guarded = VaultItem { reprompt: true, ..older };
    let wire = serde_json::to_string(&guarded).unwrap();
    assert!(wire.contains(r#""reprompt":true"#), "(set): expected the field | received: {wire}");
}

#[test]
fn a_card_and_an_identity_list_their_plain_fields_and_an_older_listing_lists_none() {
    let card = VaultItem {
        item_type: VaultItemType::Card,
        card: Some(VaultListedCard {
            cardholder_name: Some("Ana Souza".into()),
            brand: Some("Visa".into()),
            exp_month: Some("7".into()),
            exp_year: Some("2031".into()),
        }),
        ..sample_item()
    };
    let json = serde_json::to_string(&card).unwrap();
    assert!(
        json.ends_with(
            r#""card":{"cardholder_name":"Ana Souza","brand":"Visa","exp_month":"7","exp_year":"2031"}}"#
        ),
        "received: {json}"
    );
    assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), card);

    let identity = VaultItem {
        item_type: VaultItemType::Identity,
        identity: Some(VaultListedIdentity {
            first_name: Some("Ana".into()),
            city: Some("Recife".into()),
            ..VaultListedIdentity::default()
        }),
        ..sample_item()
    };
    let json = serde_json::to_string(&identity).unwrap();
    assert!(json.ends_with(r#""identity":{"first_name":"Ana","city":"Recife"}}"#), "{json}");
    assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), identity);

    // An older daemon lists neither; an older client skips what it does not know.
    let older = serde_json::from_str::<VaultItem>(r#"{"id":"1","name":"V","type":"card"}"#);
    assert_eq!(older.map(|item| (item.card, item.identity)).ok(), Some((None, None)));
    let mut newer: serde_json::Value = serde_json::to_value(&card).unwrap();
    newer["a_field_from_the_future"] = serde_json::json!(1);
    assert!(serde_json::from_value::<VaultItem>(newer).is_ok());
}

#[test]
fn the_listed_identity_fields_are_the_identity_fields_less_its_three_numbers() {
    let listed: Vec<&str> =
        VaultListedIdentity::default().named().iter().map(|(name, _)| *name).collect();
    let secrets = ["ssn", "passport_number", "license_number"];
    let written: Vec<&str> = VaultIdentityFields::default()
        .named()
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| !secrets.contains(name))
        .collect();
    let (mut listed_sorted, mut written_sorted) = (listed.clone(), written);
    listed_sorted.sort_unstable();
    written_sorted.sort_unstable();
    assert_eq!(listed_sorted, written_sorted);
    // No name of a secret can reach the listing's wire form.
    let full = VaultListedIdentity {
        title: Some("x".into()),
        first_name: Some("x".into()),
        middle_name: Some("x".into()),
        last_name: Some("x".into()),
        username: Some("x".into()),
        company: Some("x".into()),
        email: Some("x".into()),
        phone: Some("x".into()),
        address1: Some("x".into()),
        address2: Some("x".into()),
        address3: Some("x".into()),
        city: Some("x".into()),
        state: Some("x".into()),
        postal_code: Some("x".into()),
        country: Some("x".into()),
    };
    let json = serde_json::to_string(&full).unwrap();
    for secret in secrets.iter().chain(&["number", "code"]) {
        assert!(
            !json.contains(&format!("\"{secret}\"")),
            "(listed identity): expected no field {secret} | received: {json}"
        );
    }
    let card = serde_json::to_string(&VaultListedCard::default()).unwrap();
    assert_eq!(card, "{}");
}

#[test]
fn an_item_lists_its_custom_fields_by_name_and_kind_and_reads_a_newer_kind_as_other() {
    let field = |name: &str, kind| VaultFieldSummary { name: name.into(), kind };
    let listed = VaultItem {
        custom_fields: Some(vec![
            field("team", VaultFieldKind::Text),
            field("PIN", VaultFieldKind::Hidden),
            field("admin", VaultFieldKind::Boolean),
            field("login", VaultFieldKind::Linked),
        ]),
        ..sample_item()
    };
    let json = serde_json::to_string(&listed).unwrap();
    assert!(
        json.ends_with(
            r#""custom_fields":[{"name":"team","kind":"text"},{"name":"PIN","kind":"hidden"},{"name":"admin","kind":"boolean"},{"name":"login","kind":"linked"}]}"#
        ),
        "received: {json}"
    );
    assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), listed);
    let newer: VaultFieldSummary = serde_json::from_str(r#"{"name":"x","kind":"date"}"#).unwrap();
    assert_eq!(newer.kind, VaultFieldKind::Other);
    // An older daemon says nothing of the kinds.
    let older: VaultItem =
        serde_json::from_str(r#"{"id":"1","name":"GitHub","type":"login"}"#).unwrap();
    assert_eq!(older.custom_fields, None);
}

#[test]
fn an_item_says_why_a_write_would_be_refused_and_an_older_listing_says_nothing() {
    let refused = VaultItem {
        edit_refusal: Some("(vault edit \"GitHub\"): expected a personal item".into()),
        trash_refusal: Some("(vault rm \"GitHub\"): expected a personal item".into()),
        ..sample_item()
    };
    let json = serde_json::to_string(&refused).unwrap();
    assert!(
        json.ends_with(
            r#""edit_refusal":"(vault edit \"GitHub\"): expected a personal item","trash_refusal":"(vault rm \"GitHub\"): expected a personal item"}"#
        ),
        "received: {json}"
    );
    assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), refused);
    // A writable item, and the listing of a daemon older than the fields, carry neither.
    let writable = serde_json::to_string(&sample_item()).unwrap();
    assert!(!writable.contains("refusal"), "received: {writable}");
    let older = r#"{"id":"1","name":"GitHub","type":"login"}"#;
    let read = serde_json::from_str::<VaultItem>(older).unwrap();
    assert_eq!((read.edit_refusal, read.trash_refusal), (None, None));
}

#[test]
fn an_item_says_where_it_is_filed_and_which_fields_are_set_only_when_there_is_something() {
    let filed = VaultItem {
        favorite: true,
        folder: Some("Work".into()),
        filled_fields: Some(vec!["password".into(), "Recovery".into()]),
        ..sample_item()
    };
    let json = serde_json::to_string(&filed).unwrap();
    assert!(
        json.ends_with(
            r#""favorite":true,"folder":"Work","filled_fields":["password","Recovery"]}"#
        ),
        "received: {json}"
    );
    assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), filed);
    // Nothing set is not the same as not said: an empty list stays on the wire.
    let bare = VaultItem { filled_fields: Some(Vec::new()), ..sample_item() };
    let json = serde_json::to_string(&bare).unwrap();
    assert!(json.ends_with(r#""filled_fields":[]}"#), "received: {json}");
    assert!(!json.contains("favorite") && !json.contains("folder"), "received: {json}");
}

#[test]
fn item_answers_have_a_stable_wire_form() {
    let mut line = Vec::new();
    write_response(&mut line, &Response::VaultItems { items: vec![sample_item()] }).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault-items\",\"items\":[{\"id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\",\
         \"name\":\"GitHub\",\"type\":\"login\",\"subtitle\":\"ana\",\"uris\":[\"https://github.com\"]}]}\n"
    );
    let mut line = Vec::new();
    let password = VaultFieldValue {
        field: "password".into(),
        value: SecretText::new("hunter2".into()),
        seconds_remaining: None,
        ..sample_field()
    };
    write_response(&mut line, &Response::VaultField(password)).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault-field\",\"item\":\"GitHub\",\"item_id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\",\
         \"field\":\"password\",\"value\":\"hunter2\"}\n"
    );
}

#[test]
fn an_item_type_from_a_newer_daemon_reads_as_other() {
    let item: VaultItem =
        serde_json::from_str(r#"{"id":"1","name":"n","type":"hologram"}"#).unwrap();
    assert_eq!((item.item_type, item.subtitle, item.uris), (VaultItemType::Other, None, vec![]));
}

#[test]
fn a_secret_value_never_shows_in_debug_output() {
    let field = sample_field();
    assert_eq!(field.value.expose(), "492039");
    let printed = format!("{field:?}");
    assert!(!printed.contains("492039"), "received: {printed}");
    assert!(printed.contains("value: Secret(<redacted>)"), "received: {printed}");
}
