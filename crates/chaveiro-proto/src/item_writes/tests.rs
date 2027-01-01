// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::request::Request;
use crate::response::{ErrorCode, Response};
use crate::status::{capabilities, capability};
use crate::test_support::{
    request_line, sample_card, sample_card_changes, sample_changes, sample_identity,
    sample_identity_changes, sample_login, sample_note,
};
use crate::wire::{decode_request, read_request, write_response};

#[test]
fn write_requests_have_a_stable_wire_form_and_hide_their_secrets_from_debug() {
    assert_eq!(
        request_line(&Request::VaultCreateLogin { login: sample_login() }),
        "{\"version\":1,\"request\":\"vault-create-login\",\"login\":{\"name\":\"GitHub\",\
         \"username\":\"ana\",\"password\":\"hunter2\",\"totp\":\"JBSWY3DPEHPK3PXP\",\
         \"uris\":[\"https://github.com\"],\"notes\":\"recovery codes in the safe\",\
         \"fields\":[{\"name\":\"PIN\",\"value\":\"4321\",\"hidden\":true}],\"favorite\":true,\
         \"folder\":\"Work/Servers\"}}\n"
    );
    assert_eq!(
        request_line(&Request::VaultEditLogin { item: "GitHub".into(), changes: sample_changes() }),
        "{\"version\":1,\"request\":\"vault-edit-login\",\"item\":\"GitHub\",\"changes\":{\
         \"username\":\"ana@work.example\",\"password\":\"n3w-secret\",\"uris\":[],\
         \"fields\":[{\"name\":\"Region\",\"value\":\"eu\"}],\"remove_fields\":[\"PIN\"],\
         \"favorite\":false,\"folder\":\"\"}}\n"
    );
    assert_eq!(
        request_line(&Request::VaultTrash { item: "GitHub".into() }),
        "{\"version\":1,\"request\":\"vault-trash\",\"item\":\"GitHub\"}\n"
    );
    assert_eq!(
        request_line(&Request::VaultGeneratePassword { rules: PasswordRules::default() }),
        "{\"version\":1,\"request\":\"vault-generate-password\",\"rules\":{\"length\":20,\
         \"lowercase\":true,\"uppercase\":true,\"digits\":true,\"symbols\":true,\
         \"avoid_ambiguous\":false}}\n"
    );
    let printed = format!(
        "{:?} {:?}",
        Request::VaultCreateLogin { login: sample_login() },
        Request::VaultEditLogin { item: "GitHub".into(), changes: sample_changes() }
    );
    for secret in ["hunter2", "JBSWY3DPEHPK3PXP", "recovery codes", "4321", "n3w-secret"] {
        assert!(
            !printed.contains(secret),
            "(Debug of a write): expected no {secret:?} | received: {printed}"
        );
    }
}

#[test]
fn item_type_writes_have_a_stable_wire_form_and_hide_their_secrets_from_debug() {
    assert_eq!(
        request_line(&Request::VaultCreateCard { card: sample_card() }),
        "{\"version\":1,\"request\":\"vault-create-card\",\"card\":{\"name\":\"Visa\",\
         \"cardholder_name\":\"Ana Silva\",\"brand\":\"Visa\",\"number\":\"4111111111111111\",\
         \"exp_month\":\"3\",\"exp_year\":\"2031\",\"code\":\"737\"}}\n"
    );
    assert_eq!(
        request_line(&Request::VaultEditIdentity {
            item: "Ana".into(),
            changes: sample_identity_changes()
        }),
        "{\"version\":1,\"request\":\"vault-edit-identity\",\"item\":\"Ana\",\"changes\":{\
         \"identity\":{\"city\":\"Porto\",\"license_number\":\"D1234-5678\"},\
         \"favorite\":true}}\n"
    );
    assert_eq!(
        request_line(&Request::VaultRestore { item: "GitHub".into() }),
        "{\"version\":1,\"request\":\"vault-restore\",\"item\":\"GitHub\"}\n"
    );
    assert_eq!(
        request_line(&Request::VaultTrashed { search: None, prompt: true }),
        "{\"version\":1,\"request\":\"vault-trashed\"}\n"
    );
    let printed = format!(
        "{:?} {:?} {:?} {:?} {:?}",
        Request::VaultCreateNote { note: sample_note() },
        Request::VaultCreateCard { card: sample_card() },
        Request::VaultEditCard { item: "Visa".into(), changes: sample_card_changes() },
        Request::VaultCreateIdentity { identity: sample_identity() },
        Request::VaultEditIdentity { item: "Ana".into(), changes: sample_identity_changes() },
    );
    for secret in
        ["correct horse", "4111111111111111", "737", "912", "123-45-6789", "P9876543", "D1234"]
    {
        assert!(
            !printed.contains(secret),
            "(Debug of a write): expected no {secret:?} | received: {printed}"
        );
    }
}

#[test]
fn item_type_changes_name_what_they_touch_and_never_a_value() {
    assert_eq!(sample_card_changes().touched(), ["exp_year", "code", "bank"]);
    assert_eq!(sample_identity_changes().touched(), ["city", "license_number", "favorite"]);
    let note = VaultNoteChanges {
        name: Some("Router".into()),
        notes: Some(SecretText::new("new text".into())),
        remove_fields: vec!["old".into()],
        ..VaultNoteChanges::default()
    };
    assert_eq!(note.touched(), ["name", "notes", "old"]);
    assert!(VaultCardChanges::default().touched().is_empty());
}

#[test]
fn a_folder_is_touched_on_every_kind_even_when_empty_and_left_out_of_the_wire_when_none() {
    let folder = Some(String::new());
    let touched = [
        VaultLoginChanges { folder: folder.clone(), ..VaultLoginChanges::default() }.touched(),
        VaultNoteChanges { folder: folder.clone(), ..VaultNoteChanges::default() }.touched(),
        VaultCardChanges { folder: folder.clone(), ..VaultCardChanges::default() }.touched(),
        VaultIdentityChanges { folder, ..VaultIdentityChanges::default() }.touched(),
    ];
    for names in &touched {
        assert_eq!(names, &[FOLDER_FIELD], "(touched): expected the folder alone");
    }
    let note = VaultNote { name: "n".into(), ..VaultNote::default() };
    assert_eq!(serde_json::to_string(&note).unwrap(), r#"{"name":"n"}"#);
    let card = serde_json::from_str::<VaultCard>(r#"{"name":"c","folder":"Bank"}"#).unwrap();
    assert_eq!(card.folder.as_deref(), Some("Bank"));
    assert!(capabilities().iter().any(|name| name == capability::FOLDER));
}

#[test]
fn a_field_order_is_touched_on_every_kind_and_left_out_of_the_wire_when_none() {
    let order = Some(vec!["PIN".to_owned(), "team".to_owned()]);
    let touched = [
        VaultLoginChanges { field_order: order.clone(), ..VaultLoginChanges::default() }.touched(),
        VaultNoteChanges { field_order: order.clone(), ..VaultNoteChanges::default() }.touched(),
        VaultCardChanges { field_order: order.clone(), ..VaultCardChanges::default() }.touched(),
        VaultIdentityChanges { field_order: order.clone(), ..VaultIdentityChanges::default() }
            .touched(),
    ];
    for names in &touched {
        assert_eq!(names, &[FIELD_ORDER_TOUCHED], "(touched): expected the order alone");
    }
    let card = VaultCardChanges { field_order: order, ..VaultCardChanges::default() };
    let json = serde_json::to_string(&card).unwrap();
    assert_eq!(json, r#"{"field_order":["PIN","team"]}"#);
    assert_eq!(serde_json::from_str::<VaultCardChanges>(&json).unwrap(), card);
    // A client older than the order sends none, and keeps the order.
    let older: VaultCardChanges = serde_json::from_str("{}").unwrap();
    assert_eq!(older.field_order, None);
    assert_eq!(serde_json::to_string(&older).unwrap(), "{}");
}

#[test]
fn identity_fields_are_named_in_the_clients_order_and_empty_when_none_is_set() {
    let fields = sample_identity().identity;
    let named = fields.named();
    assert_eq!(named.len(), 18);
    assert_eq!(named[0].0, "title");
    assert_eq!(named[14], ("ssn", Some("123-45-6789")));
    assert_eq!(named[17], ("license_number", None));
    assert!(!fields.is_empty());
    assert!(VaultIdentityFields::default().is_empty());
}

#[test]
fn a_custom_field_of_a_kind_carries_hidden_beside_it_for_an_older_daemon() {
    let checkbox = VaultCustomField::of_kind(
        "admin".into(),
        SecretText::new("true".into()),
        VaultFieldKind::Boolean,
    );
    let json = serde_json::to_string(&checkbox).unwrap();
    assert_eq!(json, r#"{"name":"admin","value":"true","hidden":false,"kind":"boolean"}"#);
    assert_eq!(serde_json::from_str::<VaultCustomField>(&json).unwrap(), checkbox);
    let hidden = VaultCustomField::of_kind(
        "PIN".into(),
        SecretText::new("4321".into()),
        VaultFieldKind::Hidden,
    );
    assert_eq!((hidden.hidden, hidden.kind), (Some(true), Some(VaultFieldKind::Hidden)));
    // A field from an older client names no kind; the hidden flag alone decides.
    let older: VaultCustomField =
        serde_json::from_str(r#"{"name":"PIN","value":"4321","hidden":true}"#).unwrap();
    assert_eq!((older.hidden, older.kind), (Some(true), None));
    // A kind this version does not know reads as other, which a daemon refuses.
    let newer: VaultCustomField =
        serde_json::from_str(r#"{"name":"d","value":"x","kind":"date"}"#).unwrap();
    assert_eq!(newer.kind, Some(VaultFieldKind::Other));
}

#[test]
fn a_write_request_without_its_required_parts_is_malformed() {
    for line in [
        &b"{\"version\":1,\"request\":\"vault-create-login\"}"[..],
        b"{\"version\":1,\"request\":\"vault-create-login\",\"login\":{\"username\":\"ana\"}}",
        b"{\"version\":1,\"request\":\"vault-edit-login\",\"changes\":{}}",
        b"{\"version\":1,\"request\":\"vault-trash\"}",
    ] {
        let error = decode_request(line).unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::Malformed,
            "(line {}): expected malformed | received: {error}",
            String::from_utf8_lossy(line)
        );
    }
    // Rules left out, wholly or in part, are the defaults.
    let partial = decode_request(
        b"{\"version\":1,\"request\":\"vault-generate-password\",\"rules\":{\"length\":32}}",
    )
    .unwrap();
    assert_eq!(
        partial.request,
        Request::VaultGeneratePassword {
            rules: PasswordRules { length: 32, ..PasswordRules::default() }
        }
    );
    let bare = decode_request(b"{\"version\":1,\"request\":\"vault-generate-password\"}").unwrap();
    assert_eq!(bare.request, Request::VaultGeneratePassword { rules: PasswordRules::default() });
}

#[test]
fn a_custom_field_says_its_kind_only_when_asked_for_one() {
    let field = |hidden| VaultCustomField {
        name: "pin".into(),
        value: SecretText::new("1".into()),
        hidden,
        kind: None,
    };
    let json = |hidden| serde_json::to_string(&field(hidden)).unwrap();
    assert_eq!(json(None), "{\"name\":\"pin\",\"value\":\"1\"}");
    assert_eq!(json(Some(false)), "{\"name\":\"pin\",\"value\":\"1\",\"hidden\":false}");
    let read: VaultCustomField = serde_json::from_str(&json(Some(true))).unwrap();
    assert_eq!(read, field(Some(true)));
}

#[test]
fn changes_name_what_they_touch_and_never_a_value() {
    assert_eq!(
        sample_changes().touched(),
        ["username", "password", "uri", "favorite", "folder", "Region", "PIN"]
    );
    let both = VaultLoginChanges {
        name: Some("Git".into()),
        fields: vec![VaultCustomField {
            name: "PIN".into(),
            value: SecretText::new("1".into()),
            hidden: Some(true),
            kind: None,
        }],
        remove_fields: vec!["PIN".into()],
        ..VaultLoginChanges::default()
    };
    assert_eq!(both.touched(), ["name", "PIN"], "(a field set and removed): expected it once");
    assert!(VaultLoginChanges::default().touched().is_empty());
}

#[test]
fn write_answers_have_a_stable_wire_form() {
    let line = |response: &Response| {
        let mut line = Vec::new();
        write_response(&mut line, response).unwrap();
        String::from_utf8(line).unwrap()
    };
    let written = VaultWritten {
        item: "GitHub".into(),
        item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
        sync_problem: None,
        deleted_for_good: false,
    };
    assert_eq!(
        line(&Response::VaultWritten(written.clone())),
        "{\"response\":\"vault-written\",\"item\":\"GitHub\",\
         \"item_id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\"}\n"
    );
    // Only a delete for good says so, and an answer from an older daemon reads as a move.
    let deleted = VaultWritten { deleted_for_good: true, ..written.clone() };
    let json = line(&Response::VaultWritten(deleted.clone()));
    assert!(json.ends_with(",\"deleted_for_good\":true}\n"), "received: {json}");
    let back: Response = serde_json::from_str(&json).unwrap();
    assert_eq!(back, Response::VaultWritten(deleted));
    let older: Response = serde_json::from_str(
        "{\"response\":\"vault-written\",\"item\":\"GitHub\",\
         \"item_id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\"}",
    )
    .unwrap();
    assert_eq!(
        older,
        Response::VaultWritten(written.clone()),
        "(older daemon's answer): expected deleted_for_good false"
    );
    let unsynced = VaultWritten { sync_problem: Some("server unreachable".into()), ..written };
    let json = line(&Response::VaultWritten(unsynced.clone()));
    assert!(json.ends_with(",\"sync_problem\":\"server unreachable\"}\n"), "received: {json}");
    let back: Response = serde_json::from_str(&json).unwrap();
    assert_eq!(back, Response::VaultWritten(unsynced));
    let generated = Response::GeneratedPassword { password: SecretText::new("x8!Kq".into()) };
    assert_eq!(line(&generated), "{\"response\":\"generated-password\",\"password\":\"x8!Kq\"}\n");
    assert!(!format!("{generated:?}").contains("x8!Kq"));
}

#[test]
fn a_shared_create_names_its_collections_and_the_items_type() {
    let request = Request::VaultCreateInCollections {
        organization: "Acme".into(),
        collections: vec!["Shared".into(), "col-2".into()],
        item: VaultNewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() }),
    };
    let line = "{\"version\":1,\"request\":\"vault-create-in-collections\",\
         \"organization\":\"Acme\",\"collections\":[\"Shared\",\"col-2\"],\
         \"item\":{\"type\":\"note\",\"name\":\"Wifi\"}}\n";
    assert_eq!(request_line(&request), line, "(wire form): expected the item tagged by type");
    let read = read_request(&mut line.as_bytes()).unwrap().unwrap().unwrap();
    assert_eq!(read.request, request);
}
