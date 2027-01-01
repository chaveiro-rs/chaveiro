// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::request::{AnswerWait, Request};
use crate::response::Response;
use crate::test_support::request_line;
use crate::wire::write_response;

#[test]
fn a_move_and_its_answer_have_a_stable_wire_form() {
    assert_eq!(
        request_line(&Request::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: None,
            picks: Vec::new()
        }),
        "{\"version\":1,\"request\":\"vault-move\",\"item\":\"GitHub\",\"to\":\"work\"}\n"
    );
    assert_eq!(
        Request::VaultMove {
            item: String::new(),
            to: String::new(),
            into: None,
            picks: Vec::new()
        }
        .answer_wait(),
        AnswerWait::OnPerson,
        "(move): expected a wait on the person, as for the other writes"
    );
    let moved = Response::VaultMoved(VaultMoved {
        item: "GitHub".into(),
        from: "home".into(),
        from_id: "a1".into(),
        to: "work".into(),
        to_id: "b2".into(),
        deleted_for_good: false,
        sync_problem: None,
        sync_problem_vaults: Vec::new(),
        merged: false,
    });
    let mut line = Vec::new();
    write_response(&mut line, &moved).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault-moved\",\"item\":\"GitHub\",\"from\":\"home\",\"from_id\":\"a1\",\
         \"to\":\"work\",\"to_id\":\"b2\"}\n"
    );
}

#[test]
fn a_merge_and_its_preview_have_a_stable_wire_form() {
    assert_eq!(
        request_line(&Request::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            picks: vec![
                VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Source },
                VaultMergePick { field: "field:pin".into(), keep: VaultMergeKeep::Both },
            ],
        }),
        "{\"version\":1,\"request\":\"vault-move\",\"item\":\"GitHub\",\"to\":\"work\",\
         \"into\":\"GitHub (work)\",\"picks\":[{\"field\":\"password\",\"keep\":\"source\"},\
         {\"field\":\"field:pin\",\"keep\":\"both\"}]}\n"
    );
    assert_eq!(
        request_line(&Request::VaultMergePreview {
            item: "GitHub".into(),
            to: "work".into(),
            into: "GitHub (work)".into()
        }),
        "{\"version\":1,\"request\":\"vault-merge-preview\",\"item\":\"GitHub\",\
         \"to\":\"work\",\"into\":\"GitHub (work)\"}\n"
    );
    // A request from before the merge reads as a move to a new item.
    assert_eq!(
        serde_json::from_str::<Request>(r#"{"request":"vault-move","item":"GitHub","to":"work"}"#)
            .unwrap(),
        Request::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: None,
            picks: Vec::new()
        }
    );
    let preview = Response::VaultMergePreview(VaultMergePreview {
        item: "GitHub".into(),
        into: "GitHub (work)".into(),
        into_id: "b2".into(),
        fields: vec![
            VaultMergeField {
                field: "password".into(),
                in_source: true,
                in_target: true,
                same: false,
            },
            VaultMergeField {
                field: "uri:2".into(),
                in_source: true,
                in_target: false,
                same: false,
            },
        ],
    });
    let mut line = Vec::new();
    write_response(&mut line, &preview).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault-merge-preview\",\"item\":\"GitHub\",\"into\":\"GitHub (work)\",\
         \"into_id\":\"b2\",\"fields\":[{\"field\":\"password\",\"in_source\":true,\
         \"in_target\":true,\"same\":false},{\"field\":\"uri:2\",\"in_source\":true,\
         \"in_target\":false,\"same\":false}]}\n"
    );
    let merged = VaultMoved {
        item: "GitHub".into(),
        from: "home".into(),
        from_id: "a1".into(),
        to: "work".into(),
        to_id: "b2".into(),
        deleted_for_good: false,
        sync_problem: Some("offline".into()),
        sync_problem_vaults: vec!["home".into()],
        merged: true,
    };
    assert!(
        serde_json::to_string(&merged).unwrap().ends_with(
            "\"sync_problem\":\"offline\",\"sync_problem_vaults\":[\"home\"],\"merged\":true}"
        ),
        "(merged answer): expected the vault to sync and the merged mark on the wire"
    );
}

#[test]
fn only_a_field_both_items_hold_with_different_values_conflicts() {
    let field = |in_source, in_target, same| VaultMergeField {
        field: "password".into(),
        in_source,
        in_target,
        same,
    };
    assert!(field(true, true, false).conflicts(), "(both, differing): expected a conflict");
    assert!(!field(true, true, true).conflicts(), "(both, equal): expected none");
    assert!(!field(true, false, false).conflicts(), "(source only): expected none");
    assert!(!field(false, true, false).conflicts(), "(target only): expected none");
}
