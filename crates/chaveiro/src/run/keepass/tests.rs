// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::NewVaultSource;

use super::*;
use crate::cli::Command;
use crate::render::Style;
use crate::run::execute;
use crate::run::test_support::{ScriptedDaemon, converse, in_json};
use crate::test_support::status_with;

#[test]
fn save_adds_the_new_database_and_refuses_before_making_one_beside_a_vault() {
    let path = std::env::temp_dir().join("new.kdbx").to_str().unwrap().to_owned();
    let create = Command::VaultKeepassCreate { path: path.clone(), key_file: None, save: true };
    let run = |responses: &[Response]| {
        let mut client = ScriptedDaemon::answering_each(responses);
        let text = execute(&create, false, &mut client, Style::PLAIN, &mut |_| {}, None);
        let received = client.into_inner().received;
        let sent: Vec<Request> = serde_json::Deserializer::from_slice(&received)
            .into_iter()
            .map(Result::unwrap)
            .collect();
        (text.map(|text| text.to_string()), sent)
    };
    let created = Response::KeepassCreated(chaveiro_proto::KeepassCreated {
        path: path.clone(),
        key_file: None,
        key_file_created: false,
        key_derivation: "Argon2id".into(),
    });
    let set_up = Response::VaultSetUp { config_file: "/c/config.toml".into() };

    let (text, sent) = run(&[status_with(Some(chaveiro_proto::capabilities())), created, set_up]);

    let text = text.unwrap();
    assert!(text.contains("/c/config.toml"), "(--save): received:\n{text}");
    assert!(!text.contains("[vault]"), "(--save): expected no lines to copy:\n{text}");
    assert_eq!(
        sent.last(),
        Some(&Request::VaultSetup {
            source: NewVaultSource::Keepass { path: path.clone(), key_file: None },
        }),
        "(--save): the setup sent"
    );
    // An agent that cannot add a vault: nothing is made.
    let (refused, sent) = run(&[status_with(None)]);
    assert!(refused.is_err(), "(older agent): expected a refusal");
    assert_eq!(sent, [Request::Status], "(older agent): expected no database made");
}

#[test]
fn the_keepass_commands_send_absolute_files_and_say_the_dialog_asks() {
    let here = std::env::current_dir().unwrap();
    let in_here = |name: &str| here.join(name).to_str().unwrap().to_owned();
    let created = Response::KeepassCreated(chaveiro_proto::KeepassCreated {
        path: in_here("new.kdbx"),
        key_file: None,
        key_file_created: false,
        key_derivation: "Argon2id".into(),
    });
    let create = Command::VaultKeepassCreate {
        path: "new.kdbx".into(),
        key_file: Some("new.keyx".into()),
        save: false,
    };
    let (result, sent, notices) = converse(&create, &[created, status_with(None)]);
    let text = result.unwrap();
    let sent: Request = serde_json::from_str(sent.lines().next().unwrap()).unwrap();
    assert_eq!(
        sent,
        Request::VaultKeepassCreate {
            path: in_here("new.kdbx"),
            key_file: Some(in_here("new.keyx")),
        },
        "(vault keepass create): request sent"
    );
    assert_eq!(notices, [new_database_notice()], "(vault keepass create): notices");
    assert!(text.starts_with("Created the KeePass database"), "received:\n{}", text);

    let changed = Response::KeepassKeyChanged(chaveiro_proto::KeepassKeyChanged {
        path: in_here("new.kdbx"),
        password_changed: false,
        key_file: None,
        key_file_changed: true,
        key_file_created: false,
        quick_unlock_turned_off: false,
        vault_locked: false,
        old_copies: None,
    });
    let change = Command::VaultKeepassChangeKey {
        key_file: None,
        remove_key_file: true,
        keep_password: true,
    };
    let (result, sent, notices) = converse(in_json(&change), std::slice::from_ref(&changed));
    let text = result.unwrap();
    let sent: Request = serde_json::from_str(&sent).unwrap();
    assert_eq!(
        sent,
        Request::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: true,
            keep_password: true
        },
        "(vault keepass change-key): request sent"
    );
    assert_eq!(notices, [change_key_notice(true)], "(vault keepass change-key): notices");
    assert!(text.contains("\"key_file_changed\": true"), "(--json) received:\n{}", text);
}
