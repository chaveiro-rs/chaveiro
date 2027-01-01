// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Cursor;

use chaveiro_proto::{
    ControlError, ErrorCode, VaultCard, VaultCardChanges, VaultLoginChanges, VaultNote,
    VaultNoteChanges, VaultWritten,
};

use super::*;
use crate::cli::IdentitySecret;
use crate::run::test_support::{
    NOT_WRITTEN_TO, ScriptedDaemon, Typed, converse, converse_write, database, in_json, written,
};
use crate::secrets_stdin::SecretsFromStdin;
use crate::test_support::{sample_vault, status_with};

fn in_work(command: &Command) -> Typed<'_> {
    Typed { command, json: false, vault: Some("work") }
}

fn folder_written_answer(now_at: Option<&str>, deleted_for_good: bool) -> Response {
    Response::VaultFolderWritten(chaveiro_proto::VaultFolderWritten {
        folder: "Work/Servers".into(),
        now_at: now_at.map(str::to_owned),
        items: 2,
        deleted_for_good,
        items_kept: false,
        sync_problem: None,
    })
}

#[test]
fn each_folder_write_sends_its_request_and_says_what_happened() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let cases = [
        (
            Command::VaultFolderRename { folder: "Work/Servers".into(), name: "Racks".into() },
            "{\"version\":1,\"request\":\"vault-folder-rename\",\"folder\":\"Work/Servers\",\
             \"name\":\"Racks\"}\n",
            folder_written_answer(Some("Work/Racks"), false),
            "Renamed the folder Work/Servers to Work/Racks.\n",
        ),
        (
            Command::VaultFolderMove { folder: "Work/Servers".into(), into: None },
            "{\"version\":1,\"request\":\"vault-folder-move\",\"folder\":\"Work/Servers\"}\n",
            folder_written_answer(Some("Servers"), false),
            "Moved the folder Work/Servers to Servers.\n",
        ),
        (
            Command::VaultFolderMove { folder: "Servers".into(), into: Some("Home".into()) },
            "{\"version\":1,\"request\":\"vault-folder-move\",\"folder\":\"Servers\",\
             \"parent\":\"Home\"}\n",
            folder_written_answer(Some("Home/Servers"), false),
            "Moved the folder Work/Servers to Home/Servers.\n",
        ),
        (
            Command::VaultFolderRemove { folder: "Work/Servers".into() },
            "{\"version\":1,\"request\":\"vault-folder-remove\",\"folder\":\"Work/Servers\"}\n",
            folder_written_answer(Some("Servers"), false),
            "Moved the folder Work/Servers and its 2 items to the recycle bin; \
             `chaveiro vault folder restore Servers` brings it back.\n",
        ),
        (
            Command::VaultFolderRemove { folder: "Work/Servers".into() },
            "{\"version\":1,\"request\":\"vault-folder-remove\",\"folder\":\"Work/Servers\"}\n",
            folder_written_answer(None, true),
            "Deleted the folder Work/Servers and its 2 items for good; it cannot be \
             restored.\n",
        ),
        (
            Command::VaultFolderRestore { folder: "Servers".into() },
            "{\"version\":1,\"request\":\"vault-folder-restore\",\"folder\":\"Servers\"}\n",
            folder_written_answer(Some("Work/Servers"), false),
            "Brought the folder Work/Servers back from the recycle bin; it is now \
             Work/Servers.\n",
        ),
    ];
    for (command, request, answer, said) in cases {
        let (sent, prompts, result) = write_typing(&command, &[], &[unlocked.clone(), answer]);
        assert_eq!(result.unwrap(), said, "({command:?})");
        assert!(
            sent.ends_with(request),
            "({command:?}): expected the request {request} | received: {sent}"
        );
        assert!(prompts.is_empty(), "({command:?}): expected nothing typed | {prompts:?}");
    }
}

#[test]
fn deleting_a_trashed_item_sends_its_request_and_says_it_is_gone() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let deleted = Response::VaultWritten(VaultWritten {
        item: "Mail".into(),
        item_id: "item-1".into(),
        sync_problem: None,
        deleted_for_good: true,
    });
    let delete = Command::VaultTrashDelete { item: "Mail".into() };

    let (sent, _, result) = write_typing(&delete, &[], &[unlocked, deleted]);

    let request = "{\"version\":1,\"request\":\"vault-delete\",\"item\":\"Mail\"}\n";
    assert!(sent.ends_with(request), "(request): expected vault-delete | received: {sent}");
    let printed = result.unwrap();
    assert!(printed.contains("Deleted Mail"), "(output): received: {printed}");
}

#[test]
fn emptying_the_trash_sends_its_request_and_says_what_went_for_good() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let emptied = |sync_problem: Option<&str>| {
        Response::VaultTrashEmptied(chaveiro_proto::VaultTrashEmptied {
            items: 3,
            folders: 1,
            left: 0,
            sync_problem: sync_problem.map(str::to_owned),
        })
    };
    let empty = Command::VaultTrashEmpty;
    let (sent, prompts, result) = write_typing(&empty, &[], &[unlocked.clone(), emptied(None)]);
    assert_eq!(
        result.unwrap(),
        "Emptied the recycle bin: deleted 3 items and 1 folder for good; nothing can \
         restore them.\n"
    );
    assert!(
        sent.ends_with("{\"version\":1,\"request\":\"vault-trash-empty\"}\n"),
        "(request): expected vault-trash-empty | received: {sent}"
    );
    assert!(prompts.is_empty(), "(typed): expected nothing | received: {prompts:?}");

    let (_, _, result) =
        write_typing(in_json(&empty), &[], &[unlocked.clone(), emptied(Some("offline"))]);
    let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(printed, serde_json::json!({"items": 3, "folders": 1, "sync_problem": "offline"}));

    // A locked vault sends nothing but the status.
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let (sent, _, result) = write_typing(&empty, &[], &[locked]);
    assert_eq!(
        result.unwrap_err().to_string(),
        "(vault trash empty): expected an unlocked vault | received: locked; `chaveiro \
         vault unlock` first"
    );
    assert_eq!(sent.lines().count(), 1, "(locked): expected only the status asked: {sent}");

    // A database that is only read refuses before the dialog.
    let (result, sent, notices, asked) = converse_write(&empty, &[database(VaultState::Unlocked)]);
    assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO);
    assert!(notices.is_empty() && asked.is_empty(), "received: {notices:?} {asked:?}");
    assert_eq!(sent.lines().count(), 1, "received: {sent}");
}

#[test]
fn each_history_write_sends_its_request_and_says_what_happened() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let written = |number, removed, versions| {
        Response::VaultHistoryWritten(chaveiro_proto::VaultHistoryWritten {
            item: "GitHub".into(),
            number,
            removed,
            versions,
            sync_problem: None,
        })
    };
    let cases = [
        (
            Command::VaultHistoryRestore { item: "GitHub".into(), number: 2 },
            "{\"version\":1,\"request\":\"vault-history-restore\",\"item\":\"GitHub\",\
             \"number\":2}\n",
            written(Some(2), 0, 3),
            "Restored version 2 of GitHub. The item as it was is now version 3, so \
             restoring that one undoes this.\n",
        ),
        (
            Command::VaultHistoryRemove { item: "GitHub".into(), number: Some(1) },
            "{\"version\":1,\"request\":\"vault-history-remove\",\"item\":\"GitHub\",\
             \"number\":1}\n",
            written(Some(1), 1, 2),
            "Deleted version 1 of GitHub for good; 2 earlier versions remain.\n",
        ),
        (
            Command::VaultHistoryRemove { item: "GitHub".into(), number: None },
            "{\"version\":1,\"request\":\"vault-history-remove\",\"item\":\"GitHub\"}\n",
            written(None, 3, 0),
            "Deleted the 3 earlier versions of GitHub for good.\n",
        ),
    ];
    for (command, request, answer, said) in cases {
        let (sent, prompts, result) = write_typing(&command, &[], &[unlocked.clone(), answer]);
        assert_eq!(result.unwrap(), said, "({command:?})");
        assert!(
            sent.ends_with(request),
            "({command:?}): expected the request {request} | received: {sent}"
        );
        assert!(prompts.is_empty(), "({command:?}): expected nothing typed | {prompts:?}");
    }

    // A locked vault sends nothing but the status, and a database that is only read
    // refuses before the dialog.
    let restore = Command::VaultHistoryRestore { item: "GitHub".into(), number: 1 };
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let (sent, _, result) = write_typing(in_json(&restore), &[], &[locked]);
    assert_eq!(
        result.unwrap_err().to_string(),
        "(vault history restore): expected an unlocked vault | received: locked; \
         `chaveiro vault unlock` first"
    );
    assert_eq!(sent.lines().count(), 1, "(locked): expected only the status asked: {sent}");
    let (result, sent, notices, asked) =
        converse_write(in_json(&restore), &[database(VaultState::Unlocked)]);
    assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO);
    assert!(notices.is_empty() && asked.is_empty(), "received: {notices:?} {asked:?}");
    assert_eq!(sent.lines().count(), 1, "received: {sent}");
}

#[test]
fn a_folder_write_in_json_prints_the_answer_and_a_locked_vault_sends_nothing() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let remove = Command::VaultFolderRemove { folder: "Work/Servers".into() };
    let (_, _, result) = write_typing(
        in_json(&remove),
        &[],
        &[unlocked, folder_written_answer(Some("Servers"), false)],
    );
    let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({"folder": "Work/Servers", "now_at": "Servers", "items": 2})
    );

    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let (sent, _, result) = write_typing(in_json(&remove), &[], &[locked]);
    assert_eq!(
        result.unwrap_err().to_string(),
        "(vault folder remove): expected an unlocked vault | received: locked; `chaveiro \
         vault unlock` first"
    );
    assert_eq!(sent.lines().count(), 1, "(locked): expected only the status asked: {sent}");
}

#[test]
fn a_write_answered_with_another_kind_of_answer_names_its_request() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let remove = Command::VaultFolderRemove { folder: "Work".into() };
    let (_, _, result) = write_typing(&remove, &[], &[unlocked, Response::Stopping]);
    assert_eq!(
        result.unwrap_err().to_string(),
        "(control response): expected the answer to \"vault-folder-remove\" | received: an \
         answer of another kind"
    );
}

#[test]
fn a_folder_write_to_a_database_that_is_not_written_to_asks_nothing() {
    let rename = Command::VaultFolderRename { folder: "Work".into(), name: "Office".into() };
    let (result, sent, notices, asked) = converse_write(&rename, &[database(VaultState::Unlocked)]);
    assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO);
    assert!(notices.is_empty() && asked.is_empty(), "received: {notices:?} {asked:?}");
    assert_eq!(sent.lines().count(), 1, "received: {sent}");
}

#[test]
fn a_database_is_written_to_by_nobody_and_no_secret_is_typed_for_it() {
    let remove = Command::VaultRm { item: "Mail".into() };
    let restore = Command::VaultRestore { item: "Mail".into() };
    for state in [VaultState::Unlocked, VaultState::Locked] {
        for command in [add_mail(PasswordSource::Prompt), remove.clone(), restore.clone()] {
            let (result, sent, notices, asked) = converse_write(&command, &[database(state)]);
            let failure = result.unwrap_err();
            assert!(matches!(failure, Failure::NotForThisVault(_)), "received: {failure:?}");
            assert_eq!(failure.to_string(), NOT_WRITTEN_TO, "({command:?}, {state:?})");
            assert!(
                asked.is_empty() && notices.is_empty(),
                "(write to a database): expected nothing asked or announced | received: \
                 {asked:?}, {notices:?}"
            );
            assert_eq!(
                sent.lines().count(),
                1,
                "(write to a database): expected only the status asked | received: {sent}"
            );
        }
    }
}

#[test]
fn secrets_given_without_a_value_are_typed_once_each_and_sent_in_place() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let mut client = ScriptedDaemon::answering_each(&[unlocked, written("Mail", None)]);
    let pending = VaultCustomField {
        name: "pin".into(),
        value: SecretText::new(String::new()),
        hidden: Some(true),
        kind: None,
    };
    let command = Command::VaultAdd {
        login: VaultLogin {
            name: "Mail".into(),
            fields: vec![
                VaultCustomField {
                    name: "team".into(),
                    value: SecretText::new("infra".into()),
                    hidden: None,
                    kind: None,
                },
                pending,
            ],
            ..VaultLogin::default()
        },
        password: PasswordSource::Generate(PasswordRules::default()),
        asked: vec![AskedSecret::HiddenField { name: "pin".into(), index: 1 }, AskedSecret::Totp],
        secrets_stdin: false,
        place: None,
    };
    let mut prompts = Vec::new();
    let mut typed = ["4321", "JBSWY3DPEHPK3PXP"].into_iter();

    write_to_vault(
        &command,
        false,
        &mut client,
        &mut |_, _| Err("(test): expected no password read".to_owned()),
        &mut |_, prompt, what| {
            prompts.push((prompt.to_owned(), what.to_owned()));
            Ok(SecretText::new(typed.next().unwrap_or_default().to_owned()))
        },
        &mut |_| {},
        None,
    )
    .unwrap();

    assert_eq!(
        prompts,
        [
            ("Value of hidden field pin for Mail: ".to_owned(), "hidden field pin".to_owned()),
            ("TOTP secret for Mail: ".to_owned(), "TOTP secret".to_owned()),
        ]
    );
    let sent = String::from_utf8(client.into_inner().received).unwrap();
    assert!(
        sent.contains(r#""totp":"JBSWY3DPEHPK3PXP""#)
            && sent.contains(r#"{"name":"pin","value":"4321","hidden":true}"#)
            && sent.contains(r#"{"name":"team","value":"infra"}"#),
        "(request): expected the typed values in place | received: {sent}"
    );
}

/// What a script does: `vault add` with a password, a TOTP secret and a hidden field in
/// one call, all from standard input, none among the arguments. The readers are the
/// ones `main` hands to [`write_to_vault`] under `--secrets-stdin`.
#[test]
fn a_script_sets_a_password_a_totp_secret_and_a_hidden_field_from_stdin() {
    const SECRETS: [&str; 3] = ["correct horse", "JBSWY3DPEHPK3PXP", "4321"];
    let arguments = ["vault", "add", "Mail", "--secrets-stdin", "--totp", "--hidden-field", "pin"];
    let command = crate::cli::parse(arguments.map(std::ffi::OsString::from)).unwrap();
    assert!(
        !arguments.iter().any(|argument| SECRETS.iter().any(|secret| argument.contains(secret))),
        "(arguments): expected no secret among them | received: {arguments:?}"
    );
    let names = command.secrets_stdin_names().unwrap();
    let mut stdin =
        Cursor::new("totp=JBSWY3DPEHPK3PXP\r\npassword=correct horse\n\nhidden-field pin=4321\n");
    let secrets = std::cell::RefCell::new(SecretsFromStdin::read(&mut stdin, &names).unwrap());
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let mut client = ScriptedDaemon::answering_each(&[unlocked, written("Mail", None)]);

    write_to_vault(
        &command,
        false,
        &mut client,
        &mut |source, _| {
            assert_eq!(source, PasswordSource::Prompt, "(password source)");
            secrets.borrow_mut().take("password")
        },
        &mut |secret, _, _| secrets.borrow_mut().take(&secret.stdin_name()),
        &mut |_| {},
        None,
    )
    .unwrap();

    let sent = String::from_utf8(client.into_inner().received).unwrap();
    assert!(
        sent.contains(r#""password":"correct horse""#)
            && sent.contains(r#""totp":"JBSWY3DPEHPK3PXP""#)
            && sent.contains(r#"{"name":"pin","value":"4321","hidden":true}"#),
        "(request): expected the three secrets from standard input | received: {sent}"
    );
}

#[test]
fn a_field_order_goes_only_to_an_agent_that_lists_it() {
    let command = Command::VaultEditItem {
        item: "Visa".into(),
        changes: ItemChanges::Card(VaultCardChanges {
            field_order: Some(vec!["PIN".into(), "bank".into()]),
            ..VaultCardChanges::default()
        }),
        asked: Vec::new(),
        secrets_stdin: false,
    };
    let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, _, _) = converse_write(
        &command,
        &[unlocked(), status_with(Some(chaveiro_proto::capabilities())), written("Visa", None)],
    );
    assert!(result.is_ok(), "(agent listing the order): received {result:?}");
    assert!(
        sent.contains(r#""field_order":["PIN","bank"]"#),
        "(request): expected the order sent | received: {sent}"
    );

    let older = vec!["status".to_owned(), "vault-edit-card".to_owned()];
    for capabilities in [Some(older), None] {
        let (result, sent, _, _) =
            converse_write(&command, &[unlocked(), status_with(capabilities.clone())]);
        let error = result.unwrap_err().to_string();
        assert!(
            error.starts_with(
                "(--field-order): expected an agent that lists vault-field-order | \
                 received: one that does not"
            ) && error.contains("Restart it"),
            "(agent listing {capabilities:?}): received {error}"
        );
        assert!(!sent.contains("vault-edit-card"), "(older agent): nothing sent | {sent}");
    }
}

#[test]
fn an_ssh_key_edit_types_its_notes_and_goes_only_to_an_agent_that_lists_it() {
    let command = Command::VaultEditItem {
        item: "deploy".into(),
        changes: ItemChanges::SshKey(chaveiro_proto::VaultSshKeyChanges {
            reset_policy: vec!["gate".into()],
            ..chaveiro_proto::VaultSshKeyChanges::default()
        }),
        asked: vec![AskedSecret::Notes],
        secrets_stdin: false,
    };
    let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));

    let (sent, prompts, result) = write_typing(
        &command,
        &["rotated in December"],
        &[unlocked(), status_with(Some(chaveiro_proto::capabilities())), written("deploy", None)],
    );
    assert_eq!(result.unwrap(), "Saved the changes to deploy (3f1c2a9e).\n");
    assert_eq!(prompts.len(), 1, "(prompts): expected the notes alone | {prompts:?}");
    assert!(
        sent.contains(r#""request":"vault-edit-ssh-key""#)
            && sent.contains(r#""notes":"rotated in December""#)
            && sent.contains(r#""reset_policy":["gate"]"#),
        "(request): expected the typed notes and the reset | received: {sent}"
    );

    let older = vec!["status".to_owned(), "vault-edit-note".to_owned()];
    let (result, sent, _, _) = converse_write(&command, &[unlocked(), status_with(Some(older))]);
    let error = result.unwrap_err().to_string();
    assert!(
        error.starts_with(
            "(--type ssh-key): expected an agent that lists vault-edit-ssh-key | received: \
             one that does not"
        ),
        "(older agent): received {error}"
    );
    assert!(!sent.contains("vault-edit-ssh-key"), "(older agent): nothing sent | {sent}");
}

#[test]
fn a_folder_is_sent_only_to_an_agent_that_lists_folders() {
    let command = Command::VaultEditItem {
        item: "Wifi".into(),
        changes: ItemChanges::Note(VaultNoteChanges {
            folder: Some("Home/Network".into()),
            ..VaultNoteChanges::default()
        }),
        asked: Vec::new(),
        secrets_stdin: false,
    };
    let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, _, _) = converse_write(
        &command,
        &[unlocked(), status_with(Some(chaveiro_proto::capabilities())), written("Wifi", None)],
    );
    assert!(result.is_ok(), "(agent listing folders): received {result:?}");
    assert!(
        sent.contains(r#""folder":"Home/Network""#),
        "(request): expected the folder sent | received: {sent}"
    );

    let older = vec!["status".to_owned(), "vault-edit-note".to_owned()];
    let (result, sent, _, _) = converse_write(&command, &[unlocked(), status_with(Some(older))]);
    let error = result.unwrap_err().to_string();
    assert!(
        error.starts_with(
            "(--folder): expected an agent that lists vault-folder | received: one that \
             does not"
        ),
        "(older agent): received {error}"
    );
    assert!(!sent.contains("vault-edit-note"), "(older agent): nothing sent | {sent}");
}

/// Runs `command` with a user who types each of `typed` in turn when a hidden value is
/// asked. Returns what the daemon was sent, the prompts shown, and the result.
fn write_typing<'a>(
    command: impl Into<Typed<'a>>,
    typed: &[&str],
    responses: &[Response],
) -> (String, Vec<(String, String)>, Result<String, Failure>) {
    let Typed { command, json, vault } = command.into();
    let mut client = ScriptedDaemon::answering_each(responses);
    client.name_vault(vault.map(str::to_owned));
    let mut prompts = Vec::new();
    let mut typed = typed.iter();
    let result = write_to_vault(
        command,
        json,
        &mut client,
        &mut |_, _| Err("(test): expected no password read".to_owned()),
        &mut |_, prompt, what| {
            prompts.push((prompt.to_owned(), what.to_owned()));
            Ok(SecretText::new(typed.next().copied().unwrap_or_default().to_owned()))
        },
        &mut |_| {},
        None,
    )
    .map(|text| String::clone(&text));
    (String::from_utf8(client.into_inner().received).unwrap(), prompts, result)
}

#[test]
fn without_a_terminal_each_secret_names_its_own_stdin_line() {
    for (secret, line) in [
        (AskedSecret::CardNumber, "number"),
        (AskedSecret::CardCode, "code"),
        (AskedSecret::IdentityField(IdentitySecret::Ssn), "identity ssn"),
        (AskedSecret::Notes, "notes"),
        (AskedSecret::HiddenField { name: "pin".into(), index: 0 }, "hidden-field pin"),
    ] {
        let error = read_asked(
            std::slice::from_ref(&secret),
            "Visa",
            &mut |_, _, _| Err("(terminal): expected one | received: none".to_owned()),
            &mut |_, _| panic!("(set): expected nothing typed"),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "(terminal): expected one | received: none; a script gives it with \
                 --secrets-stdin with a line {line}=<value>"
            ),
            "({secret:?})"
        );
    }
}

#[test]
fn bare_notes_are_typed_into_the_note() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let command = Command::VaultAddItem {
        item: NewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() }),
        asked: vec![AskedSecret::Notes],
        secrets_stdin: false,
        place: None,
    };

    let (sent, prompts, result) =
        write_typing(&command, &["pass: hunter2"], &[unlocked, written("Wifi", None)]);

    result.unwrap();
    assert_eq!(prompts, [("Notes for Wifi: ".to_owned(), "notes".to_owned())]);
    assert!(
        sent.contains(r#""request":"vault-create-note""#)
            && sent.contains(r#""notes":"pass: hunter2""#),
        "(request): expected the typed notes | received: {sent}"
    );
}

#[test]
fn a_card_number_and_code_given_bare_are_typed_and_sent_with_the_card() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let command = Command::VaultAddItem {
        item: NewItem::Card(VaultCard {
            name: "Visa".into(),
            brand: Some("Visa".into()),
            ..VaultCard::default()
        }),
        asked: vec![AskedSecret::CardNumber, AskedSecret::CardCode],
        secrets_stdin: false,
        place: None,
    };

    let (sent, prompts, result) =
        write_typing(&command, &["4111111111111111", "737"], &[unlocked, written("Visa", None)]);

    assert_eq!(result.unwrap(), "Saved the new card Visa (3f1c2a9e).\n");
    assert_eq!(
        prompts,
        [
            ("Card number for Visa: ".to_owned(), "card number".to_owned()),
            ("Security code for Visa: ".to_owned(), "security code".to_owned()),
        ]
    );
    assert!(
        sent.contains(r#""request":"vault-create-card""#)
            && sent.contains(r#""number":"4111111111111111""#)
            && sent.contains(r#""code":"737""#),
        "(request): expected the typed values in the card | received: {sent}"
    );
}

#[test]
fn an_identity_secret_named_alone_is_typed_into_its_field() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let command = Command::VaultEditItem {
        item: "Ana".into(),
        changes: ItemChanges::Identity(Box::default()),
        asked: vec![AskedSecret::IdentityField(IdentitySecret::PassportNumber)],
        secrets_stdin: false,
    };

    let (sent, prompts, result) =
        write_typing(&command, &["X1234567"], &[unlocked, written("Ana", None)]);

    assert_eq!(result.unwrap(), "Saved the changes to Ana (3f1c2a9e).\n");
    assert_eq!(prompts, [("Passport number for Ana: ".to_owned(), "passport number".to_owned())]);
    assert!(
        sent.contains(r#""request":"vault-edit-identity""#)
            && sent.contains(r#""passport_number":"X1234567""#),
        "(request): expected the passport number in the changes | received: {sent}"
    );
}

#[test]
fn a_note_edit_types_its_hidden_field_and_a_restore_names_the_item() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let pending = VaultCustomField {
        name: "pin".into(),
        value: SecretText::new(String::new()),
        hidden: Some(true),
        kind: None,
    };
    let edit = Command::VaultEditItem {
        item: "Wifi".into(),
        changes: ItemChanges::Note(VaultNoteChanges {
            fields: vec![pending],
            ..VaultNoteChanges::default()
        }),
        asked: vec![AskedSecret::HiddenField { name: "pin".into(), index: 0 }],
        secrets_stdin: false,
    };
    let (sent, _, result) =
        write_typing(&edit, &["4321"], &[unlocked.clone(), written("Wifi", None)]);
    result.unwrap();
    assert!(
        sent.contains(r#""request":"vault-edit-note""#)
            && sent.contains(r#"{"name":"pin","value":"4321","hidden":true}"#),
        "(request): expected the typed field | received: {sent}"
    );

    let restore = Command::VaultRestore { item: "Wifi".into() };
    let (sent, prompts, result) = write_typing(&restore, &[], &[unlocked, written("Wifi", None)]);
    assert_eq!(result.unwrap(), "Brought Wifi (3f1c2a9e) back from the trash.\n");
    assert!(prompts.is_empty(), "(vault restore): expected nothing typed | {prompts:?}");
    assert!(
        sent.ends_with("{\"version\":1,\"request\":\"vault-restore\",\"item\":\"Wifi\"}\n"),
        "received: {sent}"
    );
}

fn add_mail(password: PasswordSource) -> Command {
    Command::VaultAdd {
        login: VaultLogin { name: "Mail".into(), ..VaultLogin::default() },
        password,
        asked: Vec::new(),
        secrets_stdin: false,
        place: None,
    }
}

#[test]
fn vault_add_reads_the_password_then_says_where_to_approve_and_what_was_saved() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, notices, asked) =
        converse_write(&add_mail(PasswordSource::Prompt), &[unlocked, written("Mail", None)]);

    assert_eq!(result.unwrap(), "Saved the new login Mail (3f1c2a9e).\n");
    assert_eq!(asked, [(PasswordSource::Prompt, "Mail".to_owned())]);
    assert_eq!(notices, [write_notice()]);
    assert!(sent.contains(r#""request":"vault-create-login""#), "received: {sent}");
    assert!(sent.contains(r#""password":"correct horse""#), "received: {sent}");
}

/// Without the name a copied command acts on the default vault.
#[test]
fn a_hint_about_the_vault_the_user_chose_names_it() {
    let vault = |state| Response::Vault(sample_vault(state));
    let unlocked = || vault(VaultState::Unlocked);
    let refused = |error| [vault(VaultState::LoggedOut), Response::Error(error)];
    let login = Command::VaultLogin { email: None, accept_kdf_change: false };
    let add = add_mail(PasswordSource::Prompt);
    let remove = Command::VaultRm { item: "GitHub".into() };
    let sso = ControlError::new(ErrorCode::Failed, "SSO sign-in is required")
        .with_reason(chaveiro_proto::sso_required_reason(Some("acme")));
    let weaker = ControlError::new(ErrorCode::KdfChanged, "PBKDF2 5000");
    let change_key = Command::VaultKeepassChangeKey {
        key_file: None,
        remove_key_file: false,
        keep_password: false,
    };
    let key_changed = Response::KeepassKeyChanged(chaveiro_proto::KeepassKeyChanged {
        path: "work.kdbx".into(),
        password_changed: true,
        key_file: None,
        key_file_changed: false,
        key_file_created: false,
        quick_unlock_turned_off: true,
        vault_locked: true,
        old_copies: None,
    });
    let wrote = |responses: &[Response], command| converse_write(in_work(command), responses).0;
    let asked = |responses: &[Response], command| converse(in_work(command), responses).0;
    for (result, hints) in [
        (wrote(&[vault(VaultState::Locked)], &add), &["unlock"][..]),
        (wrote(&[vault(VaultState::LoggedOut)], &add), &["login"]),
        (
            wrote(&[unlocked(), written("GitHub", Some("offline"))], &remove),
            &["restore 3f1c2a9e", "sync"],
        ),
        (asked(&[vault(VaultState::Locked)], &login), &["unlock"]),
        (asked(&refused(sso), &login), &["login --sso acme"]),
        (asked(&refused(weaker), &login), &["login --accept-kdf-change"]),
        (asked(&[key_changed], &change_key), &["quick-unlock enable", "unlock"]),
    ] {
        let text = result.unwrap_or_else(|failure| failure.to_string());
        for hint in hints {
            let expected = format!("`chaveiro vault {hint} --vault work`");
            assert!(text.contains(&expected), "expected {expected} | received: {text}");
        }
    }
}

#[test]
fn a_vault_that_is_not_unlocked_is_written_to_by_nobody_and_no_password_is_typed() {
    for (state, advice) in [
        (VaultState::Locked, "`chaveiro vault unlock` first"),
        (VaultState::LoggedOut, "`chaveiro vault login` first"),
    ] {
        let vault = Response::Vault(sample_vault(state));
        let (result, sent, _, asked) = converse_write(&add_mail(PasswordSource::Prompt), &[vault]);
        let failure = result.unwrap_err();
        assert!(matches!(failure, Failure::VaultNotReady(_)), "received: {failure:?}");
        assert_eq!(
            failure.to_string(),
            format!(
                "(vault add): expected an unlocked vault | received: {}; {advice}",
                if state == VaultState::Locked { "locked" } else { "logged out" }
            )
        );
        assert!(asked.is_empty(), "({state:?}): expected no password read");
        assert!(!sent.contains("vault-create-login"), "received: {sent}");
    }
}

#[test]
fn a_generated_password_is_sent_and_never_printed() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let edit = Command::VaultEdit {
        item: "GitHub".into(),
        changes: VaultLoginChanges::default(),
        password: Some(PasswordSource::Generate(PasswordRules {
            length: 24,
            ..PasswordRules::default()
        })),
        asked: Vec::new(),
        secrets_stdin: false,
    };

    let (result, sent, _, asked) = converse_write(&edit, &[unlocked, written("GitHub", None)]);

    let text = result.unwrap();
    assert_eq!(
        text,
        "Saved the changes to GitHub (3f1c2a9e). Its password was generated: `chaveiro \
         vault get 3f1c2a9e` prints it.\n"
    );
    assert!(asked.is_empty(), "(generated): expected no password read");
    let line = sent.lines().find(|line| line.contains("vault-edit-login")).unwrap();
    let request: serde_json::Value = serde_json::from_str(line).unwrap();
    let password = request["changes"]["password"].as_str().unwrap_or_default();
    assert_eq!(password.len(), 24, "(generated password): expected 24 characters");
    assert!(!text.contains(password));
}

#[test]
fn vault_rm_says_where_the_item_went_and_a_sync_that_lagged() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let rm = Command::VaultRm { item: "GitHub".into() };

    let (result, sent, _, asked) =
        converse_write(&rm, &[unlocked.clone(), written("GitHub", Some("(sync): offline"))]);

    assert_eq!(
        result.unwrap(),
        "Moved GitHub (3f1c2a9e) to the trash; `chaveiro vault restore 3f1c2a9e` brings it \
         back.\nThe server has \
         it, but this device does not show it yet: (sync): offline. `chaveiro vault sync` \
         brings it.\n"
    );
    assert!(asked.is_empty());
    assert!(sent.contains(r#""request":"vault-trash","item":"GitHub""#), "received: {sent}");

    let json = Command::VaultRm { item: "GitHub".into() };
    let (result, _, _, _) = converse_write(in_json(&json), &[unlocked, written("GitHub", None)]);
    let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(printed["item_id"], "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60");
}

#[test]
fn an_organization_item_is_sent_only_to_an_agent_that_knows_the_request() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let command = Command::VaultAddItem {
        item: NewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() }),
        asked: Vec::new(),
        secrets_stdin: false,
        place: Some(ItemPlace { organization: "Acme".into(), collections: vec!["Ops".into()] }),
    };

    let knows = status_with(Some(chaveiro_proto::capabilities()));
    let responses = [unlocked.clone(), knows, written("Wifi", None)];
    let (result, sent, _, _) = converse_write(&command, &responses);

    assert!(result.is_ok(), "received: {result:?}");
    let expected = "\"request\":\"vault-create-in-collections\",\"organization\":\"Acme\",\
                    \"collections\":[\"Ops\"],\"item\":{\"type\":\"note\"";
    assert!(sent.contains(expected), "(sent): expected {expected} | received: {sent}");

    let older = chaveiro_proto::capabilities()
        .into_iter()
        .filter(|name| name != "vault-create-in-collections")
        .collect();
    let responses = [unlocked, status_with(Some(older))];
    let (result, sent, _, _) = converse_write(&command, &responses);
    assert!(matches!(result, Err(Failure::OlderAgent(_))), "received: {result:?}");
    assert!(!sent.contains("Wifi"), "(older agent): expected no item sent | received: {sent}");
}

#[test]
fn a_write_an_older_agent_does_not_know_says_to_restart_it() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let unknown = Response::Error(ControlError::new(
        ErrorCode::UnknownRequest,
        "(request): expected a request this daemon knows | received: \"vault-trash\"",
    ));
    let rm = Command::VaultRm { item: "GitHub".into() };
    let (result, _, _, _) = converse_write(&rm, &[unlocked, unknown]);
    assert!(matches!(result, Err(Failure::OlderAgent(_))), "received: {result:?}");
}

#[test]
fn generated_passwords_follow_the_rules_and_impossible_rules_say_why() {
    let rules = PasswordRules { length: 32, symbols: false, ..PasswordRules::default() };
    let password = generate_password(&rules).unwrap();
    assert_eq!(password.len(), 32);
    assert!(password.chars().all(|c| c.is_ascii_alphanumeric()), "(no symbols)");
    let short = PasswordRules { length: 2, ..PasswordRules::default() };
    assert_eq!(
        generate_password(&short).unwrap_err().to_string(),
        "(password length): expected 4 to 128, one character per chosen class at least | \
         received: 2"
    );
    assert_eq!(&*secret_line("abc"), "abc\n");
}
