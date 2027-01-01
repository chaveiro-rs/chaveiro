// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::test_support::{key_ask, line_of};

#[test]
fn a_terminal_ask_about_a_write_has_a_stable_wire_form() {
    let ask = TerminalAsk {
        ask: TerminalSecret::MasterPassword,
        action: TerminalAction::Trash,
        subject: TerminalSubject::VaultItem { item: "GitHub".into() },
        code_source: None,
        rejected: None,
        rejection: None,
        details: Vec::new(),
        detail_messages: Vec::new(),
        vault: None,
        confirm_word: None,
    };
    let json = serde_json::to_string(&ask).unwrap();
    assert_eq!(
        json,
        "{\"ask\":\"master-password\",\"action\":\"trash\",\"subject\":{\"type\":\"vault-item\",\"item\":\"GitHub\"}}"
    );
    assert_eq!(serde_json::from_str::<TerminalAsk>(&json).unwrap(), ask);
    let save: TerminalAction = serde_json::from_str("\"save\"").unwrap();
    assert_eq!(save, TerminalAction::Save);
    assert_eq!(
        serde_json::to_string(&TerminalAction::Delete).unwrap(),
        "\"delete\"",
        "(delete action): expected the kebab-case wire name"
    );
}

#[test]
fn a_terminal_ask_names_its_vault_only_when_it_has_one() {
    let unlock = TerminalAsk {
        ask: TerminalSecret::MasterPassword,
        action: TerminalAction::Unlock,
        subject: TerminalSubject::Database { path: "/home/ana/work.kdbx".into() },
        code_source: None,
        rejected: None,
        rejection: None,
        details: Vec::new(),
        detail_messages: Vec::new(),
        vault: Some("work".into()),
        confirm_word: None,
    };
    let json = serde_json::to_value(&unlock).unwrap();
    assert_eq!(json["vault"], "work", "(ask beside several vaults): received: {json}");
    let only_vault = serde_json::to_value(TerminalAsk { vault: None, ..unlock }).unwrap();
    assert!(
        only_vault.get("vault").is_none(),
        "(ask of the only vault): expected no vault field | received: {only_vault}"
    );
}

#[test]
fn a_terminal_ask_for_a_new_database_password_has_a_stable_wire_form() {
    let ask = TerminalAsk {
        ask: TerminalSecret::NewPassword,
        action: TerminalAction::CreateDatabase,
        subject: TerminalSubject::Database { path: "/home/ana/vault.kdbx".into() },
        code_source: None,
        rejected: None,
        rejection: None,
        details: Vec::new(),
        detail_messages: Vec::new(),
        vault: None,
        confirm_word: None,
    };
    let json = serde_json::to_string(&ask).unwrap();
    assert_eq!(
        json,
        "{\"ask\":\"new-password\",\"action\":\"create-database\",\"subject\":{\"type\":\"database\",\"path\":\"/home/ana/vault.kdbx\"}}"
    );
    assert_eq!(serde_json::from_str::<TerminalAsk>(&json).unwrap(), ask);
    assert_eq!(serde_json::to_string(&TerminalAction::ChangeKey).unwrap(), "\"change-key\"");
}

#[test]
fn a_terminal_ask_about_a_folder_has_a_stable_wire_form() {
    let ask = TerminalAsk {
        ask: TerminalSecret::MasterPassword,
        action: TerminalAction::Rename,
        subject: TerminalSubject::VaultFolder { folder: "Work/Bank".into() },
        code_source: None,
        rejected: None,
        rejection: None,
        details: Vec::new(),
        detail_messages: Vec::new(),
        vault: None,
        confirm_word: None,
    };
    let json = serde_json::to_string(&ask).unwrap();
    assert_eq!(
        json,
        "{\"ask\":\"master-password\",\"action\":\"rename\",\"subject\":{\"type\":\"vault-folder\",\"folder\":\"Work/Bank\"}}"
    );
    assert_eq!(serde_json::from_str::<TerminalAsk>(&json).unwrap(), ask);
    // A subject a client does not know, as this one is to an older client, reads as Other.
    let newer = r#"{"type":"vault-folder-of-the-future","folder":"x"}"#;
    assert_eq!(serde_json::from_str::<TerminalSubject>(newer).unwrap(), TerminalSubject::Other);
}

/// #313: a confirm word is on the wire only when the ask has one, and a client that
/// does not know the field reads the ask whole without it, which is why the daemon must
/// not send one to a client that did not offer the step.
#[test]
fn a_confirm_word_is_on_the_wire_only_when_there_is_one() {
    let plain = key_ask(None);
    assert!(
        !line_of(&plain).contains("confirm_word"),
        "(ask without a step): received: {}",
        line_of(&plain)
    );
    let confirming = TerminalAsk { confirm_word: Some("work".into()), ..key_ask(None) };
    let line = line_of(&confirming);
    assert!(line.contains(r#""confirm_word":"work""#), "(ask with a step): received: {line}");
    assert_eq!(serde_json::from_str::<TerminalAsk>(&line).unwrap(), confirming);

    /// The ask as a client written before the step reads it.
    #[derive(Deserialize)]
    struct AskBeforeTheStep {
        ask: TerminalSecret,
        action: TerminalAction,
    }
    let older: AskBeforeTheStep = serde_json::from_str(&line).unwrap();
    assert_eq!(
        (older.ask, older.action),
        (TerminalSecret::Passphrase, TerminalAction::Unlock),
        "(older client): expected the ask read without any sign of the step"
    );
}

/// #394: the messages of the details travel beside their English lines, and only when
/// there are any.
#[test]
fn detail_messages_are_on_the_wire_beside_the_english_lines_and_only_when_there_are_any() {
    let plain = key_ask(None);
    assert!(
        !line_of(&plain).contains("detail_messages"),
        "(ask without details): received: {}",
        line_of(&plain)
    );
    let with_details = TerminalAsk {
        details: vec!["To the top level.".into()],
        detail_messages: vec![TerminalDetail::ToTopLevel],
        ..key_ask(None)
    };
    let line = line_of(&with_details);
    assert!(
        line.contains(r#""details":["To the top level."]"#)
            && line.contains(r#""detail_messages":[{"detail":"to-top-level"}]"#),
        "(ask with details): expected the lines and the messages | received: {line}"
    );
    assert_eq!(serde_json::from_str::<TerminalAsk>(&line).unwrap(), with_details);
}

/// #394: a client written before the messages reads an ask that carries them as it
/// read any ask, from the English lines, and ignores what it does not know.
#[test]
fn a_client_older_than_the_messages_reads_the_english_lines_of_a_new_daemon() {
    let line = line_of(&TerminalAsk {
        details: vec!["The folder holds 3 item(s).".into()],
        detail_messages: vec![TerminalDetail::FolderHolds { items: 3 }],
        ..key_ask(None)
    });

    /// The ask as a client written before the messages reads it.
    #[derive(Deserialize)]
    struct AskBeforeTheMessages {
        ask: TerminalSecret,
        #[serde(default)]
        details: Vec<String>,
    }
    let older: AskBeforeTheMessages = serde_json::from_str(&line).unwrap();
    assert_eq!(
        (older.ask, older.details),
        (TerminalSecret::Passphrase, vec!["The folder holds 3 item(s).".to_owned()]),
        "(older client): expected the English line read as it always was"
    );
}

/// #394: an ask from a daemon older than the messages has none, and a newer daemon's
/// message of a kind this client lacks reads as `Other` instead of failing the ask.
#[test]
fn a_client_reads_an_ask_from_an_older_or_a_newer_daemon() {
    let from_older = r#"{"ask":"master-password","action":"empty-trash","subject":{"type":"database","path":"/v.kdbx"},"details":["To the top level."]}"#;
    let ask: TerminalAsk = serde_json::from_str(from_older).unwrap();
    assert_eq!(
        (ask.details, ask.detail_messages),
        (vec!["To the top level.".to_owned()], Vec::new()),
        "(ask from an older daemon): expected the lines without messages"
    );

    let from_newer = r#"{"ask":"master-password","action":"empty-trash","subject":{"type":"database","path":"/v.kdbx"},"details":["To the top level.","A line of the future."],"detail_messages":[{"detail":"to-top-level"},{"detail":"line-of-the-future","with":1}]}"#;
    let ask: TerminalAsk = serde_json::from_str(from_newer).unwrap();
    assert_eq!(
        ask.detail_messages,
        [TerminalDetail::ToTopLevel, TerminalDetail::Other],
        "(ask from a newer daemon): expected the unknown kind read as other"
    );
}

/// #397: the reason of a rejection travels beside its English sentence, and only when
/// there is one.
#[test]
fn a_rejection_reason_is_on_the_wire_beside_the_english_sentence_and_only_when_there_is_one() {
    let plain = key_ask(Some("Windows Hello did not unlock the vault."));
    assert!(
        !line_of(&plain).contains("rejection"),
        "(rejected without a reason): received: {}",
        line_of(&plain)
    );
    let reasoned = TerminalAsk {
        rejection: Some(Rejection::WrongPassphrase),
        ..key_ask(Some(Rejection::WrongPassphrase.english()))
    };
    let line = line_of(&reasoned);
    assert!(
        line.contains(r#""rejected":"Wrong passphrase. Try again.""#)
            && line.contains(r#""rejection":{"reason":"wrong-passphrase"}"#),
        "(rejected with a reason): expected the sentence and the reason | received: {line}"
    );
    assert_eq!(serde_json::from_str::<TerminalAsk>(&line).unwrap(), reasoned);
}

/// #397: a client written before the reasons reads the English sentence of a new
/// daemon, and a client reads an older daemon's ask (no reason) or a newer daemon's
/// (a reason it lacks) without failing it.
#[test]
fn a_rejection_reads_across_a_daemon_and_a_client_of_other_ages() {
    let line = line_of(&TerminalAsk {
        rejection: Some(Rejection::WrongMasterPassword),
        ..key_ask(Some(Rejection::WrongMasterPassword.english()))
    });
    /// The ask as a client written before the reasons reads it.
    #[derive(Deserialize)]
    struct AskBeforeTheReasons {
        rejected: Option<String>,
    }
    let older: AskBeforeTheReasons = serde_json::from_str(&line).unwrap();
    assert_eq!(
        older.rejected.as_deref(),
        Some("Wrong master password. Try again."),
        "(older client): expected the English sentence read as it always was"
    );

    let from_older_daemon = r#"{"ask":"passphrase","action":"unlock","subject":{"type":"ssh-key","name":"w","fingerprint":"f","algorithm":"a"},"rejected":"Wrong passphrase. Try again."}"#;
    let ask: TerminalAsk = serde_json::from_str(from_older_daemon).unwrap();
    assert_eq!(
        (ask.rejected.as_deref(), ask.rejection),
        (Some("Wrong passphrase. Try again."), None),
        "(ask from an older daemon): expected the sentence without a reason"
    );

    let from_newer = from_older_daemon
        .replace(r#""rejected""#, r#""rejection":{"reason":"too-many-tries","left":0},"rejected""#);
    let ask: TerminalAsk = serde_json::from_str(&from_newer).unwrap();
    assert_eq!(
        ask.rejection,
        Some(Rejection::Other),
        "(ask from a newer daemon): expected the unknown reason read as other"
    );
}

#[test]
fn terminal_messages_have_a_stable_wire_form() {
    assert_eq!(
        line_of(&key_ask(Some("Wrong passphrase. Try again."))),
        "{\"ask\":\"passphrase\",\"action\":\"unlock\",\"subject\":{\"type\":\"ssh-key\",\
         \"name\":\"work\",\"fingerprint\":\"SHA256:abc\",\"algorithm\":\"ED25519\"},\
         \"rejected\":\"Wrong passphrase. Try again.\"}\n"
    );
    let code = TerminalAsk {
        ask: TerminalSecret::Code,
        action: TerminalAction::Login,
        subject: TerminalSubject::Vault {
            account: "ana@example.com".into(),
            server: "https://vault.example.com".into(),
        },
        code_source: Some(TerminalCodeSource::Email { address: Some("a***@example.com".into()) }),
        rejected: None,
        rejection: None,
        details: Vec::new(),
        detail_messages: Vec::new(),
        vault: None,
        confirm_word: None,
    };
    assert_eq!(
        line_of(&code),
        "{\"ask\":\"code\",\"action\":\"login\",\"subject\":{\"type\":\"vault\",\
         \"account\":\"ana@example.com\",\"server\":\"https://vault.example.com\"},\
         \"code_source\":{\"type\":\"email\",\"address\":\"a***@example.com\"}}\n"
    );
    let new_key = TerminalAsk {
        ask: TerminalSecret::MasterPassword,
        action: TerminalAction::SaveSshKey,
        subject: TerminalSubject::VaultItem { item: "laptop".into() },
        code_source: None,
        rejected: None,
        rejection: None,
        details: vec!["Policy: gate none (looser than the default)".into()],
        detail_messages: Vec::new(),
        vault: None,
        confirm_word: None,
    };
    assert_eq!(
        line_of(&new_key),
        "{\"ask\":\"master-password\",\"action\":\"save-ssh-key\",\"subject\":{\"type\":\
         \"vault-item\",\"item\":\"laptop\"},\"details\":[\"Policy: gate none (looser than \
         the default)\"]}\n"
    );
    // An older client reads the new action as one it does not know.
    let older: TerminalAction = serde_json::from_str("\"save-something-else\"").unwrap();
    assert_eq!(older, TerminalAction::Other);
    let secret = TerminalAnswer::Secret { secret: SecretText::new("hunter2".into()) };
    assert_eq!(line_of(&secret), "{\"answer\":\"secret\",\"secret\":\"hunter2\"}\n");
    assert_eq!(line_of(&TerminalAnswer::Refused), "{\"answer\":\"refused\"}\n");
}

#[test]
fn a_typed_secret_never_shows_in_debug_output() {
    let answer = TerminalAnswer::Secret { secret: SecretText::new("hunter2".into()) };
    let printed = format!("{answer:?}");
    assert!(
        !printed.contains("hunter2"),
        "(Debug): expected the secret redacted | received: {printed}"
    );
}
