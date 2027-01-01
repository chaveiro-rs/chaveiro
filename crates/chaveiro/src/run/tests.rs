// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::{Language, with_language};
use chaveiro_proto::{PasswordRules, ProblemKind, SecretText, SshKey, VaultWritten};

use super::*;
use crate::cli::{AutostartAction, UpdateAction};
use crate::run::test_support::{
    Said, ScriptedDaemon, a_problem, converse, converse_in_terminal, converse_write, in_json,
    passphrase_ask, run, sample_key, status_with_dialog,
};
use crate::test_support::{sample_status, sample_vault};

#[test]
fn only_commands_that_may_ask_offer_the_terminal() {
    // A locked vault asks for its master password before it ends a pairing.
    let revoke = Command::BrowserRevoke { profile: "Edge".into() };
    let script = [
        Said::Response(Response::Vault(sample_vault(VaultState::Locked))),
        Said::Response(status_with_dialog(false)),
        Said::Ask(passphrase_ask()),
        Said::Response(Response::Stopping),
    ];
    let (_, _, notices, asked) = converse_in_terminal(&revoke, &script, "open sesame");
    assert_eq!(asked, [passphrase_ask()], "(browser revoke): expected the terminal asked");
    assert!(notices.is_empty(), "expected no dialog announced | received: {notices:?}");

    // A terminal handed to a command that asks nothing is not offered.
    let script = [Said::Response(Response::SshLocked { locked: 0 })];
    let (_, sent, _, _) = converse_in_terminal(&Command::SshLock { key: None }, &script, "unused");
    assert_eq!(sent, "{\"version\":1,\"request\":\"ssh-lock\"}\n");
}

#[test]
fn a_request_an_older_agent_does_not_know_says_to_restart_it() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let unknown = Response::Error(ControlError::new(
        ErrorCode::UnknownRequest,
        "(control request): expected one of status | stop | received: \"vault-items\"",
    ));
    let list = Command::VaultList { search: None, trash: false, in_notes: false, folder: None };

    let (result, _, _) = converse(&list, &[unlocked, unknown]);

    assert_eq!(
        result.unwrap_err().to_string(),
        "(control request): expected one of status | stop | received: \"vault-items\"\n\
         The agent is older than this chaveiro. Restart it to use this command: \
         `chaveiro stop`, then start `chaveiro-agent` again."
    );
}

#[test]
fn an_empty_file_name_is_refused_before_anything_is_sent() {
    let create = Command::VaultKeepassCreate { path: String::new(), key_file: None, save: false };
    let (result, sent, _) = converse(&create, &[]);
    let failure = result.unwrap_err();
    assert!(
        matches!(&failure, Failure::FileName(message) if message.starts_with("(vault keepass create): expected a file name")),
        "(empty file): expected Failure::FileName | received: {failure:?}"
    );
    assert!(sent.is_empty(), "(empty file): expected nothing sent | received: {sent}");
}

#[test]
fn each_command_sends_its_request() {
    let cases = [
        (
            Command::Status,
            Response::Status(Box::new(sample_status())),
            "{\"version\":1,\"request\":\"status\"}\n",
        ),
        (
            Command::SshKeys { format: KeysFormat::Table },
            Response::SshKeys { keys: vec![sample_key()] },
            "{\"version\":1,\"request\":\"ssh-keys\"}\n",
        ),
        (
            Command::SshLock { key: Some("work".into()) },
            Response::SshLocked { locked: 1 },
            "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n",
        ),
        (
            Command::Reload,
            Response::Reloaded { keys: 0, problems: Vec::new() },
            "{\"version\":1,\"request\":\"reload\"}\n",
        ),
        (Command::Stop, Response::Stopping, "{\"version\":1,\"request\":\"stop\"}\n"),
        (
            Command::Gui,
            Response::WindowOpened { already: false },
            "{\"version\":1,\"request\":\"open-window\"}\n",
        ),
    ];
    for (command, response, expected) in cases {
        let (result, sent, _) = converse(&command, &[response]);
        result.unwrap();
        assert_eq!(sent, expected, "command {command:?}");
    }
}

#[test]
fn answers_are_printed_in_the_format_asked_for() {
    let keys = Response::SshKeys { keys: vec![sample_key()] };
    let table = run(&Command::SshKeys { format: KeysFormat::Table }, &keys).unwrap();
    assert!(table.starts_with("NAME  TYPE"), "received: {table}");
    let public = run(&Command::SshKeys { format: KeysFormat::Public }, &keys).unwrap();
    assert_eq!(public, "ssh-ed25519 AAAA work\n");
    let json = run(&Command::SshKeys { format: KeysFormat::Json }, &keys).unwrap();
    let parsed: Vec<SshKey> = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, [sample_key()]);

    let status = Response::Status(Box::new(sample_status()));
    let text = run(&Command::Status, &status).unwrap();
    assert!(text.starts_with("chaveiro-agent 0.1.0 · pid 4242 · up 3h 12m\n"), "received: {text}");
    let json = run(in_json(&Command::Status), &status).unwrap();
    assert_eq!(serde_json::from_str::<DaemonStatus>(&json).unwrap(), sample_status());

    // The standing of the configuration is in the JSON as well as in the text.
    let unverified = Response::Status(Box::new(DaemonStatus {
        configuration: Some(chaveiro_proto::ConfigurationStatus {
            explanation: None,
            verified: false,
            detail: "not verified: no baseline of the configuration yet".into(),
        }),
        ..sample_status()
    }));
    let json = run(in_json(&Command::Status), &unverified).unwrap();
    assert!(
        json.contains("\"verified\": false"),
        "(status --json): expected the configuration standing | received: {json}"
    );
    let text = run(&Command::Status, &unverified).unwrap();
    assert!(
        text.contains("baseline  not verified: no baseline of the configuration yet"),
        "(status): expected the baseline row | received: {text}"
    );

    assert_eq!(
        run(&Command::SshLock { key: None }, &Response::SshLocked { locked: 2 }).unwrap(),
        "Locked 2 keys.\n"
    );
    let problem = a_problem(Some(ProblemKind::Key), "old");
    assert_eq!(
        run(&Command::Reload, &Response::Reloaded { keys: 1, problems: vec![problem] }).unwrap(),
        "Configuration reloaded: 1 key served.\n\nproblems\n  old  not found\n"
    );
    assert_eq!(
        run(&Command::Stop, &Response::Stopping).unwrap(),
        "The agent locked its keys and is stopping.\n"
    );
    assert_eq!(
        run(&Command::Gui, &Response::WindowOpened { already: false }).unwrap(),
        "The agent opened its window.\n"
    );
    assert_eq!(
        run(&Command::Gui, &Response::WindowOpened { already: true }).unwrap(),
        "The window is open already; the agent brought it forward.\n"
    );
}

#[test]
fn refusal_from_the_daemon_is_the_failure() {
    let refused = Response::Error(ControlError::new(
        ErrorCode::UnknownKey,
        "(key): expected one of: work | received: \"wrok\"",
    ));
    let failure = run(&Command::SshLock { key: Some("wrok".into()) }, &refused).unwrap_err();
    assert_eq!(failure.to_string(), "(key): expected one of: work | received: \"wrok\"");
}

/// A refusal may repeat an item's name or a server's answer. It keeps its lines and
/// loses what steers a terminal; `--json` carries a name as it is.
#[test]
fn a_refusal_cannot_steer_the_terminal_and_json_keeps_the_name() {
    let refusal = ControlError::new(ErrorCode::Failed, "no\u{1b}[2K\r\n\u{202e}item");
    assert_eq!(Failure::KeyInput(refusal.message.clone()).to_string(), "no[2K\nitem");
    assert_eq!(Failure::Call(CallError::Refused(refusal)).to_string(), "no[2K\nitem");
    let written = Response::VaultWritten(VaultWritten {
        item: "Mail\u{1b}[2K".into(),
        item_id: "0b9c1a6e".into(),
        sync_problem: None,
        deleted_for_good: false,
    });
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let remove = Command::VaultRm { item: "Mail".into() };
    let (json, ..) = converse_write(in_json(&remove), &[unlocked, written]);
    let json = json.unwrap();
    assert!(
        json.contains("\"Mail\\u001b[2K\""),
        "(--json): expected the name as it is | received: {json}"
    );
}

#[test]
fn answer_of_another_kind_is_named_with_the_request() {
    let failure = run(&Command::Reload, &Response::Stopping).unwrap_err();
    assert_eq!(
        failure.to_string(),
        "(control response): expected the answer to \"reload\" | received: an answer of another kind"
    );
}

/// A command line for each row of the table, and for each variant that shares a row.
const LINES: [&str; 76] = [
    "help",
    "--version",
    "status",
    "ssh keys",
    "ssh lock",
    "ssh unlock work",
    "ssh new work",
    "ssh import id_ed25519",
    "ssh new work --source tpm",
    "ssh new work --source secure-enclave",
    "ssh add id_ed25519",
    "ssh rm work",
    "ssh setup",
    "ssh setup --apply",
    "ssh setup --undo",
    "vault",
    "vault unlock",
    "vault lock",
    "vault sync",
    "vault approve",
    "vault list",
    "vault get Mail",
    "vault get Mail --copy",
    "run --env A=Mail/password -- gh",
    "git-credential get",
    "vault attachment get Mail codes.txt --output unused-output-of-a-test.txt",
    "vault add Mail",
    "vault add Mail --type note --favorite",
    "vault edit Mail --username ana",
    "vault edit Mail --type card --brand Visa",
    "vault edit Mail --type ssh-key --gate none",
    "vault rm Mail",
    "vault import export.json",
    "vault export export.json",
    "vault move Mail --to work",
    "vault restore Mail",
    "vault folder list",
    "vault folder create Work",
    "vault folder rename Work Office",
    "vault folder move Work --top-level",
    "vault folder remove Work",
    "vault folder restore Work",
    "vault trash empty",
    "vault trash delete Mail",
    "vault history Mail",
    "vault history show Mail 1",
    "vault history restore Mail 1",
    "vault history remove Mail",
    "vault generate",
    "vault login",
    "vault login --sso",
    "vault login --api-key",
    "vault logout",
    "vault quick-unlock",
    "vault quick-unlock enable",
    "vault quick-unlock disable",
    "vault keepass create new.kdbx",
    "vault keepass change-key --no-key-file",
    "vault keepass settings",
    "vault keepass settings --cipher aes256",
    "browser list",
    "browser revoke Edge",
    "browser setup",
    "browser setup --apply",
    "browser setup --undo",
    "gui",
    "log",
    "reload",
    "stop",
    "stop --force",
    "autostart",
    "wsl status",
    "update check",
    "update stage",
    "update apply",
    "update apply --yes",
];

/// Rows of words that mean the same as another row's command.
const OTHER_NAMES: [&str; 6] = [
    "ssh status",
    "vault status",
    "autostart enable",
    "autostart disable",
    "wsl install",
    "wsl uninstall",
];

/// `vault trash delete` was parsed and implemented and its dispatch left out, so the
/// user got [`Failure::NotForTheDaemon`]. Each command has to be carried out by the
/// function its route names, and refused by the others.
#[test]
fn every_command_is_carried_out_by_the_function_its_route_names() {
    let daemon = || {
        ScriptedDaemon::answering_each(&[
            Response::Vault(sample_vault(VaultState::Unlocked)),
            status_with_dialog(true),
            status_with_dialog(true),
        ])
    };
    let carries_out = |result: Result<Zeroizing<String>, Failure>| {
        !matches!(result, Err(Failure::NotForTheDaemon))
    };
    let mut rows: Vec<&str> = Vec::new();
    for line in LINES {
        let command = crate::cli::parse(line.split(' ').map(std::ffi::OsString::from))
            .unwrap_or_else(|error| panic!("({line}): expected a command | received: {error}"));
        let route = command.row().route;
        rows.push(command.row().words);
        let requests = execute(&command, false, &mut daemon(), Style::PLAIN, &mut |_| {}, None);
        let writes = write_to_vault(
            &command,
            false,
            &mut daemon(),
            &mut |_, _| Ok(SecretText::new("correct horse".to_owned())),
            &mut |_, _, _| Ok(SecretText::new("correct horse".to_owned())),
            &mut |_| {},
            None,
        );
        let makes_a_key = create_ssh_key(
            &command,
            false,
            &mut daemon(),
            &mut |_, _| Ok(SecretText::new("correct horse".to_owned())),
            &mut |_| {},
            None,
        );
        assert_eq!(
            (carries_out(requests), carries_out(writes), carries_out(makes_a_key)),
            (route == Route::Request, route == Route::Write, route == Route::NewSshKey),
            "({line}): expected only the function of {route:?} to carry it out"
        );
    }
    for row in &crate::command_table::ROWS {
        assert!(
            rows.contains(&row.words) || OTHER_NAMES.contains(&row.words),
            "({}): expected a command line of LINES for this row | received: none",
            row.words
        );
    }
}

#[test]
fn local_commands_never_reach_the_daemon() {
    for command in [
        Command::Help,
        Command::Version,
        Command::SshSetup,
        Command::BrowserSetup,
        Command::BrowserSetupApply { yes: true },
        Command::BrowserSetupUndo { yes: true },
        Command::Autostart(AutostartAction::Enable),
        Command::Update { action: UpdateAction::Check { channel: None } },
        Command::Update { action: UpdateAction::Stage },
        Command::ForceStop { ansi_code_page: false },
        Command::VaultGenerate { rules: PasswordRules::default() },
    ] {
        let mut client = ScriptedDaemon::answering(&Response::Stopping);
        let failure =
            execute(&command, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap_err();
        assert!(matches!(failure, Failure::NotForTheDaemon), "received: {failure}");
        assert!(client.into_inner().received.is_empty());
    }
}

#[test]
fn the_notices_before_a_dialog_follow_the_language() {
    type Notice = fn() -> &'static str;
    let notices: [(&str, Notice); 7] = [
        ("unlock", unlock_notice),
        ("login", login_notice),
        ("reload", reload_notice),
        ("api key login", api_key_login_notice),
        ("write", write_notice),
        ("new key", new_key_notice),
        ("quick unlock", quick_unlock_notice),
    ];
    for (name, notice) in notices {
        let english = with_language(Language::English, notice);
        assert!(!english.is_empty(), "(notice {name}): expected a sentence in English");
        for language in Language::ALL {
            let text = with_language(language, notice);
            assert!(
                language == Language::English || text != english,
                "(notice {name}, {tag}): expected words that differ from English | received: {text:?}",
                tag = language.tag()
            );
        }
    }
    assert_eq!(
        with_language(Language::BrazilianPortuguese, unlock_notice),
        "Digite a senha mestra no diálogo do chaveiro."
    );
}

#[test]
fn a_refusal_of_the_agent_keeps_its_words_and_the_advice_follows_the_language() {
    let failure = Failure::OlderAgent(ControlError::new(
        ErrorCode::UnknownRequest,
        "(control): expected a newer agent | received: v1".to_owned(),
    ));
    let english = with_language(Language::English, || failure.to_string());
    let portuguese = with_language(Language::BrazilianPortuguese, || failure.to_string());
    assert!(
        english.starts_with("(control): expected a newer agent | received: v1\nThe agent is older"),
        "(English): expected the refusal then the advice | received: {english}"
    );
    assert!(
        portuguese.starts_with(
            "(control): expected a newer agent | received: v1\nO agente é mais antigo"
        ),
        "(pt-BR): expected the same refusal then the advice in Portuguese | received: {portuguese}"
    );
}
