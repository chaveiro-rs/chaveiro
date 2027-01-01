// SPDX-License-Identifier: GPL-3.0-or-later

//! Listing a vault and reading its fields, and what each read asks first.

use std::time::Duration;

use chaveiro_proto::{
    CallError, ErrorCode, NO_LOGIN_REASON, Request, Response, SecretText, TerminalAction,
    TerminalSecret, TerminalSubject, VaultCredentialQuery, VaultItemType, VaultRunField,
    VaultState,
};
use chaveiro_ssh::agent::Requester;
use chaveiro_vault::model::{FieldKind, FieldSummary, SecretField};

use crate::control::Caller;
use crate::control::tests::{
    TypingUser, account_with_items, field_of, get, last_audit_line, refusal, vault_config, vault_of,
};
use crate::daemon::Daemon;
use crate::daemon::tests::{
    Sandbox, config_with_key, scripted, start_headless_with_vault, start_with_vault,
};
use crate::test_support::audit_lines;
use crate::vault::items;
use crate::vault::tests::{
    FAKE_TOTP_CODE, FakeVaultAccount, MASTER_PASSWORD, UNREADABLE_SECRET, login_item,
};

#[test]
fn a_field_the_cli_gate_confirms_takes_the_master_password_in_a_terminal() {
    // cli_gate = "confirm" is the default.
    let sandbox = Sandbox::new("control-get-terminal", &vault_config());
    let _daemon = start_headless_with_vault(&sandbox, account_with_items().already_unlocked());
    let mut user = TypingUser::typing(&[MASTER_PASSWORD]);

    let value = field_of(user.call(&mut sandbox.control(), &get("item-2", "Recovery")));

    assert_eq!(value.value.expose(), "4729-1180");
    assert_eq!(user.asked.len(), 1);
    assert_eq!(
        (user.asked[0].ask, user.asked[0].action, &user.asked[0].subject),
        (
            TerminalSecret::MasterPassword,
            TerminalAction::Reveal,
            // The field as the dialog labels it.
            &TerminalSubject::VaultField {
                item: "GitHub".into(),
                field: "field \u{201c}Recovery\u{201d}".into()
            }
        )
    );
    let audit = audit_lines(&sandbox);
    assert!(
        audit.last().is_some_and(|line| line.contains(r#""approval":"master-password""#)),
        "received: {audit:?}"
    );
}

#[test]
fn a_write_the_cli_gate_confirms_takes_the_master_password_in_a_terminal() {
    // cli_gate = "confirm" is the default: a dialog would ask one click, and a
    // terminal, which cannot show one, asks for the master password instead.
    let sandbox = Sandbox::new("control-write-terminal", &vault_config());
    let _daemon = start_headless_with_vault(&sandbox, account_with_items().already_unlocked());
    let mut user = TypingUser::typing(&["wrong", MASTER_PASSWORD]);
    let edit = Request::VaultEditLogin {
        item: "item-4".into(),
        changes: chaveiro_proto::VaultLoginChanges {
            password: Some(SecretText::new("correct horse".into())),
            ..chaveiro_proto::VaultLoginChanges::default()
        },
    };

    let written = user.call(&mut sandbox.control(), &edit).unwrap();

    assert!(
        matches!(&written, Response::VaultWritten(written) if written.item == "Mail"),
        "(edit in a terminal): expected vault-written | received: {written:?}"
    );
    let asked: Vec<_> =
        user.asked.iter().map(|ask| (ask.ask, ask.action, ask.subject.clone())).collect();
    let mail = TerminalSubject::VaultItem { item: "Mail".into() };
    assert_eq!(
        asked,
        [
            (TerminalSecret::MasterPassword, TerminalAction::Save, mail.clone()),
            (TerminalSecret::MasterPassword, TerminalAction::Save, mail),
        ]
    );
    assert_eq!(user.rejections(), [None, Some("Wrong master password. Try again.")]);
    let audit = audit_lines(&sandbox);
    assert!(
        audit.last().is_some_and(|line| line.contains(r#""action":"write""#)
            && line.contains(r#""approval":"master-password""#)),
        "(audit): expected a write approved by the master password | received: {audit:?}"
    );
}

fn credential_for(protocol: &str, host: &str, username: Option<&str>) -> Request {
    Request::VaultCredential {
        query: VaultCredentialQuery {
            protocol: protocol.into(),
            host: host.into(),
            path: None,
            username: username.map(str::to_owned),
        },
    }
}

#[test]
fn git_gets_the_one_login_of_an_address_after_the_approval_vault_get_asks_for() {
    let sandbox = Sandbox::new("control-credential", &vault_config());
    let mut bot = login_item("item-6", "Forge");
    bot.username = Some("bot".into());
    bot.uris = vec!["https://github.example.com".into()];
    let account = account_with_items().with_item_of(bot, &[(SecretField::Password, "token")]);
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let request = credential_for("https", "github.example.com", Some("bot"));
    let Ok(Response::VaultCredential(credential)) = control.call(&request) else {
        panic!("(vault credential): expected the credential of item-6");
    };
    assert_eq!(
        (credential.item_id.as_str(), credential.username.as_deref()),
        ("item-6", Some("bot"))
    );
    assert_eq!(credential.password.expose(), "token");
    let line = last_audit_line(&sandbox);
    assert!(
        line.contains(r#""action":"reveal""#)
            && line.contains(r#""approval":"confirm""#)
            && !line.contains(r#""token""#),
        "received: {line}"
    );

    // Three logins stand for the host: they are named, and none is picked.
    let several = refusal(control.call(&credential_for("https", "github.example.com", None)));
    assert_eq!(several.reason.as_deref(), Some("ambiguous-login"), "received: {several}");
    for id in ["item-2", "item-3", "item-6"] {
        assert!(several.message.contains(id), "({id}) received: {several}");
    }
    // Over http, by another host, or for a login without a password: none.
    for (protocol, host) in
        [("http", "github.example.com"), ("https", "example.com"), ("https", "mail.example.com")]
    {
        let none = refusal(control.call(&credential_for(protocol, host, None)));
        assert_eq!(none.reason.as_deref(), Some(NO_LOGIN_REASON), "({host}): {none}");
    }
}

#[test]
fn a_denied_git_credential_releases_nothing() {
    let sandbox = Sandbox::new("control-credential-denied", &vault_config());
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let mail = credential_for("https", "github.example.com", Some("nobody"));
    let none = refusal(control.call(&mail));
    assert_eq!(none.reason.as_deref(), Some(NO_LOGIN_REASON), "received: {none}");
    let malformed = refusal(control.call(&credential_for("https", "a/b", None)));
    assert!(malformed.message.contains("a protocol and a host"), "received: {malformed}");
}

#[test]
fn a_denial_of_the_one_matching_login_refuses_git() {
    let sandbox = Sandbox::new("control-credential-deny", &vault_config());
    let account = account_with_items()
        .with_item_of(login_item("item-6", "Forge"), &[(SecretField::Password, "token")]);
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account);
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let denied = refusal(control.call(&credential_for("https", "forge.example.com", Some("ana"))));
    assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");
}

fn run_program(fields: &[(&str, &str)]) -> Request {
    Request::VaultRun {
        program: "/usr/bin/gh".into(),
        fields: fields
            .iter()
            .enumerate()
            .map(|(index, (item, field))| VaultRunField {
                item: (*item).into(),
                field: (*field).into(),
                variable: format!("V{index}"),
            })
            .collect(),
    }
}

fn run_values(response: Result<Response, CallError>) -> Vec<String> {
    match response {
        Ok(Response::VaultRun { fields }) => {
            fields.iter().map(|field| field.value.expose().to_owned()).collect()
        }
        other => panic!("(vault run): expected values | received: {other:?}"),
    }
}

#[test]
fn one_approval_gives_a_program_every_field_and_records_each() {
    let sandbox = Sandbox::new("control-run", &vault_config());
    let _daemon =
        start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
    let mut control = sandbox.control();

    // Locked: the master password dialog is the one approval.
    let request = run_program(&[("item-2", "password"), ("item-2", "Recovery")]);
    assert_eq!(run_values(control.call(&request)), ["hunter2", "4729-1180"]);
    // Unlocked: one click.
    let request = run_program(&[("item-2", "password"), ("item-3", "password")]);
    assert_eq!(run_values(control.call(&request)), ["hunter2", "work password"]);

    let reveals: Vec<String> = audit_lines(&sandbox)
        .into_iter()
        .filter(|line| line.contains(r#""action":"reveal""#))
        .collect();
    assert_eq!(reveals.len(), 4, "(one record per field): received: {reveals:?}");
    for line in &reveals {
        assert!(
            line.contains(r#""program":"/usr/bin/gh""#)
                && line.contains(r#""outcome":"allowed""#)
                && !line.contains("hunter2")
                && !line.contains("4729-1180"),
            "received: {line}"
        );
    }
    assert!(reveals[0].contains(r#""approval":"master-password""#), "received: {reveals:?}");
    assert!(reveals[3].contains(r#""approval":"confirm""#), "received: {reveals:?}");
}

#[test]
fn a_run_releases_every_field_or_none() {
    let sandbox = Sandbox::new("control-run-refused", &vault_config());
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
    let mut control = sandbox.control();

    let absent =
        refusal(control.call(&run_program(&[("item-2", "password"), ("item-4", "password")])));
    assert_eq!(absent.reason.as_deref(), Some("field-absent"), "received: {absent}");
    let cases = [
        (vec![("item-2", "password"), ("nothing", "password")], "unknown-item"),
        (vec![("item-2", "password"), ("item-2", "pin")], "unknown-field"),
        (vec![("item-1", "private-key")], "ssh-private-key"),
    ];
    for (fields, reason) in cases {
        let refused = refusal(control.call(&run_program(&fields)));
        assert_eq!(refused.reason.as_deref(), Some(reason), "received: {refused}");
    }
    let denied = refusal(control.call(&run_program(&[("item-2", "password")])));
    assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");

    let none = refusal(control.call(&run_program(&[])));
    assert!(none.message.contains("1 to 32 fields"), "received: {none}");
    assert!(
        audit_lines(&sandbox).iter().all(|line| !line.contains(r#""outcome":"allowed","#)
            || !line.contains(r#""action":"reveal""#)),
        "received: {:?}",
        audit_lines(&sandbox)
    );
}

#[test]
fn a_run_with_a_protected_item_takes_the_master_password_for_all_of_it() {
    let sandbox =
        Sandbox::new("control-run-reprompt", &format!("{}cli_gate = \"none\"\n", vault_config()));
    let _daemon = start_with_vault(
        &sandbox,
        "master-password=deny;confirm=allow",
        account_with_a_protected_item(),
    );
    let mut control = sandbox.control();

    let denied = refusal(control.call(&run_program(&[("item-5", "password")])));
    assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");
    // A field that is no secret asks nothing, protected or not.
    assert_eq!(run_values(control.call(&run_program(&[("item-5", "username")]))).len(), 1);
}

fn get_quietly(item: &str, field: &str) -> Request {
    Request::VaultGet { item: item.into(), field: field.into(), prompt: false }
}

#[test]
fn an_approval_that_says_so_covers_the_same_field_until_the_vault_locks() {
    let sandbox = Sandbox::new("control-remember", &vault_config());
    let _daemon =
        start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account_with_items());
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let refused = refusal(control.call(&get_quietly("item-2", "password")));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
    field_of(control.call(&get("item-2", "password")));
    // No dialog: a request that may not open one is answered.
    let again = field_of(control.call(&get_quietly("item-2", "password")));
    assert_eq!(again.value.expose(), "hunter2");
    let line = last_audit_line(&sandbox);
    assert!(line.contains(r#""approval":"burst""#), "received: {line}");

    // No other field of the item, and no other item.
    for (item, field) in [("item-2", "totp"), ("item-3", "password")] {
        let refused = refusal(control.call(&get_quietly(item, field)));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "({item} {field})");
    }

    vault_of(control.call(&Request::VaultLock));
    vault_of(control.call(&Request::VaultUnlock));
    let refused = refusal(control.call(&get_quietly("item-2", "password")));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "(after a lock): {refused}");
}

/// Regression: an allowance to read a field again kept its time when a reload shortened
/// `[agent] burst`.
#[test]
fn a_reload_with_a_shorter_burst_ends_an_allowance_sooner() {
    let with_burst =
        |burst| vault_config().replace("[agent]", &format!("[agent]\nburst = \"{burst}\""));
    let sandbox = Sandbox::new("control-remember-shorter", &with_burst("5m"));
    let _daemon =
        start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account_with_items());
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));
    field_of(control.call(&get("item-2", "password")));
    field_of(control.call(&get_quietly("item-2", "password")));

    sandbox.write_config(&with_burst("1s"));
    control.call(&Request::Reload).unwrap();
    let reloaded = std::time::Instant::now();
    let error = loop {
        match control.call(&get_quietly("item-2", "password")) {
            Ok(_) => assert!(
                reloaded.elapsed() < Duration::from_secs(30),
                "(allowance): expected it to end 1 s after the reload | received: still in force"
            ),
            refused => break refusal(refused),
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(error.reason.as_deref(), Some("not-asked"), "received: {error}");
}

/// Regression: the dialog of `git-credential` offered to allow the throwaway shell Git
/// runs it in, and remembered the field for it.
#[test]
fn an_approval_of_a_password_for_git_is_not_remembered() {
    let sandbox = Sandbox::new("control-remember-git", &vault_config());
    let mut bot = login_item("item-6", "Forge");
    bot.username = Some("bot".into());
    bot.uris = vec!["https://forge.example.com".into()];
    let account = account_with_items().with_item_of(bot, &[(SecretField::Password, "token")]);
    // A dialog that would choose the allowance, were it offered.
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account);
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let request = credential_for("https", "forge.example.com", Some("bot"));
    let answer = control.call(&request);
    assert!(matches!(answer, Ok(Response::VaultCredential(_))), "received: {answer:?}");

    let refused = refusal(control.call(&get_quietly("item-6", "password")));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
}

#[test]
fn a_release_of_an_earlier_password_is_never_remembered_nor_covered_by_a_custom_field() {
    let sandbox = Sandbox::new("control-remember-history", &vault_config());
    let mut mail = login_item("item-7", "Forge");
    mail.custom_fields =
        vec![FieldSummary { name: "previous password 1".into(), kind: FieldKind::Hidden }];
    let account = account_with_items()
        .with_item_of(mail, &[(SecretField::CustomField(0), "custom")])
        .with_password_history("item-7", &["0ld-one"])
        .with_password_history("item-2", &["0ld-two"])
        .already_unlocked();
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account);
    let mut control = sandbox.control();
    let previous =
        |item: &str, prompt| Request::VaultHistoryPassword { item: item.into(), number: 1, prompt };

    // Numbers move when the password changes: an entry is asked for each time.
    field_of(control.call(&previous("item-2", true)));
    let refused = refusal(control.call(&previous("item-2", false)));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "(history): {refused}");

    field_of(control.call(&get("item-7", "previous password 1")));
    let refused = refusal(control.call(&previous("item-7", false)));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "(custom field): {refused}");
}

#[test]
fn listing_a_history_or_being_refused_an_entry_does_not_count_as_use() {
    let sandbox = Sandbox::new("control-history-unused", &vault_config());
    let account =
        account_with_items().with_password_history("item-2", &["0ld-one"]).already_unlocked();
    let daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account);
    let mut control = sandbox.control();
    let used = || daemon.state().vaults()[0].service.last_used();
    let before = used();

    let listing = Request::VaultHistory { item: "item-2".into(), prompt: false };
    assert!(matches!(control.call(&listing), Ok(Response::VaultHistory(_))));
    assert_eq!(used(), before, "(listing): expected no use, as for a list of items");
    let release = Request::VaultHistoryPassword { item: "item-2".into(), number: 1, prompt: true };
    refusal(control.call(&release));
    assert_eq!(used(), before, "(denied): expected no use");
}

#[test]
fn a_hidden_password_does_not_make_an_address_ambiguous() {
    let sandbox = Sandbox::new("control-credential-hidden", &vault_config());
    let login = |id: &str, host: &str, hidden: bool| {
        let mut item = login_item(id, id);
        item.uris = vec![format!("https://{host}")];
        item.password_hidden = hidden;
        item
    };
    let password = [(SecretField::Password, "5ecret")];
    let account = account_with_items()
        .with_item_of(login("item-6", "both.example", true), &password)
        .with_item_of(login("item-7", "both.example", false), &password)
        .with_item_of(login("item-8", "hidden.example", true), &password)
        .with_item_of(login("item-9", "hidden.example", true), &password)
        .already_unlocked();
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
    let mut control = sandbox.control();

    let answer = control.call(&credential_for("https", "both.example", None));
    let Ok(Response::VaultCredential(credential)) = answer else {
        panic!("(one visible login): expected it | received: {answer:?}");
    };
    assert_eq!(credential.item_id, "item-7");

    let error = refusal(control.call(&credential_for("https", "hidden.example", None)));
    assert_eq!(error.reason.as_deref(), Some("password-hidden"), "received: {error}");
}

#[test]
fn an_approval_of_a_file_or_a_previous_password_covers_that_release_only() {
    let sandbox = Sandbox::new("control-remember-file", &vault_config());
    let account = account_with_items()
        .with_item_of(login_item("item-5", "Files"), &[(SecretField::Password, "5ecret")])
        .with_attachment("item-5", "codes\n.txt", b"codes")
        .with_password_history("item-5", &["0ld-one"]);
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account);
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let file = |prompt| Request::VaultAttachmentGet {
        item: "item-5".into(),
        attachment: "codes\n.txt".into(),
        prompt,
    };
    let history =
        |prompt| Request::VaultHistoryPassword { item: "item-5".into(), number: 1, prompt };
    for (asked, quietly) in [(file(true), file(false)), (history(true), history(false))] {
        field_of(control.call(&asked));
        let refused = refusal(control.call(&quietly));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "({quietly:?}): {refused}");
    }
    // The dialog and the log get the name on one line.
    let audit = audit_lines(&sandbox).join("\n");
    assert!(audit.contains("codes.txt") && !audit.contains("codes\\n"), "received: {audit}");
}

#[test]
fn a_plain_approval_and_a_protected_item_are_not_remembered() {
    for (name, answer, item) in
        [("plain", "approve", "item-2"), ("protected", "approve+burst", "item-5")]
    {
        let sandbox = Sandbox::new(&format!("control-remember-{name}"), &vault_config());
        let _daemon = start_with_vault(
            &sandbox,
            &script_confirming_with(answer),
            if item == "item-5" { account_with_a_protected_item() } else { account_with_items() },
        );
        let mut control = sandbox.control();
        field_of(control.call(&get(item, "password")));
        let refused = refusal(control.call(&get_quietly(item, "password")));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "({name}): {refused}");
    }
}

/// The master password for the master password dialogs; the approval dialogs follow
/// `confirm`.
fn script_confirming_with(confirm: &str) -> String {
    format!("master-password=secret:{MASTER_PASSWORD};confirm={confirm}")
}

#[test]
fn a_list_of_a_locked_vault_unlocks_it_and_shows_no_secret() {
    let sandbox = Sandbox::new("control-items", &vault_config());
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
    let mut control = sandbox.control();

    let Response::VaultItems { items } =
        control.call(&Request::VaultItems { search: None, prompt: true }).unwrap()
    else {
        panic!("expected the items");
    };

    let rows: Vec<(&str, &str, VaultItemType)> =
        items.iter().map(|item| (item.id.as_str(), item.name.as_str(), item.item_type)).collect();
    assert_eq!(
        rows,
        [
            ("item-1", "deploy", VaultItemType::SshKey),
            ("item-2", "GitHub", VaultItemType::Login),
            ("item-3", "github", VaultItemType::Login),
            ("item-4", "Mail", VaultItemType::Login),
        ]
    );
    let filled: Vec<Option<Vec<String>>> =
        items.iter().map(|item| item.filled_fields.clone()).collect();
    let names = |names: &[&str]| Some(names.iter().map(|name| (*name).to_owned()).collect());
    assert_eq!(
        filled,
        [
            names(&["public-key", "fingerprint"]),
            names(&["username", "uri", "password", "totp", "Recovery"]),
            names(&["username", "uri", "password"]),
            names(&["username", "uri"]),
        ],
        "(filled fields): expected what each item holds, by name"
    );
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);
    let wire = serde_json::to_string(&items).unwrap();
    assert!(!wire.contains("hunter2"), "(list): expected no secret | received: {wire}");
    // The unlock is the only record: a list releases nothing.
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(audit[0].contains(r#""action":"unlock","outcome":"allowed""#), "{}", audit[0]);

    let search = Request::VaultItems { search: Some("WORK.example".into()), prompt: true };
    let Response::VaultItems { items } = control.call(&search).unwrap() else {
        panic!("expected the items");
    };
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["github"]);
}

/// The items with words to find in notes and fields: a note and a text field of
/// GitHub beside its hidden one, and a note of an item with the re-prompt.
fn account_with_notes() -> FakeVaultAccount {
    let mut forge = login_item("item-5", "Forge");
    forge.custom_fields = vec![
        FieldSummary { name: "team".into(), kind: FieldKind::Text },
        FieldSummary { name: "seed".into(), kind: FieldKind::Hidden },
    ];
    let mut guarded = login_item("item-6", "Bank");
    guarded.reprompt = true;
    account_with_items()
        .with_item_of(
            forge,
            &[
                (SecretField::Notes, "Spare token in the blue drawer"),
                (SecretField::CustomField(0), "Platform"),
                (SecretField::CustomField(1), "walrus"),
            ],
        )
        .with_item_of(guarded, &[(SecretField::Notes, "blue drawer too")])
}

fn content_search(search: &str) -> Request {
    Request::VaultSearch { search: search.into(), prompt: true }
}

fn names_found(response: Result<Response, CallError>) -> Vec<String> {
    match response {
        Ok(Response::VaultItems { items }) => items.into_iter().map(|item| item.name).collect(),
        other => panic!("(vault search): expected the items | received: {other:?}"),
    }
}

#[test]
fn a_search_reads_notes_and_text_fields_after_one_approval_and_never_hidden_ones() {
    let sandbox = Sandbox::new("control-search", &vault_config());
    let _daemon =
        start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_notes());
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    // Words from the name, the note and a text field, in any order.
    for search in ["drawer", "platform FORGE blue"] {
        assert_eq!(names_found(control.call(&content_search(search))), ["Forge"], "({search})");
    }
    // A hidden field, a password, and words one item does not hold together.
    for search in ["walrus", "hunter2", "4729", "drawer recovery"] {
        let found = names_found(control.call(&content_search(search)));
        assert!(found.is_empty(), "({search}): expected no item | received: {found:?}");
    }
    // The plain list reads no note.
    let listed = Request::VaultItems { search: Some("drawer".into()), prompt: true };
    assert!(names_found(control.call(&listed)).is_empty());
    let line = last_audit_line(&sandbox);
    assert!(
        line.contains(r#""action":"reveal""#)
            && line.contains("search notes and fields")
            && line.contains(r#""approval":"confirm""#)
            && !line.contains("drawer"),
        "received: {line}"
    );
}

#[test]
fn a_value_that_does_not_decrypt_matches_nothing_and_stops_no_search() {
    let sandbox = Sandbox::new("control-search-damaged", &vault_config());
    let account = account_with_notes()
        .with_item_of(login_item("item-0", "Anvil"), &[(SecretField::Notes, UNREADABLE_SECRET)]);
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    assert_eq!(names_found(control.call(&content_search("drawer"))), ["Forge"]);
    // The words the list shows of it still find it.
    assert_eq!(names_found(control.call(&content_search("anvil"))), ["Anvil"]);
}

#[test]
fn a_search_of_notes_that_is_not_approved_finds_nothing() {
    let sandbox = Sandbox::new("control-search-denied", &vault_config());
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_notes());
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultUnlock));

    let denied = refusal(control.call(&content_search("drawer")));
    assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");
    let quiet = Request::VaultSearch { search: "drawer".into(), prompt: false };
    let refused = refusal(control.call(&quiet));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
    let empty = refusal(control.call(&content_search("  ")));
    assert!(empty.message.contains("expected words to search for"), "received: {empty}");
}

#[test]
fn a_list_that_may_not_ask_leaves_a_locked_vault_locked_and_says_so() {
    let sandbox = Sandbox::new("control-items-no-prompt", &vault_config());
    // The dialog would unlock the vault, had it been opened.
    let _daemon =
        start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
    let mut control = sandbox.control();

    let error = refusal(control.call(&Request::VaultItems { search: None, prompt: false }));

    assert_eq!(error.code, ErrorCode::VaultLocked, "received: {error:?}");
    assert_eq!(
        error.message,
        "(vault https://vault.example.com): expected an unlocked vault to list its items \
         without asking | received: locked"
    );
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
    let audit = audit_lines(&sandbox);
    assert!(audit.is_empty(), "(no dialog): expected no record | received: {audit:?}");

    // Once unlocked, the same request lists.
    vault_of(control.call(&Request::VaultUnlock));
    let listed = control.call(&Request::VaultItems { search: None, prompt: false });
    assert!(
        matches!(&listed, Ok(Response::VaultItems { items }) if items.len() == 4),
        "(unlocked vault): expected the 4 items | received: {listed:?}"
    );
}

#[test]
fn a_list_or_a_field_of_a_vault_that_is_not_there_says_why() {
    let sandbox = Sandbox::new("control-items-no-vault", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted("deny")).unwrap();
    let mut control = sandbox.control();
    for request in [Request::VaultItems { search: None, prompt: true }, get("GitHub", "password")] {
        assert_eq!(refusal(control.call(&request)).code, ErrorCode::NoVault);
    }

    let sandbox = Sandbox::new("control-items-logged-out", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
    let mut control = sandbox.control();
    let listed = refusal(control.call(&Request::VaultItems { search: None, prompt: true }));
    assert_eq!(listed.code, ErrorCode::VaultLoggedOut);
    assert_eq!(
        listed.message,
        "(vault https://vault.example.com): expected a logged-in account to list its items | received: logged out"
    );
    let read = refusal(control.call(&get("GitHub", "password")));
    assert_eq!(read.code, ErrorCode::VaultLoggedOut);
    let audit = audit_lines(&sandbox);
    assert!(
        audit[0].contains(r#""action":"reveal","outcome":"refused","reason":"logged-out""#),
        "received: {audit:?}"
    );

    let sandbox = Sandbox::new("control-items-locked-denied", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", account_with_items());
    let error =
        refusal(sandbox.control().call(&Request::VaultItems { search: None, prompt: true }));
    assert_eq!(error.code, ErrorCode::NotApproved);
}

/// Regression: `vault-get` built every item of the vault to read a field of one.
#[test]
fn a_field_is_read_without_listing_the_whole_vault() {
    let sandbox = Sandbox::new("control-get-one-item", &vault_config());
    let account = account_with_items();
    let server = account.server();
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
    let mut control = sandbox.control();

    for asked in ["item-2", "Mail"] {
        field_of(control.call(&get(asked, "username")));
    }
    let shared = refusal(control.call(&get("GITHUB", "password")));
    assert!(shared.message.contains("2 of them"), "received: {shared}");

    assert_eq!(server.full_listings(), 0, "(full listings): expected none for a field");
    control.call(&Request::VaultItems { search: None, prompt: true }).unwrap();
    assert_eq!(server.full_listings(), 1, "(full listings): expected one for a list");
}

/// [`account_with_items`], unlocked, with a login that has the master password
/// re-prompt.
fn account_with_a_protected_item() -> FakeVaultAccount {
    let mut bank = login_item("item-5", "Bank");
    bank.reprompt = true;
    account_with_items()
        .with_item_of(
            bank,
            &[(SecretField::Password, "5ecret"), (SecretField::Totp, "JBSWY3DPEHPK3PXP")],
        )
        .already_unlocked()
}

#[test]
fn a_password_the_organization_hides_is_released_by_no_request() {
    let sandbox = Sandbox::new("control-hidden-password", &vault_config());
    let mut shared = login_item("item-5", "Shared");
    shared.password_hidden = true;
    shared.uris = vec!["https://shared.example".into()];
    let account = account_with_items()
        .with_item_of(
            shared,
            &[(SecretField::Password, "5ecret"), (SecretField::Totp, "JBSWY3DPEHPK3PXP")],
        )
        .with_password_history("item-5", &["0ld-one"])
        .already_unlocked();
    // Anything asked would be approved: nothing may be asked.
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
    let mut control = sandbox.control();

    let history = Request::VaultHistoryPassword { item: "item-5".into(), number: 1, prompt: true };
    let program = run_program(&[("item-5", "totp"), ("item-5", "password")]);
    let credential = Request::VaultCredential {
        query: VaultCredentialQuery {
            protocol: "https".into(),
            host: "shared.example".into(),
            path: None,
            username: None,
        },
    };
    for request in [get("item-5", "password"), history, program, credential] {
        let error = refusal(control.call(&request));
        assert_eq!(
            error.reason.as_deref(),
            Some("password-hidden"),
            "({}): received: {error}",
            request.name()
        );
    }
    let line = last_audit_line(&sandbox);
    assert!(line.contains(r#""reason":"password-hidden""#), "received: {line}");
    let listed = control.call(&Request::VaultItems { search: None, prompt: false });
    let Ok(Response::VaultItems { items }) = listed else {
        panic!("(vault-items): expected the items | received: {listed:?}");
    };
    let shared = items.iter().find(|item| item.id == "item-5").unwrap();
    assert!(shared.password_hidden, "(listing): expected it marked");
}

#[test]
fn an_attachment_is_named_freely_and_released_behind_the_gate_of_a_password() {
    let sandbox = Sandbox::new("control-attachment", &vault_config());
    let account = account_with_items()
        .with_item_of(login_item("item-5", "Files"), &[(SecretField::Password, "5ecret")])
        .with_attachment("item-5", "codes.txt", b"\x00\xffcodes")
        .already_unlocked();
    let _daemon = start_with_vault(&sandbox, "confirm=deny", account);
    let mut control = sandbox.control();

    // The names are no secret.
    let Ok(Response::VaultField(listed)) = control.call(&get("item-5", "attachments")) else {
        panic!("(vault get attachments): expected the names");
    };
    assert_eq!(listed.value.expose(), "codes.txt (7 bytes)");

    let file = |name: &str, prompt| Request::VaultAttachmentGet {
        item: "item-5".into(),
        attachment: name.into(),
        prompt,
    };
    let error = refusal(control.call(&file("codes.txt", false)));
    assert_eq!(error.reason.as_deref(), Some("not-asked"), "received: {error}");
    let error = refusal(control.call(&file("codes.txt", true)));
    assert_eq!(error.code, ErrorCode::NotApproved, "received: {error}");
    let error = refusal(control.call(&file("other.txt", true)));
    assert_eq!(error.reason.as_deref(), Some("unknown-attachment"), "received: {error}");
}

#[test]
fn an_approved_attachment_arrives_in_base64_and_is_recorded_without_its_content() {
    let sandbox = Sandbox::new("control-attachment-approved", &vault_config());
    let account = account_with_items()
        .with_item_of(login_item("item-5", "Files"), &[(SecretField::Password, "5ecret")])
        .with_attachment("item-5", "codes.txt", b"\x00\xffcodes")
        .already_unlocked();
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
    let mut control = sandbox.control();

    let request = Request::VaultAttachmentGet {
        item: "item-5".into(),
        attachment: "CODES.TXT".into(),
        prompt: true,
    };
    let Ok(Response::VaultField(file)) = control.call(&request) else {
        panic!("(vault attachment get): expected the file");
    };
    assert_eq!(file.value.expose(), "AP9jb2Rlcw==");
    let line = last_audit_line(&sandbox);
    assert!(
        line.contains("codes.txt") && !line.contains("AP9jb2Rlcw"),
        "(audit record): expected the name and not the content | received: {line}"
    );
}

#[test]
fn a_server_items_password_history_is_listed_and_released_behind_the_gate() {
    let sandbox = Sandbox::new("control-server-history", &vault_config());
    let account =
        account_with_a_protected_item().with_password_history("item-5", &["0ld-one", "0ld-two"]);
    // A click would be given; the protected item wants the password.
    let _daemon = start_with_vault(&sandbox, "master-password=deny;confirm=allow", account);
    let mut control = sandbox.control();

    let listing = Request::VaultHistory { item: "item-5".into(), prompt: false };
    let Ok(Response::VaultHistory(history)) = control.call(&listing) else {
        panic!("(vault-history of a server item): expected the entries");
    };
    let numbers: Vec<u32> = history.versions.iter().map(|version| version.number).collect();
    assert_eq!(numbers, [1, 2]);
    assert_eq!(history.versions[0].differs, [chaveiro_proto::VaultHistoryField::Password]);

    let release =
        |number| Request::VaultHistoryPassword { item: "item-5".into(), number, prompt: true };
    let error = refusal(control.call(&release(2)));
    assert_eq!(error.code, ErrorCode::NotApproved, "received: {error}");
    let error = refusal(control.call(&release(3)));
    assert_eq!(error.reason.as_deref(), Some("unknown-version"), "received: {error}");
    assert!(error.message.contains("from 1 to 2"), "received: {error}");
    let line = last_audit_line(&sandbox);
    assert!(line.contains(r#""purpose":"previous password 3""#), "received: {line}");
}

#[test]
fn an_approved_release_of_an_earlier_password_gives_that_entry() {
    let sandbox = Sandbox::new("control-server-history-release", &vault_config());
    let account =
        account_with_items().with_password_history("item-2", &["0ld-one"]).already_unlocked();
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
    let mut control = sandbox.control();

    let release = Request::VaultHistoryPassword { item: "item-2".into(), number: 1, prompt: true };
    let released = field_of(control.call(&release));

    assert_eq!(released.value.expose(), "0ld-one");
    assert_eq!(released.field, "previous password 1");
}

#[test]
fn a_protected_item_asks_for_the_master_password_whatever_the_gate_says() {
    for gate in ["none", "confirm", "master"] {
        let sandbox = Sandbox::new(
            &format!("control-reprompt-{gate}"),
            &format!("{}cli_gate = \"{gate}\"\n", vault_config()),
        );
        // A click would be given; the password is not.
        let _daemon = start_with_vault(
            &sandbox,
            "master-password=deny;confirm=allow",
            account_with_a_protected_item(),
        );
        let mut control = sandbox.control();

        for field in ["password", "totp"] {
            let error = refusal(control.call(&get("item-5", field)));
            assert_eq!(
                error.code,
                ErrorCode::NotApproved,
                "({gate}, {field}): expected the master password asked | received: {error}"
            );
        }
        let quiet =
            Request::VaultGet { item: "item-5".into(), field: "password".into(), prompt: false };
        let error = refusal(control.call(&quiet));
        assert!(
            error.message.contains("master password re-prompt"),
            "({gate}, no dialog): expected the re-prompt named | received: {error}"
        );
        let username = field_of(control.call(&get("item-5", "username")));
        assert_eq!(username.value.expose(), "ana", "({gate}): a user name is no secret");
    }
}

#[test]
fn a_protected_item_is_revealed_and_trashed_with_the_master_password() {
    let sandbox =
        Sandbox::new("control-reprompt-given", &format!("{}cli_gate = \"none\"\n", vault_config()));
    let _daemon = start_with_vault(
        &sandbox,
        &script_confirming_with("deny"),
        account_with_a_protected_item(),
    );
    let mut control = sandbox.control();

    let value = field_of(control.call(&get("item-5", "password")));
    assert_eq!(value.value.expose(), "5ecret");
    let audit = audit_lines(&sandbox);
    assert!(
        audit.iter().any(|line| line.contains(r#""approval":"master-password""#)),
        "(audit): expected the master password as the approval | received: {audit:?}"
    );
    // The write dialog would take a click for any other item, and the script denies it.
    let trashed = control.call(&Request::VaultTrash { item: "item-5".into() });
    assert!(
        matches!(trashed, Ok(Response::VaultWritten(_))),
        "(trash of a protected item): expected it done on the password | received: {trashed:?}"
    );
}

#[test]
fn a_click_does_not_change_a_protected_item() {
    let sandbox = Sandbox::new("control-reprompt-write", &vault_config());
    let _daemon = start_with_vault(
        &sandbox,
        "master-password=deny;confirm=allow",
        account_with_a_protected_item(),
    );
    let mut control = sandbox.control();

    let error = refusal(control.call(&Request::VaultTrash { item: "item-5".into() }));

    assert_eq!(error.code, ErrorCode::NotApproved, "(trash): received: {error}");
}

#[test]
fn the_window_click_does_not_release_a_protected_item() {
    let sandbox = Sandbox::new("control-reprompt-window", &vault_config());
    let daemon = start_with_vault(
        &sandbox,
        "master-password=deny;confirm=allow",
        account_with_a_protected_item(),
    );
    let requester = Requester::default();
    let caller = Caller { window: true, ..crate::test_support::client_caller(&requester) };

    let error = items::get(daemon.state(), &caller, "item-5", "password", true)
        .map(|value| value.field)
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::NotApproved, "(window reveal): received: {error}");
}

#[test]
fn a_field_of_a_locked_vault_takes_one_dialog_for_the_master_password() {
    let sandbox = Sandbox::new("control-get-locked", &vault_config());
    // The approval `cli_gate = "confirm"` asks for would be denied.
    let _daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
    let mut control = sandbox.control();

    let value = field_of(control.call(&get("item-2", "password")));

    assert_eq!(
        (value.item.as_str(), value.item_id.as_str(), value.field.as_str()),
        ("GitHub", "item-2", "password")
    );
    assert_eq!(value.value.expose(), "hunter2");
    assert_eq!(value.seconds_remaining, None);
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(
        audit[0].contains(
            r#""action":"reveal","outcome":"allowed","subject":"GitHub","subject_id":"item-2","purpose":"password","origin":"local","approval":"master-password""#
        ) && audit[0].contains(r#""process":{"pid":"#),
        "received: {}",
        audit[0]
    );
    assert!(!audit[0].contains("hunter2"), "(audit): expected no secret | received: {}", audit[0]);
}

#[test]
fn a_name_several_items_share_is_refused_after_the_unlock_with_each_of_them() {
    let sandbox = Sandbox::new("control-get-ambiguous", &vault_config());
    let _daemon =
        start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
    let mut control = sandbox.control();

    let error = refusal(control.call(&get("GITHUB", "password")));

    assert_eq!(error.code, ErrorCode::Failed);
    assert_eq!(
        error.message,
        "(vault item \"GITHUB\"): expected one item | received: 2 of them; name one by its id:\n  \
         GitHub  ana  item-2\n  github  ana@work.example  item-3"
    );
    // The master password went into the vault, which stays open for the next try.
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);
    let audit = audit_lines(&sandbox);
    assert!(
        audit[0].contains(
            r#""action":"reveal","outcome":"refused","reason":"ambiguous-item","subject":"GITHUB","purpose":"password""#
        ),
        "received: {audit:?}"
    );
    assert_eq!(field_of(control.call(&get("item-3", "password"))).value.expose(), "work password");
}

#[test]
fn a_secret_field_of_an_unlocked_vault_asks_what_the_cli_gate_says() {
    // (cli_gate, script, approval the record names). Each script denies the dialog
    // the gate should not open.
    let cases = [
        ("", "master-password=deny;confirm=approve".to_owned(), "confirm"),
        ("cli_gate = \"none\"\n", "deny".to_owned(), "none"),
        ("cli_gate = \"master\"\n", script_confirming_with("deny"), "master-password"),
    ];
    for (index, (gate, script, approval)) in cases.into_iter().enumerate() {
        let config = format!("{}{gate}", vault_config());
        let sandbox = Sandbox::new(&format!("control-get-gate-{index}"), &config);
        let account = account_with_items().already_unlocked();
        let _daemon = start_with_vault(&sandbox, &script, account);

        let value = field_of(sandbox.control().call(&get("item-2", "Recovery")));

        assert_eq!(value.value.expose(), "4729-1180", "received for gate {gate:?}");
        assert_eq!(value.field, "Recovery");
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(&format!(
                r#""outcome":"allowed","subject":"GitHub","subject_id":"item-2","purpose":"Recovery","origin":"local","approval":"{approval}""#
            )),
            "received for gate {gate:?}: {}",
            audit[0]
        );
    }
}

#[test]
fn a_secret_field_the_user_does_not_approve_stays_in_the_vault() {
    let cases = [
        ("", "deny", "an approval", "the dialog was denied", "user-denied"),
        (
            "cli_gate = \"master\"\n",
            "secret:a,secret:b,secret:c",
            "the master password",
            "a wrong one too many times",
            "too-many-attempts",
        ),
    ];
    for (index, (gate, script, wanted, received, reason)) in cases.into_iter().enumerate() {
        let config = format!("{}{gate}", vault_config());
        let sandbox = Sandbox::new(&format!("control-get-no-{index}"), &config);
        let account = account_with_items().already_unlocked();
        let _daemon = start_with_vault(&sandbox, script, account);

        let error = refusal(sandbox.control().call(&get("item-2", "password")));

        assert_eq!(error.code, ErrorCode::NotApproved);
        assert_eq!(
            error.message,
            format!("(vault get): expected {wanted} in the dialog | received: {received}")
        );
        assert_eq!(error.reason.as_deref(), Some(reason), "received: {error:?}");
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(&format!(
                r#""action":"reveal","outcome":"denied","reason":"{reason}","subject":"GitHub","subject_id":"item-2","purpose":"password""#
            )),
            "received: {}",
            audit[0]
        );
    }
}

#[test]
fn a_field_read_without_asking_is_refused_where_a_dialog_would_open() {
    let quiet = |item: &str, field: &str| Request::VaultGet {
        item: item.into(),
        field: field.into(),
        prompt: false,
    };
    // Approves anything it is asked: nothing may be asked.
    let sandbox = Sandbox::new("control-get-quiet", &vault_config());
    let _daemon =
        start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
    let mut control = sandbox.control();

    let locked = refusal(control.call(&quiet("item-2", "totp")));
    assert_eq!(locked.code, ErrorCode::VaultLocked, "received: {locked:?}");
    assert_eq!(locked.reason.as_deref(), Some("not-asked"), "received: {locked:?}");
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);

    vault_of(control.call(&Request::VaultUnlock));
    let gated = refusal(control.call(&quiet("item-2", "totp")));
    assert_eq!(gated.code, ErrorCode::NotApproved, "received: {gated:?}");
    assert_eq!(gated.reason.as_deref(), Some("not-asked"), "received: {gated:?}");
    assert_eq!(
        gated.message,
        "(vault get): expected a field `cli_gate = \"confirm\"` releases without a dialog | \
         received: a request that may not open one"
    );
    // A field that is no secret is never gated.
    assert_eq!(field_of(control.call(&quiet("item-2", "username"))).value.expose(), "ana");

    let audit = audit_lines(&sandbox);
    let expected = [
        r#""action":"reveal","outcome":"refused","reason":"not-asked","subject":"item-2","purpose":"totp""#,
        r#""action":"unlock","outcome":"allowed""#,
        r#""action":"reveal","outcome":"refused","reason":"not-asked","subject":"GitHub","subject_id":"item-2","purpose":"totp""#,
        r#""action":"reveal","outcome":"allowed""#,
    ];
    assert_eq!(audit.len(), expected.len(), "received: {audit:?}");
    for (line, expected) in audit.iter().zip(expected) {
        assert!(line.contains(expected), "(audit): expected {expected} | received: {line}");
    }

    // A gate that asks nothing releases the code, as a refresh needs.
    let config = format!("{}cli_gate = \"none\"\n", vault_config());
    let sandbox = Sandbox::new("control-get-quiet-none", &config);
    let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());
    let code = field_of(sandbox.control().call(&quiet("item-2", "totp")));
    assert_eq!(code.value.expose(), FAKE_TOTP_CODE);
}

#[test]
fn a_field_that_is_no_secret_needs_no_approval() {
    let sandbox = Sandbox::new("control-get-plain", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());
    let mut control = sandbox.control();

    assert_eq!(field_of(control.call(&get("item-2", "username"))).value.expose(), "ana");
    assert_eq!(
        field_of(control.call(&get("item-2", "URI"))).value.expose(),
        "https://github.example.com"
    );
    let public_key = field_of(control.call(&get("deploy", "public-key")));
    assert!(public_key.value.expose().starts_with("ssh-ed25519 AAAA"), "{public_key:?}");
    let fingerprint = field_of(control.call(&get("deploy", "fingerprint")));
    assert!(fingerprint.value.expose().starts_with("SHA256:"), "{fingerprint:?}");

    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 4, "received: {audit:?}");
    assert!(
        audit
            .iter()
            .all(|line| line.contains(r#""outcome":"allowed""#)
                && line.contains(r#""approval":"none""#)),
        "received: {audit:?}"
    );
}

#[test]
fn a_totp_field_gives_the_current_code_and_how_long_it_lasts() {
    let config = format!("{}cli_gate = \"none\"\n", vault_config());
    let sandbox = Sandbox::new("control-get-totp", &config);
    let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());

    let code = field_of(sandbox.control().call(&get("item-2", "totp")));

    assert_eq!(code.value.expose(), FAKE_TOTP_CODE);
    assert!(matches!(code.seconds_remaining, Some(1..=30)), "received: {code:?}");
}

#[test]
fn a_private_key_is_never_read_and_its_refusal_opens_no_dialog() {
    let sandbox = Sandbox::new("control-get-private-key", &vault_config());
    // Approves anything it is asked: nothing may be asked.
    let _daemon = start_with_vault(&sandbox, "approve", account_with_items());
    let mut control = sandbox.control();

    let error = refusal(control.call(&get("deploy", "Private-Key")));

    assert_eq!(error.code, ErrorCode::Failed);
    assert_eq!(error.message, crate::vault::PRIVATE_KEY_REFUSAL);
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
    let audit = audit_lines(&sandbox);
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(
        audit[0].contains(
            r#""action":"reveal","outcome":"refused","reason":"ssh-private-key","subject":"deploy","purpose":"private-key""#
        ),
        "received: {}",
        audit[0]
    );
}

#[test]
fn an_unknown_field_or_an_empty_one_is_refused_by_name_before_any_dialog() {
    // `cli_gate = "confirm"`, and a dialog that denies: a refusal that names the field
    // rather than the dialog shows that none opened.
    let sandbox = Sandbox::new("control-get-unknown", &vault_config());
    let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());
    let mut control = sandbox.control();

    let unknown = refusal(control.call(&get("item-2", "pasword")));
    assert_eq!(
        unknown.message,
        "(vault item \"GitHub\"): expected a field of username | uri | password | totp | \
         notes | \"Recovery\" | received: \"pasword\""
    );
    assert_eq!(unknown.reason.as_deref(), Some("unknown-field"));
    let absent = refusal(control.call(&get("Mail", "password")));
    assert_eq!(
        absent.message,
        "(vault item \"Mail\"): expected a value in password | received: none stored"
    );
    assert_eq!(absent.reason.as_deref(), Some("field-absent"));
    let nobody = refusal(control.call(&get("Gmail", "password")));
    assert!(nobody.message.contains("received: \"Gmail\""), "received: {nobody}");

    let audit = audit_lines(&sandbox);
    let reasons: Vec<bool> = [
        r#""outcome":"refused","reason":"unknown-field""#,
        r#""outcome":"refused","reason":"field-absent""#,
        r#""outcome":"refused","reason":"unknown-item""#,
    ]
    .iter()
    .zip(&audit)
    .map(|(expected, line)| line.contains(expected))
    .collect();
    assert_eq!(reasons, [true, true, true], "received: {audit:?}");
}
