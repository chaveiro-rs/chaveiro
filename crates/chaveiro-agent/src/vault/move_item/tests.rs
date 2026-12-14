// SPDX-License-Identifier: GPL-3.0-or-later

//! #211: a move writes the target first, reads it back, and only then trashes the source.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use chaveiro_core::policy::KeyPolicy;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{Request, Response, VaultMoved};
use chaveiro_ssh::agent::Requester;
use chaveiro_vault::model::{
    CustomField, CustomValue, IdentityItem, LoginItem, LoginUri, NoteItem,
};
use zeroize::Zeroizing;

use crate::control::Caller;
use crate::daemon::tests::Sandbox;
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{DialogAnswer, ScriptedDialog};
use crate::vault::tests::{FakeVaultAccount, FakeVaultServer, MASTER_PASSWORD, fixture};
use crate::vault::{EditableItem, ItemExtras, VaultAccount, WriteError};

/// Two vaults that ask a click before a write, and a third, `open`, that asks nothing.
const VAULTS: &str = "
[vaults.home]
server = \"https://vault.example.com\"
lock_after = \"never\"
cli_gate = \"confirm\"

[vaults.work]
kind = \"keepass\"
path = \"~/work.kdbx\"
lock_after = \"never\"
cli_gate = \"confirm\"

[vaults.open]
server = \"https://open.example.com\"
lock_after = \"never\"
cli_gate = \"none\"
";

const PASSWORD: &str = "correct horse battery staple";

fn github() -> LoginItem {
    LoginItem {
        name: "GitHub".into(),
        notes: Some(Zeroizing::new("recovery codes in the safe".into())),
        username: Some("octo".into()),
        password: Some(Zeroizing::new(PASSWORD.into())),
        totp: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".into())),
        uris: vec![LoginUri::new("https://github.com")],
        fields: vec![CustomField {
            name: Some("pin".into()),
            value: CustomValue::Hidden(Some(Zeroizing::new("2468".into()))),
        }],
        favorite: false,
        folder_id: None,
    }
}

/// A daemon of the configuration given whose vaults hold the accounts given, each one
/// unlocked; the dialog answers from a script.
struct Moving {
    daemon: Daemon,
    sandbox: Sandbox,
    dialog: ScriptedDialog,
    servers: BTreeMap<String, Arc<FakeVaultServer>>,
}

impl Moving {
    /// Starts the daemon; the dialog answers the unlocks, then `answers`.
    fn start(
        label: &str,
        config: &str,
        accounts: Vec<(&str, FakeVaultAccount)>,
        answers: &[DialogAnswer],
    ) -> Self {
        let sandbox = Sandbox::new(label, config);
        let mut script = vec![DialogAnswer::Secret(MASTER_PASSWORD); accounts.len()];
        script.extend_from_slice(answers);
        let dialog = ScriptedDialog::answering(&script);
        let mut named: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
        let mut servers = BTreeMap::new();
        for (name, account) in accounts {
            servers.insert(name.to_owned(), account.server());
            named.insert(name.to_owned(), Box::new(account));
        }
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            named_vault_accounts: named,
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let moving = Self { daemon, sandbox, dialog, servers };
        for name in moving.servers.keys() {
            let unlocked = moving.call(name, &Request::VaultUnlock);
            assert!(matches!(unlocked, Response::Vault(_)), "(unlock {name}): {unlocked:?}");
        }
        moving
    }

    /// `home` and `work` holding the accounts given, the dialog answering `answers`.
    fn two(
        label: &str,
        home: FakeVaultAccount,
        work: FakeVaultAccount,
        answers: &[DialogAnswer],
    ) -> Self {
        Self::start(label, VAULTS, vec![("home", home), ("work", work)], answers)
    }

    /// Moves `item` of `from` to `to`.
    fn move_item(&self, from: &str, item: &str, to: &str) -> Response {
        self.call(from, &Request::VaultMove { item: item.to_owned(), to: to.to_owned() })
    }

    fn call(&self, vault: &str, request: &Request) -> Response {
        let requester = Requester::default();
        let caller = Caller {
            requester: &requester,
            hung_up: &|| false,
            terminal: None,
            window: false,
            vault: Some(vault),
            audit_vault: None,
        };
        crate::control::respond(self.daemon.state(), request, &caller)
    }

    fn server(&self, vault: &str) -> Arc<FakeVaultServer> {
        Arc::clone(&self.servers[vault])
    }

    /// The dialogs of the test, after the unlocks.
    fn shown(&self) -> Vec<prompt::PromptRequest> {
        self.dialog.shown().into_iter().skip(self.servers.len()).collect()
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.sandbox.options.paths.audit_log()).unwrap_or_default()
    }
}

fn moved(response: Response) -> VaultMoved {
    match response {
        Response::VaultMoved(moved) => moved,
        other => panic!("(vault move): expected vault-moved | received: {other:?}"),
    }
}

fn refused(response: Response) -> chaveiro_proto::ControlError {
    match response {
        Response::Error(error) => error,
        other => panic!("(vault move): expected an error | received: {other:?}"),
    }
}

fn home_with_github() -> FakeVaultAccount {
    FakeVaultAccount::locked().with_content("login-1", &EditableItem::Login(github()))
}

#[test]
fn a_login_moves_with_every_part_and_the_original_goes_to_the_trash() {
    let moving = Moving::two(
        "move-login",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    let answer = moved(moving.move_item("home", "GitHub", "work"));

    assert_eq!(
        (answer.item.as_str(), answer.from.as_str(), answer.to.as_str()),
        ("GitHub", "home", "work")
    );
    assert_eq!(answer.from_id, "login-1");
    let work = moving.server("work");
    assert_eq!(work.writes(), ["create GitHub"], "(work): expected one create");
    assert_eq!(
        work.written_item(&answer.to_id),
        Some(EditableItem::Login(github())),
        "(work): expected the login as it was, secrets included"
    );
    assert_eq!(moving.server("home").writes(), ["trash login-1"], "(home): expected the trash");

    let shown = moving.shown();
    assert_eq!(shown.len(), 1, "(dialogs): expected one for the whole move");
    let prompt::Action::MoveItem { from, to, changes, left_behind, deletes_for_good, looser } =
        &shown[0].action
    else {
        panic!("(dialog): expected a move | received: {:?}", shown[0].action);
    };
    assert_eq!((from.as_str(), to.as_str()), ("home", "work"));
    assert!(left_behind.is_empty() && !deletes_for_good && !looser);
    let words = format!("{changes:?}");
    for expected in ["octo", "https://github.com", "password", "TOTP", "notes", "hidden field pin"]
    {
        assert!(words.contains(expected), "(dialog): expected {expected:?} | received: {words}");
    }
    for secret in [PASSWORD, "JBSWY3DPEHPK3PXP", "2468", "recovery codes"] {
        assert!(!words.contains(secret), "(dialog): expected no secret value | received: {words}");
    }

    let audit = moving.audit();
    assert!(
        audit.contains(&format!(
            r#"move to \"work\" as {}: name, user name, URI, password"#,
            answer.to_id
        )),
        "(audit): expected the move with both ids and the parts | received: {audit}"
    );
    for secret in [PASSWORD, "JBSWY3DPEHPK3PXP", "2468", "recovery codes"] {
        assert!(!audit.contains(secret), "(audit): expected no secret value | received: {audit}");
    }
}

#[test]
fn a_note_and_an_identity_move_from_work_to_home() {
    let note = EditableItem::Note(NoteItem {
        name: "Alarm".into(),
        notes: Some(Zeroizing::new("1234#".into())),
        ..NoteItem::default()
    });
    let identity = EditableItem::Identity(Box::new(IdentityItem {
        name: "Me".into(),
        first_name: Some("Ada".into()),
        email: Some("ada@example.com".into()),
        ssn: Some(Zeroizing::new("123-45-6789".into())),
        ..IdentityItem::default()
    }));
    let work =
        FakeVaultAccount::locked().with_content("note-1", &note).with_content("id-1", &identity);
    let approve_twice = [DialogAnswer::Approve, DialogAnswer::Approve];
    let moving = Moving::two("move-note", FakeVaultAccount::locked(), work, &approve_twice);
    let first = moved(moving.move_item("work", "Alarm", "home"));
    let second = moved(moving.move_item("work", "Me", "home"));
    let home = moving.server("home");
    assert_eq!(home.written_item(&first.to_id), Some(note));
    assert_eq!(home.written_item(&second.to_id), Some(identity));
    assert_eq!(moving.server("work").writes(), ["trash note-1", "trash id-1"]);
    let words = format!("{:?}", moving.shown()[1].action);
    assert!(words.contains("Ada") && words.contains("SSN") && !words.contains("123-45"), "{words}");
}

#[test]
fn an_ssh_key_item_moves_with_its_private_key_and_leaves_its_folder() {
    let policy = KeyPolicy::vault_default();
    let home = FakeVaultAccount::locked().with_key("key-1", "deploy", policy);
    let moving =
        Moving::two("move-ssh-key", home, FakeVaultAccount::locked(), &[DialogAnswer::Approve]);
    let answer = moved(moving.move_item("home", "deploy", "work"));
    let written = moving.server("work").written_ssh_key(&answer.to_id).unwrap();
    assert_eq!(written.private_key.as_str(), fixture("id_ed25519_plain").trim());
    assert_eq!(written.name, "deploy");
    assert_eq!(moving.server("home").writes(), ["trash key-1"]);
    assert!(
        format!("{:?}", moving.shown()[0].action).contains("private key"),
        "(dialog): expected the private key named"
    );
}

#[test]
fn a_target_that_refuses_the_write_leaves_the_original_where_it_was() {
    let moving = Moving::two(
        "move-refused",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    moving.server("work").refuse_writes();
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert!(
        error.message.ends_with("the item stays in vault \"home\" only, as it was"),
        "(write refused): received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
}

#[test]
fn a_new_item_that_does_not_read_back_keeps_the_original_and_names_both() {
    let moving = Moving::two(
        "move-read-back",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    moving.server("work").rename_new_items();
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("read-back-mismatch"));
    assert!(
        error.message.contains("the name differs")
            && error.message.contains("the original stays in vault \"home\" (item login-1)"),
        "(read-back): received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
    assert!(moving.audit().contains(r#""reason":"read-back-mismatch""#));
}

#[test]
fn a_source_that_fails_to_trash_says_the_item_is_in_both_vaults() {
    let moving = Moving::two(
        "move-trash-fails",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    moving.server("home").fail_writes_with(Some(WriteError::Unavailable(
        "(vault write): expected an answer | received: none".into(),
    )));
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("source-not-removed"));
    let to_id = moving.server("work").writes().len();
    assert_eq!(to_id, 1, "(work): expected the new item written");
    assert!(
        error.message.contains("the item is in both vaults now, as item login-1 in \"home\"")
            && error.message.contains("chaveiro vault rm --vault home login-1"),
        "(trash failed): received: {}",
        error.message
    );
}

#[test]
fn what_a_move_does_not_carry_is_refused_before_the_dialog() {
    let extras = ItemExtras { attachments: 2, ..ItemExtras::default() };
    let home = home_with_github().with_extras("login-1", extras);
    let moving = Moving::two("move-attachments", home, FakeVaultAccount::locked(), &[]);
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("not-carried"));
    assert!(error.message.contains("received: 2 attachment(s)"), "{}", error.message);
    assert!(moving.shown().is_empty(), "(dialog): expected none");

    let error = refused(moving.move_item("home", "GitHub", "home"));
    assert_eq!(error.reason.as_deref(), Some("same-vault"));
}

#[test]
fn history_left_behind_is_named_in_the_dialog() {
    let extras = ItemExtras { history: 3, ..ItemExtras::default() };
    let home = home_with_github().with_extras("login-1", extras);
    let moving =
        Moving::two("move-history", home, FakeVaultAccount::locked(), &[DialogAnswer::Approve]);
    moved(moving.move_item("home", "GitHub", "work"));
    let prompt::Action::MoveItem { left_behind, .. } = &moving.shown()[0].action else {
        panic!("(dialog): expected a move");
    };
    assert_eq!(left_behind, &[prompt::LeftBehind::History { count: 3 }]);
}

#[test]
fn a_denied_move_writes_nothing() {
    let moving = Moving::two(
        "move-denied",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Deny],
    );
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert!(error.message.contains("vault move"), "{}", error.message);
    assert!(moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty());
}

#[test]
fn a_move_to_a_vault_that_asks_less_is_marked_and_asks_as_the_source_does() {
    let moving = Moving::start(
        "move-looser",
        VAULTS,
        vec![("home", home_with_github()), ("open", FakeVaultAccount::locked())],
        &[DialogAnswer::Approve],
    );
    moved(moving.move_item("home", "GitHub", "open"));
    let shown = &moving.shown()[0];
    assert!(matches!(shown.action, prompt::Action::MoveItem { looser: true, .. }));
    assert_eq!(shown.ask, prompt::Ask::Confirm, "(ask): expected the source's click");
}

#[test]
fn an_ssh_key_item_a_key_entry_names_is_refused_with_the_entry() {
    let config = format!(
        "{VAULTS}\n[keys.deploy]\nsource = \"vault\"\nvault = \"home\"\nitem_id = \"key-1\"\n"
    );
    let home = FakeVaultAccount::locked().with_key("key-1", "deploy", KeyPolicy::vault_default());
    let moving = Moving::start(
        "move-named-key",
        &config,
        vec![("home", home), ("work", FakeVaultAccount::locked())],
        &[],
    );
    let error = refused(moving.move_item("home", "deploy", "work"));
    assert_eq!(error.reason.as_deref(), Some("named-by-entry"));
    assert!(error.message.contains("[keys.deploy] names it"), "{}", error.message);
}
