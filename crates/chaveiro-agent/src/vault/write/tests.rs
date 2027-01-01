// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::Arc;

use chaveiro_core::policy::KeyPolicy;
use chaveiro_proto::{
    Request, Response, VaultCard, VaultCardChanges, VaultCustomField, VaultFieldKind,
    VaultIdentity, VaultIdentityChanges, VaultIdentityFields, VaultNote, VaultNoteChanges,
};
use chaveiro_ssh::agent::Requester;
use chaveiro_vault::model::{
    CardItem, CustomField, FieldKind, FieldSummary, IdentityItem, NoteItem, SecretField,
};
use prompt::ItemPart;
use zeroize::Zeroizing;

use super::*;
use crate::control::respond;
use crate::daemon::tests::{Sandbox, VAULT_SECTION, config_with_key};
use crate::daemon::{Daemon, Replacements, vault_command};
use crate::test_support::{DialogAnswer, ScriptedDialog, client_caller};
use crate::vault::CollectionListing;
use crate::vault::tests::{FakeVaultAccount, FakeVaultServer, MASTER_PASSWORD, login_item};

/// A name the dialog shows, with the part it must carry. The table is written apart from
/// the code under test: a part that is wrong there fails the comparison it is used in.
pub(super) fn named(what: &str) -> prompt::LoginChange {
    let part = match what {
        "password" => ItemPart::Password,
        "TOTP" => ItemPart::Totp,
        "notes" => ItemPart::Notes,
        "favorite" => ItemPart::Favorite,
        "no longer a favorite" => ItemPart::NoLongerFavorite,
        "URI order" => ItemPart::UriOrder,
        "custom field order" => ItemPart::FieldOrder,
        "policy" => ItemPart::Policy,
        "card number" => ItemPart::CardNumber,
        "cardholder name" => ItemPart::CardholderName,
        "security code" => ItemPart::CardSecurityCode,
        "SSN" => ItemPart::SocialSecurityNumber,
        "city" => ItemPart::City,
        other => {
            let field = |prefix: &str| other.strip_prefix(prefix).map(str::to_owned);
            if let Some(name) = field("hidden field ") {
                ItemPart::HiddenField { name }
            } else if let Some(name) = field("checkbox ") {
                ItemPart::Checkbox { name }
            } else if let Some(name) = field("removal of field ") {
                ItemPart::FieldRemoval { name }
            } else if let Some(name) = field("field ") {
                ItemPart::Field { name }
            } else {
                panic!("(test table): expected a part for {other:?} | received: none")
            }
        }
    };
    super::named(what, part)
}

pub(super) fn hidden(name: &str, value: &str) -> VaultCustomField {
    VaultCustomField {
        name: name.into(),
        value: SecretText::new(value.into()),
        hidden: Some(true),
        kind: None,
    }
}

pub(super) fn field(name: &str, value: &str, hidden: Option<bool>) -> VaultCustomField {
    VaultCustomField { name: name.into(), value: SecretText::new(value.into()), hidden, kind: None }
}

pub(super) fn of_kind(name: &str, value: &str, kind: VaultFieldKind) -> VaultCustomField {
    VaultCustomField::of_kind(name.into(), SecretText::new(value.into()), kind)
}

#[test]
fn a_settings_change_that_loosens_the_key_derivation_asks_for_the_master_password() {
    let change = |setting: &str, loosens: bool| prompt::PolicyChange {
        setting: setting.into(),
        from: "a".into(),
        to: "b".into(),
        loosens,
    };
    let action = |changes| prompt::Action::ChangeDatabaseSettings { changes };
    assert_eq!(
        write_question_for(Gate::Confirm, &action(vec![change("key-derivation", true)])),
        (prompt::Ask::MasterPassword, "master-password"),
        "(a loosened key derivation): expected the master password"
    );
    assert_eq!(
        write_question_for(
            Gate::Confirm,
            &action(vec![change("name", false), change("key-derivation", false)])
        ),
        (prompt::Ask::Confirm, "confirm"),
        "(a raised key derivation and a name): expected a click"
    );
    assert_eq!(
        write_question_for(Gate::Master, &action(vec![change("name", false)])),
        (prompt::Ask::MasterPassword, "master-password"),
        "(cli_gate master): expected what it asks"
    );
}

#[test]
fn an_edit_that_loosens_a_key_policy_asks_for_the_master_password() {
    let edit = |loosens: bool| prompt::Action::SaveItem {
        kind: prompt::ItemKind::SshKey,
        new: false,
        changes: vec![prompt::LoginChange::Policy {
            setting: "gate".into(),
            from: if loosens { "master" } else { "none" }.into(),
            to: if loosens { "none" } else { "master" }.into(),
            loosens,
        }],
    };
    assert_eq!(
        write_question_for(Gate::Confirm, &edit(true)),
        (prompt::Ask::MasterPassword, "master-password"),
        "(gate master to none): expected the master password"
    );
    assert_eq!(
        write_question_for(Gate::Confirm, &edit(false)),
        (prompt::Ask::Confirm, "confirm"),
        "(gate none to master): expected a click"
    );
    assert_eq!(
        write_question_for(Gate::Master, &edit(false)),
        (prompt::Ask::MasterPassword, "master-password"),
        "(cli_gate master): expected what it asks"
    );
}

#[test]
fn a_write_asks_at_least_one_click_whatever_the_gate() {
    assert_eq!(write_question(Gate::None), (prompt::Ask::Confirm, "confirm"));
    assert_eq!(write_question(Gate::Confirm), (prompt::Ask::Confirm, "confirm"));
    assert_eq!(write_question(Gate::Master), (prompt::Ask::MasterPassword, "master-password"));
}

#[test]
fn generated_passwords_follow_the_rules_and_bad_rules_are_named() {
    let rules = PasswordRules {
        length: 32,
        symbols: false,
        avoid_ambiguous: true,
        ..PasswordRules::default()
    };
    let password = generate(&rules).unwrap();
    assert_eq!(password.expose().len(), 32);
    assert!(
        password.expose().chars().all(|c| c.is_ascii_alphanumeric() && !"lIO01".contains(c)),
        "(no symbols, no ambiguous characters) received a password breaking them"
    );
    let none = PasswordRules {
        lowercase: false,
        uppercase: false,
        digits: false,
        symbols: false,
        ..PasswordRules::default()
    };
    let error = generate(&none).unwrap_err();
    assert!(error.message.contains("expected at least one of lowercase"), "received: {error:?}");
}

#[test]
fn write_failures_say_what_to_do_next() {
    let cases = [
        (WriteError::Conflict("(item x): newer".into()), "conflict", "vault sync"),
        (WriteError::ItemMissing("(vault write): gone".into()), "item-missing", "vault sync"),
        (WriteError::Refused("(vault write): sealed".into()), "refused", "sealed"),
        (WriteError::LoginRequired("ended".into()), "login-required", "vault login"),
        (WriteError::Unavailable("timeout".into()), "unavailable", "look before trying"),
        (
            WriteError::OutcomeUnknown("it may have been saved".into()),
            "outcome-unknown",
            "vault sync` and look before trying again",
        ),
        (
            WriteError::NotUnlocked(ClosedVault::Locked, "received: locked".into()),
            "vault-locked",
            "received: locked; nothing was written; `chaveiro vault unlock` first",
        ),
        (
            WriteError::NotUnlocked(ClosedVault::LoggedOut, "received: logged out".into()),
            "logged-out",
            "received: logged out; nothing was written; `chaveiro vault login` first",
        ),
    ];
    for (error, reason, advice) in cases {
        let (got, failure) = write_failure(
            "vault edit",
            "https://vault.example.com",
            VaultKind::Bitwarden,
            None,
            &error,
            &|command| vault_command(None, command),
        );
        assert_eq!(got, reason);
        let code = match reason {
            "vault-locked" => ErrorCode::VaultLocked,
            "logged-out" => ErrorCode::VaultLoggedOut,
            _ => ErrorCode::Failed,
        };
        assert_eq!(failure.code, code, "({reason}): expected {code:?}");
        assert!(
            failure.message.starts_with("(vault edit)") && failure.message.contains(advice),
            "({reason}): expected the operation and {advice:?} | received: {}",
            failure.message
        );
    }
}

/// A login the keyring may be keeping is not the server's doing: the failure says the
/// keyring was not in use, and the audit reason tells it apart from an ended session.
#[test]
fn a_write_that_needs_a_login_the_keyring_may_hold_does_not_blame_the_server() {
    let problem = "(secret service collection \"Login\"): expected it unlocked | received: locked";
    let (reason, failure) = write_failure(
        "vault edit",
        "https://vault.example.com",
        VaultKind::Bitwarden,
        Some(problem),
        &WriteError::LoginRequired("no stored session".into()),
        &|command| vault_command(None, command),
    );
    assert_eq!(reason, "keyring-unavailable");
    for wanted in [
        "(vault edit): expected a stored session | received: no stored session;",
        problem,
        "unlock the keyring and restart the agent",
        "`chaveiro vault login` starts a new session",
    ] {
        assert!(
            failure.message.contains(wanted),
            "(failure with a keyring problem): expected {wanted:?} | received: {}",
            failure.message
        );
    }
    assert!(
        !failure.message.contains("accepts"),
        "(failure with a keyring problem): expected no mention of the server accepting | received: {}",
        failure.message
    );
    // Another failure keeps its words whatever the keyring did.
    let (reason, _) = write_failure(
        "vault edit",
        "https://vault.example.com",
        VaultKind::Bitwarden,
        Some(problem),
        &WriteError::Conflict("(item x): newer".into()),
        &|command| vault_command(None, command),
    );
    assert_eq!(reason, "conflict");
}

/// A database file has no `vault sync`: the advice names what the file does have.
#[test]
fn a_database_files_write_failures_do_not_send_the_user_to_a_sync_it_lacks() {
    for error in [
        WriteError::Conflict("(item x): newer".into()),
        WriteError::ItemMissing("(vault write): gone".into()),
        WriteError::Unavailable("timeout".into()),
    ] {
        let (_, failure) = write_failure(
            "vault edit",
            "~/work.kdbx",
            VaultKind::Keepass,
            None,
            &error,
            &|command| vault_command(None, command),
        );
        assert!(
            !failure.message.contains("vault sync"),
            "(advice for a database file): expected no `vault sync` | received: {}",
            failure.message
        );
    }
}

/// Without the name a copied command acts on the default vault.
#[test]
fn the_advice_of_a_write_failure_names_a_vault_the_configuration_names() {
    use VaultKind::{Bitwarden, Keepass};
    let login = || WriteError::LoginRequired("ended".into());
    let not_unlocked = |closed| WriteError::NotUnlocked(closed, "closed".into());
    for (kind, keyring, error, command) in [
        (Bitwarden, None, WriteError::Conflict("newer".into()), "sync"),
        (Bitwarden, None, WriteError::ItemMissing("gone".into()), "sync"),
        (Keepass, None, WriteError::ItemMissing("gone".into()), "list"),
        (Bitwarden, None, login(), "login"),
        (Bitwarden, Some("locked"), login(), "login"),
        (Bitwarden, None, WriteError::OutcomeUnknown("unknown".into()), "sync"),
        (Bitwarden, None, WriteError::Unavailable("timeout".into()), "sync"),
        (Keepass, None, WriteError::Unavailable("timeout".into()), "list"),
        (Keepass, None, not_unlocked(ClosedVault::Locked), "unlock"),
        (Bitwarden, None, not_unlocked(ClosedVault::LoggedOut), "login"),
    ] {
        let (reason, failure) =
            write_failure("vault edit", "source", kind, keyring, &error, &|next| {
                vault_command(Some("work"), next)
            });
        let expected = format!("`chaveiro vault {command} --vault work`");
        assert!(
            failure.message.contains(&expected),
            "({reason}): expected {expected} | received: {}",
            failure.message
        );
    }
}

pub(super) fn ana() -> IdentityItem {
    IdentityItem {
        name: "Ana".into(),
        title: Some("Dr".into()),
        first_name: Some("Ana".into()),
        last_name: Some("Silva".into()),
        email: Some("ana@example.com".into()),
        ssn: Some(Zeroizing::new("123-45-6789".into())),
        fields: vec![CustomField::text("team", "infra")],
        ..IdentityItem::default()
    }
}

pub(super) fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

pub(super) fn summary(name: &str, kind: FieldKind) -> FieldSummary {
    FieldSummary { name: name.into(), kind }
}

/// The password of the login `GitHub` the fake vault holds.
const STORED_PASSWORD: &str = "hunter2";
/// The password a test writes.
const NEW_PASSWORD: &str = "correct horse";

/// An unlocked vault with the SSH key `deploy` (`item-1`), the login `GitHub`
/// (`login-1`) and a second login named `github` (`login-2`).
pub(super) fn unlocked_account() -> FakeVaultAccount {
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    FakeVaultAccount::locked()
        .already_unlocked()
        .with_key("item-1", "deploy", free)
        .with_item_of(login_item("login-1", "GitHub"), &[(SecretField::Password, STORED_PASSWORD)])
        .with_item_of(login_item("login-2", "github"), &[])
}

pub(super) struct Running {
    pub(super) sandbox: Sandbox,
    pub(super) daemon: Daemon,
    pub(super) dialog: ScriptedDialog,
    pub(super) server: Arc<FakeVaultServer>,
}

impl Running {
    pub(super) fn start(
        name: &str,
        extra: &str,
        account: FakeVaultAccount,
        answers: &[DialogAnswer],
    ) -> Self {
        let config = format!("{}{VAULT_SECTION}{extra}", config_with_key("work"));
        let sandbox = Sandbox::new(name, &config);
        let dialog = ScriptedDialog::answering(answers);
        let server = account.server();
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            vault_account: Some(Box::new(account)),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        Self { sandbox, daemon, dialog, server }
    }

    pub(super) fn call(&self, request: &Request) -> Response {
        self.call_as(request, false)
    }

    /// `request` from a client, or from the daemon's own window when `window`.
    fn call_as(&self, request: &Request, window: bool) -> Response {
        let requester = Requester::default();
        let caller = Caller { window, ..client_caller(&requester) };
        respond(self.daemon.state(), request, &caller)
    }

    /// The audit records of writes.
    pub(super) fn writes_audited(&self) -> Vec<String> {
        std::fs::read_to_string(self.sandbox.options.paths.audit_log())
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(r#""action":"write""#))
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn served_keys(&self) -> Vec<String> {
        self.daemon.state().agent.statuses().into_iter().map(|key| key.name).collect()
    }
}

pub(super) fn written(response: Response) -> VaultWritten {
    match response {
        Response::VaultWritten(written) => written,
        other => panic!("(response): expected vault-written | received: {other:?}"),
    }
}

#[test]
fn each_end_of_a_write_records_its_outcome_reason_and_approval() {
    let running = Running::start("write-records", "", unlocked_account(), &[]);
    let requester = Requester::default();
    let caller = client_caller(&requester);
    let records = WriteRecords { state: running.daemon.state(), caller: &caller };
    let vault = running.daemon.state().default_vault().unwrap();
    let target = Target {
        name: "site".into(),
        id: Some("id-1".into()),
        purpose: "trash".into(),
        reprompt: false,
    };
    let error = || ControlError::new(ErrorCode::Failed, "(test): no");
    let refusal = || Refusal { reason: "unavailable", error: error() };

    let changed = Err(CheckedWriteError::Changed("(test): changed".into()));
    let unwritten = Err(CheckedWriteError::Write(WriteError::Refused("(test): unwritten".into())));
    let returned = [
        records.refused(&target, refusal()),
        records.refused_approved(&target, "confirm", refusal()),
        records.failed(&target, "confirm", "internal", error()),
        records.settled(vault, "vault rm", &target, "confirm", changed).unwrap_err(),
        records.settled(vault, "vault rm", &target, "confirm", unwritten).unwrap_err(),
    ];
    records.allowed(&target, "confirm");

    let returned: Vec<_> =
        returned.iter().map(|error| (error.reason.as_deref(), error.message.as_str())).collect();
    assert_eq!(
        returned,
        [
            (Some("unavailable"), "(test): no"),
            (Some("unavailable"), "(test): no"),
            (Some("internal"), "(test): no"),
            (Some("conflict"), "(test): changed"),
            (Some("refused"), "(vault rm): (test): unwritten"),
        ]
    );
    let audit = running.writes_audited();
    let expected = [
        ("refused", Some("unavailable"), None),
        ("refused", Some("unavailable"), Some("confirm")),
        ("failed", Some("internal"), Some("confirm")),
        ("refused", Some("conflict"), Some("confirm")),
        ("failed", Some("refused"), Some("confirm")),
        ("allowed", None, Some("confirm")),
    ];
    assert_eq!(audit.len(), expected.len(), "(audit): received: {audit:?}");
    for (line, (outcome, reason, approval)) in audit.iter().zip(expected) {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            (record["outcome"].as_str(), record["reason"].as_str(), record["approval"].as_str(),),
            (Some(outcome), reason, approval),
            "(audit record): received: {line}"
        );
        assert_eq!(record["subject_id"].as_str(), Some("id-1"), "received: {line}");
        assert_eq!(record["purpose"].as_str(), Some("trash"), "received: {line}");
    }
}

pub(super) fn refused(response: Response, code: ErrorCode, reason: &str) -> ControlError {
    match response {
        Response::Error(error) => {
            assert_eq!(
                (error.code, error.reason.as_deref()),
                (code, Some(reason)),
                "(error): expected {code:?} with reason {reason} | received: {error:?}"
            );
            error
        }
        other => panic!("(response): expected an error {code:?} | received: {other:?}"),
    }
}

fn create(name: &str) -> Request {
    Request::VaultCreateLogin {
        login: VaultLogin {
            name: name.into(),
            password: Some(SecretText::new(NEW_PASSWORD.into())),
            fields: vec![hidden("pin", "1234")],
            ..VaultLogin::default()
        },
    }
}

/// An account of the organization Acme, which may add to `Shared` and `Ops` and
/// only read `Seen`.
fn organization_account() -> FakeVaultAccount {
    let collection = |id: &str, name: &str, writable| CollectionListing {
        id: id.into(),
        name: name.into(),
        organization_id: "org-1".into(),
        organization: "Acme".into(),
        writable,
    };
    unlocked_account().with_collections(&[
        collection("col-1", "Shared", true),
        collection("col-2", "Ops", true),
        collection("col-3", "Seen", false),
    ])
}

fn create_shared(collections: &[&str]) -> Request {
    let Request::VaultCreateLogin { login } = create("Mail") else {
        panic!("(create): expected a login")
    };
    Request::VaultCreateInCollections {
        organization: "Acme".into(),
        collections: collections.iter().map(|&name| name.to_owned()).collect(),
        item: VaultNewItem::Login(login),
    }
}

#[test]
fn a_create_in_collections_is_approved_naming_them_and_audited_without_a_value() {
    let running =
        Running::start("write-shared", "", organization_account(), &[DialogAnswer::Approve]);

    let written = written(running.call(&create_shared(&["Ops", "col-1"])));

    assert_eq!(written.item_id, "new-login-1");
    assert_eq!(
        running.dialog.shown()[0].subject,
        prompt::Subject::NewOrganizationItem {
            item: "Mail".into(),
            organization: "Acme".into(),
            collections: vec!["Ops".into(), "Shared".into()],
        }
    );
    assert_eq!(
        running.server.placed(),
        [("org-1".to_owned(), vec!["col-2".to_owned(), "col-1".to_owned()])]
    );
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    for part in [r#""outcome":"allowed""#, r#""purpose":"create""#] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {audit:?}");
    }
    assert_no_secret(&audit[0]);
}

#[test]
fn a_collection_that_may_only_be_read_is_refused_before_the_dialog() {
    let running =
        Running::start("write-shared-reader", "", organization_account(), &[DialogAnswer::Approve]);

    let response = running.call(&create_shared(&["Shared", "Seen"]));

    let Response::Error(error) = response else {
        panic!("(response): expected a refusal | received: {response:?}")
    };
    assert_eq!(error.reason.as_deref(), Some("read-only-collection"), "{error:?}");
    assert_eq!(running.dialog.shown().len(), 0, "(dialog): expected none");
    assert_eq!(running.server.writes(), Vec::<String>::new());
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1 && audit[0].contains("read-only-collection"),
        "(audit): expected the refusal | received: {audit:?}"
    );
}

#[test]
fn the_collections_listed_are_the_ones_the_account_may_add_to() {
    let running = Running::start("collections-list", "", organization_account(), &[]);

    let response = running.call(&Request::VaultCollections { prompt: false });

    let Response::VaultCollections { collections } = response else {
        panic!("(response): expected the collections | received: {response:?}")
    };
    let listed: Vec<(&str, &str)> = collections
        .iter()
        .map(|collection| (collection.organization.as_str(), collection.name.as_str()))
        .collect();
    assert_eq!(listed, [("Acme", "Shared"), ("Acme", "Ops")]);
}

fn change_password(item: &str) -> Request {
    Request::VaultEditLogin {
        item: item.into(),
        changes: VaultLoginChanges {
            password: Some(SecretText::new(NEW_PASSWORD.into())),
            ..VaultLoginChanges::default()
        },
    }
}

/// Fails the test when `line` holds a secret the test wrote or the vault holds.
/// Field by field, so the `1234` among them is not found in a time or a hash.
fn assert_no_secret(line: &str) {
    assert_no_secret_in_audit(
        &[line.to_owned()],
        &[STORED_PASSWORD, NEW_PASSWORD, "1234", MASTER_PASSWORD],
    );
}

#[test]
fn an_approved_create_is_written_named_in_the_dialog_and_audited_without_a_secret() {
    let running = Running::start("write-create", "", unlocked_account(), &[DialogAnswer::Approve]);

    let written = written(running.call(&create("Mail")));

    assert_eq!(
        written,
        VaultWritten {
            item: "Mail".into(),
            item_id: "new-login-1".into(),
            sync_problem: None,
            deleted_for_good: false,
        }
    );
    let shown = running.dialog.shown();
    assert_eq!(shown.len(), 1);
    assert_eq!(
        (shown[0].ask, &shown[0].subject, &shown[0].action),
        (
            prompt::Ask::Confirm,
            &prompt::Subject::VaultItem { item: "Mail".into() },
            &prompt::Action::SaveLogin {
                new: true,
                changes: vec![named("password"), named("hidden field pin")]
            }
        )
    );
    let sent = running.server.written_login("new-login-1").unwrap();
    assert_eq!(sent.password.as_deref().map(String::as_str), Some(NEW_PASSWORD));
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    for part in [
        r#""outcome":"allowed""#,
        r#""subject":"Mail""#,
        r#""subject_id":"new-login-1""#,
        r#""purpose":"create""#,
        r#""approval":"confirm""#,
    ] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {}", audit[0]);
    }
    assert_no_secret(&audit[0]);
}

#[test]
fn a_denied_edit_writes_nothing_and_is_audited_with_what_it_would_change() {
    let running =
        Running::start("write-edit-denied", "", unlocked_account(), &[DialogAnswer::Deny]);

    let error =
        refused(running.call(&change_password("login-1")), ErrorCode::NotApproved, "user-denied");

    assert_eq!(
        error.message,
        "(vault edit): expected an approval in the dialog | received: the dialog was denied"
    );
    assert_eq!(running.server.writes(), Vec::<String>::new());
    assert_eq!(
        running.dialog.shown()[0].action,
        prompt::Action::SaveLogin { new: false, changes: vec![named("password")] }
    );
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    assert!(audit[0].contains(r#""outcome":"denied""#), "received: {}", audit[0]);
    assert!(audit[0].contains(r#""purpose":"edit password""#), "received: {}", audit[0]);
    assert!(audit[0].contains(r#""subject_id":"login-1""#), "received: {}", audit[0]);
    assert_no_secret(&audit[0]);
}

#[test]
fn a_master_cli_gate_asks_for_the_master_password_before_a_write() {
    let running = Running::start(
        "write-master-gate",
        "cli_gate = \"master\"\n",
        unlocked_account(),
        &[DialogAnswer::Secret("wrong"), DialogAnswer::Secret(MASTER_PASSWORD)],
    );

    written(running.call(&change_password("login-1")));

    let shown = running.dialog.shown();
    assert_eq!(shown[0].ask, prompt::Ask::MasterPassword);
    assert_eq!(running.server.writes(), ["update login-1"]);
    let audit = running.writes_audited();
    assert!(audit[0].contains(r#""approval":"master-password""#), "received: {}", audit[0]);
}

#[test]
fn a_bitwarden_vault_refuses_to_move_or_restore_a_folder_and_says_why() {
    let running = Running::start("folders-bitwarden", "", unlocked_account(), &[]);
    let requests = [
        Request::VaultFolderMove { folder: "Work".into(), parent: None },
        Request::VaultFolderRestore { folder: "Work".into() },
        Request::VaultFolderCreate { name: "Mail".into(), parent: Some("Work".into()) },
    ];

    for request in &requests {
        let Response::Error(error) = running.call(request) else {
            panic!("({}): expected a refusal", request.name());
        };
        assert!(
            error.message.contains("a Bitwarden account; rename one to `parent/name`"),
            "({}): received: {}",
            request.name(),
            error.message
        );
    }

    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 3, "(audit): received: {audit:?}");
    assert!(
        audit.iter().all(|line| line.contains(r#""outcome":"refused""#)
            && line.contains(r#""reason":"not-a-keepass-database""#)),
        "(audit): received: {audit:?}"
    );
}

#[test]
fn a_bitwarden_folder_is_made_renamed_and_deleted_keeping_its_items() {
    let item = VaultItem { folder: Some("Old".into()), ..login_item("login-3", "Filed") };
    let account = unlocked_account().with_item_of(item, &[]).with_folders(&["Old"]);
    let running = Running::start(
        "folders-bitwarden-write",
        "",
        account,
        &[DialogAnswer::Approve, DialogAnswer::Approve, DialogAnswer::Approve],
    );
    let folders = || match running.call(&Request::VaultFolders { prompt: false }) {
        Response::VaultFolders { folders } => {
            folders.into_iter().map(|folder| (folder.path, folder.items)).collect::<Vec<_>>()
        }
        other => panic!("(vault-folders): expected the folders | received: {other:?}"),
    };
    let written = |request: Request| match running.call(&request) {
        Response::VaultFolderWritten(written) => written,
        other => panic!("({}): expected it written | received: {other:?}", request.name()),
    };

    let made = written(Request::VaultFolderCreate { name: "Work/Mail".into(), parent: None });
    assert_eq!(made.now_at.as_deref(), Some("Work/Mail"));
    let renamed = written(Request::VaultFolderRename {
        folder: "Work/Mail".into(),
        name: "Work/Letters".into(),
    });
    assert_eq!(renamed.now_at.as_deref(), Some("Work/Letters"));
    assert_eq!(folders(), [("Old".to_owned(), 1), ("Work/Letters".to_owned(), 0)]);
    let removed = written(Request::VaultFolderRemove { folder: "Old".into() });

    assert_eq!((removed.items, removed.items_kept, removed.deleted_for_good), (1, true, false));
    let shown = running.dialog.shown();
    assert_eq!(shown.last().unwrap().action, prompt::Action::DeleteFolderKeepingItems { items: 1 });
    let audit = running.writes_audited();
    assert!(audit.len() == 3 && audit[2].contains("delete folder"), "(audit): received: {audit:?}");
}

#[test]
fn a_server_trash_is_emptied_of_personal_items_and_keeps_an_organizations() {
    let account = unlocked_account()
        .with_item_of(login_item("login-3", "Acme"), &[])
        .with_organization("login-3")
        .with_trashed("login-1")
        .with_trashed("login-2")
        .with_trashed("login-3");
    let running = Running::start("trash-empty-server", "", account, &[DialogAnswer::Approve]);

    let Response::VaultTrashEmptied(emptied) = running.call(&Request::VaultTrashEmpty) else {
        panic!("(vault-trash-empty): expected it to go through");
    };

    assert_eq!((emptied.items, emptied.folders, emptied.left), (2, 0, 1));
    assert_eq!(
        running.dialog.shown()[0].action,
        prompt::Action::EmptyTrash { items: 2, folders: 0 }
    );
    assert_eq!(running.server.writes(), ["delete login-1 login-2"]);
    let audit = running.writes_audited();
    assert!(audit.len() == 1 && audit[0].contains("empty trash"), "(audit): received: {audit:?}");
}

#[test]
fn a_server_trash_with_nothing_to_delete_is_refused_before_the_dialog() {
    let running = Running::start("trash-empty-nothing", "", unlocked_account(), &[]);

    let refused = running.call(&Request::VaultTrashEmpty);

    assert!(
        matches!(&refused, Response::Error(error)
            if error.reason.as_deref() == Some("nothing-to-empty")),
        "(empty trash): expected nothing-to-empty | received: {refused:?}"
    );
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
}

#[test]
fn a_trashed_server_item_is_deleted_for_good_once_approved() {
    let account = unlocked_account().with_trashed("login-1");
    let running =
        Running::start("trash-delete", "", account, &[DialogAnswer::Deny, DialogAnswer::Approve]);
    let delete = Request::VaultDelete { item: "login-1".into() };

    let denied = running.call(&delete);
    assert!(matches!(denied, Response::Error(_)), "(denied): received: {denied:?}");
    assert_eq!(running.server.writes(), Vec::<String>::new());

    let deleted = written(running.call(&delete));
    assert!(deleted.deleted_for_good, "(deleted_for_good): received: {deleted:?}");
    assert_eq!(running.dialog.shown()[1].action, prompt::Action::DeleteItem);
    assert_eq!(running.server.writes(), ["delete login-1"]);
    let audit = running.writes_audited();
    assert!(audit[1].contains(r#""purpose":"delete""#), "(audit): received: {audit:?}");
}

#[test]
fn an_item_outside_the_trash_is_not_deleted_for_good() {
    let running = Running::start("trash-delete-live", "", unlocked_account(), &[]);

    let refused = running.call(&Request::VaultDelete { item: "login-1".into() });

    assert!(
        matches!(&refused, Response::Error(error)
            if error.reason.as_deref() == Some("unknown-item")),
        "(live item): expected unknown-item | received: {refused:?}"
    );
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
}

#[test]
fn a_trashed_organization_item_is_not_deleted_for_good() {
    let account = unlocked_account()
        .with_item_of(login_item("login-3", "Acme"), &[])
        .with_organization("login-3")
        .with_trashed("login-3");
    let running = Running::start("trash-delete-shared", "", account, &[]);

    let refused = running.call(&Request::VaultDelete { item: "login-3".into() });

    assert!(
        matches!(&refused, Response::Error(error)
            if error.message.contains("received: an item of organization Acme")),
        "(shared item): expected a refusal naming Acme | received: {refused:?}"
    );
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(running.server.writes(), Vec::<String>::new());
}

#[test]
fn an_item_that_left_the_trash_while_the_dialog_was_open_stays() {
    let account = unlocked_account().with_trashed("login-1");
    let running = Running::start("trash-delete-gone", "", account, &[DialogAnswer::Approve]);
    running.server.remove_at_fetch(running.server.fetches() + 1, "login-1");

    let refused = running.call(&Request::VaultDelete { item: "login-1".into() });

    assert!(
        matches!(&refused, Response::Error(error)
            if error.reason.as_deref() == Some("conflict")),
        "(gone meanwhile): expected conflict | received: {refused:?}"
    );
    assert_eq!(running.server.writes(), Vec::<String>::new());
}

#[test]
fn a_bitwarden_vault_refuses_every_history_request_and_asks_nothing() {
    let running = Running::start("history-bitwarden", "", unlocked_account(), &[]);
    let item = || "GitHub".to_owned();

    for request in [
        Request::VaultHistoryRestore { item: item(), number: 1 },
        Request::VaultHistoryRemove { item: item(), number: None },
    ] {
        let Response::Error(error) = running.call(&request) else {
            panic!("({}): expected a refusal", request.name());
        };
        assert!(
            error.message.contains(
                "expected a KeePass database, whose entries keep earlier versions | received: vault"
            ) && error.message.contains("a Bitwarden account"),
            "({}): received: {}",
            request.name(),
            error.message
        );
        assert_eq!(error.reason.as_deref(), Some("not-a-keepass-database"));
    }
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(running.server.writes(), Vec::<String>::new());
    // Both writes are audited as refused.
    assert_eq!(running.writes_audited().len(), 2, "(audit)");
}

#[test]
fn a_bitwarden_vault_refuses_both_settings_requests_and_asks_nothing() {
    let running = Running::start("settings-bitwarden", "", unlocked_account(), &[]);

    for request in [
        Request::VaultKeepassSettings { prompt: false },
        Request::VaultKeepassSettingsSet {
            changes: chaveiro_proto::KeepassSettingsChanges {
                name: Some("Home".into()),
                ..Default::default()
            },
        },
    ] {
        let Response::Error(error) = running.call(&request) else {
            panic!("({}): expected a refusal", request.name());
        };
        assert!(
            error.message.contains(
                "expected a KeePass database, whose key derivation, cipher and limits \
                 are set here | received: vault"
            ) && error.message.contains("a Bitwarden account"),
            "({}): received: {}",
            request.name(),
            error.message
        );
        assert_eq!(error.reason.as_deref(), Some("not-a-keepass-database"));
    }
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(running.server.writes(), Vec::<String>::new());
    // The write is audited as refused; the read is no write.
    assert_eq!(running.writes_audited().len(), 1, "(audit)");
}

#[test]
fn a_trash_rebuilds_the_key_list_from_the_sync_after_it() {
    let running = Running::start("write-trash", "", unlocked_account(), &[DialogAnswer::Approve]);
    // Someone added a key on the server: the sync after the trash brings it.
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    running.server.hold_only_the_rsa_key("item-9", "laptop", free);
    assert!(!running.served_keys().contains(&"laptop".to_owned()));

    let written = written(running.call(&Request::VaultTrash { item: "login-1".into() }));

    assert_eq!(written.item, "GitHub");
    assert_eq!(running.dialog.shown()[0].action, prompt::Action::TrashItem);
    assert!(
        running.served_keys().contains(&"laptop".to_owned()),
        "(keys after the write): expected the synced key | received: {:?}",
        running.served_keys()
    );
    let audit = running.writes_audited();
    assert!(audit[0].contains(r#""purpose":"trash""#), "received: {}", audit[0]);
}

#[test]
fn what_can_be_refused_without_the_user_never_opens_the_dialog() {
    let cases: [(&str, Request, ErrorCode, &str); 5] = [
        ("ambiguous", change_password("GITHUB"), ErrorCode::Failed, "ambiguous-item"),
        (
            "unknown",
            Request::VaultTrash { item: "nothing".into() },
            ErrorCode::Failed,
            "unknown-item",
        ),
        ("ssh key", change_password("deploy"), ErrorCode::Failed, "not-a-login"),
        (
            "no change",
            Request::VaultEditLogin {
                item: "login-1".into(),
                changes: VaultLoginChanges::default(),
            },
            ErrorCode::Failed,
            "nothing-to-change",
        ),
        ("no name", create(" "), ErrorCode::Failed, "invalid-item"),
    ];
    for (label, request, code, reason) in cases {
        let running = Running::start(
            &format!("write-refused-{}", label.replace(' ', "-")),
            "",
            unlocked_account(),
            &[DialogAnswer::Approve],
        );
        refused(running.call(&request), code, reason);
        assert!(running.dialog.shown().is_empty(), "({label}): expected no dialog");
        assert_eq!(running.server.writes(), Vec::<String>::new(), "({label})");
        let audit = running.writes_audited();
        assert!(
            audit.len() == 1 && audit[0].contains(r#""outcome":"refused""#),
            "({label}): expected one refused record | received: {audit:?}"
        );
    }

    let locked = FakeVaultAccount::locked();
    let running = Running::start("write-refused-locked", "", locked, &[DialogAnswer::Approve]);
    let error = refused(running.call(&create("Mail")), ErrorCode::VaultLocked, "vault-locked");
    assert!(error.message.ends_with("`chaveiro vault unlock` first"), "received: {error:?}");
    assert!(running.dialog.shown().is_empty());
}

#[test]
fn an_item_the_account_would_not_write_is_refused_without_a_dialog() {
    let organization = VaultItem {
        organization_id: Some("org-1".into()),
        organization: Some("Acme".into()),
        edit_refusal: Some(
            "(vault write): expected a personal item | received: an item of organization \
             org-1"
                .into(),
        ),
        trash_refusal: Some("(vault write): expected a personal item".into()),
        ..login_item("team-1", "Team login")
    };
    let account = unlocked_account().with_item_of(organization, &[]);
    let running = Running::start("write-organization", "", account, &[DialogAnswer::Approve]);

    let error = refused(running.call(&change_password("team-1")), ErrorCode::Failed, "refused");

    assert_eq!(
        error.message,
        "(vault edit \"Team login\"): (vault write): expected a personal item | received: \
         an item of organization org-1; change it in the web vault"
    );
    refused(
        running.call(&Request::VaultTrash { item: "team-1".into() }),
        ErrorCode::Failed,
        "refused",
    );
    assert!(running.dialog.shown().is_empty(), "(organization item): expected no dialog");
    assert_eq!(running.server.writes(), Vec::<String>::new());
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 2, "received: {audit:?}");
    for line in &audit {
        assert!(
            line.contains(r#""outcome":"refused""#)
                && line.contains(r#""reason":"refused""#)
                && line.contains(r#""subject_id":"team-1""#),
            "(audit): expected a refused record of team-1 | received: {line}"
        );
    }
}

#[test]
fn a_write_the_member_may_make_names_the_organization_in_the_dialog() {
    let shared = VaultItem {
        organization_id: Some("org-1".into()),
        organization: Some("Acme".into()),
        ..login_item("team-1", "Team login")
    };
    let account = unlocked_account().with_item_of(shared, &[]);
    let running = Running::start("trash-organization", "", account, &[DialogAnswer::Approve]);

    written(running.call(&Request::VaultTrash { item: "team-1".into() }));

    assert_eq!(
        running.dialog.shown()[0].subject,
        prompt::Subject::OrganizationItem {
            item: "Team login".into(),
            organization: "Acme".into(),
        }
    );
}

/// A card the fake holds as `card-1`.
fn stored_card() -> EditableItem {
    EditableItem::Card(CardItem {
        name: "Visa".into(),
        brand: Some("Visa".into()),
        number: Some(Zeroizing::new("4111111111111111".into())),
        exp_month: Some("3".into()),
        exp_year: Some("2031".into()),
        code: Some(Zeroizing::new("737".into())),
        ..CardItem::default()
    })
}

/// A secure note the fake holds as `note-1`, in the trash.
fn trashed_note() -> EditableItem {
    EditableItem::Note(NoteItem { name: "Old wifi".into(), ..NoteItem::default() })
}

fn account_with_other_types() -> FakeVaultAccount {
    unlocked_account()
        .with_content("card-1", &stored_card())
        .with_content("note-1", &trashed_note())
        .with_trashed("note-1")
}

#[test]
fn a_new_card_is_shown_by_its_last_digits_written_whole_and_audited_without_them() {
    let running = Running::start(
        "write-card",
        "",
        unlocked_account(),
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    let request = Request::VaultCreateCard {
        card: VaultCard {
            name: "Mastercard".into(),
            brand: Some("Mastercard".into()),
            number: Some(SecretText::new("5555555555554444".into())),
            // Not digits alone, which turn up by chance in the audit's pids.
            code: Some(SecretText::new("Q3Z".into())),
            ..VaultCard::default()
        },
    };

    let saved = written(running.call(&request));

    assert_eq!(saved.item_id, "new-card-1");
    let shown = running.dialog.shown();
    assert_eq!(
        shown[0].action,
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::Card,
            new: true,
            changes: vec![
                prompt::LoginChange::Brand { brand: Some("Mastercard".into()) },
                prompt::LoginChange::CardNumber { last_four: Some("4444".into()) },
                named("security code"),
            ],
        }
    );
    let Some(EditableItem::Card(sent)) = running.server.written_item("new-card-1") else {
        panic!("(written item): expected a card");
    };
    assert_eq!(sent.number.as_deref().map(String::as_str), Some("5555555555554444"));
    // An identity's secrets go the same way.
    written(running.call(&Request::VaultCreateIdentity {
        identity: VaultIdentity {
            name: "Ana".into(),
            identity: VaultIdentityFields {
                ssn: Some(SecretText::new("123-45-6789".into())),
                passport_number: Some(SecretText::new("X1234567".into())),
                ..VaultIdentityFields::default()
            },
            ..VaultIdentity::default()
        },
    }));
    let audit = running.writes_audited();
    assert!(audit[0].contains(r#""purpose":"create card""#), "received: {}", audit[0]);
    assert_no_secret_in_audit(
        &audit,
        &["5555555555554444", "5555 5555 5555 4444", "4444", "Q3Z", "123-45-6789", "X1234567"],
    );
}

/// Fails when a text field of any audit record in `records` contains one of
/// `secrets`. The record's time, the server's id, the calling process and the hash
/// of the record before (`prev`) are left out: they come from elsewhere, and short
/// digit runs turn up in them by chance, as `4444` did in a `prev` on CI.
fn assert_no_secret_in_audit(records: &[String], secrets: &[&str]) {
    fn texts<'a>(value: &'a serde_json::Value, found: &mut Vec<(String, &'a str)>, at: &str) {
        match value {
            serde_json::Value::String(text) => found.push((at.to_owned(), text)),
            serde_json::Value::Array(items) => {
                items.iter().for_each(|item| texts(item, found, at));
            }
            serde_json::Value::Object(fields) => {
                for (key, field) in fields {
                    if !["time", "subject_id", "process", "prev"].contains(&key.as_str()) {
                        texts(field, found, key);
                    }
                }
            }
            _ => {}
        }
    }
    for record in records {
        let parsed: serde_json::Value = serde_json::from_str(record).unwrap_or_else(|error| {
            panic!("(audit record): expected JSON | received: {error}: {record}")
        });
        let mut found = Vec::new();
        texts(&parsed, &mut found, "");
        assert!(found.iter().any(|(key, _)| key == "subject"), "(audit): {record}");
        for (key, text) in found {
            for secret in secrets {
                assert!(
                    !text.contains(secret),
                    "(audit {key}): expected no secret | received: one in {text:?}"
                );
            }
        }
    }
}

/// Found as a flaky card test on CI: the `prev` hash of a record held `4444`, the
/// card's last digits. The check looks at what a record says, not at its chain.
#[test]
fn the_audit_secret_check_ignores_the_chain_hash_but_not_the_subject() {
    let chained = r#"{"time":"2026-12-12T08:00:05.134Z","action":"write","subject":"Card","prev":"4444a34e37f85525"}"#;
    assert_no_secret_in_audit(&[chained.to_owned()], &["4444"]);
    let leaked = r#"{"action":"write","subject":"Card 4444"}"#;
    let caught = std::panic::catch_unwind(|| {
        assert_no_secret_in_audit(&[leaked.to_owned()], &["4444"]);
    });
    assert!(caught.is_err(), "(subject with the secret): expected the check to fail");
}

#[test]
fn a_card_edit_starts_from_the_stored_card_and_an_edit_of_another_type_is_refused() {
    let running =
        Running::start("write-card-edit", "", account_with_other_types(), &[DialogAnswer::Approve]);
    let renew = VaultCardChanges { exp_year: Some("2035".into()), ..VaultCardChanges::default() };

    written(running.call(&Request::VaultEditCard { item: "Visa".into(), changes: renew.clone() }));

    let Some(EditableItem::Card(sent)) = running.server.written_item("card-1") else {
        panic!("(written item): expected the card");
    };
    assert_eq!(sent.exp_year.as_deref(), Some("2035"));
    assert_eq!(sent.code.as_deref().map(String::as_str), Some("737"), "(code): kept");
    // Card changes on a login, login changes on a card: refused before a dialog.
    let error = refused(
        running.call(&Request::VaultEditCard { item: "login-1".into(), changes: renew }),
        ErrorCode::Failed,
        "wrong-type",
    );
    assert_eq!(
        error.message,
        "(vault edit \"GitHub\"): expected a card item | received: a login; edit it with \
         the options of its type"
    );
    let error = refused(running.call(&change_password("card-1")), ErrorCode::Failed, "not-a-login");
    assert!(error.message.contains("received: a card"), "received: {error:?}");
    assert_eq!(running.dialog.shown().len(), 1, "(refused edits): expected no dialog");
}

#[test]
fn a_write_names_a_folder_shows_it_in_the_dialog_and_refuses_one_the_vault_lacks() {
    let stored = EditableItem::Note(NoteItem { name: "Wifi".into(), ..NoteItem::default() });
    let running = Running::start(
        "write-folder",
        "",
        unlocked_account().with_content("note-1", &stored).with_folders(&["Home"]),
        &[DialogAnswer::Approve, DialogAnswer::Approve, DialogAnswer::Approve],
    );
    let to = |folder: &str| VaultNoteChanges {
        folder: Some(folder.into()),
        ..VaultNoteChanges::default()
    };
    let edit = |folder: &str| Request::VaultEditNote { item: "Wifi".into(), changes: to(folder) };

    written(running.call(&edit("Home")));
    let Some(EditableItem::Note(sent)) = running.server.written_item("note-1") else {
        panic!("(written item): expected the note");
    };
    assert_eq!(sent.folder_id.as_deref(), Some("Home"), "(moved note): folder id");
    assert_eq!(
        running.dialog.shown()[0].action,
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::SecureNote,
            new: false,
            changes: vec![prompt::LoginChange::Folder { folder: Some("Home".into()) }],
        }
    );

    // The folder the note is in already, and one the vault does not have: refused
    // before a dialog.
    let error = refused(running.call(&edit("Home")), ErrorCode::Failed, "nothing-to-change");
    assert!(error.message.contains("the folder the item is in"), "received: {error:?}");
    let error = refused(running.call(&edit("Nowhere")), ErrorCode::Failed, "invalid-folder");
    assert!(error.message.contains("(folder \"Nowhere\")"), "received: {error:?}");
    assert_eq!(running.dialog.shown().len(), 1, "(refused folders): expected no dialog");

    // An empty folder takes the note out of its folder.
    written(running.call(&edit("")));
    let Some(EditableItem::Note(sent)) = running.server.written_item("note-1") else {
        panic!("(written item): expected the note");
    };
    assert_eq!(sent.folder_id, None, "(note taken out of its folder)");
    assert_eq!(
        running.dialog.shown()[1].action,
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::SecureNote,
            new: false,
            changes: vec![prompt::LoginChange::Folder { folder: None }],
        }
    );

    // A new item goes in the folder named.
    let note =
        VaultNote { name: "Router".into(), folder: Some("Home".into()), ..VaultNote::default() };
    let created = written(running.call(&Request::VaultCreateNote { note }));
    let Some(EditableItem::Note(sent)) = running.server.written_item(&created.item_id) else {
        panic!("(written item): expected the new note");
    };
    assert_eq!(sent.folder_id.as_deref(), Some("Home"), "(new note): folder id");
}

/// #385: Bitwarden lets two folders share a name, and a write that takes the first
/// can put the item where the user did not mean. Every write that names a folder
/// (`vault add --folder`, `vault edit --folder`) is refused, before any dialog.
#[test]
fn a_write_naming_a_folder_two_share_is_refused_before_a_dialog_for_every_item_kind() {
    let stored = EditableItem::Note(NoteItem { name: "Wifi".into(), ..NoteItem::default() });
    let running = Running::start(
        "write-ambiguous-folder",
        "",
        unlocked_account().with_content("note-1", &stored).with_folders(&["Work", "Home", "Work"]),
        &[DialogAnswer::Approve],
    );
    let expected_message = "(folder \"Work\"): expected a name that one folder has | \
                            received: 2 folders with it";
    let note_edit = Request::VaultEditNote {
        item: "Wifi".into(),
        changes: VaultNoteChanges { folder: Some("Work".into()), ..VaultNoteChanges::default() },
    };
    let note_create = Request::VaultCreateNote {
        note: VaultNote {
            name: "Router".into(),
            folder: Some("Work".into()),
            ..VaultNote::default()
        },
    };
    let login_create = Request::VaultCreateLogin {
        login: VaultLogin {
            name: "Mail".into(),
            folder: Some("Work".into()),
            ..VaultLogin::default()
        },
    };
    for (what, request) in [
        ("vault edit --folder", note_edit),
        ("vault add (note) --folder", note_create),
        ("vault add (login) --folder", login_create),
    ] {
        let error = refused(running.call(&request), ErrorCode::Failed, "ambiguous-folder");
        assert!(
            error.message.contains(expected_message),
            "({what}): expected a message containing {expected_message:?} | received: \
             {:?}",
            error.message
        );
    }
    assert_eq!(running.dialog.shown().len(), 0, "(refused writes): expected no dialog");
    assert!(
        running.server.written_item("note-1").is_none(),
        "(refused edit): expected nothing written"
    );

    // The name only one folder has is still taken.
    let home = Request::VaultEditNote {
        item: "Wifi".into(),
        changes: VaultNoteChanges { folder: Some("Home".into()), ..VaultNoteChanges::default() },
    };
    written(running.call(&home));
}

#[test]
fn custom_fields_of_an_identity_are_set_reordered_and_audited_by_name_only() {
    let stored = EditableItem::Identity(Box::new(IdentityItem {
        name: "Ana".into(),
        fields: vec![
            CustomField::hidden("member id", Zeroizing::new("Q7X-41".into())),
            CustomField::text("team", "infra"),
        ],
        ..IdentityItem::default()
    }));
    let running = Running::start(
        "write-identity-fields",
        "",
        unlocked_account().with_content("identity-1", &stored),
        &[DialogAnswer::Approve],
    );
    let changes = VaultIdentityChanges {
        fields: vec![
            VaultCustomField {
                name: "member id".into(),
                value: SecretText::new("Z9W-88".into()),
                hidden: None,
                kind: None,
            },
            VaultCustomField::of_kind(
                "badge".into(),
                SecretText::new("true".into()),
                VaultFieldKind::Boolean,
            ),
        ],
        field_order: Some(vec!["badge".into(), "team".into(), "member id".into()]),
        ..VaultIdentityChanges::default()
    };

    written(running.call(&Request::VaultEditIdentity { item: "Ana".into(), changes }));

    assert_eq!(
        running.dialog.shown()[0].action,
        prompt::Action::SaveItem {
            kind: prompt::ItemKind::Identity,
            new: false,
            changes: vec![
                named("hidden field member id"),
                named("checkbox badge"),
                named("custom field order"),
            ],
        }
    );
    let Some(EditableItem::Identity(sent)) = running.server.written_item("identity-1") else {
        panic!("(written item): expected the identity");
    };
    assert_eq!(
        sent.fields,
        [
            CustomField::boolean("badge", true),
            CustomField::text("team", "infra"),
            CustomField::hidden("member id", Zeroizing::new("Z9W-88".into())),
        ],
        "(identity fields): expected the hidden one kept hidden, and the new order"
    );
    let audit = running.writes_audited();
    assert!(
        audit[0].contains(r#""purpose":"edit field_order, member id, badge""#),
        "received: {}",
        audit[0]
    );
    assert_no_secret_in_audit(&audit, &["Q7X-41", "Z9W-88"]);

    // An order that leaves a field out is refused before any dialog.
    let short = VaultIdentityChanges {
        field_order: Some(vec!["team".into()]),
        ..VaultIdentityChanges::default()
    };
    let error = refused(
        running.call(&Request::VaultEditIdentity { item: "Ana".into(), changes: short }),
        ErrorCode::Failed,
        "invalid-item",
    );
    assert!(error.message.contains("expected the names of the custom fields"), "{error:?}");
    assert_eq!(running.dialog.shown().len(), 1, "(misfit order): expected no dialog");
}

#[test]
fn a_trashed_item_is_listed_apart_restored_by_name_and_audited() {
    let running =
        Running::start("write-restore", "", account_with_other_types(), &[DialogAnswer::Approve]);
    let Response::VaultItems { items } =
        running.call(&Request::VaultTrashed { search: None, prompt: false })
    else {
        panic!("(vault-trashed): expected the items");
    };
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["Old wifi"]);
    assert!(listed_ids(&running).iter().all(|id| id != "note-1"));

    let written = written(running.call(&Request::VaultRestore { item: "old wifi".into() }));

    assert_eq!((written.item.as_str(), written.item_id.as_str()), ("Old wifi", "note-1"));
    assert_eq!(running.dialog.shown()[0].action, prompt::Action::RestoreItem);
    assert_eq!(running.server.writes(), ["restore note-1"]);
    assert!(listed_ids(&running).iter().any(|id| id == "note-1"));
    let audit = running.writes_audited();
    assert!(audit[0].contains(r#""purpose":"restore""#), "received: {}", audit[0]);
    // An item outside the trash is not found among the trashed ones.
    refused(
        running.call(&Request::VaultRestore { item: "GitHub".into() }),
        ErrorCode::Failed,
        "unknown-item",
    );
    assert_eq!(running.dialog.shown().len(), 1, "(unknown item): expected no dialog");
}

/// The ids `vault-items` lists.
fn listed_ids(running: &Running) -> Vec<String> {
    let Response::VaultItems { items } =
        running.call(&Request::VaultItems { search: None, prompt: false })
    else {
        panic!("(vault-items): expected the items");
    };
    items.into_iter().map(|item| item.id).collect()
}

/// The listed item of `id`, as `vault-items` gives it.
fn listed(running: &Running, id: &str) -> chaveiro_proto::VaultItem {
    let Response::VaultItems { items } =
        running.call(&Request::VaultItems { search: None, prompt: false })
    else {
        panic!("(vault-items): expected the items");
    };
    items
        .into_iter()
        .find(|item| item.id == id)
        .unwrap_or_else(|| panic!("(vault-items): expected an item of id {id:?} | received: none"))
}

#[test]
fn the_listing_says_up_front_what_an_edit_or_a_trash_would_refuse() {
    let organization = VaultItem {
        organization_id: Some("org-1".into()),
        organization: Some("Acme".into()),
        edit_refusal: Some("(vault write): expected a personal item".into()),
        trash_refusal: Some("(vault write): expected a personal item".into()),
        ..login_item("team-1", "Team login")
    };
    let account = unlocked_account().with_item_of(organization, &[]);
    let running = Running::start("write-listed-refusals", "", account, &[]);

    // A login the account writes is refused nothing.
    let writable = listed(&running, "login-1");
    assert_eq!((writable.edit_refusal, writable.trash_refusal), (None, None));
    // An item the account refuses, and an SSH key item, which an account only moves
    // to the trash: each listed reason is the message of the write it stands for,
    // for the SSH key the edit of its own type.
    let rename_key = Request::VaultEditSshKey {
        item: "item-1".into(),
        changes: VaultSshKeyChanges {
            name: Some("renamed".into()),
            ..VaultSshKeyChanges::default()
        },
    };
    for (id, edit, trash) in
        [("team-1", change_password("team-1"), Some("refused")), ("item-1", rename_key, None)]
    {
        let item = listed(&running, id);
        let edit_error = refused(running.call(&edit), ErrorCode::Failed, "refused");
        if id == "item-1" {
            assert!(
                edit_error.message.contains("received: a type 5 item"),
                "(SSH key edit on an account): expected the account's refusal | \
                 received: {}",
                edit_error.message
            );
        }
        assert_eq!(item.edit_refusal.as_deref(), Some(edit_error.message.as_str()), "({id})");
        match trash {
            Some(reason) => {
                let trash_error = refused(
                    running.call(&Request::VaultTrash { item: id.into() }),
                    ErrorCode::Failed,
                    reason,
                );
                assert_eq!(
                    item.trash_refusal.as_deref(),
                    Some(trash_error.message.as_str()),
                    "({id})"
                );
            }
            None => {
                assert_eq!(item.trash_refusal, None, "({id}): expected a trash allowed")
            }
        }
    }
    assert!(running.dialog.shown().is_empty(), "(refused writes): expected no dialog");
}

#[test]
fn the_listed_edit_refusal_of_a_card_is_the_card_edit_s() {
    let team_card = VaultItem {
        item_type: ItemType::Card,
        subtitle: Some("Visa, *1111".into()),
        username: None,
        organization_id: Some("org-1".into()),
        organization: Some("Acme".into()),
        edit_refusal: Some("(vault write): expected a personal item".into()),
        ..login_item("team-card", "Team card")
    };
    let account = account_with_other_types().with_item_of(team_card, &[]);
    let running = Running::start("write-listed-card-refusals", "", account, &[]);
    let renew = VaultCardChanges { exp_year: Some("2035".into()), ..VaultCardChanges::default() };

    // A card the account writes: its own edit is refused nothing, though a login's
    // would be.
    let personal = listed(&running, "card-1");
    assert_eq!(personal.edit_refusal, None, "(card-1): expected an edit allowed");
    // A card of an organization: the listed reason is the card edit's message.
    let edit_error = refused(
        running.call(&Request::VaultEditCard { item: "team-card".into(), changes: renew }),
        ErrorCode::Failed,
        "refused",
    );
    assert_eq!(
        listed(&running, "team-card").edit_refusal.as_deref(),
        Some(edit_error.message.as_str()),
        "(team-card)"
    );
    assert!(running.dialog.shown().is_empty(), "(refused edit): expected no dialog");
}

#[test]
fn a_new_checkbox_is_written_as_one_and_named_so_in_the_dialog() {
    let running =
        Running::start("write-checkbox", "", unlocked_account(), &[DialogAnswer::Approve]);
    let request = Request::VaultCreateLogin {
        login: VaultLogin {
            name: "Mail".into(),
            fields: vec![of_kind("admin", "true", VaultFieldKind::Boolean)],
            ..VaultLogin::default()
        },
    };

    written(running.call(&request));

    assert_eq!(
        running.dialog.shown()[0].action,
        prompt::Action::SaveLogin { new: true, changes: vec![named("checkbox admin")] }
    );
    let sent = running.server.written_login("new-login-1").unwrap();
    assert_eq!(sent.fields, [CustomField::boolean("admin", true)]);
}

#[test]
fn a_write_from_the_daemons_own_window_is_asked_about_once() {
    let running = Running::start("write-window", "", unlocked_account(), &[DialogAnswer::Approve]);

    written(running.call_as(&change_password("login-1"), true));

    let shown = running.dialog.shown();
    assert_eq!(shown.len(), 1, "(write from the window): expected one dialog");
    assert_eq!(shown[0].ask, prompt::Ask::Confirm);
    assert_eq!(running.server.writes(), ["update login-1"]);
}

#[test]
fn a_conflict_is_audited_as_failed_and_tells_the_user_to_sync() {
    let running =
        Running::start("write-conflict", "", unlocked_account(), &[DialogAnswer::Approve]);
    running.server.answer_writes_with_a_conflict();

    let error = refused(running.call(&change_password("login-1")), ErrorCode::Failed, "conflict");

    assert!(error.message.contains("`chaveiro vault sync`"), "received: {error:?}");
    let audit = running.writes_audited();
    assert!(audit[0].contains(r#""outcome":"failed""#), "received: {}", audit[0]);
    assert!(audit[0].contains(r#""reason":"conflict""#), "received: {}", audit[0]);
}

#[test]
fn a_generated_password_needs_no_vault_and_no_dialog() {
    let running = Running::start("write-generate", "", FakeVaultAccount::logged_out(), &[]);
    let rules = PasswordRules { length: 24, ..PasswordRules::default() };
    let Response::GeneratedPassword { password } =
        running.call(&Request::VaultGeneratePassword { rules })
    else {
        panic!("(response): expected a generated password");
    };
    assert_eq!(password.expose().len(), 24);
    assert!(running.dialog.shown().is_empty());
}
