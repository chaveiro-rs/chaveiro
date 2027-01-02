// SPDX-License-Identifier: GPL-3.0-or-later

//! #211: a move writes the target first, reads it back, and only then trashes the source.

use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use chaveiro_core::policy::KeyPolicy;
use chaveiro_kdbx::CompositeKey;
use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestField, TestGroup, database_xml};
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
use crate::test_support::freed_memory::unwiped_copies_freed;
use crate::test_support::{DialogAnswer, ScriptedDialog, client_caller};
use crate::vault::keepass::{KeePassAccount, KeePassLocation};
use crate::vault::move_item::vaults_to_sync;
use crate::vault::tests::{FakeVaultAccount, FakeVaultServer, MASTER_PASSWORD, fixture};
use crate::vault::{
    EditableItem, ItemExtras, SyncError, VaultAccount, VaultWriting, WriteError, Written,
};

mod merging;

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

/// The login's hidden field. Tests look for it in the audit log and the dialog, so it
/// must not be text that turns up there by chance: a PIN of hex digits alone, such as
/// `2468`, matched the audit's hash chain about once in a few hundred runs.
const HIDDEN_PIN: &str = "pin-2468";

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
            value: CustomValue::Hidden(Some(Zeroizing::new(HIDDEN_PIN.into()))),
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
    /// The servers of the fake accounts, by vault.
    servers: BTreeMap<String, Arc<FakeVaultServer>>,
    /// How many vaults were unlocked at the start, each with a dialog.
    unlocked: usize,
}

impl Moving {
    /// Starts the daemon over fake accounts; the dialog answers the unlocks, then `answers`.
    fn start(
        label: &str,
        config: &str,
        accounts: Vec<(&str, FakeVaultAccount)>,
        answers: &[DialogAnswer],
    ) -> Self {
        let mut servers = BTreeMap::new();
        let mut boxed: Vec<(&str, Box<dyn VaultAccount>)> = Vec::new();
        for (name, account) in accounts {
            servers.insert(name.to_owned(), account.server());
            boxed.push((name, Box::new(account)));
        }
        let moving = Self { servers, ..Self::start_over(label, config, boxed, answers) };
        // Each unlock starts a sync in the background. Tests that count fetches to time a
        // change need it answered first, so the next fetch is the move's own.
        let deadline = Instant::now() + Duration::from_secs(10);
        for (name, server) in &moving.servers {
            while server.syncs_started() == 0 || server.fetches() < server.syncs_started() {
                assert!(
                    Instant::now() < deadline,
                    "(vault {name} after its unlock): expected its sync answered | received: \
                     {} started, {} answered",
                    server.syncs_started(),
                    server.fetches()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        moving
    }

    /// Starts the daemon over any accounts, each unlocked with [`MASTER_PASSWORD`].
    fn start_over(
        label: &str,
        config: &str,
        accounts: Vec<(&str, Box<dyn VaultAccount>)>,
        answers: &[DialogAnswer],
    ) -> Self {
        let sandbox = Sandbox::new(label, config);
        let mut script = vec![DialogAnswer::Secret(MASTER_PASSWORD); accounts.len()];
        script.extend_from_slice(answers);
        let dialog = ScriptedDialog::answering(&script);
        let names: Vec<String> = accounts.iter().map(|(name, _)| (*name).to_owned()).collect();
        let named: BTreeMap<String, Box<dyn VaultAccount>> =
            accounts.into_iter().map(|(name, account)| (name.to_owned(), account)).collect();
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            named_vault_accounts: named,
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let moving =
            Self { daemon, sandbox, dialog, servers: BTreeMap::new(), unlocked: names.len() };
        for name in &names {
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
        self.call(
            from,
            &Request::VaultMove {
                item: item.to_owned(),
                to: to.to_owned(),
                into: None,
                picks: Vec::new(),
            },
        )
    }

    fn call(&self, vault: &str, request: &Request) -> Response {
        let requester = Requester::default();
        let caller = Caller { vault: Some(vault), ..client_caller(&requester) };
        crate::control::respond(self.daemon.state(), request, &caller)
    }

    /// What `request` answers when the vault `locked` is locked while the next sync of the
    /// vault `syncing` is on the network.
    fn locking_during_a_sync<T>(
        &self,
        locked: &str,
        syncing: &str,
        request: impl FnOnce() -> T,
    ) -> T {
        let service = Arc::clone(&self.daemon.state().vault_for(Some(locked)).unwrap().service);
        let server = self.server(syncing);
        let synced = server.syncs_started();
        std::thread::scope(|scope| {
            let (held, network_held) = mpsc::channel();
            let locking = scope.spawn(move || {
                let _network = server.hold_the_network();
                held.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(30);
                while server.syncs_started() == synced && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                service.lock("test")
            });
            network_held.recv().unwrap();
            let answer = request();
            let locked_now = locking.join().unwrap();
            assert!(locked_now, "(lock of {locked} during a sync): expected it unlocked before");
            answer
        })
    }

    fn server(&self, vault: &str) -> Arc<FakeVaultServer> {
        Arc::clone(&self.servers[vault])
    }

    /// The dialogs of the test, after the unlocks.
    fn shown(&self) -> Vec<prompt::PromptRequest> {
        self.dialog.shown().into_iter().skip(self.unlocked).collect()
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
    let prompt::Action::MoveItem { from, to, into, changes, left_behind, deletes_for_good, looser } =
        &shown[0].action
    else {
        panic!("(dialog): expected a move | received: {:?}", shown[0].action);
    };
    assert_eq!((from.as_str(), to.as_str()), ("home", "work"));
    assert_eq!(into, &None, "(dialog): expected a new item, not a merge");
    assert!(left_behind.is_empty() && !deletes_for_good && !looser);
    let words = format!("{changes:?}");
    for expected in ["octo", "https://github.com", "password", "TOTP", "notes", "hidden field pin"]
    {
        assert!(words.contains(expected), "(dialog): expected {expected:?} | received: {words}");
    }
    for secret in [PASSWORD, "JBSWY3DPEHPK3PXP", HIDDEN_PIN, "recovery codes"] {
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
    for secret in [PASSWORD, "JBSWY3DPEHPK3PXP", HIDDEN_PIN, "recovery codes"] {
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

/// A client tells the user to sync these, and syncing the other vault changes nothing.
#[test]
fn the_vaults_to_sync_are_those_whose_sync_failed() {
    let write = |problem: Option<&str>| Written {
        item_id: "a1".into(),
        sync_problem: problem.map(str::to_owned),
    };
    for (target, source, expected) in [
        (None, None, &[][..]),
        (Some("offline"), None, &["work"]),
        (None, Some("offline"), &["home"]),
        (Some("offline"), Some("offline"), &["work", "home"]),
    ] {
        let found = vaults_to_sync([("work", &write(target)), ("home", &write(source))]);
        assert_eq!(found, expected, "(target {target:?}, source {source:?}): vaults to sync");
    }
}

#[test]
fn a_move_whose_original_was_trashed_offline_names_the_vault_it_left() {
    let moving = Moving::two(
        "move-source-sync-fails",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    moving
        .server("home")
        .fail_syncs_after_writes_with(SyncError::Unavailable("(sync): offline".into()));
    let answer = moved(moving.move_item("home", "GitHub", "work"));
    assert_eq!(answer.sync_problem.as_deref(), Some("(sync): offline"));
    assert_eq!(answer.sync_problem_vaults, ["home"]);
}

#[test]
fn a_trash_of_the_original_with_an_unknown_outcome_does_not_say_where_it_is() {
    let moving = Moving::two(
        "move-trash-unknown",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    moving.server("home").fail_writes_with(Some(WriteError::OutcomeUnknown(
        "(vault write): expected an answer | received: none".into(),
    )));
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("source-not-removed"));
    assert!(
        error.message.contains("may or may not still be in vault \"home\"")
            && error.message.contains("chaveiro vault sync --vault home")
            && !error.message.contains("in both vaults now"),
        "(trash unknown): received: {}",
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
fn an_organization_item_does_not_move_though_it_may_be_edited_and_trashed() {
    let home = home_with_github().with_organization("login-1");
    let moving = Moving::two("move-shared", home, FakeVaultAccount::locked(), &[]);

    let error = refused(moving.move_item("home", "GitHub", "work"));

    assert!(
        error.message.contains("received: an item of organization Acme"),
        "(move of a shared item): expected a refusal naming it | received: {}",
        error.message
    );
    assert!(moving.shown().is_empty(), "(dialog): expected none");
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

/// An item of the home vault that sits in the folder "Work".
fn home_with_github_in_work() -> FakeVaultAccount {
    let in_work = LoginItem { folder_id: Some("Work".into()), ..github() };
    FakeVaultAccount::locked()
        .with_folders(&["Work"])
        .with_content("login-1", &EditableItem::Login(in_work))
}

/// #385: the item's folder is looked up in the target by its name, and the first of two
/// folders that share it is no answer.
#[test]
fn a_move_into_a_vault_with_two_folders_of_the_items_folder_name_is_refused_before_a_dialog() {
    let work = FakeVaultAccount::locked().with_folders(&["Work", "Home", "Work"]);
    let moving = Moving::two("move-ambiguous-folder", home_with_github_in_work(), work, &[]);
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("ambiguous-folder"), "(error): {error:?}");
    assert!(
        error.message.contains(
            "(folder \"Work\"): expected a name that one folder has | received: 2 folders with it"
        ) && error.message.contains("vault \"work\""),
        "(message): expected the folder, the count and the target vault | received: {}",
        error.message
    );
    assert!(moving.shown().is_empty(), "(dialog): expected none");
    assert!(
        moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty(),
        "(writes): expected nothing written to either vault"
    );
}

#[test]
fn a_move_into_a_vault_with_one_folder_of_the_items_folder_name_puts_it_there() {
    let work = FakeVaultAccount::locked().with_folders(&["Work", "Home"]);
    let moving = Moving::two(
        "move-unambiguous-folder",
        home_with_github_in_work(),
        work,
        &[DialogAnswer::Approve],
    );
    let answer = moved(moving.move_item("home", "GitHub", "work"));
    let Some(EditableItem::Login(written)) = moving.server("work").written_item(&answer.to_id)
    else {
        panic!("(work): expected the moved login");
    };
    assert_eq!(written.folder_id.as_deref(), Some("Work"), "(moved login): folder id");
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

    // An entry naming the key by its fingerprint, worked out from the public key.
    let public =
        chaveiro_ssh::key::PublicKeyInfo::from_openssh_line(&fixture("id_ed25519_plain.pub"))
            .unwrap();
    let config = format!(
        "{VAULTS}\n[keys.deploy]\nsource = \"vault\"\nvault = \"home\"\nfingerprint = \"{}\"\n",
        public.fingerprint
    );
    let home = FakeVaultAccount::locked().with_key("key-1", "deploy", KeyPolicy::vault_default());
    let moving = Moving::start(
        "move-named-key-fingerprint",
        &config,
        vec![("home", home), ("work", FakeVaultAccount::locked())],
        &[],
    );
    let error = refused(moving.move_item("home", "deploy", "work"));
    assert_eq!(error.reason.as_deref(), Some("named-by-entry"), "(fingerprint): {}", error.message);
}

/// A KeePass database under [`MASTER_PASSWORD`] at `path`, without a recycle bin, holding
/// `entries` in its root group.
fn keepass_database(path: &std::path::Path, entries: Vec<TestEntry>) {
    keepass_database_in(path, entries, false);
}

/// The recycle bin's group, in a database made with one.
const RECYCLE_BIN: [u8; 16] = [2; 16];

/// [`keepass_database`], with a recycle bin when `recycle_bin` is set.
fn keepass_database_in(path: &std::path::Path, entries: Vec<TestEntry>, recycle_bin: bool) {
    let writer = Kdbx4Writer::new();
    let bin = TestGroup {
        uuid: RECYCLE_BIN,
        name: "Recycle Bin".into(),
        entries: Vec::new(),
        groups: Vec::new(),
    };
    let groups = if recycle_bin { vec![bin] } else { Vec::new() };
    let root = TestGroup { uuid: [1; 16], name: "Root".into(), entries, groups };
    let xml =
        database_xml("Moved", recycle_bin.then_some(RECYCLE_BIN), &root, &mut writer.protector());
    let key = CompositeKey::new(Some(MASTER_PASSWORD), None).unwrap();
    fs::write(path, writer.write(&key, &xml)).unwrap();
}

/// An account over the database at `path`, its cache beside it, not unlocked.
fn keepass_account(path: &std::path::Path) -> KeePassAccount {
    let location =
        KeePassLocation { database: path.to_owned(), key_file: None, accept_weak_kdf: true };
    KeePassAccount::open(location, &path.with_extension("cache"))
}

#[test]
fn an_entry_moves_between_two_real_databases_and_leaves_no_unwiped_copy_of_its_secrets() {
    let scratch = crate::test_support::ScratchDirectory::created("move-keepass-files");
    let (personal, work) = (scratch.path().join("personal.kdbx"), scratch.path().join("work.kdbx"));
    let mut entry = TestEntry::login(7, "GitHub", "octo", PASSWORD);
    entry.fields.push(TestField {
        key: "URL".into(),
        value: "https://github.com".into(),
        protected: false,
    });
    entry.fields.push(TestField { key: "PIN".into(), value: "2468".into(), protected: true });
    keepass_database(&personal, vec![entry]);
    keepass_database(&work, Vec::new());
    let path_of = |path: &std::path::Path| path.to_string_lossy().replace('\\', "/");
    let config = format!(
        "[vaults.personal]\nkind = \"keepass\"\npath = \"{}\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n\n[vaults.work]\nkind = \"keepass\"\npath = \"{}\"\n\
         lock_after = \"never\"\ncli_gate = \"confirm\"\n",
        path_of(&personal),
        path_of(&work)
    );
    let accounts: Vec<(&str, Box<dyn VaultAccount>)> = vec![
        ("personal", Box::new(keepass_account(&personal))),
        ("work", Box::new(keepass_account(&work))),
    ];
    let moving = Moving::start_over("move-keepass", &config, accounts, &[DialogAnswer::Approve]);

    // The whole move, from the request to the answer, on this thread: every copy of the
    // password it frees is wiped first.
    let mut answer = None;
    let freed = unwiped_copies_freed(PASSWORD.as_bytes(), || {
        answer = Some(moving.move_item("personal", "GitHub", "work"));
    });
    let answer = moved(answer.unwrap());
    assert_eq!(
        freed, 0,
        "(move between databases): expected no unwiped copy of the password freed | received: {freed}"
    );
    assert!(answer.deleted_for_good, "(personal, no recycle bin): expected the original deleted");
    let prompt::Action::MoveItem { deletes_for_good, .. } = &moving.shown()[0].action else {
        panic!("(dialog): expected a move");
    };
    assert!(deletes_for_good, "(dialog): expected it to say the original is deleted for good");
    drop(moving);

    // Both files, read cold.
    let mut reopened_work = keepass_account(&work);
    reopened_work.unlock(MASTER_PASSWORD).unwrap();
    let items = reopened_work.items().unwrap();
    let moved_item = items
        .iter()
        .find(|item| item.name == "GitHub")
        .unwrap_or_else(|| panic!("(work.kdbx reopened): expected GitHub | received: {items:?}"));
    assert_eq!(moved_item.id, answer.to_id);
    let EditableItem::Login(login) = reopened_work.editable_item(&moved_item.id).unwrap() else {
        panic!("(work.kdbx reopened): expected a login");
    };
    assert_eq!(login.username.as_deref(), Some("octo"));
    assert_eq!(login.password.as_deref().map(String::as_str), Some(PASSWORD));
    assert_eq!(login.uris.first().and_then(|uri| uri.uri.as_deref()), Some("https://github.com"));
    let pin = login.fields.iter().find(|field| field.name.as_deref() == Some("PIN"));
    assert!(
        matches!(pin.map(|field| &field.value), Some(CustomValue::Hidden(Some(value))) if value.as_str() == "2468"),
        "(work.kdbx reopened): expected the hidden PIN | received: {pin:?}"
    );
    let mut reopened_personal = keepass_account(&personal);
    reopened_personal.unlock(MASTER_PASSWORD).unwrap();
    let left = reopened_personal.items().unwrap();
    assert!(left.is_empty(), "(personal.kdbx reopened): expected no item | received: {left:?}");
}

/// Two real databases, `personal` holding `entries` and `work` empty, in a daemon that
/// asks through a dialog answering `answers`; returns the scratch directory too.
fn two_databases(
    label: &str,
    entries: Vec<TestEntry>,
    answers: &[DialogAnswer],
) -> (crate::test_support::ScratchDirectory, Moving, std::path::PathBuf, std::path::PathBuf) {
    two_databases_in(label, entries, answers, false)
}

/// [`two_databases`], `personal` with a recycle bin when `recycle_bin` is set.
fn two_databases_in(
    label: &str,
    entries: Vec<TestEntry>,
    answers: &[DialogAnswer],
    recycle_bin: bool,
) -> (crate::test_support::ScratchDirectory, Moving, std::path::PathBuf, std::path::PathBuf) {
    let scratch = crate::test_support::ScratchDirectory::created(label);
    let (personal, work) = (scratch.path().join("personal.kdbx"), scratch.path().join("work.kdbx"));
    keepass_database_in(&personal, entries, recycle_bin);
    keepass_database(&work, Vec::new());
    let path_of = |path: &std::path::Path| path.to_string_lossy().replace('\\', "/");
    let config = format!(
        "[vaults.personal]\nkind = \"keepass\"\npath = \"{}\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n\n[vaults.work]\nkind = \"keepass\"\npath = \"{}\"\n\
         lock_after = \"never\"\ncli_gate = \"confirm\"\n",
        path_of(&personal),
        path_of(&work)
    );
    let accounts: Vec<(&str, Box<dyn VaultAccount>)> = vec![
        ("personal", Box::new(keepass_account(&personal))),
        ("work", Box::new(keepass_account(&work))),
    ];
    let moving = Moving::start_over(label, &config, accounts, answers);
    (scratch, moving, personal, work)
}

/// The seeds of RFC 6238 appendix B (SHA-1 and SHA-256) in base32, and the eight-digit code
/// each gives at 59 seconds, which the moved TOTP is compared with.
const RFC_SHA1_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC_SHA256_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const RFC_SHA1_CODE_AT_59: &str = "94287082";
/// The SHA-1 seed as KeePass 2's other strings hold it: the text it is, in hex and in base64.
const RFC_SHA1_TEXT: &str = "12345678901234567890";
const RFC_SHA1_HEX: &str = "3132333435363738393031323334353637383930";
const RFC_SHA1_BASE64: &str = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=";
const RFC_SHA256_CODE_AT_59: &str = "46119246";

#[test]
fn a_totp_in_the_strings_of_another_program_moves_with_the_same_codes() {
    let field = |key: &str, value: &str| TestField {
        key: key.into(),
        value: value.into(),
        protected: true,
    };
    let sha256_uri = format!("otpauth://totp/x?secret={RFC_SHA256_SEED}&digits=8&algorithm=SHA256");
    let layouts = [
        (
            "KeeWeb",
            vec![field("TimeOtp-Secret-Base32", RFC_SHA1_SEED), field("TimeOtp-Length", "8")],
            RFC_SHA1_CODE_AT_59,
        ),
        (
            "legacy",
            vec![field("TOTP Seed", RFC_SHA1_SEED), field("TOTP Settings", "30;8")],
            RFC_SHA1_CODE_AT_59,
        ),
        // The other seeds KeePass 2 reads: the SHA-1 seed as text, hex and base64.
        (
            "KeePass 2 UTF-8 seed",
            vec![field("TimeOtp-Secret", RFC_SHA1_TEXT), field("TimeOtp-Length", "8")],
            RFC_SHA1_CODE_AT_59,
        ),
        (
            "KeePass 2 hex seed",
            vec![field("TimeOtp-Secret-Hex", RFC_SHA1_HEX), field("TimeOtp-Length", "8")],
            RFC_SHA1_CODE_AT_59,
        ),
        (
            "KeePass 2 base64 seed",
            vec![field("TimeOtp-Secret-Base64", RFC_SHA1_BASE64), field("TimeOtp-Length", "8")],
            RFC_SHA1_CODE_AT_59,
        ),
        (
            // Two encodings of one seed: both go, one TOTP arrives.
            "KeePass 2 hex seed beside the same in base32",
            vec![
                field("TimeOtp-Secret-Hex", RFC_SHA1_HEX),
                field("TimeOtp-Secret-Base32", RFC_SHA1_SEED),
                field("TimeOtp-Length", "8"),
            ],
            RFC_SHA1_CODE_AT_59,
        ),
        (
            "KeeOtp",
            vec![field("otp", &format!("key={RFC_SHA256_SEED}&size=8&otpHashMode=Sha256"))],
            RFC_SHA256_CODE_AT_59,
        ),
        (
            // KeePass 2's strings say what `otp` says: both go, one TOTP arrives.
            "otp with KeePass 2's strings",
            vec![
                field("otp", &sha256_uri),
                field("TimeOtp-Secret-Base32", RFC_SHA256_SEED),
                field("TimeOtp-Algorithm", "HMAC-SHA-256"),
                field("TimeOtp-Length", "8"),
            ],
            RFC_SHA256_CODE_AT_59,
        ),
    ];
    for (layout, fields, expected) in layouts {
        let mut entry = TestEntry::login(9, "Bank", "ana", PASSWORD);
        entry.fields.extend(fields);
        let (_scratch, moving, _personal, work) =
            two_databases(&format!("move-totp-{layout}"), vec![entry], &[DialogAnswer::Approve]);
        let answer = moved(moving.move_item("personal", "Bank", "work"));
        drop(moving);

        let mut reopened_work = keepass_account(&work);
        reopened_work.unlock(MASTER_PASSWORD).unwrap();
        let EditableItem::Login(login) = reopened_work.editable_item(&answer.to_id).unwrap() else {
            panic!("({layout}): expected a login in work.kdbx");
        };
        let value = login
            .totp
            .as_deref()
            .unwrap_or_else(|| panic!("({layout}): expected the TOTP to arrive | received: none"));
        let code = chaveiro_totp::Totp::parse(value).unwrap().generate(59);
        assert_eq!(code.as_str(), expected, "({layout}): code at 59 s of the moved TOTP");
        // What KeePassXC would show for the new entry is the same.
        let shown = chaveiro_vault::model::SecretField::Totp;
        let code = reopened_work.reveal(&answer.to_id, shown, 59).unwrap().unwrap();
        assert_eq!(code.value.as_str(), expected, "({layout}): the code shown for the new entry");
    }
}

#[test]
fn a_totp_the_edit_cannot_stand_for_is_refused_and_both_databases_stay_as_they_were() {
    let field = |key: &str, value: &str| TestField {
        key: key.into(),
        value: value.into(),
        protected: true,
    };
    let layouts = [
        // KeePass 2's seed is not hex, so no code is read from it.
        ("bad hex seed", vec![field("TimeOtp-Secret-Hex", "zz")], "TimeOtp-Secret-Hex"),
        // A second seed that differs: KeePass 2 reads the hex one, and the other would be lost.
        (
            "two seeds",
            vec![
                field("TimeOtp-Secret-Hex", RFC_SHA1_HEX),
                field("TimeOtp-Secret-Base32", RFC_SHA256_SEED),
            ],
            "TimeOtp-Secret-Base32",
        ),
        // A step KeePassXC would cut short: no program shows the same code.
        (
            "long step",
            vec![field("otp", &format!("otpauth://totp/x?secret={RFC_SHA1_SEED}&period=100000"))],
            "\"otp\"",
        ),
        // More than eight digits: KeePass 2 shows no code.
        (
            "nine digits",
            vec![field("TimeOtp-Secret-Base32", RFC_SHA1_SEED), field("TimeOtp-Length", "9")],
            "TimeOtp-Length",
        ),
        // A base32 seed with a space in it: KeePass 2 shows no code.
        (
            "spaced base32 seed",
            vec![field("TimeOtp-Secret-Base32", "GEZDGNBV GY3TQOJQ")],
            "TimeOtp-Secret-Base32",
        ),
        // A counter-based code has no clock to follow.
        ("KeeOtp counter", vec![field("otp", &format!("key={RFC_SHA1_SEED}&type=Hotp"))], "otp"),
        // Two definitions, two codes: one would be lost.
        (
            "settings beside another otp",
            vec![
                field("TOTP Seed", RFC_SHA1_SEED),
                field("TOTP Settings", "30;8"),
                field("otp", &format!("otpauth://totp/x?secret={RFC_SHA256_SEED}")),
            ],
            "\"otp\"",
        ),
    ];
    for (layout, fields, named) in layouts {
        let mut entry = TestEntry::login(9, "Bank", "ana", PASSWORD);
        entry.fields.extend(fields);
        let (_scratch, moving, personal, work) =
            two_databases(&format!("move-totp-{layout}"), vec![entry], &[DialogAnswer::Approve]);
        let (personal_before, work_before) =
            (fs::read(&personal).unwrap(), fs::read(&work).unwrap());
        let error = refused(moving.move_item("personal", "Bank", "work"));
        assert_eq!(error.reason.as_deref(), Some("not-carried"), "({layout}): {}", error.message);
        assert!(
            error.message.contains(named),
            "({layout}): expected {named} named | received: {}",
            error.message
        );
        assert!(moving.shown().is_empty(), "({layout}): expected no dialog");
        assert_eq!(fs::read(&personal).unwrap(), personal_before, "({layout}): personal changed");
        assert_eq!(fs::read(&work).unwrap(), work_before, "({layout}): work changed");
    }
}

#[test]
fn a_string_the_read_of_an_entry_skips_is_refused_and_both_databases_stay_as_they_were() {
    let field = |key: &str, value: &str, protected: bool| TestField {
        key: key.into(),
        value: value.into(),
        protected,
    };
    // An entry of each type, empty but for its title, with `marker` as its type.
    let typed = |marker: Option<&str>, strings: Vec<TestField>| {
        let mut entry = TestEntry::login(9, "Item", "", "");
        entry.fields.extend(marker.map(|marker| field("chaveiro.type", marker, false)));
        entry.fields.extend(strings);
        entry
    };
    let otp = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
    let cases = [
        (
            "card with a PIN in Password",
            typed(
                Some("card"),
                vec![
                    field("Card number", "4111111111111111", true),
                    field("Password", "1234", true),
                ],
            ),
            "\"Password\"",
        ),
        (
            "card with a URL",
            typed(Some("card"), vec![field("URL", "https://bank.example", false)]),
            "\"URL\"",
        ),
        ("card with a TOTP", typed(Some("card"), vec![field("otp", otp, true)]), "\"otp\""),
        (
            "identity with a URL",
            typed(
                Some("identity"),
                vec![field("First name", "Ana", false), field("URL", "https://gov.example", false)],
            ),
            "\"URL\"",
        ),
        (
            "login with a KeePass 2 TOTP that differs from otp",
            typed(
                None,
                vec![
                    field("otp", otp, true),
                    field("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQ", true),
                ],
            ),
            "TimeOtp-Secret-Base32",
        ),
        (
            "login with a passkey",
            typed(None, vec![field("KPEX_PASSKEY_PRIVATE_KEY_PEM", "pem", true)]),
            "passkey",
        ),
    ];
    for (case, entry, named) in cases {
        let label = format!("move-unread-{}", case.replace(' ', "-"));
        let (_scratch, moving, personal, work) =
            two_databases(&label, vec![entry], &[DialogAnswer::Approve]);
        let (personal_before, work_before) =
            (fs::read(&personal).unwrap(), fs::read(&work).unwrap());
        let error = refused(moving.move_item("personal", "Item", "work"));
        assert_eq!(error.reason.as_deref(), Some("not-carried"), "({case}): {}", error.message);
        assert!(
            error.message.contains(named),
            "({case}): expected {named} named | received: {}",
            error.message
        );
        assert!(moving.shown().is_empty(), "({case}): expected no dialog");
        assert_eq!(fs::read(&personal).unwrap(), personal_before, "({case}): personal changed");
        assert_eq!(fs::read(&work).unwrap(), work_before, "({case}): work changed");
    }
}

#[test]
fn empty_values_count_the_same_on_both_sides() {
    use chaveiro_vault::model::{ItemType, LoginUri, SecretField};

    use super::{Unread, unread_part};

    // An account that stores empty strings: the listing says the login holds a password
    // and a TOTP, and a blank URI, and the read gives them back empty.
    let listed = crate::vault::VaultItem {
        item_type: ItemType::Login,
        stored_secrets: vec![SecretField::Password, SecretField::Totp],
        username: Some(String::new()),
        uris: vec![String::new()],
        custom_fields: Vec::new(),
        ..crate::vault::tests::login_item("id-1", "Blank")
    };
    let read = EditableItem::Login(LoginItem {
        name: "Blank".into(),
        password: Some(Zeroizing::new(String::new())),
        totp: Some(Zeroizing::new(String::new())),
        uris: vec![LoginUri::new("")],
        ..LoginItem::default()
    });
    assert_eq!(unread_part(&listed, &read), Unread::Nothing, "(empty on both sides)");
    // A read that holds more than the listing loses nothing.
    let bare = crate::vault::VaultItem { stored_secrets: Vec::new(), uris: Vec::new(), ..listed };
    assert_eq!(unread_part(&bare, &read), Unread::Nothing, "(more in the read)");
}

#[test]
fn an_item_the_server_changed_since_the_copy_is_kept_and_both_are_named() {
    let moving = Moving::two(
        "move-revision-changed",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    // The next fetch of home is the sync before the trash: the item changed on the server
    // in a part no read shows, so only its revision says so.
    let server = moving.server("home");
    server.change_revision_at_fetch(server.fetches() + 1);
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("source-changed"), "{}", error.message);
    assert!(
        error.message.contains("revision is Some(\"r2\")")
            && error.message.contains("the item is in both vaults now"),
        "(revision changed): expected the revision and both vaults named | received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
    assert_eq!(moving.server("work").writes().len(), 1, "(work): expected the copy");
}

/// Regression: the lock was told as a change of the original, and the audit log said
/// `source-changed`.
#[test]
fn a_source_locked_during_the_sync_before_its_trash_is_not_told_as_changed() {
    let moving = Moving::two(
        "move-source-locked-in-sync",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    let error = moving.locking_during_a_sync("home", "home", || {
        refused(moving.move_item("home", "GitHub", "work"))
    });
    assert_eq!(error.reason.as_deref(), Some("source-not-removed"), "{}", error.message);
    assert!(
        error.message.contains("expected an unlocked vault | received: locked")
            && error.message.contains("the item is in both vaults now")
            && error.message.contains("chaveiro vault unlock --vault home")
            && error.message.contains("compare the two")
            && !error.message.contains("vault rm"),
        "(source locked): expected the lock, both vaults and how to go on, with no removal of \
         an original that was not checked again | received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
    assert!(
        moving.audit().contains("source-not-removed") && !moving.audit().contains("source-changed"),
        "(audit): expected source-not-removed only | received: {}",
        moving.audit()
    );
}

#[test]
fn what_the_read_for_an_edit_leaves_out_is_named_or_refused() {
    use chaveiro_vault::model::{ItemType, SecretField};

    use super::{Unread, unread_part};

    let listed = |item_type, secrets: &[SecretField]| crate::vault::VaultItem {
        item_type,
        stored_secrets: secrets.to_vec(),
        username: None,
        uris: Vec::new(),
        custom_fields: Vec::new(),
        ..crate::vault::tests::login_item("id-1", "Deploy")
    };
    let key_parts = EditableItem::SshKey(NoteItem { name: "Deploy".into(), ..NoteItem::default() });
    // A KeePass SSH key entry's password is the key's passphrase: named, not refused.
    let with_password =
        listed(ItemType::SshKey, &[SecretField::Password, SecretField::SshPrivateKey]);
    assert_eq!(unread_part(&with_password, &key_parts), Unread::Passphrase);
    let plain = listed(ItemType::SshKey, &[SecretField::SshPrivateKey]);
    assert_eq!(unread_part(&plain, &key_parts), Unread::Nothing);
    // What an SSH key item has no place for is refused.
    let with_user = crate::vault::VaultItem { username: Some("git".into()), ..plain.clone() };
    assert_eq!(unread_part(&with_user, &key_parts), Unread::Part("the user name"));
    let with_uri =
        crate::vault::VaultItem { uris: vec!["https://git.example".into()], ..plain.clone() };
    assert_eq!(unread_part(&with_uri, &key_parts), Unread::Part("a URI"));
    let with_totp = listed(ItemType::SshKey, &[SecretField::Totp]);
    assert_eq!(unread_part(&with_totp, &key_parts), Unread::Part("the TOTP"));

    // A login whose listing holds a TOTP the read did not bring.
    let login = LoginItem { totp: None, ..github() };
    let listed_login = crate::vault::VaultItem {
        username: Some("octo".into()),
        uris: vec!["https://github.com".into()],
        custom_fields: vec![chaveiro_vault::model::FieldSummary {
            name: "pin".into(),
            kind: chaveiro_vault::model::FieldKind::Hidden,
        }],
        ..listed(
            ItemType::Login,
            &[
                SecretField::Password,
                SecretField::Totp,
                SecretField::Notes,
                SecretField::CustomField(0),
            ],
        )
    };
    assert_eq!(unread_part(&listed_login, &EditableItem::Login(login)), Unread::Part("the TOTP"));
    assert_eq!(unread_part(&listed_login, &EditableItem::Login(github())), Unread::Nothing);
}

#[test]
fn a_source_that_changes_while_the_copy_is_written_is_kept_and_both_are_named() {
    let moving = Moving::two(
        "move-source-changed",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    // Reads 1 and 2 are before and after the dialog; read 3 is the last look before the
    // trash, after the copy was written.
    let edited =
        LoginItem { password: Some(Zeroizing::new("changed elsewhere".into())), ..github() };
    moving.server("home").change_content_from_read(3, EditableItem::Login(edited));
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("source-changed"), "{}", error.message);
    assert!(
        error.message.contains("the item is in both vaults now, as item login-1 in \"home\""),
        "(source changed): received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
    assert_eq!(moving.server("work").writes().len(), 1, "(work): expected the copy");
}

#[test]
fn an_item_that_changes_while_the_dialog_is_open_is_not_moved() {
    let moving = Moving::two(
        "move-changed-while-asked",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    let edited = LoginItem { username: Some("someone else".into()), ..github() };
    moving.server("home").change_content_from_read(2, EditableItem::Login(edited));
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("changed-while-asked"), "{}", error.message);
    assert!(moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty());
}

#[test]
fn a_difference_is_named_by_its_part_the_items_own_before_the_common_ones() {
    type Case = (&'static str, fn(&mut LoginItem));
    let cases: [Case; 7] = [
        ("the URIs differs", |login| {
            login.uris.clear();
            login.name.clear();
        }),
        ("the name differs", |login| login.name.clear()),
        ("the notes differs", |login| login.notes = None),
        ("the custom fields differs", |login| login.fields.clear()),
        ("the favorite mark differs", |login| login.favorite = true),
        ("the folder differs", |login| login.folder_id = Some("work".into())),
        ("", |_| {}),
    ];
    for (expected, change) in cases {
        let mut changed = github();
        change(&mut changed);
        let found =
            super::differing_part(&EditableItem::Login(github()), &EditableItem::Login(changed));
        assert_eq!(found.err().unwrap_or_default(), expected);
    }
}

#[test]
fn a_copy_that_loses_a_secret_or_its_totp_does_not_read_back() {
    /// A label, what the server changes in the copy, and the part the error names.
    type Case = (&'static str, fn(&mut EditableItem), &'static str);
    let cases: [Case; 2] = [
        (
            "password",
            |item| {
                if let EditableItem::Login(login) = item {
                    login.password = Some(Zeroizing::new("something else".into()));
                }
            },
            "the password differs",
        ),
        (
            "totp",
            |item| {
                if let EditableItem::Login(login) = item {
                    login.totp = None;
                }
            },
            "the TOTP seed differs",
        ),
    ];
    for (label, alter, expected) in cases {
        let moving = Moving::two(
            &format!("move-read-back-{label}"),
            home_with_github(),
            FakeVaultAccount::locked(),
            &[DialogAnswer::Approve],
        );
        moving.server("work").alter_new_items(alter);
        let error = refused(moving.move_item("home", "GitHub", "work"));
        assert_eq!(error.reason.as_deref(), Some("read-back-mismatch"), "({label})");
        assert!(error.message.contains(expected), "({label}): received: {}", error.message);
        assert!(!error.message.contains(PASSWORD), "({label}): expected no value in the error");
        assert!(moving.server("home").writes().is_empty(), "({label}): expected nothing trashed");
    }
}

/// The two ways a write gets no answer: the sync after it looked, or could not.
fn unanswered_writes() -> [(&'static str, WriteError); 2] {
    let reason = || "(vault write): expected an answer | received: none".to_owned();
    [
        ("unavailable", WriteError::Unavailable(reason())),
        ("outcome-unknown", WriteError::OutcomeUnknown(reason())),
    ]
}

#[test]
fn a_target_that_does_not_answer_may_hold_a_copy_and_the_error_says_where() {
    for (label, failure) in unanswered_writes() {
        let moving = Moving::two(
            &format!("move-no-answer-{label}"),
            home_with_github(),
            FakeVaultAccount::locked(),
            &[DialogAnswer::Approve],
        );
        moving.server("work").fail_writes_with(Some(failure));
        let error = refused(moving.move_item("home", "GitHub", "work"));
        assert!(
            error.message.contains("vault \"work\" may hold a copy named \"GitHub\" even so"),
            "({label}): received: {}",
            error.message
        );
        assert_eq!(
            error.reason.as_deref(),
            Some("target-unanswered"),
            "({label}): expected a reason of its own, apart from the refusals before any write"
        );
        assert!(moving.audit().contains(r#""reason":"target-unanswered""#), "({label})");
        assert!(moving.server("home").writes().is_empty(), "({label})");
    }
}

#[test]
fn the_records_of_a_move_are_in_the_log_of_both_vaults_and_the_start_comes_first() {
    let moving = Moving::two(
        "move-audit",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    let answer = moved(moving.move_item("home", "GitHub", "work"));
    let audit = moving.audit();
    let moves: Vec<&str> =
        audit.lines().filter(|line| line.contains(r#"move to \"work\""#)).collect();
    let in_vault = |vault: &str, purpose: &str| {
        moves
            .iter()
            .any(|line| line.contains(&format!(r#""vault":"{vault}""#)) && line.contains(purpose))
    };
    let done = format!("as {}", answer.to_id);
    for vault in ["home", "work"] {
        assert!(in_vault(vault, "started"), "(audit of {vault}): expected the start | {moves:?}");
        assert!(in_vault(vault, &done), "(audit of {vault}): expected the move | {moves:?}");
    }
    let started = moves.iter().position(|line| line.contains("started")).unwrap();
    let finished = moves.iter().position(|line| line.contains(&done)).unwrap();
    assert!(started < finished, "(audit): expected the start before the move | {moves:?}");
}

#[test]
fn a_target_that_asks_for_a_password_asks_for_its_own() {
    let config = VAULTS.replacen(
        "path = \"~/work.kdbx\"\nlock_after = \"never\"\ncli_gate = \"confirm\"",
        "path = \"~/work.kdbx\"\nlock_after = \"never\"\ncli_gate = \"master\"",
        1,
    );
    assert_ne!(config, VAULTS, "(config): expected work's gate replaced");
    let moving = Moving::start(
        "move-stricter-target",
        &config,
        vec![("home", home_with_github()), ("work", FakeVaultAccount::locked())],
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    moved(moving.move_item("home", "GitHub", "work"));
    let shown = &moving.shown()[0];
    assert_eq!(shown.ask, prompt::Ask::MasterPassword);
    assert_eq!(shown.vault.as_deref(), Some("work"), "(dialog): expected work's password asked");
    assert!(matches!(shown.action, prompt::Action::MoveItem { looser: false, .. }));
}

#[test]
fn a_key_a_newer_bitwarden_client_wrote_is_refused_by_name() {
    let extras = ItemExtras {
        uncarried: vec!["the key login.someNewField".into(), "the key archivedDate".into()],
        ..ItemExtras::default()
    };
    let home = home_with_github().with_extras("login-1", extras);
    let moving =
        Moving::two("move-unmodelled", home, FakeVaultAccount::locked(), &[DialogAnswer::Approve]);
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("not-carried"), "{}", error.message);
    assert!(
        error.message.contains("login.someNewField") && error.message.contains("archivedDate"),
        "(unmodelled keys): expected both named | received: {}",
        error.message
    );
    assert!(moving.shown().is_empty() && moving.server("work").writes().is_empty());
}

/// A KeePass entry whose uuid is `byte` repeated, as the item id gives it.
fn id_of(byte: u8) -> String {
    format!("{byte:02x}").repeat(16)
}

#[test]
fn field_references_are_refused_or_named_and_a_repeated_string_is_refused() {
    let field = |key: &str, value: &str| TestField {
        key: key.into(),
        value: value.into(),
        protected: false,
    };
    let target = TestEntry::login(9, "Bank", "ana", PASSWORD);
    let mut referring = TestEntry::login(8, "Bank PIN", "", "");
    referring.fields.push(field("Notes", &format!("{{REF:P@I:{}}}", id_of(9).to_uppercase())));
    let mut holding = TestEntry::login(9, "Bank", "ana", PASSWORD);
    holding.fields.push(field("Recovery", &format!("{{ref:p@i:{}}}", id_of(8))));
    // A search by title: `bank` is in the title of the moved entry, so it may resolve there.
    let mut by_title = TestEntry::login(8, "Card PIN", "", "");
    by_title.fields.push(field("Notes", "{REF:P@T:bank}"));
    let mut repeated = TestEntry::login(9, "Bank", "ana", PASSWORD);
    repeated.fields.push(field("Notes", "first"));
    repeated.fields.push(field("Notes", "second"));
    // Each case: the entries, a recycle bin or not, and what the refusal names.
    let refused_cases = [
        (
            "holds a reference",
            vec![holding, TestEntry::login(8, "Other", "", "x")],
            true,
            "field reference",
        ),
        (
            "referred to, deleted for good",
            vec![target.clone(), referring.clone()],
            false,
            "field reference to it",
        ),
        (
            "referred to by title, deleted for good",
            vec![target.clone(), by_title],
            false,
            "1 entr(ies) with a field reference to it",
        ),
        ("a repeated string", vec![repeated], true, "\"Notes\" twice"),
    ];
    for (case, entries, bin, named) in refused_cases {
        let label = format!("move-ref-{}", case.replace([' ', ','], "-"));
        let (_scratch, moving, personal, _work) =
            two_databases_in(&label, entries, &[DialogAnswer::Approve], bin);
        let before = fs::read(&personal).unwrap();
        let error = refused(moving.move_item("personal", "Bank", "work"));
        assert_eq!(error.reason.as_deref(), Some("not-carried"), "({case}): {}", error.message);
        assert!(
            error.message.contains(named),
            "({case}): expected {named:?} | received: {}",
            error.message
        );
        assert_eq!(fs::read(&personal).unwrap(), before, "({case}): personal changed");
    }
    // Into a recycle bin, the reference still points at the original: named, then moved.
    let (_scratch, moving, _personal, _work) = two_databases_in(
        "move-ref-trashed",
        vec![target, referring],
        &[DialogAnswer::Approve],
        true,
    );
    moved(moving.move_item("personal", "Bank", "work"));
    let prompt::Action::MoveItem { left_behind, deletes_for_good, .. } = &moving.shown()[0].action
    else {
        panic!("(dialog): expected a move");
    };
    assert!(!deletes_for_good, "(a database with a recycle bin)");
    assert!(
        left_behind.contains(&prompt::LeftBehind::References { count: 1 }),
        "(referred to, trashed): expected the reference named | received: {left_behind:?}"
    );
}

#[test]
fn an_original_removed_elsewhere_mid_move_is_reported_gone_not_in_both_vaults() {
    let moving = Moving::two(
        "move-gone",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    let server = moving.server("home");
    server.remove_at_fetch(server.fetches() + 1, "login-1");
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("source-gone"), "{}", error.message);
    assert!(
        error.message.contains("no longer in \"home\"") && !error.message.contains("both vaults"),
        "(gone): expected the item said to be in work only | received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected no trash sent");
}

#[test]
fn a_second_move_of_an_item_being_moved_is_refused() {
    let moving = Moving::two(
        "move-twice",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    // The first move, entered as it would be while its dialog is open.
    moving.daemon.state().moves_in_progress.lock().unwrap().push(("home".into(), "login-1".into()));
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("move-in-progress"), "{}", error.message);
    assert!(moving.shown().is_empty() && moving.server("work").writes().is_empty());
    moving.daemon.state().moves_in_progress.lock().unwrap().clear();
    moved(moving.move_item("home", "GitHub", "work"));
    assert!(
        moving.daemon.state().moves_in_progress.lock().unwrap().is_empty(),
        "(after the move): expected it no longer in progress"
    );
}

#[test]
fn what_stays_with_the_original_changing_before_the_trash_keeps_it() {
    let moving = Moving::two(
        "move-left-behind-changed",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    let server = moving.server("home");
    server.change_extras_at_fetch(
        server.fetches() + 1,
        ItemExtras { history: 4, ..ItemExtras::default() },
    );
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("source-changed"), "{}", error.message);
    assert!(
        error.message.contains("what stays with the original changed"),
        "(left behind changed): received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty());
}

#[test]
fn a_field_reference_into_a_keepass_target_is_refused_whatever_the_source() {
    let scratch = crate::test_support::ScratchDirectory::created("move-ref-into-keepass");
    let work = scratch.path().join("work.kdbx");
    keepass_database(&work, Vec::new());
    let config = format!(
        "[vaults.home]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n\n[vaults.work]\nkind = \"keepass\"\npath = \"{}\"\n\
         lock_after = \"never\"\ncli_gate = \"confirm\"\n",
        work.to_string_lossy().replace('\\', "/")
    );
    // A Bitwarden note keeps `{REF:` as text; KeePass would show another entry's password.
    let note = NoteItem {
        name: "Card PIN".into(),
        notes: Some(Zeroizing::new("{REF:P@T:x}".into())),
        fields: Vec::new(),
        favorite: false,
        folder_id: None,
    };
    let home = FakeVaultAccount::locked().with_content("note-1", &EditableItem::Note(note));
    let accounts: Vec<(&str, Box<dyn VaultAccount>)> =
        vec![("home", Box::new(home)), ("work", Box::new(keepass_account(&work)))];
    let moving =
        Moving::start_over("move-ref-into-keepass", &config, accounts, &[DialogAnswer::Approve]);
    let before = fs::read(&work).unwrap();
    let error = refused(moving.move_item("home", "Card PIN", "work"));
    assert_eq!(error.reason.as_deref(), Some("not-carried"), "{}", error.message);
    assert!(
        error.message.contains("a field reference in the string \"Notes\""),
        "(note with {{REF: into KeePass): expected the string named | received: {}",
        error.message
    );
    assert!(moving.shown().is_empty(), "(dialog): expected none for a refused move");
    assert_eq!(fs::read(&work).unwrap(), before, "(work.kdbx): expected it unchanged");
}

#[test]
fn a_recycle_bin_turned_off_before_the_trash_keeps_the_original_and_says_why() {
    let moving = Moving::two(
        "move-bin-turned-off",
        home_with_github(),
        FakeVaultAccount::locked(),
        &[DialogAnswer::Approve],
    );
    let server = moving.server("home");
    // The sync before the trash is the first fetch after the dialog.
    server.delete_for_good_from_fetch(server.fetches() + 1);
    let error = refused(moving.move_item("home", "GitHub", "work"));
    assert_eq!(error.reason.as_deref(), Some("source-changed"), "{}", error.message);
    assert!(
        error.message.contains("recycle bin was turned off"),
        "(recycle bin turned off): expected the reason named | received: {}",
        error.message
    );
    let prompt::Action::MoveItem { deletes_for_good, .. } = &moving.shown()[0].action else {
        panic!("(dialog): expected a move");
    };
    assert!(!deletes_for_good, "(dialog): expected the trash promised");
    assert!(server.writes().is_empty(), "(home): expected the original kept");
}

#[test]
fn a_refused_move_is_no_longer_in_progress() {
    let extras = ItemExtras { attachments: 1, ..ItemExtras::default() };
    let home = home_with_github().with_extras("login-1", extras);
    let moving = Moving::two("move-refused-released", home, FakeVaultAccount::locked(), &[]);
    for attempt in ["first", "second"] {
        let error = refused(moving.move_item("home", "GitHub", "work"));
        assert_eq!(
            error.reason.as_deref(),
            Some("not-carried"),
            "({attempt} attempt): expected the refusal, not move-in-progress | received: {}",
            error.message
        );
        let in_progress = moving.daemon.state().moves_in_progress.lock().unwrap().clone();
        assert!(
            in_progress.is_empty(),
            "({attempt} attempt): expected no move in progress | received: {in_progress:?}"
        );
    }
}
