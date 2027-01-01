// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of the folder commands against a KeePass database through a daemon: the list, a
//! rename, a move, a removal to the recycle bin and for good, a restore, what is refused
//! before the dialog, and what another program's save does to a write.
//!
//! Folders are groups, whose names are no secret, so none of these handles one. The database
//! is written here under a password the test knows; the dialog is a scripted one.

use std::sync::Arc;

use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Request, Response, VaultFolder, VaultFolderWritten};
use chaveiro_ssh::agent::Requester;

use super::*;
use crate::control::respond;
use crate::daemon::tests::{KEEPASS_VAULT_SECTION, Sandbox, config_with_key};
use crate::daemon::{Daemon, Replacements};
use crate::test_support::{DialogAnswer, ScriptedDialog, audit_lines_with, client_caller};
use crate::vault::{Deletion, WriteError};

/// What the database written here holds:
///
/// ```text
/// Root
///   Work            build-server        (with two history items, with `with_history`)
///     Servers       prod-box            (and `deploy`, an SSH key, with `ssh_key`)
///     Drafts                            (empty, with `empty_subfolder`)
///   Home
///     Servers
///   Recycle Bin     (with `bin`; `late` in it, with `late_in_bin`)
///     Old           stale
/// ```
#[derive(Clone, Copy)]
pub(super) struct Shape {
    pub(super) with_bin: bool,
    pub(super) work: &'static str,
    pub(super) home: &'static str,
    pub(super) with_ssh_key: bool,
    /// With `with_ssh_key`: the title of the SSH key's entry.
    pub(super) ssh_key_name: &'static str,
    pub(super) with_history: bool,
    /// With `with_history`: the oldest history item gone, as another client leaves it.
    pub(super) oldest_trimmed: bool,
    pub(super) late_in_bin: bool,
    /// The password of `build-server` as it is now.
    pub(super) build_password: &'static str,
    /// The password of `stale`, the item in the bin's folder, as it is now.
    pub(super) stale_password: &'static str,
    pub(super) empty_subfolder: bool,
    /// An earlier version of `build-server` names an attachment the file does not hold: the
    /// database is read, and cannot be edited.
    pub(super) uneditable: bool,
    /// The database name, which the settings show.
    pub(super) database_name: &'static str,
    /// Key derivation of Argon2id with 4 MiB, 3 passes and 2 lanes, instead of AES-KDF.
    pub(super) argon2: bool,
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            with_bin: true,
            work: "Work",
            home: "Home",
            with_ssh_key: false,
            ssh_key_name: "deploy",
            with_history: false,
            oldest_trimmed: false,
            late_in_bin: false,
            build_password: "pw-build",
            stale_password: "pw-old",
            empty_subfolder: false,
            uneditable: false,
            database_name: "Written",
            argon2: false,
        }
    }
}

/// The password of the oldest history item `with_history` gives `build-server`, and of the
/// one after it: two values nothing else in the database holds.
pub(super) const OLDEST_PASSWORD: &str = "pw-build-oldest";
pub(super) const NEWER_PASSWORD: &str = "pw-build-newer";

const BIN_UUID: [u8; 16] = [9; 16];
const WORK_UUID: [u8; 16] = [10; 16];
const SERVERS_UUID: [u8; 16] = [11; 16];
const HOME_UUID: [u8; 16] = [12; 16];

fn group(uuid: [u8; 16], name: &str, entries: Vec<TestEntry>, groups: Vec<TestGroup>) -> TestGroup {
    TestGroup { uuid, name: name.to_owned(), entries, groups }
}

pub(super) fn database_of_folders(shape: Shape) -> Vec<u8> {
    let mut writer = Kdbx4Writer::new();
    if shape.argon2 {
        writer.kdf = WriterKdf::Argon2 {
            variant: chaveiro_kdbx::Argon2Variant::Id,
            version: 0x13,
            memory_bytes: 4 * 1024 * 1024,
            iterations: 3,
            parallelism: 2,
        };
    }
    let mut build = TestEntry::login(21, "build-server", "ci", shape.build_password);
    if shape.with_history {
        // As a client writes them: the entry's own identifier, the oldest item first.
        build.history = vec![
            TestEntry::login(21, "build-server", "ci", OLDEST_PASSWORD),
            TestEntry::login(21, "build-server", "ci-bot", NEWER_PASSWORD),
        ];
        if shape.oldest_trimmed {
            build.history.remove(0);
        }
    }
    if shape.uneditable {
        let mut broken = TestEntry::login(21, "build-server", "ci", shape.build_password);
        broken.attachments.push(("lost.txt".into(), 7));
        build.history.push(broken);
    }
    let mut work_entries = vec![build];
    if shape.with_ssh_key {
        let key_text = ssh_fixture("id_ed25519_plain");
        let name = shape.ssh_key_name;
        work_entries.push(ssh_entry(&mut writer, 24, name, "", &key_text, Vec::new()));
    }
    let servers = group(
        SERVERS_UUID,
        "Servers",
        vec![TestEntry::login(22, "prod-box", "root", "pw-prod")],
        Vec::new(),
    );
    let mut work_groups = vec![servers];
    if shape.empty_subfolder {
        work_groups.push(group([15; 16], "Drafts", Vec::new(), Vec::new()));
    }
    let work = group(WORK_UUID, shape.work, work_entries, work_groups);
    let home =
        group(HOME_UUID, shape.home, Vec::new(), vec![group([14; 16], "Servers", vec![], vec![])]);
    let mut groups = vec![work, home];
    if shape.with_bin {
        let old = group(
            [13; 16],
            "Old",
            vec![TestEntry::login(23, "stale", "x", shape.stale_password)],
            vec![],
        );
        let late = if shape.late_in_bin {
            vec![TestEntry::login(26, "late", "x", "pw-late")]
        } else {
            Vec::new()
        };
        groups.push(group(BIN_UUID, "Recycle Bin", late, vec![old]));
    }
    let root = TestGroup { uuid: [1; 16], name: "Root".into(), entries: Vec::new(), groups };
    let mut protector = writer.protector();
    let bin = shape.with_bin.then_some(BIN_UUID);
    let xml = database_xml(shape.database_name, bin, &root, &mut protector);
    writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), None).unwrap(), &xml)
}

/// A daemon whose vault is the database of [`Shape`], asked as a client would.
pub(super) struct FolderDaemon {
    pub(super) daemon: Daemon,
    pub(super) dialog: ScriptedDialog,
    pub(super) sandbox: Sandbox,
    pub(super) database: PathBuf,
}

impl FolderDaemon {
    pub(super) fn start(label: &str, shape: Shape, answers: &[DialogAnswer]) -> Self {
        Self::start_with(label, "", true, &database_of_folders(shape), answers)
    }

    /// `extra` is added to the configuration; the vault is left locked when `unlocked` is
    /// not set.
    pub(super) fn start_with(
        label: &str,
        extra: &str,
        unlocked: bool,
        bytes: &[u8],
        answers: &[DialogAnswer],
    ) -> Self {
        let config = format!("{}{KEEPASS_VAULT_SECTION}{extra}", config_with_key("work"));
        let sandbox = Sandbox::new(label, &config);
        let database = sandbox.options.home.join("work.kdbx");
        fs::write(&database, bytes).unwrap();
        let mut account = KeePassAccount::open(
            KeePassLocation { database: database.clone(), key_file: None, accept_weak_kdf: true },
            &sandbox.options.paths.cache_dir,
        );
        if unlocked {
            account.unlock(WRITTEN_PASSWORD).unwrap();
        }
        let dialog = ScriptedDialog::answering(answers);
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            vault_account: Some(Box::new(account)),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        Self { daemon, dialog, sandbox, database }
    }

    pub(super) fn call(&self, request: &Request) -> Response {
        let requester = Requester::default();
        respond(self.daemon.state(), request, &client_caller(&requester))
    }

    /// The audit records of writes.
    pub(super) fn writes_audited(&self) -> Vec<String> {
        audit_lines_with(&self.sandbox, r#""action":"write""#)
    }

    /// The database as the file holds it now, opened as a client would.
    pub(super) fn file(&self) -> KeePassAccount {
        let mut account = KeePassAccount::open(
            KeePassLocation {
                database: self.database.clone(),
                key_file: None,
                accept_weak_kdf: true,
            },
            &self.database.with_extension("cache"),
        );
        account.unlock(WRITTEN_PASSWORD).unwrap();
        account
    }

    pub(super) fn served_keys(&self) -> Vec<String> {
        self.daemon.state().agent.statuses().into_iter().map(|key| key.name).collect()
    }
}

fn written_folder(response: Response) -> VaultFolderWritten {
    match response {
        Response::VaultFolderWritten(written) => written,
        other => panic!("(response): expected vault-folder-written | received: {other:?}"),
    }
}

pub(super) fn refusal_reason(response: Response, code: ErrorCode) -> (String, String) {
    match response {
        Response::Error(error) => {
            assert_eq!(error.code, code, "(error code): received: {error:?}");
            (error.reason.clone().unwrap_or_default(), error.message)
        }
        other => panic!("(response): expected an error {code:?} | received: {other:?}"),
    }
}

fn rename(folder: &str, name: &str) -> Request {
    Request::VaultFolderRename { folder: folder.into(), name: name.into() }
}

fn move_to(folder: &str, parent: Option<&str>) -> Request {
    Request::VaultFolderMove { folder: folder.into(), parent: parent.map(str::to_owned) }
}

fn folder_of_item(account: &KeePassAccount, item: &str) -> Option<String> {
    let items = account.items().unwrap();
    item_named(&items, item).folder.clone()
}

/// Another client saves `theirs` while the dialog is open, and the agent reads it before
/// the answer, as its watch of the file does.
pub(super) fn reloaded_while_open(running: &FolderDaemon, theirs: Vec<u8>) {
    let database = running.database.clone();
    let state = Arc::clone(running.daemon.state());
    running.dialog.while_open(move || {
        fs::write(&database, theirs).unwrap();
        state.vault_for(None).unwrap().service.sync().unwrap();
    });
}

/// How another program's save reaches the account while the dialog is open.
#[derive(Clone, Copy)]
pub(super) enum Arrival {
    /// In the file only: the account has not read it yet.
    Saved,
    /// Read by the account too, as the daemon's watch of the file does.
    Reloaded,
}

/// Asks for `request`, which removes something from the database `ours`, while another program
/// saves `theirs`: expects a conflict, recorded as one, and their file as they saved it.
pub(super) fn assert_deletion_refused(
    label: &str,
    request: &Request,
    ours: Shape,
    arrival: Arrival,
    theirs: Shape,
) {
    let running = FolderDaemon::start(label, ours, &[DialogAnswer::Approve]);
    let theirs = database_of_folders(theirs);
    let saved = theirs.clone();
    match arrival {
        Arrival::Saved => {
            let database = running.database.clone();
            running.dialog.while_open(move || fs::write(&database, saved).unwrap());
        }
        Arrival::Reloaded => reloaded_while_open(&running, saved),
    }

    let response = running.call(request);

    let (reason, message) = refusal_reason(response, ErrorCode::Failed);
    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(
        fs::read(&running.database).unwrap() == theirs,
        "(file): expected it as the other program saved it | received: written over"
    );
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1
            && audit[0].contains(r#""reason":"conflict""#)
            && audit[0].contains(r#""approval":"confirm""#),
        "(audit): expected one approved removal recorded as a conflict | received: {audit:?}"
    );
}

/// The only question the dialog was shown.
pub(super) fn only_question(dialog: &ScriptedDialog) -> prompt::PromptRequest {
    let mut shown = dialog.shown();
    assert_eq!(shown.len(), 1, "(dialog): expected one question | received: {shown:?}");
    shown.remove(0)
}

fn folder_subject(folder: &str) -> prompt::Subject {
    prompt::Subject::VaultFolder { folder: folder.to_owned() }
}

fn listed(folders: &[VaultFolder]) -> Vec<(&str, u32, bool)> {
    folders.iter().map(|folder| (folder.path.as_str(), folder.items, folder.trashed)).collect()
}

#[test]
fn the_folder_list_names_every_folder_with_its_items_and_puts_the_trashed_ones_last() {
    let running = FolderDaemon::start("folders-list", Shape::default(), &[]);

    let Response::VaultFolders { folders } = running.call(&Request::VaultFolders { prompt: false })
    else {
        panic!("(response): expected vault-folders");
    };

    assert_eq!(
        listed(&folders),
        [
            ("Work", 2, false),
            ("Work/Servers", 1, false),
            ("Home", 0, false),
            ("Home/Servers", 0, false),
            // Below the recycle bin, which the path does not name.
            ("Old", 1, true),
        ]
    );
}

#[test]
fn a_database_without_a_recycle_bin_lists_no_trashed_folder() {
    let shape = Shape { with_bin: false, ..Shape::default() };
    let running = FolderDaemon::start("folders-list-no-bin", shape, &[]);

    let Response::VaultFolders { folders } = running.call(&Request::VaultFolders { prompt: false })
    else {
        panic!("(response): expected vault-folders");
    };

    assert!(folders.iter().all(|folder| !folder.trashed), "(folders): received: {folders:?}");
    assert_eq!(folders.len(), 4);
}

#[test]
fn listing_the_folders_of_a_locked_vault_without_asking_says_it_is_locked() {
    let running = FolderDaemon::start_with(
        "folders-list-locked",
        "",
        false,
        &database_of_folders(Shape::default()),
        &[],
    );

    let (reason, message) = refusal_reason(
        running.call(&Request::VaultFolders { prompt: false }),
        ErrorCode::VaultLocked,
    );

    // A list is no write: it has no refusal reason of a write.
    assert!(reason.is_empty(), "(reason): expected none | received: {reason}");
    assert!(
        message.contains("expected an unlocked vault to list its folders without asking"),
        "(message): received: {message}"
    );
    assert!(running.dialog.shown().is_empty());
}

#[test]
fn a_renamed_folder_keeps_its_items_and_is_asked_and_audited_as_a_write() {
    let running = FolderDaemon::start("folders-rename", Shape::default(), &[DialogAnswer::Approve]);

    let written = written_folder(running.call(&rename("Work", "Office")));

    assert_eq!(
        written,
        VaultFolderWritten {
            folder: "Work".into(),
            now_at: Some("Office".into()),
            items: 2,
            deleted_for_good: false,
            items_kept: false,
            sync_problem: None,
        }
    );
    let asked = only_question(&running.dialog);
    assert_eq!(
        (asked.ask, asked.subject, asked.action),
        (
            prompt::Ask::Confirm,
            folder_subject("Work"),
            prompt::Action::RenameFolder { to: "Office".into() }
        )
    );
    let file = running.file();
    assert_eq!(folder_of_item(&file, "build-server").as_deref(), Some("Office"));
    assert_eq!(folder_of_item(&file, "prod-box").as_deref(), Some("Office/Servers"));
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "(audit): received: {audit:?}");
    for part in [
        r#""outcome":"allowed""#,
        r#""subject":"Work""#,
        r#""purpose":"rename folder""#,
        r#""approval":"confirm""#,
        &format!(r#""subject_id":"{}""#, "0a".repeat(16)),
    ] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {}", audit[0]);
    }
}

#[test]
fn a_folder_is_named_by_its_id_or_in_another_case_as_well_as_by_its_path() {
    let running = FolderDaemon::start(
        "folders-rename-by-id",
        Shape::default(),
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );

    let by_id = written_folder(running.call(&rename(&"0c".repeat(16), "Garden")));
    let by_case = written_folder(running.call(&rename("WORK/servers", "Racks")));

    assert_eq!(by_id.folder, "Home");
    assert_eq!(by_id.now_at.as_deref(), Some("Garden"));
    assert_eq!(by_case.folder, "Work/Servers");
    assert_eq!(by_case.now_at.as_deref(), Some("Work/Racks"));
}

#[test]
fn a_moved_folder_takes_its_items_and_subfolders_with_it() {
    let running = FolderDaemon::start("folders-move", Shape::default(), &[DialogAnswer::Approve]);

    let written = written_folder(running.call(&move_to("Work", Some("Home"))));

    assert_eq!(written.now_at.as_deref(), Some("Home/Work"));
    assert_eq!(written.items, 2);
    let asked = only_question(&running.dialog);
    assert_eq!(
        (asked.subject, asked.action),
        (folder_subject("Work"), prompt::Action::MoveFolder { into: Some("Home".into()) })
    );
    let file = running.file();
    assert_eq!(folder_of_item(&file, "build-server").as_deref(), Some("Home/Work"));
    assert_eq!(folder_of_item(&file, "prod-box").as_deref(), Some("Home/Work/Servers"));
    assert!(running.writes_audited()[0].contains(r#""purpose":"move folder""#));
}

#[test]
fn a_folder_moves_to_the_top_level_when_it_names_no_parent() {
    let running =
        FolderDaemon::start("folders-move-top", Shape::default(), &[DialogAnswer::Approve]);

    let written = written_folder(running.call(&move_to("Work/Servers", None)));

    assert_eq!(written.now_at.as_deref(), Some("Servers"));
    assert_eq!(only_question(&running.dialog).action, prompt::Action::MoveFolder { into: None });
    assert_eq!(folder_of_item(&running.file(), "prod-box").as_deref(), Some("Servers"));
}

#[test]
fn removing_a_folder_moves_it_and_what_it_holds_to_the_recycle_bin() {
    let running = FolderDaemon::start("folders-remove", Shape::default(), &[DialogAnswer::Approve]);

    let written =
        written_folder(running.call(&Request::VaultFolderRemove { folder: "Work".into() }));

    assert_eq!(
        written,
        VaultFolderWritten {
            folder: "Work".into(),
            // In the bin, whose name the path leaves out.
            now_at: Some("Work".into()),
            items: 2,
            deleted_for_good: false,
            items_kept: false,
            sync_problem: None,
        }
    );
    let asked = only_question(&running.dialog);
    assert_eq!(
        (asked.subject, asked.action),
        (folder_subject("Work"), prompt::Action::TrashFolder { items: 2 })
    );
    let file = running.file();
    let trashed: Vec<String> =
        file.trashed_items().unwrap().into_iter().map(|item| item.name).collect();
    for name in ["build-server", "prod-box", "stale"] {
        assert!(
            trashed.iter().any(|item| item == name),
            "(trash): expected {name} | received: {trashed:?}"
        );
    }
    assert!(file.items().unwrap().is_empty());
    assert!(running.writes_audited()[0].contains(r#""purpose":"trash folder""#));
}

#[test]
fn removing_a_folder_from_a_database_without_a_bin_deletes_it_for_good_and_says_so() {
    let shape = Shape { with_bin: false, ..Shape::default() };
    let running = FolderDaemon::start("folders-remove-for-good", shape, &[DialogAnswer::Approve]);

    let written =
        written_folder(running.call(&Request::VaultFolderRemove { folder: "Work".into() }));

    assert_eq!(
        written,
        VaultFolderWritten {
            folder: "Work".into(),
            now_at: None,
            items: 2,
            deleted_for_good: true,
            items_kept: false,
            sync_problem: None,
        }
    );
    assert_eq!(only_question(&running.dialog).action, prompt::Action::DeleteFolder { items: 2 });
    let file = running.file();
    assert!(file.items().unwrap().is_empty());
    assert!(file.trashed_items().unwrap().is_empty());
    assert!(running.writes_audited()[0].contains(r#""purpose":"delete folder""#));
}

#[test]
fn a_restored_folder_comes_back_from_the_recycle_bin_with_its_items() {
    let running =
        FolderDaemon::start("folders-restore", Shape::default(), &[DialogAnswer::Approve]);

    let written =
        written_folder(running.call(&Request::VaultFolderRestore { folder: "Old".into() }));

    assert_eq!(written.folder, "Old");
    assert_eq!(written.items, 1);
    // The file does not say where it was: the top level.
    assert_eq!(written.now_at.as_deref(), Some("Old"));
    assert_eq!(only_question(&running.dialog).action, prompt::Action::RestoreFolder { items: 1 });
    let file = running.file();
    assert_eq!(folder_of_item(&file, "stale").as_deref(), Some("Old"));
    assert!(file.trashed_items().unwrap().is_empty());
    assert!(running.writes_audited()[0].contains(r#""purpose":"restore folder""#));
}

#[test]
fn what_can_be_refused_without_the_user_never_opens_the_dialog_or_touches_the_file() {
    let running = FolderDaemon::start("folders-refused", Shape::default(), &[]);
    let before = fs::read(&running.database).unwrap();
    let cases = [
        ("an unknown folder", rename("Nope", "X"), "folder-not-found"),
        ("a name a sibling has", rename("Home", "Work"), "name-taken"),
        ("a name with a slash", rename("Home", "a/b"), "invalid-folder-name"),
        ("an empty name", rename("Home", "  "), "invalid-folder-name"),
        ("the name it has", rename("Home", "Home"), "nothing-to-change"),
        ("into a folder it holds", move_to("Work", Some("Work/Servers")), "invalid-folder"),
        ("into itself", move_to("Work", Some("Work")), "invalid-folder"),
        ("into the folder it is in", move_to("Work/Servers", Some("Work")), "nothing-to-change"),
        ("into a folder with one of its name", move_to("Work/Servers", Some("Home")), "name-taken"),
        ("to the top level when it is there", move_to("Work", None), "nothing-to-change"),
        ("into the bin's folders", move_to("Work", Some("Old")), "folder-not-found"),
        (
            "a folder outside the bin restored",
            Request::VaultFolderRestore { folder: "Work".into() },
            "folder-not-trashed",
        ),
        (
            "a folder in the bin removed",
            Request::VaultFolderRemove { folder: "Old".into() },
            "folder-trashed",
        ),
        ("a folder in the bin renamed", rename("Old", "New"), "folder-trashed"),
    ];

    for (label, request, reason) in &cases {
        let (received, message) = refusal_reason(running.call(request), ErrorCode::Failed);
        assert_eq!(&received, reason, "({label}): expected the reason | received: {message}");
        assert!(message.starts_with("(vault folder"), "({label}): received: {message}");
    }

    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
    let audit = running.writes_audited();
    assert_eq!(
        audit.len(),
        cases.len(),
        "(audit): expected one record per refusal | received: {audit:?}"
    );
    assert!(audit.iter().all(|line| line.contains(r#""outcome":"refused""#)), "{audit:?}");
}

#[test]
fn two_folders_of_one_path_are_refused_with_their_ids() {
    // Two groups named `Twin` below `Home`, which KeePassXC lets a user make.
    let writer = Kdbx4Writer::new();
    let twin = |byte: u8| group([byte; 16], "Twin", Vec::new(), Vec::new());
    let home = group(HOME_UUID, "Home", Vec::new(), vec![twin(30), twin(31)]);
    let root =
        TestGroup { uuid: [1; 16], name: "Root".into(), entries: Vec::new(), groups: vec![home] };
    let mut protector = writer.protector();
    let xml = database_xml("Written", None, &root, &mut protector);
    let bytes = writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), None).unwrap(), &xml);
    let running = FolderDaemon::start_with("folders-twins", "", true, &bytes, &[]);

    let (reason, message) =
        refusal_reason(running.call(&rename("Home/Twin", "X")), ErrorCode::Failed);

    assert_eq!(reason, "ambiguous-folder");
    for id in ["1e".repeat(16), "1f".repeat(16)] {
        assert!(message.contains(&id), "(message): expected the id {id} | received: {message}");
    }
}

#[test]
fn a_denied_folder_write_changes_nothing_and_is_audited_as_denied() {
    let running = FolderDaemon::start("folders-denied", Shape::default(), &[DialogAnswer::Deny]);
    let before = fs::read(&running.database).unwrap();

    let (reason, _) =
        refusal_reason(running.call(&rename("Work", "Office")), ErrorCode::NotApproved);

    assert_eq!(reason, "user-denied");
    assert_eq!(fs::read(&running.database).unwrap(), before);
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "(audit): received: {audit:?}");
    assert!(audit[0].contains(r#""outcome":"denied""#), "(audit): received: {}", audit[0]);
    assert!(audit[0].contains(r#""purpose":"rename folder""#), "(audit): received: {}", audit[0]);
}

#[test]
fn a_folder_write_on_a_locked_vault_asks_to_unlock_first_without_a_dialog() {
    let running = FolderDaemon::start_with(
        "folders-write-locked",
        "",
        false,
        &database_of_folders(Shape::default()),
        &[],
    );

    let (reason, _) =
        refusal_reason(running.call(&rename("Work", "Office")), ErrorCode::VaultLocked);

    assert_eq!(reason, "vault-locked");
    assert!(running.dialog.shown().is_empty());
}

#[test]
fn removing_a_folder_that_holds_a_key_a_configured_entry_names_is_refused_but_renaming_it_is_not() {
    let key_entry = "\n[keys.deploy]\nsource = \"vault\"\nitem = \"deploy\"\ngate = \"none\"\n";
    let shape = Shape { with_ssh_key: true, ..Shape::default() };
    let running = FolderDaemon::start_with(
        "folders-named-by-entry",
        key_entry,
        true,
        &database_of_folders(shape),
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    assert!(running.served_keys().contains(&"deploy".to_owned()), "{:?}", running.served_keys());

    // The key is in a folder below the one removed: the removal reaches it.
    let (reason, message) = refusal_reason(
        running.call(&Request::VaultFolderRemove { folder: "Work".into() }),
        ErrorCode::Failed,
    );
    assert_eq!(reason, "named-by-entry");
    assert!(message.contains("[keys.deploy] names \"deploy\""), "(message): received: {message}");
    assert!(running.dialog.shown().is_empty());

    // A folder the key is not in goes without that check.
    let other = running.call(&Request::VaultFolderRemove { folder: "Home".into() });
    assert!(matches!(other, Response::VaultFolderWritten(_)), "received: {other:?}");

    // A rename leaves the entry naming the key: it names it by item, not by folder.
    let renamed = written_folder(running.call(&rename("Work", "Office")));
    assert_eq!(renamed.now_at.as_deref(), Some("Office"));
    assert!(running.served_keys().contains(&"deploy".to_owned()), "{:?}", running.served_keys());
}

#[test]
fn a_folder_another_program_renamed_meanwhile_is_not_overwritten() {
    let running =
        FolderDaemon::start("folders-conflict", Shape::default(), &[DialogAnswer::Approve]);
    // Another client saves while the dialog is open, naming the same folder otherwise.
    let database = running.database.clone();
    let theirs = database_of_folders(Shape { work: "Job", ..Shape::default() });
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());

    let (reason, message) =
        refusal_reason(running.call(&rename("Work", "Office")), ErrorCode::Failed);

    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(message.contains("nothing was written"), "(message): received: {message}");
    // Their save stands, whole.
    let items = running.file().items().unwrap();
    assert_eq!(item_named(&items, "build-server").folder.as_deref(), Some("Job"));
    let audit = running.writes_audited();
    assert!(audit.last().is_some_and(|line| line.contains(r#""outcome":"failed""#)), "{audit:?}");
}

#[test]
fn a_folder_write_keeps_what_another_program_saved_to_other_folders_meanwhile() {
    let running = FolderDaemon::start("folders-merge", Shape::default(), &[DialogAnswer::Approve]);
    // Another client renames Home while the dialog is open: our rename of Work does not
    // touch it.
    let database = running.database.clone();
    let theirs = database_of_folders(Shape { home: "Garden", ..Shape::default() });
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());

    let written = written_folder(running.call(&rename("Work", "Office")));

    assert_eq!(written.now_at.as_deref(), Some("Office"));
    let file = running.file();
    let paths: Vec<String> = match running.call(&Request::VaultFolders { prompt: false }) {
        Response::VaultFolders { folders } => {
            folders.into_iter().map(|folder| folder.path).collect()
        }
        other => panic!("(response): expected vault-folders | received: {other:?}"),
    };
    assert!(
        paths.contains(&"Garden".to_owned()),
        "(folders): expected their rename kept | received: {paths:?}"
    );
    assert!(paths.contains(&"Office".to_owned()), "(folders): expected ours | received: {paths:?}");
    assert_eq!(folder_of_item(&file, "build-server").as_deref(), Some("Office"));
}

fn remove_work() -> Request {
    Request::VaultFolderRemove { folder: "Work".into() }
}

/// The removal of `Work` was refused as a conflict, recorded as one, and took nothing.
fn assert_work_kept(running: &FolderDaemon, response: Response, expected: &str) {
    let (reason, message) = refusal_reason(response, ErrorCode::Failed);
    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(message.contains(expected), "(message): expected {expected:?} | received: {message}");
    let items = running.file().items().unwrap();
    for name in ["build-server", "prod-box"] {
        assert!(
            items.iter().any(|item| item.name == name),
            "(items outside the bin): expected {name} | received: {items:?}"
        );
    }
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1
            && audit[0].contains(r#""outcome":"refused""#)
            && audit[0].contains(r#""reason":"conflict""#)
            && audit[0].contains(r#""approval":"confirm""#),
        "(audit): expected one approved removal refused as a conflict | received: {audit:?}"
    );
}

#[test]
fn a_folder_that_gained_an_item_while_the_dialog_is_open_is_not_removed() {
    let running =
        FolderDaemon::start("folders-remove-gained", Shape::default(), &[DialogAnswer::Approve]);
    let theirs = database_of_folders(Shape { with_ssh_key: true, ..Shape::default() });
    reloaded_while_open(&running, theirs);

    let response = running.call(&remove_work());

    assert_work_kept(&running, response, "2 item(s) | received: 3 item(s) now");
}

#[test]
fn a_folder_approved_for_the_bin_is_not_deleted_for_good_when_the_bin_is_turned_off() {
    let running =
        FolderDaemon::start("folders-remove-bin-off", Shape::default(), &[DialogAnswer::Approve]);
    reloaded_while_open(
        &running,
        database_of_folders(Shape { with_bin: false, ..Shape::default() }),
    );

    let response = running.call(&remove_work());

    assert_work_kept(&running, response, "deletes for good now");
}

#[test]
fn a_folder_another_program_renamed_while_the_dialog_is_open_is_not_removed() {
    let running =
        FolderDaemon::start("folders-remove-renamed", Shape::default(), &[DialogAnswer::Approve]);
    reloaded_while_open(&running, database_of_folders(Shape { work: "Job", ..Shape::default() }));

    let response = running.call(&remove_work());

    assert_work_kept(&running, response, "renamed, moved or removed meanwhile");
}

#[test]
fn an_entry_that_names_a_key_in_the_folder_by_the_end_of_the_dialog_keeps_the_folder() {
    let key_entry = "\n[keys.deploy]\nsource = \"vault\"\nitem = \"deploy\"\ngate = \"none\"\n";
    let shape = Shape { with_ssh_key: true, ssh_key_name: "staging", ..Shape::default() };
    let running = FolderDaemon::start_with(
        "folders-remove-named-meanwhile",
        key_entry,
        true,
        &database_of_folders(shape),
        &[DialogAnswer::Approve],
    );
    // The same three items, the key now under the name the entry gives.
    let theirs = database_of_folders(Shape { ssh_key_name: "deploy", ..shape });
    reloaded_while_open(&running, theirs);

    let response = running.call(&remove_work());

    assert_work_kept(&running, response, "[keys.deploy] names \"deploy\"");
}

/// Removes `Work` for good while another program saves the database as `theirs`.
fn assert_work_not_deleted(label: &str, arrival: Arrival, theirs: Shape) {
    let ours = Shape { with_bin: false, ..Shape::default() };
    assert_deletion_refused(label, &remove_work(), ours, arrival, theirs);
}

#[test]
fn a_folder_with_an_item_edited_in_the_file_is_not_deleted_for_good() {
    let theirs = Shape { with_bin: false, build_password: "pw-theirs", ..Shape::default() };
    assert_work_not_deleted("folders-edit-saved", Arrival::Saved, theirs);
}

#[test]
fn a_folder_with_an_item_edited_and_reloaded_is_not_deleted_for_good() {
    let theirs = Shape { with_bin: false, build_password: "pw-theirs", ..Shape::default() };
    assert_work_not_deleted("folders-edit-reloaded", Arrival::Reloaded, theirs);
}

#[test]
fn a_folder_given_an_empty_subfolder_in_the_file_is_not_deleted_for_good() {
    let theirs = Shape { with_bin: false, empty_subfolder: true, ..Shape::default() };
    assert_work_not_deleted("folders-subfolder-saved", Arrival::Saved, theirs);
}

#[test]
fn a_folder_given_an_empty_subfolder_and_reloaded_is_not_deleted_for_good() {
    let theirs = Shape { with_bin: false, empty_subfolder: true, ..Shape::default() };
    assert_work_not_deleted("folders-subfolder-reloaded", Arrival::Reloaded, theirs);
}

#[test]
fn a_folder_whose_contents_changed_while_the_dialog_is_open_still_goes_to_the_bin() {
    let running =
        FolderDaemon::start("folders-edit-to-bin", Shape::default(), &[DialogAnswer::Approve]);
    let theirs = Shape { build_password: "pw-theirs", ..Shape::default() };
    reloaded_while_open(&running, database_of_folders(theirs));

    let written = written_folder(running.call(&remove_work()));

    assert!(!written.deleted_for_good);
    let trashed = running.file().trashed_items().unwrap();
    assert!(
        trashed.iter().any(|item| item.name == "build-server"),
        "(trash): expected build-server | received: {trashed:?}"
    );
}

#[test]
fn what_a_database_that_cannot_be_edited_would_delete_is_refused_to_read() {
    let shape = Shape { uneditable: true, ..Shape::default() };
    let running = FolderDaemon::start("folders-digest-uneditable", shape, &[]);

    let received = running.file().deletion_digest(Deletion::RecycleBin, &[0; 32]);

    assert!(
        matches!(&received, Err(WriteError::Refused(reason)) if reason.contains("attachment")),
        "(deletion digest): expected refused for the attachment reference | received: {received:?}"
    );
}

#[test]
fn a_folder_is_made_in_the_group_named_and_at_the_top_level() {
    let running = FolderDaemon::start(
        "folders-create",
        Shape::default(),
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    let create = |name: &str, parent: Option<&str>| Request::VaultFolderCreate {
        name: name.to_owned(),
        parent: parent.map(str::to_owned),
    };

    let inner = written_folder(running.call(&create("Racks", Some("Work"))));
    let top = written_folder(running.call(&create("Travel", None)));
    let (reason, message) = refusal_reason(running.call(&create("a/b", None)), ErrorCode::Failed);

    assert_eq!((inner.folder.as_str(), top.folder.as_str()), ("Work/Racks", "Travel"));
    assert_eq!(reason, "invalid-folder-name", "{message}");
    let folders = VaultWriting::folders(&running.file()).unwrap();
    let paths: Vec<String> = folders.iter().map(|folder| folder.path.join("/")).collect();
    for made in ["Work/Racks", "Travel"] {
        assert!(paths.iter().any(|path| path == made), "({made}): received {paths:?}");
    }
}

/// Regression: of two folders with one id a write named by one's path changed the other, and
/// a folder without an id was left out of the list and of what the dialog counted.
#[test]
fn a_folder_without_an_id_of_its_own_is_listed_and_refused_before_the_dialog() {
    let writer = Kdbx4Writer::new();
    let login = |byte: u8, name: &str| vec![TestEntry::login(byte, name, "ana", "pw")];
    let groups = vec![
        group(WORK_UUID, "Work", login(21, "one"), Vec::new()),
        group(
            WORK_UUID,
            "Old",
            login(22, "two"),
            vec![group([15; 16], "Sub", login(23, "three"), vec![])],
        ),
        group(
            HOME_UUID,
            "Home",
            login(24, "four"),
            vec![group([0; 16], "Nil", login(25, "five"), vec![])],
        ),
        group([16; 16], "Plain", Vec::new(), Vec::new()),
    ];
    let root = TestGroup { uuid: [1; 16], name: "Root".into(), entries: Vec::new(), groups };
    let xml = database_xml("Written", None, &root, &mut writer.protector());
    let bytes = writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), None).unwrap(), &xml);
    let running =
        FolderDaemon::start_with("folders-shared-id", "", true, &bytes, &[DialogAnswer::Approve]);

    let listed_now = match running.call(&Request::VaultFolders { prompt: false }) {
        Response::VaultFolders { folders } => folders,
        other => panic!("(list): expected the folders | received: {other:?}"),
    };
    assert_eq!(
        listed(&listed_now),
        [
            ("Work", 1, false),
            ("Old", 2, false),
            ("Old/Sub", 1, false),
            ("Home", 2, false),
            ("Home/Nil", 1, false),
            ("Plain", 0, false),
        ],
        "(list): expected every folder, and each item counted under its own"
    );
    let create = Request::VaultFolderCreate { name: "New".into(), parent: Some("Old".into()) };
    for (what, request) in [
        ("rename", rename("Old", "Newer")),
        ("rename the first", rename("Work", "Newer")),
        ("move", move_to("Old", Some("Plain"))),
        ("move into", move_to("Plain", Some("Old"))),
        ("remove", Request::VaultFolderRemove { folder: "Old".into() }),
        ("remove without an id", Request::VaultFolderRemove { folder: "Home/Nil".into() }),
        ("create in", create),
    ] {
        let (reason, message) = refusal_reason(running.call(&request), ErrorCode::Failed);
        assert_eq!(reason, "invalid-folder", "({what}): received: {message}");
        assert!(message.contains("identifier (UUID) of its own"), "({what}): {message}");
    }
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(fs::read(&running.database).unwrap(), bytes, "(file): expected it untouched");

    // An item is not put in such a folder, and a folder write by the id alone is refused.
    let mut account = running.file();
    for folder in ["Old", "Work/New"] {
        let refused = VaultWriting::folder(&account, folder);
        assert!(
            matches!(&refused, Err(WriteError::Refused(reason)) if reason.contains("of its own")),
            "(item into {folder}): expected a refusal | received: {refused:?}"
        );
    }
    let id = "0a".repeat(16);
    let write = crate::vault::FolderWrite::Remove { id: &id };
    let refused = VaultWriting::start_folder_write(&mut account, write).map(|_| ());
    assert!(
        matches!(&refused, Err(WriteError::Refused(reason)) if reason.contains("of its own")),
        "(removal by id): expected a refusal | received: {refused:?}"
    );
    let write = crate::vault::FolderWrite::Remove { id: &"ab".repeat(16) };
    match VaultWriting::start_folder_write(&mut account, write).map(|_| ()) {
        // Which vault to list is for the caller to say: the caller adds the command.
        Err(WriteError::ItemMissing(reason)) => {
            assert!(!reason.contains("`chaveiro"), "(missing folder): received: {reason}");
        }
        other => panic!("(missing folder): expected it missing | received: {other:?}"),
    }

    // It goes with the folder above it, and the dialog counts what it holds.
    let above = Request::VaultFolderRemove { folder: "Home".into() };
    assert_eq!(written_folder(running.call(&above)).items, 2, "(remove the folder above)");
    assert_eq!(only_question(&running.dialog).action, prompt::Action::DeleteFolder { items: 2 });
}
