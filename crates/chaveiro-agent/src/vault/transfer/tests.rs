// SPDX-License-Identifier: GPL-3.0-or-later

//! #502: an import is one write of every item, approved once, and a second run creates
//! nothing twice.

use std::fs;
use std::path::{Path, PathBuf};

use chaveiro_kdbx::CompositeKey;
use chaveiro_kdbx::test_support::{Kdbx4Writer, TestGroup, database_xml};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ImportLoss, Request, Response, VaultImportColumn, VaultImportFormat, VaultImportReport,
};
use chaveiro_ssh::agent::Requester;

use crate::control::Caller;
use crate::daemon::tests::Sandbox;
use crate::daemon::{Daemon, Replacements};
use crate::test_support::freed_memory::unwiped_copies_freed;
use crate::test_support::{DialogAnswer, ScratchDirectory, ScriptedDialog, client_caller};
use crate::vault::keepass::{Backups, KeePassAccount, KeePassLocation};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD};
use crate::vault::{EditableItem, VaultAccount, VaultWriting};

const PASSWORD: &str = "correct horse battery staple";

const CSV: &str = "name,username,password,url,folder,favorite\n\
    Mail,ana,correct horse battery staple,https://mail.example,Work/Mail,1\n\
    Bank,ana,pw2,https://bank.example,Work/Mail,\n\
    Forum,bo,pw3,https://forum.example,,\n";

/// A daemon over one vault, unlocked, whose dialog answers from a script.
struct Importing {
    daemon: Daemon,
    sandbox: Sandbox,
    dialog: ScriptedDialog,
    scratch: ScratchDirectory,
}

impl Importing {
    fn start(
        label: &str,
        config: &str,
        account: Box<dyn VaultAccount>,
        answers: &[DialogAnswer],
    ) -> Self {
        let sandbox = Sandbox::new(label, config);
        let mut script = vec![DialogAnswer::Secret(MASTER_PASSWORD)];
        script.extend_from_slice(answers);
        let dialog = ScriptedDialog::answering(&script);
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            named_vault_accounts: std::iter::once(("main".to_owned(), account)).collect(),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let scratch = ScratchDirectory::created(label);
        let importing = Self { daemon, sandbox, dialog, scratch };
        let unlocked = importing.call(&Request::VaultUnlock);
        assert!(matches!(unlocked, Response::Vault(_)), "(unlock): {unlocked:?}");
        importing
    }

    /// A daemon over an empty KeePass database, which the path returned names.
    fn keepass(label: &str, answers: &[DialogAnswer]) -> (Self, PathBuf, ScratchDirectory) {
        let files = ScratchDirectory::created(&format!("{label}-database"));
        let path = files.path().join("vault.kdbx");
        let writer = Kdbx4Writer::new();
        let root = TestGroup {
            uuid: [1; 16],
            name: "Root".into(),
            entries: Vec::new(),
            groups: Vec::new(),
        };
        let xml = database_xml("Imported", None, &root, &mut writer.protector());
        let key = CompositeKey::new(Some(MASTER_PASSWORD), None).unwrap();
        fs::write(&path, writer.write(&key, &xml)).unwrap();
        let config = format!(
            "[vaults.main]\nkind = \"keepass\"\npath = \"{}\"\nlock_after = \"never\"\n\
             cli_gate = \"confirm\"\n",
            path.to_string_lossy().replace('\\', "/")
        );
        let account =
            account_over(&path).with_backups(Backups::of(&path, &files.path().join("state"), 10));
        (Self::start(label, &config, Box::new(account), answers), path, files)
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.scratch.path().join(name);
        fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn call(&self, request: &Request) -> Response {
        let requester = Requester::default();
        let caller = Caller { vault: Some("main"), ..client_caller(&requester) };
        crate::control::respond(self.daemon.state(), request, &caller)
    }

    fn import(&self, file: &str, format: VaultImportFormat) -> VaultImportReport {
        report(self.call(&import_request(file, format)))
    }

    /// The dialogs after the unlock.
    fn shown(&self) -> Vec<prompt::PromptRequest> {
        self.dialog.shown().into_iter().skip(1).collect()
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.sandbox.options.paths.audit_log()).unwrap_or_default()
    }
}

fn account_over(path: &Path) -> KeePassAccount {
    let location =
        KeePassLocation { database: path.to_owned(), key_file: None, accept_weak_kdf: true };
    KeePassAccount::open(location, &path.with_extension("cache"))
}

fn import_request(file: &str, format: VaultImportFormat) -> Request {
    Request::VaultImport {
        file: file.to_owned(),
        format,
        columns: Vec::new(),
        duplicates: false,
        dry_run: false,
        prompt: false,
    }
}

fn report(response: Response) -> VaultImportReport {
    match response {
        Response::VaultImport(report) => report,
        other => panic!("(vault import): expected a report | received: {other:?}"),
    }
}

fn error(response: Response) -> String {
    match response {
        Response::Error(error) => error.message,
        other => panic!("(vault import): expected an error | received: {other:?}"),
    }
}

fn left(report: &VaultImportReport, what: ImportLoss) -> u32 {
    report.left_out.iter().find(|left| left.what == what).map_or(0, |left| left.count)
}

#[test]
fn a_csv_file_lands_in_a_keepass_database_once_however_often_it_is_imported() {
    let (importing, path, _files) = Importing::keepass("import-keepass", &[DialogAnswer::Approve]);
    let file = importing.file("logins.csv", CSV);

    let first = importing.import(&file, VaultImportFormat::Csv);
    let second = importing.import(&file, VaultImportFormat::Csv);

    assert!(first.imported, "(first run): expected it written | received: {first:?}");
    assert_eq!((first.counts.logins, first.counts.new_folders), (3, 1));
    assert_eq!(first.folders, ["Work/Mail"]);
    assert_eq!(left(&first, ImportLoss::Favorite), 1);
    assert!(!second.imported, "(second run): expected nothing written | received: {second:?}");
    assert_eq!(second.counts.duplicates, 3);
    assert_eq!(second.counts.logins, 0);
    // One dialog for the first run, none for a run that would add nothing.
    let shown = importing.shown();
    assert_eq!(shown.len(), 1, "(dialogs): expected one | received: {shown:?}");
    let prompt::Action::ImportItems { counts, .. } = &shown[0].action else {
        panic!("(dialog): expected an import | received: {:?}", shown[0].action);
    };
    assert_eq!(counts.logins, 3);
    let audit = importing.audit();
    assert!(
        audit.contains("\"import\"") && !audit.contains(PASSWORD) && !audit.contains("pw2"),
        "(audit log): expected an import and no value | received: {audit}"
    );
    drop(importing);

    // The file, read cold: one group for both entries of the folder.
    let mut reopened = account_over(&path);
    reopened.unlock(MASTER_PASSWORD).unwrap();
    let items = reopened.items().unwrap();
    let mut names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["Bank", "Forum", "Mail"]);
    let folders: Vec<String> = reopened
        .database_capability()
        .unwrap()
        .folders()
        .unwrap()
        .into_iter()
        .map(|folder| folder.path.join("/"))
        .collect();
    assert_eq!(folders, ["Work", "Work/Mail"]);
    let mail = items.iter().find(|item| item.name == "Mail").unwrap();
    let EditableItem::Login(login) = reopened.editable_item(&mail.id).unwrap() else {
        panic!("(Mail): expected a login");
    };
    assert_eq!(login.password.as_deref().map(String::as_str), Some(PASSWORD));
}

#[test]
fn an_import_copies_the_database_before_it_saves() {
    let (importing, path, files) = Importing::keepass("import-backup", &[DialogAnswer::Approve]);
    let file = importing.file("logins.csv", CSV);
    let before = fs::read(&path).unwrap();

    importing.import(&file, VaultImportFormat::Csv);

    let directory = Backups::of(&path, &files.path().join("state"), 10).directory().to_owned();
    let copies: Vec<Vec<u8>> = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| fs::read(entry.unwrap().path()).unwrap())
        .collect();
    assert_eq!(
        copies,
        [before],
        "(copies in {}): expected the file as it was",
        directory.display()
    );
}

#[test]
fn a_database_that_cannot_be_copied_is_not_imported_into() {
    let (importing, path, files) = Importing::keepass("import-no-backup", &[DialogAnswer::Approve]);
    let file = importing.file("logins.csv", CSV);
    let before = fs::read(&path).unwrap();
    // A file where the directory of the copies would be made.
    fs::write(files.path().join("state"), "in the way").unwrap();

    let refused = error(importing.call(&import_request(&file, VaultImportFormat::Csv)));

    assert!(refused.contains("expected a copy before the change"), "{refused}");
    assert_eq!(fs::read(&path).unwrap(), before, "(database): expected nothing written");
}

#[test]
fn duplicates_are_created_when_asked_for() {
    let (importing, _path, _files) =
        Importing::keepass("import-duplicates", &[DialogAnswer::Approve, DialogAnswer::Approve]);
    let file = importing.file("logins.csv", CSV);
    importing.import(&file, VaultImportFormat::Csv);
    let mut request = import_request(&file, VaultImportFormat::Csv);
    if let Request::VaultImport { duplicates, .. } = &mut request {
        *duplicates = true;
    }

    let again = report(importing.call(&request));

    assert_eq!((again.counts.logins, again.counts.duplicates), (3, 0));
    assert!(again.imported);
}

#[test]
fn a_denied_import_and_a_dry_run_write_nothing() {
    let (importing, path, _files) = Importing::keepass("import-denied", &[DialogAnswer::Deny]);
    let file = importing.file("logins.csv", CSV);
    let before = fs::read(&path).unwrap();
    let mut dry = import_request(&file, VaultImportFormat::Csv);
    if let Request::VaultImport { dry_run, .. } = &mut dry {
        *dry_run = true;
    }

    let previewed = report(importing.call(&dry));
    let asked_for_the_preview = importing.shown().len();
    let denied = error(importing.call(&import_request(&file, VaultImportFormat::Csv)));

    assert!(!previewed.imported && previewed.counts.logins == 3, "{previewed:?}");
    assert_eq!(asked_for_the_preview, 0);
    assert!(denied.contains("vault import"), "{denied}");
    assert_eq!(fs::read(&path).unwrap(), before);
}

/// An export of one login protected with `file password`, made with Python's `hashlib` and
/// OpenSSL rather than with chaveiro: PBKDF2 with 5000 iterations.
const PROTECTED_EXPORT: &str = r#"{"encrypted": true, "passwordProtected": true, "salt": "AAECAwQFBgcICQoLDA0ODw==", "kdfType": 0, "kdfIterations": 5000, "encKeyValidation_DO_NOT_EDIT": "2.AQEBAQEBAQEBAQEBAQEBAQ==|IYrRQr8JoWvLcJhRMEDPg0zYgRK3VropaKI5IHD5yIZsh7/V/0aErhLr4V4GHO+u|cfyyPKf1f8+Gwzqtis2AjrzH5J0SaXODEpetnLOTNk8=", "data": "2.AgICAgICAgICAgICAgICAg==|yFpee/hFmRpoi7R0WNrHtjWHvVWXkporCYF9DSc/ygbFRjvOZ3j/XBW/KrYAouGCDCbrFXr1ywBEMBb83yaif65zoyp57gS2vz7yyyweNEx0pJLdPWsWnSTdAqLieCI9yaIjvVdPtT5hhCrqkZdGrA==|MpVN8ZAPksp9TA4y0bfRYJOf6WQUSoqudaEqt2Gkbbk="}"#;

#[test]
fn a_protected_export_asks_for_its_password_until_it_opens() {
    let (importing, _path, _files) = Importing::keepass(
        "import-protected",
        &[
            DialogAnswer::Secret("wrong"),
            DialogAnswer::Secret("file password"),
            DialogAnswer::Approve,
        ],
    );
    let file = importing.file("export.json", PROTECTED_EXPORT);
    let mut peek = import_request(&file, VaultImportFormat::BitwardenJson);
    if let Request::VaultImport { dry_run, .. } = &mut peek {
        *dry_run = true;
    }

    let peeked = report(importing.call(&peek));
    let asked_for_the_peek = importing.shown().len();
    let imported = importing.import(&file, VaultImportFormat::BitwardenJson);

    assert!(peeked.needs_password && asked_for_the_peek == 0, "{peeked:?}");
    assert!(imported.imported && imported.counts.logins == 1, "{imported:?}");
    let shown = importing.shown();
    assert_eq!(shown[0].action, prompt::Action::OpenImport);
    assert!(matches!(shown.last().unwrap().action, prompt::Action::ImportItems { .. }));
}

#[test]
fn an_account_is_sent_every_item_in_one_write_with_a_master_password_for_ssh_keys() {
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let importing = Importing::start(
        "import-account",
        "[vaults.main]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n",
        Box::new(account),
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    let export = serde_json::json!({
        "encrypted": false,
        "items": [
            {"type": 1, "name": "Mail", "reprompt": 1, "login": {"password": PASSWORD}},
            {"type": 2, "name": "Unwanted"},
            {"type": 5, "name": "Key", "sshKey": {
                "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----",
                "publicKey": "ssh-ed25519 AAAA",
                "keyFingerprint": "SHA256:x"
            }}
        ]
    });
    let file = importing.file("export.json", &export.to_string());

    let imported = importing.import(&file, VaultImportFormat::BitwardenJson);

    assert!(imported.imported, "{imported:?}");
    assert_eq!(left(&imported, ImportLoss::Refused), 1);
    assert_eq!(server.writes(), ["import Mail, Key"]);
    let shown = importing.shown();
    assert_eq!(shown[0].ask, prompt::Ask::MasterPassword, "(an SSH key among the items)");
}

#[test]
fn an_import_leaves_no_unwiped_copy_of_a_password() {
    let (importing, _path, _files) = Importing::keepass("import-wiping", &[DialogAnswer::Approve]);
    let file = importing.file("logins.csv", CSV);

    let mut imported = None;
    let freed = unwiped_copies_freed(PASSWORD.as_bytes(), || {
        imported = Some(importing.import(&file, VaultImportFormat::Csv));
    });

    assert!(imported.unwrap().imported);
    assert_eq!(freed, 0, "(import): expected no unwiped copy of the password freed");
}

#[test]
fn a_file_that_cannot_be_imported_is_refused_before_anything_is_asked() {
    let (importing, _path, _files) = Importing::keepass("import-refused", &[]);
    let big = importing.file("big.csv", &"a".repeat(10 * 1024 * 1024 + 1));
    let columns = vec![VaultImportColumn { field: "name".into(), header: "Nope".into() }];
    let file = importing.file("logins.csv", CSV);
    let mut unmapped = import_request(&file, VaultImportFormat::Csv);
    if let Request::VaultImport { columns: wanted, .. } = &mut unmapped {
        *wanted = columns;
    }

    let relative = error(importing.call(&import_request("a.csv", VaultImportFormat::Csv)));
    let too_big = error(importing.call(&import_request(&big, VaultImportFormat::Csv)));
    let no_column = error(importing.call(&unmapped));

    assert!(relative.contains("expected an absolute path"), "{relative}");
    assert!(too_big.contains("expected at most 10485760 bytes"), "{too_big}");
    assert!(no_column.contains("expected a column with that header"), "{no_column}");
    assert!(importing.shown().is_empty());
}
