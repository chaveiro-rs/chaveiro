// SPDX-License-Identifier: GPL-3.0-or-later

//! #502: an import is one write of every item, approved once, and a second run creates
//! nothing twice.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use chaveiro_kdbx::CompositeKey;
use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestField, TestGroup, database_xml};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    Request, Response, TransferLoss, VaultExportFormat, VaultExportReport, VaultImportColumn,
    VaultImportFormat, VaultImportReport,
};
use chaveiro_ssh::agent::Requester;
use zeroize::Zeroizing;

use crate::control::Caller;
use crate::daemon::tests::Sandbox;
use crate::daemon::{Daemon, Replacements};
use crate::test_support::freed_memory::{following_live_blocks, unwiped_copies_freed};
use crate::test_support::{DialogAnswer, ScratchDirectory, ScriptedDialog, client_caller};
use crate::vault::keepass::{Backups, KeePassAccount, KeePassLocation};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD, fixture};
use crate::vault::{
    EditableItem, ItemExtras, PlannedWrite, VaultAccount, VaultService, VaultWriting,
};

const PASSWORD: &str = "correct horse battery staple";

const CSV: &str = "name,username,password,url,folder,favorite\n\
    Mail,ana,correct horse battery staple,https://mail.example,Work/Mail,1\n\
    Bank,ana,pw2,https://bank.example,Work/Mail,\n\
    Forum,bo,pw3,https://forum.example,,\n";

#[test]
fn what_is_left_out_is_counted_whole_and_named_as_the_report_asks() {
    let mut left_out = super::LeftOut::default();
    for name in ["Bank", "Mail"] {
        left_out.add(TransferLoss::Passkeys, name.to_owned());
    }

    let counted: Vec<_> = left_out.counted().iter().map(|left| (left.what, left.count)).collect();
    let omissions = left_out.omissions(|names| names.iter().take(1).cloned().collect());

    assert_eq!(counted, [(TransferLoss::Passkeys, 2)]);
    assert_eq!((omissions[0].count, omissions[0].names.as_slice()), (2, &["Bank".to_owned()][..]));
}

#[test]
fn seen_items_are_told_from_others_by_any_value_and_by_their_order() {
    let parsed = super::bitwarden_json::plain(EVERYTHING).unwrap();
    let items: Vec<_> = parsed.items.into_iter().map(|parsed| parsed.item).collect();
    let seen = super::SeenItems::take(items.clone()).unwrap();
    let mut noted = items.clone();
    let super::ItemContent::Item(EditableItem::Note(note)) = &mut noted[1].content else {
        panic!("(item 1): expected a note | received: {:?}", noted[1].content);
    };
    note.notes = Some(Zeroizing::new("the key is elsewhere".to_owned()));
    let mut moved = items.clone();
    moved[0].folder = None;
    let mut reordered = items.clone();
    reordered.swap(0, 1);

    assert!(seen.are(&items).unwrap(), "(the same items): expected them known");
    for (what, other) in [
        ("another note", &noted[..]),
        ("another folder", &moved[..]),
        ("another order", &reordered[..]),
        ("one fewer", &items[1..]),
    ] {
        assert!(!seen.are(other).unwrap(), "({what}): expected a difference");
    }
    let again = super::SeenItems::take(items).unwrap();
    assert!(again.digest != seen.digest, "(two requests): expected a key for each");
}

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

fn left(report: &VaultImportReport, what: TransferLoss) -> u32 {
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
    assert_eq!(left(&first, TransferLoss::Favorite), 1);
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
    let folders: Vec<String> = VaultWriting::folders(&reopened)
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
    assert_eq!(left(&imported, TransferLoss::Refused), 1);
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

const EVERYTHING: &str = r#"{"encrypted":false,
  "folders":[{"id":"a","name":"Work/Mail"}],
  "items":[
    {"type":1,"name":"Mail","folderId":"a","notes":"main box",
     "login":{"username":"ana","password":"correct horse battery staple",
              "totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://mail.example"}]},
     "fields":[{"name":"pin","value":"4729","type":1},{"name":"host","value":"mx","type":0}]},
    {"type":2,"name":"Wifi","notes":"the key is under the mat"},
    {"type":3,"name":"Visa","card":{"cardholderName":"Ana","brand":"Visa",
     "number":"4111111111111111","expMonth":"4","expYear":"2031","code":"123"}},
    {"type":4,"name":"Ana","identity":{"firstName":"Ana","ssn":"078-05-1120"}}
  ]}"#;

fn export_request(file: &Path, format: VaultExportFormat, unencrypted: bool) -> Request {
    Request::VaultExport { file: file.to_string_lossy().into_owned(), format, unencrypted }
}

fn exported(response: Response) -> VaultExportReport {
    match response {
        Response::VaultExport(report) => report,
        other => panic!("(vault export): expected a report | received: {other:?}"),
    }
}

/// Every item of the database at `path` with its content and folder, sorted by name.
fn contents_of(path: &Path) -> Vec<(String, Option<String>, EditableItem)> {
    let mut account = account_over(path);
    account.unlock(MASTER_PASSWORD).unwrap();
    let mut contents: Vec<_> = account
        .items()
        .unwrap()
        .into_iter()
        .map(|item| {
            let mut content = account.editable_item(&item.id).unwrap();
            content.set_folder_id(None);
            (item.name, item.folder, content)
        })
        .collect();
    contents.sort_by(|a, b| a.0.cmp(&b.0));
    contents
}

/// A KeePass vault holding [`EVERYTHING`], whose dialog then answers `answers`.
fn holding_everything(
    label: &str,
    answers: &[DialogAnswer],
) -> (Importing, PathBuf, ScratchDirectory) {
    let mut script = vec![DialogAnswer::Approve];
    script.extend_from_slice(answers);
    let (vault, path, files) = Importing::keepass(label, &script);
    let file = vault.file("everything.json", EVERYTHING);
    assert!(vault.import(&file, VaultImportFormat::BitwardenJson).imported);
    (vault, path, files)
}

#[test]
fn a_protected_export_imports_into_an_empty_vault_as_it_was() {
    let (source, source_path, _source_files) = holding_everything(
        "export-source",
        &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Secret("file password")],
    );
    let (target, target_path, _target_files) = Importing::keepass(
        "export-target",
        &[DialogAnswer::Secret("file password"), DialogAnswer::Approve],
    );
    let out = source.scratch.path().join("out.json");

    let report =
        exported(source.call(&export_request(&out, VaultExportFormat::BitwardenJson, false)));
    let imported = target.import(&out.to_string_lossy(), VaultImportFormat::BitwardenJson);

    assert_eq!(
        (report.counts.logins, report.counts.notes, report.counts.cards),
        (1, 1, 1),
        "{report:?}"
    );
    assert!(imported.imported && imported.counts.items() == 4, "{imported:?}");
    let written = fs::read_to_string(&out).unwrap();
    assert!(
        written.contains("\"passwordProtected\":true") && !written.contains(PASSWORD),
        "(file): expected it encrypted | received: {written}"
    );
    let shown = source.shown();
    let asked: Vec<_> = shown.iter().skip(1).map(|request| request.ask).collect();
    assert_eq!(asked, [prompt::Ask::MasterPassword, prompt::Ask::NewPassword]);
    let audit = source.audit();
    assert!(
        audit.contains("\"export\"") && !audit.contains(PASSWORD),
        "(audit log): expected an export and no value | received: {audit}"
    );
    drop((source, target));
    assert_eq!(contents_of(&target_path), contents_of(&source_path));
}

#[test]
fn an_export_to_a_new_keepass_database_holds_every_item() {
    let (source, source_path, files) = holding_everything(
        "export-keepass",
        &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    // Beside the database, which outlives the daemon.
    let out = files.path().join("out.kdbx");

    let report = exported(source.call(&export_request(&out, VaultExportFormat::Keepass, false)));

    assert_eq!(report.counts.items(), 4, "{report:?}");
    drop(source);
    assert_eq!(contents_of(&out), contents_of(&source_path));
}

#[test]
fn an_unencrypted_export_is_plain_and_the_dialog_says_so() {
    let (source, _path, _files) =
        holding_everything("export-plain", &[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let out = source.scratch.path().join("out.json");

    exported(source.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    assert!(fs::read_to_string(&out).unwrap().contains(PASSWORD));
    let shown = source.shown();
    assert!(
        matches!(
            shown.last().unwrap().action,
            prompt::Action::ExportItems { unencrypted: true, .. }
        ),
        "{shown:?}"
    );
}

#[test]
fn an_export_refuses_a_taken_path_before_asking_and_writes_nothing_when_denied() {
    let (source, _path, _files) = holding_everything("export-refused", &[DialogAnswer::Deny]);
    let taken = source.scratch.path().join("taken.json");
    fs::write(&taken, "mine").unwrap();
    let out = source.scratch.path().join("out.json");

    let existing =
        error(source.call(&export_request(&taken, VaultExportFormat::BitwardenJson, false)));
    let asked_for_a_taken_path = source.shown().len();
    let plain_keepass = error(source.call(&export_request(&out, VaultExportFormat::Keepass, true)));
    let denied = error(source.call(&export_request(&out, VaultExportFormat::BitwardenJson, false)));

    assert!(existing.contains("an export replaces none"), "{existing}");
    // The one dialog of the import that filled the vault.
    assert_eq!(asked_for_a_taken_path, 1);
    assert!(plain_keepass.contains("always encrypted"), "{plain_keepass}");
    assert!(denied.contains("vault export"), "{denied}");
    assert_eq!(fs::read_to_string(&taken).unwrap(), "mine");
    assert!(!out.exists(), "(denied export): expected no file");
}

/// The last audit record of a write, as (outcome, reason, approval).
fn last_write(audit: &str) -> (String, Option<String>, Option<String>) {
    let record: serde_json::Value = audit
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .rfind(|record: &serde_json::Value| record["action"] == "write")
        .unwrap_or_else(|| {
            panic!("(audit log): expected a record of a write | received: {audit:?}")
        });
    let text = |key: &str| record[key].as_str().map(str::to_owned);
    (text("outcome").unwrap_or_default(), text("reason"), text("approval"))
}

/// Regression: a file password question that ended for any reason was recorded as denied,
/// with no reason.
#[test]
fn an_export_records_why_its_file_password_did_not_come() {
    for (label, answer, outcome, reason) in [
        ("denied", DialogAnswer::Deny, "denied", "user-denied"),
        ("silence", DialogAnswer::Silence, "denied", "timeout"),
    ] {
        let (source, _path, _files) = holding_everything(
            &format!("export-password-{label}"),
            &[DialogAnswer::Secret(MASTER_PASSWORD), answer],
        );
        let out = source.scratch.path().join("out.json");

        error(source.call(&export_request(&out, VaultExportFormat::BitwardenJson, false)));

        assert_eq!(
            last_write(&source.audit()),
            (outcome.to_owned(), Some(reason.to_owned()), Some("master-password".to_owned())),
            "({label}): expected the outcome, its reason and the approval before it"
        );
        assert!(!out.exists(), "({label}): expected no file");
    }
}

/// Regression: an approved export that could not read the vault again left no record.
#[test]
fn an_export_that_cannot_read_the_vault_after_the_approval_is_recorded() {
    let login = chaveiro_vault::model::LoginItem {
        name: "GitHub".into(),
        password: None,
        notes: None,
        username: None,
        totp: None,
        uris: Vec::new(),
        fields: Vec::new(),
        favorite: false,
        folder_id: None,
    };
    let account = FakeVaultAccount::locked().with_content("login-1", &EditableItem::Login(login));
    let server = account.server();
    let source = Importing::start(
        "export-unreadable",
        "[vaults.main]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n",
        Box::new(account),
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    source.dialog.while_open(move || server.make_extras_unreadable());
    let out = source.scratch.path().join("out.json");

    error(source.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    assert_eq!(
        last_write(&source.audit()),
        ("failed".to_owned(), Some("unavailable".to_owned()), Some("master-password".to_owned())),
        "(vault unreadable): expected the failure recorded with the approval"
    );
    assert!(!out.exists(), "(vault unreadable): expected no file");
}

/// Regression: an import left the key list to the change follower, so a connection made
/// right after the answer could miss its keys.
#[test]
fn an_imported_ssh_key_is_served_when_the_import_answers() {
    let (vault, _path, _files) =
        Importing::keepass("import-served", &[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let export = serde_json::json!({"items": [{"type": 5, "name": "Deploy", "sshKey": {
        "privateKey": fixture("id_ed25519_plain"), "publicKey": "", "keyFingerprint": ""
    }}]});
    let file = vault.file("key.json", &export.to_string());

    assert!(vault.import(&file, VaultImportFormat::BitwardenJson).imported);

    let served: Vec<String> =
        vault.daemon.state().agent.statuses().into_iter().map(|key| key.name).collect();
    assert_eq!(served, ["Deploy"], "(keys served as the import answers)");
}

#[test]
fn organization_items_stay_out_of_an_export() {
    let organizations = chaveiro_vault::model::LoginItem {
        name: "Shared".into(),
        password: Some(Zeroizing::new("hidden-from-me".into())),
        notes: None,
        username: None,
        totp: None,
        uris: Vec::new(),
        fields: Vec::new(),
        favorite: false,
        folder_id: None,
    };
    let account = FakeVaultAccount::locked()
        .with_content(
            "own",
            &EditableItem::Login(chaveiro_vault::model::LoginItem {
                name: "Own".into(),
                ..organizations.clone()
            }),
        )
        .with_content("shared", &EditableItem::Login(organizations))
        .with_organization("shared");
    let exporting = Importing::start(
        "export-organization",
        "[vaults.main]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n\
         cli_gate = \"none\"\n",
        Box::new(account),
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    let out = exporting.scratch.path().join("out.json");

    let report =
        exported(exporting.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    assert_eq!(report.counts.logins, 1, "{report:?}");
    assert_eq!(report.left_out[0].what, TransferLoss::OrganizationItem);
    assert_eq!(report.left_out[0].names, ["Shared"]);
    assert!(!fs::read_to_string(&out).unwrap().contains("Shared"));
    // A gate that asks nothing for a write still asks for the master password here.
    assert_eq!(exporting.shown()[0].ask, prompt::Ask::MasterPassword);
}

#[test]
fn an_ssh_key_leaves_in_an_export_and_comes_back() {
    let key = fixture("id_ed25519_plain");
    let export = serde_json::json!({"encrypted": false, "items": [{
        "type": 5, "name": "Deploy", "sshKey": {
            "privateKey": key, "publicKey": "", "keyFingerprint": ""
        }
    }]});
    let (vault, _path, _files) = Importing::keepass(
        "export-ssh",
        &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    let file = vault.file("key.json", &export.to_string());
    assert!(vault.import(&file, VaultImportFormat::BitwardenJson).imported);
    let out = vault.scratch.path().join("out.json");

    let report =
        exported(vault.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    assert_eq!(report.counts.ssh_keys, 1, "{report:?}");
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    let ssh = &written["items"][0]["sshKey"];
    assert!(
        ssh["privateKey"].as_str().unwrap().starts_with("-----BEGIN OPENSSH PRIVATE KEY")
            && ssh["keyFingerprint"].as_str().unwrap().starts_with("SHA256:"),
        "{ssh}"
    );
}

#[test]
fn an_export_reports_the_history_and_passkeys_a_file_does_not_get() {
    let (vault, path, _files) =
        Importing::keepass("export-losses", &[DialogAnswer::Secret(MASTER_PASSWORD)]);
    drop(vault);
    let writer = Kdbx4Writer::new();
    let mut entry = TestEntry::login(7, "GitHub", "octo", PASSWORD);
    entry.fields.push(TestField {
        key: "KPEX_PASSKEY_USERNAME".into(),
        value: "octo".into(),
        protected: false,
    });
    entry.history.push(TestEntry::login(7, "GitHub", "octo", "an older one"));
    let root =
        TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![entry], groups: Vec::new() };
    let xml = database_xml("Imported", None, &root, &mut writer.protector());
    let key = CompositeKey::new(Some(MASTER_PASSWORD), None).unwrap();
    fs::write(&path, writer.write(&key, &xml)).unwrap();
    let config = format!(
        "[vaults.main]\nkind = \"keepass\"\npath = \"{}\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n",
        path.to_string_lossy().replace('\\', "/")
    );
    let exporting = Importing::start(
        "export-losses-again",
        &config,
        Box::new(account_over(&path)),
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    let out = exporting.scratch.path().join("out.json");

    let report =
        exported(exporting.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    let left: Vec<TransferLoss> = report.left_out.iter().map(|left| left.what).collect();
    assert_eq!(left, [TransferLoss::Passkeys, TransferLoss::PasswordHistory], "{report:?}");
    assert!(!fs::read_to_string(&out).unwrap().contains("an older one"));
}

/// Regression: one entry with the id of another made the whole export fail.
#[test]
fn an_export_leaves_out_entries_that_share_an_id_and_writes_the_rest() {
    let (vault, path, _files) =
        Importing::keepass("export-shared-id", &[DialogAnswer::Secret(MASTER_PASSWORD)]);
    drop(vault);
    let writer = Kdbx4Writer::new();
    let entries = vec![
        TestEntry::login(7, "First", "ana", "first's password"),
        TestEntry::login(7, "Second", "ana", "second's password"),
        TestEntry::login(8, "Other", "ana", "other's password"),
    ];
    let root = TestGroup { uuid: [1; 16], name: "Root".into(), entries, groups: Vec::new() };
    let xml = database_xml("Imported", None, &root, &mut writer.protector());
    let key = CompositeKey::new(Some(MASTER_PASSWORD), None).unwrap();
    fs::write(&path, writer.write(&key, &xml)).unwrap();
    let config = format!(
        "[vaults.main]\nkind = \"keepass\"\npath = \"{}\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n",
        path.to_string_lossy().replace('\\', "/")
    );
    let exporting = Importing::start(
        "export-shared-id-again",
        &config,
        Box::new(account_over(&path)),
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    let out = exporting.scratch.path().join("out.json");

    let report =
        exported(exporting.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    assert_eq!(report.counts.logins, 1, "{report:?}");
    let left: Vec<_> = report.left_out.iter().map(|left| (left.what, &left.names[..])).collect();
    assert_eq!(left, [(TransferLoss::SharedId, &["First".to_owned(), "Second".to_owned()][..])]);
    let written = fs::read_to_string(&out).unwrap();
    assert!(written.contains("other's password"));
    for left_out in ["first's password", "second's password"] {
        assert!(!written.contains(left_out), "(file): expected {left_out} left out");
    }
}

#[test]
fn a_password_history_leaves_in_an_export_and_lands_in_a_keepass_entry() {
    let account = FakeVaultAccount::locked()
        .with_content(
            "own",
            &EditableItem::Login(chaveiro_vault::model::LoginItem {
                name: "GitHub".into(),
                password: Some(Zeroizing::new("current".into())),
                uris: Vec::new(),
                fields: Vec::new(),
                username: None,
                totp: None,
                notes: None,
                favorite: false,
                folder_id: None,
            }),
        )
        .with_password_history("own", &["first", "second"])
        .with_extras("own", ItemExtras { history: 2, ..ItemExtras::default() });
    let exporting = Importing::start(
        "export-history",
        "[vaults.main]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n\
         cli_gate = \"none\"\n",
        Box::new(account),
        &[DialogAnswer::Secret(MASTER_PASSWORD)],
    );
    let out = exporting.scratch.path().join("out.json");

    let report =
        exported(exporting.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    assert!(report.left_out.is_empty(), "(history): expected it carried | received: {report:?}");
    let text = fs::read_to_string(&out).unwrap();
    let written: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        written["items"][0]["passwordHistory"],
        serde_json::json!([
            {"password": "second", "lastUsedDate": "2026-12-01T10:00:00.000Z"},
            {"password": "first", "lastUsedDate": "2026-12-01T10:00:00.000Z"}
        ])
    );

    let (vault, path, _files) =
        Importing::keepass("import-history", &[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let file = vault.file("in.json", &text);
    let imported = vault.import(&file, VaultImportFormat::BitwardenJson);
    assert!(imported.imported && imported.left_out.is_empty(), "{imported:?}");
    let mut reopened = account_over(&path);
    reopened.unlock(MASTER_PASSWORD).unwrap();
    let id = reopened.items().unwrap()[0].id.clone();
    let versions = reopened.database_capability().unwrap().history(&id).unwrap();
    let saved: Vec<Option<i64>> = versions.iter().map(|version| version.saved).collect();
    assert_eq!(saved, [Some(1_796_119_200); 2], "(history): expected two dated versions");
}

/// A note of [`EVERYTHING`], which no dialog or report shows.
const NOTE: &str = "the key is under the mat";

/// Regression: an export held every item it had read, secrets included, until both its
/// dialogs were answered.
#[test]
fn an_export_holds_nothing_it_read_while_its_dialogs_are_open() {
    for (label, format) in
        [("json", VaultExportFormat::BitwardenJson), ("keepass", VaultExportFormat::Keepass)]
    {
        let (source, _path, _files) = holding_everything(
            &format!("export-held-{label}"),
            &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Secret("file password")],
        );
        let out = source.scratch.path().join("out");
        let held = source.dialog.copies_held_while_open(NOTE, 2);

        let report =
            exported(following_live_blocks(|| source.call(&export_request(&out, format, false))));

        assert_eq!(report.counts.items(), 4, "({label}): {report:?}");
        assert_eq!(
            *held.lock().unwrap(),
            [0, 0],
            "({label}, copies of a note held in each dialog): expected none"
        );
    }
}

/// Regression: an import held the items of a protected file, opened with its password,
/// until its approval dialog was answered.
#[test]
fn an_import_holds_nothing_it_read_while_its_approval_is_open() {
    let (source, _path, _files) = holding_everything(
        "import-held-source",
        &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Secret("file password")],
    );
    let protected = source.scratch.path().join("protected.json");
    exported(source.call(&export_request(&protected, VaultExportFormat::BitwardenJson, false)));
    for (label, text, answers, expected) in [
        (
            "protected",
            fs::read_to_string(&protected).unwrap(),
            &[DialogAnswer::Secret("file password"), DialogAnswer::Approve][..],
            &[0, 0][..],
        ),
        ("plain", EVERYTHING.to_owned(), &[DialogAnswer::Approve], &[0]),
    ] {
        let (target, path, _target_files) =
            Importing::keepass(&format!("import-held-{label}"), answers);
        let file = target.file("in.json", &text);
        let held = target.dialog.copies_held_while_open(NOTE, expected.len());

        let imported =
            following_live_blocks(|| target.import(&file, VaultImportFormat::BitwardenJson));

        assert!(imported.imported, "({label}): {imported:?}");
        assert_eq!(
            *held.lock().unwrap(),
            expected,
            "({label}, copies of a note held in each dialog): expected none"
        );
        drop(target);
        assert_eq!(contents_of(&path).len(), 4, "({label}): expected every item written");
    }
}

/// Makes the vault lock, and unlock again, while dialog `number` from now is open, counted
/// from 1.
fn lock_and_unlock_in_dialog(importing: &Importing, number: usize) {
    fn arm(dialog: &ScriptedDialog, number: usize, service: Arc<VaultService>) {
        let then = dialog.clone();
        dialog.while_open(move || {
            if number > 1 {
                return arm(&then, number - 1, service);
            }
            assert!(service.lock("test"), "(lock in the dialog): expected it unlocked before");
            service.prove_password(MASTER_PASSWORD).unwrap();
        });
    }
    let service = Arc::clone(&importing.daemon.state().vault_for(Some("main")).unwrap().service);
    arm(&importing.dialog, number, service);
}

/// Regression: a vault that locked while an export asked, and was unlocked again, was
/// exported all the same.
#[test]
fn a_lock_during_either_dialog_ends_an_export_without_a_file() {
    for number in [1, 2] {
        let (source, _path, _files) = holding_everything(
            &format!("export-locked-{number}"),
            &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Secret("file password")],
        );
        let out = source.scratch.path().join("out.json");
        lock_and_unlock_in_dialog(&source, number);

        let refused =
            error(source.call(&export_request(&out, VaultExportFormat::BitwardenJson, false)));

        assert!(
            refused.contains("expected the vault to stay unlocked"),
            "(lock in dialog {number}): expected the lock named | received: {refused}"
        );
        assert!(!out.exists(), "(lock in dialog {number}): expected no file");
        assert_eq!(
            last_write(&source.audit()),
            (
                "refused".to_owned(),
                Some("vault-locked".to_owned()),
                Some("master-password".to_owned())
            ),
            "(lock in dialog {number}): expected the refusal recorded with the approval"
        );
    }
}

#[test]
fn a_lock_during_the_approval_ends_an_import_with_nothing_written() {
    let (importing, path, _files) = Importing::keepass("import-locked", &[DialogAnswer::Approve]);
    let file = importing.file("logins.csv", CSV);
    let before = fs::read(&path).unwrap();
    lock_and_unlock_in_dialog(&importing, 1);

    let refused = error(importing.call(&import_request(&file, VaultImportFormat::Csv)));

    assert!(refused.contains("expected the vault to stay unlocked"), "{refused}");
    assert_eq!(fs::read(&path).unwrap(), before, "(database): expected nothing written");
}

/// Regression: the lock was recorded as a change of the vault, with the reason `conflict`.
#[test]
fn a_lock_during_the_sync_of_an_approved_import_is_recorded_as_a_lock() {
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let importing = Importing::start(
        "import-locked-in-sync",
        "[vaults.main]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n",
        Box::new(account),
        &[DialogAnswer::Approve],
    );
    let service = Arc::clone(&importing.daemon.state().vault_for(Some("main")).unwrap().service);
    // The unlock starts a sync in the background. Once it is answered, the next one is the
    // import's.
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.syncs_started() == 0 || server.fetches() < server.syncs_started() {
        assert!(
            Instant::now() < deadline,
            "(vault after its unlock): expected its sync answered | received: {} started, {} \
             answered",
            server.syncs_started(),
            server.fetches()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let file = importing.file("logins.csv", CSV);
    let synced = server.syncs_started();

    let refused = std::thread::scope(|scope| {
        let (held, network_held) = mpsc::channel();
        let (server, service) = (&server, &service);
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
        let refused = error(importing.call(&import_request(&file, VaultImportFormat::Csv)));
        let locked = locking.join().unwrap();
        assert!(locked, "(lock during the sync): expected the vault unlocked before");
        refused
    });

    assert!(refused.contains("expected an unlocked vault"), "(import): received: {refused}");
    // A lock while the dialog was open is `refused`: this one came with the write under way.
    let (outcome, reason, approval) = last_write(&importing.audit());
    assert_eq!(
        (outcome.as_str(), reason.as_deref(), approval.as_deref()),
        ("failed", Some("vault-locked"), Some("confirm")),
        "(audit): expected the lock as the reason of the approved import"
    );
    assert!(server.writes().is_empty(), "(server): expected nothing written");
}

#[test]
fn an_export_refuses_a_vault_whose_password_changed_while_the_dialog_was_open() {
    let (source, _path, _files) =
        holding_everything("export-changed", &[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let out = source.scratch.path().join("out.json");
    let service = Arc::clone(&source.daemon.state().vault_for(Some("main")).unwrap().service);
    source.dialog.while_open(move || {
        let items = service.items().unwrap();
        let mail = items.iter().find(|item| item.name == "Mail").unwrap();
        let change = |item| match item {
            EditableItem::Login(mut login) => {
                login.password = Some(Zeroizing::new("another one".to_owned()));
                Ok(EditableItem::Login(login))
            }
            other => Ok(other),
        };
        service.write(&PlannedWrite::Edit { id: &mail.id, change: &change }).unwrap();
    });

    let refused = error(source.call(&export_request(&out, VaultExportFormat::BitwardenJson, true)));

    assert!(refused.contains("received: one changed meanwhile"), "{refused}");
    assert!(!out.exists(), "(changed vault): expected no file");
}
