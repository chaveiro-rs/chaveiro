// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of the writes to a KeePass database file: what each command leaves in the file,
//! what a save that fails or that meets another program's save leaves, and what stays
//! readable after a save.

use std::io;
use std::sync::Mutex;

use chaveiro_kdbx::Uuid;
use chaveiro_kdbx::test_support::TestField;
use chaveiro_platform::safe_replace::{ReplaceSteps, SystemSteps};
use chaveiro_ssh::key::inspect_private_key_text;
use chaveiro_vault::model::{
    CardItem, CustomField, CustomValue, IdentityItem, LoginItem, LoginUri, NoteItem, SshKeyItem,
};
use zeroize::Zeroizing;

use super::*;
use crate::vault::{EditableItem, VaultWrite, WriteDone, WriteError};

/// Runs one write as the service does: plans it under the account, sends it without, and
/// hands what came back to the account.
fn run(account: &mut KeePassAccount, write: VaultWrite<'_>) -> Result<WriteDone, WriteError> {
    let send = account.start_write(write)?;
    let sent = send();
    account.finish_write(sent)
}

/// `run`, for a write that is to go through with its file read again.
pub(super) fn run_ok(account: &mut KeePassAccount, write: VaultWrite<'_>) -> WriteDone {
    let done = run(account, write)
        .unwrap_or_else(|error| panic!("(write): expected it to go through | received: {error}"));
    assert!(done.synced.is_ok(), "(write): expected the file taken | received: {:?}", done.synced);
    done
}

pub(super) fn secret(text: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(text.to_owned()))
}

pub(super) fn a_login(name: &str) -> LoginItem {
    LoginItem {
        name: name.to_owned(),
        notes: secret("kept in a note"),
        username: Some("bob".to_owned()),
        password: secret("pw-bob"),
        totp: None,
        uris: vec![LoginUri::new("https://one.example"), LoginUri::new("https://two.example")],
        fields: vec![
            CustomField::text("Account", "7"),
            CustomField::hidden("PIN", Zeroizing::new("1234".to_owned())),
        ],
        favorite: false,
        folder_id: None,
    }
}

/// A fresh account over the file as it is now, unlocked.
pub(super) fn reopened(scratch: &Scratch) -> KeePassAccount {
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    account
}

/// Entry `id` with every value opened.
pub(super) fn entry_of(account: &KeePassAccount, id: &str) -> chaveiro_kdbx::Entry {
    account.unlocked.as_ref().unwrap().entries.entry(id).unwrap()
}

pub(super) fn string_of(account: &KeePassAccount, id: &str, key: &str) -> Option<String> {
    entry_of(account, id).field(key).map(|field| field.value.expose().to_owned())
}

fn history_len(account: &KeePassAccount, id: &str) -> usize {
    let uuid = mapping::uuid_of_id(id).unwrap();
    account.unlocked.as_ref().unwrap().editor().unwrap().history_of(uuid).len()
}

pub(super) fn editable_login(account: &KeePassAccount, id: &str) -> LoginItem {
    match account.editable_item(id).unwrap() {
        EditableItem::Login(login) => login,
        other => panic!("(editable item {id}): expected a login | received: {other:?}"),
    }
}

/// A root group of `entries` with a recycle bin, as KeePassXC makes one.
fn written_database_with_bin(writer: &Kdbx4Writer, entries: Vec<TestEntry>) -> Vec<u8> {
    let bin = TestGroup {
        uuid: [9; 16],
        name: "Recycle Bin".into(),
        entries: Vec::new(),
        groups: Vec::new(),
    };
    let root = TestGroup { uuid: [1; 16], name: "Root".into(), entries, groups: vec![bin] };
    let mut protector = writer.protector();
    let xml = database_xml("Written", Some([9; 16]), &root, &mut protector);
    writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), None).unwrap(), &xml)
}

/// Two logins, one with what chaveiro does not show: an attachment, a legacy one-time
/// code and two old versions.
fn two_logins(writer: &mut Kdbx4Writer) -> Vec<TestEntry> {
    writer.binaries.push(b"the report".to_vec());
    let mut first = TestEntry::login(1, "alpha", "alice", "pw-alice");
    first.fields.push(field("Notes", "alpha notes", true));
    first.fields.push(field("Account", "A-1", false));
    first.fields.push(field("TOTP Seed", "JBSWY3DPEHPK3PXP", true));
    first.attachments = vec![("report.txt".to_owned(), 0)];
    first.history = vec![
        TestEntry::login(1, "alpha", "old-alice", "pw-old"),
        TestEntry::login(1, "alpha", "older-alice", "pw-older"),
    ];
    let second = TestEntry::login(2, "beta", "bert", "pw-bert");
    vec![first, second]
}

pub(super) fn database_of_two_logins(writer: &mut Kdbx4Writer) -> Vec<u8> {
    let entries = two_logins(writer);
    written_database(writer, entries)
}

fn database_of_two_logins_with_bin(writer: &mut Kdbx4Writer) -> Vec<u8> {
    let entries = two_logins(writer);
    written_database_with_bin(writer, entries)
}

pub(super) fn file_bytes(scratch: &Scratch) -> Vec<u8> {
    fs::read(scratch.database()).unwrap()
}

pub(super) fn names_beside_database(scratch: &Scratch) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&scratch.directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "cache")
        .collect();
    names.sort();
    names
}

// ----- what each command leaves in the file -----

#[test]
fn a_login_added_through_the_account_reads_back_with_every_field_from_a_fresh_account() {
    let scratch = Scratch::new("write-add");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    let before = file_bytes(&scratch);

    let done = run_ok(&mut account, VaultWrite::CreateLogin(&a_login("gamma")));
    assert_ne!(file_bytes(&scratch), before, "(file after a create): expected new bytes");

    // The account that wrote shows it, and so does one that reads the file cold.
    for account in [&account, &reopened(&scratch)] {
        let items = account.items().unwrap();
        let gamma = item_named(&items, "gamma");
        assert_eq!(gamma.id, done.item_id);
        assert_eq!(gamma.item_type, ItemType::Login);
        assert_eq!(gamma.username.as_deref(), Some("bob"));
        assert_eq!(gamma.uris, ["https://one.example", "https://two.example"]);
        let fields: Vec<(&str, FieldKind)> =
            gamma.custom_fields.iter().map(|field| (field.name.as_str(), field.kind)).collect();
        assert_eq!(fields, [("Account", FieldKind::Text), ("PIN", FieldKind::Hidden)]);
        assert_eq!(revealed(account, gamma, SecretField::Password).as_deref(), Some("pw-bob"));
        assert_eq!(revealed(account, gamma, SecretField::Notes).as_deref(), Some("kept in a note"));
        assert_eq!(revealed(account, gamma, SecretField::CustomField(1)).as_deref(), Some("1234"));
        // KeePassXC's own name for the second address.
        assert_eq!(
            string_of(account, &gamma.id, "KP2A_URL").as_deref(),
            Some("https://two.example")
        );
        assert_eq!(items.len(), 3);
    }
}

/// 2023-11-14T22:13:20Z: the instant the codes of a TOTP are compared at.
const CODE_TIME: u64 = 1_700_000_000;

const BARE_SEED: &str = "JBSWY3DPEHPK3PXP";
const STEAM_SEED: &str = "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ";

/// The code `value` gives at [`CODE_TIME`] for Bitwarden, whose readings of a TOTP value
/// `chaveiro-totp` follows.
fn bitwarden_code(value: &str) -> String {
    let totp = chaveiro_totp::Totp::parse(value).unwrap();
    totp.generate(CODE_TIME).as_str().to_owned()
}

#[test]
fn a_totp_written_in_any_bitwarden_form_is_stored_the_way_keepassxc_reads_it_and_gives_the_same_codes()
 {
    let scratch = Scratch::new("write-totp-forms");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let uri = "otpauth://totp/Mail:bob?secret=JBSWY3DPEHPK3PXP&issuer=Mail&digits=8&period=60";
    let steam = format!("steam://{STEAM_SEED}");
    let cases = [
        // (item name, Bitwarden's value, the `otp` string, what an edit reads back)
        (
            "bare",
            BARE_SEED.to_owned(),
            format!("otpauth://totp/bare?secret={BARE_SEED}"),
            format!("otpauth://totp/bare?secret={BARE_SEED}"),
        ),
        (
            "spaced & lower",
            "jbsw y3dp ehpk 3pxp".to_owned(),
            format!("otpauth://totp/spaced%20%26%20lower?secret={BARE_SEED}"),
            format!("otpauth://totp/spaced%20%26%20lower?secret={BARE_SEED}"),
        ),
        (
            "steam",
            steam.clone(),
            format!("otpauth://totp/steam?secret={STEAM_SEED}&period=30&digits=5&encoder=steam"),
            steam.clone(),
        ),
        ("uri", uri.to_owned(), uri.to_owned(), uri.to_owned()),
    ];
    let mut ids = Vec::new();
    for (name, value, _, _) in &cases {
        let mut login = a_login(name);
        login.totp = secret(value);
        ids.push(run_ok(&mut account, VaultWrite::CreateLogin(&login)).item_id);
    }

    let account = reopened(&scratch);
    for ((name, value, otp, read_back), id) in cases.iter().zip(&ids) {
        assert_eq!(string_of(&account, id, "otp").as_deref(), Some(otp.as_str()), "({name}): otp");
        let code = account.reveal(id, SecretField::Totp, CODE_TIME).unwrap().unwrap();
        assert_eq!(code.value.as_str(), bitwarden_code(value), "({name}): code at {CODE_TIME}");
        // A second write of the item as it was read changes nothing.
        let read = editable_login(&account, id);
        assert_eq!(read.totp.as_deref().map(String::as_str), Some(read_back.as_str()), "({name})");
        assert_eq!(
            bitwarden_code(read.totp.as_deref().unwrap()),
            bitwarden_code(value),
            "({name}): the code of the value read back"
        );
    }
}

#[test]
fn an_edit_that_leaves_the_totp_alone_keeps_the_otp_string_and_one_that_changes_it_converts_it() {
    let scratch = Scratch::new("write-totp-edit");
    let steam_uri = format!(
        "otpauth://totp/Steam:me?secret={STEAM_SEED}&period=30&digits=5&issuer=Steam&encoder=steam"
    );
    let mut entry = TestEntry::login(1, "game", "me", "pw");
    entry.fields.push(field("otp", &steam_uri, true));
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), vec![entry]));
    let mut account = reopened(&scratch);
    let id = item_named(&account.items().unwrap(), "game").id.clone();

    // KeePassXC's Steam URI is Bitwarden's `steam://`, which Bitwarden could not read as a URI.
    let mut login = editable_login(&account, &id);
    assert_eq!(login.totp.as_deref().map(String::as_str), Some(&*format!("steam://{STEAM_SEED}")));
    login.password = secret("pw-2");
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    let account_after = reopened(&scratch);
    assert_eq!(
        string_of(&account_after, &id, "otp").as_deref(),
        Some(steam_uri.as_str()),
        "(otp after an edit of the password): expected the string as KeePassXC wrote it"
    );

    // A new value is converted as a new login's is.
    let mut account = account_after;
    let mut login = editable_login(&account, &id);
    login.totp = secret(BARE_SEED);
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    let account = reopened(&scratch);
    assert_eq!(
        string_of(&account, &id, "otp").as_deref(),
        Some(format!("otpauth://totp/game?secret={BARE_SEED}").as_str())
    );
    let code = account.reveal(&id, SecretField::Totp, CODE_TIME).unwrap().unwrap();
    assert_eq!(code.value.as_str(), bitwarden_code(BARE_SEED));
}

#[test]
fn a_secure_note_is_added_as_an_entry_with_a_title_and_notes() {
    let scratch = Scratch::new("write-note");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let note = NoteItem {
        name: "wifi".to_owned(),
        notes: secret("the password is on the fridge"),
        fields: vec![CustomField::text("Room", "kitchen")],
        favorite: false,
        folder_id: None,
    };
    run_ok(&mut account, VaultWrite::CreateNote(&note));

    let account = reopened(&scratch);
    let items = account.items().unwrap();
    let wifi = item_named(&items, "wifi");
    assert_eq!(wifi.item_type, ItemType::SecureNote);
    assert_eq!(
        revealed(&account, wifi, SecretField::Notes).as_deref(),
        Some("the password is on the fridge")
    );
    assert_eq!(wifi.custom_fields.len(), 1);
}

#[test]
fn an_edit_changes_what_the_user_changed_and_keeps_what_chaveiro_does_not_show() {
    let scratch = Scratch::new("write-edit");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    let alpha = item_named(&account.items().unwrap(), "alpha").id.clone();
    assert_eq!(history_len(&account, &alpha), 2);

    let mut login = editable_login(&account, &alpha);
    login.username = Some("alice-2".to_owned());
    login.password = secret("pw-alice-2");
    login.fields.push(CustomField::text("Added", "yes"));
    let done = run_ok(&mut account, VaultWrite::UpdateLogin { id: &alpha, item: &login });
    assert_eq!(done.item_id, alpha);

    let account = reopened(&scratch);
    assert_eq!(string_of(&account, &alpha, "UserName").as_deref(), Some("alice-2"));
    assert_eq!(string_of(&account, &alpha, "Password").as_deref(), Some("pw-alice-2"));
    assert_eq!(string_of(&account, &alpha, "Account").as_deref(), Some("A-1"));
    assert_eq!(string_of(&account, &alpha, "Added").as_deref(), Some("yes"));
    // What the listing never shows is still there, byte for byte.
    assert_eq!(string_of(&account, &alpha, "TOTP Seed").as_deref(), Some("JBSWY3DPEHPK3PXP"));
    let alpha_entry = entry_of(&account, &alpha);
    let report = alpha_entry.attachment("report.txt").unwrap();
    assert_eq!(report.data.expose(), b"the report");
    // The version before the edit joined the two old ones.
    assert_eq!(history_len(&account, &alpha), 3);
    // The other entry is as it was.
    let beta = item_named(&account.items().unwrap(), "beta").id.clone();
    assert_eq!(string_of(&account, &beta, "UserName").as_deref(), Some("bert"));
    assert_eq!(history_len(&account, &beta), 0);
}

/// The copies `backups` holds, as their bytes, oldest first.
pub(super) fn backup_copies(directory: &Path) -> Vec<Vec<u8>> {
    let mut paths: Vec<PathBuf> =
        fs::read_dir(directory).unwrap().map(|entry| entry.unwrap().path()).collect();
    paths.sort();
    paths.iter().map(|path| fs::read(path).unwrap()).collect()
}

#[test]
fn the_first_save_of_an_unlock_copies_the_database_as_it_was() {
    let scratch = Scratch::new("write-backup");
    scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
    let before = file_bytes(&scratch);
    let backups = Backups::of(&scratch.database(), &scratch.cache(), 5);
    let directory = backups.directory().to_path_buf();
    let mut account = scratch.account_accepting_weak_kdf().with_backups(backups);
    account.unlock(WRITTEN_PASSWORD).unwrap();
    assert!(!directory.exists(), "(unlock): expected no copy before a change");

    run_ok(&mut account, VaultWrite::CreateLogin(&a_login("gamma")));
    run_ok(&mut account, VaultWrite::CreateLogin(&a_login("delta")));
    assert!(
        backup_copies(&directory) == [before.clone()],
        "(two saves of one unlock): expected one copy, of the file before the first"
    );

    let between = file_bytes(&scratch);
    account.lock();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    run_ok(&mut account, VaultWrite::CreateLogin(&a_login("epsilon")));
    assert!(
        backup_copies(&directory) == [before, between],
        "(save after another unlock): expected a second copy, of the file before it"
    );
}

#[test]
fn a_save_whose_backup_fails_writes_nothing() {
    let scratch = Scratch::new("write-backup-fails");
    scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
    let before = file_bytes(&scratch);
    // A file where the state directory goes.
    let blocked = scratch.directory.join("blocked");
    fs::write(&blocked, "in the way").unwrap();
    let backups = Backups::of(&scratch.database(), &blocked, 5);
    let mut account = scratch.account_accepting_weak_kdf().with_backups(backups);
    account.unlock(WRITTEN_PASSWORD).unwrap();

    let error = run(&mut account, VaultWrite::CreateLogin(&a_login("gamma"))).unwrap_err();

    let text = error.to_string();
    assert!(
        text.contains("expected a copy before the change") && text.contains("nothing was written"),
        "(save without its copy): received: {text}"
    );
    assert_eq!(file_bytes(&scratch), before, "(database): expected it untouched");
}

#[test]
fn removing_a_second_address_and_a_custom_field_removes_their_strings() {
    let scratch = Scratch::new("write-remove-strings");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let id = run_ok(&mut account, VaultWrite::CreateLogin(&a_login("gamma"))).item_id;

    let mut login = editable_login(&account, &id);
    assert_eq!(login.uris.len(), 2, "(addresses read back): expected both");
    login.uris.truncate(1);
    login.fields.retain(|field| field.name.as_deref() != Some("PIN"));
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });

    let account = reopened(&scratch);
    assert_eq!(string_of(&account, &id, "KP2A_URL"), None);
    assert_eq!(string_of(&account, &id, "PIN"), None);
    assert_eq!(string_of(&account, &id, "URL").as_deref(), Some("https://one.example"));
}

#[test]
fn a_note_is_edited_by_its_title_and_notes() {
    let scratch = Scratch::new("write-edit-note");
    let writer = Kdbx4Writer::new();
    let mut note = TestEntry::login(5, "memo", "", "");
    note.fields.push(field("Notes", "first draft", true));
    scratch.hold_bytes(&written_database(&writer, vec![note]));
    let mut account = reopened(&scratch);
    let id = item_named(&account.items().unwrap(), "memo").id.clone();
    let EditableItem::Note(mut item) = account.editable_item(&id).unwrap() else {
        panic!("(editable item): expected a secure note");
    };
    item.notes = secret("second draft");
    run_ok(&mut account, VaultWrite::UpdateNote { id: &id, item: &item });
    assert_eq!(string_of(&reopened(&scratch), &id, "Notes").as_deref(), Some("second draft"));
}

#[test]
fn trash_moves_an_entry_to_the_recycle_bin_and_restore_brings_it_back() {
    let scratch = Scratch::new("write-trash");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins_with_bin(&mut writer));
    let mut account = reopened(&scratch);
    let beta = item_named(&account.items().unwrap(), "beta").id.clone();
    assert!(
        !account.trash_deletes_for_good(),
        "(database with a recycle bin): expected a trash to move the entry | received: a delete"
    );

    run_ok(&mut account, VaultWrite::Trash { id: &beta });
    let account_cold = reopened(&scratch);
    for account in [&account, &account_cold] {
        assert_eq!(
            account.trashed_items().unwrap().iter().map(|item| &item.name[..]).collect::<Vec<_>>(),
            ["beta"]
        );
        assert!(account.items().unwrap().iter().all(|item| item.name != "beta"));
    }
    // In the bin the entry is neither edited nor trashed again, and says to restore it.
    let binned = account.trashed_items().unwrap().remove(0);
    assert!(binned.edit_refusal.as_deref().is_some_and(|why| why.contains("restore it first")));
    assert!(binned.trash_refusal.is_some() && binned.restore_refusal.is_none());

    let mut account = account_cold;
    run_ok(&mut account, VaultWrite::Restore { id: &beta });
    let account = reopened(&scratch);
    assert!(account.trashed_items().unwrap().is_empty());
    assert!(account.items().unwrap().iter().any(|item| item.name == "beta"));
}

#[test]
fn trash_deletes_the_entry_when_the_database_has_no_recycle_bin() {
    let scratch = Scratch::new("write-trash-no-bin");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    let beta = item_named(&account.items().unwrap(), "beta").id.clone();
    // What the dialog tells before the write is what the write then does.
    assert!(
        account.trash_deletes_for_good(),
        "(database without a recycle bin): expected a trash to delete | received: a move"
    );

    run_ok(&mut account, VaultWrite::Trash { id: &beta });
    let account = reopened(&scratch);
    assert!(account.trashed_items().unwrap().is_empty());
    assert_eq!(account.items().unwrap().len(), 1);
    assert!(
        account.trash_deletes_for_good(),
        "(database without a recycle bin, read again): expected a trash to delete"
    );
}

#[test]
fn a_locked_database_does_not_claim_a_trash_deletes() {
    let scratch = Scratch::new("write-trash-locked");
    scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
    let account = scratch.account_accepting_weak_kdf();
    assert!(
        !account.trash_deletes_for_good(),
        "(locked database): expected false, nothing is known of its bin"
    );
}

/// `vault rm beta` through a daemon whose vault is a database of two logins, with the
/// dialog approving: what it was asked, the daemon's answer and its audit log.
mod through_the_daemon {
    use chaveiro_prompt_proto as prompt;
    use chaveiro_proto::{Request, Response};
    use chaveiro_ssh::agent::Requester;

    use super::*;
    use crate::control::respond;
    use crate::daemon::tests::{KEEPASS_VAULT_SECTION, Sandbox, config_with_key};
    use crate::daemon::{Daemon, Replacements};
    use crate::test_support::{DialogAnswer, ScriptedDialog, client_caller};

    pub(super) struct Removed {
        pub(super) dialog: Vec<prompt::PromptRequest>,
        pub(super) answer: Response,
        /// What `vault-status` said just before the remove: what a client words its
        /// button and its waiting line by.
        pub(super) status_before: Response,
        pub(super) audit: Vec<String>,
        /// The database file as it is after the remove.
        pub(super) database: PathBuf,
        /// Keeps the daemon's directories until the test is done.
        _sandbox: Sandbox,
    }

    pub(super) fn remove_beta(label: &str, with_bin: bool) -> Removed {
        let config = format!("{}{KEEPASS_VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new(label, &config);
        let database = sandbox.options.home.join("work.kdbx");
        let mut writer = Kdbx4Writer::new();
        let bytes = if with_bin {
            database_of_two_logins_with_bin(&mut writer)
        } else {
            database_of_two_logins(&mut writer)
        };
        fs::write(&database, bytes).unwrap();
        let location =
            KeePassLocation { database: database.clone(), key_file: None, accept_weak_kdf: true };
        let mut account = KeePassAccount::open(location, &sandbox.options.paths.cache_dir);
        account.unlock(WRITTEN_PASSWORD).unwrap();

        let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            vault_account: Some(Box::new(account)),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let requester = Requester::default();
        let caller = client_caller(&requester);
        let status_before = respond(daemon.state(), &Request::VaultStatus, &caller);
        let answer = respond(daemon.state(), &Request::VaultTrash { item: "beta".into() }, &caller);
        let audit = fs::read_to_string(sandbox.options.paths.audit_log())
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(r#""action":"write""#))
            .map(str::to_owned)
            .collect();
        Removed {
            dialog: dialog.shown(),
            answer,
            status_before,
            audit,
            database,
            _sandbox: sandbox,
        }
    }
}

#[test]
fn removing_from_a_database_without_a_bin_asks_to_delete_for_good_and_says_it_did() {
    let removed = through_the_daemon::remove_beta("rm-no-bin-daemon", false);

    let chaveiro_proto::Response::Vault(status) = &removed.status_before else {
        panic!("(status): expected vault | received: {:?}", removed.status_before);
    };
    assert!(
        status.trash_deletes_for_good,
        "(vault-status, no recycle bin): expected trash_deletes_for_good, so the window words \
         its waiting line as a delete | received: {status:?}"
    );

    let [asked] = removed.dialog.as_slice() else {
        panic!("(dialog): expected one question | received: {:?}", removed.dialog);
    };
    assert_eq!(
        asked.action,
        chaveiro_prompt_proto::Action::DeleteItem,
        "(dialog for rm, no recycle bin): expected the delete for good | received: {:?}",
        asked.action
    );
    let chaveiro_proto::Response::VaultWritten(written) = &removed.answer else {
        panic!("(answer): expected vault-written | received: {:?}", removed.answer);
    };
    assert!(
        written.deleted_for_good && written.item == "beta",
        "(answer for rm, no recycle bin): expected beta deleted for good | received: {written:?}"
    );
    assert!(
        removed.audit.len() == 1 && removed.audit[0].contains(r#""purpose":"delete""#),
        "(audit): expected one write with purpose delete | received: {:?}",
        removed.audit
    );
    // And the file agrees: the entry is gone and nothing is in a bin to restore.
    let account = {
        let mut account = KeePassAccount::open(
            KeePassLocation {
                database: removed.database.clone(),
                key_file: None,
                accept_weak_kdf: true,
            },
            &removed.database.with_extension("cache"),
        );
        account.unlock(WRITTEN_PASSWORD).unwrap();
        account
    };
    assert!(account.items().unwrap().iter().all(|item| item.name != "beta"));
    assert!(account.trashed_items().unwrap().is_empty());
}

#[test]
fn removing_from_a_database_with_a_bin_still_asks_to_move_to_the_trash() {
    let removed = through_the_daemon::remove_beta("rm-bin-daemon", true);

    let chaveiro_proto::Response::Vault(status) = &removed.status_before else {
        panic!("(status): expected vault | received: {:?}", removed.status_before);
    };
    assert!(
        !status.trash_deletes_for_good,
        "(vault-status, with a recycle bin): expected a move to the trash | received: {status:?}"
    );

    let [asked] = removed.dialog.as_slice() else {
        panic!("(dialog): expected one question | received: {:?}", removed.dialog);
    };
    assert_eq!(
        asked.action,
        chaveiro_prompt_proto::Action::TrashItem,
        "(dialog for rm, with a recycle bin): expected the move to the trash | received: {:?}",
        asked.action
    );
    let chaveiro_proto::Response::VaultWritten(written) = &removed.answer else {
        panic!("(answer): expected vault-written | received: {:?}", removed.answer);
    };
    assert!(
        !written.deleted_for_good,
        "(answer for rm, with a recycle bin): expected a move | received: {written:?}"
    );
    assert!(
        removed.audit.len() == 1 && removed.audit[0].contains(r#""purpose":"trash""#),
        "(audit): expected one write with purpose trash | received: {:?}",
        removed.audit
    );
}

#[test]
fn an_ssh_key_added_through_the_account_is_served_back_with_its_policy() {
    let scratch = Scratch::new("write-ssh-key");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let private_key = ssh_fixture("id_ed25519_plain");
    let (public, _) = inspect_private_key_text(&private_key).unwrap();
    let item = SshKeyItem {
        name: "deploy".to_owned(),
        private_key: Zeroizing::new(private_key),
        public_key: public.authorized_keys_line("").unwrap(),
        fingerprint: public.fingerprint.clone(),
        notes: None,
        fields: vec![CustomField::text("chaveiro.gate", "master")],
        favorite: false,
        folder_id: None,
    };
    let id = run_ok(&mut account, VaultWrite::CreateSshKey(&item)).item_id;

    for account in [&account, &reopened(&scratch)] {
        let keys = account.ssh_keys();
        let [key] = keys.as_slice() else {
            panic!("(keys): expected the one key | received: {keys:?}");
        };
        assert_eq!((key.id.as_str(), key.name.as_str()), (id.as_str(), "deploy"));
        assert_eq!(blob_of(key.public_key.as_deref().unwrap()), public.blob);
        assert_eq!(key.policy.as_ref().map(|policy| policy.gate), Some(Gate::Master));
        assert_eq!(account.ssh_key_problems(), BTreeMap::new());
        // It signs: the private key that comes out is the one that went in.
        let text = account.ssh_private_key(&id).unwrap();
        private_key_from_openssh_text(std::str::from_utf8(text.expose()).unwrap(), &public.blob)
            .unwrap();
    }
    // KeePassXC and KeeAgent find the key where they look for it.
    let account = reopened(&scratch);
    let entry = entry_of(&account, &id);
    assert!(entry.attachment("id_ed25519").is_some());
    let settings = entry.keeagent_settings().unwrap().unwrap();
    assert!(settings.allow_use);
    assert_eq!(
        settings.location,
        Some(chaveiro_kdbx::KeeAgentLocation::Attachment { name: "id_ed25519".to_owned() })
    );
    let listed = item_named(&account.items().unwrap(), "deploy").clone();
    assert_eq!(listed.item_type, ItemType::SshKey);
    assert_eq!(listed.edit_refusal, None, "(edit of an SSH key entry): expected it allowed");
    assert_eq!(listed.trash_refusal, None, "(trash of an SSH key entry): expected it allowed");
}

#[test]
fn an_ssh_key_created_in_a_nested_folder_makes_the_groups_and_lists_in_them() {
    let scratch = Scratch::new("write-ssh-key-folder");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let private_key = ssh_fixture("id_ed25519_plain");
    let (public, _) = inspect_private_key_text(&private_key).unwrap();
    let item = SshKeyItem {
        name: "deploy".to_owned(),
        private_key: Zeroizing::new(private_key),
        public_key: public.authorized_keys_line("").unwrap(),
        fingerprint: public.fingerprint.clone(),
        notes: None,
        fields: vec![CustomField::text("chaveiro.gate", "master")],
        favorite: false,
        // `ChosenFolder::id` of a database is the group path.
        folder_id: Some("Work/Servers".to_owned()),
    };
    run_ok(&mut account, VaultWrite::CreateSshKey(&item));

    let account = reopened(&scratch);
    let listed = item_named(&account.items().unwrap(), "deploy").clone();
    assert_eq!(
        listed.folder.as_deref(),
        Some("Work/Servers"),
        "(folder of the new key entry): expected the nested group path"
    );
    // The key is served from its group as from the root.
    assert_eq!(account.ssh_keys().len(), 1, "(keys): expected the key served from its group");
}

/// The attachments of the entry of `id`, as (name, bytes), in file order.
fn attachments_of(account: &KeePassAccount, id: &str) -> Vec<(String, Vec<u8>)> {
    entry_of(account, id)
        .attachments
        .iter()
        .map(|attachment| (attachment.name.clone(), attachment.data.expose().to_vec()))
        .collect()
}

#[test]
fn an_ssh_key_edit_changes_its_strings_and_group_and_leaves_its_attachments_as_they_were() {
    let scratch = Scratch::new("write-ssh-key-edit");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let private_key = ssh_fixture("id_ed25519_plain");
    let (public, _) = inspect_private_key_text(&private_key).unwrap();
    let item = SshKeyItem {
        name: "deploy".to_owned(),
        private_key: Zeroizing::new(private_key),
        public_key: public.authorized_keys_line("").unwrap(),
        fingerprint: public.fingerprint.clone(),
        notes: None,
        fields: vec![
            CustomField::text("chaveiro.gate", "master"),
            CustomField::text("chaveiro.retain", "8h"),
        ],
        favorite: false,
        folder_id: None,
    };
    let id = run_ok(&mut account, VaultWrite::CreateSshKey(&item)).item_id;
    let attachments = attachments_of(&account, &id);
    assert_eq!(attachments.len(), 2, "(attachments): expected the key and KeeAgent.settings");

    let EditableItem::SshKey(mut details) = account.editable_item(&id).unwrap() else {
        panic!("(editable item {id}): expected an SSH key");
    };
    assert_eq!((details.name.as_str(), details.folder_id.as_deref()), ("deploy", None));
    details.name = "deploy prod".to_owned();
    details.notes = secret("rotated 2026-12");
    details.folder_id = Some("Work/Servers".to_owned());
    details.fields[0] = CustomField::text("chaveiro.gate", "confirm");
    details.fields.push(CustomField::text("chaveiro.origins", "local"));
    run_ok(&mut account, VaultWrite::UpdateSshKey { id: &id, item: &details });

    let account = reopened(&scratch);
    assert_eq!(
        attachments_of(&account, &id),
        attachments,
        "(attachments after an edit): expected the same names and bytes"
    );
    assert_eq!(string_of(&account, &id, "Title").as_deref(), Some("deploy prod"));
    assert_eq!(string_of(&account, &id, "Notes").as_deref(), Some("rotated 2026-12"));
    assert_eq!(string_of(&account, &id, "chaveiro.gate").as_deref(), Some("confirm"));
    assert_eq!(string_of(&account, &id, "chaveiro.retain").as_deref(), Some("8h"));
    assert_eq!(string_of(&account, &id, "chaveiro.origins").as_deref(), Some("local"));
    let listed = item_named(&account.items().unwrap(), "deploy prod").clone();
    assert_eq!(listed.folder.as_deref(), Some("Work/Servers"));
    // Still served, by the same id, under the policy it now carries.
    let keys = account.ssh_keys();
    let [key] = keys.as_slice() else {
        panic!("(keys after the edit): expected the one key | received: {keys:?}");
    };
    assert_eq!((key.id.as_str(), key.name.as_str()), (id.as_str(), "deploy prod"));
    assert_eq!(key.policy.as_ref().map(|policy| policy.gate), Some(Gate::Confirm));
    assert_eq!(account.ssh_key_problems(), BTreeMap::new());

    // An SSH key write names an SSH key entry: a login is refused by name.
    let mut account = account;
    let login = run_ok(&mut account, VaultWrite::CreateLogin(&a_login("site"))).item_id;
    let error = run(&mut account, VaultWrite::UpdateSshKey { id: &login, item: &details })
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("expected SshKey content | received: the entry is a Login"),
        "(SSH key edit of a login): received: {error}"
    );
}

#[test]
fn adding_editing_trashing_and_restoring_an_ssh_key_leave_no_unwiped_copy_of_its_private_key() {
    use crate::test_support::freed_memory::unwiped_copies_freed;

    let scratch = Scratch::new("write-ssh-key-freed");
    scratch.hold_bytes(&written_database_with_bin(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let private_key = ssh_fixture("id_ed25519_plain");
    // A run of the key's own text, as the attachment holds it.
    let body = private_key.lines().nth(2).unwrap().trim().to_owned();
    let (public, _) = inspect_private_key_text(&private_key).unwrap();
    let item = SshKeyItem {
        name: "deploy".to_owned(),
        private_key: Zeroizing::new(private_key),
        public_key: public.authorized_keys_line("").unwrap(),
        fingerprint: public.fingerprint.clone(),
        notes: None,
        fields: vec![CustomField::text("chaveiro.gate", "master")],
        favorite: false,
        folder_id: None,
    };

    // Each write saves the database, reads the file back and, here as in the daemon, serves
    // the key list again.
    let mut id = String::new();
    let added = unwiped_copies_freed(body.as_bytes(), || {
        id = run_ok(&mut account, VaultWrite::CreateSshKey(&item)).item_id;
    });
    let edited = unwiped_copies_freed(body.as_bytes(), || {
        let EditableItem::SshKey(mut details) = account.editable_item(&id).unwrap() else {
            panic!("(editable item {id}): expected an SSH key");
        };
        details.notes = secret("rotated 2026-12");
        run_ok(&mut account, VaultWrite::UpdateSshKey { id: &id, item: &details });
    });
    let trashed = unwiped_copies_freed(body.as_bytes(), || {
        run_ok(&mut account, VaultWrite::Trash { id: &id });
    });
    let restored = unwiped_copies_freed(body.as_bytes(), || {
        run_ok(&mut account, VaultWrite::Restore { id: &id });
    });
    let listed = unwiped_copies_freed(body.as_bytes(), || {
        drop(account.ssh_keys());
        drop(account.ssh_private_key(&id).unwrap());
    });
    assert_eq!(
        (added, edited, trashed, restored, listed),
        (0, 0, 0, 0, 0),
        "(unwiped copies of the private key freed by an add, an edit, a trash, a restore and \
         a read of the key): expected none | received: those counts"
    );
}

#[test]
fn an_edit_that_changes_nothing_writes_nothing() {
    let scratch = Scratch::new("write-no-change");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    let alpha = item_named(&account.items().unwrap(), "alpha").id.clone();
    let before = file_bytes(&scratch);

    let login = editable_login(&account, &alpha);
    let done = run_ok(&mut account, VaultWrite::UpdateLogin { id: &alpha, item: &login });
    assert_eq!(done.item_id, alpha);
    assert_eq!(
        file_bytes(&scratch),
        before,
        "(file after an edit with no change): expected it untouched"
    );
}

// ----- what KeePass has no place for is refused -----

#[test]
fn what_a_keepass_entry_cannot_hold_is_refused_and_nothing_is_written() {
    let scratch = Scratch::new("write-refusals");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let before = file_bytes(&scratch);
    let with = |change: &dyn Fn(&mut LoginItem)| {
        let mut login = a_login("refused");
        change(&mut login);
        login
    };
    let cases: Vec<(&str, LoginItem, &str)> = vec![
        ("a favorite", with(&|login| login.favorite = true), "(favorite): expected an item"),
        (
            "a folder with an empty group name",
            with(&|login| login.folder_id = Some("Work//Servers".to_owned())),
            "expected a group name between each two slashes",
        ),
        (
            "a checkbox field",
            with(&|login| login.fields.push(CustomField::boolean("Ticked", true))),
            "a text or hidden field",
        ),
        (
            "a linked field",
            with(&|login| {
                login.fields.push(CustomField {
                    name: Some("Mirror".to_owned()),
                    value: CustomValue::Linked(Some(100)),
                });
            }),
            "a text or hidden field",
        ),
        (
            "a nameless field",
            with(&|login| {
                login.fields.push(CustomField {
                    name: None,
                    value: CustomValue::Text(Some("x".to_owned())),
                });
            }),
            "(custom field): expected a name",
        ),
        (
            "a field named like a standard string",
            with(&|login| login.fields.push(CustomField::text("Password", "x"))),
            "a name KeePass does not use",
        ),
        (
            "a field named like an address string",
            with(&|login| login.fields.push(CustomField::text("KP2A_URL_9", "x"))),
            "a name KeePass does not use",
        ),
        (
            "a field named like a one-time code string",
            with(&|login| login.fields.push(CustomField::text("TOTP Seed", "x"))),
            "a name KeePass does not use",
        ),
        (
            "a field name twice",
            with(&|login| login.fields.push(CustomField::text("Account", "again"))),
            "each name once",
        ),
    ];
    for (what, login, expected) in cases {
        match run(&mut account, VaultWrite::CreateLogin(&login)) {
            Err(WriteError::Refused(reason)) => assert!(
                reason.contains(expected),
                "({what}): expected {expected:?} in the refusal | received: {reason}"
            ),
            other => panic!("({what}): expected a refusal | received: {other:?}"),
        }
    }
    assert_eq!(file_bytes(&scratch), before, "(file after refusals): expected it untouched");

    // A card's own string, or the marker, as a custom field would read back as that field.
    let mut card = a_card("refused");
    card.fields.push(CustomField::text("Brand", "Elo"));
    match run(&mut account, VaultWrite::CreateCard(&card)) {
        Err(WriteError::Refused(reason)) => assert!(
            reason.contains("a name the card does not keep its own fields under"),
            "(card field named Brand): expected the card's refusal | received: {reason}"
        ),
        other => panic!("(card field named Brand): expected a refusal | received: {other:?}"),
    }
    let mut login = a_login("marked");
    login.fields.push(CustomField::text("chaveiro.type", "card"));
    match run(&mut account, VaultWrite::CreateLogin(&login)) {
        Err(WriteError::Refused(reason)) => assert!(
            reason.contains("chaveiro.type"),
            "(login field named chaveiro.type): expected the reserved names | received: {reason}"
        ),
        other => {
            panic!("(login field named chaveiro.type): expected a refusal | received: {other:?}")
        }
    }
    assert_eq!(file_bytes(&scratch), before, "(file after refusals): expected it untouched");
}

// ----- cards and identities -----

fn a_card(name: &str) -> CardItem {
    CardItem {
        name: name.to_owned(),
        notes: Some(Zeroizing::new("for travel".to_owned())),
        cardholder_name: Some("Ana Souza".to_owned()),
        brand: Some("Visa".to_owned()),
        number: Some(Zeroizing::new("4111 1111 1111 1234".to_owned())),
        exp_month: Some("7".to_owned()),
        exp_year: Some("2031".to_owned()),
        code: Some(Zeroizing::new("321".to_owned())),
        fields: vec![CustomField::text("Bank", "Itau")],
        favorite: false,
        folder_id: Some("Finance".to_owned()),
    }
}

fn an_identity(name: &str) -> IdentityItem {
    IdentityItem {
        name: name.to_owned(),
        title: Some("Dr".to_owned()),
        first_name: Some("Ana".to_owned()),
        last_name: Some("Souza".to_owned()),
        username: Some("asouza".to_owned()),
        address1: Some("Rua A, 1".to_owned()),
        city: Some("Recife".to_owned()),
        country: Some("BR".to_owned()),
        email: Some("ana@example.com".to_owned()),
        ssn: Some(Zeroizing::new("123-45-6789".to_owned())),
        passport_number: Some(Zeroizing::new("FX123456".to_owned())),
        ..IdentityItem::default()
    }
}

/// The item named `name` as `account` lists it.
fn listed(account: &KeePassAccount, name: &str) -> VaultItem {
    item_named(&account.items().unwrap(), name).clone()
}

/// The string `key` of the entry named `title` in the file as it is now: its value and
/// whether it is protected.
fn string_in_file(scratch: &Scratch, title: &str, key: &str) -> Option<(String, bool)> {
    let account = reopened(scratch);
    let entry = entry_of(&account, &listed(&account, title).id);
    entry.field(key).map(|field| (field.value.expose().to_owned(), field.protected))
}

#[test]
fn a_card_is_an_entry_with_named_strings_and_reads_back_as_the_same_card() {
    let scratch = Scratch::new("write-card");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let card = a_card("Travel card");
    run(&mut account, VaultWrite::CreateCard(&card)).unwrap();

    for (key, value, protected) in [
        ("chaveiro.type", "card", false),
        ("Cardholder", "Ana Souza", false),
        ("Brand", "Visa", false),
        ("Card number", "4111 1111 1111 1234", true),
        ("Expiry month", "7", false),
        ("Expiry year", "2031", false),
        ("Security code", "321", true),
        ("Bank", "Itau", false),
        ("Notes", "for travel", false),
    ] {
        assert_eq!(
            string_in_file(&scratch, "Travel card", key),
            Some((value.to_owned(), protected)),
            "(card string {key:?}): expected {value:?}, protected {protected}"
        );
    }
    let account = reopened(&scratch);
    let item = listed(&account, "Travel card");
    assert_eq!(item.item_type, ItemType::Card, "(listed card): expected the Card type");
    assert_eq!(item.subtitle.as_deref(), Some("Visa, *1234"), "(listed card subtitle)");
    assert_eq!(item.folder.as_deref(), Some("Finance"), "(listed card folder)");
    assert_eq!(
        item.card.as_ref().and_then(|card| card.cardholder_name.as_deref()),
        Some("Ana Souza"),
        "(listed card): expected the cardholder"
    );
    // Only the custom field the user added is one; the card's own strings are not.
    let names: Vec<&str> = item.custom_fields.iter().map(|field| field.name.as_str()).collect();
    assert_eq!(names, ["Bank"], "(listed card custom fields)");
    assert_eq!(
        item.stored_secrets,
        [
            SecretField::Notes,
            SecretField::CardNumber,
            SecretField::CardCode,
            SecretField::CustomField(0)
        ],
        "(listed card secrets)"
    );
    assert_eq!(
        revealed(&account, &item, SecretField::CardNumber).as_deref(),
        Some("4111 1111 1111 1234"),
        "(card number revealed)"
    );
    assert_eq!(
        account.editable_item(&item.id).unwrap(),
        EditableItem::Card(card),
        "(card read back for an edit): expected the card written"
    );
}

#[test]
fn a_card_edit_changes_only_the_strings_it_touches_and_an_emptied_one_goes() {
    let scratch = Scratch::new("write-card-edit");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    run(&mut account, VaultWrite::CreateCard(&a_card("Card"))).unwrap();
    let mut account = reopened(&scratch);
    let id = listed(&account, "Card").id;
    let EditableItem::Card(mut card) = account.editable_item(&id).unwrap() else {
        panic!("(card read for an edit): expected a card");
    };
    card.code = None;
    card.exp_year = Some("2032".to_owned());
    run(&mut account, VaultWrite::UpdateCard { id: &id, item: &card }).unwrap();

    assert_eq!(
        string_in_file(&scratch, "Card", "Security code"),
        None,
        "(emptied code): expected no string"
    );
    assert_eq!(
        string_in_file(&scratch, "Card", "Expiry year"),
        Some(("2032".to_owned(), false)),
        "(changed expiry year)"
    );
    assert_eq!(
        string_in_file(&scratch, "Card", "Card number"),
        Some(("4111 1111 1111 1234".to_owned(), true)),
        "(untouched number): expected it kept, protected"
    );
    assert_eq!(string_in_file(&scratch, "Card", "chaveiro.type"), Some(("card".to_owned(), false)));
}

#[test]
fn an_identity_is_an_entry_with_named_strings_and_reads_back_as_the_same_identity() {
    let scratch = Scratch::new("write-identity");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let identity = an_identity("Ana");
    run(&mut account, VaultWrite::CreateIdentity(&identity)).unwrap();

    for (key, value, protected) in [
        ("chaveiro.type", "identity", false),
        ("Personal title", "Dr", false),
        ("First name", "Ana", false),
        ("Last name", "Souza", false),
        ("UserName", "asouza", false),
        ("Address 1", "Rua A, 1", false),
        ("City", "Recife", false),
        ("Country", "BR", false),
        ("Email", "ana@example.com", false),
        ("Social security number", "123-45-6789", true),
        ("Passport number", "FX123456", true),
    ] {
        assert_eq!(
            string_in_file(&scratch, "Ana", key),
            Some((value.to_owned(), protected)),
            "(identity string {key:?}): expected {value:?}, protected {protected}"
        );
    }
    assert_eq!(
        string_in_file(&scratch, "Ana", "Middle name"),
        None,
        "(empty middle name): no string"
    );
    let mut account = reopened(&scratch);
    let item = listed(&account, "Ana");
    assert_eq!(item.item_type, ItemType::Identity, "(listed identity): expected the type");
    assert_eq!(item.subtitle.as_deref(), Some("Ana Souza"), "(listed identity subtitle)");
    assert!(item.custom_fields.is_empty(), "(listed identity): expected no custom field");
    assert_eq!(
        item.stored_secrets,
        [SecretField::Ssn, SecretField::PassportNumber],
        "(listed identity secrets)"
    );
    let read = account.editable_item(&item.id).unwrap();
    assert_eq!(read, EditableItem::Identity(Box::new(identity)), "(identity read back)");

    let EditableItem::Identity(mut changed) = read else { unreachable!() };
    changed.passport_number = None;
    changed.username = Some("ana.souza".to_owned());
    run(&mut account, VaultWrite::UpdateIdentity { id: &item.id, item: &changed }).unwrap();
    assert_eq!(string_in_file(&scratch, "Ana", "Passport number"), None, "(emptied passport)");
    assert_eq!(
        string_in_file(&scratch, "Ana", "UserName"),
        Some(("ana.souza".to_owned(), false)),
        "(identity user name changed)"
    );
}

#[test]
fn an_entry_without_the_marker_stays_a_login_and_a_marker_it_does_not_take_is_kept() {
    let scratch = Scratch::new("write-unmarked");
    let mut plain = TestEntry::login(1, "Shop", "ana", "pw");
    plain.fields.push(TestField {
        key: "Card number".into(),
        value: "4111111111111111".into(),
        protected: true,
    });
    let mut odd = TestEntry::login(2, "Odd", "bia", "pw");
    odd.fields.push(TestField {
        key: "chaveiro.type".into(),
        value: "boat".into(),
        protected: false,
    });
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), vec![plain, odd]));
    let mut account = reopened(&scratch);

    let shop = listed(&account, "Shop");
    assert_eq!(shop.item_type, ItemType::Login, "(entry with card strings, no marker)");
    assert_eq!(shop.custom_fields.len(), 1, "(its card string): expected a custom field");
    assert_eq!(revealed(&account, &shop, SecretField::CardNumber), None);

    let odd = listed(&account, "Odd");
    assert_eq!(odd.item_type, ItemType::Login, "(marker with an unknown value)");
    assert!(odd.custom_fields.is_empty(), "(the marker): expected never a custom field");
    let EditableItem::Login(mut login) = account.editable_item(&odd.id).unwrap() else {
        panic!("(odd entry read for an edit): expected a login");
    };
    login.username = Some("bia2".to_owned());
    run(&mut account, VaultWrite::UpdateLogin { id: &odd.id, item: &login }).unwrap();
    assert_eq!(
        string_in_file(&scratch, "Odd", "chaveiro.type"),
        Some(("boat".to_owned(), false)),
        "(marker another program wrote): expected it kept through an edit"
    );
}

// ----- folders are groups -----

/// The groups of the file as it is now, by path, the root group left out.
fn group_paths(scratch: &Scratch) -> Vec<String> {
    let account = reopened(scratch);
    let editor = account.unlocked.as_ref().unwrap().editor().unwrap();
    editor.groups().into_iter().skip(1).map(|group| group.path.join("/")).collect()
}

/// A root group holding `beta` and a group `Work` holding `alpha`, with a recycle bin.
fn database_with_a_work_group(writer: &Kdbx4Writer) -> Vec<u8> {
    let work = TestGroup {
        uuid: [5; 16],
        name: "Work".into(),
        entries: vec![TestEntry::login(1, "alpha", "alice", "pw-alice")],
        groups: Vec::new(),
    };
    let bin = TestGroup {
        uuid: [9; 16],
        name: "Recycle Bin".into(),
        entries: Vec::new(),
        groups: Vec::new(),
    };
    let root = TestGroup {
        uuid: [1; 16],
        name: "Root".into(),
        entries: vec![TestEntry::login(2, "beta", "bert", "pw-bert")],
        groups: vec![work, bin],
    };
    let mut protector = writer.protector();
    let xml = database_xml("Written", Some([9; 16]), &root, &mut protector);
    writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), None).unwrap(), &xml)
}

#[test]
fn a_folder_is_a_group_path_its_missing_groups_made_and_existing_ones_taken() {
    let scratch = Scratch::new("write-folder-create");
    scratch.hold_bytes(&database_with_a_work_group(&Kdbx4Writer::new()));
    let mut account = reopened(&scratch);

    let mut login = a_login("gamma");
    login.folder_id = Some("Work/Servers".to_owned());
    let done = run_ok(&mut account, VaultWrite::CreateLogin(&login));

    for account in [&account, &reopened(&scratch)] {
        let items = account.items().unwrap();
        let gamma = item_named(&items, "gamma");
        assert_eq!(gamma.id, done.item_id);
        assert_eq!(gamma.folder.as_deref(), Some("Work/Servers"), "(created item's folder)");
        assert_eq!(item_named(&items, "alpha").folder.as_deref(), Some("Work"));
    }
    // `Work` was there already: only `Servers` was made, under it.
    assert_eq!(group_paths(&scratch), ["Work", "Work/Servers", "Recycle Bin"]);
    // The edit starts from the folder the entry is in.
    assert_eq!(editable_login(&account, &done.item_id).folder_id.as_deref(), Some("Work/Servers"));
}

#[test]
fn an_edit_moves_the_entry_to_another_group_or_to_the_root_and_keeps_its_other_changes() {
    let scratch = Scratch::new("write-folder-move");
    scratch.hold_bytes(&database_with_a_work_group(&Kdbx4Writer::new()));
    let mut account = reopened(&scratch);
    let alpha = item_named(&account.items().unwrap(), "alpha").id.clone();

    let mut moved = editable_login(&account, &alpha);
    moved.folder_id = Some("Home".to_owned());
    moved.username = Some("alice-home".to_owned());
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &alpha, item: &moved });
    let account = reopened(&scratch);
    let item = account.items().unwrap();
    let item = item_named(&item, "alpha");
    assert_eq!(
        (item.folder.as_deref(), item.username.as_deref()),
        (Some("Home"), Some("alice-home"))
    );

    let mut account = account;
    let mut out = editable_login(&account, &alpha);
    out.folder_id = None;
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &alpha, item: &out });
    let account = reopened(&scratch);
    assert_eq!(item_named(&account.items().unwrap(), "alpha").folder, None, "(moved to root)");
    assert_eq!(string_of(&account, &alpha, "UserName").as_deref(), Some("alice-home"));
}

#[test]
fn a_folder_the_database_cannot_have_is_refused_before_the_dialog() {
    let scratch = Scratch::new("write-folder-refused");
    scratch.hold_bytes(&database_with_a_work_group(&Kdbx4Writer::new()));
    let account = reopened(&scratch);
    let cases = [
        ("Recycle Bin", "expected a group outside the recycle bin"),
        ("Recycle Bin/Old", "expected a group outside the recycle bin"),
        ("/", "expected a group path such as Work/Servers"),
        ("Work//Servers", "expected a group name between each two slashes"),
    ];
    for (folder, expected) in cases {
        match account.folder(folder) {
            Err(WriteError::Refused(reason)) => assert!(
                reason.contains(expected),
                "(folder {folder:?}): expected {expected:?} | received: {reason}"
            ),
            other => panic!("(folder {folder:?}): expected a refusal | received: {other:?}"),
        }
    }
    let chosen = account.folder("/Work/Servers/").unwrap();
    assert_eq!((chosen.id.as_str(), chosen.name.as_str()), ("Work/Servers", "Work/Servers"));
}

#[test]
fn a_group_another_program_made_meanwhile_is_used_rather_than_made_twice() {
    let scratch = Scratch::new("write-folder-merge");
    scratch.hold_bytes(&database_with_a_work_group(&Kdbx4Writer::new()));
    let mut account = reopened(&scratch);
    let mut mine = a_login("mine");
    mine.folder_id = Some("Home/Network".to_owned());
    // Planned against the file as read: `Home` is not there yet.
    let send = account.start_write(VaultWrite::CreateLogin(&mine)).unwrap();

    let mut other = reopened(&scratch);
    let mut theirs = a_login("theirs");
    theirs.folder_id = Some("Home".to_owned());
    run_ok(&mut other, VaultWrite::CreateLogin(&theirs));

    let done = account.finish_write(send()).unwrap();
    assert!(done.synced.is_ok(), "(replayed write): {:?}", done.synced);
    assert_eq!(group_paths(&scratch), ["Work", "Recycle Bin", "Home", "Home/Network"]);
    let items = reopened(&scratch).items().unwrap();
    assert_eq!(item_named(&items, "mine").folder.as_deref(), Some("Home/Network"));
    assert_eq!(item_named(&items, "theirs").folder.as_deref(), Some("Home"));
}

#[test]
fn a_kdbx_3_database_takes_writes_and_stays_kdbx_3() {
    let scratch = Scratch::new("write-kdbx3");
    scratch.hold_fixture("kdbx3-password.kdbx");
    let unlocked = || {
        let mut account = scratch.account_accepting_weak_kdf();
        account.unlock(FIXTURE_PASSWORD).unwrap();
        account
    };
    let mut account = unlocked();
    let items = account.items().unwrap();
    let login = item_named(&items, "Example login");
    assert!(
        login.edit_refusal.is_none() && login.trash_refusal.is_none(),
        "(KDBX 3.1 entry): expected it writable | received: {:?}",
        login.edit_refusal
    );
    let login_id = login.id.clone();

    let created = run_ok(&mut account, VaultWrite::CreateLogin(&a_login("new"))).item_id;
    let mut edited = editable_login(&account, &login_id);
    edited.password = secret("edited-in-kdbx-3");
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &login_id, item: &edited });

    let header = Header::parse(&file_bytes(&scratch)).unwrap();
    assert_eq!(
        (header.version().major, header.version().minor),
        (3, 1),
        "(file after writes): expected KDBX 3.1 kept"
    );
    let account = unlocked();
    assert_eq!(string_of(&account, &created, "UserName").as_deref(), Some("bob"));
    assert_eq!(string_of(&account, &login_id, "Password").as_deref(), Some("edited-in-kdbx-3"));
    let login = entry_of(&account, &login_id);
    assert!(
        login.attachment("notes.txt").is_some(),
        "(attachment in Meta/Binaries): expected it kept"
    );
}

#[test]
fn an_item_that_is_gone_or_of_another_kind_is_refused_by_name() {
    let scratch = Scratch::new("write-missing");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins_with_bin(&mut writer));
    let mut account = reopened(&scratch);
    let login = a_login("x");

    match run(&mut account, VaultWrite::UpdateLogin { id: &"ab".repeat(16), item: &login }) {
        Err(WriteError::ItemMissing(reason)) => {
            assert!(reason.contains("expected an entry of the database"), "{reason}");
        }
        other => panic!("(edit of a missing entry): expected it missing | received: {other:?}"),
    }
    match run(&mut account, VaultWrite::Trash { id: "not an id" }) {
        Err(WriteError::ItemMissing(reason)) => {
            assert!(reason.contains("32 hexadecimal digits"), "{reason}");
        }
        other => panic!("(trash of a bad id): expected it missing | received: {other:?}"),
    }
    // A login is not a note.
    let alpha = item_named(&account.items().unwrap(), "alpha").id.clone();
    let note = NoteItem {
        name: "x".to_owned(),
        notes: None,
        fields: Vec::new(),
        favorite: false,
        folder_id: None,
    };
    match run(&mut account, VaultWrite::UpdateNote { id: &alpha, item: &note }) {
        Err(WriteError::Refused(reason)) => assert!(reason.contains("the entry is a Login")),
        other => panic!("(note content for a login): expected a refusal | received: {other:?}"),
    }
    // Restoring what is not in the bin.
    match run(&mut account, VaultWrite::Restore { id: &alpha }) {
        Err(WriteError::Refused(reason) | WriteError::ItemMissing(reason)) => {
            assert!(reason.contains(&alpha[..8]) || reason.contains("recycle"), "{reason}");
        }
        other => panic!("(restore of an entry outside the bin): expected a refusal | {other:?}"),
    }
}

// ----- a program that saved meanwhile -----

#[test]
fn a_change_is_replayed_on_a_file_another_program_saved_and_keeps_what_that_program_did() {
    let scratch = Scratch::new("write-merge");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    let alpha = item_named(&account.items().unwrap(), "alpha").id.clone();
    let beta = item_named(&account.items().unwrap(), "beta").id.clone();
    let mut login = editable_login(&account, &alpha);
    login.username = Some("alice-mine".to_owned());

    // Meanwhile another program edits a different entry and adds one.
    let mut theirs = reopened(&scratch);
    let mut edited = editable_login(&theirs, &beta);
    edited.username = Some("bert-theirs".to_owned());
    run_ok(&mut theirs, VaultWrite::UpdateLogin { id: &beta, item: &edited });
    run_ok(&mut theirs, VaultWrite::CreateLogin(&a_login("theirs-new")));
    let theirs_bytes = file_bytes(&scratch);
    assert!(account.newer_copy_watch().unwrap().has_newer_copy());

    let done = run_ok(&mut account, VaultWrite::UpdateLogin { id: &alpha, item: &login });
    assert_eq!(done.item_id, alpha);
    assert_ne!(file_bytes(&scratch), theirs_bytes);

    // Both sets of changes are in the file, and the account that wrote shows them.
    for account in [&account, &reopened(&scratch)] {
        assert_eq!(string_of(account, &alpha, "UserName").as_deref(), Some("alice-mine"));
        assert_eq!(string_of(account, &beta, "UserName").as_deref(), Some("bert-theirs"));
        assert!(account.items().unwrap().iter().any(|item| item.name == "theirs-new"));
    }
}

#[test]
fn a_change_to_what_another_program_also_changed_is_refused_and_the_file_is_left_alone() {
    let scratch = Scratch::new("write-conflict");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    let alpha = item_named(&account.items().unwrap(), "alpha").id.clone();
    let mut login = editable_login(&account, &alpha);
    login.password = secret("mine");

    // Another program sets the password too, to another value.
    let mut other = reopened(&scratch);
    let mut theirs = editable_login(&other, &alpha);
    theirs.password = secret("theirs");
    run_ok(&mut other, VaultWrite::UpdateLogin { id: &alpha, item: &theirs });
    let theirs_bytes = file_bytes(&scratch);

    match run(&mut account, VaultWrite::UpdateLogin { id: &alpha, item: &login }) {
        Err(WriteError::Conflict(reason)) => {
            assert!(
                reason.contains("Password"),
                "(conflict): expected the string named | {reason}"
            );
            assert!(reason.ends_with("nothing was written"), "{reason}");
        }
        other => {
            panic!("(edit of what the other program changed): expected a conflict | {other:?}")
        }
    }
    assert_eq!(
        file_bytes(&scratch),
        theirs_bytes,
        "(file after a conflict): expected it untouched"
    );
    assert_eq!(names_beside_database(&scratch), ["work.kdbx"]);

    // The same value is no conflict: the other program already set it.
    let mut same = editable_login(&account, &alpha);
    same.password = secret("theirs");
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &alpha, item: &same });
}

#[test]
fn another_program_removing_the_entry_is_a_conflict_not_a_resurrection() {
    let scratch = Scratch::new("write-removed-meanwhile");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    let beta = item_named(&account.items().unwrap(), "beta").id.clone();
    let mut login = editable_login(&account, &beta);
    login.username = Some("late".to_owned());

    let mut other = reopened(&scratch);
    run_ok(&mut other, VaultWrite::Trash { id: &beta });
    let theirs_bytes = file_bytes(&scratch);
    match run(&mut account, VaultWrite::UpdateLogin { id: &beta, item: &login }) {
        Err(WriteError::Conflict(_) | WriteError::ItemMissing(_)) => {}
        other => panic!("(edit of a removed entry): expected a refusal | received: {other:?}"),
    }
    assert_eq!(file_bytes(&scratch), theirs_bytes);
}

#[test]
fn another_program_trashing_the_entry_is_a_conflict_not_an_edit_inside_the_bin() {
    let scratch = Scratch::new("write-trashed-meanwhile");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins_with_bin(&mut writer));
    let mut account = reopened(&scratch);
    let beta = item_named(&account.items().unwrap(), "beta").id.clone();
    let mut login = editable_login(&account, &beta);
    login.username = Some("late".to_owned());

    // Moving an entry to the bin leaves what it holds as it was, so only its place says so.
    let mut other = reopened(&scratch);
    run_ok(&mut other, VaultWrite::Trash { id: &beta });
    let theirs_bytes = file_bytes(&scratch);

    match run(&mut account, VaultWrite::UpdateLogin { id: &beta, item: &login }) {
        Err(WriteError::Conflict(reason)) => assert!(
            reason.contains("moved to the recycle bin"),
            "(edit of a trashed entry): expected the bin named | received: {reason}"
        ),
        other => panic!("(edit of a trashed entry): expected a conflict | received: {other:?}"),
    }
    assert_eq!(file_bytes(&scratch), theirs_bytes, "(file after a conflict): expected it as is");
}

#[test]
fn a_file_saved_under_another_password_is_not_written_over() {
    let scratch = Scratch::new("write-other-password");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let other = written_database_under(&Kdbx4Writer::new(), "another password", Vec::new());
    scratch.hold_bytes(&other);

    match run(&mut account, VaultWrite::CreateLogin(&a_login("x"))) {
        Err(WriteError::Unavailable(reason)) => assert!(
            reason.contains("saved under another password or key file")
                && reason.ends_with("lock the vault and unlock it with the new one"),
            "(write over a rekeyed file): received {reason}"
        ),
        other => panic!("(write over a rekeyed file): expected a refusal | received: {other:?}"),
    }
    assert_eq!(file_bytes(&scratch), other);
}

// ----- saves that fail -----

/// Which step of the replacement a [`FailingSteps`] fails.
#[derive(Clone, Copy, Debug)]
pub(super) enum FailAt {
    /// Writing the new file: a full disk.
    Write,
    /// The rename that puts it in place: a file another program holds open.
    Rename,
}

/// The real file system with one step failing. Counts the calls it let through.
pub(super) struct FailingSteps {
    fail_at: FailAt,
    real: SystemSteps,
    renames: Mutex<usize>,
}

impl FailingSteps {
    pub(super) fn at(fail_at: FailAt) -> Arc<Self> {
        Arc::new(Self { fail_at, real: SystemSteps::new(), renames: Mutex::new(0) })
    }
}

impl ReplaceSteps for FailingSteps {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()> {
        if matches!(self.fail_at, FailAt::Write) {
            // Part of the file reaches the disk before it fills.
            self.real.write_new(path, &contents[..contents.len() / 2], permissions)?;
            return Err(io::Error::other("injected: no space left on the device"));
        }
        self.real.write_new(path, contents, permissions)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        *self.renames.lock().unwrap() += 1;
        if matches!(self.fail_at, FailAt::Rename) {
            return Err(io::Error::other("injected: the file is held open by another program"));
        }
        self.real.rename(from, to)
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        self.real.sync_directory(directory)
    }
}

#[test]
fn a_save_that_fails_leaves_the_file_as_it_was_and_says_why() {
    for (at, expected) in [
        (FailAt::Write, "(failed to write the new file, "),
        (FailAt::Rename, "(failed to put the new file in place, "),
    ] {
        let scratch = Scratch::new(&format!("write-fail-{at:?}"));
        let mut writer = Kdbx4Writer::new();
        scratch.hold_bytes(&database_of_two_logins(&mut writer));
        let steps = FailingSteps::at(at);
        let mut account = scratch
            .account_accepting_weak_kdf()
            .with_replace_steps(Arc::clone(&steps) as Arc<dyn ReplaceSteps + Send + Sync>);
        account.unlock(WRITTEN_PASSWORD).unwrap();
        let before = file_bytes(&scratch);
        let items_before = account.items().unwrap();

        match run(&mut account, VaultWrite::CreateLogin(&a_login("never"))) {
            Err(WriteError::Unavailable(reason)) => {
                assert!(reason.contains(expected), "({at:?}): expected {expected:?} | {reason}");
                assert!(
                    reason.contains("injected")
                        && reason.ends_with("the database file is unchanged"),
                    "({at:?}): expected the cause and the file's state | received: {reason}"
                );
            }
            other => panic!("({at:?}): expected the save to fail | received: {other:?}"),
        }
        assert_eq!(file_bytes(&scratch), before, "({at:?}): expected the file untouched");
        assert_eq!(
            names_beside_database(&scratch),
            ["work.kdbx"],
            "({at:?}): expected no temporary file left behind"
        );
        assert_eq!(account.items().unwrap(), items_before, "({at:?}): expected the same entries");
        // And the failure is not sticky: the next save, on the real file system, works.
        let mut again = reopened(&scratch);
        run_ok(&mut again, VaultWrite::CreateLogin(&a_login("later")));
    }
}

/// The real file system, except that the copy it writes is cut short: a disk that lied
/// about a flush.
struct TruncatingSteps(SystemSteps);

impl ReplaceSteps for TruncatingSteps {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()> {
        self.0.write_new(path, &contents[..contents.len() - 7], permissions)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        self.0.sync_directory(directory)
    }
}

#[test]
fn a_copy_that_does_not_read_back_as_written_is_never_put_in_place() {
    let scratch = Scratch::new("write-verify");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let steps: Arc<dyn ReplaceSteps + Send + Sync> = Arc::new(TruncatingSteps(SystemSteps::new()));
    let mut account = scratch.account_accepting_weak_kdf().with_replace_steps(steps);
    account.unlock(WRITTEN_PASSWORD).unwrap();
    let before = file_bytes(&scratch);

    match run(&mut account, VaultWrite::CreateLogin(&a_login("never"))) {
        Err(WriteError::Unavailable(reason)) => assert!(
            reason.contains("(saved copy): expected the bytes that were written"),
            "(truncated copy): expected the check named | received: {reason}"
        ),
        other => panic!("(truncated copy): expected the save to fail | received: {other:?}"),
    }
    assert_eq!(file_bytes(&scratch), before);
    assert_eq!(names_beside_database(&scratch), ["work.kdbx"]);
}

/// The real file system, but another program saves the database just as the copy is
/// written: after the account looked at the file and before the copy replaces it.
pub(super) struct RivalSavesDuringWrite {
    pub(super) real: SystemSteps,
    pub(super) database: PathBuf,
    pub(super) rival: Vec<u8>,
}

impl ReplaceSteps for RivalSavesDuringWrite {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()> {
        fs::write(&self.database, &self.rival)?;
        self.real.write_new(path, contents, permissions)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.real.rename(from, to)
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        self.real.sync_directory(directory)
    }
}

#[test]
fn a_program_that_saves_while_the_copy_is_written_is_not_overwritten() {
    let scratch = Scratch::new("write-rival");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let rival = written_database(&writer, vec![TestEntry::login(9, "rival", "r", "r")]);
    let steps: Arc<dyn ReplaceSteps + Send + Sync> = Arc::new(RivalSavesDuringWrite {
        real: SystemSteps::new(),
        database: scratch.database(),
        rival: rival.clone(),
    });
    let mut account = scratch.account_accepting_weak_kdf().with_replace_steps(steps);
    account.unlock(WRITTEN_PASSWORD).unwrap();

    match run(&mut account, VaultWrite::CreateLogin(&a_login("never"))) {
        Err(WriteError::Conflict(reason)) => assert!(
            reason.contains("another program saved meanwhile")
                && reason.ends_with("the database file is unchanged"),
            "(rival save): expected the other program named | received: {reason}"
        ),
        other => panic!("(rival save): expected a conflict | received: {other:?}"),
    }
    assert_eq!(
        file_bytes(&scratch),
        rival,
        "(file after a rival save): expected the rival's bytes"
    );
    assert_eq!(names_beside_database(&scratch), ["work.kdbx"]);
}

/// The real file system, but the rename stops half way as Windows does when another
/// program holds the database (error 1176): the old file is gone and the copy is still
/// under its temporary name, and the copy cannot be moved in either.
struct LosesTheTargetForGood(SystemSteps);

impl ReplaceSteps for LosesTheTargetForGood {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()> {
        self.0.write_new(path, contents, permissions)
    }

    fn rename(&self, _from: &Path, to: &Path) -> io::Result<()> {
        fs::remove_file(to)?;
        Err(io::Error::from_raw_os_error(1176))
    }

    fn move_after_failure(&self, _from: &Path, _to: &Path) -> io::Result<()> {
        Err(io::Error::other("injected: the file is held open by another program"))
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        self.0.sync_directory(directory)
    }
}

#[test]
fn a_replacement_that_stops_half_way_does_not_claim_the_file_is_unchanged() {
    let scratch = Scratch::new("write-half-way");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let steps: Arc<dyn ReplaceSteps + Send + Sync> =
        Arc::new(LosesTheTargetForGood(SystemSteps::new()));
    let mut account = scratch.account_accepting_weak_kdf().with_replace_steps(steps);
    account.unlock(WRITTEN_PASSWORD).unwrap();

    match run(&mut account, VaultWrite::CreateLogin(&a_login("kept"))) {
        Err(WriteError::Unavailable(reason)) => {
            assert!(
                !reason.contains("is unchanged"),
                "(half-done replacement): expected no claim that the file is unchanged | \
                 received: {reason}"
            );
            let kept = names_beside_database(&scratch);
            assert_eq!(kept.len(), 1, "(files beside the database): expected the copy | {kept:?}");
            assert!(
                reason.contains(&kept[0]),
                "(half-done replacement): expected the error to name {} | received: {reason}",
                kept[0]
            );
        }
        other => panic!("(half-done replacement): expected the save to fail | received: {other:?}"),
    }
}

// ----- a database the user made read-only -----

/// A file made read-only for a test, writable again when it ends so that the scratch
/// directory can be removed.
struct ReadOnlyFile(PathBuf);

impl ReadOnlyFile {
    fn make(path: PathBuf) -> Self {
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&path, permissions).unwrap();
        Self(path)
    }

    fn make_writable(&self) {
        #[allow(clippy::permissions_set_readonly_false, reason = "a test's own scratch file")]
        {
            let mut permissions = fs::metadata(&self.0).unwrap().permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&self.0, permissions).unwrap();
        }
    }
}

impl Drop for ReadOnlyFile {
    fn drop(&mut self) {
        self.make_writable();
    }
}

#[test]
fn a_database_the_user_made_read_only_is_refused_before_anything_is_derived() {
    let scratch = Scratch::new("write-read-only");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&database_of_two_logins(&mut writer));
    let mut account = reopened(&scratch);
    assert!(account.write_capability().is_some(), "(setup): expected a writable database");
    let guard = ReadOnlyFile::make(scratch.database());
    let before = file_bytes(&scratch);

    assert!(
        account.write_capability().is_none(),
        "(write capability of a read-only file): expected none, so the window hides its controls"
    );
    // What the status reports, which the window's write controls follow.
    assert!(
        !crate::vault::VaultCapabilities::of(&mut account).write,
        "(status of a read-only file): expected `write` false"
    );
    let reason = account.write_unavailable().unwrap_or_default();
    assert!(
        reason.contains("expected a file that is not read-only")
            && reason.contains("received: a read-only file"),
        "(reason): expected the file's state named | received: {reason:?}"
    );
    match crate::vault::writing(&mut account) {
        Err(WriteError::Refused(text)) => assert_eq!(text, reason),
        Err(other) => panic!("(vault write): expected a refusal | received: {other:?}"),
        Ok(_) => panic!("(vault write): expected a refusal | received: a writing vault"),
    }
    // A write that was already on its way is refused too, before a seed is drawn.
    match account.start_write(VaultWrite::CreateLogin(&a_login("never"))) {
        Err(WriteError::Refused(text)) => assert_eq!(text, reason),
        Err(other) => panic!("(start of a write): expected a refusal | received: {other:?}"),
        Ok(_) => panic!("(start of a write): expected a refusal | received: a write"),
    }
    assert_eq!(file_bytes(&scratch), before, "(file): expected it untouched");
    assert_eq!(names_beside_database(&scratch), ["work.kdbx"], "(files): expected no leftover");

    // The user makes it writable again: writes are offered and work.
    guard.make_writable();
    assert!(crate::vault::VaultCapabilities::of(&mut account).write);
    run_ok(&mut account, VaultWrite::CreateLogin(&a_login("later")));
}

// ----- the vault around a write -----

#[test]
fn a_write_that_comes_back_after_a_lock_is_reported_superseded_and_stays_in_the_file() {
    let scratch = Scratch::new("write-superseded");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);

    let send = account.start_write(VaultWrite::CreateLogin(&a_login("late"))).unwrap();
    account.lock();
    let sent = send();
    let done = account.finish_write(sent).unwrap();
    assert!(matches!(done.synced, Err(SyncError::Superseded(_))), "{:?}", done.synced);
    assert!(matches!(account.state(), VaultState::Locked { .. }));
    assert!(reopened(&scratch).items().unwrap().iter().any(|item| item.name == "late"));

    // Writes need an unlocked vault.
    assert!(matches!(
        account.start_write(VaultWrite::CreateLogin(&a_login("x"))),
        Err(WriteError::NotUnlocked(_))
    ));
    assert!(account.editable_item("x").is_err());
}

#[test]
fn a_written_database_still_opens_with_its_password_and_its_key_file() {
    let scratch = Scratch::new("write-key-file");
    let key_file_path = kdbx_fixture("fixture-v2.keyx");
    let key_file = fs::read(&key_file_path).unwrap();
    let writer = Kdbx4Writer::new();
    let root = TestGroup {
        uuid: [1; 16],
        name: "Root".into(),
        entries: vec![TestEntry::login(1, "alpha", "alice", "pw-alice")],
        groups: Vec::new(),
    };
    let xml = database_xml("Written", None, &root, &mut writer.protector());
    scratch.hold_bytes(
        &writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), Some(&key_file)).unwrap(), &xml),
    );
    let account_for = || {
        KeePassAccount::open(
            KeePassLocation {
                key_file: Some(key_file_path.clone()),
                accept_weak_kdf: true,
                ..scratch.location()
            },
            &scratch.cache(),
        )
    };

    let mut account = account_for();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    run_ok(&mut account, VaultWrite::CreateLogin(&a_login("beta")));
    run_ok(&mut account, VaultWrite::CreateLogin(&a_login("gamma")));
    account.lock();

    // The same two keys open the file after two saves, each under new seeds.
    let mut again = account_for();
    again.unlock(WRITTEN_PASSWORD).unwrap();
    assert_eq!(again.items().unwrap().len(), 3);
    assert_eq!(
        scratch.account_accepting_weak_kdf().unlock(WRITTEN_PASSWORD),
        Err(VaultError::WrongPassword)
    );
    again.verify_password(WRITTEN_PASSWORD).unwrap();
    assert!(again.derived_key(b"label").is_some(), "(derived key after saves): expected one");
}

#[test]
fn every_save_draws_new_seeds_and_keeps_the_file_format() {
    let scratch = Scratch::new("write-seeds");
    let writer = Kdbx4Writer {
        kdf: WriterKdf::Aes { rounds: 5 },
        ..Kdbx4Writer::new().with_cipher(chaveiro_kdbx::Cipher::ChaCha20)
    };
    scratch.hold_bytes(&written_database(&writer, Vec::new()));
    let mut account = reopened(&scratch);
    let header_of = |bytes: &[u8]| Header::parse(bytes).unwrap();
    let before = file_bytes(&scratch);

    run_ok(&mut account, VaultWrite::CreateLogin(&a_login("one")));
    let after = file_bytes(&scratch);
    // The 4.0 header up to the end marker holds the seeds and the IV; none of it repeats.
    let marker = |bytes: &[u8]| {
        bytes.windows(4).position(|window| window == b"\r\n\r\n").unwrap_or(bytes.len())
    };
    assert_ne!(before[..marker(&before)], after[..marker(&after)], "(header): expected new seeds");
    let (old, new) = (header_of(&before), header_of(&after));
    assert_eq!(
        (old.cipher(), old.kdf()),
        (new.cipher(), new.kdf()),
        "(cipher and KDF after a save): expected them kept"
    );
}

#[test]
fn a_database_in_a_link_is_saved_where_the_link_points() {
    #[cfg(unix)]
    {
        let scratch = Scratch::new("write-link");
        let real = scratch.directory.join("real.kdbx");
        scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
        fs::rename(scratch.database(), &real).unwrap();
        std::os::unix::fs::symlink(&real, scratch.database()).unwrap();
        let mut account = reopened(&scratch);
        run_ok(&mut account, VaultWrite::CreateLogin(&a_login("linked")));
        assert!(
            fs::symlink_metadata(scratch.database()).unwrap().file_type().is_symlink(),
            "(database after a save): expected the link kept"
        );
        assert!(reopened(&scratch).items().unwrap().iter().any(|item| item.name == "linked"));
    }
}

#[test]
fn a_new_entry_gets_an_identifier_no_other_entry_has() {
    let scratch = Scratch::new("write-ids");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let first = run_ok(&mut account, VaultWrite::CreateLogin(&a_login("one"))).item_id;
    let second = run_ok(&mut account, VaultWrite::CreateLogin(&a_login("one"))).item_id;
    assert_ne!(first, second);
    assert_eq!(first.len(), 32);
    assert_eq!(account.items().unwrap().len(), 2);
    let _: Uuid = mapping::uuid_of_id(&first).unwrap();
}

#[test]
fn a_move_into_a_database_is_checked_without_a_write_and_its_extras_are_counted() {
    let scratch = Scratch::new("write-move-checks");
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), Vec::new()));
    let mut account = reopened(&scratch);
    let before = file_bytes(&scratch);

    // What the database cannot store is refused by the check, and the file stays as it was.
    let favorite = LoginItem { favorite: true, ..a_login("starred") };
    let refused = account.check_create(VaultWrite::CreateLogin(&favorite)).unwrap_err();
    assert!(refused.to_string().contains("(favorite)"), "(favorite): received: {refused}");
    let mut matched = a_login("matched");
    matched.uris[0].match_type = Some(chaveiro_vault::model::UriMatch::Host);
    let refused = account.check_create(VaultWrite::CreateLogin(&matched)).unwrap_err();
    assert!(refused.to_string().contains("match"), "(URI match type): received: {refused}");
    account.check_create(VaultWrite::CreateLogin(&a_login("plain"))).unwrap();
    assert_eq!(file_bytes(&scratch), before, "(file after the checks): expected no write");

    // An edit leaves an earlier version behind; the extras count it.
    let id = run_ok(&mut account, VaultWrite::CreateLogin(&a_login("gamma"))).item_id;
    assert_eq!(account.item_extras(&id).unwrap(), crate::vault::ItemExtras::default());
    let mut login = editable_login(&account, &id);
    login.username = Some("carol".to_owned());
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    let extras = account.item_extras(&id).unwrap();
    assert_eq!((extras.history, extras.attachments, extras.tags), (1, 0, 0));
}
