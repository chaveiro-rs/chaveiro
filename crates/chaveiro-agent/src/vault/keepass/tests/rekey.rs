// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of a new database file and of a change of master key, against real files: what
//! opens them afterwards, what does not, and what a refusal or a failed save leaves.

use std::sync::Arc;

use chaveiro_platform::safe_replace::{ReplaceSteps, SystemSteps};

use super::write::{
    FailAt, FailingSteps, RivalSavesDuringWrite, database_of_two_logins, file_bytes,
    names_beside_database,
};
use super::*;
use crate::vault::{
    KeyChangeError, KeyChanged, KeyFileChange, MasterKeyChange, VaultKeyChanging, VaultWrite,
    WriteError,
};

/// Runs a key change as the service does: started under the account, saved without it,
/// finished under it again.
fn change_key(
    account: &mut KeePassAccount,
    change: &MasterKeyChange<'_>,
) -> Result<KeyChanged, WriteError> {
    change_key_marked(account, change).map_err(|failure| failure.error)
}

/// [`change_key`], with the failure's word on whether the file was written.
fn change_key_marked(
    account: &mut KeePassAccount,
    change: &MasterKeyChange<'_>,
) -> Result<KeyChanged, KeyChangeError> {
    let send = account.start_key_change(change).map_err(KeyChangeError::before_writing)?;
    let sent = send();
    account.finish_key_change(sent)
}

/// Whether a fresh account over `database` and `key_file` opens with `password`.
fn opens_with(database: &Path, key_file: Option<&Path>, password: &str) -> bool {
    let location = KeePassLocation {
        database: database.to_path_buf(),
        key_file: key_file.map(Path::to_path_buf),
        accept_weak_kdf: true,
    };
    let mut account = KeePassAccount::open(location, &database.with_file_name("cache"));
    account.unlock(password).is_ok()
}

fn item_names(account: &KeePassAccount) -> Vec<String> {
    let mut names: Vec<String> =
        account.items().unwrap().into_iter().map(|item| item.name).collect();
    names.sort();
    names
}

/// A key file in KeePassXC's XML format, written at `path`.
fn hold_key_file(path: &Path) -> Vec<u8> {
    let text = chaveiro_kdbx::new_key_file(&[7; 32]);
    fs::write(path, text.as_bytes()).unwrap();
    text.as_bytes().to_vec()
}

// ----- a new database -----

#[test]
fn a_new_database_opens_with_its_password_and_the_key_file_made_for_it() {
    let scratch = Scratch::new("create-key-file");
    let database = scratch.directory.join("new.kdbx");
    let key_file = scratch.directory.join("new.keyx");
    let new = NewDatabaseFile { path: &database, key_file: Some(&key_file) };

    let created = create_database(&new, "new password", &SystemSteps::new()).unwrap();

    assert_eq!(
        created,
        CreatedDatabase { key_file_created: true, key_derivation: new_database_key_derivation() },
        "(created): (key file made, key derivation)"
    );
    assert!(
        created.key_derivation.starts_with("Argon2id"),
        "(key derivation): expected KeePassXC's Argon2id | received: {}",
        created.key_derivation
    );
    let key_text = fs::read_to_string(&key_file).unwrap();
    assert!(
        key_text.contains("<Version>2.0</Version>"),
        "(key file): expected KeePassXC's version 2 XML | received:\n{key_text}"
    );
    assert!(opens_with(&database, Some(&key_file), "new password"), "(password and key file)");
    assert!(!opens_with(&database, None, "new password"), "(password without the key file)");
    let mut account = KeePassAccount::open(
        KeePassLocation {
            database: database.clone(),
            key_file: Some(key_file.clone()),
            accept_weak_kdf: false,
        },
        &scratch.cache(),
    );
    account.unlock("new password").unwrap();
    assert!(account.items().unwrap().is_empty(), "(new database): expected no items");
    assert_eq!(names_beside_database(&scratch), ["new.kdbx", "new.keyx"]);
}

#[test]
fn a_new_database_uses_a_key_file_that_exists_as_it_is() {
    let scratch = Scratch::new("create-existing-key-file");
    let database = scratch.directory.join("new.kdbx");
    let key_file = scratch.directory.join("kept.key");
    let before = hold_key_file(&key_file);

    let created = create_database(
        &NewDatabaseFile { path: &database, key_file: Some(&key_file) },
        "pw",
        &SystemSteps::new(),
    )
    .unwrap();

    assert!(!created.key_file_created, "(existing key file): expected it used, not made");
    assert_eq!(fs::read(&key_file).unwrap(), before, "(existing key file): expected it untouched");
    assert!(opens_with(&database, Some(&key_file), "pw"));
}

#[test]
fn a_new_database_never_replaces_a_file_and_needs_an_absolute_path_and_a_folder() {
    let scratch = Scratch::new("create-refusals");
    scratch.hold_bytes(b"someone's database");
    let taken = scratch.database();
    let missing_folder = scratch.directory.join("no-such-folder").join("new.kdbx");
    let free = scratch.directory.join("free.kdbx");
    let cases: [(NewDatabaseFile<'_>, &str); 4] = [
        (NewDatabaseFile { path: &taken, key_file: None }, "expected a path where nothing is"),
        (
            NewDatabaseFile { path: Path::new("relative.kdbx"), key_file: None },
            "expected an absolute path",
        ),
        (
            NewDatabaseFile { path: &missing_folder, key_file: None },
            "expected an existing folder to create it in",
        ),
        (
            NewDatabaseFile { path: &free, key_file: Some(&free) },
            "expected a file other than a KeePass database",
        ),
    ];
    for (new, expected) in cases {
        let refused = create_database(&new, "pw", &SystemSteps::new()).unwrap_err();
        assert!(
            refused.contains(expected),
            "(new database {}): expected {expected:?} | received: {refused}",
            new.path.display()
        );
    }
    assert_eq!(fs::read(&taken).unwrap(), b"someone's database", "(taken path): untouched");
    assert_eq!(names_beside_database(&scratch), ["work.kdbx"]);
}

#[test]
fn a_new_database_with_an_empty_password_is_refused_before_anything_is_made() {
    let scratch = Scratch::new("create-empty-password");
    let database = scratch.directory.join("new.kdbx");
    let key_file = scratch.directory.join("new.keyx");
    let refused = create_database(
        &NewDatabaseFile { path: &database, key_file: Some(&key_file) },
        "",
        &SystemSteps::new(),
    )
    .unwrap_err();
    assert!(refused.contains("expected at least one character"), "received: {refused}");
    assert!(names_beside_database(&scratch).is_empty(), "(empty password): expected no file");
}

/// The real file system, whose second rename fails: the key file goes in place, and the
/// database after it does not.
#[derive(Default)]
struct SecondRenameFails {
    real: SystemSteps,
    renames: Mutex<usize>,
}

impl ReplaceSteps for SecondRenameFails {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> std::io::Result<()> {
        self.real.write_new(path, contents, permissions)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        let mut renames = self.renames.lock().unwrap();
        *renames += 1;
        if *renames > 1 {
            return Err(std::io::Error::other("injected: the folder refused the database"));
        }
        self.real.rename(from, to)
    }

    fn sync_directory(&self, directory: &Path) -> std::io::Result<()> {
        self.real.sync_directory(directory)
    }
}

#[test]
fn a_new_database_whose_save_fails_leaves_no_file_and_takes_its_key_file_back() {
    let scratch = Scratch::new("create-fails");
    let database = scratch.directory.join("new.kdbx");
    let key_file = scratch.directory.join("new.keyx");
    let steps = SecondRenameFails::default();

    let failed = create_database(
        &NewDatabaseFile { path: &database, key_file: Some(&key_file) },
        "pw",
        &steps,
    )
    .unwrap_err();

    assert_eq!(*steps.renames.lock().unwrap(), 2, "(renames): the key file's, then the database's");

    assert!(failed.contains("injected"), "(failed save): expected the cause | received: {failed}");
    assert!(
        names_beside_database(&scratch).is_empty(),
        "(failed save): expected neither the database nor the key file made for it | received: \
         {:?}",
        names_beside_database(&scratch)
    );
}

#[test]
fn a_key_file_is_made_only_where_there_is_none() {
    let scratch = Scratch::new("make-key-file");
    let key_file = scratch.directory.join("made.keyx");
    assert_eq!(make_key_file(&key_file, &SystemSteps::new()), Ok(true), "(no file): made");
    let made = fs::read(&key_file).unwrap();
    assert_eq!(make_key_file(&key_file, &SystemSteps::new()), Ok(false), "(file there): kept");
    assert_eq!(fs::read(&key_file).unwrap(), made, "(file there): expected it untouched");
    let elsewhere = scratch.directory.join("other.keyx");
    make_key_file(&elsewhere, &SystemSteps::new()).unwrap();
    assert_ne!(fs::read(&elsewhere).unwrap(), made, "(two key files): expected two keys");

    for (key_file, expected) in [
        (Path::new("relative.keyx").to_path_buf(), "expected an absolute path"),
        (scratch.directory.join("none").join("k.keyx"), "expected an existing folder"),
    ] {
        let refused = check_key_file(&key_file).unwrap_err();
        assert!(
            refused.contains(expected),
            "(key file {}): expected {expected:?} | received: {refused}",
            key_file.display()
        );
    }
}

// ----- a change of master key -----

/// A database of two logins under [`WRITTEN_PASSWORD`], unlocked.
fn unlocked_two_logins(scratch: &Scratch) -> KeePassAccount {
    scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    account
}

#[test]
fn a_new_password_opens_the_database_and_the_old_one_no_longer_does() {
    let scratch = Scratch::new("rekey-password");
    let mut account = unlocked_two_logins(&scratch);

    let changed = change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: Some("brand new"),
            key_file: KeyFileChange::Keep,
        },
    )
    .unwrap();

    assert_eq!(
        changed,
        KeyChanged { key_file: None, key_file_changed: false, locked: false, old_copies: None },
        "(password change): what it left"
    );
    assert!(opens_with(&scratch.database(), None, "brand new"), "(new password)");
    assert!(!opens_with(&scratch.database(), None, WRITTEN_PASSWORD), "(old password)");
    // The account holds the new key: it writes and proves the new password.
    assert_eq!(item_names(&account), ["alpha", "beta"]);
    assert!(account.verify_password("brand new").is_ok(), "(account): expected the new key");
    write::run_ok(&mut account, VaultWrite::CreateLogin(&write::a_login("gamma")));
    assert!(opens_with(&scratch.database(), None, "brand new"), "(after a write)");
    assert_eq!(names_beside_database(&scratch), ["work.kdbx"]);
}

#[test]
fn a_new_password_leaves_a_copy_that_opens_with_the_old_one() {
    let scratch = Scratch::new("rekey-backup");
    let backups = Backups::of(&scratch.database(), &scratch.cache(), 5);
    let directory = backups.directory().to_path_buf();
    let mut account = unlocked_two_logins(&scratch).with_backups(backups);
    // This unlock has its copy already: the key change makes one all the same.
    write::run_ok(&mut account, VaultWrite::CreateLogin(&write::a_login("gamma")));

    let changed = change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: Some("brand new"),
            key_file: KeyFileChange::Keep,
        },
    )
    .unwrap();

    assert_eq!(changed.old_copies.as_deref(), Some(directory.as_path()), "(copies named)");
    let copies = write::backup_copies(&directory);
    assert_eq!(copies.len(), 2, "(copies): expected one of the save and one of the key change");
    let restored = scratch.directory.join("restored.kdbx");
    fs::write(&restored, &copies[1]).unwrap();
    assert!(opens_with(&restored, None, WRITTEN_PASSWORD), "(copy): expected the old password");
    assert!(!opens_with(&restored, None, "brand new"), "(copy): expected not the new password");
}

#[test]
fn a_key_file_is_added_and_removed_with_the_password_kept() {
    let scratch = Scratch::new("rekey-key-file");
    let mut account = unlocked_two_logins(&scratch);
    let key_file = scratch.directory.join("added.keyx");
    hold_key_file(&key_file);

    let added = change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: None,
            key_file: KeyFileChange::Use(&key_file),
        },
    )
    .unwrap();

    assert_eq!(
        added,
        KeyChanged {
            key_file: Some(key_file.clone()),
            key_file_changed: true,
            locked: false,
            old_copies: None
        },
        "(key file added): what it left"
    );
    assert!(opens_with(&scratch.database(), Some(&key_file), WRITTEN_PASSWORD), "(both)");
    assert!(!opens_with(&scratch.database(), None, WRITTEN_PASSWORD), "(password alone)");

    let removed = change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: None,
            key_file: KeyFileChange::Remove,
        },
    )
    .unwrap();

    // The configuration named no key file, and needs none again.
    assert_eq!(
        removed,
        KeyChanged { key_file: None, key_file_changed: false, locked: false, old_copies: None },
        "(key file removed): what it left"
    );
    assert!(opens_with(&scratch.database(), None, WRITTEN_PASSWORD), "(password alone again)");
}

#[test]
fn a_database_opened_by_a_key_file_moves_to_a_password_alone() {
    let scratch = Scratch::new("rekey-from-key-file");
    let key_file = scratch.directory.join("old.keyx");
    let key_bytes = hold_key_file(&key_file);
    let writer = Kdbx4Writer::new();
    let root = TestGroup {
        uuid: [1; 16],
        name: "Root".into(),
        entries: vec![TestEntry::login(1, "alpha", "a", "a")],
        groups: Vec::new(),
    };
    let xml = database_xml("Written", None, &root, &mut writer.protector());
    scratch.hold_bytes(
        &writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), Some(&key_bytes)).unwrap(), &xml),
    );
    let location = KeePassLocation {
        key_file: Some(key_file.clone()),
        accept_weak_kdf: true,
        ..scratch.location()
    };
    let mut account = KeePassAccount::open(location, &scratch.cache());
    account.unlock(WRITTEN_PASSWORD).unwrap();

    let changed = change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: Some("alone"),
            key_file: KeyFileChange::Remove,
        },
    )
    .unwrap();

    assert_eq!(
        changed,
        KeyChanged { key_file: None, key_file_changed: true, locked: false, old_copies: None },
        "(key file dropped against the configuration's): what it left"
    );
    assert!(opens_with(&scratch.database(), None, "alone"), "(new password alone)");
    assert!(!opens_with(&scratch.database(), Some(&key_file), WRITTEN_PASSWORD), "(old key)");
}

#[test]
fn a_change_is_refused_without_the_current_password_or_with_nothing_to_open_by() {
    let scratch = Scratch::new("rekey-refusals");
    let mut account = unlocked_two_logins(&scratch);
    let before = file_bytes(&scratch);
    let cases = [
        (
            MasterKeyChange {
                current_password: "not it",
                new_password: Some("new"),
                key_file: KeyFileChange::Keep,
            },
            "expected the one the vault is unlocked with",
        ),
        (
            MasterKeyChange {
                current_password: WRITTEN_PASSWORD,
                new_password: Some(""),
                key_file: KeyFileChange::Keep,
            },
            "expected at least one character",
        ),
    ];
    for (change, expected) in cases {
        match change_key(&mut account, &change) {
            Err(WriteError::Refused(reason)) => assert!(
                reason.contains(expected),
                "(refused change): expected {expected:?} | received: {reason}"
            ),
            other => panic!("(change {change:?}): expected a refusal | received: {other:?}"),
        }
    }
    assert_eq!(file_bytes(&scratch), before, "(refused changes): expected the file untouched");
    account.lock();
    assert!(
        matches!(
            change_key(
                &mut account,
                &MasterKeyChange {
                    current_password: WRITTEN_PASSWORD,
                    new_password: Some("new"),
                    key_file: KeyFileChange::Keep,
                }
            ),
            Err(WriteError::NotUnlocked(..))
        ),
        "(locked vault): expected NotUnlocked"
    );
}

#[test]
fn a_file_another_program_saved_since_the_unlock_is_what_gets_the_new_key() {
    let scratch = Scratch::new("rekey-other-program");
    let mut account = unlocked_two_logins(&scratch);
    // Another program saves under the same password after the unlock.
    let other = written_database(&Kdbx4Writer::new(), vec![TestEntry::login(9, "other", "o", "o")]);
    scratch.hold_bytes(&other);

    change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: Some("brand new"),
            key_file: KeyFileChange::Keep,
        },
    )
    .unwrap();

    let mut fresh = KeePassAccount::open(
        KeePassLocation { accept_weak_kdf: true, ..scratch.location() },
        &scratch.directory.join("fresh-cache"),
    );
    fresh.unlock("brand new").unwrap();
    assert_eq!(item_names(&fresh), ["other"], "(re-keyed file): expected the other program's");
}

#[test]
fn a_save_that_fails_leaves_the_old_key_and_the_account_as_it_was() {
    let scratch = Scratch::new("rekey-fails");
    scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
    let steps: Arc<dyn ReplaceSteps + Send + Sync> = FailingSteps::at(FailAt::Rename);
    let mut account = scratch.account_accepting_weak_kdf().with_replace_steps(steps);
    account.unlock(WRITTEN_PASSWORD).unwrap();
    let before = file_bytes(&scratch);

    let failed = change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: Some("never"),
            key_file: KeyFileChange::Keep,
        },
    );

    assert!(failed.is_err(), "(failed rename): expected an error | received: {failed:?}");
    assert_eq!(file_bytes(&scratch), before, "(failed rename): expected the file untouched");
    assert_eq!(names_beside_database(&scratch), ["work.kdbx"]);
    assert!(account.verify_password(WRITTEN_PASSWORD).is_ok(), "(account): expected the old key");
}

#[test]
fn a_program_that_saves_while_the_copy_is_written_leaves_the_vault_locked_and_its_file() {
    let scratch = Scratch::new("rekey-rival");
    scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
    let rival = written_database(&Kdbx4Writer::new(), vec![TestEntry::login(9, "rival", "r", "r")]);
    let steps: Arc<dyn ReplaceSteps + Send + Sync> = Arc::new(RivalSavesDuringWrite {
        real: SystemSteps::new(),
        database: scratch.database(),
        rival: rival.clone(),
    });
    let mut account = scratch.account_accepting_weak_kdf().with_replace_steps(steps);
    account.unlock(WRITTEN_PASSWORD).unwrap();

    let result = change_key(
        &mut account,
        &MasterKeyChange {
            current_password: WRITTEN_PASSWORD,
            new_password: Some("never"),
            key_file: KeyFileChange::Keep,
        },
    );

    assert!(
        matches!(&result, Err(WriteError::Conflict(_))),
        "(rival save): expected a conflict | received: {result:?}"
    );
    assert_eq!(file_bytes(&scratch), rival, "(rival save): expected the rival's file kept");
    assert!(account.verify_password(WRITTEN_PASSWORD).is_ok(), "(account): expected the old key");
}

// ----- a key file that is the database -----

/// The paths that reach the database at `database` other than its own: a symbolic link
/// where the system lets this process make one, and a hard link.
fn other_names_of(scratch: &Scratch, database: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut names = Vec::new();
    let symbolic = scratch.directory.join("symbolic.key");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(database, &symbolic);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(database, &symbolic);
    if made.is_ok() {
        names.push((symbolic, "a symbolic link"));
    }
    let hard = scratch.directory.join("hard.key");
    fs::hard_link(database, &hard).unwrap();
    names.push((hard, "a hard link"));
    names
}

#[test]
fn a_key_file_that_is_the_database_or_any_database_is_refused_before_anything_changes() {
    let scratch = Scratch::new("rekey-key-file-is-database");
    let mut account = unlocked_two_logins(&scratch);
    let before = file_bytes(&scratch);
    let copy = scratch.directory.join("copy.kdbx");
    fs::write(&copy, &before).unwrap();
    let mut cases = vec![(scratch.database(), "the database's own path")];
    cases.extend(other_names_of(&scratch, &scratch.database()));
    cases.push((copy, "another KeePass database"));
    for (key_file, what) in cases {
        let refused = change_key(
            &mut account,
            &MasterKeyChange {
                current_password: WRITTEN_PASSWORD,
                new_password: None,
                key_file: KeyFileChange::Use(&key_file),
            },
        );
        match refused {
            Err(WriteError::Refused(reason)) => assert!(
                reason.contains("expected a file other than a KeePass database"),
                "({what} as the key file): expected the refusal | received: {reason}"
            ),
            other => panic!("({what} as the key file): expected a refusal | received: {other:?}"),
        }
        assert_eq!(
            check_key_file_for(&key_file, &scratch.database())
                .map_err(|reason| reason.contains("expected a file other than a KeePass database")),
            Err(true),
            "({what}): expected the check before the dialog to refuse it"
        );
        assert_eq!(file_bytes(&scratch), before, "({what}): expected the database untouched");
    }
    assert!(account.verify_password(WRITTEN_PASSWORD).is_ok(), "(account): expected the old key");
}

#[test]
fn a_new_database_whose_key_file_is_a_database_or_its_own_path_is_refused() {
    let scratch = Scratch::new("create-key-file-is-database");
    scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
    let new = scratch.directory.join("new.kdbx");
    // The same path spelled through `..`, which a plain comparison misses.
    let spelled = scratch.directory.join("sub").join("..").join("new.kdbx");
    fs::create_dir(scratch.directory.join("sub")).unwrap();
    for (key_file, what) in
        [(spelled, "its own path spelled another way"), (scratch.database(), "a database")]
    {
        let refused =
            check_new_database(&NewDatabaseFile { path: &new, key_file: Some(&key_file) })
                .unwrap_err();
        assert!(
            refused.contains("expected a file other than a KeePass database"),
            "(key file {what}): expected the refusal | received: {refused}"
        );
    }
}

// ----- a failure that may have written -----

/// The real file system, whose rename puts the file in place and then reports a failure,
/// as a rename can when the disk answers late.
pub(crate) struct RenameLandsThenFails {
    pub(crate) real: SystemSteps,
}

impl ReplaceSteps for RenameLandsThenFails {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> std::io::Result<()> {
        self.real.write_new(path, contents, permissions)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.real.rename(from, to)?;
        Err(std::io::Error::other("injected: the rename reported a failure after it happened"))
    }

    fn sync_directory(&self, directory: &Path) -> std::io::Result<()> {
        self.real.sync_directory(directory)
    }
}

#[test]
fn a_failure_says_whether_the_file_was_proved_untouched() {
    let new_password = MasterKeyChange {
        current_password: WRITTEN_PASSWORD,
        new_password: Some("brand new"),
        key_file: KeyFileChange::Keep,
    };
    for (steps, nothing_written, what) in [
        (
            FailingSteps::at(FailAt::Rename) as Arc<dyn ReplaceSteps + Send + Sync>,
            true,
            "a rename that failed",
        ),
        (
            Arc::new(RenameLandsThenFails { real: SystemSteps::new() }) as _,
            false,
            "a rename that landed",
        ),
    ] {
        let scratch = Scratch::new("rekey-marked-failure");
        scratch.hold_bytes(&database_of_two_logins(&mut Kdbx4Writer::new()));
        let mut account = scratch.account_accepting_weak_kdf().with_replace_steps(steps);
        account.unlock(WRITTEN_PASSWORD).unwrap();

        let failed = change_key_marked(&mut account, &new_password).unwrap_err();

        assert_eq!(
            failed.nothing_written, nothing_written,
            "({what}): expected nothing_written {nothing_written} | received: {failed:?}"
        );
        assert_eq!(
            opens_with(&scratch.database(), None, "brand new"),
            !nothing_written,
            "({what}): expected the new key in the file exactly when something was written"
        );
    }
}
