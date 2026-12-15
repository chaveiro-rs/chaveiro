// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of the settings requests against a KeePass database through a daemon: what is shown,
//! what a change asks (a click for a raise, the master password for a loosening), what is
//! refused before the dialog, what the file holds afterwards and still opens with, and what
//! another program's save does to the write.

use chaveiro_core::kdf::{Argon2Variant, KdfCost};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ErrorCode, KeepassSettings, KeepassSettingsChanged, KeepassSettingsChanges, Request, Response,
};

use super::folders::{FolderDaemon, Shape, database_of_folders, only_question, refusal_reason};
use super::*;
use crate::test_support::DialogAnswer;
use crate::vault::DatabaseSettings;

fn shown(response: Response) -> KeepassSettings {
    match response {
        Response::VaultKeepassSettings(settings) => settings,
        other => panic!("(response): expected vault-keepass-settings | received: {other:?}"),
    }
}

fn changed(response: Response) -> KeepassSettingsChanged {
    match response {
        Response::VaultKeepassSettingsChanged(changed) => changed,
        other => {
            panic!("(response): expected vault-keepass-settings-changed | received: {other:?}")
        }
    }
}

fn set(changes: KeepassSettingsChanges) -> Request {
    Request::VaultKeepassSettingsSet { changes }
}

/// The settings the file holds now, opened as a client would.
fn in_file(running: &FolderDaemon) -> DatabaseSettings {
    running.file().database_settings().unwrap()
}

/// A database on Argon2id, 4 MiB, 3 passes, 2 lanes.
fn on_argon2() -> Shape {
    Shape { argon2: true, ..Shape::default() }
}

const ARGON2_OF_SHAPE: KdfCost = KdfCost::Argon2 {
    variant: Argon2Variant::Id,
    iterations: 3,
    memory_kib: 4 * 1024,
    parallelism: 2,
};

#[test]
fn the_settings_are_shown_without_a_dialog_and_hold_no_secret() {
    let running = FolderDaemon::start("settings-show", Shape::default(), &[]);

    let settings = shown(running.call(&Request::VaultKeepassSettings { prompt: false }));

    assert_eq!(
        settings,
        KeepassSettings {
            path: settings.path.clone(),
            format: "KDBX 4.0".into(),
            name: "Written".into(),
            description: String::new(),
            cipher: "aes256".into(),
            compression: "gzip".into(),
            key_derivation: "AES-KDF with 2 rounds".into(),
            kdf: "aes-kdf".into(),
            kdf_memory_kib: None,
            kdf_iterations: None,
            kdf_parallelism: None,
            kdf_rounds: Some(2),
            recycle_bin: true,
            recycle_bin_group: Some("Recycle Bin".into()),
            history_max_items: settings.history_max_items,
            history_max_size: settings.history_max_size,
        }
    );
    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert!(running.writes_audited().is_empty(), "(audit): a read is no write");
}

#[test]
fn argon2_settings_are_shown_in_their_own_units() {
    let running = FolderDaemon::start("settings-show-argon2", on_argon2(), &[]);

    let settings = shown(running.call(&Request::VaultKeepassSettings { prompt: false }));

    assert_eq!(
        (
            settings.kdf.as_str(),
            settings.kdf_memory_kib,
            settings.kdf_iterations,
            settings.kdf_parallelism,
            settings.kdf_rounds
        ),
        ("argon2id", Some(4096), Some(3), Some(2), None)
    );
}

#[test]
fn a_locked_vault_is_not_shown_without_asking_and_not_changed_at_all() {
    let running = FolderDaemon::start_with(
        "settings-locked",
        "",
        false,
        &database_of_folders(Shape::default()),
        &[],
    );

    let (reason, _) = refusal_reason(
        running.call(&Request::VaultKeepassSettings { prompt: false }),
        ErrorCode::VaultLocked,
    );
    assert_eq!(reason, "vault-locked");
    let (reason, _) = refusal_reason(
        running
            .call(&set(KeepassSettingsChanges { name: Some("Home".into()), ..Default::default() })),
        ErrorCode::VaultLocked,
    );
    assert_eq!(reason, "vault-locked");
    assert!(running.dialog.shown().is_empty());
}

#[test]
fn a_raised_key_derivation_is_a_click_and_the_file_opens_under_it_afterwards() {
    let running = FolderDaemon::start("settings-raise", Shape::default(), &[DialogAnswer::Approve]);

    let done =
        changed(running.call(&set(KeepassSettingsChanges {
            kdf_rounds: Some(100_000),
            ..Default::default()
        })));

    assert_eq!(done.changed, ["key-derivation"]);
    assert_eq!(done.settings.kdf_rounds, Some(100_000));
    assert!(!done.prunes_history);
    let asked = only_question(&running.dialog);
    assert_eq!(asked.ask, prompt::Ask::Confirm);
    assert_eq!(asked.subject, prompt::Subject::Database { path: "~/work.kdbx".into() });
    assert_eq!(
        asked.action,
        prompt::Action::ChangeDatabaseSettings {
            changes: vec![prompt::PolicyChange {
                setting: "key-derivation".into(),
                from: "AES-KDF with 2 rounds".into(),
                to: "AES-KDF with 100000 rounds".into(),
                loosens: false,
            }]
        }
    );
    // The file as written opens under the same password, with its entries.
    let file = running.file();
    assert_eq!(file.database_settings().unwrap().kdf, KdfCost::AesKdf { rounds: 100_000 });
    assert_eq!(file.items().unwrap().len(), 2, "(items): expected build-server and prod-box");
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "(audit): received: {audit:?}");
    assert!(audit[0].contains(r#""outcome":"allowed""#), "(audit): received: {}", audit[0]);
    assert!(
        audit[0].contains(r#""purpose":"change database settings: key-derivation""#),
        "(audit): expected the setting named | received: {}",
        audit[0]
    );
    assert!(audit[0].contains(r#""approval":"confirm""#), "(audit): received: {}", audit[0]);
}

#[test]
fn a_move_from_aes_kdf_to_cheap_argon2_asks_for_the_master_password_and_keeps_the_vault_usable() {
    let running = FolderDaemon::start(
        "settings-to-argon2",
        Shape::default(),
        &[DialogAnswer::Secret(WRITTEN_PASSWORD), DialogAnswer::Approve],
    );

    let done = changed(running.call(&set(KeepassSettingsChanges {
        kdf: Some("argon2id".into()),
        kdf_memory_kib: Some(1024),
        kdf_iterations: Some(2),
        kdf_parallelism: Some(1),
        ..Default::default()
    })));

    assert_eq!(done.settings.key_derivation, "Argon2id with 2 iterations, 1 MiB and parallelism 1");
    // 2 rounds of AES-KDF are weak, but 1 MiB and 2 passes of Argon2 are not a raise: the numbers
    // of the two functions do not compare, so the dialog asks for the master password.
    let asked = running.dialog.shown();
    assert_eq!(asked[0].ask, prompt::Ask::MasterPassword, "(first dialog): received: {asked:?}");
    // A second write goes through the key the first one made.
    // The second write is a click: no key derivation change.
    let second =
        changed(running.call(&set(KeepassSettingsChanges {
            name: Some("Home".into()),
            ..Default::default()
        })));
    assert_eq!(second.settings.name, "Home");
    let file = in_file(&running);
    assert_eq!(
        (file.name.as_str(), file.kdf),
        (
            "Home",
            KdfCost::Argon2 {
                variant: Argon2Variant::Id,
                iterations: 2,
                memory_kib: 1024,
                parallelism: 1
            }
        )
    );
}

#[test]
fn a_loosened_key_derivation_asks_for_the_master_password_and_writes_on_the_right_one() {
    let running = FolderDaemon::start(
        "settings-loosen",
        on_argon2(),
        &[DialogAnswer::Secret(WRITTEN_PASSWORD)],
    );

    let done = changed(running.call(&set(KeepassSettingsChanges {
        kdf_memory_kib: Some(2 * 1024),
        ..Default::default()
    })));

    assert_eq!(done.settings.kdf_memory_kib, Some(2 * 1024));
    let asked = only_question(&running.dialog);
    assert_eq!(asked.ask, prompt::Ask::MasterPassword);
    let prompt::Action::ChangeDatabaseSettings { changes } = asked.action else {
        panic!("(action): expected change-database-settings | received: {:?}", asked.action);
    };
    assert_eq!(changes.len(), 1);
    assert!(changes[0].loosens, "(key derivation line): expected it marked as loosening");
    assert_eq!(
        (changes[0].from.as_str(), changes[0].to.as_str()),
        (
            "Argon2id with 3 iterations, 4 MiB and parallelism 2",
            "Argon2id with 3 iterations, 2 MiB and parallelism 2"
        )
    );
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1 && audit[0].contains(r#""approval":"master-password""#),
        "(audit): received: {audit:?}"
    );
}

#[test]
fn a_loosening_with_the_wrong_master_password_writes_nothing() {
    let running =
        FolderDaemon::start("settings-loosen-wrong", on_argon2(), &[DialogAnswer::Secret("nope")]);
    let before = fs::read(&running.database).unwrap();

    let response = running
        .call(&set(KeepassSettingsChanges { kdf_iterations: Some(1), ..Default::default() }));

    let Response::Error(error) = response else {
        panic!("(response): expected a refusal | received: {response:?}");
    };
    assert!(
        error.message.contains("master password"),
        "(error): expected the master password named | received: {error:?}"
    );
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
    assert_eq!(in_file(&running).kdf, ARGON2_OF_SHAPE);
}

#[test]
fn a_denied_loosening_changes_nothing_and_is_audited_as_denied() {
    let running = FolderDaemon::start("settings-denied", on_argon2(), &[DialogAnswer::Deny]);
    let before = fs::read(&running.database).unwrap();

    let (reason, _) = refusal_reason(
        running.call(&set(KeepassSettingsChanges {
            kdf: Some("argon2d".into()),
            ..Default::default()
        })),
        ErrorCode::NotApproved,
    );

    assert_eq!(reason, "user-denied");
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1 && audit[0].contains(r#""outcome":"denied""#),
        "(audit): received: {audit:?}"
    );
}

#[test]
fn name_description_cipher_compression_bin_and_history_change_together_with_one_click() {
    let running = FolderDaemon::start(
        "settings-all",
        Shape::default(),
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );

    let done = changed(running.call(&set(KeepassSettingsChanges {
        name: Some("Home".into()),
        description: Some("Family passwords".into()),
        cipher: Some("chacha20".into()),
        compression: Some("none".into()),
        recycle_bin: Some(false),
        history_max_items: Some(3),
        history_max_size: Some(2 * 1024 * 1024),
        ..Default::default()
    })));

    assert_eq!(
        done.changed,
        [
            "name",
            "description",
            "cipher",
            "compression",
            "recycle-bin",
            "history-max-items",
            "history-max-size"
        ]
    );
    assert!(done.prunes_history, "(lowered limits): expected the pruning noted");
    let asked = only_question(&running.dialog);
    assert_eq!(asked.ask, prompt::Ask::Confirm);
    let file = in_file(&running);
    assert_eq!(
        (
            file.name.as_str(),
            file.description.as_str(),
            file.cipher.as_str(),
            file.compression.as_str(),
            file.recycle_bin,
            file.history_max_items,
            file.history_max_size
        ),
        ("Home", "Family passwords", "chacha20", "none", false, 3, 2 * 1024 * 1024)
    );
    // The rest of the database is as it was.
    assert_eq!(running.file().items().unwrap().len(), 2);

    // No limit is -1, and raising a limit prunes nothing.
    let done =
        changed(running.call(&set(KeepassSettingsChanges {
            history_max_items: Some(-1),
            ..Default::default()
        })));
    assert!(!done.prunes_history);
    assert_eq!(in_file(&running).history_max_items, -1);
}

#[test]
fn a_request_that_changes_nothing_is_refused_before_the_dialog() {
    let running = FolderDaemon::start("settings-nothing", Shape::default(), &[]);
    let before = fs::read(&running.database).unwrap();

    for (label, changes, expected) in [
        ("no setting named", KeepassSettingsChanges::default(), "no setting named"),
        (
            "settings as they are",
            KeepassSettingsChanges {
                name: Some("Written".into()),
                cipher: Some("aes256".into()),
                kdf_rounds: Some(2),
                recycle_bin: Some(true),
                ..Default::default()
            },
            "every setting named already holds",
        ),
    ] {
        let (reason, message) = refusal_reason(running.call(&set(changes)), ErrorCode::Failed);
        assert_eq!(reason, "nothing-to-change", "({label})");
        assert!(message.ends_with(expected), "({label}): received: {message}");
    }

    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
}

#[test]
fn a_value_out_of_range_is_refused_before_the_dialog_naming_the_value_and_the_range() {
    let running = FolderDaemon::start("settings-invalid", on_argon2(), &[]);
    let before = fs::read(&running.database).unwrap();
    let kdf = |changes: KeepassSettingsChanges| changes;

    for (label, changes, expected) in [
        (
            "memory above the cap",
            kdf(KeepassSettingsChanges { kdf_memory_kib: Some(2048 * 1024), ..Default::default() }),
            "(Argon2id memory): expected 1 to 1024 MiB | received: 2048",
        ),
        (
            "memory below the floor",
            kdf(KeepassSettingsChanges { kdf_memory_kib: Some(0), ..Default::default() }),
            "(Argon2id memory): expected 1 to 1024 MiB | received: 0",
        ),
        (
            "no passes",
            kdf(KeepassSettingsChanges { kdf_iterations: Some(0), ..Default::default() }),
            "(Argon2id iterations): expected 1 to 1024 | received: 0",
        ),
        (
            "too many lanes",
            kdf(KeepassSettingsChanges { kdf_parallelism: Some(65), ..Default::default() }),
            "(Argon2id parallelism): expected 1 to 64 | received: 65",
        ),
        (
            "too much work",
            kdf(KeepassSettingsChanges {
                kdf_memory_kib: Some(1024 * 1024),
                kdf_iterations: Some(64),
                ..Default::default()
            }),
            "(Argon2id memory times iterations)",
        ),
        (
            "an AES-KDF below its floor",
            kdf(KeepassSettingsChanges {
                kdf: Some("aes-kdf".into()),
                kdf_rounds: Some(59_999),
                ..Default::default()
            }),
            "(AES-KDF rounds): expected 60000 to 1000000000 | received: 59999",
        ),
        (
            "an unknown function",
            kdf(KeepassSettingsChanges { kdf: Some("scrypt".into()), ..Default::default() }),
            "(key derivation): expected argon2id | argon2d | aes-kdf | received: \"scrypt\"",
        ),
        (
            "AES-KDF with Argon2 memory",
            kdf(KeepassSettingsChanges {
                kdf: Some("aes-kdf".into()),
                kdf_rounds: Some(100_000),
                kdf_memory_kib: Some(8 * 1024),
                ..Default::default()
            }),
            "(key derivation): expected no memory, iterations or parallelism for AES-KDF",
        ),
        (
            "rounds for Argon2",
            kdf(KeepassSettingsChanges { kdf_rounds: Some(100_000), ..Default::default() }),
            "(key derivation rounds): expected no rounds for Argon2",
        ),
        (
            "AES-KDF without rounds",
            kdf(KeepassSettingsChanges { kdf: Some("aes-kdf".into()), ..Default::default() }),
            "(key derivation rounds): expected the rounds, to change from Argon2 to AES-KDF",
        ),
        (
            "an unknown cipher",
            KeepassSettingsChanges { cipher: Some("rc4".into()), ..Default::default() },
            "(cipher): expected aes256 | chacha20 | twofish | received: \"rc4\"",
        ),
        (
            "an unknown compression",
            KeepassSettingsChanges { compression: Some("zip".into()), ..Default::default() },
            "(compression): expected gzip | none | received: \"zip\"",
        ),
        (
            "history items below -1",
            KeepassSettingsChanges { history_max_items: Some(-2), ..Default::default() },
            "(history items): expected -1 for no limit, or 0 to 100000 versions | received: -2",
        ),
        (
            "history items above the cap",
            KeepassSettingsChanges { history_max_items: Some(100_001), ..Default::default() },
            "(history items): expected -1 for no limit, or 0 to 100000 versions | received: 100001",
        ),
        (
            "history size above the cap",
            KeepassSettingsChanges {
                history_max_size: Some(1024 * 1024 * 1024 + 1),
                ..Default::default()
            },
            "(history size): expected -1 for no limit, or 0 to 1073741824 bytes | received: 1073741825",
        ),
    ] {
        let (reason, message) = refusal_reason(running.call(&set(changes)), ErrorCode::Failed);
        assert_eq!(reason, "invalid-setting", "({label}): received: {message}");
        assert!(
            message.contains(expected),
            "({label}): expected {expected:?} | received: {message}"
        );
    }

    assert!(running.dialog.shown().is_empty(), "(dialog): expected none");
    assert_eq!(fs::read(&running.database).unwrap(), before, "(file): expected it untouched");
}

#[test]
fn a_database_changed_by_another_program_while_the_dialog_is_open_is_not_written_over() {
    let running =
        FolderDaemon::start("settings-conflict", Shape::default(), &[DialogAnswer::Approve]);
    let database = running.database.clone();
    // Another client renames the database while the dialog is open: the user approved a
    // change to the settings they were shown, not to these.
    let theirs = database_of_folders(Shape { database_name: "Theirs", ..Shape::default() });
    running.dialog.while_open(move || fs::write(&database, theirs).unwrap());

    let (reason, message) = refusal_reason(
        running.call(&set(KeepassSettingsChanges {
            history_max_items: Some(5),
            ..Default::default()
        })),
        ErrorCode::Failed,
    );

    assert_eq!(reason, "conflict", "(message): received: {message}");
    assert!(
        message.contains("expected the settings as the dialog showed them"),
        "(message): received: {message}"
    );
    // Their save stands whole.
    let file = in_file(&running);
    assert_eq!((file.name.as_str(), file.history_max_items), ("Theirs", 10));
    let audit = running.writes_audited();
    assert!(audit.last().is_some_and(|line| line.contains(r#""outcome":"refused""#)), "{audit:?}");
}

fn current_with(kdf: KdfCost, format: &str) -> DatabaseSettings {
    DatabaseSettings {
        format: format.into(),
        name: "Written".into(),
        description: String::new(),
        cipher: "aes256".into(),
        compression: "gzip".into(),
        kdf,
        recycle_bin: true,
        recycle_bin_group: None,
        history_max_items: 10,
        history_max_size: 6 * 1024 * 1024,
    }
}

#[test]
fn argon2_is_refused_for_a_kdbx_3_file_before_the_dialog() {
    let current = current_with(KdfCost::AesKdf { rounds: 100_000 }, "KDBX 3.1");

    let refusal = crate::vault::keepass_settings::plan(
        &current,
        &KeepassSettingsChanges { kdf: Some("argon2id".into()), ..Default::default() },
    )
    .unwrap_err();

    assert_eq!(refusal.reason, "invalid-setting");
    assert!(
        refusal.error.message.contains("expected AES-KDF, which is all a KDBX 3 file holds"),
        "(message): received: {}",
        refusal.error.message
    );
}

/// Changes the settings of a database through the daemon the way the CLI does: a move to
/// Argon2d with a cipher, compression and name change (AES-KDF to cheap Argon2 asks for the
/// master password) and, when `then_loosen`,
/// a loosening to AES-KDF (the master password). Returns the daemon, whose file is the
/// result.
fn database_with_changed_settings(label: &str, then_loosen: bool) -> FolderDaemon {
    let running = FolderDaemon::start(
        label,
        Shape::default(),
        &[DialogAnswer::Secret(WRITTEN_PASSWORD), DialogAnswer::Secret(WRITTEN_PASSWORD)],
    );
    let first = changed(running.call(&set(KeepassSettingsChanges {
        name: Some("Interop".into()),
        cipher: Some("chacha20".into()),
        compression: Some("none".into()),
        kdf: Some("argon2d".into()),
        kdf_memory_kib: Some(8 * 1024),
        kdf_iterations: Some(2),
        kdf_parallelism: Some(1),
        ..Default::default()
    })));
    assert_eq!(first.changed, ["name", "cipher", "compression", "key-derivation"]);
    if !then_loosen {
        return running;
    }
    let second = changed(running.call(&set(KeepassSettingsChanges {
        kdf: Some("aes-kdf".into()),
        kdf_rounds: Some(100_000),
        ..Default::default()
    })));
    assert_eq!(second.changed, ["key-derivation"]);
    assert_eq!(second.settings.cipher, "chacha20", "(cipher after the second write)");
    running
}

/// Another client opens what the settings change wrote, and reads the settings it set.
/// Needs `keepassxc-cli` on the PATH, so it runs on request.
#[test]
#[ignore = "needs keepassxc-cli on the PATH; run with --run-ignored only"]
fn keepassxc_opens_a_database_whose_settings_chaveiro_changed() {
    // After the click the file is Argon2d; after the loosening, AES-KDF.
    for (then_loosen, kdf_line) in [(false, "KDF: Argon2d"), (true, "KDF: AES (100000 rounds)")] {
        let running = database_with_changed_settings("settings-keepassxc", then_loosen);
        let text = keepassxc_db_info(&running.database);
        assert!(
            text.contains("Name: Interop")
                && text.contains("Cipher: ChaCha20")
                && text.contains(kdf_line),
            "(keepassxc-cli db-info, loosened: {then_loosen}): expected the name, the cipher and \
             {kdf_line:?} | received: {text}"
        );
    }
}

/// KeePass 2.62 opens the same database and lists its entries, so the header, the key
/// derivation and the cipher it holds are ones a second implementation reads. Needs KPScript
/// (set `KPSCRIPT` to its path) on Windows, so it runs on request.
#[test]
#[ignore = "needs KPScript 2.62 (set KPSCRIPT to its path) on Windows; run with --run-ignored only"]
fn keepass_2_opens_a_database_whose_settings_chaveiro_changed() {
    let kpscript = std::env::var("KPSCRIPT").unwrap_or_else(|_| {
        panic!("(KPSCRIPT): expected the path of KPScript.exe | received: unset")
    });
    for (then_loosen, label) in
        [(false, "settings-keepass2-argon2d"), (true, "settings-keepass2-aes")]
    {
        let running = database_with_changed_settings(label, then_loosen);
        let output = std::process::Command::new(&kpscript)
            .arg("-c:ListEntries")
            .arg(&running.database)
            .arg(format!("-pw:{WRITTEN_PASSWORD}"))
            .output()
            .unwrap_or_else(|error| {
                panic!("(KPScript {kpscript}): expected it to run | received: {error}")
            });
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains("OK: Operation completed successfully.") && text.contains("build-server"),
            "(KPScript ListEntries): expected the entries of the database | received: {text} {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// What `keepassxc-cli db-info` prints for `database`, opened with the test password.
fn keepassxc_db_info(database: &Path) -> String {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut child = Command::new("keepassxc-cli")
        .args(["db-info", "--quiet"])
        .arg(database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| {
            panic!("(keepassxc-cli): expected it on the PATH | received: {error}")
        });
    writeln!(child.stdin.take().unwrap(), "{WRITTEN_PASSWORD}").unwrap();
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "(keepassxc-cli db-info): expected it to open the database | received: {} {text} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    text
}

#[test]
fn a_memory_that_is_not_whole_mib_is_shown_in_kib_and_sent_back_as_no_change() {
    // Argon2id, 4 MiB, 3 passes, 2 lanes, lowered to 1536 KiB with the master password.
    let running =
        FolderDaemon::start("settings-kib", on_argon2(), &[DialogAnswer::Secret(WRITTEN_PASSWORD)]);
    changed(
        running.call(&set(KeepassSettingsChanges {
            kdf_memory_kib: Some(1536),
            ..Default::default()
        })),
    );

    let settings = shown(running.call(&Request::VaultKeepassSettings { prompt: false }));

    assert_eq!(
        settings.kdf_memory_kib,
        Some(1536),
        "(memory shown): expected 1536 KiB, not truncated to whole MiB | received: {settings:?}"
    );
    // A script that reads the settings and writes them back changes nothing and loosens nothing:
    // it is refused before any dialog as a request with nothing to change.
    let shown_back = KeepassSettingsChanges {
        kdf: Some(settings.kdf.clone()),
        kdf_memory_kib: settings.kdf_memory_kib,
        kdf_iterations: settings.kdf_iterations,
        kdf_parallelism: settings.kdf_parallelism,
        ..Default::default()
    };
    let (reason, _) = refusal_reason(running.call(&set(shown_back)), ErrorCode::Failed);
    assert_eq!(reason, "nothing-to-change");
    assert_eq!(running.dialog.shown().len(), 1, "(dialog): expected only the first write's");
}

#[test]
fn a_twofish_change_says_in_the_dialog_that_keepass_2_needs_a_plugin() {
    let running =
        FolderDaemon::start("settings-twofish", Shape::default(), &[DialogAnswer::Approve]);

    changed(running.call(&set(KeepassSettingsChanges {
        cipher: Some("twofish".into()),
        ..Default::default()
    })));

    let asked = only_question(&running.dialog);
    let prompt::Action::ChangeDatabaseSettings { changes } = asked.action else {
        panic!("(action): expected a settings change | received: {:?}", asked.action);
    };
    assert_eq!(changes.len(), 1);
    assert!(
        changes[0].to.contains("KeePass 2 opens it only with a plugin"),
        "(cipher line): expected the plugin named | received: {:?}",
        changes[0]
    );
}
