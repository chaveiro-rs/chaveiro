// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::OsString;

use super::*;
use crate::cli::parse_invocation;
use crate::cli::test_support::{parse_all, parse_line};

#[test]
fn vault_move_takes_the_target_vault_and_the_source_from_vault() {
    let invocation = parse_invocation(
        ["vault", "move", "GitHub", "--to", "work", "--vault", "home"].map(OsString::from),
    )
    .unwrap();
    assert_eq!(
        invocation.command,
        Command::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: None,
            keep: Vec::new(),
        }
    );
    assert_eq!(invocation.vault.as_deref(), Some("home"));
    assert_eq!(
        parse_line("vault move GitHub").unwrap_err(),
        "(vault move GitHub): expected --to <vault>, the vault the item goes to | received: \
         none"
    );
    assert_eq!(
        parse_line("vault rm GitHub --to work").unwrap_err(),
        "(--to): expected it with vault move | received: it with vault rm"
    );
    assert!(parse_line("vault move GitHub --to=").unwrap_err().starts_with("(--to)"));
}

#[test]
fn vault_move_into_takes_the_item_and_one_keep_per_field() {
    assert_eq!(
        parse_all(&[
            "vault",
            "move",
            "GitHub",
            "--to",
            "work",
            "--into",
            "GitHub (work)",
            "--keep",
            "password=source",
            "--keep",
            "field:pin=both",
            "--keep=notes=target",
        ]),
        Ok(Command::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            keep: vec![
                VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Source },
                VaultMergePick { field: "field:pin".into(), keep: VaultMergeKeep::Both },
                VaultMergePick { field: "notes".into(), keep: VaultMergeKeep::Target },
            ],
        })
    );
    // The split is at the last =, so a field name may hold one.
    assert_eq!(
        parse_keep("field:a=b=target"),
        Ok(VaultMergePick { field: "field:a=b".into(), keep: VaultMergeKeep::Target })
    );
    for (given, error) in [
        (
            "password",
            "(--keep): expected field=source, field=target or field=both | received: \"password\"",
        ),
        (
            "password=mine",
            "(--keep password): expected source, target or both after the = | received: \"mine\"",
        ),
        (
            "=source",
            "(--keep): expected a field name before the =, such as password | received: \"=source\"",
        ),
    ] {
        assert_eq!(parse_keep(given).unwrap_err(), error);
    }
    assert_eq!(
        parse_line("vault move GitHub --to work --keep password=source").unwrap_err(),
        "(--keep): expected it with --into <item>, the item of \"work\" to merge into | \
         received: --keep without --into"
    );
    assert_eq!(
        parse_line("vault rm GitHub --keep password=source").unwrap_err(),
        "(--keep): expected it with vault move | received: it with vault rm"
    );
    assert_eq!(
        parse_line("vault move GitHub --to work --keep").unwrap_err(),
        "(--keep): expected field=source|target|both after it | received: nothing"
    );
}

#[test]
fn keepass_settings_without_an_option_shows_and_with_one_changes() {
    assert_eq!(parse_line("vault keepass settings"), Ok(Command::VaultKeepassSettings));
    assert_eq!(parse_line("--json vault keepass settings"), Ok(Command::VaultKeepassSettings));
    assert_eq!(
        parse_line(
            "vault keepass settings --name Home --description Family --cipher chacha20 --compression none --kdf argon2d --kdf-memory 128 --kdf-iterations 12 --kdf-parallelism 4 --recycle-bin off --recycle-bin-group Archive/Bin --history-max-items none --history-max-size 2"
        ),
        Ok(Command::VaultKeepassSettingsSet {
            changes: KeepassSettingsChanges {
                name: Some("Home".into()),
                description: Some("Family".into()),
                cipher: Some("chacha20".into()),
                compression: Some("none".into()),
                kdf: Some("argon2d".into()),
                kdf_memory_kib: Some(128 * 1024),
                kdf_iterations: Some(12),
                kdf_parallelism: Some(4),
                recycle_bin: Some(false),
                recycle_bin_group: Some("Archive/Bin".into()),
                history_max_items: Some(-1),
                history_max_size: Some(2 * 1024 * 1024),
                ..KeepassSettingsChanges::default()
            },
        })
    );
    assert_eq!(
        parse_line("vault keepass settings --kdf-defaults --kdf-rounds 70000"),
        Ok(Command::VaultKeepassSettingsSet {
            changes: KeepassSettingsChanges {
                kdf_defaults: true,
                kdf_rounds: Some(70_000),
                ..KeepassSettingsChanges::default()
            },
        })
    );
}

#[test]
fn kdf_memory_takes_mib_or_exact_kib_so_a_shown_size_goes_back_unrounded() {
    for (given, kib) in [("64", 64 * 1024), ("64MiB", 64 * 1024), ("1536KiB", 1536)] {
        assert_eq!(
            parse_all(&["vault", "keepass", "settings", "--kdf-memory", given]),
            Ok(Command::VaultKeepassSettingsSet {
                changes: KeepassSettingsChanges {
                    kdf_memory_kib: Some(kib),
                    ..KeepassSettingsChanges::default()
                },
            }),
            "(--kdf-memory {given})"
        );
    }
    assert_eq!(
        parse_line("vault keepass settings --kdf-memory 1.5").unwrap_err(),
        "(--kdf-memory): expected a size in MiB, or in KiB with a KiB suffix | received: \"1.5\""
    );
}

#[test]
fn keepass_settings_refuses_a_value_that_is_no_number_or_choice_and_names_it() {
    for (arguments, expected) in [
        (
            "vault keepass settings --kdf-memory lots",
            "(--kdf-memory): expected a size in MiB, or in KiB with a KiB suffix | received: \"lots\"",
        ),
        (
            "vault keepass settings --kdf-memory -1",
            "(--kdf-memory): expected a size in MiB, or in KiB with a KiB suffix | received: \"-1\"",
        ),
        (
            "vault keepass settings --recycle-bin maybe",
            "(--recycle-bin): expected on | off | received: \"maybe\"",
        ),
        (
            "vault keepass settings --recycle-bin-group",
            "(--recycle-bin-group): expected a folder path after it | received: nothing",
        ),
        (
            "vault keepass settings --history-max-items -3",
            "(--history-max-items): expected a number from 0 or none | received: \"-3\"",
        ),
        (
            "vault keepass settings --history-max-size 99999999999999999",
            "(--history-max-size): expected a number from 0 or none | received: \
             \"99999999999999999\"",
        ),
        (
            "vault keepass settings --cipher",
            "(--cipher): expected a cipher after it | received: nothing",
        ),
    ] {
        assert_eq!(parse_line(arguments).unwrap_err(), expected, "({arguments:?})");
    }
}

#[test]
fn a_settings_option_on_another_command_is_refused_naming_where_it_belongs() {
    assert_eq!(
        parse_line("vault list --cipher aes256").unwrap_err(),
        "(--cipher): expected it with vault keepass settings | received: it with vault list"
    );
    assert_eq!(
        parse_line("vault keepass change-key --kdf-defaults").unwrap_err(),
        "(--kdf-defaults): expected it with vault keepass settings | received: it with \
         vault keepass change-key"
    );
    // `--name` is the write option; settings takes it and nothing else of them.
    assert!(parse_line("vault keepass settings --notes x").is_err());
    // A word after settings is no setting: only options change them.
    assert!(parse_line("vault keepass settings extra").is_err());
}

#[test]
fn the_keepass_commands_take_their_options() {
    let change =
        |key_file: Option<&str>, remove_key_file, keep_password| Command::VaultKeepassChangeKey {
            key_file: key_file.map(str::to_owned),
            remove_key_file,
            keep_password,
        };
    let cases: [(&str, Command); 7] = [
        (
            "vault keepass create vault.kdbx",
            Command::VaultKeepassCreate { path: "vault.kdbx".into(), key_file: None, save: false },
        ),
        (
            "--json vault keepass create vault.kdbx --key-file v.keyx",
            Command::VaultKeepassCreate {
                path: "vault.kdbx".into(),
                key_file: Some("v.keyx".into()),
                save: false,
            },
        ),
        (
            "vault keepass create vault.kdbx --save",
            Command::VaultKeepassCreate { path: "vault.kdbx".into(), key_file: None, save: true },
        ),
        ("vault keepass change-key", change(None, false, false)),
        ("vault keepass change-key --key-file=v.keyx", change(Some("v.keyx"), false, false)),
        ("vault keepass change-key --no-key-file --keep-password", change(None, true, true)),
        (
            "vault keepass change-key --keep-password --key-file v.keyx",
            change(Some("v.keyx"), false, true),
        ),
    ];
    for (words, expected) in cases {
        assert_eq!(parse_line(words), Ok(expected), "(arguments {words:?})");
    }
}

#[test]
fn the_keepass_commands_refuse_options_that_change_nothing_or_belong_elsewhere() {
    let cases: [(&str, &str); 6] = [
        (
            "vault keepass change-key --key-file v.keyx --no-key-file",
            "(--key-file, --no-key-file): expected one of them | received: both",
        ),
        (
            "vault keepass change-key --keep-password",
            "(--keep-password): expected --key-file <file> or --no-key-file with it, a key \
             that changes | received: neither",
        ),
        (
            "vault unlock --key-file v.keyx",
            "(--key-file): expected it with vault keepass create or vault keepass change-key \
             | received: it with vault unlock",
        ),
        (
            "vault keepass create vault.kdbx --no-key-file",
            "(--no-key-file): expected it with vault keepass change-key | received: it with \
             vault keepass create",
        ),
        ("vault keepass create", "(vault keepass create): expected <file> | received: none"),
        (
            "vault keepass",
            "(vault keepass): expected create <file>, change-key or settings | received: none",
        ),
    ];
    for (words, expected) in cases {
        assert_eq!(parse_line(words).unwrap_err(), expected, "(arguments {words:?})");
    }
}

#[test]
fn vault_import_reads_the_format_off_the_file_and_takes_a_column_mapping() {
    assert_eq!(
        parse_line("vault import export.json --dry-run"),
        Ok(Command::VaultImport {
            file: "export.json".into(),
            format: VaultImportFormat::BitwardenJson,
            columns: Vec::new(),
            duplicates: false,
            dry_run: true,
        })
    );
    assert_eq!(
        parse_line("vault import dump.txt --format csv --column name=Title --duplicates"),
        Ok(Command::VaultImport {
            file: "dump.txt".into(),
            format: VaultImportFormat::Csv,
            columns: vec![VaultImportColumn { field: "name".into(), header: "Title".into() }],
            duplicates: true,
            dry_run: false,
        })
    );
}

#[test]
fn vault_import_refuses_what_it_cannot_read_and_options_of_other_commands() {
    for (line, expected) in [
        (
            "vault import dump.txt",
            "(vault import dump.txt): expected a .json or .csv file, or --format | received: \
             neither",
        ),
        (
            "vault import a.csv --format xml",
            "(--format): expected bitwarden-json | csv | received: \"xml\"",
        ),
        (
            "vault import a.json --column name=Title",
            "(--column): expected it with a CSV file | received: a Bitwarden JSON export",
        ),
        (
            "vault import a.csv --column name",
            "(--column): expected field=header, such as name=Title | received: \"name\"",
        ),
    ] {
        assert_eq!(parse_line(line), Err(expected.to_owned()), "({line})");
    }
    let misplaced = parse_line("vault list --duplicates").unwrap_err();
    assert!(misplaced.contains("vault import"), "{misplaced}");
}

#[test]
fn vault_export_reads_the_format_off_the_file_and_is_encrypted_unless_asked() {
    let export = |file: &str, format, unencrypted| {
        Ok(Command::VaultExport { file: file.into(), format, unencrypted })
    };
    assert_eq!(
        parse_line("vault export out.json"),
        export("out.json", VaultExportFormat::BitwardenJson, false)
    );
    assert_eq!(
        parse_line("vault export out.kdbx"),
        export("out.kdbx", VaultExportFormat::Keepass, false)
    );
    assert_eq!(
        parse_line("vault export out --format bitwarden-json --unencrypted"),
        export("out", VaultExportFormat::BitwardenJson, true)
    );
}

#[test]
fn vault_export_refuses_what_is_not_an_export() {
    for (line, expected) in [
        (
            "vault export out",
            "(vault export out): expected a .json or .kdbx file, or --format | received: \
             neither",
        ),
        (
            "vault export out.csv --format csv",
            "(--format): expected bitwarden-json | keepass | received: \"csv\"",
        ),
        (
            "vault export out.kdbx --unencrypted",
            "(--unencrypted): expected it with a Bitwarden JSON export | received: a KeePass \
             database, which is always encrypted",
        ),
        (
            "vault export out.json --dry-run",
            "(--dry-run): expected it with vault import | received: it with vault export",
        ),
        (
            "vault import in.json --unencrypted",
            "(--unencrypted): expected it with vault export | received: it with vault import",
        ),
    ] {
        assert_eq!(parse_line(line), Err(expected.to_owned()), "({line})");
    }
    let misplaced = parse_line("vault list --unencrypted").unwrap_err();
    assert!(misplaced.contains("vault export"), "{misplaced}");
}
