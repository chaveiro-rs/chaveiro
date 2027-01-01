// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::render::test_support::{assert_translated_around, sample_keepass_settings};

fn created_database(key_file: Option<&str>, key_file_created: bool) -> KeepassCreated {
    KeepassCreated {
        path: "C:\\Users\\ana\\vault.kdbx".into(),
        key_file: key_file.map(str::to_owned),
        key_file_created,
        key_derivation: "Argon2id".into(),
    }
}

/// Regression: beside an existing vault it printed a second `[vault]` table, which the
/// configuration refuses.
#[test]
fn a_new_database_beside_a_vault_gets_a_table_of_its_own() {
    let text = keepass_created_beside(&created_database(None, false), "vault-2");
    assert!(
        text.ends_with(
            "[vaults.vault-2]\nkind = \"keepass\"\npath = \"C:\\\\Users\\\\ana\\\\vault.kdbx\"\n"
        ) && !text.contains("[vault]\n"),
        "(second vault): expected a named table and no [vault] one | received:\n{text}"
    );
    assert_translated_around("keepass created beside", &["vault.kdbx", "vault-2"], || {
        keepass_created_beside(&created_database(None, false), "vault-2")
    });
}

#[test]
fn a_new_database_prints_the_configuration_that_serves_it() {
    assert_eq!(
        keepass_created(&created_database(Some("C:\\Users\\ana\\vault.keyx"), true)),
        "Created the KeePass database C:\\Users\\ana\\vault.kdbx (Argon2id).\nMade the key \
         file C:\\Users\\ana\\vault.keyx. Keep a copy somewhere safe: without it the \
         database does not open.\nFor the agent to serve it, put these lines in the \
         configuration and restart the agent:\n[vault]\nkind = \"keepass\"\npath = \
         \"C:\\\\Users\\\\ana\\\\vault.kdbx\"\nkey_file = \"C:\\\\Users\\\\ana\\\\vault.keyx\"\n"
    );
    let without_key_file = keepass_created(&created_database(None, false));
    assert!(
        without_key_file.ends_with("path = \"C:\\\\Users\\\\ana\\\\vault.kdbx\"\n")
            && !without_key_file.contains("key_file"),
        "(no key file): expected a path line and no key_file | received:\n{without_key_file}"
    );
    assert_translated_around("keepass created", &["vault.kdbx", "vault.keyx"], || {
        keepass_created(&created_database(Some("/home/ana/vault.keyx"), true))
    });
}

#[test]
fn the_settings_are_listed_one_per_line_with_the_limits_in_words() {
    let shown = keepass_settings(&sample_keepass_settings());
    assert_eq!(
        shown,
        "Database:       /home/ana/vault.kdbx\nFormat:         KDBX 4.0\nName:           \
         Home\nDescription:    \nCipher:         aes256\nCompression:    gzip\nKey \
         derivation: Argon2id, 64 MiB, 10 passes, 2 lanes\nRecycle bin:    on, in \
         Recycle Bin\nVersions kept:  10\nHistory size:   6 MiB\n"
    );
    let unlimited = KeepassSettings {
        recycle_bin: false,
        history_max_items: -1,
        history_max_size: -1,
        ..sample_keepass_settings()
    };
    let shown = keepass_settings(&unlimited);
    assert!(shown.contains("Recycle bin:    off\n"), "{shown}");
    assert!(shown.contains("Versions kept:  no limit\n"), "{shown}");
    assert!(shown.contains("History size:   no limit\n"), "{shown}");
    let odd = KeepassSettings { history_max_size: 1500, ..sample_keepass_settings() };
    assert!(keepass_settings(&odd).contains("History size:   1500 B\n"));
}

#[test]
fn a_changed_setting_is_named_and_a_lower_history_limit_warns() {
    let answer = KeepassSettingsChanged {
        changed: vec!["cipher".into(), "history-max-items".into()],
        settings: sample_keepass_settings(),
        prunes_history: true,
        sync_problem: None,
    };
    let text = keepass_settings_changed(&answer, None);
    assert!(
        text.starts_with("Changed cipher, history-max-items of /home/ana/vault.kdbx.\n"),
        "{text}"
    );
    assert!(text.contains("deletes the older versions of an item the next time"), "{text}");
    let quiet = KeepassSettingsChanged { prunes_history: false, ..answer };
    assert!(!keepass_settings_changed(&quiet, None).contains("deletes the older"));
}

#[test]
fn a_new_bin_group_says_what_the_old_bin_holds_stays_and_other_changes_say_nothing_of_it() {
    let answer = KeepassSettingsChanged {
        changed: vec!["recycle-bin-group".into()],
        settings: KeepassSettings {
            recycle_bin_group: Some("Archive/Bin".into()),
            ..sample_keepass_settings()
        },
        prunes_history: false,
        sync_problem: None,
    };

    let text = keepass_settings_changed(&answer, None);

    assert!(text.contains("Recycle bin:    on, in Archive/Bin\n"), "{text}");
    assert!(
        text.contains("What the old recycle bin held stays in its folder"),
        "(new bin group): expected the old bin's contents said to stay | received: {text}"
    );
    let other = KeepassSettingsChanged { changed: vec!["cipher".into()], ..answer };
    assert!(!keepass_settings_changed(&other, None).contains("old recycle bin"));
}

#[test]
fn a_changed_key_says_what_the_configuration_and_quick_unlock_need() {
    let changed = KeepassKeyChanged {
        path: "/home/ana/vault.kdbx".into(),
        password_changed: true,
        key_file: Some("/home/ana/new.keyx".into()),
        key_file_changed: true,
        key_file_created: false,
        quick_unlock_turned_off: true,
        vault_locked: true,
        old_copies: Some("/state/copies".into()),
    };
    assert_eq!(
        keepass_key_changed(&changed, None),
        "Changed the master password of /home/ana/vault.kdbx.\nIt also opens with the key \
         file /home/ana/new.keyx.\nSet key_file = \"/home/ana/new.keyx\" in the \
         configuration, in the table of this database, before the agent next starts: it opens the database with the \
         old key file until then.\nQuick unlock is off: it held the old key. `chaveiro \
         vault quick-unlock enable` turns it on again.\nThe vault is locked: `chaveiro \
         vault unlock` opens it with the new key.\nThe copies of the database from before \
         still open with the old key. Delete them if somebody else may have it: \
         /state/copies\n"
    );
    let removed = KeepassKeyChanged {
        password_changed: false,
        key_file: None,
        quick_unlock_turned_off: false,
        vault_locked: false,
        old_copies: None,
        ..changed.clone()
    };
    assert_eq!(
        keepass_key_changed(&removed, None),
        "Changed the key file of /home/ana/vault.kdbx; the master password stays.\nIt opens \
         without a key file now.\nRemove key_file from the table of this database in the configuration before \
         the agent next starts.\n"
    );
    let password_only = KeepassKeyChanged {
        key_file: Some("/home/ana/new.keyx".into()),
        key_file_changed: false,
        password_changed: true,
        ..removed.clone()
    };
    let text = keepass_key_changed(&password_only, None);
    assert!(
        !text.contains("key_file") && !text.contains("Quick unlock"),
        "(password only): expected no configuration advice | received:\n{text}"
    );
    assert_translated_around("keepass key changed", &["vault.kdbx", "new.keyx", "copies"], || {
        keepass_key_changed(&changed, None)
    });
}

#[test]
fn a_toml_string_escapes_quotes_backslashes_and_controls() {
    assert_eq!(toml_string("C:\\a \"b\"\n"), "\"C:\\\\a \\\"b\\\"\\u000A\"");
}
