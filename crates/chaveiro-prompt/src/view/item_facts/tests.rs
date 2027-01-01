// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_prompt_proto::{Ask, PolicyChange, ProgramField, PromptRequest, TransferLoss};

use super::*;
use crate::view::tests::{change_lines, folder_lines, login_request, vault_write_request};
use crate::view::warnings::{
    database_loosening_warning, delete_folder_for_good_warning, empty_trash_warning,
    looser_move_warning, move_deletes_warning, remove_history_warning, restore_history_warning,
};
use crate::view::{Emblem, describe};

#[test]
fn a_search_of_notes_and_fields_shows_the_words_searched_for() {
    let mut request = login_request();
    request.ask = Ask::Confirm;
    request.action = Action::SearchSecrets { words: "recovery 4729".into() };
    request.subject =
        Subject::Vault { account: "ana@example.com".into(), server: "vault.example.com".into() };

    let view = describe(&request);

    assert_eq!(view.headline, "Search the notes and fields of the vault?");
    assert_eq!(view.approve_label, "Search");
    assert!(
        view.facts.iter().any(|fact| (fact.label, fact.value.as_str())
            == ("Searching for", "\u{201c}recovery 4729\u{201d}")),
        "(facts): expected the words | received: {:?}",
        view.facts
    );
}

#[test]
fn starting_a_program_names_it_and_every_field_it_gets() {
    let action = Action::RunProgram {
        fields: vec![
            ProgramField {
                variable: "GH_TOKEN".into(),
                item: "GitHub".into(),
                field: "password".into(),
            },
            ProgramField { variable: "OTP".into(), item: "AWS".into(), field: "TOTP code".into() },
        ],
    };
    let request = PromptRequest {
        subject: Subject::Program { program: "/usr/bin/gh".into() },
        ..vault_write_request(Ask::Confirm, action.clone())
    };
    let view = describe(&request);
    assert_eq!(view.headline, "Start gh with these values from the vault?");
    assert_eq!(view.subject, "/usr/bin/gh");
    assert_eq!((view.approve_label, view.decline_label), ("Allow", "Deny"));
    assert_eq!(
        change_lines(&view),
        [
            ("Value", "password of \u{201c}GitHub\u{201d} as GH_TOKEN"),
            ("Value", "TOTP code of \u{201c}AWS\u{201d} as OTP"),
        ]
    );
    let typed = describe(&PromptRequest { ask: Ask::MasterPassword, ..request });
    assert_eq!(typed.secret_label.as_deref(), Some("Master password"));
}

#[test]
fn a_move_names_both_vaults_what_moves_and_what_stays() {
    let action = |deletes_for_good, looser| Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: None,
        changes: vec![
            LoginChange::Username { username: Some("octo".into()) },
            LoginChange::Named { what: "password".into(), part: None },
        ],
        left_behind: vec![LeftBehind::History { count: 2 }],
        deletes_for_good,
        looser,
    };
    let view = describe(&vault_write_request(Ask::Confirm, action(false, false)));
    assert_eq!(view.headline, "Move \u{201c}GitHub\u{201d} to the vault work?");
    assert_eq!((view.approve_label, view.decline_label), ("Move", "Deny"));
    let facts: Vec<(&str, &str, bool)> = view
        .facts
        .iter()
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .take(3)
        .collect();
    assert_eq!(facts[..2], [("From vault", "home", false), ("To vault", "work", false)]);
    assert!(
        view.facts.iter().any(|fact| fact.label == "Not moved"
            && fact.value == "2 earlier versions"
            && fact.caution),
        "(move): expected the history left behind | received: {:?}",
        view.facts
    );
    assert_eq!((view.emblem, view.warning.as_str()), (Emblem::Vault, ""));

    let risky = describe(&vault_write_request(Ask::Confirm, action(true, true)));
    assert!(
        risky.facts.iter().any(|fact| fact.label == "To vault" && fact.caution),
        "(looser move): expected the target marked | received: {:?}",
        risky.facts
    );
    assert!(
        risky.warning.starts_with(move_deletes_warning())
            && risky.warning.contains(looser_move_warning()),
        "(move): expected both warnings | received: {}",
        risky.warning
    );
    assert_eq!(risky.emblem, Emblem::Caution);
    assert!(risky.starts_on_deny(), "(risky move): expected the keyboard on deny");
}

fn folder_write_request(ask: Ask, action: Action) -> PromptRequest {
    PromptRequest {
        subject: Subject::VaultFolder { folder: "Work/Bank".into() },
        ..vault_write_request(ask, action)
    }
}

#[test]
fn renaming_a_folder_names_it_and_its_new_name() {
    let view =
        describe(&folder_write_request(Ask::Confirm, Action::RenameFolder { to: "Money".into() }));
    assert_eq!(
        view.headline,
        "Rename the folder \u{201c}Work/Bank\u{201d} to \u{201c}Money\u{201d}?"
    );
    assert_eq!(view.subject, "Work/Bank \u{b7} folder");
    assert_eq!((view.approve_label, view.decline_label), ("Rename", "Deny"));
    assert_eq!(folder_lines(&view), [("Folder", "Work/Bank", false), ("New name", "Money", false)]);
    assert_eq!((view.emblem, view.warning.as_str()), (Emblem::Vault, ""));
}

#[test]
fn moving_a_folder_names_where_it_goes_or_the_top_level() {
    let into = describe(&folder_write_request(
        Ask::Confirm,
        Action::MoveFolder { into: Some("Home".into()) },
    ));
    assert_eq!(
        into.headline,
        "Move the folder \u{201c}Work/Bank\u{201d} into \u{201c}Home\u{201d}?"
    );
    assert_eq!((into.approve_label, into.decline_label), ("Move", "Deny"));
    assert_eq!(folder_lines(&into), [("Folder", "Work/Bank", false), ("Into", "Home", false)]);
    let top = describe(&folder_write_request(Ask::Confirm, Action::MoveFolder { into: None }));
    assert_eq!(top.headline, "Move the folder \u{201c}Work/Bank\u{201d} to the top level?");
    assert_eq!(
        folder_lines(&top),
        [("Folder", "Work/Bank", false), ("Into", "the top level", false)]
    );
}

#[test]
fn trashing_and_restoring_a_folder_count_what_goes_with_it() {
    let trashed = describe(&folder_write_request(Ask::Confirm, Action::TrashFolder { items: 3 }));
    assert_eq!(
        trashed.headline,
        "Move the folder \u{201c}Work/Bank\u{201d} and its items to the trash?"
    );
    assert_eq!((trashed.approve_label, trashed.decline_label), ("Move to trash", "Deny"));
    assert_eq!(
        folder_lines(&trashed),
        [("Folder", "Work/Bank", false), ("Holds", "3 items", false)]
    );
    assert_eq!((trashed.emblem, trashed.warning.as_str()), (Emblem::Vault, ""));
    let one = describe(&folder_write_request(Ask::Confirm, Action::RestoreFolder { items: 1 }));
    assert_eq!(one.headline, "Restore the folder \u{201c}Work/Bank\u{201d} from the trash?");
    assert_eq!((one.approve_label, one.decline_label), ("Restore", "Deny"));
    assert_eq!(folder_lines(&one)[1], ("Holds", "1 item", false));
}

#[test]
fn deleting_a_folder_for_good_says_so_and_is_read_before_it_is_approved() {
    let view = describe(&folder_write_request(Ask::Confirm, Action::DeleteFolder { items: 4 }));
    assert_eq!(
        view.headline,
        "Delete the folder \u{201c}Work/Bank\u{201d} and its items for good?"
    );
    assert_eq!((view.approve_label, view.decline_label), ("Delete for good", "Deny"));
    assert!(
        !view.headline.contains("trash") && !view.approve_label.contains("trash"),
        "(delete for good): expected no promise of a trash | received: {:?} / {:?}",
        view.headline,
        view.approve_label
    );
    assert_eq!(view.warning, delete_folder_for_good_warning());
    assert!(view.warning.contains("cannot be restored"), "received: {}", view.warning);
    assert_eq!(folder_lines(&view)[1], ("Holds", "4 items", true));
    assert_eq!(view.emblem, Emblem::Caution);
    assert!(view.starts_on_deny(), "(delete for good): expected the keyboard on deny");
}

#[test]
fn restoring_a_version_names_the_fields_it_changes_and_never_a_value() {
    let view = describe(&vault_write_request(
        Ask::Confirm,
        Action::RestoreHistory {
            number: 2,
            saved: Some("2026-12-01 10:00:00 UTC".into()),
            fields: vec!["password".into(), "notes".into()],
        },
    ));

    assert_eq!(view.headline, "Restore version 2 of \u{201c}GitHub\u{201d}?");
    assert_eq!((view.approve_label, view.decline_label), ("Restore", "Deny"));
    assert_eq!(
        folder_lines(&view),
        [
            ("Version", "2, saved 2026-12-01 10:00:00 UTC", false),
            ("Changes", "password, notes", false)
        ]
    );
    assert_eq!(view.warning, restore_history_warning());
    assert_eq!(view.emblem, Emblem::Vault, "(restore): an undoable write is no caution");
    assert!(!view.starts_on_deny(), "(restore): expected the keyboard on the answer");
    // A version the file gives no time for is named by its number alone.
    let undated = describe(&vault_write_request(
        Ask::Confirm,
        Action::RestoreHistory { number: 1, saved: None, fields: vec!["password".into()] },
    ));
    assert_eq!(folder_lines(&undated)[0], ("Version", "1", false));
}

#[test]
fn deleting_versions_for_good_counts_them_and_is_read_before_it_is_approved() {
    let all = describe(&vault_write_request(
        Ask::Confirm,
        Action::RemoveHistory { number: None, versions: 4, saved: None },
    ));
    assert_eq!(all.headline, "Delete the earlier versions of \u{201c}GitHub\u{201d} for good?");
    assert_eq!((all.approve_label, all.decline_label), ("Delete for good", "Deny"));
    assert_eq!(folder_lines(&all), [("Versions deleted", "4", true)]);
    assert_eq!(all.warning, remove_history_warning());
    assert!(all.warning.contains("Nothing restores them"), "received: {}", all.warning);
    assert_eq!(all.emblem, Emblem::Caution);
    assert!(all.starts_on_deny(), "(delete for good): expected the keyboard on deny");

    let one = describe(&vault_write_request(
        Ask::Confirm,
        Action::RemoveHistory {
            number: Some(3),
            versions: 1,
            saved: Some("2026-11-20 08:30:00 UTC".into()),
        },
    ));
    assert_eq!(one.headline, "Delete version 3 of \u{201c}GitHub\u{201d} for good?");
    assert_eq!(folder_lines(&one), [("Version", "3, saved 2026-11-20 08:30:00 UTC", true)]);
    assert!(one.starts_on_deny());
}

fn empty_trash_request(ask: Ask) -> PromptRequest {
    PromptRequest {
        subject: Subject::Database { path: "~/vaults/home.kdbx".into() },
        ..vault_write_request(ask, Action::EmptyTrash { items: 4, folders: 1 })
    }
}

#[test]
fn emptying_the_trash_counts_the_items_and_folders_and_is_read_before_it_is_approved() {
    let view = describe(&empty_trash_request(Ask::Confirm));

    assert_eq!(view.headline, "Empty the recycle bin of home.kdbx for good?");
    assert_eq!(view.subject, "~/vaults/home.kdbx");
    assert_eq!((view.approve_label, view.decline_label), ("Empty for good", "Deny"));
    let counts: Vec<_> = view
        .facts
        .iter()
        .take_while(|fact| fact.label != "From")
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .collect();
    assert_eq!(counts, [("Items deleted", "4", true), ("Folders deleted", "1", true)]);
    assert_eq!(view.warning, empty_trash_warning());
    assert!(view.warning.contains("cannot be restored"), "received: {}", view.warning);
    assert_eq!(view.emblem, Emblem::Caution);
    assert!(view.starts_on_deny(), "(empty the trash): expected the keyboard on deny");
}

#[test]
fn emptying_the_trash_without_a_database_still_says_what_it_does_and_asks_plainly() {
    let nameless = PromptRequest {
        subject: Subject::Vault { account: "ana@example.com".into(), server: "x".into() },
        ..empty_trash_request(Ask::MasterPassword)
    };
    assert_eq!(describe(&nameless).headline, "Empty the recycle bin for good?");

    let view = describe(&empty_trash_request(Ask::MasterPassword));

    assert_eq!(view.secret_label.as_deref(), Some("Master password"));
}

fn database_settings_request(ask: Ask, changes: Vec<PolicyChange>) -> PromptRequest {
    PromptRequest {
        subject: Subject::Database { path: "~/vaults/home.kdbx".into() },
        ..vault_write_request(ask, Action::ChangeDatabaseSettings { changes })
    }
}

#[test]
fn a_database_settings_change_lists_each_setting_and_marks_a_loosening_one() {
    let change = |setting: &str, from: &str, to: &str, loosens: bool| PolicyChange {
        setting: setting.into(),
        from: from.into(),
        to: to.into(),
        loosens,
    };
    let view = describe(&database_settings_request(
        Ask::MasterPassword,
        vec![
            change("key-derivation", "Argon2id, 64 MiB", "Argon2id, 16 MiB", true),
            change("history-max-items", "10", "5", false),
            change("lifetime", "a", "b", false),
        ],
    ));

    assert_eq!(view.headline, "Change the settings of home.kdbx?");
    assert_eq!((view.approve_label, view.decline_label), ("Save", "Cancel"));
    let listed: Vec<_> = view
        .facts
        .iter()
        .take(3)
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .collect();
    assert_eq!(
        listed,
        [
            ("Key derivation", "Argon2id, 64 MiB \u{2192} Argon2id, 16 MiB", true),
            ("Versions kept", "10 \u{2192} 5", false),
            ("Setting", "lifetime: a \u{2192} b", false),
        ]
    );
    assert_eq!(view.warning, database_loosening_warning());
    assert_eq!(view.emblem, Emblem::Caution);
    assert_eq!(view.secret_label.as_deref(), Some("Master password"));
}

#[test]
fn a_recycle_bin_folder_change_is_labelled_and_says_in_the_dialog_what_stays() {
    let to = "Archive/Bin (what is in Recycle Bin stays there, out of the recycle bin)";
    let view = describe(&database_settings_request(
        Ask::Confirm,
        vec![PolicyChange {
            setting: "recycle-bin-group".into(),
            from: "Recycle Bin".into(),
            to: to.into(),
            loosens: false,
        }],
    ));

    let fact = &view.facts[0];
    assert_eq!(fact.label, "Recycle bin folder");
    assert_eq!(fact.value, format!("Recycle Bin \u{2192} {to}"));
    assert!(!fact.caution, "(recycle bin folder): expected a plain line, not a caution");
    assert_eq!(view.secret_label, None, "(recycle bin folder): expected a click");
}

#[test]
fn a_database_settings_change_that_loosens_nothing_is_a_plain_click() {
    let view = describe(&database_settings_request(
        Ask::Confirm,
        vec![PolicyChange {
            setting: "name".into(),
            from: "Passwords".into(),
            to: "Home".into(),
            loosens: false,
        }],
    ));

    assert_eq!(view.facts.first().map(|fact| (fact.label, fact.caution)), Some(("Name", false)));
    assert!(view.warning.is_empty(), "(raise): expected no warning | received: {}", view.warning);
    assert_ne!(view.emblem, Emblem::Caution);
    assert_eq!(view.secret_label, None);
}

#[test]
fn a_database_settings_change_without_a_database_still_says_what_it_does() {
    let nameless = PromptRequest {
        subject: Subject::Vault { account: "ana@example.com".into(), server: "x".into() },
        ..database_settings_request(Ask::Confirm, Vec::new())
    };
    assert_eq!(describe(&nameless).headline, "Change the settings of a database?");
}

#[test]
fn a_folder_write_that_names_no_folder_still_says_what_it_does() {
    let nameless = |action| PromptRequest {
        subject: Subject::Vault { account: "ana@example.com".into(), server: "x".into() },
        ..vault_write_request(Ask::Confirm, action)
    };
    let headlines: Vec<String> = [
        Action::RenameFolder { to: "Money".into() },
        Action::MoveFolder { into: None },
        Action::TrashFolder { items: 1 },
        Action::DeleteFolder { items: 1 },
        Action::RestoreFolder { items: 1 },
    ]
    .into_iter()
    .map(|action| describe(&nameless(action)).headline)
    .collect();
    assert_eq!(
        headlines,
        [
            "Rename a folder to \u{201c}Money\u{201d}?",
            "Move a folder?",
            "Move a folder to the trash?",
            "Delete a folder for good?",
            "Restore a folder from the trash?",
        ]
    );
}

#[test]
fn a_folder_write_that_needs_the_master_password_asks_for_it_plainly() {
    let view = describe(&folder_write_request(
        Ask::MasterPassword,
        Action::RenameFolder { to: "Money".into() },
    ));
    assert_eq!(view.secret_label.as_deref(), Some("Master password"));
}

#[test]
fn an_import_counts_each_kind_and_marks_ssh_keys_and_what_is_not_carried() {
    let mut request = login_request();
    request.ask = Ask::Confirm;
    request.action = Action::ImportItems {
        file: "/home/ana/export.json".into(),
        counts: TransferCounts { logins: 2, ssh_keys: 1, ..TransferCounts::default() },
        left_out: vec![TransferLeft { what: TransferLoss::Attachments, count: 4 }],
    };

    let view = describe(&request);

    assert_eq!(view.headline, "Import 3 items into the vault?");
    assert_eq!(view.approve_label, "Import");
    let facts: Vec<_> = view
        .facts
        .iter()
        .take_while(|fact| fact.label != "From")
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .collect();
    assert_eq!(
        facts,
        [
            ("File", "/home/ana/export.json", false),
            ("Logins", "2", false),
            ("SSH keys", "1", true),
            ("Not carried", "attachments (4)", true),
        ]
    );
}

#[test]
fn deleting_an_accounts_folder_says_its_items_stay_and_reads_as_a_caution() {
    let view = describe(&folder_write_request(
        Ask::Confirm,
        Action::DeleteFolderKeepingItems { items: 2 },
    ));

    assert_eq!(view.headline, "Delete the folder \u{201c}Work/Bank\u{201d} and keep its items?");
    assert_eq!((view.approve_label, view.emblem), ("Delete folder", Emblem::Caution));
    assert!(view.warning.contains("Its items are not deleted"), "{}", view.warning);
    assert_eq!(folder_lines(&view), [("Folder", "Work/Bank", false), ("Holds", "2 items", false)]);
}

#[test]
fn making_a_folder_names_it_and_is_routine() {
    let view = describe(&folder_write_request(Ask::Confirm, Action::CreateFolder));

    assert_eq!(view.headline, "Create the folder \u{201c}Work/Bank\u{201d}?");
    assert_eq!((view.approve_label, view.warning.as_str()), ("Create", ""));
    assert_eq!(folder_lines(&view), [("Folder", "Work/Bank", false)]);
}

#[test]
fn an_unencrypted_export_is_warned_about_and_starts_on_deny() {
    let export = |unencrypted| {
        let mut request = login_request();
        request.ask = Ask::Confirm;
        request.action = Action::ExportItems {
            file: "/home/ana/out.json".into(),
            unencrypted,
            counts: TransferCounts { logins: 2, ..TransferCounts::default() },
            left_out: Vec::new(),
        };
        describe(&request)
    };

    let (plain, sealed) = (export(true), export(false));

    assert_eq!(plain.headline, "Export 2 items to a file?");
    assert_eq!((plain.approve_label, plain.emblem), ("Export", Emblem::Caution));
    assert!(plain.warning.contains("not encrypted"), "{}", plain.warning);
    assert!(plain.starts_on_deny() && sealed.warning.is_empty(), "{}", sealed.warning);
    assert_eq!(
        plain.facts[1],
        Fact { label: "Protection", value: "not encrypted".into(), caution: true }
    );
}
