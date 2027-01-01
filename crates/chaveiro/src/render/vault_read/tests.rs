// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::Language;
use chaveiro_proto::VaultHistoryField;

use super::*;
use crate::render::test_support::{SummerTimeAtSix, UnknownOffsets, rendered_in};

#[test]
fn vault_items_are_listed_in_columns_with_a_short_id() {
    let items = [
        VaultItem {
            id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: Some("ana".into()),
            uris: vec!["https://github.com".into()],
            favorite: true,
            folder: Some("Work".into()),
            filled_fields: None,
            custom_fields: None,
            edit_refusal: None,
            trash_refusal: None,
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            attachments: Vec::new(),
        },
        VaultItem {
            id: "7f1e2d3c-0000-4000-8000-000000000001".into(),
            name: "deploy".into(),
            item_type: VaultItemType::SshKey,
            subtitle: None,
            uris: Vec::new(),
            favorite: false,
            folder: None,
            filled_fields: None,
            custom_fields: None,
            edit_refusal: None,
            trash_refusal: None,
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            attachments: Vec::new(),
        },
    ];
    assert_eq!(
        vault_items(Style::PLAIN, &items, None),
        "NAME    TYPE     SUBTITLE  ID\n\
         GitHub  login    ana       0b9c1a6e\n\
         deploy  ssh key            7f1e2d3c\n"
    );
    assert_eq!(vault_items(Style::PLAIN, &[], None), "The vault has no items.\n");
    assert_eq!(
        vault_items(Style::PLAIN, &[], Some("gitlab")),
        "No item of the vault matches \"gitlab\".\n"
    );
}

#[test]
fn a_protected_item_says_so_beside_its_type() {
    let item = VaultItem {
        id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
        name: "Bank".into(),
        item_type: VaultItemType::Login,
        subtitle: None,
        uris: Vec::new(),
        favorite: false,
        folder: None,
        filled_fields: None,
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: true,
        password_hidden: false,
        attachments: Vec::new(),
    };

    let listed = vault_items(Style::PLAIN, &[item], None);

    assert!(
        listed.contains("login (protected)"),
        "(vault list): expected the item marked protected | received: {listed}"
    );
}

#[test]
fn every_item_type_has_words() {
    let cases = [
        (VaultItemType::Login, "login"),
        (VaultItemType::SecureNote, "note"),
        (VaultItemType::Card, "card"),
        (VaultItemType::Identity, "identity"),
        (VaultItemType::SshKey, "ssh key"),
        (VaultItemType::BankAccount, "bank account"),
        (VaultItemType::DriversLicense, "licence"),
        (VaultItemType::Passport, "passport"),
        (VaultItemType::Other, "other"),
    ];
    for (item_type, words) in cases {
        assert_eq!(item_type_words(item_type), words);
    }
}

#[test]
fn the_trash_listing_says_when_it_is_empty_and_lists_like_the_vault() {
    assert_eq!(trashed_items(Style::PLAIN, &[], None), "The trash is empty.\n");
    assert_eq!(
        trashed_items(Style::PLAIN, &[], Some("git")),
        "No item in the trash matches \"git\".\n"
    );
    let item = VaultItem {
        id: "3f1c2a9e-77aa".into(),
        name: "GitHub".into(),
        item_type: VaultItemType::Login,
        subtitle: Some("ana".into()),
        uris: Vec::new(),
        favorite: false,
        folder: None,
        filled_fields: None,
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    };
    let items = [item];
    assert_eq!(trashed_items(Style::PLAIN, &items, None), vault_items(Style::PLAIN, &items, None));
}

#[test]
fn the_folder_listing_is_a_table_and_says_when_there_is_nothing_to_list() {
    assert_eq!(vault_folders(Style::PLAIN, &[], false), "The database has no folders.\n");
    assert_eq!(vault_folders(Style::PLAIN, &[], true), "The recycle bin holds no folders.\n");
    let folders = [
        VaultFolder { path: "Work".into(), items: 3, trashed: false },
        VaultFolder { path: "Work/Servers".into(), items: 12, trashed: false },
    ];
    let text = vault_folders(Style::PLAIN, &folders, false);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "(folder table): expected a header and two rows | {text}");
    assert!(
        lines[0].starts_with("FOLDER") && lines[0].trim_end().ends_with("ITEMS"),
        "(folder table header): expected FOLDER and ITEMS | received: {}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("Work ") && lines[1].trim_end().ends_with('3'),
        "(folder table row): expected Work and 3 | received: {}",
        lines[1]
    );
    assert!(
        lines[2].starts_with("Work/Servers") && lines[2].trim_end().ends_with("12"),
        "(folder table row): expected Work/Servers and 12 | received: {}",
        lines[2]
    );
    let portuguese =
        rendered_in(Language::BrazilianPortuguese, || vault_folders(Style::PLAIN, &folders, false));
    assert!(
        portuguese.starts_with("PASTA") && portuguese.contains("Work/Servers"),
        "(folder table, pt-BR): expected the translated header and the paths | \
         received: {portuguese}"
    );
}

fn history_of_two() -> VaultHistory {
    use chaveiro_proto::VaultHistoryVersion;
    VaultHistory {
        id: "a1".into(),
        item: "GitHub".into(),
        versions: vec![
            VaultHistoryVersion {
                number: 1,
                saved: Some("2026-12-07T17:09:14.000Z".into()),
                differs: vec![
                    VaultHistoryField::Password,
                    VaultHistoryField::Custom { name: "Pin".into() },
                ],
            },
            VaultHistoryVersion { number: 2, saved: None, differs: Vec::new() },
        ],
    }
}

#[test]
fn the_history_lists_each_version_with_its_local_time_and_the_fields_it_differs_in() {
    assert_eq!(
        vault_history(Style::PLAIN, &history_of_two(), &SummerTimeAtSix),
        "VERSION  SAVED                          DIFFERS IN\n\
         1        2026-12-07 14:09:14 UTC-03:00  password, field Pin\n\
         2        -                              nothing: it equals the item\n"
    );
    // Without an offset the time stays in UTC, said so.
    assert!(
        vault_history(Style::PLAIN, &history_of_two(), &UnknownOffsets)
            .contains("2026-12-07 17:09:14 UTC "),
        "(no offset): expected the UTC time"
    );
    let none = VaultHistory { versions: Vec::new(), ..history_of_two() };
    assert_eq!(
        vault_history(Style::PLAIN, &none, &UnknownOffsets),
        "GitHub has no earlier versions.\n"
    );
}

#[test]
fn the_history_reads_in_portuguese_with_the_field_names_translated() {
    let portuguese = rendered_in(Language::BrazilianPortuguese, || {
        vault_history(Style::PLAIN, &history_of_two(), &SummerTimeAtSix)
    });
    for word in ["VERSÃO", "SALVA", "senha", "campo Pin", "idêntica"] {
        assert!(portuguese.contains(word), "(pt-BR): expected {word:?} | received: {portuguese}");
    }
}
