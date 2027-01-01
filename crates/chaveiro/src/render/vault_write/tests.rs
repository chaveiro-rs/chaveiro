// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::Language;

use super::*;
use crate::render::test_support::{assert_translated_around, rendered_in};

#[test]
fn a_generated_password_whose_sync_failed_says_to_sync_before_reading_it() {
    let answer = |sync_problem: Option<&str>| VaultWritten {
        item: "Mail".into(),
        item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        sync_problem: sync_problem.map(str::to_owned),
        deleted_for_good: false,
    };
    assert_eq!(
        vault_written(Written::Created("login"), &answer(None), true, None),
        "Saved the new login Mail (3f1c2a9e). Its password was generated: `chaveiro vault \
         get 3f1c2a9e` prints it.\n"
    );
    assert_eq!(
        vault_written(Written::Edited, &answer(Some("(sync): offline")), true, None),
        "Saved the changes to Mail (3f1c2a9e). Its password was generated: run `chaveiro \
         vault sync`, then `chaveiro vault get 3f1c2a9e` prints it.\nThe server has it, but \
         this device does not show it yet: (sync): offline. `chaveiro vault sync` brings \
         it.\n"
    );
    assert_eq!(
        vault_written(Written::Trashed, &answer(None), false, None),
        "Moved Mail (3f1c2a9e) to the trash; `chaveiro vault restore 3f1c2a9e` brings it \
         back.\n"
    );
    assert_eq!(
        vault_written(Written::Created("card"), &answer(None), false, None),
        "Saved the new card Mail (3f1c2a9e).\n"
    );
    assert_eq!(
        vault_written(Written::Restored, &answer(None), false, None),
        "Brought Mail (3f1c2a9e) back from the trash.\n"
    );
}

#[test]
fn a_remove_that_deleted_for_good_does_not_promise_a_restore() {
    let answer = VaultWritten {
        item: "Doomed".into(),
        item_id: "47899195-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        sync_problem: None,
        deleted_for_good: true,
    };
    let text = vault_written(Written::Trashed, &answer, false, None);
    assert_eq!(text, "Deleted Doomed (47899195) for good; it cannot be restored.\n");
    assert!(
        !text.contains("trash") && !text.contains("vault restore"),
        "(rm answer, no recycle bin): expected no mention of the trash or a restore | \
         received: {text}"
    );
    // The same answer in Portuguese keeps the name, the id and the finality.
    let portuguese = rendered_in(Language::BrazilianPortuguese, || {
        vault_written(Written::Trashed, &answer, false, None)
    });
    assert!(
        portuguese.contains("Doomed")
            && portuguese.contains("47899195")
            && portuguese.contains("de vez")
            && !portuguese.contains("lixeira"),
        "(rm answer, no recycle bin, pt-BR): expected the item, its id and a deletion \
         with no trash | received: {portuguese}"
    );
}

#[test]
fn an_emptied_server_trash_counts_what_stays() {
    let text = vault_trash_emptied(
        &VaultTrashEmptied { items: 2, folders: 0, left: 1, sync_problem: None },
        None,
    );
    assert_eq!(
        text,
        "Deleted 2 items from the trash for good; nothing can restore them.\n\
         1 item that cannot be deleted from here stays in the trash.\n"
    );
}

#[test]
fn a_trash_emptied_answer_counts_what_went_in_each_language() {
    let answer = |items, folders| VaultTrashEmptied { items, folders, left: 0, sync_problem: None };
    assert_eq!(
        vault_trash_emptied(&answer(1, 1), None),
        "Emptied the recycle bin: deleted 1 item and 1 folder for good; nothing can \
         restore them.\n"
    );
    assert_eq!(
        vault_trash_emptied(&answer(4, 0), None),
        "Deleted 4 items from the trash for good; nothing can restore them.\n"
    );
    let offline =
        VaultTrashEmptied { items: 2, folders: 0, left: 0, sync_problem: Some("offline".into()) };
    assert!(
        vault_trash_emptied(&offline, None).ends_with(
            "The server has it, but this device does not show it yet: offline. \
             `chaveiro vault sync` brings it.\n"
        ),
        "(sync problem): expected it named"
    );
    let portuguese =
        rendered_in(Language::BrazilianPortuguese, || vault_trash_emptied(&answer(1, 3), None));
    assert!(
        portuguese.contains("ixeira")
            && portuguese.contains("1 item")
            && portuguese.contains("3 pastas")
            && portuguese != vault_trash_emptied(&answer(1, 3), None),
        "(pt-BR): expected a translation that counts 1 item and 3 pastas | received: \
         {portuguese}"
    );
}

#[test]
fn a_folder_write_answer_names_the_folder_and_where_it_went_in_each_language() {
    let answer =
        |now_at: Option<&str>, deleted_for_good, sync_problem: Option<&str>| VaultFolderWritten {
            folder: "Work/Old Servers".into(),
            now_at: now_at.map(str::to_owned),
            items: 1,
            deleted_for_good,
            items_kept: false,
            sync_problem: sync_problem.map(str::to_owned),
        };
    // One item reads in the singular, and a path that a shell would split is quoted in
    // the command that brings the folder back.
    assert_eq!(
        vault_folder_written(
            FolderChange::Removed,
            &answer(Some("Old Servers"), false, None),
            None
        ),
        "Moved the folder Work/Old Servers and its 1 item to the recycle bin; `chaveiro \
         vault folder restore \"Old Servers\"` brings it back.\n"
    );
    assert_eq!(
        vault_folder_written(
            FolderChange::Renamed,
            &answer(Some("Work/Racks"), false, Some("offline")),
            None
        ),
        "Renamed the folder Work/Old Servers to Work/Racks.\nThe server has it, but this \
         device does not show it yet: offline. `chaveiro vault sync` brings it.\n"
    );
    let deleted = vault_folder_written(FolderChange::Removed, &answer(None, true, None), None);
    assert!(
        !deleted.contains("recycle bin") && !deleted.contains("restore \""),
        "(remove, no recycle bin): expected no promise of a restore | received: {deleted}"
    );
    for (change, now_at, deleted_for_good, word) in [
        (FolderChange::Renamed, Some("Work/Racks"), false, "Work/Racks"),
        (FolderChange::Moved, Some("Racks"), false, "Racks"),
        (FolderChange::Removed, Some("Old Servers"), false, "lixeira"),
        (FolderChange::Removed, None, true, "de vez"),
        (FolderChange::Restored, Some("Work/Old Servers"), false, "lixeira"),
    ] {
        let portuguese = rendered_in(Language::BrazilianPortuguese, || {
            vault_folder_written(change, &answer(now_at, deleted_for_good, None), None)
        });
        let english = vault_folder_written(change, &answer(now_at, deleted_for_good, None), None);
        assert!(
            portuguese != english
                && portuguese.contains("Work/Old Servers")
                && portuguese.contains(word)
                && (deleted_for_good || !portuguese.contains("de vez")),
            "({change:?}, pt-BR): expected a translation that names the folder and {word} | \
             received: {portuguese}"
        );
    }
}

#[test]
fn a_history_write_says_what_it_did_to_the_versions_in_each_language() {
    let answer = |number, removed, versions| VaultHistoryWritten {
        item: "GitHub".into(),
        number,
        removed,
        versions,
        sync_problem: None,
    };
    assert_eq!(
        vault_history_written(HistoryChange::Restored, &answer(Some(1), 0, 3), None),
        "Restored version 1 of GitHub. The item as it was is now version 3, so restoring \
         that one undoes this.\n"
    );
    assert_eq!(
        vault_history_written(HistoryChange::Removed, &answer(Some(2), 1, 1), None),
        "Deleted version 2 of GitHub for good; 1 earlier version remains.\n"
    );
    assert_eq!(
        vault_history_written(HistoryChange::Removed, &answer(Some(2), 1, 4), None),
        "Deleted version 2 of GitHub for good; 4 earlier versions remain.\n"
    );
    assert_eq!(
        vault_history_written(HistoryChange::Removed, &answer(None, 3, 0), None),
        "Deleted the 3 earlier versions of GitHub for good.\n"
    );
    for (change, written, english_word, word) in [
        (HistoryChange::Restored, answer(Some(1), 0, 3), "Restored", "estaurada"),
        (HistoryChange::Removed, answer(Some(2), 1, 1), "Deleted", "de vez"),
        (HistoryChange::Removed, answer(None, 3, 0), "Deleted", "de vez"),
    ] {
        let english = vault_history_written(change, &written, None);
        let portuguese = rendered_in(Language::BrazilianPortuguese, || {
            vault_history_written(change, &written, None)
        });
        assert!(
            english.contains(english_word)
                && portuguese != english
                && portuguese.contains("GitHub")
                && portuguese.contains(word),
            "({change:?}, pt-BR): expected a translation that names the item and {word:?} | \
             received: {portuguese}"
        );
    }
}

#[test]
fn what_was_written_in_the_vault_is_said_in_each_language() {
    let answer = VaultWritten {
        item: "Mail".into(),
        item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        sync_problem: None,
        deleted_for_good: false,
    };
    for (what, written, generated) in [
        ("created", Written::Created("login"), true),
        ("edited", Written::Edited, false),
        ("trashed", Written::Trashed, false),
        ("restored", Written::Restored, false),
    ] {
        assert_translated_around(what, &["Mail", "3f1c2a9e"], || {
            vault_written(written, &answer, generated, None)
        });
    }
    assert_eq!(
        rendered_in(Language::BrazilianPortuguese, || vault_written(
            Written::Trashed,
            &answer,
            false,
            None
        )),
        "Movido para a lixeira: Mail (3f1c2a9e); `chaveiro vault restore 3f1c2a9e` o restaura.\n"
    );
}

#[test]
fn a_made_folder_and_one_deleted_with_its_items_kept_are_said_apart() {
    let answer = |items_kept| VaultFolderWritten {
        folder: "Mail".into(),
        now_at: None,
        items: 1,
        deleted_for_good: false,
        items_kept,
        sync_problem: None,
    };

    assert_eq!(
        vault_folder_written(FolderChange::Created, &answer(false), None),
        "Made the folder Mail.\n"
    );
    assert_eq!(
        vault_folder_written(FolderChange::Removed, &answer(true), None),
        "Deleted the folder Mail; its 1 item is kept, in no folder.\n"
    );
}
