// SPDX-License-Identifier: GPL-3.0-or-later

//! The history panel of a KeePass entry and "Empty the recycle bin": when each is offered,
//! how a restore or an emptying travels through the worker, what the window says while the
//! dialog is up and after, and that none of it carries a value: names of fields and times
//! only.

use chaveiro_proto::ControlError;

use super::*;
use crate::view::HistoryView;

/// Selects the item called `name` in the list.
fn select_named(model: &mut AppModel, name: &str) {
    let position = model
        .visible()
        .iter()
        .position(|index| {
            model.listed_items().nth(*index).is_some_and(|(_, item)| item.name == name)
        })
        .unwrap_or_else(|| panic!("(list): expected an item called {name:?}"));
    model.select_visible(position);
}

/// A model on the `keepass` fixture with the panel open on Intranet and its versions read.
fn open_panel(daemon: &FixtureDaemon) -> (AppModel, Instant) {
    let (mut model, now) = database_of(daemon);
    select_named(&mut model, "Intranet");
    let effects = model.open_history();
    assert!(
        matches!(effects.as_slice(), [Effect::Run(Job::FetchHistory { .. })]),
        "(open the panel): expected the versions read | received: {effects:?}"
    );
    settle_reads(&mut model, daemon, effects, now);
    (model, now)
}

fn history_of(model: &AppModel, now: Instant) -> HistoryView {
    model.view(now).vault.history
}

fn notice_of(model: &AppModel, now: Instant) -> Option<(Tone, String)> {
    model.view(now).vault.notice
}

/// The restore the model sent for `effects`: its write number and the version.
fn restore_job(effects: &[Effect]) -> (u64, u32) {
    match effects {
        [Effect::Run(Job::WriteHistory { write, number, .. })] => (*write, *number),
        other => panic!("(restore): expected one history write | received: {other:?}"),
    }
}

#[test]
fn a_database_offers_the_panel_for_the_selected_item_and_lists_its_versions_without_values() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "Intranet");
    let view = history_of(&model, now);
    assert!(
        view.offered && !view.open,
        "(database the agent lists history of): expected the button offered and the panel \
         closed | received: {view:?}"
    );
    let effects = model.open_history();
    assert!(history_of(&model, now).loading, "(while the list is read): expected loading");
    settle_reads(&mut model, &daemon, effects, now);
    let view = history_of(&model, now);
    let rows: Vec<(&str, &str)> =
        view.rows.iter().map(|row| (row.label.as_str(), row.differs.as_str())).collect();
    assert_eq!(
        rows,
        [("Version 1", "password, URL"), ("Version 2", "password")],
        "(rows): expected each version with the fields it differs in"
    );
    assert!(
        view.item_name == "Intranet"
            && !view.loading
            && view.selected.is_none()
            && !view.can_restore
            && view.rows.iter().all(|row| row.saved.contains("2026")),
        "(after the read): received: {view:?}"
    );
}

#[test]
fn an_entry_without_history_says_so() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "deploy");
    let effects = model.open_history();
    settle_reads(&mut model, &daemon, effects, now);
    let view = history_of(&model, now);
    assert!(
        view.rows.is_empty() && view.empty_text == "deploy has no earlier versions.",
        "(entry never changed): expected the empty line | received: {view:?}"
    );
}

#[test]
fn an_agent_without_the_request_offers_no_history() {
    // A server vault needs the release of an entry too, not only the list.
    let daemon = fixture("vault");
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != "vault-history-password");
    }
    let effects =
        beside_quick_unlock(model.apply(Event::Polled { status, keys, items: None }, now));
    settle_reads(&mut model, &daemon, effects, now);
    select_named(&mut model, "GitHub");
    assert!(
        !history_of(&model, now).offered && model.open_history().is_empty(),
        "(server vault, agent without the release): expected nothing to open"
    );
    let daemon = keepass_daemon(|_| {});
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| !name.starts_with("vault-history"));
    }
    let effects =
        beside_quick_unlock(model.apply(Event::Polled { status, keys, items: None }, now));
    settle_reads(&mut model, &daemon, effects, now);
    select_named(&mut model, "Intranet");
    assert!(
        !history_of(&model, now).offered && model.open_history().is_empty(),
        "(agent older than the history): expected no button and nothing to open"
    );
}

#[test]
fn an_agent_that_lists_history_but_not_its_restore_shows_the_list_without_the_button() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != "vault-history-restore");
    }
    let effects =
        beside_quick_unlock(model.apply(Event::Polled { status, keys, items: None }, now));
    settle_reads(&mut model, &daemon, effects, now);
    select_named(&mut model, "Intranet");
    let effects = model.open_history();
    settle_reads(&mut model, &daemon, effects, now);
    model.select_history_version(0);
    let view = history_of(&model, now);
    assert!(
        view.open && !view.restore_offered && !view.can_restore && view.rows.len() == 2,
        "(agent without vault-history-restore): expected the list and no Restore | \
         received: {view:?}"
    );
    assert!(model.restore_history_version().is_empty(), "(Restore): expected nothing sent");
}

#[test]
fn a_database_that_is_only_read_lists_the_versions_and_offers_no_restore_or_emptying() {
    let daemon = fixture("keepass-read-only");
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "Intranet");
    let effects = model.open_history();
    settle_reads(&mut model, &daemon, effects, now);
    model.select_history_version(0);
    let view = history_of(&model, now);
    assert!(
        view.open && view.rows.len() == 2 && !view.restore_offered && !view.can_restore,
        "(read-only database): expected the list and no Restore | received: {view:?}"
    );
    assert!(model.restore_history_version().is_empty(), "(read-only): expected nothing sent");
    assert!(
        model.show_trash(true).is_empty() && model.empty_trash().is_empty(),
        "(read-only): expected no trash to empty"
    );
}

#[test]
fn restoring_a_version_waits_for_the_dialog_then_reads_the_item_and_its_versions_again() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.select_history_version(0);
    let view = history_of(&model, now);
    assert!(
        view.can_restore && view.restore_note.contains("password, URL"),
        "(version 1 selected): expected Restore, naming the fields it brings back | \
         received: {view:?}"
    );
    let effects = model.restore_history_version();
    let (_, number) = restore_job(&effects);
    assert_eq!(number, 1, "(restore): expected the number the list gives, 1 for the oldest");
    let view = model.view(now).vault;
    assert!(
        view.writes.waiting
            && view.writes.wait_text.contains("restore version 1 of Intranet")
            && !view.history.can_restore,
        "(dialog up): expected the wait in words and no second restore | received: {view:?}"
    );
    let Effect::Run(job) = &effects[0] else { unreachable!() };
    let effects = answer(&mut model, &daemon, job, now);
    assert!(
        effects.contains(&Effect::PollNow)
            && effects.contains(&Effect::Run(Job::FetchItems))
            && effects.iter().any(|effect| matches!(
                effect,
                Effect::Run(Job::FetchHistory { item_id }) if item_id.starts_with("6e1a0c01")
            )),
        "(restore answered): expected the items and the versions read again | received: \
         {effects:?}"
    );
    settle_reads(&mut model, &daemon, effects, now);
    let view = history_of(&model, now);
    let rows: Vec<(&str, &str)> =
        view.rows.iter().map(|row| (row.label.as_str(), row.differs.as_str())).collect();
    assert_eq!(
        rows,
        [("Version 1", "same as now"), ("Version 2", "password"), ("Version 3", "password, URL")],
        "(after the restore): expected the item as it was in the history, as the newest"
    );
    let Some((tone, text)) = notice_of(&model, now) else { panic!("(restore): expected a notice") };
    assert_eq!(tone, Tone::Good);
    assert!(text.contains("Restored version 1 of Intranet"), "(notice): received: {text:?}");
    assert!(!model.view(now).vault.writes.waiting, "(after the answer): expected no wait");
}

#[test]
fn a_version_equal_to_the_item_cannot_be_restored() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.select_history_version(0);
    let effects = model.restore_history_version();
    let Effect::Run(job) = &effects[0] else { panic!("(restore): expected a write") };
    let effects = answer(&mut model, &daemon, job, now);
    settle_reads(&mut model, &daemon, effects, now);
    model.select_history_version(0);
    let view = history_of(&model, now);
    assert!(
        !view.can_restore && view.restore_note.contains("nothing to restore"),
        "(version equal to the item): expected Restore off and the reason | received: {view:?}"
    );
    assert!(model.restore_history_version().is_empty(), "(equal version): expected nothing sent");
}

#[test]
fn withdrawing_a_restore_hangs_up_and_says_nothing_was_restored() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.select_history_version(1);
    let (write, _) = restore_job(&model.restore_history_version());
    let effects = model.withdraw_write();
    assert_eq!(effects, [Effect::Withdraw(write)], "(withdraw): expected the hang up");
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Neutral, "Withdrawn: nothing restored.".to_owned()))
    );
    assert!(
        !model.view(now).vault.writes.waiting && history_of(&model, now).can_restore,
        "(after the withdrawal): expected the panel free again"
    );
}

#[test]
fn a_restore_refused_for_a_conflict_says_so_and_reads_again() {
    let daemon = keepass_daemon(|scenario| {
        scenario.write_conflicts = vec!["6e1a0c01-3b7d-4f20-8a11-c0d2e4f60a01".to_owned()];
    });
    let (mut model, now) = open_panel(&daemon);
    model.select_history_version(0);
    let effects = model.restore_history_version();
    let Effect::Run(job) = &effects[0] else { panic!("(restore): expected a write") };
    let effects = answer(&mut model, &daemon, job, now);
    assert!(
        effects.contains(&Effect::Run(Job::FetchItems))
            && effects.iter().any(|effect| matches!(effect, Effect::Run(Job::FetchHistory { .. }))),
        "(conflict): expected the items and the versions read again | received: {effects:?}"
    );
    let Some((tone, text)) = notice_of(&model, now) else {
        panic!("(conflict): expected a notice")
    };
    assert_eq!(tone, Tone::Caution);
    assert!(
        text.contains("Not restored") && text.contains("nothing was written"),
        "(notice): expected the refusal in words | received: {text:?}"
    );
}

#[test]
fn a_denied_restore_says_so_and_changes_nothing() {
    let daemon = keepass_daemon(|scenario| scenario.write_answers = vec!["deny".to_owned()]);
    let (mut model, now) = open_panel(&daemon);
    model.select_history_version(0);
    let effects = model.restore_history_version();
    let Effect::Run(job) = &effects[0] else { panic!("(restore): expected a write") };
    answer(&mut model, &daemon, job, now);
    let Some((tone, text)) = notice_of(&model, now) else { panic!("(denied): expected a notice") };
    assert!(
        tone != Tone::Good && text.contains("Not restored"),
        "(notice): expected the denial in words | received: {text:?}"
    );
    assert_eq!(history_of(&model, now).rows.len(), 2, "(denied): expected the list as it was");
}

#[test]
fn selecting_another_item_or_opening_the_folders_closes_the_panel() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    assert!(history_of(&model, now).open);
    select_named(&mut model, "Payroll portal");
    assert!(!history_of(&model, now).open, "(other item selected): expected the panel closed");
    let effects = model.open_history();
    settle_reads(&mut model, &daemon, effects, now);
    assert_eq!(history_of(&model, now).item_name, "Payroll portal");
    model.open_folders(now);
    let view = model.view(now).vault;
    assert!(
        view.folders.open && !view.history.open,
        "(folders opened): expected one panel at a time | received: {view:?}"
    );
}

#[test]
fn a_locked_database_closes_the_panel_and_forgets_its_versions() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.apply(poll_once(&fixture("keepass-locked")), now);
    let view = history_of(&model, now);
    assert!(
        !view.open && !view.offered && view.rows.is_empty(),
        "(database locked): expected the panel gone with its list | received: {view:?}"
    );
}

#[test]
fn a_failed_read_says_why_and_shows_no_rows() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "Intranet");
    let effects = model.open_history();
    let Effect::Run(Job::FetchHistory { item_id }) = &effects[0] else {
        panic!("(open): expected the read");
    };
    let broken = Err(DaemonError::Refused(
        ControlError::new(ErrorCode::Failed, "(vault history): the file is unreadable")
            .with_reason("unavailable"),
    ));
    model.apply(
        Event::Finished {
            vault: None,
            job: Job::FetchHistory { item_id: item_id.clone() },
            outcome: broken,
        },
        now,
    );
    let view = history_of(&model, now);
    assert!(
        view.problem.contains("unreadable") && view.rows.is_empty() && !view.loading,
        "(failed read): expected the reason and no rows | received: {view:?}"
    );
}

#[test]
fn an_answer_for_an_item_the_panel_left_is_ignored() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "Intranet");
    let effects = model.open_history();
    model.close_history();
    settle_reads(&mut model, &daemon, effects, now);
    assert!(
        !history_of(&model, now).open && history_of(&model, now).rows.is_empty(),
        "(panel closed before the answer): expected it to stay closed"
    );
}

// Empty the recycle bin.

/// A model on the `keepass` fixture showing the trash, read.
fn trash_of(daemon: &FixtureDaemon) -> (AppModel, Instant) {
    let (mut model, now) = database_of(daemon);
    let effects = model.show_trash(true);
    settle_reads(&mut model, daemon, effects, now);
    (model, now)
}

#[test]
fn a_new_form_and_the_trash_close_the_history_panel() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.open_new_login();
    let view = model.view(now).vault;
    assert!(
        view.editor.is_some() && !view.history.open,
        "(new login with the panel open): expected the form in its place | received: {:?}",
        view.history
    );

    let (mut model, now) = open_panel(&daemon);
    model.show_trash(true);
    let view = history_of(&model, now);
    assert!(!view.open, "(trash with the panel open): expected it closed | received: {view:?}");
}

#[test]
fn the_trash_of_a_database_offers_to_be_emptied_and_the_vault_does_not() {
    let daemon = keepass_daemon(|_| {});
    let (model, now) = database_of(&daemon);
    let writes = model.view(now).vault.writes;
    assert!(
        !writes.empty_trash_offered && !writes.can_empty_trash,
        "(items shown): expected no Empty the recycle bin | received: {writes:?}"
    );
    let (model, now) = trash_of(&daemon);
    let writes = model.view(now).vault.writes;
    assert!(
        writes.empty_trash_offered && writes.can_empty_trash && !writes.emptying,
        "(trash shown): expected the action offered and enabled | received: {writes:?}"
    );
}

#[test]
fn a_trashed_server_item_is_deleted_for_good_through_the_agents_dialog() {
    let daemon = fixture("vault");
    let (mut model, now) = trash_of(&daemon);
    select_named(&mut model, "Gym locker code");
    let writes = model.view(now).vault.writes;
    assert!(
        writes.delete_offered && writes.can_delete && writes.empty_trash_offered,
        "(server trash): expected both offered | received: {writes:?}"
    );
    let effects = model.delete_selected();
    let [Effect::Run(job)] = effects.as_slice() else {
        panic!("(delete): expected one write | received: {effects:?}");
    };
    assert!(model.delete_selected().is_empty(), "(dialog up): expected no second request");
    let effects = answer(&mut model, &daemon, job, now);
    settle_reads(&mut model, &daemon, effects, now);
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Good, "Deleted Gym locker code for good; it cannot be restored.".to_owned()))
    );
}

#[test]
fn emptying_asks_nothing_of_its_own_and_waits_for_the_dialog() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = trash_of(&daemon);
    let effects = model.empty_trash();
    let [Effect::Run(Job::EmptyTrash { write })] = effects.as_slice() else {
        panic!("(empty): expected one write | received: {effects:?}");
    };
    let write = *write;
    let writes = model.view(now).vault.writes;
    assert!(
        writes.waiting
            && writes.emptying
            && !writes.can_empty_trash
            && writes.wait_text.contains("empty the recycle bin for good"),
        "(dialog up): expected the wait in words and no second request | received: {writes:?}"
    );
    assert!(model.empty_trash().is_empty(), "(dialog up): expected no second request");
    assert!(model.restore_selected().is_empty(), "(dialog up): expected no restore beside it");
    assert_eq!(model.withdraw_write(), [Effect::Withdraw(write)]);
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Neutral, "Withdrawn: nothing deleted.".to_owned()))
    );
    assert!(model.view(now).vault.writes.can_empty_trash, "(withdrawn): expected it free again");
}

/// A lock does not end a write whose dialog is up: it still waits, can be withdrawn, and a
/// refusal is told.
#[test]
fn a_write_waiting_for_its_dialog_outlives_a_lock() {
    let daemon = keepass_daemon(|_| {});
    let (mut emptying, now) = trash_of(&daemon);
    let empty = emptying.empty_trash();
    let (mut restoring, _) = open_panel(&daemon);
    restoring.select_history_version(0);
    let restore = restoring.restore_history_version();
    for (what, mut model, effects) in
        [("emptying", emptying, empty), ("restore", restoring, restore)]
    {
        let [Effect::Run(job)] = effects.as_slice() else {
            panic!("({what}): expected one write | received: {effects:?}");
        };
        model.apply(poll_in_state(&daemon, VaultState::Locked), now);
        assert!(model.view(now).vault.writes.waiting, "({what}, locked): expected it waiting");

        let denied = Err(DaemonError::Refused(ControlError::new(ErrorCode::NotApproved, "no")));
        model.apply(Event::Finished { vault: None, job: job.clone(), outcome: denied }, now);
        assert!(!model.view(now).vault.writes.waiting, "({what}, answered): expected no wait");
        let notice = notice_of(&model, now);
        assert!(notice.is_some(), "({what}, denied after the lock): expected it told");
    }
}

#[test]
fn an_emptied_bin_says_how_much_went_and_the_trash_is_read_again_empty() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = trash_of(&daemon);
    assert_eq!(model.view(now).vault.item_count, 2, "(trash before): expected the two items");
    let effects = model.empty_trash();
    let Effect::Run(job) = &effects[0] else { panic!("(empty): expected a write") };
    let effects = answer(&mut model, &daemon, job, now);
    assert!(
        effects.contains(&Effect::Run(Job::FetchTrash)) && effects.contains(&Effect::PollNow),
        "(emptied): expected the trash read again | received: {effects:?}"
    );
    settle_reads(&mut model, &daemon, effects, now);
    let view = model.view(now).vault;
    assert_eq!(view.item_count, 0, "(trash after): expected it empty | received: {view:?}");
    assert_eq!(
        view.notice,
        Some((
            Tone::Good,
            "Emptied the recycle bin: deleted 2 items and 1 folder for good; nothing can restore \
             them."
                .to_owned()
        ))
    );
    // Nothing is left to delete: the daemon would refuse a second request, and the window
    // says what the bin holds by listing nothing.
    assert!(
        matches!(
            daemon.call(&Request::VaultTrashEmpty),
            Err(DaemonError::Refused(refusal)) if refusal.reason.as_deref() == Some("nothing-to-empty")
        ),
        "(second emptying): expected the daemon's nothing-to-empty"
    );
}

#[test]
fn an_emptying_refused_for_a_conflict_says_so_and_reads_the_trash_again() {
    let daemon = keepass_daemon(|scenario| scenario.write_conflicts = vec!["recycle-bin".into()]);
    let (mut model, now) = trash_of(&daemon);
    let effects = model.empty_trash();
    let Effect::Run(job) = &effects[0] else { panic!("(empty): expected a write") };
    let effects = answer(&mut model, &daemon, job, now);
    assert!(
        effects.contains(&Effect::Run(Job::FetchTrash)),
        "(conflict): expected the trash read again | received: {effects:?}"
    );
    let Some((tone, text)) = notice_of(&model, now) else {
        panic!("(conflict): expected a notice")
    };
    assert_eq!(tone, Tone::Caution);
    assert!(
        text.contains("Not emptied") && text.contains("nothing was deleted"),
        "(notice): expected the refusal in words | received: {text:?}"
    );
}

#[test]
fn a_denied_emptying_deletes_nothing() {
    let daemon = keepass_daemon(|scenario| scenario.write_answers = vec!["deny".to_owned()]);
    let (mut model, now) = trash_of(&daemon);
    let effects = model.empty_trash();
    let Effect::Run(job) = &effects[0] else { panic!("(empty): expected a write") };
    answer(&mut model, &daemon, job, now);
    let Some((tone, text)) = notice_of(&model, now) else { panic!("(denied): expected a notice") };
    assert!(
        tone != Tone::Good && text.contains("Not emptied"),
        "(notice): expected the denial in words | received: {text:?}"
    );
    assert_eq!(model.view(now).vault.item_count, 2, "(denied): expected the trash as it was");
}

#[test]
fn a_read_only_agent_and_a_missing_request_offer_no_emptying() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != "vault-trash-empty");
    }
    let effects =
        beside_quick_unlock(model.apply(Event::Polled { status, keys, items: None }, now));
    settle_reads(&mut model, &daemon, effects, now);
    let effects = model.show_trash(true);
    settle_reads(&mut model, &daemon, effects, now);
    assert!(
        !model.view(now).vault.writes.empty_trash_offered && model.empty_trash().is_empty(),
        "(agent without vault-trash-empty): expected no action"
    );
}

#[test]
fn a_server_item_lists_its_earlier_passwords_and_copies_the_selected_one() {
    let daemon = fixture("vault");
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "GitHub");
    let effects = model.open_history();
    settle_reads(&mut model, &daemon, effects, now);
    let view = history_of(&model, now);
    assert!(view.server && !view.restore_offered && !view.can_copy, "received: {view:?}");
    assert_eq!(view.rows.len(), 2, "received: {view:?}");

    model.select_history_version(1);
    let effects = model.copy_history_password();
    let [Effect::Run(job @ Job::CopyHistoryPassword { number: 2, .. })] = effects.as_slice() else {
        panic!("(copy): expected entry 2 asked for | received: {effects:?}");
    };
    assert!(!history_of(&model, now).can_copy, "(waiting): expected no second copy");
    answer(&mut model, &daemon, job, now);
    assert!(history_of(&model, now).can_copy);
}

#[test]
fn a_hidden_password_offers_no_reveal_no_copy_and_no_history() {
    let daemon = fixture("vault");
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "Acme shared admin");

    let view = model.view(now).vault;
    assert!(!view.history.offered, "(history): expected no button");
    let files = view.detail.as_ref().map(|detail| detail.attachments.as_str());
    assert_eq!(files, Some("recovery codes.txt (214 bytes)"));
    let fields = view.detail.map(|detail| detail.fields).unwrap_or_default();
    let password = fields.iter().find(|field| field.name == "password").unwrap();
    assert_eq!(password.value, "Hidden by the organization");
    assert!(!password.can_reveal && !password.can_copy, "(password row): expected no buttons");
    assert!(model.copy_field_named("password", now).is_empty(), "(Ctrl+P): expected no request");
    assert_eq!(model.view(now).toast.1, "The organization hides this password");
}
