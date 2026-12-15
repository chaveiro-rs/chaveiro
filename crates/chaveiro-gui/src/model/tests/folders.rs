// SPDX-License-Identifier: GPL-3.0-or-later

//! The folders panel of a KeePass database: when it is offered, what a selected folder
//! allows, how a change travels through the worker and what the window shows after it, and
//! that an open form never saves to a folder path the panel changed under it. Group names
//! and counts only: no secret passes through any of this.

use chaveiro_proto::ControlError;

use super::*;
use crate::folder_panel::FolderAction;
use crate::view::FoldersView;
use crate::worker::FolderWrite;

/// The `keepass` fixture, its dialogs answering at once, changed by `adjust`.
fn keepass_daemon(adjust: impl FnOnce(&mut Scenario)) -> FixtureDaemon {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass");
    FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        adjust(scenario);
    })
    .unwrap_or_else(|message| panic!("(fixture keepass): expected it to open | {message}"))
}

/// Answers the reads among `effects` from `daemon`, and those the answers ask for in turn.
fn settle(model: &mut AppModel, daemon: &FixtureDaemon, effects: Vec<Effect>, now: Instant) {
    let mut pending = effects;
    while let Some(effect) = pending.pop() {
        let Effect::Run(job) = effect else { continue };
        if matches!(job, Job::FetchItems | Job::FetchFolders) {
            pending.extend(answer(model, daemon, &job, now));
        }
    }
}

/// Sends `job` to `daemon` and gives its answer to `model`.
fn answer(model: &mut AppModel, daemon: &FixtureDaemon, job: &Job, now: Instant) -> Vec<Effect> {
    let request = job.request().unwrap_or_else(|error| panic!("(job {job:?}): {error}"));
    let outcome = daemon.call(&request);
    model.apply(Event::Finished { vault: None, job: job.clone(), outcome }, now)
}

/// A model that polled `daemon` and read its items.
fn database_of(daemon: &FixtureDaemon) -> (AppModel, Instant) {
    let (mut model, _, now) = new_model();
    let effects = beside_quick_unlock(model.apply(poll_once(daemon), now));
    settle(&mut model, daemon, effects, now);
    (model, now)
}

/// A model on the `keepass` fixture with the panel open and its folders read.
fn open_panel(daemon: &FixtureDaemon) -> (AppModel, Instant) {
    let (mut model, now) = database_of(daemon);
    let effects = model.open_folders(now);
    assert_eq!(
        effects,
        [Effect::Run(Job::FetchFolders)],
        "(open the panel): expected the folders read"
    );
    settle(&mut model, daemon, effects, now);
    (model, now)
}

fn folders_of(model: &AppModel, now: Instant) -> FoldersView {
    model.view(now).vault.folders
}

/// The index of the row for `path` outside the recycle bin.
fn row_of(model: &AppModel, now: Instant, path: &str, trashed: bool) -> usize {
    folders_of(model, now)
        .rows
        .iter()
        .position(|row| row.path == path && row.trashed == trashed)
        .unwrap_or_else(|| {
            panic!("(rows): expected {path:?} | received: {:?}", folders_of(model, now).rows)
        })
}

fn notice_of(model: &AppModel, now: Instant) -> Option<(Tone, String)> {
    model.view(now).vault.notice
}

/// The write the model sent for `effects`.
fn folder_job(effects: &[Effect]) -> (u64, FolderWrite) {
    match effects {
        [Effect::Run(Job::WriteFolder { write, what })] => (*write, what.clone()),
        other => panic!("(folder change): expected one folder write | received: {other:?}"),
    }
}

/// Selects `path`, types `name` in the rename input and sends the rename.
fn rename(model: &mut AppModel, now: Instant, path: &str, name: &str) -> Vec<Effect> {
    let row = row_of(model, now, path, false);
    model.select_folder(row);
    model.type_folder_name(name.to_owned());
    model.change_folder(FolderAction::Rename)
}

#[test]
fn a_database_offers_the_panel_and_lists_the_folders_the_agent_lists_empty_and_binned_ones_too() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    let view = folders_of(&model, now);
    assert!(
        view.offered && !view.open,
        "(database the agent lists folders of): expected the button offered and the panel \
         closed | received: {view:?}"
    );
    let effects = model.open_folders(now);
    assert_eq!(effects, [Effect::Run(Job::FetchFolders)]);
    let view = folders_of(&model, now);
    assert!(view.open && view.loading, "(while the list is read): received: {view:?}");
    settle(&mut model, &daemon, effects, now);
    let view = folders_of(&model, now);
    let rows: Vec<(&str, usize, &str, bool)> = view
        .rows
        .iter()
        .map(|row| (row.name.as_str(), row.depth, row.items.as_str(), row.trashed))
        .collect();
    assert_eq!(
        rows,
        [
            ("Archive", 0, "0 items", false),
            ("Home", 0, "0 items", false),
            ("Work", 0, "5 items", false),
            ("Reports", 1, "0 items", false),
            ("Old projects", 0, "2 items", true),
        ],
        "(rows): expected a tree, the empty folders in it and the bin's last"
    );
    assert!(!view.loading && view.selected.is_none(), "(after the read): received: {view:?}");
}

#[test]
fn the_folder_the_list_is_filtered_to_is_selected_when_the_panel_opens() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    let choices = model.view(now).vault.folder_choices;
    let work = choices.iter().position(|choice| choice == "Work").expect("a Work choice");
    model.choose_folder(work);
    let effects = model.open_folders(now);
    settle(&mut model, &daemon, effects, now);
    assert_eq!(
        folders_of(&model, now).selected_name,
        "Work",
        "(panel opened on the Work filter): expected Work selected"
    );
}

#[test]
fn a_selected_folder_offers_its_actions_and_one_in_the_bin_only_restore() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.select_folder(row_of(&model, now, "Work", false));
    let view = folders_of(&model, now);
    assert_eq!(
        (view.can_rename, view.can_move, view.can_remove, view.can_restore),
        (false, true, true, false),
        "(Work, name untouched): expected Rename waiting for a new name | received: {view:?}"
    );
    assert_eq!(view.rename_text, "Work");
    assert_eq!(
        view.targets,
        ["Archive", "Home"],
        "(targets of Work): expected the other top-level folders and no top level, where it is"
    );
    assert!(
        view.remove_note.contains("recycle bin"),
        "(remove note): expected the recycle bin named | received: {:?}",
        view.remove_note
    );
    model.type_folder_name("Job".into());
    assert!(folders_of(&model, now).can_rename, "(a new name): expected Rename usable");
    model.type_folder_name("a/b".into());
    let view = folders_of(&model, now);
    assert!(
        !view.can_rename && view.rename_problem.contains('/'),
        "(a name with a slash): expected it refused here, saying why | received: {view:?}"
    );
    model.type_folder_name("  ".into());
    let view = folders_of(&model, now);
    assert!(
        !view.can_rename && view.rename_problem.contains("empty"),
        "(an empty name): expected it refused here, saying why | received: {view:?}"
    );

    model.select_folder(row_of(&model, now, "Old projects", true));
    let view = folders_of(&model, now);
    assert_eq!(
        (view.can_rename, view.can_move, view.can_remove, view.can_restore),
        (false, false, false, true),
        "(Old projects in the bin): expected Restore alone | received: {view:?}"
    );
    assert!(
        model.change_folder(FolderAction::Rename).is_empty()
            && model.change_folder(FolderAction::Remove).is_empty(),
        "(folder in the bin): expected rename and remove to send nothing"
    );
}

#[test]
fn a_bitwarden_vault_offers_no_folders_and_opens_none() {
    let (mut model, _, now) = unlocked_model();
    assert!(
        !folders_of(&model, now).offered,
        "(Bitwarden vault): expected no Folders button | received: {:?}",
        folders_of(&model, now)
    );
    assert!(model.open_folders(now).is_empty(), "(Bitwarden vault): expected nothing to read");
    assert!(!folders_of(&model, now).open);
}

#[test]
fn an_agent_that_lists_no_folder_requests_gets_none() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| !name.starts_with("vault-folder"));
    }
    let effects =
        beside_quick_unlock(model.apply(Event::Polled { status, keys, items: None }, now));
    settle(&mut model, &daemon, effects, now);
    assert!(
        !folders_of(&model, now).offered && model.open_folders(now).is_empty(),
        "(agent older than the folders): expected no button and nothing to open"
    );
}

#[test]
fn an_agent_that_lacks_one_request_leaves_that_action_off() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != "vault-folder-move");
    }
    let effects =
        beside_quick_unlock(model.apply(Event::Polled { status, keys, items: None }, now));
    settle(&mut model, &daemon, effects, now);
    let effects = model.open_folders(now);
    settle(&mut model, &daemon, effects, now);
    model.select_folder(row_of(&model, now, "Work", false));
    let view = folders_of(&model, now);
    assert_eq!(
        (view.can_move, view.can_remove),
        (false, true),
        "(agent without vault-folder-move): expected Move off and Remove on | received: {view:?}"
    );
    assert!(model.change_folder(FolderAction::Move).is_empty(), "(Move): expected nothing sent");
}

#[test]
fn a_database_an_older_agent_only_reads_lists_folders_and_offers_no_change() {
    let daemon = fixture("keepass-read-only");
    let (mut model, _, now) = new_model();
    let effects = beside_quick_unlock(model.apply(poll_once(&daemon), now));
    settle(&mut model, &daemon, effects, now);
    let effects = model.open_folders(now);
    settle(&mut model, &daemon, effects, now);
    model.select_folder(row_of(&model, now, "Work", false));
    model.type_folder_name("Job".into());
    let view = folders_of(&model, now);
    assert!(
        view.open && !(view.can_rename || view.can_move || view.can_remove || view.can_restore),
        "(read-only database): expected the list and no action | received: {view:?}"
    );
    for action in [FolderAction::Rename, FolderAction::Move, FolderAction::Remove] {
        assert!(
            model.change_folder(action).is_empty(),
            "(read-only database, {action:?}): expected nothing sent"
        );
    }
}

#[test]
fn a_locked_database_closes_the_panel_and_offers_none() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    assert!(folders_of(&model, now).open);
    model.apply(poll_once(&fixture("keepass-locked")), now);
    let view = folders_of(&model, now);
    assert!(
        !view.open && !view.offered && view.rows.is_empty(),
        "(database locked): expected the panel gone with its list | received: {view:?}"
    );
    assert!(model.open_folders(now).is_empty(), "(locked): expected nothing to open");
}

#[test]
fn a_failed_read_says_why_and_a_later_items_read_tries_again() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    model.open_folders(now);
    let broken = Err(DaemonError::Refused(
        ControlError::new(ErrorCode::Failed, "(vault folder list): the file is unreadable")
            .with_reason("unavailable"),
    ));
    model.apply(Event::Finished { vault: None, job: Job::FetchFolders, outcome: broken }, now);
    let view = folders_of(&model, now);
    assert!(
        view.problem.contains("unreadable") && view.rows.is_empty() && !view.loading,
        "(failed read): expected the reason and no rows | received: {view:?}"
    );
    // The items are read again after any change the daemon announces: the list follows.
    let effects = model.apply(
        Event::Finished {
            vault: None,
            job: Job::FetchItems,
            outcome: daemon.call(&Request::VaultItems { search: None, prompt: false }),
        },
        now,
    );
    assert!(
        effects.contains(&Effect::Run(Job::FetchFolders)),
        "(items read while the panel is open): expected the folders read again | received: \
         {effects:?}"
    );
}

#[test]
fn a_rename_goes_to_the_worker_waits_for_the_dialog_and_follows_the_folder_on_success() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    let work = model.view(now).vault.folder_choices.iter().position(|choice| choice == "Work");
    model.choose_folder(work.expect("a Work choice"));
    let effects = rename(&mut model, now, "Work", "Job");
    let (write, what) = folder_job(&effects);
    assert_eq!(what, FolderWrite::Rename { folder: "Work".into(), name: "Job".into() });

    // While the agent's dialog is up nothing else about folders moves.
    let view = model.view(now).vault;
    assert!(
        view.writes.waiting && view.writes.wait_text.contains("rename the folder Work"),
        "(waiting): expected the dialog named by action and folder | received: {:?}",
        view.writes
    );
    assert!(
        !(view.folders.can_rename
            || view.folders.can_move
            || view.folders.can_remove
            || view.folders.can_restore),
        "(waiting): expected every folder control off | received: {:?}",
        view.folders
    );
    for action in [FolderAction::Rename, FolderAction::Move, FolderAction::Remove] {
        assert!(model.change_folder(action).is_empty(), "(waiting, {action:?}): expected none");
    }
    model.close_folders();
    assert!(folders_of(&model, now).open, "(waiting): expected the panel to stay while it waits");
    model.open_edit();
    assert!(model.view(now).vault.editor.is_none(), "(waiting): expected no form");

    let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    assert!(
        effects.contains(&Effect::PollNow)
            && effects.contains(&Effect::Run(Job::FetchItems))
            && effects.contains(&Effect::Run(Job::FetchFolders)),
        "(after the rename): expected a poll and both reads | received: {effects:?}"
    );
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Good, "Renamed the folder Work to Job.".to_owned())),
        "(after the rename): expected the new path said"
    );
    settle(&mut model, &daemon, effects, now);
    let vault = model.view(now).vault;
    assert_eq!(
        vault.folder_choices.get(vault.folder_choice).map(String::as_str),
        Some("Job"),
        "(filter on Work, which was renamed): expected the filter on Job | received: {:?}",
        vault.folder_choices
    );
    assert_eq!(
        (vault.folders.selected_name.as_str(), vault.item_count),
        ("Job", 5),
        "(after the reads): expected Job selected and its items still listed | received: {:?}",
        vault.folders
    );
    assert!(!vault.writes.waiting, "(after the rename): expected the wait over");
}

#[test]
fn a_move_goes_into_the_chosen_folder_and_to_the_top_level() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.select_folder(row_of(&model, now, "Archive", false));
    let targets = folders_of(&model, now).targets;
    let into = targets.iter().position(|target| target == "Work").expect("a Work target");
    model.choose_folder_target(into);
    let (write, what) = folder_job(&model.change_folder(FolderAction::Move));
    assert_eq!(what, FolderWrite::Move { folder: "Archive".into(), parent: Some("Work".into()) });
    let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Good, "Moved the folder Archive to Work/Archive.".to_owned()))
    );
    settle(&mut model, &daemon, effects, now);

    model.select_folder(row_of(&model, now, "Work/Archive", false));
    assert_eq!(
        folders_of(&model, now).targets.first().map(String::as_str),
        Some("Top level"),
        "(a folder below another): expected the top level first"
    );
    model.choose_folder_target(0);
    let (_, what) = folder_job(&model.change_folder(FolderAction::Move));
    assert_eq!(
        what,
        FolderWrite::Move { folder: "Work/Archive".into(), parent: None },
        "(top level): expected no parent"
    );
}

#[test]
fn a_removal_goes_to_the_recycle_bin_and_a_restore_brings_the_folder_back_with_its_items() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.select_folder(row_of(&model, now, "Work", false));
    let (write, what) = folder_job(&model.change_folder(FolderAction::Remove));
    assert!(
        model.view(now).vault.writes.wait_text.contains("recycle bin"),
        "(waiting): expected the dialog described as a move to the recycle bin | received: {:?}",
        model.view(now).vault.writes.wait_text
    );
    let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    let (tone, text) = notice_of(&model, now).expect("a notice");
    assert!(
        tone == Tone::Good
            && text.contains("Work")
            && text.contains("5 items")
            && text.contains("recycle bin"),
        "(after the removal): expected the folder, its count and the bin named | received: {text:?}"
    );
    settle(&mut model, &daemon, effects, now);
    let vault = model.view(now).vault;
    assert_eq!(vault.item_count, 0, "(after the removal): expected the items gone with it");
    assert!(
        vault.folders.selected.is_none()
            && vault.folders.rows.iter().any(|row| row.path == "Work" && row.trashed),
        "(after the removal): expected Work in the bin and nothing selected | received: {:?}",
        vault.folders
    );

    model.select_folder(row_of(&model, now, "Work", true));
    let (write, what) = folder_job(&model.change_folder(FolderAction::Restore));
    assert_eq!(what, FolderWrite::Restore { folder: "Work".into() });
    let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Good, "Restored the folder Work to Work.".to_owned()))
    );
    settle(&mut model, &daemon, effects, now);
    assert_eq!(model.view(now).vault.item_count, 5, "(after the restore): expected the items back");
}

#[test]
fn a_database_without_a_recycle_bin_says_delete_for_good_before_and_after() {
    let daemon = keepass_daemon(|scenario| scenario.trash_deletes_for_good = true);
    let (mut model, now) = open_panel(&daemon);
    model.select_folder(row_of(&model, now, "Work", false));
    let note = folders_of(&model, now).remove_note;
    assert!(
        note.contains("for good") && !note.contains("recycle bin, where"),
        "(remove note, no bin): expected deletion for good said | received: {note:?}"
    );
    let (write, what) = folder_job(&model.change_folder(FolderAction::Remove));
    assert!(
        model.view(now).vault.writes.wait_text.contains("for good"),
        "(waiting): expected the dialog described as a deletion | received: {:?}",
        model.view(now).vault.writes.wait_text
    );
    answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    let (_, text) = notice_of(&model, now).expect("a notice");
    assert!(
        text.contains("Deleted the folder Work") && text.contains("5 items for good"),
        "(after the deletion): expected it said, with the count | received: {text:?}"
    );
}

#[test]
fn a_withdrawn_folder_write_frees_the_panel_and_its_cancelled_answer_adds_nothing() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    let effects = rename(&mut model, now, "Archive", "Past");
    let (write, what) = folder_job(&effects);
    assert_eq!(model.withdraw_write(), [Effect::Withdraw(write)]);
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Neutral, "Withdrawn: no folder renamed.".to_owned()))
    );
    let view = folders_of(&model, now);
    assert!(!model.view(now).vault.writes.waiting && view.open);
    let cancelled = Err(DaemonError::Refused(
        ControlError::new(ErrorCode::NotApproved, "(vault folder rename): withdrawn")
            .with_reason("cancelled"),
    ));
    let effects = model.apply(
        Event::Finished { vault: None, job: Job::WriteFolder { write, what }, outcome: cancelled },
        now,
    );
    assert!(
        !effects.contains(&Effect::Run(Job::FetchItems)),
        "(cancelled answer): expected no read | received: {effects:?}"
    );
    assert_eq!(
        notice_of(&model, now).map(|notice| notice.1),
        Some("Withdrawn: no folder renamed.".to_owned()),
        "(cancelled answer): expected the withdrawal to stay said"
    );
}

#[test]
fn a_denied_dialog_reads_as_the_users_own_answer() {
    let daemon = keepass_daemon(|scenario| scenario.write_answers = vec!["deny".to_owned()]);
    let (mut model, now) = open_panel(&daemon);
    let (write, what) = folder_job(&rename(&mut model, now, "Archive", "Past"));
    answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    assert_eq!(
        notice_of(&model, now),
        Some((Tone::Neutral, "Not renamed: denied in the dialog.".to_owned()))
    );
    assert!(!model.view(now).vault.writes.waiting, "(denied): expected the wait over");
}

#[test]
fn a_refusal_shows_the_agents_message_and_leaves_the_panel_usable() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    let (write, what) = folder_job(&rename(&mut model, now, "Archive", "Past"));
    // Another client took the name after this window read the list.
    let refused =
        daemon.call(&Request::VaultFolderRename { folder: "Archive".into(), name: "Home".into() });
    let effects = model.apply(
        Event::Finished { vault: None, job: Job::WriteFolder { write, what }, outcome: refused },
        now,
    );
    let (tone, text) = notice_of(&model, now).expect("a notice");
    assert!(
        tone == Tone::Caution
            && text.starts_with("Not renamed: nothing changed.")
            && text.contains("which one has"),
        "(name taken): expected the agent's message after the lead | received: {tone:?} {text:?}"
    );
    assert!(
        !effects.contains(&Effect::Run(Job::FetchItems)),
        "(name taken): expected no read for a refusal that changed nothing | received: {effects:?}"
    );
    let view = folders_of(&model, now);
    assert!(view.open && view.selected.is_some(), "(after the refusal): expected the panel kept");
    // The sticky notice stays past the passing ones' three seconds.
    assert_eq!(
        notice_of(&model, now + Duration::from_secs(60)).map(|notice| notice.0),
        Some(Tone::Caution),
        "(refusal): expected it to stay"
    );
}

#[test]
fn a_folder_that_is_gone_reads_the_list_again_without_the_commands_of_the_cli() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    let (write, what) = folder_job(&rename(&mut model, now, "Archive", "Past"));
    let gone = Err(DaemonError::Refused(
        ControlError::new(
            ErrorCode::Failed,
            "(vault folder rename \"Archive\"): expected a folder of the database | received: \
             none; `chaveiro vault folder list` shows them",
        )
        .with_reason("folder-not-found"),
    ));
    let effects = model.apply(
        Event::Finished { vault: None, job: Job::WriteFolder { write, what }, outcome: gone },
        now,
    );
    assert!(
        effects.contains(&Effect::Run(Job::FetchFolders)),
        "(folder not found): expected the list read again | received: {effects:?}"
    );
    let (tone, text) = notice_of(&model, now).expect("a notice");
    assert!(
        tone == Tone::Caution
            && text.contains("no longer where this window listed it")
            && !text.contains("chaveiro vault"),
        "(folder not found): expected window wording | received: {text:?}"
    );
}

#[test]
fn a_conflict_says_nothing_was_written_and_reads_the_items_and_the_folders_again() {
    let daemon = keepass_daemon(|scenario| scenario.write_conflicts = vec!["Work".to_owned()]);
    let (mut model, now) = open_panel(&daemon);
    let (write, what) = folder_job(&rename(&mut model, now, "Work", "Job"));
    let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    assert!(
        effects.contains(&Effect::Run(Job::FetchItems))
            && effects.contains(&Effect::Run(Job::FetchFolders)),
        "(conflict): expected both reads | received: {effects:?}"
    );
    let (tone, text) = notice_of(&model, now).expect("a notice");
    assert!(
        tone == Tone::Caution && text.contains("nothing was written"),
        "(conflict): expected the caution that nothing was written | received: {text:?}"
    );
    // The form that would start from the old list waits for the new one.
    model.open_edit();
    assert!(
        model.view(now).vault.editor.is_none(),
        "(conflict, items not read again): expected no form yet"
    );
    settle(&mut model, &daemon, effects, now);
    model.open_edit();
    assert!(
        model.view(now).vault.editor.is_some() || model.view(now).vault.item_editor.is_some(),
        "(conflict, items read again): expected the form to open"
    );
}

#[test]
fn an_open_form_keeps_the_panel_shut_and_says_why() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = database_of(&daemon);
    select_named(&mut model, "intranet");
    model.open_edit();
    assert!(model.view(now).vault.editor.is_some(), "(edit): expected the login form open");
    assert!(model.open_folders(now).is_empty(), "(form open): expected the folders not read");
    let view = model.view(now).vault;
    assert!(
        !view.folders.open,
        "(form open): expected the panel shut | received: {:?}",
        view.folders
    );
    let (tone, text) = view.notice.expect("a notice");
    assert!(
        tone == Tone::Caution && text.contains("Save or cancel the open form first"),
        "(form open): expected the reason said | received: {text:?}"
    );
    assert!(view.editor.is_some(), "(form open): expected the form kept");
}

#[test]
fn opening_a_form_closes_an_idle_panel_and_the_panel_cannot_change_folders_under_it() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    select_named(&mut model, "intranet");
    model.open_edit();
    let view = model.view(now).vault;
    assert!(
        view.editor.is_some() && !view.folders.open,
        "(edit with the panel open): expected the form in the panel's place | received: {:?}",
        view.folders
    );
    assert!(
        model.change_folder(FolderAction::Remove).is_empty(),
        "(form open): expected no folder change to be sent"
    );
}

/// The regression of the item form saving to a folder path a folder write changed: after a
/// rename the form waits for the items to be read again, and then holds the new path.
#[test]
fn a_form_opened_after_a_rename_starts_from_the_new_path_not_the_old_one() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    select_named(&mut model, "intranet");
    let (write, what) = folder_job(&rename(&mut model, now, "Work", "Job"));
    let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);

    // The list still has Intranet in Work: a form now would hold that name.
    model.open_edit();
    model.open_new_login();
    let view = model.view(now).vault;
    assert!(
        view.editor.is_none() && view.item_editor.is_none() && !view.writes.can_create,
        "(rename answered, items not read): expected no form and no New menu | received: {:?}",
        view.writes
    );
    assert_eq!(
        model.selected_item().and_then(|item| item.folder.clone()).as_deref(),
        Some("Work"),
        "(rename answered, items not read): the list still names the old path"
    );

    settle(&mut model, &daemon, effects, now);
    model.open_edit();
    let editor = model.view(now).vault.editor.expect("(items read again): expected the form");
    assert_eq!(
        (editor.folder.as_str(), editor.folder_shown),
        ("Job", true),
        "(form after the rename): expected the new folder path in the form"
    );
}

/// The agent announces a change as it writes. Whichever of the announcement and the answer
/// to the write reaches the window first, the items are read after both, and the panel's
/// actions come back: on a loaded machine the announcement landed while the first read
/// was on its way, and nothing read again before the next poll, a minute away.
#[test]
fn the_items_are_read_again_when_the_agent_announces_a_change_beside_a_folder_write() {
    let announcement =
        || Event::Changed(DaemonEvent::Vault { change: VaultChange::Replaced, vault: None });
    for announced_first in [false, true] {
        let daemon = keepass_daemon(|_| {});
        let (mut model, now) = open_panel(&daemon);
        let (write, what) = folder_job(&rename(&mut model, now, "Work", "Job"));
        if announced_first {
            model.apply(announcement(), now);
        }
        let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
        if !announced_first {
            // The first read is on its way.
            model.apply(announcement(), now);
        }
        settle(&mut model, &daemon, effects, now);
        let view = model.view(now).vault;
        assert!(
            view.writes.can_create,
            "(announcement {}, then the reads): expected the New menu back | received: {:?}",
            if announced_first { "before the answer" } else { "after the answer" },
            view.writes
        );
    }
}

#[test]
fn a_form_waits_for_the_items_after_every_kind_of_folder_change_that_went_through() {
    let daemon = keepass_daemon(|_| {});
    let (mut model, now) = open_panel(&daemon);
    model.select_folder(row_of(&model, now, "Archive", false));
    let target = folders_of(&model, now).targets.iter().position(|name| name == "Home");
    model.choose_folder_target(target.expect("a Home target"));
    let (write, what) = folder_job(&model.change_folder(FolderAction::Move));
    let effects = answer(&mut model, &daemon, &Job::WriteFolder { write, what }, now);
    assert!(
        !model.view(now).vault.writes.can_create,
        "(move answered, items not read): expected the New menu off"
    );
    settle(&mut model, &daemon, effects, now);
    assert!(
        model.view(now).vault.writes.can_create,
        "(move answered, items read): expected the New menu back"
    );
    // A new form of any kind is let in again, and a typed one too.
    model.open_new_item(ItemKind::Note);
    assert_eq!(
        model.item_form_kind(),
        Some(ItemKind::Note),
        "(move answered, items read): expected a new note form to open"
    );
}
