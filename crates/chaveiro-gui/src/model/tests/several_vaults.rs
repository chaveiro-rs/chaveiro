// SPDX-License-Identifier: GPL-3.0-or-later

//! An agent that serves several vaults: the sidebar lists them, each request about a vault
//! names the chosen one, the search reads every unlocked vault and marks each result with
//! its vault, and "Lock all" locks them all. With one vault nothing of this shows.

use crate::fixture::several_vaults::SeveralVaultsDaemon;
use crate::view::VaultEntryView;

use super::*;

/// The fixture `name` with dialogs answered at once.
pub(super) fn quick_fixture(name: &str) -> FixtureDaemon {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
    FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        scenario.sync_ms = 0;
    })
    .unwrap_or_else(|message| panic!("{message}"))
}

/// `work`, an unlocked database of five logins, then `home`, the locked vault of the
/// `vault` fixture.
fn work_and_home() -> SeveralVaultsDaemon {
    SeveralVaultsDaemon::new(vec![
        ("work".into(), quick_fixture("keepass")),
        ("home".into(), quick_fixture("locked")),
    ])
    .unwrap_or_else(|message| panic!("{message}"))
}

/// Carries out `effects` as the window's shell would: a job about a vault names the vault
/// the model gives it, and a poll is a poll of `daemon`.
pub(super) fn settle_vaults(
    model: &mut AppModel,
    daemon: &SeveralVaultsDaemon,
    effects: Vec<Effect>,
    now: Instant,
) {
    let mut pending = effects;
    for _ in 0..100 {
        let Some(effect) = pending.pop() else { return };
        let (vault, job) = match effect {
            Effect::Run(job) => (model.job_vault(&job), job),
            Effect::RunInVault { vault, job } => (Some(vault), job),
            Effect::PollNow => {
                pending.extend(model.apply(poll_once(daemon), now));
                continue;
            }
            _ => continue,
        };
        let outcome = job.request().and_then(|request| match &vault {
            Some(vault) => daemon.call_in_vault(vault, &request),
            None => daemon.call(&request),
        });
        pending.extend(model.apply(Event::Finished { vault, job, outcome }, now));
    }
    panic!("(settle several vaults): expected the jobs to end within 100 steps");
}

/// A model polled over `daemon`, with every read it asks for answered.
pub(super) fn polled_model(daemon: &SeveralVaultsDaemon) -> (AppModel, Instant) {
    let (mut model, _, now) = new_model();
    let effects = model.apply(poll_once(daemon), now);
    settle_vaults(&mut model, daemon, effects, now);
    (model, now)
}

fn entries(model: &AppModel, now: Instant) -> Vec<(String, bool, bool)> {
    let view = model.view(now).vault;
    view.vaults.iter().map(|entry| (entry.name.clone(), entry.unlocked, entry.chosen)).collect()
}

/// The names of the listed rows with the vault of each, as the window shows them.
pub(super) fn listed(model: &AppModel) -> Vec<(String, String)> {
    let rows: Vec<_> = model.listed_items().collect();
    model
        .visible()
        .iter()
        .map(|index| {
            let (vault, item) = rows[*index];
            (vault.to_owned(), item.name.clone())
        })
        .collect()
}

#[test]
fn one_vault_shows_no_vault_entries_and_names_no_vault() {
    let daemon = quick_fixture("vault");
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&daemon), now);
    let view = model.view(now);
    assert!(
        view.vault.vaults.is_empty(),
        "(one vault): expected the one Vault entry of the sidebar | received: {:?}",
        view.vault.vaults
    );
    assert_eq!(model.chosen_vault_name(), None);
    assert_eq!(model.job_vault(&Job::Unlock), None, "(one vault): expected requests unnamed");
    model.set_query("git");
    assert!(!model.view(now).vault.marks_vaults, "(one vault): expected no row marked");
    let lock_all = model.lock_everything();
    assert!(
        lock_all.contains(&Effect::Run(Job::Lock))
            && !lock_all.contains(&Effect::Run(Job::LockVaults)),
        "(lock all beside one vault): expected the lock of old | received: {lock_all:?}"
    );
}

#[test]
fn a_login_the_server_refuses_names_its_vault_in_the_command_to_run() {
    let (mut model, now) = polled_model(&work_and_home());
    assert_eq!(model.chosen_vault_name(), Some("work"));
    let weaker = ControlError::new(ErrorCode::KdfChanged, "(server KDF): weaker");
    let refused = Event::Finished {
        vault: Some("work".into()),
        job: Job::Login { email: None },
        outcome: Err(DaemonError::Refused(weaker)),
    };
    model.apply(refused, now);
    let notice = model.view(now).vault.notice.map(|(_, text)| text).unwrap_or_default();
    assert!(
        notice.contains("`chaveiro vault login --accept-kdf-change --vault work`"),
        "(refused login of work): expected its name in the command | received: {notice:?}"
    );
}

#[test]
fn the_sidebar_lists_each_vault_with_its_state() {
    let daemon = work_and_home();
    let (model, now) = polled_model(&daemon);
    let view = model.view(now).vault;
    assert_eq!(
        view.vaults,
        [
            VaultEntryView { name: "work".into(), state: "5".into(), unlocked: true, chosen: true },
            VaultEntryView {
                name: "home".into(),
                state: "Locked".into(),
                unlocked: false,
                chosen: false,
            },
        ],
        "(work unlocked, home locked): expected both listed, work chosen with its count"
    );
    assert_eq!(view.screen, VaultScreen::Unlocked);
    assert_eq!(model.chosen_vault_name(), Some("work"));
}

#[test]
fn choosing_a_vault_shows_it_and_its_unlock_names_it() {
    let daemon = work_and_home();
    let (mut model, now) = polled_model(&daemon);
    let effects = model.choose_vault(1);
    assert_eq!(model.chosen_vault_name(), Some("home"));
    assert_eq!(model.view(now).vault.screen, VaultScreen::Locked);
    settle_vaults(&mut model, &daemon, effects, now);
    let unlock = model.unlock();
    assert_eq!(unlock, [Effect::Run(Job::Unlock)]);
    assert_eq!(model.job_vault(&Job::Unlock).as_deref(), Some("home"));
    settle_vaults(&mut model, &daemon, unlock, now);
    assert!(
        daemon.requests().contains(&(Some("home".into()), Request::VaultUnlock)),
        "(unlock of home): expected the request named home | received: {:?}",
        daemon.requests()
    );
    assert_eq!(model.view(now).vault.screen, VaultScreen::Unlocked);
    assert_eq!(entries(&model, now), [("work".into(), true, false), ("home".into(), true, true),]);
    // Its items are home's: the vault fixture's, which work's database lacks.
    model.set_query("GitHub");
    assert!(
        listed(&model).contains(&("home".into(), "GitHub".into())),
        "(home's items): expected GitHub | received: {:?}",
        listed(&model)
    );
}

#[test]
fn the_search_finds_items_in_every_unlocked_vault_and_marks_their_vault() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    assert_eq!(model.chosen_vault_name(), Some("work"));
    assert!(
        daemon.requests().iter().any(|(vault, request)| vault.as_deref() == Some("home")
            && matches!(request, Request::VaultItems { .. })),
        "(home unlocked): expected its items read for the search | received: {:?}",
        daemon.requests()
    );
    // Without words typed, the list is the chosen vault's alone.
    assert!(listed(&model).iter().all(|(vault, _)| vault == "work"));
    assert!(!model.view(now).vault.marks_vaults);

    model.set_query("GitHub");
    let found = listed(&model);
    assert!(
        found.contains(&("home".to_owned(), "GitHub".to_owned()))
            && found.iter().all(|(vault, _)| vault == "home"),
        "(search GitHub from work): expected home's matches, marked home | received: {found:?}"
    );
    assert!(model.view(now).vault.marks_vaults, "(search across vaults): expected rows marked");
    model.set_query("Payroll");
    assert_eq!(listed(&model), [("work".to_owned(), "Payroll portal".to_owned())]);
}

/// Regression: matches of two vaults were counted against one, as in "2 of 1 item".
#[test]
fn a_search_across_vaults_counts_against_the_items_it_searched() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    let own = model.view(now).vault.item_count;

    model.set_query("GitHub");
    let all = model.listed_items().count();
    let view = model.view(now).vault;
    assert!(all > own, "(two unlocked vaults): expected more items than one's | received: {all}");
    assert_eq!(
        (view.item_count, view.vault_item_count),
        (all, own),
        "(search across vaults): expected the count over every searched item and the sidebar's \
         over the chosen vault"
    );
    assert!(view.visible_count <= view.item_count);

    model.set_query("");
    assert_eq!(model.view(now).vault.item_count, own);
}

#[test]
fn a_locked_vault_is_never_searched() {
    let daemon = work_and_home();
    let (mut model, _) = polled_model(&daemon);
    model.set_query("GitHub");
    assert!(listed(&model).is_empty(), "(home locked): expected none of its items found");
    assert!(
        !daemon.requests().iter().any(|(vault, _)| vault.as_deref() == Some("home")),
        "(home locked): expected nothing asked of it | received: {:?}",
        daemon.requests()
    );
}

#[test]
fn selecting_a_result_of_another_vault_chooses_that_vault_and_keeps_the_search() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    model.set_query("GitHub");
    let effects = model.select_visible(0);
    assert_eq!(model.chosen_vault_name(), Some("home"));
    settle_vaults(&mut model, &daemon, effects, now);
    let view = model.view(now).vault;
    assert_eq!(view.search, "GitHub", "(result of home): expected the search kept");
    assert_eq!(view.detail.map(|detail| detail.name), Some("GitHub".into()));
    // Work stays searchable from home.
    model.set_query("Payroll");
    assert_eq!(listed(&model), [("work".to_owned(), "Payroll portal".to_owned())]);
}

#[test]
fn an_item_action_goes_to_the_vault_of_the_item() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    model.set_query("GitHub");
    let effects = model.select_visible(0);
    settle_vaults(&mut model, &daemon, effects, now);
    let trash = model.trash_selected();
    assert!(
        matches!(trash.as_slice(), [Effect::Run(Job::WriteItem { .. })]),
        "(trash of home's GitHub): expected a write | received: {trash:?}"
    );
    settle_vaults(&mut model, &daemon, trash, now);
    let trashed: Vec<_> = daemon
        .requests()
        .into_iter()
        .filter(|(_, request)| matches!(request, Request::VaultTrash { .. }))
        .map(|(vault, _)| vault)
        .collect();
    assert_eq!(trashed, [Some("home".to_owned())], "(trash): expected it sent to home");
}

#[test]
fn lock_all_locks_every_vault_with_one_request() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    assert!(model.tray_view().anything_unlocked);
    let effects = model.lock_everything();
    assert!(
        effects.contains(&Effect::Run(Job::LockVaults)),
        "(lock all beside several vaults): expected one lock of every vault | received: \
         {effects:?}"
    );
    assert_eq!(model.job_vault(&Job::LockVaults), None, "(lock all): expected no vault named");
    settle_vaults(&mut model, &daemon, effects, now);
    assert_eq!(
        entries(&model, now),
        [("work".into(), false, true), ("home".into(), false, false),]
    );
    assert!(!model.tray_view().anything_unlocked);
}

#[test]
fn the_tray_counts_the_unlocked_vaults() {
    let daemon = work_and_home();
    let (model, _) = polled_model(&daemon);
    assert!(
        model.tray_view().status.starts_with("1 of 2 vaults unlocked"),
        "(tray beside two vaults): expected the vaults counted | received: {:?}",
        model.tray_view().status
    );
}

#[test]
fn a_change_named_for_another_vault_reads_its_items_again() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    let reads_of = |daemon: &SeveralVaultsDaemon, name: &str| {
        daemon
            .requests()
            .iter()
            .filter(|(vault, request)| {
                vault.as_deref() == Some(name) && matches!(request, Request::VaultItems { .. })
            })
            .count()
    };
    let reads_of_home = |daemon: &SeveralVaultsDaemon| reads_of(daemon, "home");
    let reads_of_work_before = reads_of(&daemon, "work");
    let before = reads_of_home(&daemon);
    let replaced = DaemonEvent::Vault { change: VaultChange::Replaced, vault: Some("home".into()) };
    let effects = model.apply(Event::Changed(replaced), now);
    assert_eq!(effects, [Effect::PollNow]);
    settle_vaults(&mut model, &daemon, effects, now);
    assert_eq!(reads_of_home(&daemon), before + 1, "(home replaced): expected one read again");
    // Work's items, on screen, were not read again for it.
    assert_eq!(
        reads_of(&daemon, "work"),
        reads_of_work_before,
        "(home replaced): expected work's items left as they were"
    );
}

#[test]
fn another_vaults_items_that_could_not_be_read_again_are_asked_for_at_the_next_poll() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    let replaced = DaemonEvent::Vault { change: VaultChange::Replaced, vault: Some("home".into()) };
    model.apply(Event::Changed(replaced), now);
    let read_home = Effect::RunInVault { vault: "home".into(), job: Job::FetchItems };
    let effects = model.apply(poll_once(&daemon), now);
    assert!(effects == [read_home.clone()], "(home replaced): received: {effects:?}");

    let lost = Err(DaemonError::Failed("(items): the agent went away".to_owned()));
    let failed =
        Event::Finished { vault: Some("home".into()), job: Job::FetchItems, outcome: lost };
    assert_eq!(model.apply(failed, now), [], "(failed read): expected the retry left to the poll");

    let effects = model.apply(poll_once(&daemon), now);
    assert_eq!(effects, [read_home], "(poll after the failure): received: {effects:?}");
}

/// Any vault may have changed while the window heard nothing.
#[test]
fn a_subscription_that_opens_again_reads_the_items_of_every_vault_again() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    model.apply(Event::Watching { window: false }, now);
    model.apply(Event::WatchEnded, now);
    model.apply(Event::Watching { window: false }, now);

    let effects = model.apply(poll_once(&daemon), now);

    let chosen = Effect::Run(Job::FetchItems);
    let other = Effect::RunInVault { vault: "home".into(), job: Job::FetchItems };
    for read in [chosen, other] {
        assert!(effects.contains(&read), "(poll): expected {read:?} | received: {effects:?}");
    }
}

#[test]
fn a_vault_that_locks_leaves_the_search() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    model.set_query("GitHub");
    assert!(!listed(&model).is_empty(), "(home unlocked): expected its GitHub found");
    daemon.call_in_vault("home", &Request::VaultLock).unwrap();
    let effects = model.apply(poll_once(&daemon), now);
    settle_vaults(&mut model, &daemon, effects, now);
    assert!(listed(&model).is_empty(), "(home locked): expected its items gone from the search");
}

/// `work`, a locked database, then `home`, the unlocked vault of the `vault` fixture.
fn locked_work_and_unlocked_home() -> SeveralVaultsDaemon {
    SeveralVaultsDaemon::new(vec![
        ("work".into(), quick_fixture("keepass-locked")),
        ("home".into(), quick_fixture("vault")),
    ])
    .unwrap_or_else(|message| panic!("{message}"))
}

#[test]
fn lock_all_reaches_every_vault_while_an_unlock_dialog_waits() {
    let daemon = locked_work_and_unlocked_home();
    let (mut model, now) = polled_model(&daemon);
    assert_eq!(model.chosen_vault_name(), Some("work"));
    let unlock = model.unlock();
    assert_eq!(unlock, [Effect::Run(Job::Unlock)], "(work locked): expected its unlock to start");
    let effects = model.lock_everything();
    assert!(
        effects.contains(&Effect::Run(Job::LockVaults)),
        "(lock all while work's unlock dialog waits): expected the lock of every vault | \
         received: {effects:?}"
    );
    settle_vaults(&mut model, &daemon, effects, now);
    assert_eq!(
        model.view(now).vault.busy,
        Some(VaultAction::Unlock),
        "(after lock all): expected work's unlock still waiting for its dialog"
    );
    assert_eq!(
        entries(&model, now),
        [("work".into(), false, true), ("home".into(), false, false),]
    );
}

/// The notice line says why the vault was not switched.
fn assert_refused_for_the_form(model: &AppModel, now: Instant, asked_by: &str) {
    let notice = model.view(now).vault.notice;
    assert_eq!(
        notice,
        Some((
            Tone::Caution,
            "Save or cancel the open form first, then choose another vault.".to_owned()
        )),
        "({asked_by}, form open): expected the notice to say why no vault was chosen"
    );
}

#[test]
fn another_vault_is_not_chosen_over_an_open_form() {
    let daemon = work_and_home();
    let (mut model, now) = polled_model(&daemon);
    model.open_new_login();
    assert!(model.view(now).vault.editor.is_some(), "(new login): expected the form open");
    model.choose_vault(1);
    assert_eq!(model.chosen_vault_name(), Some("work"), "(form open): expected work kept");
    assert!(model.view(now).vault.editor.is_some(), "(form open): expected the draft kept");
    assert_refused_for_the_form(&model, now, "sidebar");

    // Arrowing into a row of another vault is refused the same way.
    let daemon_with_home = work_and_home();
    daemon_with_home.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut searching, now) = polled_model(&daemon_with_home);
    searching.set_query("GitHub");
    searching.open_new_login();
    let effects = searching.select_visible(0);
    assert!(
        effects.is_empty(),
        "(row of home, form open): expected nothing sent | received: {effects:?}"
    );
    assert_eq!(
        searching.chosen_vault_name(),
        Some("work"),
        "(row of home, form open): expected work kept"
    );
    assert_refused_for_the_form(&searching, now, "row of another vault");

    let (mut model, now) = polled_model(&daemon);
    model.select_section(Section::SshKeys);
    model.open_key_creator();
    assert!(model.view(now).keys.creator.is_some(), "(new key): expected the form open");
    model.choose_vault(1);
    assert_eq!(model.chosen_vault_name(), Some("work"), "(new key form open): expected work kept");
    assert!(model.view(now).keys.creator.is_some(), "(new key form open): expected it kept");
    assert_refused_for_the_form(&model, now, "new key form");
}

#[test]
fn the_arrows_reach_every_row_of_a_search_across_vaults_in_a_fixed_order() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    model.set_query("o");
    let order = listed(&model);
    assert!(
        order.iter().any(|(vault, _)| vault == "work")
            && order.iter().any(|(vault, _)| vault == "home"),
        "(search \"o\"): expected rows of both vaults | received: {order:?}"
    );
    let effects = model.select_visible(0);
    settle_vaults(&mut model, &daemon, effects, now);
    for step in 1..order.len() {
        let effects = model.move_selection(1);
        settle_vaults(&mut model, &daemon, effects, now);
        let (vault, name) = &order[step];
        assert_eq!(
            (model.chosen_vault_name(), model.view(now).vault.detail.map(|detail| detail.name)),
            (Some(vault.as_str()), Some(name.clone())),
            "(Down, step {step}): expected row {step} of {order:?} selected"
        );
        assert_eq!(listed(&model), order, "(Down, step {step}): expected the order kept");
    }
}

#[test]
fn typing_beside_a_locked_vault_searches_the_unlocked_ones() {
    let daemon = locked_work_and_unlocked_home();
    let (mut model, now) = polled_model(&daemon);
    assert!(
        model.view(now).vault.search_elsewhere,
        "(work locked, home unlocked): expected search offered"
    );
    let effects = model.search_elsewhere("GitHub");
    settle_vaults(&mut model, &daemon, effects, now);
    assert_eq!(model.chosen_vault_name(), Some("home"));
    assert_eq!(model.view(now).vault.search, "GitHub");
    assert!(listed(&model).contains(&("home".to_owned(), "GitHub".to_owned())));
    assert!(
        !daemon.requests().iter().any(|(vault, request)| vault.as_deref() == Some("work")
            && matches!(request, Request::VaultItems { .. } | Request::VaultUnlock)),
        "(work locked): expected it neither read nor unlocked | received: {:?}",
        daemon.requests()
    );
}

/// Work's items on screen, home unlocked and read; then home is chosen.
fn switched_to_home() -> (SeveralVaultsDaemon, AppModel, Instant) {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    let effects = model.choose_vault(1);
    settle_vaults(&mut model, &daemon, effects, now);
    assert_eq!(model.chosen_vault_name(), Some("home"));
    (daemon, model, now)
}

#[test]
fn another_vaults_unchanged_items_keep_the_listing() {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    let listed = model.listing_generation();
    let outcome =
        daemon.call_in_vault("home", &Request::VaultItems { search: None, prompt: false });
    let event = Event::Finished { vault: Some("home".into()), job: Job::FetchItems, outcome };
    model.apply(event, now);
    let again = model.listing_generation();
    assert_eq!(again, listed, "(home's items read again): expected the listing kept");
}

#[test]
fn late_answers_for_the_vault_left_leave_the_vault_shown_alone() {
    let (daemon, mut model, now) = switched_to_home();
    let shown = model.view(now).vault;
    let work_items =
        daemon.call_in_vault("work", &Request::VaultItems { search: None, prompt: false });
    let late = [
        (Job::FetchItems, work_items),
        (
            Job::FetchTrash,
            Job::FetchTrash.request().and_then(|request| daemon.call_in_vault("work", &request)),
        ),
        (Job::FetchQuickUnlock, daemon.call_in_vault("work", &Request::VaultQuickUnlockStatus)),
    ];
    for (job, outcome) in late {
        let what = format!("{job:?}");
        model.apply(Event::Finished { vault: Some("work".into()), job, outcome }, now);
        let view = model.view(now).vault;
        assert_eq!(
            (view.screen, view.item_count, &view.quick_unlock, view.trash_shown),
            (shown.screen, shown.item_count, &shown.quick_unlock, shown.trash_shown),
            "(late {what} of work): expected home's screen unchanged"
        );
    }
}

#[test]
fn a_late_field_of_the_vault_left_neither_shows_nor_ends_the_shown_vault_s_request() {
    for purpose in [FieldPurpose::Reveal, FieldPurpose::Copy] {
        let daemon = work_and_home();
        daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
        let (mut model, now) = polled_model(&daemon);
        model.set_query("Intranet");
        let asked = model.field_action(1, purpose, now);
        let Some(Effect::Run(work_job @ Job::GetField { .. })) = asked.first().cloned() else {
            panic!("(work's Intranet, {purpose:?}): expected a field asked | received: {asked:?}");
        };
        model.set_query("");
        let effects = model.choose_vault(1);
        settle_vaults(&mut model, &daemon, effects, now);
        model.set_query("GitHub");
        let home_asked = model.field_action(1, purpose, now);
        assert!(
            matches!(home_asked.as_slice(), [Effect::Run(Job::GetField { .. }), ..]),
            "(home's GitHub, {purpose:?}): expected a field asked | received: {home_asked:?}"
        );
        let before = model.view(now).vault.detail;
        let outcome = work_job.request().and_then(|request| daemon.call_in_vault("work", &request));
        model.apply(Event::Finished { vault: Some("work".into()), job: work_job, outcome }, now);
        assert_eq!(
            model.view(now).vault.detail,
            before,
            "(late field of work, {purpose:?}): expected home's item unchanged"
        );
        // Home's request is still the one in flight: a second waits for it.
        let second = model.field_action(1, purpose, now);
        assert!(
            second.is_empty(),
            "(home's field still asked, {purpose:?}): expected no second request | received: \
             {second:?}"
        );
        // Home's own answer still lands.
        let Some(Effect::Run(home_job)) = home_asked.first().cloned() else { unreachable!() };
        let outcome = home_job.request().and_then(|request| daemon.call_in_vault("home", &request));
        model.apply(Event::Finished { vault: Some("home".into()), job: home_job, outcome }, now);
        if purpose == FieldPurpose::Reveal {
            assert_ne!(
                model.view(now).vault.detail,
                before,
                "(home's field after work's late answer): expected it revealed"
            );
        }
    }
}

#[test]
fn the_new_key_form_names_the_vault_the_key_goes_to() {
    let daemon = locked_work_and_unlocked_home();
    let (mut model, now) = polled_model(&daemon);
    let blocked = model.view(now).keys.create_blocked;
    assert!(
        blocked.contains("work"),
        "(work locked): expected the block to name work | received: {blocked:?}"
    );
    let effects = model.choose_vault(1);
    settle_vaults(&mut model, &daemon, effects, now);
    model.select_section(Section::SshKeys);
    model.open_key_creator();
    let summary = model.view(now).keys.creator.map(|creator| creator.summary).unwrap_or_default();
    assert!(
        summary.ends_with("It goes to the vault home."),
        "(new key beside several vaults): expected home named | received: {summary:?}"
    );
}

/// Work and home, both unlocked, work chosen with its first item selected.
fn both_unlocked_with_a_selection() -> (SeveralVaultsDaemon, AppModel, Instant) {
    let daemon = work_and_home();
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    let effects = model.select_visible(0);
    settle_vaults(&mut model, &daemon, effects, now);
    (daemon, model, now)
}

#[test]
fn move_to_offers_the_other_unlocked_vaults_and_never_a_locked_one() {
    let daemon = work_and_home();
    let (mut model, now) = polled_model(&daemon);
    let effects = model.select_visible(0);
    settle_vaults(&mut model, &daemon, effects, now);
    assert!(
        model.view(now).vault.writes.move_targets.is_empty(),
        "(home locked): expected no Move to | received: {:?}",
        model.view(now).vault.writes.move_targets
    );
    assert!(model.move_selected_to("home").is_empty(), "(home locked): expected nothing sent");

    let (_daemon, model, now) = both_unlocked_with_a_selection();
    assert_eq!(model.view(now).vault.writes.move_targets, ["home"]);
    // One vault offers nothing to move to.
    let one = quick_fixture("vault");
    let (mut alone, _, now) = new_model();
    alone.apply(poll_once(&one), now);
    assert!(alone.move_targets().is_empty(), "(one vault): expected no Move to");
}

#[test]
fn a_move_names_both_vaults_and_takes_the_item_off_the_list() {
    let (daemon, mut model, now) = both_unlocked_with_a_selection();
    let selected = model.view(now).vault.detail.map(|detail| detail.name).unwrap_or_default();
    let effects = model.move_selected_to("home");
    assert!(
        matches!(
            effects.as_slice(),
            [Effect::Run(Job::WriteItem { what: ItemWrite::MoveTo { to, .. }, .. })] if to == "home"
        ),
        "(move): expected one write to home | received: {effects:?}"
    );
    assert!(model.view(now).vault.writes.waiting, "(move): expected the wait for the dialog");
    assert!(
        model.view(now).vault.writes.wait_text.contains("home"),
        "(wait line): expected the target named | received: {}",
        model.view(now).vault.writes.wait_text
    );
    settle_vaults(&mut model, &daemon, effects, now);
    assert!(
        daemon.requests().iter().any(|(vault, request)| vault.as_deref() == Some("work")
            && matches!(request, Request::VaultMove { to, .. } if to == "home")),
        "(move): expected vault-move sent to work | received: {:?}",
        daemon.requests()
    );
    let notice = model.view(now).vault.notice.map(|(_, text)| text).unwrap_or_default();
    assert!(
        notice.contains(&selected)
            && notice.contains("to home")
            && (notice.contains("of work") || notice.contains("in work")),
        "(notice): expected the item, the target and the source named | received: {notice}"
    );
    assert!(
        !listed(&model).iter().any(|(vault, name)| vault == "work" && *name == selected),
        "(work after the move): expected {selected} gone | received: {:?}",
        listed(&model)
    );
}

#[test]
fn a_move_withdrawn_names_the_target_and_not_the_trash() {
    let (_daemon, mut model, now) = both_unlocked_with_a_selection();
    model.move_selected_to("home");
    assert!(model.view(now).vault.writes.waiting, "(move asked): expected the wait for the dialog");
    let withdrawn = model.withdraw_write();
    assert!(
        matches!(withdrawn.as_slice(), [Effect::Withdraw(_)]),
        "(withdraw): expected one withdrawal | received: {withdrawn:?}"
    );
    let view = model.view(now).vault;
    assert_eq!(
        view.notice,
        Some((
            Tone::Neutral,
            "Withdrawn: nothing moved to home; the item stays in its vault.".into()
        )),
        "(withdrawn move): expected the target named, no trash and no delete"
    );
    assert!(!view.writes.waiting, "(withdrawn move): expected the wait over");
}

#[test]
fn a_move_withdrawn_reads_in_portuguese_with_the_target_named() {
    let render = |language| {
        chaveiro_i18n::with_language(language, || {
            let (_daemon, mut model, now) = both_unlocked_with_a_selection();
            model.move_selected_to("home");
            model.withdraw_write();
            model.view(now).vault.notice.map(|(_, text)| text).unwrap_or_default()
        })
    };
    assert_eq!(
        render(chaveiro_i18n::Language::BrazilianPortuguese),
        "Retirado: nada foi movido para home; o item continua no cofre de origem.",
        "(withdrawn move, Portuguese)"
    );
}

/// A move out of a vault with no recycle bin, which the window words as a delete for a
/// plain removal: a withdrawn move still reads as a move.
#[test]
fn a_move_withdrawn_out_of_a_vault_with_no_recycle_bin_does_not_say_deleted() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass");
    let work = FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        scenario.sync_ms = 0;
        scenario.trash_deletes_for_good = true;
    })
    .unwrap_or_else(|message| panic!("{message}"));
    let daemon = SeveralVaultsDaemon::new(vec![
        ("work".into(), work),
        ("home".into(), quick_fixture("locked")),
    ])
    .unwrap_or_else(|message| panic!("{message}"));
    daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
    let (mut model, now) = polled_model(&daemon);
    let effects = model.select_visible(0);
    settle_vaults(&mut model, &daemon, effects, now);
    assert!(
        model.view(now).vault.writes.deletes_for_good,
        "(status of work): expected a vault that deletes for good"
    );

    model.move_selected_to("home");
    model.withdraw_write();
    assert_eq!(
        model.view(now).vault.notice,
        Some((
            Tone::Neutral,
            "Withdrawn: nothing moved to home; the item stays in its vault.".into()
        )),
        "(withdrawn move, no recycle bin): expected the move worded, not a delete"
    );
}

#[test]
fn a_move_left_in_both_vaults_says_so_and_a_refusal_says_why() {
    let cases = [
        ("source-not-removed", "in both vaults", Tone::Danger),
        ("source-changed", "in both vaults", Tone::Danger),
        ("source-gone", "in the other vault only now", Tone::Caution),
        ("read-back-mismatch", "did not read back", Tone::Danger),
        ("not-carried", "nothing changed", Tone::Caution),
        ("move-in-progress", "nothing changed", Tone::Caution),
    ];
    for (reason, expected, tone) in cases {
        let (_daemon, mut model, now) = both_unlocked_with_a_selection();
        let effects = model.move_selected_to("home");
        let [Effect::Run(job)] = effects.as_slice() else {
            panic!("({reason}): expected one job | received: {effects:?}");
        };
        let message = format!("(vault move \"x\"): the agent's words for {reason}");
        let refusal = ControlError::new(ErrorCode::Failed, message.clone()).with_reason(reason);
        let outcome = Err(DaemonError::Refused(refusal));
        model.apply(Event::Finished { vault: Some("work".into()), job: job.clone(), outcome }, now);
        let (shown_tone, text) = model.view(now).vault.notice.unwrap_or_else(|| {
            panic!("({reason}): expected a notice");
        });
        assert!(
            text.contains(expected) && text.contains(&message),
            "({reason}): expected {expected:?} and the agent's message | received: {text}"
        );
        assert_eq!(shown_tone, tone, "({reason})");
        assert!(!model.view(now).vault.writes.waiting, "({reason}): expected the wait over");
    }
}

#[test]
fn a_move_that_fails_at_the_target_names_it_and_says_what_to_do_there() {
    let locked = ControlError::new(ErrorCode::VaultLocked, "(vault home): locked".to_owned())
        .with_reason("vault-locked");
    let unanswered = ControlError::new(ErrorCode::Failed, "(vault move): no answer".to_owned())
        .with_reason("target-unanswered");
    // A vault that did not answer before the copy was written: nothing can be in the target.
    let unavailable = ControlError::new(ErrorCode::Failed, "(vault move): no list".to_owned())
        .with_reason("unavailable");
    let cases = [
        (
            "target locked",
            DaemonError::Refused(locked),
            Tone::Caution,
            "home or the item's own vault is locked",
        ),
        (
            "target unanswered",
            DaemonError::Refused(unanswered),
            Tone::Danger,
            "home did not answer the write of the copy. The copy may be there even so",
        ),
        (
            "unavailable before the write",
            DaemonError::Refused(unavailable),
            Tone::Danger,
            "the server did not answer",
        ),
        (
            "answer lost",
            DaemonError::NoAnswer("(vault-move): no answer within 30 s".to_owned()),
            Tone::Danger,
            "The other vault, home, may hold a copy even so: sync it",
        ),
        // The connection broke once the request may have gone out.
        (
            "connection broke",
            DaemonError::Failed("(control response): the daemon closed the connection".into()),
            Tone::Danger,
            "The other vault, home, may hold a copy even so: sync it",
        ),
        // Nothing reached the agent, so nothing can be in home.
        (
            "agent not running",
            DaemonError::NotRunning { endpoint: "the agent's pipe".into() },
            Tone::Danger,
            "the agent is not running",
        ),
        (
            "request not sent",
            DaemonError::NotSent(
                "(control endpoint): expected to connect | received: denied".into(),
            ),
            Tone::Danger,
            "expected to connect",
        ),
    ];
    let warns_of_no_copy =
        ["unavailable before the write", "target locked", "agent not running", "request not sent"];
    for (case, error, tone, expected) in cases {
        let (_daemon, mut model, now) = both_unlocked_with_a_selection();
        let effects = model.move_selected_to("home");
        let [Effect::Run(job)] = effects.as_slice() else {
            panic!("({case}): expected one job | received: {effects:?}");
        };
        let outcome = Err(error);
        model.apply(Event::Finished { vault: Some("work".into()), job: job.clone(), outcome }, now);
        let (shown_tone, text) =
            model.view(now).vault.notice.unwrap_or_else(|| panic!("({case}): expected a notice"));
        assert!(text.contains(expected), "({case}): expected {expected:?} | received: {text}");
        assert_eq!(shown_tone, tone, "({case})");
        // Only a failure at or after the write of the copy may point the user at the target.
        let names_a_copy = text.contains("copy");
        assert_eq!(
            names_a_copy,
            !warns_of_no_copy.contains(&case),
            "({case}): expected a copy in home mentioned only when one may be there | received: \
             {text}"
        );
    }
}
