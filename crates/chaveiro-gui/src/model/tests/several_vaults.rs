// SPDX-License-Identifier: GPL-3.0-or-later

//! An agent that serves several vaults: the sidebar lists them, each request about a vault
//! names the chosen one, the search reads every unlocked vault and marks each result with
//! its vault, and "Lock all" locks them all. With one vault nothing of this shows.

use crate::fixture::several_vaults::SeveralVaultsDaemon;
use crate::view::VaultEntryView;

use super::*;

/// The fixture `name` with dialogs answered at once.
fn quick_fixture(name: &str) -> FixtureDaemon {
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
fn settle_vaults(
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
fn polled_model(daemon: &SeveralVaultsDaemon) -> (AppModel, Instant) {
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
fn listed(model: &AppModel) -> Vec<(String, String)> {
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
    let reads_of_home = |daemon: &SeveralVaultsDaemon| {
        daemon
            .requests()
            .iter()
            .filter(|(vault, request)| {
                vault.as_deref() == Some("home") && matches!(request, Request::VaultItems { .. })
            })
            .count()
    };
    let before = reads_of_home(&daemon);
    let replaced = DaemonEvent::Vault { change: VaultChange::Replaced, vault: Some("home".into()) };
    let effects = model.apply(Event::Changed(replaced), now);
    assert_eq!(effects, [Effect::PollNow]);
    settle_vaults(&mut model, &daemon, effects, now);
    assert_eq!(reads_of_home(&daemon), before + 1, "(home replaced): expected one read again");
    // Work's items, on screen, were not read again for it.
    assert!(model.view(now).vault.screen == VaultScreen::Unlocked);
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
