// SPDX-License-Identifier: GPL-3.0-or-later

//! Merging the selected item into an item of another vault: when the choice is offered,
//! what the picker lists, how the comparison is read and settled, what is sent, and what the
//! window says when the agent refuses. The panel shows names and words, never a value.

use chaveiro_proto::{SecretText, VaultLogin, VaultMergeKeep, VaultMergePick};

use super::several_vaults::{listed, polled_model, quick_fixture, settle_vaults};
use super::*;
use crate::fixture::several_vaults::SeveralVaultsDaemon;
use crate::view::MergeView;

/// The password of the Intranet login of `work` (see the `keepass` fixture), which must
/// never reach a view.
const WORK_PASSWORD: &str = "kp-intranet-Zr4!mQ8w";
/// The password of the Intranet login this module gives `home`.
const HOME_PASSWORD: &str = "home-intranet-password";

/// `work`, the `keepass` database, and `home`, the `vault` fixture with an Intranet login of
/// its own: the user name and the notes as in `work`, another password and address, and no
/// TOTP seed. `adjust` changes the scenario of `work`, whose status the window reads.
fn intranet_in_both(adjust: impl FnOnce(&mut Scenario)) -> SeveralVaultsDaemon {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass");
    let work = FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        scenario.sync_ms = 0;
        adjust(scenario);
    })
    .unwrap_or_else(|message| panic!("{message}"));
    let home = quick_fixture("vault")
        .holding_login(VaultLogin {
            name: "Intranet".into(),
            username: Some("ana.souza".into()),
            password: Some(SecretText::new(HOME_PASSWORD.to_owned())),
            notes: Some(SecretText::new("Same account as the VPN.".to_owned())),
            uris: vec!["https://intranet.home.example".into()],
            ..VaultLogin::default()
        })
        .unwrap_or_else(|message| panic!("{message}"));
    SeveralVaultsDaemon::new(vec![("work".into(), work), ("home".into(), home)])
        .unwrap_or_else(|message| panic!("{message}"))
}

/// A model over `daemon` with the item `name` of `work` selected.
fn with_selected(daemon: &SeveralVaultsDaemon, name: &str) -> (AppModel, Instant) {
    let (mut model, now) = polled_model(daemon);
    let position = listed(&model)
        .iter()
        .position(|(vault, item)| vault == "work" && item == name)
        .unwrap_or_else(|| {
            panic!("(work): expected {name:?} listed | received: {:?}", listed(&model))
        });
    let effects = model.select_visible(position);
    settle_vaults(&mut model, daemon, effects, now);
    (model, now)
}

fn merge_view(model: &AppModel, now: Instant) -> MergeView {
    model.view(now).vault.merge
}

/// The job the one effect of `effects` runs.
fn the_job(effects: &[Effect]) -> Job {
    match effects {
        [Effect::Run(job)] => job.clone(),
        other => panic!("(effects): expected one job | received: {other:?}"),
    }
}

/// The field names of the comparison shown, with whether each takes a pick.
fn rows_of(view: &MergeView) -> Vec<(&str, bool)> {
    view.rows.iter().map(|row| (row.field.as_str(), row.conflict)).collect()
}

/// A refusal of a move with `reason`, as the agent words it.
fn refused(reason: &str) -> DaemonError {
    DaemonError::Refused(
        ControlError::new(
            ErrorCode::Failed,
            format!("(vault move): the agent's words for {reason}"),
        )
        .with_reason(reason),
    )
}

#[test]
fn the_picker_lists_the_logins_of_the_target_vault_with_the_one_of_the_same_name_selected() {
    let daemon = intranet_in_both(|_| {});
    let (mut model, now) = with_selected(&daemon, "Intranet");
    assert!(
        model.view(now).vault.merge.offered,
        "(login, two unlocked vaults, agent that compares): expected \"Into an item…\" offered"
    );
    assert!(
        model.open_merge("home").is_empty(),
        "(open): expected no read: home's items are known"
    );
    let view = merge_view(&model, now);
    assert!(view.open && !view.comparing && !view.loading, "(opened) {view:?}");
    assert_eq!(view.to, "home");
    assert_eq!(view.item_name, "Intranet");
    assert_eq!(
        (view.candidates[0].name.as_str(), view.selected),
        ("Intranet", Some(0)),
        "(picker): expected the item of the same name first and selected"
    );
    let Ok(Response::VaultItems { items }) =
        daemon.call_in_vault("home", &Request::VaultItems { search: None, prompt: false })
    else {
        panic!("(home items): expected the list");
    };
    let logins = items.iter().filter(|item| item.item_type == VaultItemType::Login).count();
    assert_eq!(
        view.candidates.len(),
        logins,
        "(picker): expected every login of home and nothing else | received: {:?}",
        view.candidates
    );
    assert!(view.candidates.iter().all(|candidate| candidate.name != "Wi-Fi at home"));
}

#[test]
fn an_item_with_no_namesake_opens_with_nothing_selected_and_compares_once_one_is() {
    let daemon = intranet_in_both(|_| {});
    let (mut model, now) = with_selected(&daemon, "Payroll portal");
    model.open_merge("home");
    let view = merge_view(&model, now);
    assert_eq!(view.selected, None, "(no login of that name in home): expected no selection");
    assert!(!view.can_compare, "(nothing selected): expected the comparison off");
    assert!(model.compare_merge().is_empty(), "(nothing selected): expected nothing read");
    model.select_merge_target(2);
    let view = merge_view(&model, now);
    assert_eq!(view.selected, Some(2));
    assert!(view.can_compare);
    let Job::FetchMergePreview { to, into, .. } = the_job(&model.compare_merge()) else {
        panic!("(compare): expected the read of the comparison");
    };
    assert_eq!(to, "home");
    assert!(!into.is_empty(), "(compare): expected the selected item named");
}

#[test]
fn merge_stays_off_until_every_conflict_has_a_pick_and_sends_the_picks_exactly() {
    let daemon = intranet_in_both(|_| {});
    let (mut model, now) = with_selected(&daemon, "Intranet");
    model.open_merge("home");
    let read = model.compare_merge();
    let Job::FetchMergePreview { item_id, to, into } = the_job(&read) else {
        panic!("(compare): expected the read of the comparison | received: {read:?}");
    };
    assert_eq!(to, "home");
    assert!(merge_view(&model, now).loading, "(reading): expected the wait for the comparison");
    settle_vaults(&mut model, &daemon, read, now);
    let view = merge_view(&model, now);
    assert_eq!(
        rows_of(&view),
        [
            ("User name", false),
            ("Password", true),
            ("One-time password (TOTP)", false),
            ("Notes", false),
            ("URL 1", false),
            ("URL 2", false),
        ],
        "(comparison of the two Intranet logins): expected each field, the password alone in conflict"
    );
    assert_eq!(view.target_name, "Intranet");
    assert!(!view.can_merge, "(no pick): expected Merge off | {view:?}");
    assert!(model.merge_selected().is_empty(), "(no pick): expected nothing sent");

    model.pick_merge(1, 2);
    let view = merge_view(&model, now);
    assert!(view.can_merge, "(password picked): expected Merge on | {view:?}");
    let sent = model.merge_selected();
    let Job::WriteItem {
        what: ItemWrite::MergeInto { item_id: moved, to: sent_to, into: sent_into, picks },
        ..
    } = the_job(&sent)
    else {
        panic!("(merge): expected the write | received: {sent:?}");
    };
    assert_eq!((moved, sent_to, sent_into), (item_id, to, into));
    assert_eq!(
        picks,
        [VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Both }],
        "(picks sent): expected exactly the one made"
    );
    let waiting = model.view(now).vault.writes;
    assert!(
        waiting.waiting && waiting.wait_text.contains("merge Intranet into Intranet in home"),
        "(wait line): expected the merge and its target named | received: {}",
        waiting.wait_text
    );
    assert!(!merge_view(&model, now).can_merge, "(dialog up): expected no second merge");

    settle_vaults(&mut model, &daemon, sent, now);
    assert!(!merge_view(&model, now).open, "(merged): expected the panel closed");
    let notice = model.view(now).vault.notice.map(|(_, text)| text).unwrap_or_default();
    assert!(
        notice.contains("Merged Intranet into Intranet in home")
            && notice.contains("trash of work"),
        "(notice): expected the item, its target and the original named | received: {notice}"
    );
    assert!(
        !listed(&model).iter().any(|(vault, name)| vault == "work" && name == "Intranet"),
        "(work after the merge): expected the original gone | received: {:?}",
        listed(&model)
    );
    let sent_to_agent = daemon.requests().into_iter().any(|(vault, request)| {
        vault.as_deref() == Some("work")
            && matches!(&request, Request::VaultMove { to, into: Some(_), picks, .. }
                if to == "home" && picks.len() == 1 && picks[0].keep == VaultMergeKeep::Both)
    });
    assert!(
        sent_to_agent,
        "(agent): expected a vault-move with into and the pick | received: {:?}",
        daemon.requests()
    );
}

#[test]
fn an_agent_without_the_comparison_offers_only_the_move_as_a_new_item() {
    let daemon = intranet_in_both(|scenario| scenario.without_merge = true);
    let (mut model, now) = with_selected(&daemon, "Intranet");
    assert_eq!(
        model.view(now).vault.writes.move_targets,
        ["home"],
        "(agent without vault-merge-preview): expected Move to kept"
    );
    assert!(!model.view(now).vault.merge.offered, "(no capability): expected no \"Into an item…\"");
    assert!(model.open_merge("home").is_empty());
    assert!(!merge_view(&model, now).open, "(no capability): expected the panel to stay shut");
    let effects = model.move_selected_to("home");
    let Job::WriteItem { what: ItemWrite::MoveTo { to, .. }, .. } = the_job(&effects) else {
        panic!("(move as a new item): expected the plain move | received: {effects:?}");
    };
    assert_eq!(to, "home");
    settle_vaults(&mut model, &daemon, effects, now);
    assert!(
        daemon.requests().iter().any(|(_, request)| matches!(
            request,
            Request::VaultMove { into: None, picks, .. } if picks.is_empty()
        )),
        "(agent): expected a vault-move with no into and no picks | received: {:?}",
        daemon.requests()
    );
}

#[test]
fn a_card_is_offered_a_merge_and_the_picker_says_when_the_vault_holds_no_card() {
    let daemon = intranet_in_both(|_| {});
    let (mut model, now) = polled_model(&daemon);
    // Search lists the items of both vaults: the card is in home.
    model.set_query("Visa");
    let position = listed(&model)
        .iter()
        .position(|(vault, name)| vault == "home" && name == "Itaú Visa")
        .unwrap_or_else(|| {
            panic!("(search Visa): expected the card of home | {:?}", listed(&model))
        });
    let effects = model.select_visible(position);
    settle_vaults(&mut model, &daemon, effects, now);
    assert!(
        model.view(now).vault.merge.offered,
        "(card, two unlocked vaults, agent that compares): expected \"Into an item…\" offered"
    );
    model.open_merge("work");
    let view = merge_view(&model, now);
    assert!(
        view.open && view.candidates.is_empty() && view.empty_text.contains("holds no cards"),
        "(card, work holds none): expected the picker to say so | received: {view:?}"
    );
}

#[test]
fn what_the_agent_refuses_is_said_in_words_naming_it_and_the_comparison_is_read_again() {
    let cases = [
        ("conflict", "changed since they were compared", true),
        ("invalid-pick", "picks do not match the fields that differ now", true),
        ("not-mergeable", "an item merges only into one of its own kind", false),
    ];
    for (reason, says, reads_again) in cases {
        let daemon = intranet_in_both(|_| {});
        let (mut model, now) = with_selected(&daemon, "Intranet");
        model.open_merge("home");
        let read = model.compare_merge();
        settle_vaults(&mut model, &daemon, read, now);
        model.pick_merge(1, 0);
        let sent = model.merge_selected();
        let job = the_job(&sent);
        let outcome = Err(refused(reason));
        let effects =
            model.apply(Event::Finished { vault: Some("work".into()), job, outcome }, now);
        let view = merge_view(&model, now);
        assert!(
            view.open && view.problem.starts_with("Not merged:") && view.problem.contains(says),
            "({reason}): expected the panel to stay and say {says:?} | received: {view:?}"
        );
        assert!(
            view.problem.contains(&format!("the agent's words for {reason}")),
            "({reason}): expected the agent's message | received: {}",
            view.problem
        );
        assert!(!model.view(now).vault.writes.waiting, "({reason}): expected the wait over");
        let reread = effects
            .iter()
            .any(|effect| matches!(effect, Effect::Run(Job::FetchMergePreview { .. })));
        assert_eq!(
            reread, reads_again,
            "({reason}): expected the comparison read again only when it is old | {effects:?}"
        );
        if reads_again {
            assert!(
                view.loading && view.rows.is_empty(),
                "({reason}): expected the old picks gone while it reads | {view:?}"
            );
        }
    }
}

#[test]
fn a_comparison_that_fails_says_why_and_a_withdrawn_merge_keeps_the_picks() {
    let daemon = intranet_in_both(|_| {});
    let (mut model, now) = with_selected(&daemon, "Intranet");
    model.open_merge("home");
    let read = model.compare_merge();
    let job = the_job(&read);
    model.apply(
        Event::Finished { vault: Some("work".into()), job, outcome: Err(refused("not-mergeable")) },
        now,
    );
    let view = merge_view(&model, now);
    assert!(
        view.problem.contains("an item merges only into one of its own kind")
            && view.rows.is_empty(),
        "(comparison refused): expected the reason and no rows | received: {view:?}"
    );
    model.back_to_merge_picker();
    assert!(!merge_view(&model, now).comparing, "(back): expected the picker");

    let read = model.compare_merge();
    settle_vaults(&mut model, &daemon, read, now);
    model.pick_merge(1, 1);
    let sent = model.merge_selected();
    assert!(!sent.is_empty());
    let effects = model.withdraw_write();
    assert!(
        matches!(effects.as_slice(), [Effect::Withdraw(_)]),
        "(withdraw): expected the request withdrawn | received: {effects:?}"
    );
    let view = merge_view(&model, now);
    assert!(
        view.open && view.comparing && view.can_merge,
        "(withdrawn): expected the panel and its picks kept | received: {view:?}"
    );
    let notice = model.view(now).vault.notice.map(|(_, text)| text).unwrap_or_default();
    assert_eq!(
        notice,
        "Withdrawn: nothing merged into Intranet in home; the item stays in its vault."
    );
}

/// A merge is a move that ends in an item of the other vault: withdrawn, it names that item
/// and its vault, not the plain move to a new item, in both languages.
#[test]
fn a_withdrawn_merge_names_the_item_it_would_have_merged_into_in_both_languages() {
    let render = |language| {
        chaveiro_i18n::with_language(language, || {
            let daemon = intranet_in_both(|_| {});
            let (mut model, now) = with_selected(&daemon, "Intranet");
            model.open_merge("home");
            let read = model.compare_merge();
            settle_vaults(&mut model, &daemon, read, now);
            model.pick_merge(1, 1);
            assert!(!model.merge_selected().is_empty(), "(merge): expected the merge sent");
            model.withdraw_write();
            model.view(now).vault.notice.map(|(_, text)| text).unwrap_or_default()
        })
    };
    assert_eq!(
        render(chaveiro_i18n::Language::English),
        "Withdrawn: nothing merged into Intranet in home; the item stays in its vault.",
        "(withdrawn merge, English)"
    );
    assert_eq!(
        render(chaveiro_i18n::Language::BrazilianPortuguese),
        "Retirado: nada foi mesclado em Intranet em home; o item continua no cofre de origem.",
        "(withdrawn merge, Portuguese)"
    );
}

#[test]
fn another_panel_or_form_takes_the_place_and_closing_forgets_the_comparison() {
    let daemon = intranet_in_both(|_| {});
    let (mut model, now) = with_selected(&daemon, "Intranet");
    model.open_merge("home");
    assert!(merge_view(&model, now).open);
    model.close_merge();
    assert!(!merge_view(&model, now).open, "(closed): expected the panel gone");
    model.open_merge("home");
    model.open_new_login();
    assert!(!merge_view(&model, now).open, "(new login form): expected it to take the place");
    model.close_form();
    // Not while another vault's item is asked for: no panel for a vault that is not offered.
    assert!(model.open_merge("elsewhere").is_empty());
    assert!(!merge_view(&model, now).open, "(unknown vault): expected the panel shut");
}

#[test]
fn no_view_of_the_panel_holds_a_password() {
    let daemon = intranet_in_both(|_| {});
    let (mut model, now) = with_selected(&daemon, "Intranet");
    model.open_merge("home");
    let picker = format!("{:?}", model.view(now).vault.merge);
    let read = model.compare_merge();
    settle_vaults(&mut model, &daemon, read, now);
    model.pick_merge(1, 0);
    let sent = model.merge_selected();
    let comparing = format!("{:?}", model.view(now).vault);
    let _ = sent;
    for (step, shown) in [("picker", picker), ("comparison", comparing)] {
        for secret in [WORK_PASSWORD, HOME_PASSWORD, "intranet-seed"] {
            assert!(
                !shown.contains(secret),
                "({step}): expected no secret in the view | received: {shown}"
            );
        }
    }
}
