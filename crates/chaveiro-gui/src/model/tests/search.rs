// SPDX-License-Identifier: GPL-3.0-or-later

//! "Search notes and fields too": offered beside a typed search, sent only on a press, and
//! its matches listed with the ones the window finds itself.

use super::*;
use crate::view::ContentSearchView;

fn listed(model: &AppModel) -> Vec<String> {
    let names: Vec<String> = model.listed_items().map(|(_, item)| item.name.clone()).collect();
    model.visible().iter().map(|index| names[*index].clone()).collect()
}

fn offered(model: &AppModel, now: Instant) -> ContentSearchView {
    model.view(now).vault.content_search
}

#[test]
fn a_press_lists_what_the_notes_hold_until_the_search_changes() {
    let daemon = fixture("vault");
    let (mut model, _, now) = unlocked_model();
    assert_eq!(offered(&model, now), ContentSearchView::Hidden, "(nothing typed)");

    model.set_query("3f9a");
    assert!(listed(&model).is_empty(), "(typing): expected no note read");
    assert_eq!(offered(&model, now), ContentSearchView::Offered);
    let effects = model.search_content();
    let [Effect::Run(job @ Job::SearchContent { .. })] = effects.as_slice() else {
        panic!("(press): expected one search | received: {effects:?}");
    };
    assert_eq!(offered(&model, now), ContentSearchView::Waiting);
    assert!(model.search_content().is_empty(), "(pressed twice): expected one question");
    answer(&mut model, &daemon, job, now);

    assert_eq!(listed(&model), ["Recovery codes: GitHub"]);
    assert_eq!(offered(&model, now), ContentSearchView::Hidden);
    model.set_query("3f9a-");
    assert!(listed(&model).is_empty(), "(typed on): expected the matches dropped");
}

#[test]
fn an_answer_about_an_earlier_search_is_dropped() {
    let daemon = fixture("vault");
    let (mut model, _, now) = unlocked_model();
    model.set_query("3f9a");
    let effects = model.search_content();
    let [Effect::Run(job)] = effects.as_slice() else {
        panic!("(press): expected one search | received: {effects:?}");
    };
    model.set_query("gitlab");

    answer(&mut model, &daemon, job, now);

    assert_eq!(listed(&model), ["GitLab"]);
    assert_eq!(offered(&model, now), ContentSearchView::Offered);
}
