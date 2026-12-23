// SPDX-License-Identifier: GPL-3.0-or-later

//! Auto-type as the model offers it, typing on [`FakeDesktop`].

use chaveiro_autotype::{FakeDesktop, Pace, TargetWindow, Unavailable, type_into};

use super::*;
use crate::auto_type::{AWAY_FOR, TARGET_KEPT_FOR, TypeOffer};

const GITHUB_PASSWORD: &str = "correct horse battery staple";

/// A browser in front, another process than this one.
fn browser() -> TargetWindow {
    TargetWindow {
        id: 7,
        pid: std::process::id().wrapping_add(1),
        started: None,
        program: "firefox".to_owned(),
        title: "Sign in to GitHub".to_owned(),
        elevated: false,
    }
}

/// A poll of the `vault` fixture by an agent with `[window] auto_type` as `on`.
fn poll_with_auto_type(daemon: &FixtureDaemon, on: bool) -> Event {
    let mut event = poll_once(daemon);
    if let Event::Polled { status, .. } = &mut event {
        status.window_auto_type = on;
    }
    event
}

/// The unlocked vault with auto-type `on`, the shortcut pressed with `front` in front, and
/// GitHub selected.
fn shortcut_model(on: bool, front: Option<TargetWindow>) -> (AppModel, Instant) {
    let (mut model, _, now) = unlocked_model();
    model.apply(poll_with_auto_type(&fixture("vault"), on), now);
    model.apply(Event::ShortcutPressed { front }, now);
    select_named(&mut model, "github");
    (model, now)
}

fn offer(model: &AppModel, now: Instant) -> Option<TypeOffer> {
    model.view(now).vault.detail.and_then(|detail| detail.type_offer)
}

/// Answers the password asked for in `effects` with `value`.
fn release(model: &mut AppModel, effects: &[Effect], value: &str, now: Instant) -> Vec<Effect> {
    let job = the_job(effects);
    let Job::GetField { item_id, field, .. } = &job else {
        panic!("(type into): expected a field request | received: {job:?}")
    };
    assert_eq!(field, "password", "(type into): expected the password asked for");
    let outcome = answered(item_id, "password", value, None);
    model.apply(Event::Finished { vault: None, job, outcome }, now)
}

/// Types what `effects` ask for on `desktop` and tells the model how it went.
fn perform(
    model: &mut AppModel,
    desktop: &FakeDesktop,
    effects: &[Effect],
    now: Instant,
) -> Vec<Effect> {
    let [Effect::Type { window, text }] = effects else {
        panic!("(typing): expected one typing | received: {effects:?}")
    };
    let brief = Duration::from_millis(20);
    let pace = Pace {
        focus_wait: brief,
        modifier_wait: brief,
        settle: Duration::ZERO,
        between_keys: Duration::ZERO,
        after_tab: Duration::ZERO,
        look_every: Duration::from_millis(1),
    };
    let outcome = type_into(desktop, window, text, &pace);
    model.apply(Event::Typed { outcome }, now)
}

#[test]
fn the_offer_needs_the_setting_and_a_program_that_is_not_chaveiro() {
    let own = TargetWindow { pid: std::process::id(), ..browser() };
    let dialog = TargetWindow { program: "chaveiro-prompt.exe".to_owned(), ..browser() };
    let offered = TypeOffer { title: "Sign in to GitHub".to_owned(), login: true };
    for (case, on, front, expected) in [
        ("off by default", false, Some(browser()), None),
        ("nothing in front", true, None, None),
        ("this window in front", true, Some(own), None),
        ("the agent's dialog in front", true, Some(dialog), None),
        ("a browser in front", true, Some(browser()), Some(offered)),
    ] {
        let (mut model, now) = shortcut_model(on, front);
        let received = offer(&model, now);
        assert_eq!(received, expected, "({case}): received: {received:?}");
        if expected.is_none() {
            let effects = model.type_into(false, now);
            assert!(effects.is_empty(), "({case}): expected nothing asked | received: {effects:?}");
        }
    }

    // Opened in any other way, there is no program to type into.
    let (mut model, _, now) = unlocked_model();
    model.apply(poll_with_auto_type(&fixture("vault"), true), now);
    select_named(&mut model, "github");
    assert_eq!(offer(&model, now), None, "(no shortcut): expected no offer");
}

#[test]
fn a_login_is_typed_after_the_agent_released_the_password_and_without_a_return() {
    for (password_only, expected) in
        [(false, format!("ana\t{GITHUB_PASSWORD}")), (true, GITHUB_PASSWORD.to_owned())]
    {
        let (mut model, now) = shortcut_model(true, Some(browser()));
        let desktop = FakeDesktop::with_front(browser());

        let asked = model.type_into(password_only, now);
        let typing = release(&mut model, &asked, GITHUB_PASSWORD, now);
        let after = perform(&mut model, &desktop, &typing, now);

        let received = desktop.received();
        assert_eq!(received, expected, "(password only {password_only}): received: {received:?}");
        assert!(after.is_empty(), "(typed): expected nothing more | received: {after:?}");
        assert_eq!(offer(&model, now), None, "(typed): expected the program forgotten");
        assert!(model.held_secret(), "(typed): expected the process marked to be replaced");
    }
}

#[test]
fn a_denied_approval_types_nothing() {
    let (mut model, now) = shortcut_model(true, Some(browser()));
    let daemon = FixtureDaemon::with_scenario(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("vault"),
        |scenario| {
            scenario.dialog_ms = 0;
            scenario.deny_fields = vec!["password".to_owned()];
        },
    )
    .unwrap_or_else(|message| panic!("(fixture vault): expected it to open | {message}"));

    let asked = model.type_into(false, now);
    let after = answer(&mut model, &daemon, &the_job(&asked), now);

    assert!(
        !after.iter().any(|effect| matches!(effect, Effect::Type { .. })),
        "(denied): expected nothing typed | received: {after:?}"
    );
    // A later release of the same password, for a copy, types nothing either.
    let index = field_index(&model, "password");
    let copy = model.field_action(index, FieldPurpose::Copy, now);
    let after = release(&mut model, &copy, GITHUB_PASSWORD, now);
    assert!(
        !after.iter().any(|effect| matches!(effect, Effect::Type { .. })),
        "(copy after a denial): expected nothing typed | received: {after:?}"
    );
}

#[test]
fn losing_the_keyboard_before_or_during_typing_brings_the_window_back_saying_so() {
    for (keys, expected_received, expected_words) in
        [(0, "", "Nothing was typed"), (2, "an", "Typing stopped part way")]
    {
        let (mut model, now) = shortcut_model(true, Some(browser()));
        let desktop = FakeDesktop::with_front(browser());
        desktop.lose_focus_after(keys);

        let asked = model.type_into(false, now);
        let typing = release(&mut model, &asked, GITHUB_PASSWORD, now);
        let after = perform(&mut model, &desktop, &typing, now);

        let received = desktop.received();
        assert_eq!(received, expected_received, "(lost after {keys}): received: {received:?}");
        assert_eq!(after, [Effect::Raise], "(lost after {keys}): expected the window back");
        let (tone, words) = model.view(now).toast;
        assert_eq!(tone, Tone::Danger, "(lost after {keys}): expected a danger notice");
        assert!(words.starts_with(expected_words), "(lost after {keys}): received: {words:?}");
    }
}

#[test]
fn a_value_with_a_control_character_is_refused_before_anything_is_typed() {
    let (mut model, now) = shortcut_model(true, Some(browser()));
    let asked = model.type_into(false, now);
    let after = release(&mut model, &asked, "first-part\nsecond-part", now);
    assert!(after.is_empty(), "(newline in password): expected nothing | received: {after:?}");
    let words = model.view(now).toast.1;
    assert!(
        words.contains("password holds a control character") && !words.contains("part"),
        "(newline in password): expected it named, not shown | received: {words:?}"
    );

    // The user name is refused before the agent is asked for anything.
    let (mut model, _, now) = new_model();
    let daemon = fixture("vault");
    model.apply(poll_with_auto_type(&daemon, true), now);
    let mut items = daemon.call(&Request::VaultItems { search: None, prompt: true });
    if let Ok(Response::VaultItems { items }) = &mut items {
        for item in items {
            item.subtitle = item.subtitle.take().map(|name| format!("{name}\tx"));
        }
    }
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    model.apply(Event::ShortcutPressed { front: Some(browser()) }, now);
    select_named(&mut model, "github");

    let effects = model.type_into(false, now);

    assert!(effects.is_empty(), "(tab in user name): expected nothing | received: {effects:?}");
    let words = model.view(now).toast.1;
    assert!(
        words.contains("user name holds a control character"),
        "(tab in user name): received: {words:?}"
    );
}

/// On X11 with a window manager, releasing the shortcut's keys takes the keyboard from
/// the window that just came forward and gives it straight back.
#[test]
fn the_keyboard_leaving_for_an_instant_keeps_the_program_and_for_longer_forgets_it() {
    let (mut model, now) = shortcut_model(true, Some(browser()));
    let released = now + Duration::from_millis(80);
    model.focus_changed(true, now);
    model.focus_changed(false, released);
    model.focus_changed(true, released);
    assert!(offer(&model, released).is_some(), "(keyboard back at once): expected the offer");

    let left = now + Duration::from_secs(2);
    model.focus_changed(false, left);
    assert_eq!(
        model.next_deadline(left),
        Some(left + AWAY_FOR),
        "(away): expected the window woken to drop the offer"
    );
    assert_eq!(offer(&model, left + AWAY_FOR), None, "(still away): expected no offer");
    model.focus_changed(true, left + AWAY_FOR);
    assert_eq!(offer(&model, left + AWAY_FOR), None, "(back after a while): expected no offer");
}

#[test]
fn the_program_is_forgotten_after_its_time_and_the_tray() {
    let (mut model, now) = shortcut_model(true, Some(browser()));
    assert_eq!(
        model.next_deadline(now),
        Some(now + TARGET_KEPT_FOR),
        "(offer up): expected the window woken as it ends"
    );
    model.tick(now + TARGET_KEPT_FOR);
    assert_eq!(offer(&model, now), None, "(after its time): expected no offer");

    let (mut model, now) = shortcut_model(true, Some(browser()));
    model.hide_to_tray();
    model.show_from_tray();
    assert_eq!(offer(&model, now), None, "(after the tray): expected no offer");
}

#[test]
fn an_elevated_program_is_refused_before_the_agent_is_asked() {
    let elevated = TargetWindow { elevated: true, ..browser() };
    let (mut model, now) = shortcut_model(true, Some(elevated));

    let effects = model.type_into(false, now);

    assert!(effects.is_empty(), "(elevated): expected nothing asked | received: {effects:?}");
    let words = model.view(now).toast.1;
    assert!(words.contains("elevated"), "(elevated): received: {words:?}");
}

#[test]
fn a_system_that_cannot_type_offers_nothing() {
    let (mut model, now) = shortcut_model(true, Some(browser()));
    model.set_auto_type_unavailable(Some(Unavailable::Wayland));
    assert_eq!(offer(&model, now), None, "(Wayland): expected no offer");
    let effects = model.type_into(false, now);
    assert!(effects.is_empty(), "(Wayland): expected nothing asked | received: {effects:?}");
}

#[test]
fn a_window_put_away_while_the_dialog_is_up_types_nothing() {
    let (mut model, now) = shortcut_model(true, Some(browser()));
    let asked = model.type_into(false, now);
    model.hide_to_tray();
    let after = release(&mut model, &asked, GITHUB_PASSWORD, now);
    assert!(
        !after.iter().any(|effect| matches!(effect, Effect::Type { .. })),
        "(hidden meanwhile): expected nothing typed | received: {after:?}"
    );
}
