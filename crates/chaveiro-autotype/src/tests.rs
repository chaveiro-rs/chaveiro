// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// No waiting: the fake answers at once, and what it refuses it refuses for good.
const AT_ONCE: Pace = Pace {
    focus_wait: Duration::from_millis(5),
    modifier_wait: Duration::from_millis(5),
    settle: Duration::ZERO,
    between_keys: Duration::ZERO,
    after_tab: Duration::ZERO,
    look_every: Duration::from_millis(1),
};

fn window() -> TargetWindow {
    TargetWindow {
        id: 7,
        pid: 4000,
        started: Some(1),
        program: "browser".to_owned(),
        title: "Sign in".to_owned(),
        elevated: false,
    }
}

fn typed(desktop: &FakeDesktop, target: &TargetWindow) -> Result<(), TypingError> {
    let text = TypedText::login("ana", "p\u{e4}ss\u{1f511}").unwrap();
    type_into(desktop, target, &text, &AT_ONCE)
}

#[test]
fn a_login_is_the_user_name_a_tab_and_the_password_and_nothing_after() {
    let desktop = FakeDesktop::with_front(window());
    let outcome = typed(&desktop, &window());
    assert_eq!(outcome, Ok(()), "(typing a login): expected it typed");
    let received = desktop.received();
    assert_eq!(
        received, "ana\tp\u{e4}ss\u{1f511}",
        "(a login): expected the user name, Tab, the password | received: {received:?}"
    );
}

#[test]
fn a_target_that_never_gets_the_keyboard_or_is_another_one_gets_nothing() {
    let elsewhere = TargetWindow { id: 8, ..window() };
    let other_process = TargetWindow { pid: 4001, ..window() };
    for (case, target) in [("another window", elsewhere), ("another process", other_process)] {
        let desktop = FakeDesktop::with_front(window());
        let outcome = typed(&desktop, &target);
        assert_eq!(outcome, Err(TypingError::NotFocused), "({case}): expected no focus");
        assert_eq!(desktop.received(), "", "({case}): expected nothing typed");
    }

    let desktop = FakeDesktop::with_front(window());
    desktop.replace_process();
    assert_eq!(typed(&desktop, &window()), Err(TypingError::NotFocused), "(reused process id)");
    assert_eq!(desktop.received(), "", "(reused process id): expected nothing typed");
}

#[test]
fn losing_the_keyboard_stops_the_typing_where_it_is() {
    let desktop = FakeDesktop::with_front(window());
    desktop.lose_focus_after(0);
    assert_eq!(typed(&desktop, &window()), Err(TypingError::NotFocused), "(lost before)");
    assert_eq!(desktop.received(), "", "(lost before): expected nothing typed");

    let desktop = FakeDesktop::with_front(window());
    desktop.lose_focus_after(5);
    assert_eq!(typed(&desktop, &window()), Err(TypingError::Interrupted), "(lost part way)");
    let received = desktop.received();
    assert_eq!(received, "ana\tp", "(lost after 5 keys): expected 5 keys | received: {received:?}");
}

#[test]
fn a_held_modifier_an_elevated_target_or_an_untypable_character_types_nothing() {
    let held = FakeDesktop::with_front(window());
    held.hold_modifier(true);
    let elevated = FakeDesktop::with_front(window());
    let unmappable = FakeDesktop::with_front(window());
    unmappable.refuse_characters();
    for (desktop, target, expected) in [
        (&held, window(), TypingError::ModifiersHeld),
        (&elevated, TargetWindow { elevated: true, ..window() }, TypingError::Elevated),
        (&unmappable, window(), TypingError::Unmappable),
    ] {
        let outcome = typed(desktop, &target);
        assert_eq!(outcome, Err(expected.clone()), "(typing): expected {expected:?}");
        assert_eq!(desktop.received(), "", "({expected:?}): expected nothing typed");
    }
}

#[test]
fn a_value_with_a_control_character_is_refused_in_either_place() {
    for bad in ["a\nb", "a\rb", "a\tb", "\u{1b}", "a\0", "a\u{7f}", "a\u{85}", "a\u{2028}b"] {
        for (place, built) in [
            ("user name", TypedText::login(bad, "secret")),
            ("password", TypedText::login("ana", bad)),
            ("password alone", TypedText::password(bad)),
        ] {
            assert_eq!(
                built,
                Err(ControlCharacter),
                "({place} {bad:?}): expected a control character refused"
            );
        }
    }
    assert!(TypedText::password("caf\u{e9} \u{1f511} ~").is_ok(), "(printable): expected typed");
}

#[test]
fn neither_the_text_nor_a_key_shows_in_debug_output() {
    let text = TypedText::login("ana", "hunter2").unwrap();
    let shown = format!("{text:?} {:?}", text.keys().collect::<Vec<_>>());
    assert!(
        !shown.contains("ana") && !shown.contains("hunter") && !shown.contains('2'),
        "(debug output): expected no character of the values | received: {shown}"
    );
}

#[test]
fn a_system_without_typing_has_no_window_and_no_keyboard() {
    let desktop = UnavailableDesktop(Unavailable::Wayland);
    assert_eq!(desktop.unavailable(), Some(Unavailable::Wayland));
    assert_eq!(desktop.front_window(), None, "(unavailable): expected no window");
    let text = TypedText::password("x").unwrap();
    let outcome = type_into(&desktop, &window(), &text, &AT_ONCE);
    assert_eq!(outcome, Err(TypingError::NotFocused), "(unavailable): expected nothing typed");
}
