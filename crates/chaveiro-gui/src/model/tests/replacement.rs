// SPDX-License-Identifier: GPL-3.0-or-later

//! A window that held a secret asks for a new process when it hides in the tray: when it
//! asks, when it waits, and what it does with the answer.

use super::*;

/// The daemon's own window over the standard vault, unlocked with its items, and the
/// daemon. `replaces` says whether the daemon knows `replace-window`.
fn the_daemons_window(replaces: bool) -> (AppModel, SharedFakeClipboard, FixtureDaemon, Instant) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.as_window = true;
        scenario.replaces_window = replaces;
    })
    .unwrap_or_else(|message| panic!("{message}"));
    let (mut model, clipboard, now) = new_model();
    model.apply(poll_once(&daemon), now);
    let items = daemon.call(&Request::VaultItems { search: None, prompt: false });
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    model.apply(Event::Watching { window: true }, now);
    (model, clipboard, daemon, now)
}

/// Reveals Fastmail's password.
fn reveal_a_password(model: &mut AppModel, now: Instant) {
    select_named(model, "fastmail");
    fetch_field(
        model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
}

/// The daemon's answer to the request for a new window.
fn answer_replacement(
    model: &mut AppModel,
    outcome: Result<Response, DaemonError>,
    now: Instant,
) -> Vec<Effect> {
    model.apply(Event::Finished { vault: None, job: Job::ReplaceWindow, outcome }, now)
}

#[test]
fn a_window_that_revealed_a_secret_asks_for_a_new_process_once_hidden() {
    let (mut model, _, daemon, now) = the_daemons_window(true);
    reveal_a_password(&mut model, now);
    assert!(model.held_secret(), "(revealed password): expected the secret noted");
    assert_eq!(model.replacement_if_due(), [], "(window shown): expected no new process yet");

    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess], "(hidden in the tray)");
    assert_eq!(model.replacement_if_due(), [], "(asked already): expected one request");

    let answer = daemon.call(&Request::ReplaceWindow);
    assert_eq!(
        answer_replacement(&mut model, answer, now),
        [Effect::EndReplaced { raise_new: false }],
        "(new window started): expected this process to end with nothing raised"
    );
    assert_eq!(model.replacement_if_due(), [], "(ending): expected nothing more asked");
}

#[test]
fn an_idle_policy_editor_closes_on_hide_and_lets_the_process_go() {
    let (mut model, _, _, now) = the_daemons_window(true);
    reveal_a_password(&mut model, now);
    model.open_policy_editor(key_index(&model, "infra"));
    assert!(model.view(now).keys.editor.is_some(), "(infra): expected the policy editor open");

    model.hide_to_tray();

    assert_eq!(model.view(now).keys.editor, None, "(hidden): expected the idle editor closed");
    assert_eq!(
        model.replacement_if_due(),
        [Effect::ReplaceProcess],
        "(hidden after a reveal, policy editor was open): expected the ask"
    );
}

#[test]
fn a_window_that_held_no_secret_keeps_its_process_when_it_hides() {
    let (mut model, clipboard, _, now) = the_daemons_window(true);
    select_named(&mut model, "fastmail");
    // The user name is copied from the list, without the daemon, and is no secret.
    model.copy_field_named("username", now);
    assert!(clipboard.text().is_some(), "(user name): expected it copied");

    model.hide_to_tray();

    assert!(!model.held_secret(), "(nothing secret shown): expected no secret noted");
    assert_eq!(model.replacement_if_due(), [], "(hidden, no secret): expected the process kept");
}

#[test]
fn a_copied_secret_is_cleared_on_time_before_the_new_process_is_asked_for() {
    let (mut model, clipboard, _, now) = the_daemons_window(true);
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Copy,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    model.hide_to_tray();

    assert_eq!(
        model.replacement_if_due(),
        [],
        "(password on the clipboard): expected the process kept until its clear"
    );
    model.tick(now + Duration::from_secs(29));
    assert_eq!(
        clipboard.text().as_deref(),
        Some("fastmail-quiet-lake"),
        "(29 s): expected it kept"
    );
    assert_eq!(model.replacement_if_due(), [], "(29 s): expected no new process yet");

    model.tick(now + Duration::from_secs(30));
    assert_eq!(clipboard.text(), None, "(30 s, clipboard_clear): expected the clipboard cleared");
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess], "(cleared): expected the ask");
}

/// Closed without a tray, the process stays for the clipboard alone: no typed secret, no
/// shortcut, and no new window in its place.
#[test]
fn a_closed_window_keeps_only_the_clipboard_and_asks_for_the_shortcut_once_shown() {
    let (mut model, clipboard, daemon, now) = the_daemons_window(true);
    let poll = || poll_with_shortcut(&daemon, Some("Ctrl+Alt+K"));
    model.apply(poll(), now);
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Copy,
        "quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    model.open_new_login();
    model.edit_login(LoginEdit::Secret(crate::login_editor::SecretSlot::Password, "typed".into()));
    assert!(model.view(now).vault.editor.is_some(), "(new login): expected its form open");

    assert_eq!(shortcuts_asked(&model.close_window()), [None], "(closed): expected it let go");
    assert!(model.closed() && model.view(now).vault.editor.is_none(), "(closed): form wiped");
    let asked = shortcuts_asked(&model.apply(poll(), now));
    assert!(asked.is_empty(), "(a poll while closed): expected no ask | received: {asked:?}");
    assert!(clipboard.text().is_some(), "(closed): expected the copy kept until its time");
    model.tick(now + Duration::from_secs(30));
    assert_eq!(clipboard.text(), None, "(30 s, clipboard_clear): expected it cleared");
    assert_eq!(model.replacement_if_due(), [], "(cleared): expected no window in its place");

    assert!(model.show_again(), "(shown again): expected it told from the tray");
    assert!(!model.closed() && !model.show_again(), "(shown): expected it no longer closed");
    let asked = shortcuts_asked(&model.apply(poll(), now));
    assert_eq!(asked, [Some("Ctrl+Alt+K".to_owned())], "(shown again): expected it asked for");
}

#[test]
fn a_secret_typed_or_generated_in_a_form_counts_and_a_name_does_not() {
    let daemon = fixture("vault");
    let (mut model, now) = writing_model(&daemon);
    model.apply(Event::Watching { window: true }, now);
    model.open_new_login();
    model.edit_login(LoginEdit::Name("Bank".into()));
    model.edit_login(LoginEdit::Username("ana".into()));
    assert!(!model.held_secret(), "(name and user name typed): expected no secret noted");
    model.edit_login(LoginEdit::Secret(crate::login_editor::SecretSlot::Password, String::new()));
    assert!(!model.held_secret(), "(empty password): expected no secret noted");

    model.edit_login(LoginEdit::Secret(crate::login_editor::SecretSlot::Password, "x".into()));
    assert!(model.held_secret(), "(password typed): expected the secret noted");

    let (mut generated, now) = writing_model(&daemon);
    generated.open_new_login();
    let effects = generated.edit_login(LoginEdit::Generator(true));
    settle(&mut generated, &daemon, effects, now);
    assert!(generated.held_secret(), "(password generated): expected the secret noted");
}

#[test]
fn an_agent_older_than_the_request_is_not_asked_and_one_that_refuses_it_is_not_asked_again() {
    // Its status does not list the request.
    let (mut unlisted, _, _, now) = the_daemons_window(false);
    reveal_a_password(&mut unlisted, now);
    unlisted.hide_to_tray();
    assert_eq!(unlisted.replacement_if_due(), [], "(request unlisted): expected no ask");

    // Its status lists it, yet it does not know it.
    let (mut model, _, _, now) = the_daemons_window(true);
    reveal_a_password(&mut model, now);
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess]);
    let unknown = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::UnknownRequest,
        "(control request): expected a known request | received: \"replace-window\"",
    )));
    assert_eq!(answer_replacement(&mut model, unknown, now), [], "(unknown): expected it kept");
    model.show_again();
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [], "(next hide, unknown before): expected no ask");
}

#[test]
fn a_replacement_that_failed_is_asked_again_at_the_next_hide_only() {
    let (mut model, _, _, now) = the_daemons_window(true);
    reveal_a_password(&mut model, now);
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess]);
    let failed = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::Failed,
        "(window chaveiro-gui): expected the window program to start | received: no such file",
    )));

    assert_eq!(answer_replacement(&mut model, failed, now), [], "(failed): expected it kept");
    assert_eq!(model.replacement_if_due(), [], "(same hide): expected no second ask");

    model.show_again();
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess], "(next hide)");
}

/// A model hidden in the tray after it revealed a secret, that has just asked the daemon
/// for a new window.
fn asked_for_a_new_window() -> (AppModel, FixtureDaemon, Instant) {
    let (mut model, _, daemon, now) = the_daemons_window(true);
    reveal_a_password(&mut model, now);
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess]);
    (model, daemon, now)
}

/// What a connection that hung up before the answer reads as.
fn lost_answer() -> Result<Response, DaemonError> {
    Err(DaemonError::NoAnswer("(replace-window): expected an answer within 10 s".into()))
}

fn standing(model: &mut AppModel, window: bool, now: Instant) -> Vec<Effect> {
    let outcome = Ok(Response::Watching { window });
    model.apply(Event::Finished { vault: None, job: Job::CheckStanding, outcome }, now)
}

#[test]
fn a_window_asked_for_while_the_daemon_replaces_it_comes_up_as_the_new_one() {
    let (mut model, daemon, now) = asked_for_a_new_window();

    assert!(!model.raise_now(), "(tray icon clicked while asked): expected the window kept down");
    assert!(model.hidden(), "(while asked): expected it still hidden");
    let answer = daemon.call(&Request::ReplaceWindow);

    assert_eq!(
        answer_replacement(&mut model, answer, now),
        [Effect::EndReplaced { raise_new: true }],
        "(asked for before the answer): expected the new window raised in its place"
    );
}

#[test]
fn a_window_asked_for_while_a_replacement_fails_comes_up_itself() {
    let (mut model, _, now) = asked_for_a_new_window();
    assert!(!model.raise_now(), "(while asked)");
    let failed = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::Failed,
        "(replace-window): expected the new window to come up in the tray | received: it ended",
    )));

    assert_eq!(answer_replacement(&mut model, failed, now), [Effect::Raise], "(kept process)");
    assert!(model.raise_now(), "(after the answer): expected raises to pass");
}

#[test]
fn a_lost_answer_asks_where_the_window_stands_and_ends_if_replaced() {
    let (mut model, _, now) = asked_for_a_new_window();

    assert_eq!(
        answer_replacement(&mut model, lost_answer(), now),
        [Effect::Run(Job::CheckStanding)],
        "(no answer): expected the standing asked"
    );
    assert!(!model.raise_now(), "(standing unknown): expected a raise held");
    assert_eq!(
        standing(&mut model, false, now),
        [Effect::EndReplaced { raise_new: true }],
        "(no longer the window): expected this process to end, raising the new one"
    );
}

#[test]
fn a_lost_answer_keeps_a_window_that_is_still_the_window() {
    let (mut model, _, now) = asked_for_a_new_window();
    answer_replacement(&mut model, lost_answer(), now);

    assert_eq!(standing(&mut model, true, now), [], "(still the window): expected it kept");
    assert_eq!(model.replacement_if_due(), [], "(same hide): expected no second ask");
    model.show_again();
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess], "(next hide)");
}

#[test]
fn a_window_whose_subscription_the_daemon_dropped_ends_once_it_is_a_client() {
    let (mut model, _, now) = asked_for_a_new_window();
    answer_replacement(&mut model, lost_answer(), now);

    model.apply(Event::WatchEnded, now);
    assert_eq!(
        model.apply(Event::Watching { window: false }, now),
        [Effect::EndReplaced { raise_new: false }],
        "(subscribed again as a client): expected the end of a replaced window"
    );
}

#[test]
fn a_form_left_open_by_a_denied_save_is_not_dropped_by_a_new_process() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.as_window = true;
        scenario.replaces_window = true;
    })
    .unwrap_or_else(|message| panic!("{message}"));
    let (mut model, now) = writing_model(&daemon);
    model.apply(Event::Watching { window: true }, now);
    model.open_new_login();
    model.edit_login(LoginEdit::Name("Bank".into()));
    model.edit_login(LoginEdit::Secret(crate::login_editor::SecretSlot::Password, "x".into()));
    let effects = model.save_form();
    let Some(Effect::Run(save)) = effects.into_iter().next() else {
        panic!("(save): expected a write to run");
    };
    // Hidden while the dialog is up: the form waits for its answer.
    model.hide_to_tray();
    let denied = Err(DaemonError::Refused(
        ControlError::new(ErrorCode::NotApproved, "denied").with_reason("user-denied"),
    ));
    model.apply(Event::Finished { vault: None, job: save, outcome: denied }, now);
    assert!(
        matches!(model.form, Some(OpenForm::Login(_))),
        "(denied save, hidden): expected the form kept open"
    );
    assert_eq!(model.form_waiting_write(), None, "(denied save): expected the write answered");

    assert_eq!(model.replacement_if_due(), [], "(form open): expected no new process");

    model.show_again();
    model.close_form();
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess], "(form closed, next hide)");
}

#[test]
fn a_window_the_user_started_never_asks_for_a_new_process() {
    let (mut ordinary, _, _, now) = the_daemons_window(true);
    ordinary.apply(Event::Watching { window: false }, now);
    reveal_a_password(&mut ordinary, now);

    ordinary.hide_to_tray();

    assert_eq!(
        ordinary.replacement_if_due(),
        [],
        "(not the daemon's window): expected no ask, which the daemon would refuse"
    );
}

/// The daemon's own window holding the shortcut, hidden in the tray after it revealed a
/// secret, about to ask for a new window.
fn holding_the_shortcut(over_portal: bool) -> (AppModel, FixtureDaemon, Instant) {
    let (mut model, _, daemon, now) = the_daemons_window(true);
    if over_portal {
        model.release_shortcut_before_replacing();
    }
    let effects = model.apply(poll_with_shortcut(&daemon, Some("ctrl+alt+k")), now);
    assert_eq!(shortcuts_asked(&effects), [Some("Ctrl+Alt+K".to_owned())], "(first poll)");
    let shortcut = "Ctrl+Alt+K".parse().unwrap();
    model.apply(Event::ShortcutHeld { shortcut, outcome: Ok(()) }, now);
    reveal_a_password(&mut model, now);
    model.hide_to_tray();
    (model, daemon, now)
}

/// Runs the clock of a window that let the shortcut go up to when it ends.
fn hand_over(model: &mut AppModel, now: Instant) -> Vec<Effect> {
    let ends = now + SHORTCUT_HANDOVER;
    assert_eq!(model.next_deadline(now), Some(ends), "(handing over): expected its end due");
    let early = model.tick(ends - Duration::from_millis(1));
    assert_eq!(early, [], "(handing over): expected it still running");
    model.tick(ends)
}

#[test]
fn a_window_being_replaced_keeps_the_shortcut_until_the_new_one_has_taken_over() {
    let (mut model, daemon, now) = holding_the_shortcut(false);

    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess], "(asked): shortcut kept");
    let effects = model.apply(poll_with_shortcut(&daemon, Some("ctrl+alt+k")), now);
    assert_eq!(shortcuts_asked(&effects), [] as [Option<String>; 0], "(waiting): shortcut kept");

    let answer = daemon.call(&Request::ReplaceWindow);
    assert_eq!(
        answer_replacement(&mut model, answer, now),
        [Effect::SetShortcut(None)],
        "(answered): expected the shortcut let go before the end"
    );
    let effects = model.apply(poll_with_shortcut(&daemon, Some("ctrl+alt+k")), now);
    assert_eq!(shortcuts_asked(&effects), [] as [Option<String>; 0], "(ending): not taken back");
    // The daemon drops the old window's subscription; the window subscribes as a client.
    model.apply(Event::WatchEnded, now);
    let effects = model.apply(Event::Watching { window: false }, now);
    assert_eq!(effects, [], "(subscribed as a client): expected the handover finished first");
    assert_eq!(
        hand_over(&mut model, now),
        [Effect::EndReplaced { raise_new: false }],
        "(nothing pressed): expected the end with nothing raised"
    );
}

#[test]
fn a_press_heard_as_the_window_lets_the_shortcut_go_reaches_the_new_one() {
    let (mut model, daemon, now) = holding_the_shortcut(false);
    model.replacement_if_due();
    // The daemon drops the subscription, and that may be read before its answer is.
    let asked = shortcuts_asked(&model.apply(Event::WatchEnded, now));
    assert_eq!(asked, [None], "(subscription dropped): expected it let go");
    let answer = daemon.call(&Request::ReplaceWindow);
    assert_eq!(answer_replacement(&mut model, answer, now), [], "(answered): expected a wait");

    let pressed = model.apply(Event::ShortcutPressed { front: None }, now);
    assert!(pressed.contains(&Effect::Raise), "(press): received: {pressed:?}");
    assert!(!model.raise_now(), "(handing over): expected the window kept down");

    assert_eq!(
        hand_over(&mut model, now),
        [Effect::EndReplaced { raise_new: true }],
        "(pressed meanwhile): expected the new window raised"
    );
}

#[test]
fn a_replaced_window_that_lost_the_answer_lets_the_shortcut_go() {
    let (mut told, _, now) = holding_the_shortcut(false);
    told.replacement_if_due();
    answer_replacement(&mut told, lost_answer(), now);
    assert_eq!(standing(&mut told, false, now), [Effect::SetShortcut(None)], "(a client)");
    assert_eq!(hand_over(&mut told, now), [Effect::EndReplaced { raise_new: false }]);

    // The daemon drops the old window's subscription as the new one takes over.
    let (mut dropped, _, now) = holding_the_shortcut(false);
    dropped.replacement_if_due();
    answer_replacement(&mut dropped, lost_answer(), now);
    let asked = shortcuts_asked(&dropped.apply(Event::WatchEnded, now));
    assert_eq!(asked, [None], "(subscription dropped): expected it let go");
}

#[test]
fn a_window_that_stays_after_a_replacement_keeps_the_shortcut() {
    let (mut refused, _, now) = holding_the_shortcut(false);
    refused.replacement_if_due();
    let failed = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::Failed,
        "(replace-window): expected the new window to come up in the tray | received: it ended",
    )));
    assert_eq!(answer_replacement(&mut refused, failed, now), [], "(refused): shortcut kept");

    let (mut unanswered, _, now) = holding_the_shortcut(false);
    unanswered.replacement_if_due();
    answer_replacement(&mut unanswered, lost_answer(), now);
    assert_eq!(standing(&mut unanswered, true, now), [], "(still the window): shortcut kept");
}

#[test]
fn over_the_portal_the_shortcut_is_let_go_before_the_new_window_is_asked_for() {
    let (mut model, daemon, now) = holding_the_shortcut(true);

    assert_eq!(
        model.replacement_if_due(),
        [Effect::SetShortcut(None), Effect::ReplaceProcess],
        "(portal): expected the session closed before the new window opens one"
    );
    let answer = daemon.call(&Request::ReplaceWindow);
    assert_eq!(
        answer_replacement(&mut model, answer, now),
        [Effect::EndReplaced { raise_new: false }],
        "(answered): expected nothing left to let go"
    );
}
