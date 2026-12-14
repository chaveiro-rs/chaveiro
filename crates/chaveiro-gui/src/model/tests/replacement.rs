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
    model.apply(Event::Finished { job: Job::FetchItems, outcome: items }, now);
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
    model.apply(Event::Finished { job: Job::ReplaceWindow, outcome }, now)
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
    model.show_from_tray();
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [], "(next hide, unknown before): expected no ask");
}

#[test]
fn a_replacement_that_failed_is_asked_again_at_the_next_hide_only() {
    let (mut model, _, _, now) = the_daemons_window(true);
    reveal_a_password(&mut model, now);
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess]);
    let failed = Err(DaemonError::Failed(
        "(window chaveiro-gui): expected the window program to start | received: no such file"
            .into(),
    ));

    assert_eq!(answer_replacement(&mut model, failed, now), [], "(failed): expected it kept");
    assert_eq!(model.replacement_if_due(), [], "(same hide): expected no second ask");

    model.show_from_tray();
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess], "(next hide)");
}

#[test]
fn a_window_brought_back_while_the_daemon_is_asked_raises_the_new_one_as_it_ends() {
    let (mut model, _, daemon, now) = the_daemons_window(true);
    reveal_a_password(&mut model, now);
    model.hide_to_tray();
    assert_eq!(model.replacement_if_due(), [Effect::ReplaceProcess]);

    model.show_from_tray();
    let answer = daemon.call(&Request::ReplaceWindow);

    assert_eq!(
        answer_replacement(&mut model, answer, now),
        [Effect::EndReplaced { raise_new: true }],
        "(shown again before the answer): expected the new window raised in its place"
    );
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
