// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick unlock toggle: when the window reads quick unlock, what the toggle offers, and
//! what turning it on and off does.

use super::*;

/// Answers the read of quick unlock from `daemon`, as the worker would.
fn finish_read(model: &mut AppModel, daemon: &FixtureDaemon, now: Instant) -> Vec<Effect> {
    let outcome = daemon.call(&Request::VaultQuickUnlockStatus);
    model.apply(Event::Finished { vault: None, job: Job::FetchQuickUnlock, outcome }, now)
}

fn reads_quick_unlock(effects: &[Effect]) -> bool {
    effects.contains(&Effect::Run(Job::FetchQuickUnlock))
}

/// Quick unlock as an agent on Windows would report it: on for another 5 hours, or off.
fn held(enabled: bool) -> VaultQuickUnlock {
    VaultQuickUnlock {
        enabled,
        unusable: None,
        unavailable: None,
        expires_in_seconds: enabled.then_some(5 * 3600),
        needs_password_first: false,
        max_age_seconds: 14 * 86_400,
        login_password: false,
        key_login_password: None,
        warning: Vec::new(),
    }
}

/// Hands `held` to the model as the answer to a read of quick unlock.
fn read_as(model: &mut AppModel, held: VaultQuickUnlock, now: Instant) {
    let outcome = Ok(Response::VaultQuickUnlock(held));
    model.apply(Event::Finished { vault: None, job: Job::FetchQuickUnlock, outcome }, now);
}

fn refused(code: ErrorCode, reason: Option<&str>, message: &str) -> Result<Response, DaemonError> {
    let error = ControlError::new(code, message);
    Err(DaemonError::Refused(match reason {
        Some(reason) => error.with_reason(reason),
        None => error,
    }))
}

fn toggle(model: &AppModel, now: Instant) -> QuickUnlockView {
    model.view(now).vault.quick_unlock
}

#[test]
fn quick_unlock_is_read_when_the_vault_changes_and_not_at_every_poll() {
    let (mut model, _, now) = new_model();
    let vault = fixture("vault");
    let locked = fixture("locked");
    assert!(
        reads_quick_unlock(&model.apply(poll_once(&vault), now)),
        "(first poll, unlocked): expected quick unlock read"
    );
    assert!(
        !reads_quick_unlock(&model.apply(poll_once(&vault), now)),
        "(second poll, read on its way): expected no second read"
    );
    assert_eq!(finish_read(&mut model, &vault, now), [], "(read answered): expected nothing more");
    let shown = toggle(&model, now);
    assert_eq!(
        (shown.shown, shown.on, shown.can_switch, shown.label.as_str()),
        (true, false, true, "Quick unlock: off"),
        "(unlocked, quick unlock off): expected a toggle that turns it on | received: {shown:?}"
    );
    assert!(
        !reads_quick_unlock(&model.apply(poll_once(&vault), now)),
        "(poll, vault unchanged): expected no read"
    );

    assert!(
        reads_quick_unlock(&model.apply(poll_once(&locked), now)),
        "(poll, vault locked since): expected quick unlock read again"
    );
    finish_read(&mut model, &locked, now);
    let shown = toggle(&model, now);
    assert_eq!(
        (shown.shown, shown.can_switch, shown.tip.as_str()),
        (true, false, "Unlock the vault to turn quick unlock on."),
        "(locked, quick unlock off): expected the toggle off, saying why"
    );
    assert!(!reads_quick_unlock(&model.apply(poll_once(&locked), now)), "(poll, still locked)");

    // A configuration reloaded may set another age.
    model.apply(Event::Changed(DaemonEvent::Reloaded), now);
    assert!(
        reads_quick_unlock(&model.apply(poll_once(&locked), now)),
        "(poll after a reload): expected quick unlock read again"
    );
    finish_read(&mut model, &locked, now);

    let logged_out = model.apply(poll_once(&fixture("logged-out")), now);
    assert!(!reads_quick_unlock(&logged_out), "(logged out): expected no read");
    assert!(!toggle(&model, now).shown, "(logged out): expected the toggle hidden");
    assert!(
        reads_quick_unlock(&model.apply(poll_once(&locked), now)),
        "(an account again): expected quick unlock read anew"
    );
}

#[test]
fn an_agent_older_than_quick_unlock_hides_the_toggle_and_is_not_asked_again() {
    let (mut model, _, now) = new_model();
    // Older than the list of what it supports: asked once, it answers it does not know.
    let old = fixture("old-agent");
    assert!(reads_quick_unlock(&model.apply(poll_once(&old), now)), "(agent without a list)");
    assert_eq!(finish_read(&mut model, &old, now), [], "(unknown request): expected no retry");
    assert!(!toggle(&model, now).shown, "(agent older than quick unlock): expected no toggle");
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/locked");
    let old_locked = FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.without_events = true;
    })
    .unwrap_or_else(|message| panic!("{message}"));
    assert!(
        !reads_quick_unlock(&model.apply(poll_once(&old_locked), now)),
        "(same old agent, vault locked since): expected it not asked again"
    );

    // An agent that lists what it supports, without quick unlock, is not asked at all.
    let (mut model, _, now) = new_model();
    let listing = fixture("old-item-types");
    assert!(
        !reads_quick_unlock(&model.apply(poll_once(&listing), now)),
        "(agent listing no quick unlock): expected no read"
    );
    assert!(!toggle(&model, now).shown, "(agent listing no quick unlock): expected no toggle");

    // The agent that comes back after it was gone may be newer.
    model.apply(poll_once(&fixture("absent")), now);
    assert!(
        reads_quick_unlock(&model.apply(poll_once(&fixture("vault")), now)),
        "(agent back, listing quick unlock): expected a read"
    );
}

#[test]
fn turning_quick_unlock_on_and_off_runs_one_job_each_and_shows_the_new_state() {
    let (mut model, _, now) = unlocked_model();
    assert_eq!(model.switch_quick_unlock(), [Effect::Run(Job::SetQuickUnlock { on: true })]);
    let waiting = model.view(now).vault;
    assert_eq!(
        (waiting.busy, waiting.busy_text.as_str(), waiting.quick_unlock.can_switch),
        (
            Some(VaultAction::QuickUnlock(true)),
            if cfg!(target_os = "macos") {
                "Type the master password in the chaveiro dialog, then touch the Touch ID sensor."
            } else {
                "Type the master password in the chaveiro dialog, then confirm with Windows Hello."
            },
            false
        ),
        "(turning on, dialog up): expected the wait named and the toggle off meanwhile"
    );
    assert!(
        model.switch_quick_unlock().is_empty() && model.sync().is_empty(),
        "(dialog up): expected no second action"
    );

    let outcome = Ok(Response::VaultQuickUnlock(held(true)));
    let effects = model.apply(
        Event::Finished { vault: None, job: Job::SetQuickUnlock { on: true }, outcome },
        now,
    );
    assert_eq!(effects, [], "(turned on): expected the answer taken as the new state");
    let on = model.view(now).vault;
    assert_eq!(
        on.notice,
        Some((Tone::Good, "Quick unlock is on. It turns off in 5h; turn it on again then.".into()))
    );
    assert_eq!(
        (on.busy, on.quick_unlock.on, on.quick_unlock.can_switch, on.quick_unlock.label.as_str()),
        (None, true, true, "Quick unlock: on"),
        "(turned on): expected a toggle that turns it off"
    );
    assert!(
        !reads_quick_unlock(&model.apply(poll_once(&fixture("vault")), now)),
        "(poll after the switch): expected no read, the answer is fresh"
    );

    assert_eq!(model.switch_quick_unlock(), [Effect::Run(Job::SetQuickUnlock { on: false })]);
    assert_eq!(model.view(now).vault.busy_text, "Turning quick unlock off…");
    let outcome = Ok(Response::VaultQuickUnlock(held(false)));
    model.apply(
        Event::Finished { vault: None, job: Job::SetQuickUnlock { on: false }, outcome },
        now,
    );
    let off = model.view(now).vault;
    assert_eq!(off.notice, Some((Tone::Good, "Quick unlock is off.".into())));
    assert!(!off.quick_unlock.on, "(turned off): expected the toggle off");
}

#[test]
fn a_switch_that_did_not_go_through_says_why_and_reads_quick_unlock_again() {
    let (mut model, _, now) = unlocked_model();
    let vault = fixture("vault");
    let on = Job::SetQuickUnlock { on: true };
    let cases = [
        (
            "denied",
            refused(ErrorCode::NotApproved, Some("user-denied"), "the dialog was denied"),
            Tone::Neutral,
            "Did not turn quick unlock on: the dialog was closed without approving.",
        ),
        (
            "Windows Hello not ready",
            refused(
                ErrorCode::Failed,
                None,
                "(quick unlock): expected Windows Hello ready to use | received: no PIN set",
            ),
            Tone::Danger,
            "Could not turn quick unlock on: (quick unlock): expected Windows Hello ready to use \
             | received: no PIN set",
        ),
    ];
    for (what, outcome, tone, words) in cases {
        assert_eq!(model.switch_quick_unlock(), [Effect::Run(on.clone())], "({what}): the switch");
        let effects = model.apply(Event::Finished { vault: None, job: on.clone(), outcome }, now);
        assert_eq!(
            effects,
            [Effect::Run(Job::FetchQuickUnlock)],
            "({what}): expected quick unlock read again"
        );
        assert_eq!(model.view(now).vault.notice, Some((tone, words.to_owned())), "({what})");
        finish_read(&mut model, &vault, now);
    }

    // Replaced, between two polls, by an agent older than the list of what it supports and
    // than quick unlock: the toggle goes at the click, and nothing is read again.
    let Event::Polled { mut status, keys, .. } = poll_once(&vault) else {
        panic!("(poll): expected the fixture to answer");
    };
    status.capabilities = None;
    model.apply(Event::Polled { status, keys, items: None }, now);
    model.switch_quick_unlock();
    let unknown = refused(ErrorCode::UnknownRequest, None, "vault-quick-unlock-enable");
    let effects = model.apply(Event::Finished { vault: None, job: on, outcome: unknown }, now);
    let view = model.view(now).vault;
    assert_eq!(
        (effects.as_slice(), view.quick_unlock.shown, view.notice.map(|(tone, _)| tone)),
        (&[][..], false, Some(Tone::Caution)),
        "(agent older than quick unlock): expected no toggle, no read, a caution"
    );
}

#[test]
fn the_toggle_turns_on_only_where_it_can_and_turns_off_anywhere() {
    let unavailable = |enabled| VaultQuickUnlock {
        unavailable: Some("not supported on this system yet".into()),
        ..held(enabled)
    };
    // (case, poll fixture, quick unlock, the switch the toggle offers)
    let cases = [
        ("unlocked, off", "vault", held(false), Some(true)),
        ("unlocked, off, unavailable", "vault", unavailable(false), None),
        ("unlocked, on, unavailable", "vault", unavailable(true), Some(false)),
        ("locked, off", "locked", held(false), None),
        ("locked, on", "locked", held(true), Some(false)),
    ];
    for (what, polled, quick_unlock, offered) in cases {
        let (mut model, _, now) = new_model();
        model.apply(poll_once(&fixture(polled)), now);
        read_as(&mut model, quick_unlock, now);
        let view = toggle(&model, now);
        assert_eq!(
            (view.shown, view.can_switch),
            (true, offered.is_some()),
            "({what}): expected the toggle shown, switchable only when it offers a switch \
             | received: {view:?}"
        );
        let expected: Vec<Effect> =
            offered.map(|on| Effect::Run(Job::SetQuickUnlock { on })).into_iter().collect();
        assert_eq!(model.switch_quick_unlock(), expected, "({what}): the click");
    }
}

#[test]
fn a_vault_that_unlocks_with_windows_hello_says_so_while_locked() {
    let (mut model, _, now) = new_model();
    let daemon = fixture("quick-unlock");
    assert_eq!(model.apply(poll_once(&daemon), now), [Effect::Run(Job::FetchQuickUnlock)]);
    finish_read(&mut model, &daemon, now);
    let locked = model.view(now).vault;
    assert_eq!(
        (locked.screen, locked.explanation.as_str(), locked.quick_unlock.label.as_str()),
        (
            VaultScreen::Locked,
            if cfg!(target_os = "macos") {
                "The agent asks for Touch ID, or for the master password in its own dialog; this \
                 window never sees it."
            } else {
                "The agent asks for Windows Hello in its own dialog, or for the master password; \
                 this window never sees it."
            },
            "Quick unlock: on"
        ),
        "(locked, quick unlock on)"
    );
    assert_eq!(model.unlock(), [Effect::Run(Job::Unlock)]);
    assert_eq!(
        model.view(now).vault.busy_text,
        if cfg!(target_os = "macos") {
            "Touch the Touch ID sensor when the system asks."
        } else {
            "Confirm with Windows Hello in the chaveiro dialog."
        },
        "(unlock with quick unlock on)"
    );

    // After a restart the master password comes first.
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&daemon), now);
    read_as(&mut model, VaultQuickUnlock { needs_password_first: true, ..held(true) }, now);
    model.unlock();
    assert_eq!(
        model.view(now).vault.busy_text,
        "Type the master password in the chaveiro dialog.",
        "(unlock, password needed first)"
    );
}
