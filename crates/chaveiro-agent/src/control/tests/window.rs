// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's own window, told apart from every other client.

use std::sync::Arc;

use chaveiro_core::burst::ProcessIdentity;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Event, Request, Response};
use chaveiro_ssh::agent::{Question, Requester};

use crate::control::Caller;
use crate::control::tests::{
    EventListener, account_with_items, field_of, get, last_audit_line, refusal, vault_config,
};
use crate::daemon::Daemon;
use crate::daemon::tests::{Sandbox, start_with_vault_and_window};
use crate::test_support::audit_lines;
use crate::vault::tests::FAKE_TOTP_CODE;
use crate::window::WindowStart;
use crate::window::tests::FakeWindowLauncher;

/// A daemon whose window, once opened, is `launcher`'s; its dialogs follow `script`.
fn start_with_window(sandbox: &Sandbox, script: &str, launcher: &FakeWindowLauncher) -> Daemon {
    let account = account_with_items().already_unlocked();
    start_with_vault_and_window(sandbox, script, account, Some(Box::new(launcher.clone())))
}

#[test]
fn a_refusal_pauses_a_client_and_never_the_window() {
    let process = ProcessIdentity { pid: 42, start_time: Some(7) };
    let requester = Requester {
        lineage: Some(chaveiro_core::burst::Lineage {
            system: chaveiro_core::burst::ProcessSystem::Host,
            process,
            process_group: None,
            session: chaveiro_core::burst::TerminalSession::NotOnThisSystem,
            ancestors: Vec::new(),
        }),
        ..Requester::default()
    };
    let caller = |window| Caller { window, ..crate::test_support::client_caller(&requester) };
    assert_eq!(caller(false).asker(), Some(process), "(client): expected its process");
    assert_eq!(caller(true).asker(), None, "(window): expected no process to pause");

    let question = caller(false).question(
        prompt::Ask::Pin,
        prompt::Subject::Program { program: "deploy".into() },
        prompt::Action::Unlock,
        Some("work".into()),
        None,
    );
    assert_eq!(
        question,
        Question {
            ask: prompt::Ask::Pin,
            subject: prompt::Subject::Program { program: "deploy".into() },
            action: prompt::Action::Unlock,
            origin: prompt::Origin::Local,
            process: None,
            asker: Some(process),
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: Some("work".into()),
            unapproved_source: None,
            burst_seconds: None,
        },
        "(question of a client)"
    );
}

#[test]
fn the_daemons_window_reads_a_confirmed_field_without_a_dialog() {
    // Every dialog is denied: a field that comes back came without one.
    let sandbox = Sandbox::new("control-window-reveal", &vault_config());
    let launcher = FakeWindowLauncher::this_process();
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    let mut control = sandbox.control();

    // Before the daemon started a window, this process is a client like any other.
    let before = refusal(control.call(&get("item-2", "password")));
    assert_eq!(before.reason.as_deref(), Some("user-denied"), "received: {before}");

    assert_eq!(
        control.call(&Request::OpenWindow).unwrap(),
        Response::WindowOpened { already: false }
    );
    assert_eq!(field_of(control.call(&get("item-2", "password"))).value.expose(), "hunter2");
    let line = last_audit_line(&sandbox);
    assert!(
        line.contains(r#""outcome":"allowed""#) && line.contains(r#""approval":"window""#),
        "received: {line}"
    );
    // A read nobody clicked for, such as the next TOTP code, needs no dialog either.
    let quiet = Request::VaultGet { item: "item-2".into(), field: "totp".into(), prompt: false };
    assert_eq!(field_of(control.call(&quiet)).value.expose(), FAKE_TOTP_CODE);

    // Once the window ended, its process is a client like any other again: one that
    // was refused this very read a moment ago, so it is refused without a dialog.
    launcher.end_window();
    let after = refusal(control.call(&get("item-2", "password")));
    assert_eq!(after.reason.as_deref(), Some("recently-denied"), "received: {after}");
}

#[test]
fn the_window_table_decides_the_tray_and_the_start_with_the_daemon() {
    let config = format!("{}\n[window]\nstart_in_tray = true\n", vault_config());
    let sandbox = Sandbox::new("control-window-tray-start", &config);
    let launcher = FakeWindowLauncher::this_process();
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    assert_eq!(
        launcher.starts(),
        [WindowStart { tray: true, hidden: true }],
        "(start_in_tray): expected the window started hidden in the tray with the daemon"
    );
    let mut control = sandbox.control();
    assert_eq!(
        control.call(&Request::OpenWindow).unwrap(),
        Response::WindowOpened { already: true },
        "(chaveiro gui): expected the window in the tray raised, not a second one"
    );

    let sandbox = Sandbox::new(
        "control-window-no-tray",
        &format!("{}\n[window]\ntray = false\n", vault_config()),
    );
    let launcher = FakeWindowLauncher::this_process();
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    assert!(launcher.starts().is_empty(), "(default): expected no window before asked");
    sandbox.control().call(&Request::OpenWindow).unwrap();
    assert_eq!(launcher.starts(), [WindowStart { tray: false, hidden: false }]);
}

#[test]
fn the_daemons_window_still_types_the_master_password_when_the_gate_wants_it() {
    let config = format!("{}cli_gate = \"master\"\n", vault_config());
    let sandbox = Sandbox::new("control-window-master", &config);
    let launcher = FakeWindowLauncher::this_process();
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    let mut control = sandbox.control();
    control.call(&Request::OpenWindow).unwrap();
    let refused = refusal(control.call(&get("item-2", "password")));
    assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");

    // Told not to ask, it is refused: being the window never stands in for the
    // master password.
    let quiet =
        Request::VaultGet { item: "item-2".into(), field: "password".into(), prompt: false };
    let refused = refusal(control.call(&quiet));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
    let line = last_audit_line(&sandbox);
    assert!(
        line.contains(r#""outcome":"refused""#) && !line.contains(r#""approval":"window""#),
        "received: {line}"
    );
}

#[test]
fn the_daemons_window_reads_nothing_from_a_locked_vault_without_the_master_password() {
    // The account stays locked, and every dialog is denied.
    let sandbox = Sandbox::new("control-window-locked", &vault_config());
    let launcher = FakeWindowLauncher::this_process();
    let _daemon = start_with_vault_and_window(
        &sandbox,
        "deny",
        account_with_items(),
        Some(Box::new(launcher.clone())),
    );
    let mut control = sandbox.control();
    control.call(&Request::OpenWindow).unwrap();
    assert!(sandbox.control().watch().unwrap().is_window(), "(this process is the window)");

    let quiet =
        Request::VaultGet { item: "item-2".into(), field: "password".into(), prompt: false };
    let refused = refusal(control.call(&quiet));
    assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
    let refused = refusal(control.call(&get("item-2", "password")));
    assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");
    assert!(
        audit_lines(&sandbox).iter().all(|line| !line.contains(r#""approval":"window""#)),
        "(audit log): expected no approval by the window | received: {:?}",
        audit_lines(&sandbox)
    );
}

#[test]
fn a_client_that_is_not_the_started_window_gets_the_dialog() {
    let sandbox = Sandbox::new("control-window-other", &vault_config());
    // The window is some other process, by id and start time.
    let elsewhere = ProcessIdentity { pid: u32::MAX, start_time: Some(1) };
    let launcher = FakeWindowLauncher::as_process(elsewhere);
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    let mut control = sandbox.control();
    control.call(&Request::OpenWindow).unwrap();
    let refused = refusal(control.call(&get("item-2", "password")));
    assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");
    assert!(!sandbox.control().watch().unwrap().is_window());
}

#[test]
fn a_second_open_raises_the_window_instead_of_starting_another() {
    let sandbox = Sandbox::new("control-window-raise", &vault_config());
    let launcher = FakeWindowLauncher::this_process();
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    let mut control = sandbox.control();
    control.call(&Request::OpenWindow).unwrap();
    let watch = sandbox.control().watch().unwrap();
    assert!(watch.is_window(), "(the window's subscription)");
    let listener = EventListener::start(watch);
    assert_eq!(
        control.call(&Request::OpenWindow).unwrap(),
        Response::WindowOpened { already: true }
    );
    listener.until(&Event::Raise);
    assert_eq!(launcher.launches(), 1);
}

#[test]
fn the_window_is_replaced_at_its_own_request_and_then_reads_like_any_client() {
    let sandbox = Sandbox::new("control-window-replace", &vault_config());
    let launcher = FakeWindowLauncher::this_process();
    let daemon = start_with_window(&sandbox, "deny", &launcher);
    let mut control = sandbox.control();
    control.call(&Request::OpenWindow).unwrap();
    let mut old_watch = sandbox.control().watch().unwrap();
    assert!(old_watch.is_window(), "(old window's subscription before)");
    launcher.windows_come_up_on(Arc::clone(daemon.events()));
    launcher.next_as(ProcessIdentity { pid: u32::MAX, start_time: Some(1) });

    assert_eq!(control.call(&Request::ReplaceWindow).unwrap(), Response::WindowReplaced);

    assert_eq!(
        launcher.starts(),
        [WindowStart { tray: true, hidden: false }, WindowStart { tray: true, hidden: true }],
        "(replace-window): expected a second window, hidden in the tray"
    );
    // Its window subscription ends: a raise could no longer reach two windows.
    assert!(
        matches!(old_watch.next_event(), Ok(None) | Err(_)),
        "(old window's subscription): expected it closed"
    );
    // The old process is a client now: its read opens the dialog, which denies.
    let refused = refusal(control.call(&get("item-2", "password")));
    assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");
    assert!(!sandbox.control().watch().unwrap().is_window(), "(old window's subscription)");
    // And it cannot have the new window replaced.
    let again = refusal(control.call(&Request::ReplaceWindow));
    assert_eq!(again.code, ErrorCode::NotAllowed, "received: {again}");
    assert_eq!(launcher.launches(), 2, "(refused replacement): expected no third window");
}

#[test]
fn a_window_whose_replacement_dies_at_start_stays_the_window() {
    let sandbox = Sandbox::new("control-window-replace-dies", &vault_config());
    let launcher = FakeWindowLauncher::this_process();
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    let mut control = sandbox.control();
    control.call(&Request::OpenWindow).unwrap();
    launcher.next_as(ProcessIdentity { pid: u32::MAX, start_time: Some(1) });
    launcher.next_dies_at_start();

    let refused = refusal(control.call(&Request::ReplaceWindow));

    assert_eq!(refused.code, ErrorCode::Failed, "received: {refused}");
    // Still the window: its read needs no dialog, which would deny.
    assert!(
        matches!(control.call(&get("item-2", "password")), Ok(Response::VaultField(_))),
        "(old window after a failed replacement): expected it to read as the window"
    );
    assert!(sandbox.control().watch().unwrap().is_window(), "(old window's subscription)");
}

#[test]
fn a_client_cannot_have_the_window_replaced() {
    let sandbox = Sandbox::new("control-window-replace-other", &vault_config());
    let elsewhere = ProcessIdentity { pid: u32::MAX, start_time: Some(1) };
    let launcher = FakeWindowLauncher::as_process(elsewhere);
    let _daemon = start_with_window(&sandbox, "deny", &launcher);
    let mut control = sandbox.control();
    control.call(&Request::OpenWindow).unwrap();

    let refused = refusal(control.call(&Request::ReplaceWindow));

    assert_eq!(
        refused.message,
        "(replace-window): expected a request from the agent's window | received: one from \
         another process"
    );
    assert_eq!(launcher.launches(), 1, "(refused): expected no second window");
}
