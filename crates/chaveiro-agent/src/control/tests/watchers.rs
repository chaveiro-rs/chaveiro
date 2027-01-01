// SPDX-License-Identifier: GPL-3.0-or-later

//! The clients that watch the events of the daemon.

use std::io::{self, BufRead, BufReader, Write};
use std::time::Duration;

use chaveiro_platform::ipc::Stream;
use chaveiro_proto::{Event, Request, Response};

use crate::control::tests::{EventListener, account_with_a_key, refusal, vault_config, vault_of};
use crate::daemon::tests::{
    PASSPHRASE_SCRIPT, Sandbox, config_with_key, scripted, start_with_vault,
};
use crate::daemon::{Daemon, StopReason};
use crate::vault::SyncError;
use crate::vault::tests::MASTER_PASSWORD;

#[test]
fn a_watcher_hears_the_vault_the_keys_and_a_reload_change() {
    let sandbox = Sandbox::new("control-watch", &vault_config());
    let account = account_with_a_key();
    let server = account.server();
    let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
    let listener = EventListener::start(sandbox.control().watch().unwrap());
    let mut control = sandbox.control();

    vault_of(control.call(&Request::VaultUnlock));
    let unlocked = Event::Vault {
        change: chaveiro_proto::VaultChange::Unlocked,
        vault: Some("default".into()),
    };
    let heard = listener.until(&unlocked);
    // The keys follow the vault, and are told first.
    assert!(heard.contains(&Event::SshKeys), "(unlock): received: {heard:?}");

    server.fail_syncs_with(Some(SyncError::Unavailable("offline".into())));
    refusal(control.call(&Request::VaultSync));
    listener.until(&Event::Vault {
        change: chaveiro_proto::VaultChange::SyncFailed,
        vault: Some("default".into()),
    });

    vault_of(control.call(&Request::VaultLock));
    listener.until(&Event::Vault {
        change: chaveiro_proto::VaultChange::Locked,
        vault: Some("default".into()),
    });

    control.call(&Request::Reload).unwrap();
    let heard = listener.until(&Event::Reloaded);
    assert!(heard.contains(&Event::SshKeys), "(reload): received: {heard:?}");
}

#[test]
fn a_watcher_is_told_the_audit_log_grew_once_the_record_can_be_read() {
    let sandbox = Sandbox::new("control-watch-audit", &vault_config());
    let account = account_with_a_key();
    let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
    let listener = EventListener::start(sandbox.control().watch().unwrap());
    let mut control = sandbox.control();

    vault_of(control.call(&Request::VaultUnlock));
    listener.until(&Event::Audit);
    // The event follows the write: what it announces is already in the log.
    let Response::AuditTail { records } = control.call(&Request::AuditTail { limit: 10 }).unwrap()
    else {
        panic!("(audit-tail): expected the records");
    };
    let unlocks = records
        .iter()
        .filter(|record| {
            record.event.action == chaveiro_proto::AuditAction::Unlock
                && record.event.outcome == chaveiro_proto::AuditOutcome::Allowed
        })
        .count();
    assert_eq!(unlocks, 1, "(unlocks in the log after the audit event): received: {records:?}");
}

#[test]
fn watchers_are_capped_and_a_refused_one_keeps_its_connection() {
    let sandbox = Sandbox::new("control-watch-cap", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let _watching: Vec<_> =
        (0..crate::events::MAX_SUBSCRIBERS).map(|_| sandbox.control().watch().unwrap()).collect();
    let mut control = sandbox.control();
    let refused = refusal(control.call(&Request::Watch));
    assert_eq!(refused.reason.as_deref(), Some("too-many-watchers"), "received: {refused}");
    assert!(matches!(control.call(&Request::SshKeys), Ok(Response::SshKeys { .. })));
}

/// A connection that has subscribed to events and is not read from again, the way a
/// watcher that hung or was suspended looks to the daemon.
fn subscribed_and_never_read(sandbox: &Sandbox) -> Stream {
    let mut stream = Stream::connect(&sandbox.options.paths.control).unwrap();
    stream.write_all(b"{\"version\":1,\"request\":\"watch\"}\n").unwrap();
    let mut answer = Vec::new();
    let mut byte = [0_u8; 1];
    while answer.last() != Some(&b'\n') {
        io::Read::read_exact(&mut stream, &mut byte).unwrap();
        answer.push(byte[0]);
    }
    let answer = String::from_utf8(answer).unwrap();
    assert!(answer.contains("watching"), "(watch): expected the subscription | received: {answer}");
    stream
}

#[test]
fn a_watcher_that_stops_reading_loses_its_connection_within_a_few_seconds() {
    let sandbox = Sandbox::new("control-watch-stuck", &config_with_key("work"));
    let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let hub = daemon.events();

    // Publish more than the connection buffers hold, a few at a time so that the
    // forwarding thread keeps up until the buffer is full. The hub drops a subscriber
    // whose queue is full, and that should happen only once the thread is blocked in a
    // write. On a busy machine the thread can also fall behind before that, which
    // proves nothing: that attempt is thrown away and a new connection tried.
    let fill_until_dropped = || {
        let stuck = subscribed_and_never_read(&sandbox);
        let give_up = std::time::Instant::now() + Duration::from_secs(60);
        let mut published = 0_u32;
        while hub.held() > 0 {
            assert!(
                std::time::Instant::now() < give_up,
                "(buffer): expected it full after {published} events | received: still \
                 draining"
            );
            for _ in 0..4 {
                hub.publish(&Event::SshKeys);
                published += 1;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        (stuck, published)
    };
    let mut attempts = Vec::new();
    let (mut stuck, published) = loop {
        let (stuck, published) = fill_until_dropped();
        if published > 100 {
            break (stuck, published);
        }
        attempts.push(published);
        assert!(
            attempts.len() < 5,
            "(buffer): expected more than 100 events to fill it | received: {attempts:?} in \
             five attempts, the subscriber was dropped before the connection was blocked"
        );
    };

    // The thread is blocked now. The daemon ends the connection by itself: writing to
    // it fails once the daemon has closed its end.
    let started = std::time::Instant::now();
    let patience = Duration::from_secs(10);
    while stuck.write_all(b"\n").is_ok() {
        assert!(
            started.elapsed() < patience,
            "(stuck watcher): expected its connection closed within {patience:?} | received: \
             still open after {published} events"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn stopping_is_in_every_watchers_connection_by_the_time_the_daemon_has_stopped() {
    // The process ends when `wait` returns, so what is not written by then is lost.
    // Fifty rounds take about 1.5 s on an idle machine. A loaded one took over a minute
    // and nextest killed the test (#336), so the rounds stop once the budget is spent:
    // each one that runs is a whole check.
    let budget = Duration::from_secs(15);
    let started = std::time::Instant::now();
    for round in 0..50 {
        if round > 0 && started.elapsed() > budget {
            break;
        }
        let sandbox = Sandbox::new(&format!("control-stopping-{round}"), &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut watcher = subscribed_and_never_read(&sandbox);
        daemon.stopper().stop(StopReason::Requested);
        let _ = daemon.wait();
        assert!(
            watcher.input_waiting(),
            "(round {round}): expected the stopping event in the connection when the daemon \
             returned | received: nothing yet"
        );
        let mut line = String::new();
        BufReader::new(&mut watcher).read_line(&mut line).unwrap();
        assert_eq!(line, "{\"event\":\"stopping\"}\n", "(round {round})");
    }
}

#[test]
fn a_watcher_hears_the_daemon_stop() {
    let sandbox = Sandbox::new("control-watch-stop", &config_with_key("work"));
    let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let listener = EventListener::start(sandbox.control().watch().unwrap());
    daemon.stopper().stop(StopReason::Requested);
    let _ = daemon.wait();
    listener.until(&Event::Stopping);
}
