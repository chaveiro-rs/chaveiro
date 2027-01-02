// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_core::policy::KeyPolicy;
use chaveiro_platform::ipc::Stream;
use chaveiro_proto::{Request, SshKeySource, SshKeyState, TerminalSecret, TerminalSubject};

use super::*;
use crate::control::tests::{TypingUser, account_with_a_key, refusal, vault_config};
use crate::daemon::Daemon;
use crate::daemon::tests::{
    PASSPHRASE_SCRIPT, Sandbox, config_with_key, headless, scripted, sign_a_file_with,
    start_headless_with_vault, start_with_vault,
};
use crate::test_support::audit_lines;
use crate::vault::tests::FakeVaultAccount;

#[test]
fn keys_show_state_and_policy_and_lock_on_request() {
    let sandbox = Sandbox::new("control-keys", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let mut control = sandbox.control();
    let keys = |control: &mut chaveiro_proto::Client<Stream>| match control
        .call(&Request::SshKeys)
        .unwrap()
    {
        Response::SshKeys { keys } => keys,
        other => panic!("expected the keys | received: {other:?}"),
    };

    let listed = keys(&mut control);
    assert_eq!(listed.len(), 1);
    let key = &listed[0];
    assert_eq!((key.name.as_str(), key.algorithm.as_str()), ("work", "ED25519"));
    assert_eq!(key.source, SshKeySource::File);
    assert_eq!(key.state, SshKeyState::Locked);
    assert_eq!(key.passphrase, Some(true), "(encrypted key file): expected a passphrase");
    assert!(key.fingerprint.starts_with("SHA256:"), "received: {}", key.fingerprint);
    assert!(key.public_key.starts_with("ssh-ed25519 AAAA"), "received: {}", key.public_key);
    assert!(key.public_key.ends_with(" work"), "received: {}", key.public_key);
    assert_eq!(key.policy.gate, "none");
    assert_eq!(key.policy.origins, ["local"]);

    // One signature unlocks the key; the same connection sees the change.
    assert_eq!(sandbox.sign_a_file()[0], 14);
    assert!(matches!(keys(&mut control)[0].state, SshKeyState::Unlocked { .. }));

    let locked = control.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
    assert_eq!(locked, Response::SshLocked { locked: 1 });
    assert_eq!(keys(&mut control)[0].state, SshKeyState::Locked);
    // Recorded like a vault lock: why, by whom, and which key.
    let Response::AuditTail { records } = control.call(&Request::AuditTail { limit: 1 }).unwrap()
    else {
        panic!("(audit-tail): expected records");
    };
    let event = &records[0].event;
    assert_eq!(
        (event.action, event.reason.as_deref(), event.subject.as_deref()),
        (chaveiro_core::audit::AuditAction::Lock, Some("user"), Some("work")),
        "(ssh lock record): received {event:?}"
    );
    assert_eq!(event.subject_id.as_deref(), Some(key.fingerprint.as_str()));
    assert_eq!(event.origin.as_deref(), Some("local"), "(ssh lock record): expected origin");
    assert!(event.process.is_some(), "(ssh lock record): expected the requesting process");
    // Nothing is left to lock, and a lock that locked nothing is not recorded.
    assert_eq!(
        control.call(&Request::SshLock { key: None }).unwrap(),
        Response::SshLocked { locked: 0 }
    );
    let Response::AuditTail { records: after } =
        control.call(&Request::AuditTail { limit: 1 }).unwrap()
    else {
        panic!("(audit-tail): expected records");
    };
    assert_eq!(after, records, "(empty lock): expected no new record");
}

#[test]
fn locking_an_unknown_key_names_the_served_ones() {
    let sandbox = Sandbox::new("control-unknown", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let error = refusal(sandbox.control().call(&Request::SshLock { key: Some("wrok".into()) }));
    assert_eq!(error.code, ErrorCode::UnknownKey);
    assert_eq!(error.message, "(key): expected one of: work | received: \"wrok\"");
}

#[test]
fn an_unknown_key_when_none_is_served_says_so_and_where_to_look() {
    let error = unknown_key(&[], "nosuch");
    assert_eq!(error.code, ErrorCode::UnknownKey);
    assert_eq!(
        error.message,
        "(key): expected the name of a served key | received: \"nosuch\"; no key is served, \
         `chaveiro ssh keys` says why"
    );
}

const PASSPHRASE: &str = "correct horse battery staple";

/// The reply an agent client gets for a refused signature: SSH_AGENT_FAILURE.
const AGENT_FAILURE: [u8; 1] = [5];

fn ssh_unlock(key: &str, keep_for: Option<&str>) -> Request {
    Request::SshUnlock { key: key.into(), keep_for: keep_for.map(str::to_owned) }
}

#[test]
fn ssh_unlock_in_the_terminal_lets_a_key_sign_with_no_display() {
    let sandbox = Sandbox::new("control-ssh-unlock", &config_with_key("work"));
    let _daemon = Daemon::start_with(&sandbox.options, headless()).unwrap();
    // With no display a signature finds nobody to ask, and the terminal is no help.
    assert_eq!(sandbox.sign_a_file(), AGENT_FAILURE);
    let mut control = sandbox.control();
    let mut user = TypingUser::typing(&["guess", PASSPHRASE]);

    let unlocked = user.call(&mut control, &ssh_unlock("work", Some("1h"))).unwrap();

    assert_eq!(
        unlocked,
        Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: Some(3600) }
    );
    assert_eq!(user.rejections(), [None, Some("Wrong passphrase. Try again.")]);
    assert_eq!(user.asked[0].ask, TerminalSecret::Passphrase);
    assert!(
        matches!(&user.asked[0].subject, TerminalSubject::SshKey { name, .. } if name == "work"),
        "received: {:?}",
        user.asked[0].subject
    );
    // gate = "none": the unlocked key signs with nobody to ask.
    assert_eq!(sandbox.sign_a_file()[0], 14);

    // The same connection goes on, and a second unlock asks nothing.
    let again = user.call(&mut control, &ssh_unlock("work", None)).unwrap();
    assert!(
        matches!(again, Response::SshUnlocked { already: true, remaining_seconds: Some(seconds), .. } if seconds <= 3600),
        "received: {again:?}"
    );
    assert_eq!(user.asked.len(), 2);

    let audit = audit_lines(&sandbox);
    let unlock = audit.iter().find(|line| line.contains(r#""action":"unlock""#)).unwrap();
    assert!(
        unlock.contains(r#""outcome":"allowed""#)
            && unlock.contains(r#""subject":"work""#)
            && unlock.contains(r#""approval":"passphrase""#)
            && unlock.contains(r#""process":{"pid":"#),
        "received: {unlock}"
    );
}

#[test]
fn ssh_unlock_says_why_it_cannot_ask_or_must_not() {
    let gui_only = format!("{}prompt = \"gui-only\"\n", config_with_key("work"));
    let sandbox = Sandbox::new("control-ssh-unlock-no", &gui_only);
    let _daemon = Daemon::start_with(&sandbox.options, headless()).unwrap();
    let mut control = sandbox.control();
    let mut user = TypingUser::typing(&[PASSPHRASE]);

    let error = refusal(user.call(&mut control, &ssh_unlock("work", None)));
    assert_eq!(error.code, ErrorCode::NotAllowed);
    assert_eq!(
        error.message,
        "(ssh unlock \"work\"): expected a key that may be asked for in a terminal | \
         received: prompt = gui-only; unlock it from a graphical session"
    );
    assert!(user.asked.is_empty(), "(gui-only): expected nothing asked");

    // Without a terminal offered there is nobody to ask at all.
    let error = refusal(control.call(&ssh_unlock("work", None)));
    assert_eq!(error.code, ErrorCode::NotApproved);
    assert!(error.message.ends_with("the client offered no terminal"), "received: {error}");
    assert_eq!(error.reason.as_deref(), Some("no-prompter"), "received: {error:?}");

    let error = refusal(control.call(&ssh_unlock("work", Some("never"))));
    assert_eq!(error.code, ErrorCode::Malformed);
    assert_eq!(
        error.message,
        "(ssh unlock --for): expected a duration such as 15m or 8h, or session | received: \"never\""
    );
    let error = refusal(control.call(&ssh_unlock("wrok", None)));
    assert_eq!(error.code, ErrorCode::UnknownKey);

    let audit = audit_lines(&sandbox);
    assert!(
        audit
            .iter()
            .any(|line| line
                .contains(r#""action":"unlock","outcome":"refused","reason":"gui-only""#)),
        "received: {audit:?}"
    );
}

#[test]
fn ssh_unlock_of_a_vault_key_points_to_the_vault() {
    let sandbox = Sandbox::new("control-ssh-unlock-vault", &vault_config());
    let _daemon = start_headless_with_vault(&sandbox, account_with_a_key());
    let error = refusal(sandbox.control().call(&ssh_unlock("deploy", None)));
    assert_eq!(error.code, ErrorCode::NotAllowed);
    assert!(error.message.ends_with("run `chaveiro vault unlock`"), "received: {error}");
}

/// Regression: a vault key was opened before its dialog, which counted as a use of the
/// vault, so a background `git fetch` that nobody approved kept `lock_after` from running out.
#[test]
fn a_refused_signature_with_a_vault_key_does_not_postpone_lock_after() {
    for (script, signs) in [("deny", false), ("approve", true)] {
        let sandbox = Sandbox::new(&format!("control-sign-use-{script}"), &vault_config());
        let account = FakeVaultAccount::locked()
            .with_key("item-1", "deploy", KeyPolicy::vault_default())
            .already_unlocked();
        let daemon = start_with_vault(&sandbox, script, account);
        let served = daemon.agent().statuses();
        let key = served.iter().find(|key| key.name == "deploy").unwrap();
        let used = || daemon.state().vaults()[0].service.last_used();
        let before = used();

        let reply = sign_a_file_with(&sandbox, &key.public.blob);

        assert_eq!(reply[0] == 14, signs, "({script}): expected a signature: {signs}");
        assert_eq!(used() > before, signs, "({script}): expected a use counted: {signs}");
    }
}
