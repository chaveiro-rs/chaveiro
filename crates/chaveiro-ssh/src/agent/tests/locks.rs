// SPDX-License-Identifier: GPL-3.0-or-later

//! What a lock does to a request that is under way.

use std::sync::atomic::AtomicBool;

use super::*;

/// A key file during whose next unlock `event` happens, after the passphrase was checked
/// and before the agent has the key: where a slow key derivation leaves room for a lock.
struct SlowKeyFile {
    file: FileKeySource,
    event: Mutex<Option<WhileOpen>>,
}

impl KeySource for SlowKeyFile {
    fn protection(&self) -> Protection {
        self.file.protection()
    }

    fn unlock(&self, secret: Option<&str>) -> Result<SecretBytes, UnlockError> {
        let key = self.file.unlock(secret);
        let event = self.event.lock().unwrap().take();
        if let Some(WhileOpen(event)) = event {
            event();
        }
        key
    }
}

/// Serves the encrypted fixture key as `work` under `policy`. Every key is locked while the
/// first passphrase typed for it is checked.
fn locked_while_the_passphrase_is_checked(policy: KeyPolicy) -> Harness {
    let harness = Harness::new();
    let fixture = FixtureKey::new("id_ed25519");
    let (file, public) = FileKeySource::open(&fixture.path, false).unwrap();
    let agent = Arc::clone(&harness.agent);
    let event = WhileOpen(Box::new(move || {
        agent.lock(None);
    }));
    harness.agent.replace_keys(vec![KeyEntry {
        name: "work".to_owned(),
        public,
        policy,
        kind: proto::KeySource::File,
        source: KeyBacking::PrivateKey(Box::new(SlowKeyFile {
            file,
            event: Mutex::new(Some(event)),
        })),
        certificate: None,
    }]);
    Harness { fixtures: vec![fixture], ..harness }
}

/// A key `work` from the encrypted fixture that one signature unlocked for the session.
fn unlocked_key() -> Harness {
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    let data = sshsig_data("git");
    assert_signed(&sign_git(&harness, &ed25519()), &ed25519(), &data);
    harness
}

fn sign_git(harness: &Harness, blob: &[u8]) -> Vec<u8> {
    call(&mut harness.local(), sign_request(blob, &sshsig_data("git"), 0))
}

#[track_caller]
fn assert_refused_by_the_lock(case: &str, harness: &Harness, reply: &[u8]) {
    assert_eq!(reply, [FAILURE], "({case}): expected FAILURE 5 | received: {reply:?}");
    let event = harness.audit.last();
    assert_eq!(
        (event.action, event.outcome, event.reason.as_deref()),
        (AuditAction::Sign, AuditOutcome::Refused, Some(LOCKED_MEANWHILE)),
        "({case}): expected the lock as the reason"
    );
}

/// Regression: the key was opened before the dialog, so a click after a lock signed with it.
#[test]
fn a_lock_during_a_click_refuses_the_signature_whatever_keeps_the_key() {
    type Serve = fn() -> (Harness, Vec<u8>, Arc<AtomicBool>);
    let kinds: [(&str, Serve); 4] = [
        ("a retained key file", || (unlocked_key(), ed25519(), Arc::default())),
        ("a key file without a passphrase", || {
            let confirm = policy(Gate::Confirm, Retention::Never);
            let blob = fixture_public_blob("id_ed25519_plain");
            (Harness::with_key("id_ed25519_plain", confirm), blob, Arc::default())
        }),
        ("a vault key", || {
            let (harness, unlocked) = harness_with_sealed_vault_key(KeyPolicy::vault_default());
            unlocked.store(true, Ordering::SeqCst);
            (harness, fixture_public_blob("id_ed25519_plain"), unlocked)
        }),
        ("a key on a device", || {
            let (harness, _, blob) = device_harness(policy(Gate::Confirm, Retention::Never));
            (harness, blob, Arc::default())
        }),
    ];
    for (kind, serve) in kinds {
        // The dialog is withdrawn by the lock; or the click is already on its way.
        for click_is_faster in [false, true] {
            let case = format!("{kind}, the click before the withdrawal: {click_is_faster}");
            let (harness, blob, vault_unlocked) = serve();
            let agent = Arc::clone(&harness.agent);
            harness.approver.while_next_dialog_is_open(move || {
                agent.lock(None);
                vault_unlocked.store(false, Ordering::SeqCst);
            });
            if click_is_faster {
                harness.approver.answer_before_the_next_withdrawal();
            }
            harness.approver.answer(Answer { burst: true, ..Answer::approve() });

            let reply = sign_git(&harness, &blob);

            assert_refused_by_the_lock(&case, &harness, &reply);
            assert_eq!(
                harness.approver.requests().last().map(|request| request.ask),
                Some(proto::Ask::Confirm),
                "({case}): expected the dialog of a click"
            );
            let entry = harness.agent.entry_where(|_| true).unwrap();
            let lineage = requester(100, "ssh-keygen", false).lineage.unwrap();
            let granted = harness.agent.burst_covers(
                &entry,
                &Origin::Local,
                Some(&lineage),
                &policy_in_effect(&entry),
                harness.clock.now(),
            );
            assert!(!granted, "({case}): expected no burst | received: a grant");
        }
    }
}

/// Regression: a lock that came while a reload had the key dropped did not reach the request
/// that waited, and the key signed once another reload brought it back.
#[test]
fn a_lock_while_a_reload_has_the_key_dropped_refuses_the_signature() {
    let confirm = policy(Gate::Confirm, Retention::Never);
    let mut harness = Harness::with_key("id_ed25519_plain", confirm.clone());
    let back = harness.entry("work", "id_ed25519_plain", confirm);
    let agent = Arc::clone(&harness.agent);
    harness.approver.while_next_dialog_is_open(move || {
        agent.replace_keys(Vec::new());
        agent.lock(None);
        agent.replace_keys(vec![back]);
    });
    harness.approver.answer(Answer::approve());

    let reply = sign_git(&harness, &fixture_public_blob("id_ed25519_plain"));

    assert_refused_by_the_lock("dropped, locked and back", &harness, &reply);
}

/// A vault locks by its own timer or command, which locks no key of the agent by name.
#[test]
fn a_vault_that_locks_by_itself_during_a_click_refuses_the_signature() {
    for after_the_click in [false, true] {
        let (harness, unlocked) = harness_with_sealed_vault_key(KeyPolicy::vault_default());
        unlocked.store(true, Ordering::SeqCst);
        let vault_locks = move || unlocked.store(false, Ordering::SeqCst);
        if after_the_click {
            harness.approver.after_next_answer_is_accepted(vault_locks);
        } else {
            harness.approver.while_next_dialog_is_open(vault_locks);
        }
        harness.approver.answer(Answer::approve());

        let reply = sign_git(&harness, &fixture_public_blob("id_ed25519_plain"));

        let case = format!("the vault locked after the click: {after_the_click}");
        assert_refused_by_the_lock(&case, &harness, &reply);
    }
}

#[test]
fn a_lock_after_the_answer_was_accepted_and_before_the_signature_still_wins() {
    for by_passphrase in [false, true] {
        let harness = if by_passphrase {
            Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::Session))
        } else {
            unlocked_key()
        };
        let agent = Arc::clone(&harness.agent);
        harness.approver.after_next_answer_is_accepted(move || {
            agent.lock(None);
        });
        harness.approver.answer(if by_passphrase {
            Answer::secret(PASSPHRASE)
        } else {
            Answer::approve()
        });
        let reply = sign_git(&harness, &ed25519());
        let case = format!("approved with the passphrase: {by_passphrase}");
        assert_refused_by_the_lock(&case, &harness, &reply);
        assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked, "({case}): key state");
    }
}

/// The judgement of an answer and what is kept of it are two steps, and a lock can fall
/// between them.
#[test]
fn an_approval_from_before_a_lock_stores_nothing() {
    let confirm = policy(Gate::Confirm, Retention::Session);
    let harness = Harness::with_key("id_ed25519", confirm.clone());
    let entry = harness.agent.entry_where(|_| true).unwrap();
    let key = KeyAtHand::unlock(&entry, Some(PASSPHRASE)).unwrap();
    let lineage = requester(100, "ssh-keygen", false).lineage.unwrap();
    let now = harness.clock.now();
    let before = harness.agent.state().locks_of(&entry);
    harness.agent.lock(None);
    let after = harness.agent.state().locks_of(&entry);
    for (case, locks_seen, expected) in
        [("before the lock", before, Err(LockedMeanwhile)), ("after it", after, Ok(true))]
    {
        let approved = Approved {
            key: None,
            locks_seen,
            retain: Some(Retention::Session),
            burst: Some(Duration::from_secs(30)),
            session: None,
            by_quick_unlock: false,
        };
        let origin = Origin::Local;
        let kept = harness.agent.apply(
            &entry,
            &key,
            &origin,
            None,
            Some(&lineage),
            &approved,
            &confirm,
            now,
        );
        assert_eq!(kept, expected, "(approved {case})");
        let granted = harness.agent.burst_covers(&entry, &origin, Some(&lineage), &confirm, now);
        let unlocked = harness.agent.statuses()[0].state != KeyState::Locked;
        let stored = expected.is_ok();
        assert_eq!((granted, unlocked), (stored, stored), "(approved {case}): burst, unlocked");
    }
}

#[test]
fn a_lock_of_another_key_leaves_an_open_dialog_alone() {
    let mut harness = Harness::new();
    let confirm = policy(Gate::Confirm, Retention::Session);
    let mut relocking = confirm.clone();
    relocking.relock_on = BTreeSet::from([RelockEvent::ScreenLock]);
    let entries = vec![
        harness.entry("work", "id_ed25519_plain", confirm),
        harness.entry("other", "id_ecdsa_p256", relocking),
    ];
    harness.agent.replace_keys(entries);
    let agent = Arc::clone(&harness.agent);
    harness.approver.while_next_dialog_is_open(move || {
        agent.lock(Some("other"));
        // `work` does not list the event.
        agent.relock(RelockEvent::ScreenLock);
    });
    harness.approver.answer(Answer::approve());
    let blob = fixture_public_blob("id_ed25519_plain");
    assert_signed(&sign_git(&harness, &blob), &blob, &sshsig_data("git"));
}

/// Regression: a lock that ran while the key derivation of a typed passphrase did found
/// nothing to lock, and the key and its grants were stored after it.
#[test]
fn a_lock_while_the_passphrase_of_a_signature_is_checked_keeps_nothing() {
    let key_policy = KeyPolicy {
        sign_session: Duration::from_secs(3600),
        ..policy(Gate::Confirm, Retention::Session)
    };
    for (case, answer) in [
        ("with a burst", Answer { burst: true, ..Answer::secret(PASSPHRASE) }),
        ("with a signing session", Answer { session: true, ..Answer::secret(PASSPHRASE) }),
    ] {
        let harness = locked_while_the_passphrase_is_checked(key_policy.clone());
        harness.approver.answer(answer);

        let reply = sign_git(&harness, &ed25519());

        assert_refused_by_the_lock(case, &harness, &reply);
        assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked, "({case}): key state");
        assert_eq!(harness.agent.sign_sessions(), [], "({case}): expected no signing session");

        // Typed again with no lock, it unlocks; the click after it shows that no grant was left.
        harness.approver.answer(Answer::secret(PASSPHRASE));
        assert_signed(&sign_git(&harness, &ed25519()), &ed25519(), &sshsig_data("git"));
        harness.approver.answer(Answer::approve());
        assert_signed(&sign_git(&harness, &ed25519()), &ed25519(), &sshsig_data("git"));
        let asked: Vec<proto::Ask> =
            harness.approver.requests().iter().map(|request| request.ask).collect();
        assert_eq!(
            asked,
            [proto::Ask::Passphrase, proto::Ask::Passphrase, proto::Ask::Confirm],
            "({case}): expected a dialog for each signature"
        );
    }
}

/// Regression: as above, for `chaveiro ssh unlock`, in the dialog and in a terminal.
#[test]
fn a_lock_while_the_passphrase_of_an_unlock_is_checked_leaves_the_key_locked() {
    for in_a_terminal in [false, true] {
        let harness =
            locked_while_the_passphrase_is_checked(policy(Gate::None, Retention::Session));
        let terminal = in_a_terminal.then(ScriptedApprover::terminal);
        if in_a_terminal {
            harness.approver.set_available(Prompter::Unavailable);
        }
        terminal.as_ref().unwrap_or(&harness.approver).answer(Answer::secret(PASSPHRASE));

        let unlocked = unlock_work(&harness, None, terminal.as_ref());

        let case = format!("in a terminal: {in_a_terminal}");
        assert_eq!(unlocked, Err(KeyUnlockRefusal::LockedMeanwhile), "({case})");
        assert_eq!(harness.agent.statuses()[0].state, KeyState::Locked, "({case}): key state");
        let event = harness.audit.last();
        assert_eq!(
            (event.action, event.outcome, event.reason.as_deref()),
            (AuditAction::Unlock, AuditOutcome::Refused, Some(LOCKED_MEANWHILE)),
            "({case}): expected the lock as the reason"
        );
    }
}

/// The key was locked when the dialog opened, and the passphrase typed after the lock is
/// proof made after it: someone back at a locked screen can answer the dialog that waited.
#[test]
fn a_passphrase_typed_after_a_lock_still_unlocks() {
    let harness = Harness::with_key("id_ed25519", policy(Gate::None, Retention::Session));
    let agent = Arc::clone(&harness.agent);
    harness.approver.while_next_dialog_is_open(move || {
        agent.lock(None);
    });
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&sign_git(&harness, &ed25519()), &ed25519(), &sshsig_data("git"));
    assert_eq!(harness.agent.statuses()[0].state, KeyState::Unlocked { remaining: None });
}

/// Regression: no secret of a device's key is held, and a touch or a PIN given after the
/// lock signed all the same.
#[test]
fn a_lock_while_a_device_waits_for_a_touch_or_a_pin_refuses_the_signature() {
    for during_pin in [false, true] {
        let (harness, device, blob) = device_harness(policy(Gate::None, Retention::Never));
        let agent = Arc::clone(&harness.agent);
        let lock = move || {
            agent.lock(None);
        };
        if during_pin {
            wanting_pin(&device, "482913");
            harness.approver.answer(Answer::secret("482913"));
            harness.approver.while_next_dialog_is_open(lock);
        } else {
            *device.during_next_touch.lock().unwrap() = Some(WhileOpen(Box::new(lock)));
        }
        let reply = sign_git(&harness, &blob);
        let case = format!("while the PIN is asked: {during_pin}");
        assert_refused_by_the_lock(&case, &harness, &reply);
        let signatures = usize::from(!during_pin);
        assert_eq!(device.requests().len(), signatures, "({case}): signatures of the device");
    }
}

/// Running out is no lock: the click was given in time, so the request goes on with the
/// question a locked key has.
#[test]
fn a_key_that_runs_out_during_a_click_asks_for_the_passphrase_next() {
    let minute = Duration::from_secs(60);
    let harness = Harness::with_key("id_ed25519", policy(Gate::Confirm, Retention::For(minute)));
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&sign_git(&harness, &ed25519()), &ed25519(), &sshsig_data("git"));

    let (agent, clock) = (Arc::clone(&harness.agent), harness.clock.clone());
    harness.approver.while_next_dialog_is_open(move || {
        clock.advance(minute);
        agent.sweep();
    });
    harness.approver.answer(Answer::approve());
    harness.approver.answer(Answer::secret(PASSPHRASE));
    assert_signed(&sign_git(&harness, &ed25519()), &ed25519(), &sshsig_data("git"));

    let asked: Vec<proto::Ask> =
        harness.approver.requests().iter().map(|request| request.ask).collect();
    assert_eq!(asked, [proto::Ask::Passphrase, proto::Ask::Confirm, proto::Ask::Passphrase]);
}

/// Regression: the vault counted a use for each request, so refused ones kept it from
/// locking by `lock_after`.
#[test]
fn a_vault_key_is_opened_only_for_a_request_that_signs() {
    let vault = FakeVaultQuickUnlock::default();
    let (harness, unlocked) = serve_sealed_vault_key(
        Harness::new(),
        KeyPolicy::vault_default(),
        KeyPolicy::vault_default(),
        Vec::new(),
        &vault,
    );
    unlocked.store(true, Ordering::SeqCst);
    let blob = fixture_public_blob("id_ed25519_plain");

    harness.approver.script(Dialog::TimedOut);
    assert_failure(&sign_git(&harness, &blob));
    harness.approver.answer(Answer::deny());
    assert_failure(&sign_git(&harness, &blob));
    // Held back by the pause after the refusal.
    assert_failure(&sign_git(&harness, &blob));
    assert_eq!(vault.opened(), 0, "(refused requests): expected the key never opened");

    harness.clock.advance(chaveiro_core::refusal_pause::REFUSAL_PAUSE);
    harness.approver.answer(Answer { burst: true, ..Answer::approve() });
    assert_signed(&sign_git(&harness, &blob), &blob, &sshsig_data("git"));
    assert_signed(&sign_git(&harness, &blob), &blob, &sshsig_data("git"));
    assert_eq!(vault.opened(), 2, "(a click, then its burst): expected one open for each");
}

/// The vault is unlocked and the item no longer holds the listed key, which only opening it
/// shows: the request asks for the master password, and says what changed.
#[test]
fn a_key_that_will_not_open_is_asked_for_and_ends_with_the_reason() {
    for gate in [Gate::None, Gate::Confirm] {
        let vault = FakeVaultQuickUnlock::default();
        let carried = KeyPolicy { gate, ..KeyPolicy::vault_default() };
        let (harness, unlocked) = serve_sealed_vault_key(
            Harness::new(),
            KeyPolicy::vault_default(),
            carried,
            Vec::new(),
            &vault,
        );
        unlocked.store(true, Ordering::SeqCst);
        vault.change_the_key();
        if gate == Gate::Confirm {
            harness.approver.answer(Answer::approve());
        }
        harness.approver.answer(Answer::secret(MASTER_PASSWORD));

        assert_failure(&sign_git(&harness, &fixture_public_blob("id_ed25519_plain")));

        let asked = harness.approver.requests().last().map(|request| request.ask);
        assert_eq!(asked, Some(proto::Ask::MasterPassword), "({gate:?}): last dialog");
        assert_eq!(harness.audit.last().reason.as_deref(), Some("key-changed"), "({gate:?})");
    }
}
