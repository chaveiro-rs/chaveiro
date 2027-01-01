// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::time::Instant;

use chaveiro_ssh::key::{PublicKeyInfo, UnlockError};

use super::*;
use crate::vault::tests::{
    BlockingKdf, FakeVaultAccount, MASTER_PASSWORD, fixture, quick_context, read_only_service,
    service, strict_policy,
};
use crate::vault::{QuickUnlockLimits, QuickUnlockOutcome, SyncError, VaultAccount, VaultState};

#[test]
fn password_unlocks_a_locked_vault_and_is_only_checked_against_an_unlocked_one() {
    let (service, changes) = service(FakeVaultAccount::locked());
    assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
    assert!(!service.state().is_unlocked());
    assert!(changes.try_recv().is_err(), "(wrong password): expected no change announced");

    service.prove_password(MASTER_PASSWORD).unwrap();
    assert!(service.state().is_unlocked());
    assert_eq!(changes.try_recv(), Ok(VaultChange::Unlocked));

    // Unlocked already: the password is checked, nothing changes.
    assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert!(service.state().is_unlocked());
    assert!(changes.try_recv().is_err(), "(check only): expected no change announced");
}

/// A service whose account derives typed passwords through a [`BlockingKdf`].
struct Deriving {
    service: Arc<VaultService>,
    changes: mpsc::Receiver<VaultChange>,
    kdf: Arc<BlockingKdf>,
}

impl Deriving {
    fn of(account: FakeVaultAccount) -> Self {
        let kdf = Arc::new(BlockingKdf::default());
        let (service, changes) = service(account.with_blocking_kdf(&kdf));
        Self { service, changes, kdf }
    }

    /// A vault with one key: locked, where a password unlocks, or `unlocked`, where it
    /// is checked.
    fn with_a_key(unlocked: bool) -> Self {
        let account = FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy());
        Self::of(if unlocked { account.already_unlocked() } else { account })
    }

    /// Proves `password` on another thread, lets `during` act on the service while the
    /// key is being derived, then lets the derivation finish.
    fn prove_during(
        &self,
        password: &str,
        during: impl Fn(&VaultService),
    ) -> Result<(), VaultError> {
        self.prove_through(password, &[&during])
    }

    /// As [`Deriving::prove_during`], with one of `rounds` for each derivation the
    /// proof is expected to run. Any beyond them runs through.
    fn prove_through(
        &self,
        password: &str,
        rounds: &[&dyn Fn(&VaultService)],
    ) -> Result<(), VaultError> {
        let service = &self.service;
        std::thread::scope(|scope| {
            let proving = scope.spawn(move || service.prove_password(password));
            for (round, during) in (1..).zip(rounds) {
                self.kdf.wait_for_start(round);
                during(service);
                if round as usize == rounds.len() {
                    self.kdf.let_all_finish();
                } else {
                    self.kdf.let_one_finish();
                }
            }
            proving.join().unwrap()
        })
    }

    /// What a proof that went through leaves behind: the password proved, the vault
    /// marked used since `last_used`, and no derived key kept.
    fn assert_proved(&self, last_used: Instant) {
        assert_eq!(self.kdf.keys_held(), 0, "(proved): expected every derived key dropped");
        assert!(self.service.password_proved_since_start(), "(proved): expected a proof");
        assert!(self.service.last_used() > last_used, "(proved): expected the vault used");
    }

    /// How often the unlock was announced since last asked.
    fn unlocks_announced(&self) -> usize {
        self.changes.try_iter().filter(|change| *change == VaultChange::Unlocked).count()
    }

    /// Signs with the key of [`Deriving::with_a_key`], as far as the vault goes.
    fn key_for_signing(service: &VaultService) -> Result<(), UnlockError> {
        let public = PublicKeyInfo::from_openssh_line(&fixture("id_ed25519_plain.pub")).unwrap();
        service.private_key("item-1", &public.blob).map(drop)
    }

    /// What a proof that was thrown away leaves behind: no key, nothing recorded as
    /// proved or used since `last_used`, no unlock announced.
    fn assert_nothing_proved(&self, last_used: Instant) {
        assert_eq!(self.kdf.keys_held(), 0, "(thrown away): expected the derived key dropped");
        assert!(
            !self.service.password_proved_since_start(),
            "(thrown away): expected no password proved | received: one"
        );
        assert_eq!(self.service.last_used(), last_used, "(thrown away): expected no use");
        let announced: Vec<_> = self.changes.try_iter().collect();
        assert!(
            !announced.contains(&VaultChange::Unlocked),
            "(thrown away): expected no unlock announced | received: {announced:?}"
        );
    }
}

/// The refusal of a derivation whose vault was not left as it was, naming `because`.
#[track_caller]
fn assert_superseded(proved: Result<(), VaultError>, because: &str) {
    assert!(
        matches!(&proved, Err(VaultError::Unavailable(reason))
            if reason.starts_with("(password result)") && reason.contains(because)),
        "(password result): expected it refused for {because:?} | received: {proved:?}"
    );
}

#[test]
fn the_state_the_keys_and_signatures_answer_while_a_password_is_derived() {
    for unlocked in [false, true] {
        let deriving = Deriving::with_a_key(unlocked);
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
            // Asked first: a derivation that held the account would hang what follows.
            assert!(
                service.account.try_lock().is_ok(),
                "(unlocked: {unlocked}): expected the account free during the KDF | \
                 received: held"
            );
            assert_eq!(service.state().is_unlocked(), unlocked);
            assert_eq!(service.ssh_keys().len(), 1);
            if unlocked {
                let signed = Deriving::key_for_signing(service);
                assert!(signed.is_ok(), "(signature during a check): received: {signed:?}");
            }
        });
        assert_eq!(proved, Ok(()), "(unlocked: {unlocked})");
        assert!(deriving.service.state().is_unlocked());
    }
}

#[test]
fn a_lock_asked_for_while_a_password_is_derived_wins() {
    for unlocked in [false, true] {
        let deriving = Deriving::with_a_key(unlocked);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
            assert_eq!(service.lock("test"), unlocked, "(lock during the KDF)");
        });
        assert_superseded(proved, "a lock request");
        assert!(!deriving.service.state().is_unlocked(), "(unlocked: {unlocked})");
        assert!(Deriving::key_for_signing(&deriving.service).is_err(), "no key is served");
        deriving.assert_nothing_proved(last_used);
    }
}

#[test]
fn a_logout_asked_for_while_a_password_is_derived_wins() {
    for unlocked in [false, true] {
        let deriving = Deriving::with_a_key(unlocked);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
            service.logout().unwrap();
        });
        assert_superseded(proved, "a logout or a login");
        assert_eq!(deriving.service.state(), VaultState::LoggedOut { reason: None });
        assert!(deriving.service.ssh_keys().is_empty(), "(logged out): expected no key");
        assert!(Deriving::key_for_signing(&deriving.service).is_err(), "no key is served");
        assert_eq!(deriving.kdf.started(), 1, "(logged out): expected no further derivation");
        deriving.assert_nothing_proved(last_used);
    }
}

#[test]
fn a_password_checked_across_a_sync_is_derived_again_and_proved_once() {
    let deriving = Deriving::with_a_key(true);
    let last_used = deriving.service.last_used();
    let proved = deriving.prove_through(
        MASTER_PASSWORD,
        &[&|service| service.sync().unwrap(), &|service| {
            assert!(service.account.try_lock().is_ok(), "(again): expected the account free");
            assert!(!service.password_proved_since_start(), "(again): expected no proof yet");
        }],
    );
    assert_eq!(proved, Ok(()));
    assert_eq!(deriving.kdf.started(), 2, "(derivations)");
    deriving.assert_proved(last_used);
    assert_eq!(deriving.unlocks_announced(), 0, "a check unlocks nothing");
}

/// Turning quick unlock off changes a locked account.
#[test]
fn an_unlock_across_a_change_that_leaves_the_vault_locked_is_derived_again() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let deriving = Deriving::with_a_key(false);
    let last_used = deriving.service.last_used();
    let proved = deriving.prove_through(
        MASTER_PASSWORD,
        &[&|service| service.disable_quick_unlock(&provider).unwrap(), &|service| {
            assert!(!service.state().is_unlocked(), "(again): expected it still locked");
        }],
    );
    assert_eq!(proved, Ok(()));
    assert_eq!(deriving.kdf.started(), 2, "(derivations)");
    assert!(deriving.service.state().is_unlocked());
    deriving.assert_proved(last_used);
    assert_eq!(deriving.unlocks_announced(), 1, "(announcements)");
}

#[test]
fn an_unlock_that_another_unlock_beat_ends_as_a_check() {
    for synced_too in [false, true] {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let deriving = Deriving::with_a_key(false);
        let service = &deriving.service;
        service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
        let used_by_quick_unlock = std::cell::Cell::new(service.last_used());
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
            // Asked for the first derivation only: the check after it finds nothing
            // to do.
            if service.state().is_unlocked() {
                return;
            }
            let limits = QuickUnlockLimits::default();
            let outcome = service.quick_unlock(&provider, &limits, &quick_context());
            assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
            if synced_too {
                service.sync().unwrap();
            }
            used_by_quick_unlock.set(service.last_used());
        });
        assert_eq!(proved, Ok(()), "(synced too: {synced_too})");
        assert_eq!(deriving.kdf.started(), 2, "(synced too: {synced_too}): derivations");
        assert!(deriving.service.state().is_unlocked());
        deriving.assert_proved(used_by_quick_unlock.get());
        assert_eq!(deriving.unlocks_announced(), 1, "(announcements): the quick unlock's");
    }
}

#[test]
fn a_wrong_password_is_judged_by_the_derivation_whose_account_did_not_change() {
    let deriving = Deriving::with_a_key(true);
    let last_used = deriving.service.last_used();
    let proved = deriving.prove_through("wrong", &[&|service| service.sync().unwrap()]);
    assert_eq!(proved, Err(VaultError::WrongPassword));
    assert_eq!(deriving.kdf.started(), 2, "(derivations)");
    deriving.assert_nothing_proved(last_used);
}

#[test]
fn a_vault_that_changes_under_every_derivation_is_reported_after_the_last() {
    let sync = |service: &VaultService| service.sync().unwrap();
    let deriving = Deriving::with_a_key(true);
    let last_used = deriving.service.last_used();
    let proved = deriving.prove_through(MASTER_PASSWORD, &[&sync, &sync, &sync]);
    assert_eq!(proved, Err(password_superseded("the account changed since")));
    assert_eq!(deriving.kdf.started(), PASSWORD_ROUNDS, "(derivations)");
    assert!(deriving.service.state().is_unlocked(), "a refused check locks nothing");
    deriving.assert_nothing_proved(last_used);

    // The last derivation still counts.
    let deriving = Deriving::with_a_key(true);
    let proved = deriving.prove_through(MASTER_PASSWORD, &[&sync, &sync, &|_| {}]);
    assert_eq!(proved, Ok(()));
}

#[test]
fn a_lock_or_a_logout_during_a_later_derivation_still_wins() {
    for (unlocked, logout) in [(false, false), (false, true), (true, false), (true, true)] {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let deriving = Deriving::with_a_key(unlocked);
        let last_used = deriving.service.last_used();
        let proved = deriving.prove_through(
            MASTER_PASSWORD,
            &[
                &|service| {
                    if unlocked {
                        service.sync().unwrap();
                    } else {
                        service.disable_quick_unlock(&provider).unwrap();
                    }
                },
                &|service| {
                    if logout {
                        service.logout().unwrap();
                    } else {
                        service.lock("test");
                    }
                },
            ],
        );
        assert_superseded(proved, if logout { "a logout or a login" } else { "a lock request" });
        assert_eq!(deriving.kdf.started(), 2, "(unlocked: {unlocked}, logout: {logout})");
        assert!(!deriving.service.state().is_unlocked());
        assert!(Deriving::key_for_signing(&deriving.service).is_err(), "no key is served");
        deriving.assert_nothing_proved(last_used);
    }
}

#[test]
fn a_password_is_never_derived_against_the_account_of_a_later_login() {
    for (unlocked, later) in [(false, false), (false, true), (true, false), (true, true)] {
        let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
        let deriving = Deriving::with_a_key(unlocked);
        let change = |service: &VaultService| {
            if unlocked {
                service.sync().unwrap();
            } else {
                service.disable_quick_unlock(&provider).unwrap();
            }
        };
        let relogin = |service: &VaultService| {
            service.logout().unwrap();
            service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
        };
        let rounds: &[&dyn Fn(&VaultService)] =
            if later { &[&change, &relogin] } else { &[&relogin] };
        let proved = deriving.prove_through(MASTER_PASSWORD, rounds);
        assert_superseded(proved, "a logout or a login");
        assert_eq!(
            deriving.kdf.started(),
            1 + u32::from(later),
            "(unlocked: {unlocked}): expected no derivation against the new account"
        );
        assert!(deriving.service.state().is_unlocked(), "the login's unlock stands");
        assert_eq!(deriving.kdf.keys_held(), 0);
    }
}

/// Without a logout first: the login of an account whose session the server ended.
#[test]
fn a_login_during_a_derivation_ends_the_proof() {
    for unlocked in [false, true] {
        let account = FakeVaultAccount::locked().with_login_required();
        let deriving = Deriving::of(if unlocked { account.already_unlocked() } else { account });
        let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
            service.login("ana@example.com", MASTER_PASSWORD, None, false).unwrap();
        });
        assert_superseded(proved, "a logout or a login");
        assert_eq!(deriving.kdf.started(), 1, "(unlocked: {unlocked}): derivations");
    }
}

/// The account's own lock, as after a sync that found the server ended the session:
/// nobody asked for it, and the proof does not undo it.
#[test]
fn a_vault_that_locked_itself_is_not_unlocked_by_the_proof() {
    let deriving = Deriving::with_a_key(true);
    let last_used = deriving.service.last_used();
    let proved = deriving.prove_during(MASTER_PASSWORD, |service| service.account().lock());
    assert_superseded(proved, "locked itself");
    assert!(!deriving.service.state().is_unlocked());
    assert_eq!(deriving.kdf.started(), 1, "(check): derivations");
    deriving.assert_nothing_proved(last_used);

    // An unlock that another unlock beat, before that sync.
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let deriving = Deriving::of(account);
    deriving.service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
    let used_by_quick_unlock = std::cell::Cell::new(deriving.service.last_used());
    let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
        let limits = QuickUnlockLimits::default();
        let outcome = service.quick_unlock(&provider, &limits, &quick_context());
        assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
        used_by_quick_unlock.set(service.last_used());
        server.fail_syncs_with(Some(SyncError::LoginRequired("session ended".into())));
        assert!(service.sync().is_err());
        service.account().lock();
    });
    assert_superseded(proved, "locked itself");
    assert!(!deriving.service.state().is_unlocked());
    assert_eq!(deriving.kdf.started(), 1, "(unlock): derivations");
    assert_eq!(deriving.service.last_used(), used_by_quick_unlock.get(), "(refused): use");

    // The same with a sync that locks without asking for a login.
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let account = FakeVaultAccount::locked();
    let server = account.server();
    let deriving = Deriving::of(account);
    deriving.service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
    let proved = deriving.prove_during(MASTER_PASSWORD, |service| {
        let limits = QuickUnlockLimits::default();
        let outcome = service.quick_unlock(&provider, &limits, &quick_context());
        assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
        server.change_account_keys_at_next_sync();
        assert!(service.sync().is_err());
    });
    assert_superseded(proved, "locked itself");
    assert_eq!(
        deriving.service.state(),
        VaultState::Locked { email: "ana@example.com".into(), login_required: false }
    );
    assert_eq!(deriving.kdf.started(), 1, "(no login required): derivations");
}

#[test]
fn a_lock_asked_for_while_a_proof_waits_for_the_turn_ends_it() {
    let deriving = Deriving::with_a_key(false);
    let (service, kdf) = (&deriving.service, &deriving.kdf);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| service.prove_password(MASTER_PASSWORD));
        kdf.wait_for_start(1);
        let queued = scope.spawn(|| service.prove_password(MASTER_PASSWORD));
        let deadline = Instant::now() + BlockingKdf::HANG_GUARD;
        while service.password_turn_arrivals.load(Ordering::Relaxed) < 2 {
            assert!(Instant::now() < deadline, "(queued proof): expected it at the turn");
            std::thread::yield_now();
        }
        service.lock("test");
        kdf.let_all_finish();
        assert_superseded(first.join().unwrap(), "a lock request");
        assert_superseded(queued.join().unwrap(), "a lock request");
    });
    assert!(!service.state().is_unlocked());
    assert_eq!(kdf.started(), 1, "(queued proof): expected no derivation of its own");
}

#[test]
fn a_password_is_proved_and_announced_only_once_its_derivation_is_applied() {
    let deriving = Deriving::with_a_key(false);
    let last_used = deriving.service.last_used();
    let wrong = deriving.prove_during("wrong", |_| {});
    assert_eq!(wrong, Err(VaultError::WrongPassword));
    deriving.assert_nothing_proved(last_used);

    let deriving = Deriving::with_a_key(false);
    let last_used = deriving.service.last_used();
    let right = deriving.prove_during(MASTER_PASSWORD, |service| {
        assert!(!service.password_proved_since_start());
        assert_eq!(service.last_used(), last_used);
    });
    assert_eq!(right, Ok(()));
    assert!(deriving.service.password_proved_since_start());
    assert!(deriving.service.last_used() > last_used, "expected the vault marked used");
    assert_eq!(deriving.changes.try_recv(), Ok(VaultChange::Unlocked));
    assert_eq!(deriving.kdf.keys_held(), 0);
}

#[test]
fn one_password_is_derived_at_a_time() {
    let deriving = Deriving::with_a_key(false);
    let (service, kdf) = (&deriving.service, &deriving.kdf);
    let turn_is_held = || service.password_turn.try_lock().is_err();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| service.prove_password(MASTER_PASSWORD));
        kdf.wait_for_start(1);
        assert!(turn_is_held(), "(first): expected the turn held during its KDF");
        // It waits for the first, then finds the vault unlocked and checks.
        let second = scope.spawn(|| service.prove_password("wrong"));
        kdf.let_one_finish();
        assert_eq!(first.join().unwrap(), Ok(()));
        kdf.wait_for_start(2);
        assert!(turn_is_held(), "(second): expected the turn held during its KDF");
        kdf.let_one_finish();
        assert_eq!(second.join().unwrap(), Err(VaultError::WrongPassword));
    });
    assert_eq!(kdf.most_at_once(), 1, "(derivations at once)");
}

#[test]
fn a_key_is_derived_from_the_password_with_the_account_free() {
    let deriving = Deriving::with_a_key(true);
    let (service, kdf) = (&deriving.service, &deriving.kdf);
    std::thread::scope(|scope| {
        let derived = scope.spawn(|| service.derived_key_for_password(MASTER_PASSWORD, b"l"));
        kdf.wait_for_start(1);
        assert!(
            service.password_turn.try_lock().is_err(),
            "(derived key): expected the turn held during its KDF"
        );
        assert!(
            service.account.try_lock().is_ok(),
            "(derived key): expected the account free during its KDF"
        );
        kdf.let_one_finish();
        assert!(derived.join().unwrap().is_ok());
    });
}

#[test]
fn a_lock_during_the_derivation_of_a_key_throws_the_key_away() {
    let deriving = Deriving::with_a_key(true);
    let (service, kdf) = (&deriving.service, &deriving.kdf);
    std::thread::scope(|scope| {
        let derived = scope.spawn(|| service.derived_key_for_password(MASTER_PASSWORD, b"l"));
        kdf.wait_for_start(1);
        assert!(service.lock("test"));
        kdf.let_one_finish();
        let received = derived.join().unwrap().map(|_| "a key");
        assert!(
            matches!(&received, Err(VaultError::Unavailable(reason))
                if reason.contains("try again")),
            "(lock during the KDF): expected the key thrown away | received: {received:?}"
        );
    });
}

#[test]
fn a_source_that_derives_nothing_for_a_check_answers_it_under_the_account() {
    let service = read_only_service();
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert!(service.account().start_password_check().is_none());
    assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
    service.prove_password(MASTER_PASSWORD).unwrap();
    // It started no derivation, so none is its own to finish.
    let foreign = service.account().finish_password_check(DerivedPassword::new(()));
    assert_eq!(foreign, Err(foreign_derivation().into()));
}

#[test]
fn a_derivation_of_another_kind_of_account_is_not_applied() {
    let mut account = FakeVaultAccount::locked();
    let foreign = account.finish_unlock(DerivedPassword::new(()));
    assert_eq!(foreign, Err(foreign_derivation().into()));
    assert!(!account.state().is_unlocked());
}

#[test]
fn a_finish_error_keeps_its_text_as_a_vault_error() {
    let superseded = PasswordFinishError::Superseded("what happened".to_owned());
    assert_eq!(VaultError::from(superseded), password_superseded("what happened"));
    let refused = PasswordFinishError::from(VaultError::WrongPassword);
    assert_eq!(VaultError::from(refused), VaultError::WrongPassword);
}
