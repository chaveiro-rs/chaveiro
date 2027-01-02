// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::{Arc, Mutex, mpsc};

use chaveiro_core::secret::SecretBytes;

use super::*;
use crate::test_support::freed_memory::{following_live_blocks, live_copies};
use crate::test_support::stack_residue::{leave_a_shallow_key_schedule, residue_below};
use crate::vault::tests::{
    FAKE_CHALLENGE, FakeVaultAccount, MASTER_PASSWORD, quick_context, read_only_service, service,
};
use crate::vault::{Availability, ProviderError};

/// A service whose account turned quick unlock on, then locked.
fn enrolled_service(
    account: FakeVaultAccount,
    provider: &chaveiro_vault::account::FakeQuickUnlockProvider,
) -> (Arc<VaultService>, mpsc::Receiver<VaultChange>) {
    let (service, changes) = service(account);
    service.enable_quick_unlock(MASTER_PASSWORD, provider, &quick_context()).unwrap();
    (service, changes)
}

#[test]
fn a_started_quick_unlock_names_its_challenge_and_holds_the_turn_until_finished() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let (service, _changes) = enrolled_service(FakeVaultAccount::locked(), &provider);
    let limits = QuickUnlockLimits::default();
    let pending = service.start_quick_unlock(&limits).unwrap().expect("a locked vault");
    assert_eq!(pending.challenge(), &FAKE_CHALLENGE);
    assert!(service.quick_turn.try_lock().is_err(), "(pending): expected the turn held");
    assert_eq!(pending.finish(&provider, &quick_context()), Ok(QuickUnlockOutcome::Unlocked));
    assert!(service.quick_turn.try_lock().is_ok(), "(finished): expected the turn free");
    assert!(service.state().is_unlocked());
    assert!(
        service.start_quick_unlock(&limits).unwrap().is_none(),
        "(unlocked): expected nothing to start"
    );
}

#[test]
fn a_sync_while_an_enrolment_is_pending_leaves_it_to_be_stored() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
    let mut pending = service.start_enable_quick_unlock().unwrap();
    // The daemon's sync after an unlock ends while the dialogs are open.
    service.sync().unwrap();
    let finished = pending.finish(typed(MASTER_PASSWORD), &provider, &quick_context());
    assert_eq!(finished, Ok(()), "(after a sync): expected the enrolment stored");
}

#[test]
fn a_started_enrolment_names_its_challenge_and_counts_as_the_password() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
    let mut pending = service.start_enable_quick_unlock().unwrap();
    assert_eq!(pending.challenge(), &FAKE_CHALLENGE);
    assert_eq!(
        pending.finish(typed("wrong"), &provider, &quick_context()),
        Err(QuickUnlockFailure::WrongPassword)
    );
    assert!(!service.password_proved_since_start(), "(wrong password): expected none proved");
    // The same enrolment takes the right password next.
    pending.finish(typed(MASTER_PASSWORD), &provider, &quick_context()).unwrap();
    assert!(service.password_proved_since_start());
    assert!(matches!(
        service.quick_unlock_status(&QuickUnlockLimits::default()),
        Ok(QuickUnlockStatus::Enrolled { .. })
    ));
}

#[test]
fn the_credential_is_named_per_account_and_the_password_is_counted_once_typed() {
    let (logged_out, _changes) = service(FakeVaultAccount::logged_out());
    assert_eq!(logged_out.quick_unlock_credential(), None);

    let (service, _changes) = service(FakeVaultAccount::locked());
    assert_eq!(
        service.quick_unlock_credential().as_deref(),
        Some("chaveiro-quick-unlock-0123456789abcdef")
    );
    assert!(!service.password_proved_since_start(), "(at start): expected not yet");
    assert_eq!(service.prove_password("wrong"), Err(VaultError::WrongPassword));
    assert!(!service.password_proved_since_start(), "(wrong password): expected not yet");
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert!(service.password_proved_since_start());
}

#[test]
fn a_sandbox_names_the_credential_in_its_own_namespace() {
    let (changed, _changes) = mpsc::channel();
    let service = VaultService::in_credential_namespace(
        Box::new(FakeVaultAccount::locked()),
        changed,
        "chaveiro-0123456789abcdef",
    );
    let name = service.quick_unlock_credential().unwrap();
    assert_eq!(name, "chaveiro-0123456789abcdef-quick-unlock-0123456789abcdef");
    assert!(
        chaveiro_core::quick_unlock::is_credential_name(&name),
        "(name {name}): expected the dialog to accept it"
    );
}

#[test]
fn quick_unlock_unlocks_a_locked_vault_with_the_accounts_warnings_and_announces_it() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let (service, changes) =
        enrolled_service(FakeVaultAccount::locked().with_weak_kdf(5000), &provider);
    let limits = QuickUnlockLimits::default();
    assert!(matches!(service.quick_unlock_status(&limits), Ok(QuickUnlockStatus::Enrolled { .. })));
    assert!(changes.try_recv().is_err(), "(enabling): expected no change announced");

    assert_eq!(
        service.quick_unlock(&provider, &limits, &quick_context()),
        Ok(QuickUnlockOutcome::Unlocked)
    );
    assert!(service.state().is_unlocked());
    assert_eq!(changes.try_recv(), Ok(VaultChange::Unlocked));
    assert_eq!(service.warnings(), [VaultWarning::KdfBelowRecommended { iterations: 5000 }]);

    // Unlocked already: nothing to do, and the user is not asked.
    let derived = provider.derives();
    let again = service.quick_unlock(&provider, &limits, &quick_context());
    assert_eq!(again, Ok(QuickUnlockOutcome::AlreadyUnlocked));
    assert_eq!(provider.derives(), derived);
    assert!(changes.try_recv().is_err(), "(left alone): expected no change announced");
}

#[test]
fn a_quick_unlock_that_fails_leaves_the_vault_locked_and_says_why() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let (service, changes) = enrolled_service(FakeVaultAccount::locked(), &provider);
    let limits = QuickUnlockLimits::default();

    provider.fail_next_derive(ProviderError::Cancelled);
    assert_eq!(
        service.quick_unlock(&provider, &limits, &quick_context()),
        Err(QuickUnlockFailure::Cancelled)
    );
    provider.fail_next_derive(ProviderError::Unavailable { reason: "no Hello".into() });
    let busy = service.quick_unlock(&provider, &limits, &quick_context());
    assert!(
        matches!(&busy, Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains("no Hello")),
        "(unavailable prompt): expected the reason | received: {busy:?}"
    );
    provider.lose_credential();
    let gone = service.quick_unlock(&provider, &limits, &quick_context());
    assert!(matches!(gone, Err(QuickUnlockFailure::Invalidated(_))), "{gone:?}");
    assert_eq!(
        service.quick_unlock(&provider, &limits, &quick_context()),
        Err(QuickUnlockFailure::NotEnrolled),
        "an invalidated envelope is gone"
    );
    assert!(!service.state().is_unlocked());
    assert!(changes.try_recv().is_err(), "(failures): expected no change announced");
    // The password still works.
    service.prove_password(MASTER_PASSWORD).unwrap();
}

/// A provider that stops inside `derive` until the test lets it go, standing for a
/// Hello prompt the user has not answered. `entered` says the prompt is open.
struct GatedProvider {
    inner: chaveiro_vault::account::FakeQuickUnlockProvider,
    entered: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl GatedProvider {
    /// The provider, a receiver that hears when the prompt opens, and the sender that
    /// answers it.
    fn new() -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, opened) = mpsc::channel();
        let (answer, release) = mpsc::channel();
        let provider = Self {
            inner: chaveiro_vault::account::FakeQuickUnlockProvider::new(),
            entered,
            release: Mutex::new(release),
        };
        (provider, opened, answer)
    }
}

impl QuickUnlockKeyProvider for GatedProvider {
    fn availability(&self) -> Availability {
        self.inner.availability()
    }
    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        self.inner.enrol(challenge, context)
    }
    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let _ = self.entered.send(());
        // A test that never answers fails by timeout, not by hanging the run.
        let _ = self.release.lock().unwrap().recv_timeout(Duration::from_secs(30));
        self.inner.derive(challenge, context)
    }
    fn forget(&self) {
        self.inner.forget();
    }
}

/// A service whose account has quick unlock on, behind a [`GatedProvider`].
struct Gated {
    service: Arc<VaultService>,
    changes: mpsc::Receiver<VaultChange>,
    provider: Arc<GatedProvider>,
    opened: mpsc::Receiver<()>,
    answer: mpsc::Sender<()>,
}

impl Gated {
    fn new() -> Self {
        let (provider, opened, answer) = GatedProvider::new();
        let provider = Arc::new(provider);
        let (service, changes) = service(FakeVaultAccount::locked());
        service.enable_quick_unlock(MASTER_PASSWORD, &*provider, &quick_context()).unwrap();
        Self { service, changes, provider, opened, answer }
    }

    /// Runs `quick_unlock` on another thread, waits until the prompt is open, lets
    /// `during` act on the service, then answers the prompt.
    fn quick_unlock_during(
        &self,
        during: impl FnOnce(&VaultService),
    ) -> Result<QuickUnlockOutcome, QuickUnlockFailure> {
        let worker = {
            let (service, provider) = (Arc::clone(&self.service), Arc::clone(&self.provider));
            std::thread::spawn(move || {
                service.quick_unlock(&*provider, &QuickUnlockLimits::default(), &quick_context())
            })
        };
        self.opened
            .recv_timeout(Duration::from_secs(30))
            .expect("(prompt): expected the provider to be asked | received: nothing");
        during(&self.service);
        self.answer.send(()).unwrap();
        worker.join().unwrap()
    }
}

/// An open system prompt does not freeze the vault: the state, the key list and a lock
/// request answer while it waits.
#[test]
fn an_open_quick_unlock_prompt_does_not_hold_the_account() {
    let gated = Gated::new();
    let outcome = gated.quick_unlock_during(|service| {
        assert!(!service.state().is_unlocked());
        assert!(service.ssh_keys().is_empty());
        assert!(!service.lock("test"), "(lock request): expected the vault locked already");
    });
    // The lock request came while the prompt was open: the answer is thrown away.
    assert!(
        matches!(&outcome, Err(QuickUnlockFailure::Superseded(reason)) if reason.contains("lock request")),
        "(unlock after a lock request): expected the answer discarded | received: {outcome:?}"
    );
    assert!(!gated.service.state().is_unlocked());
    assert!(gated.changes.try_recv().is_err(), "(discarded): expected no change announced");
}

#[test]
fn a_quick_unlock_is_applied_when_nothing_happened_during_the_prompt() {
    let gated = Gated::new();
    let outcome = gated.quick_unlock_during(|service| {
        // Reads only: the vault is still locked and the account answers.
        assert!(!service.state().is_unlocked());
    });
    assert_eq!(outcome, Ok(QuickUnlockOutcome::Unlocked));
    assert!(gated.service.state().is_unlocked());
    assert_eq!(gated.changes.try_recv(), Ok(VaultChange::Unlocked));
}

#[test]
fn a_logout_during_the_prompt_discards_the_answer() {
    let gated = Gated::new();
    let outcome = gated.quick_unlock_during(|service| {
        service.logout().unwrap();
    });
    assert!(matches!(outcome, Err(QuickUnlockFailure::Superseded(_))), "{outcome:?}");
    assert!(!gated.service.state().is_unlocked());
    assert!(
        !gated.changes.try_iter().any(|change| change == VaultChange::Unlocked),
        "(discarded): expected no unlock announced"
    );
}

/// Regression: another unlock got there while the prompt was open. That is not a
/// failure, and not announced twice.
#[test]
fn a_vault_unlocked_by_the_password_during_the_prompt_is_not_a_failure() {
    let gated = Gated::new();
    let outcome = gated.quick_unlock_during(|service| {
        service.prove_password(MASTER_PASSWORD).unwrap();
    });
    assert_eq!(outcome, Ok(QuickUnlockOutcome::AlreadyUnlocked));
    assert!(gated.service.state().is_unlocked());
    let announced: Vec<_> = gated.changes.try_iter().collect();
    assert_eq!(announced, [VaultChange::Unlocked], "(announcements): expected exactly one");
}

#[test]
fn disabling_during_the_prompt_discards_the_answer() {
    let gated = Gated::new();
    let outcome = gated.quick_unlock_during(|service| {
        service.disable_quick_unlock(&*gated.provider).unwrap();
    });
    assert!(matches!(outcome, Err(QuickUnlockFailure::Superseded(_))), "{outcome:?}");
    assert!(!gated.service.state().is_unlocked());
}

#[test]
fn an_enrolment_does_not_hold_the_account_and_a_lock_during_it_discards_it() {
    let (provider, _opened, _answer) = GatedProvider::new();
    let provider = Arc::new(provider);
    let (service, _changes) = service(FakeVaultAccount::locked());
    service.prove_password(MASTER_PASSWORD).unwrap();
    // The enrolment's prompt is the provider's `enrol`, which the gate does not hold;
    // the account's own start and finish are what the lock lands between.
    let enrol =
        quick_unlocking(service.account().as_mut()).unwrap().start_enable_quick_unlock().unwrap();
    // The account is free while the enrolment runs.
    assert!(service.state().is_unlocked());
    let enrolled = (enrol.enrol)(typed(MASTER_PASSWORD), &*provider, &quick_context()).unwrap();
    service.lock("test");
    let finished =
        quick_unlocking(service.account().as_mut()).unwrap().finish_enable_quick_unlock(enrolled);
    assert!(matches!(finished, Err(QuickUnlockFailure::Superseded(_))), "{finished:?}");
    assert_eq!(
        service.quick_unlock_status(&QuickUnlockLimits::default()),
        Ok(QuickUnlockStatus::NotEnrolled)
    );
}

#[test]
fn a_quick_unlock_of_an_unlocked_vault_is_left_alone() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let (service, changes) = enrolled_service(FakeVaultAccount::locked(), &provider);
    service.prove_password(MASTER_PASSWORD).unwrap();
    let _ = changes.try_recv();
    let derived = provider.derives();
    assert_eq!(
        service.quick_unlock(&provider, &QuickUnlockLimits::default(), &quick_context()),
        Ok(QuickUnlockOutcome::AlreadyUnlocked)
    );
    assert_eq!(provider.derives(), derived, "(prompt): expected none for an unlocked vault");
    assert!(changes.try_recv().is_err());
}
#[test]
fn quick_unlock_is_turned_on_with_the_password_and_off_by_itself() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let (service, _changes) = service(FakeVaultAccount::locked());
    let limits = QuickUnlockLimits::default();
    assert_eq!(service.quick_unlock_status(&limits), Ok(QuickUnlockStatus::NotEnrolled));
    assert_eq!(
        service.enable_quick_unlock("wrong", &provider, &quick_context()),
        Err(QuickUnlockFailure::WrongPassword)
    );
    assert_eq!(provider.enrols(), 0, "(wrong password): expected the provider not asked");
    service.enable_quick_unlock(MASTER_PASSWORD, &provider, &quick_context()).unwrap();
    service.disable_quick_unlock(&provider).unwrap();
    assert_eq!(provider.forgets(), 1);
    assert_eq!(service.quick_unlock_status(&limits), Ok(QuickUnlockStatus::NotEnrolled));
}

#[test]
fn an_account_without_quick_unlock_refuses_it() {
    let provider = chaveiro_vault::account::FakeQuickUnlockProvider::new();
    let service = read_only_service();
    let refused = service.quick_unlock(&provider, &QuickUnlockLimits::default(), &quick_context());
    assert_eq!(
        refused,
        Err(QuickUnlockFailure::Unavailable(
            "(quick unlock): expected a vault that supports it | received: this vault".into()
        ))
    );
    assert_eq!(provider.derives(), 0);
    assert_eq!(
        service.start_enable_quick_unlock().map(|_| ()),
        Err(QuickUnlockFailure::Unavailable(
            "(quick unlock): expected a vault that supports it | received: this vault".into()
        ))
    );
    assert_eq!(
        service.quick_unlock_status(&QuickUnlockLimits::default()),
        Ok(QuickUnlockStatus::NotEnrolled)
    );
    assert!(service.disable_quick_unlock(&provider).is_ok());
    assert_eq!(service.quick_unlock_credential(), None);
}

#[test]
fn failures_of_quick_unlock_read_as_the_house_form() {
    for failure in [
        QuickUnlockFailure::WrongPassword,
        QuickUnlockFailure::Cancelled,
        QuickUnlockFailure::NotEnrolled,
    ] {
        let text = failure.to_string();
        assert!(!text.is_empty(), "{failure:?}");
    }
    assert_eq!(QuickUnlockFailure::Invalidated("why".into()).to_string(), "why");
    assert_eq!(QuickUnlockFailure::Unavailable("why".into()).to_string(), "why");
    assert_eq!(QuickUnlockFailure::Superseded("why".into()).to_string(), "why");
    assert!(QuickUnlockFailure::NotEnrolled.to_string().contains("): expected "));
    assert!(QuickUnlockFailure::Cancelled.to_string().contains(" | received: cancelled"));
}

/// `password` as an enrolment takes it from the dialog.
pub(crate) fn typed(password: &str) -> Zeroizing<String> {
    Zeroizing::new(password.to_owned())
}

/// A provider that looks at what is in memory when it is asked for a new credential, as the
/// system prompt opens: the copies of a secret on the heap, and the marker on the stack.
pub(crate) struct WatchingProvider {
    inner: chaveiro_vault::account::FakeQuickUnlockProvider,
    secret: Vec<u8>,
    seen: Mutex<Vec<(usize, usize)>>,
}

impl WatchingProvider {
    /// Looks for `secret`, for an enrolment made inside [`following_live_blocks`].
    pub(crate) fn looking_for(secret: Vec<u8>) -> Self {
        Self {
            inner: chaveiro_vault::account::FakeQuickUnlockProvider::new(),
            secret,
            seen: Mutex::default(),
        }
    }

    /// The live copies of the secret, and the bytes of a marker on the stack, each time.
    pub(crate) fn seen(&self) -> Vec<(usize, usize)> {
        self.seen.lock().unwrap().clone()
    }
}

impl QuickUnlockKeyProvider for WatchingProvider {
    fn availability(&self) -> Availability {
        self.inner.availability()
    }
    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let residue = residue_below();
        self.seen.lock().unwrap().push((live_copies(&self.secret), residue));
        self.inner.enrol(challenge, context)
    }
    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        self.inner.derive(challenge, context)
    }
}

/// Regression: turning quick unlock on kept the vault's user key in the clear, and what
/// working it out left on the stack, while the system prompt was open.
#[test]
fn an_enrolment_holds_no_key_while_the_system_prompt_is_open() {
    let key: Vec<u8> = (0..64).map(|byte| byte ^ 0x5c).collect();
    let provider = WatchingProvider::looking_for(key.clone());

    following_live_blocks(|| {
        let user_key = chaveiro_vault::crypto::keys::SymmetricKey::from_bytes(&key).unwrap();
        leave_a_shallow_key_schedule();
        chaveiro_vault::account::QuickUnlockEnrolment::enrol(
            &provider,
            [7; CHALLENGE_LEN],
            &quick_context(),
            user_key,
        )
        .unwrap();
    });

    assert_eq!(
        provider.seen(),
        [(0, 0)],
        "(copies of the user key, marker bytes on the stack): expected none as the prompt opens"
    );
}
