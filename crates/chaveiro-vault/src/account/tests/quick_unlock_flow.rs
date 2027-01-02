// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock against the scripted server, a fake provider and the memory token store:
//! what unlocks, what invalidates the envelope, and what leaves it alone.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, Weak};

use chaveiro_core::secret::SecretBytes;

use super::*;

const ENTRY: &str = quick_unlock::ENTRY;
const DAY: u64 = 24 * 60 * 60;

fn context() -> ProviderContext {
    ProviderContext::default()
}

fn limits() -> QuickUnlockLimits {
    QuickUnlockLimits::default()
}

/// A logged-in account that turned quick unlock on with `provider`, then locked.
fn enrolled<'a>(harness: &'a Harness, provider: &FakeQuickUnlockProvider) -> TestAccount<'a> {
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, provider, &context()).unwrap();
    account.lock();
    account
}

fn quick_error(error: AccountError) -> QuickUnlockError {
    match error {
        AccountError::QuickUnlock(error) => error,
        other => panic!("(error): expected a quick unlock error | received: {other}"),
    }
}

const PROOF_ENTRY: &str = "quick-unlock-proof";

fn stored_text(harness: &Harness, name: &str) -> Option<String> {
    harness.store.get(name).unwrap().map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
}

fn stored_entry(harness: &Harness) -> Option<String> {
    stored_text(harness, ENTRY)
}

/// The record of the last master password unlock, as stored.
fn stored_proof(harness: &Harness) -> Option<String> {
    stored_text(harness, PROOF_ENTRY)
}

#[test]
fn a_quick_unlock_opens_the_vault_without_the_password_or_the_network() {
    let harness = Harness::new("qu-unlock");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    assert_eq!(account.status(), locked(false));
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled { created_at: NOW, unlocks: 0, password_proved_at: NOW }
    );
    let requests = harness.server.requests().len();

    let report = account
        .quick_unlock(&provider, &limits(), &ProviderContext { window: Some(9), ..context() })
        .unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: 5000 }]);
    assert_eq!(account.status(), unlocked(false));
    assert_eq!(
        account.vault().unwrap().reveal("ssh-1", SecretField::SshPrivateKey).unwrap().as_str(),
        "PRIVATE"
    );
    assert_eq!(harness.server.requests().len(), requests, "no request");
    assert_eq!((provider.enrols(), provider.derives()), (1, 1));
    assert_eq!(provider.last_window(), Some(9), "the context reaches the provider");
    assert!(stored_entry(&harness).is_some(), "the envelope stays for the next unlock");
}

#[test]
fn a_quick_unlock_opens_a_v2_account_too() {
    let harness = Harness::new_v2("qu-v2");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
    assert_eq!(account.vault().unwrap().item("ssh-1").unwrap().name, "Deploy key");
}

#[test]
fn the_stored_envelope_holds_no_key_and_no_password() {
    let harness = Harness::new("qu-stored");
    let provider = FakeQuickUnlockProvider::new();
    drop(enrolled(&harness, &provider));
    let text = stored_entry(&harness).unwrap();
    assert!(text.starts_with("{\"v\":1,\"challenge\":\""), "{text}");
    assert!(text.contains(&format!("\"createdAt\":{NOW}")) && text.contains("\"unlocks\":0"));
    assert!(!text.contains(PASSWORD));
    let user_key = crate::crypto::encoding::b64_encode(harness.remote().user_key.material());
    assert!(!text.contains(&user_key), "the user key is not stored in the clear");
    assert!(
        harness.store.names().contains(&ENTRY.to_owned()),
        "(token store entries): expected {ENTRY} among {:?}",
        harness.store.names()
    );
    let record = stored_proof(&harness).unwrap();
    assert!(record.starts_with(&format!("{{\"v\":1,\"provedAt\":{NOW},\"mac\":\"")), "{record}");
}

#[test]
fn enabling_needs_the_right_password_and_asks_the_provider_only_after_it() {
    let harness = Harness::new("qu-enable-password");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    assert_eq!(
        account.enable_quick_unlock("wrong password", &provider, &context()).unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    assert_eq!(provider.enrols(), 0, "the provider is not asked for a wrong password");
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
}

#[test]
fn an_enrolment_ticket_takes_another_password_after_a_wrong_one() {
    let harness = Harness::new("qu-enable-retry");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    let ticket = account.start_enable_quick_unlock().unwrap();
    assert_eq!(
        ticket.enrol("wrong password", &provider, &context()).unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    let enabled = ticket.enrol(PASSWORD, &provider, &context()).unwrap();
    account.finish_enable_quick_unlock(enabled).unwrap();
    assert_eq!(
        provider.enrols(),
        1,
        "(retry): expected the provider asked once, after the right one"
    );
    assert!(stored_entry(&harness).is_some(), "(retry): expected an envelope stored");
}

/// A provider that looks, as its prompt opens, at whether the password still exists.
struct PasswordWatchingProvider {
    inner: FakeQuickUnlockProvider,
    password: Weak<str>,
    password_held: Mutex<Vec<bool>>,
}

impl QuickUnlockKeyProvider for PasswordWatchingProvider {
    fn availability(&self) -> Availability {
        self.inner.availability()
    }
    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        self.password_held.lock().unwrap().push(self.password.upgrade().is_some());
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

/// Regression: the password outlived the wait for the system prompt.
#[test]
fn an_enrolment_drops_the_password_it_was_given_before_the_prompt() {
    let harness = Harness::new("qu-enable-drops");
    let mut account = harness.logged_in();
    let ticket = account.start_enable_quick_unlock().unwrap();
    let password: Arc<str> = PASSWORD.into();
    let provider = PasswordWatchingProvider {
        inner: FakeQuickUnlockProvider::new(),
        password: Arc::downgrade(&password),
        password_held: Mutex::default(),
    };

    ticket.enrol(password, &provider, &context()).unwrap();

    assert_eq!(
        *provider.password_held.lock().unwrap(),
        [false],
        "(password held as the prompt opens): expected it dropped"
    );
}

#[test]
fn a_quick_unlock_reads_the_cache_only_after_the_prompt() {
    let harness = Harness::new("qu-cache-late");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    CacheDir::open(&harness.dir.0).unwrap().clear().unwrap();
    // The start runs before the dialog opens and does not read the cache, so it
    // cannot notice the cache is gone.
    let ticket = account.start_quick_unlock(&limits()).unwrap();
    let attempt = ticket.derive(&provider, &context());
    assert_eq!(
        account.finish_quick_unlock(attempt).unwrap_err(),
        AccountError::Cache { detail: "the cache is gone".into() }
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert_eq!(stored_entry(&harness), None, "(cache gone at finish): expected no envelope");
}

/// The refusal of a password derivation whose account is `state` by the finish.
fn superseded_password(state: &str) -> AccountError {
    AccountError::PasswordSuperseded { received: format!("the account {state}, changed since") }
}

#[test]
fn a_derived_unlock_is_refused_after_the_account_changed_and_proves_nothing() {
    let harness = Harness::new("derived-unlock-stale");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    // Old enough that a password proof would be rewritten.
    harness.clock.advance(DAY);
    let proof = stored_proof(&harness);

    // Another unlock and a lock came in between.
    let derived = account.start_unlock().unwrap().derive(PASSWORD);
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    account.lock();
    assert_eq!(account.finish_unlock(derived).unwrap_err(), superseded_password("locked"));
    assert_eq!(account.status(), locked(false));
    assert_eq!(stored_proof(&harness), proof, "a refused unlock proves no password");

    // A logout came in between.
    let derived = account.start_unlock().unwrap().derive(PASSWORD);
    account.logout().unwrap();
    assert_eq!(account.finish_unlock(derived).unwrap_err(), superseded_password("logged out"));
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
}

#[test]
fn a_password_checked_against_an_earlier_account_proves_nothing() {
    let harness = Harness::new("derived-check-stale");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    harness.clock.advance(DAY);
    let proof = stored_proof(&harness);

    // A sync brought the user key wrapped under other KDF settings.
    let derived = account.start_password_check().unwrap().derive(PASSWORD);
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    // A day on, the access token is renewed first.
    harness.server.expect(Method::Post, TOKEN, 200, &tokens("access-2", Some("refresh-2"))).expect(
        Method::Get,
        SYNC,
        200,
        &harness.remote().sync(),
    );
    account.sync().unwrap();
    assert_eq!(
        account.finish_password_check(derived).unwrap_err(),
        superseded_password("unlocked")
    );
    assert_eq!(stored_proof(&harness), proof, "a refused check proves no password");

    let derived = account.start_password_check().unwrap().derive(PASSWORD);
    account.lock();
    assert_eq!(account.finish_password_check(derived).unwrap_err(), superseded_password("locked"));
    assert_eq!(stored_proof(&harness), proof);

    // With the account unchanged the same three steps prove the password.
    let derived = account.start_password_check().unwrap().derive(PASSWORD);
    account.finish_password_check(derived).unwrap();
    assert_ne!(stored_proof(&harness), proof, "a proved password is recorded");
    harness.server.assert_done();
}

#[test]
fn starting_an_unlock_of_a_cache_that_is_gone_logs_out_and_drops_quick_unlock() {
    let harness = Harness::new("derived-unlock-gone");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    CacheDir::open(&harness.dir.0).unwrap().clear().unwrap();
    assert_eq!(
        account.start_unlock().map(drop).unwrap_err(),
        AccountError::Cache { detail: "the cache is gone".into() }
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn password_tickets_and_their_results_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<UnlockTicket>();
    assert_send::<DerivedUnlock>();
    assert_send::<PasswordCheckTicket>();
    assert_send::<DerivedPasswordCheck>();
}

#[test]
fn enabling_works_locked_and_refuses_a_logged_out_account() {
    let harness = Harness::new("qu-enable-states");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.open();
    let error = account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(enable quick unlock): expected the account locked or unlocked | received: logged out"
    );
    drop(account);
    drop(harness.logged_in());
    let mut account = harness.open();
    assert_eq!(account.status(), locked(false));
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
}

#[test]
fn enabling_again_replaces_the_envelope_and_restarts_its_age() {
    let harness = Harness::new("qu-reenrol");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let first = stored_entry(&harness).unwrap();
    harness.clock.advance(3 * DAY);
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    assert_ne!(stored_entry(&harness).unwrap(), first);
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled {
            created_at: NOW + 3 * DAY,
            unlocks: 0,
            password_proved_at: NOW + 3 * DAY,
        }
    );
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!((provider.enrols(), provider.forgets()), (2, 0));
}

#[test]
fn a_provider_that_fails_to_enrol_leaves_an_earlier_envelope_alone() {
    let harness = Harness::new("qu-enrol-fails");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let before = stored_entry(&harness).unwrap();
    provider.set_unavailable("Windows Hello is not set up");
    let error = account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap_err();
    assert_eq!(
        quick_error(error),
        QuickUnlockError::ProviderUnavailable { reason: "Windows Hello is not set up".into() }
    );
    assert_eq!(stored_entry(&harness).unwrap(), before);
}

#[test]
fn a_secret_shorter_than_the_minimum_is_refused_at_both_ends() {
    let harness = Harness::new("qu-short-secret");
    let provider = FakeQuickUnlockProvider::new();
    provider.set_secret_len(MIN_SECRET_LEN - 1);
    let mut account = harness.logged_in();
    let error = account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap_err();
    assert_eq!(
        quick_error(error),
        QuickUnlockError::ProviderFailed {
            reason: "a secret of 31 bytes, expected at least 32".into()
        }
    );
    assert_eq!(stored_entry(&harness), None);

    provider.set_secret_len(MIN_SECRET_LEN);
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    account.lock();
    provider.set_secret_len(MIN_SECRET_LEN - 1);
    let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert!(
        matches!(quick_error(error), QuickUnlockError::ProviderFailed { .. }),
        "(short secret at unlock): expected the provider failure"
    );
    assert!(stored_entry(&harness).is_some(), "a provider fault keeps the envelope");
}

#[test]
fn a_quick_unlock_needs_a_locked_account_and_an_envelope() {
    let harness = Harness::new("qu-states");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(quick unlock): expected the account locked | received: unlocked"
    );
    assert_eq!(provider.derives(), 0, "an unlocked account does not prompt");

    account.lock();
    account.disable_quick_unlock(&provider).unwrap();
    let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert_eq!(quick_error(error), QuickUnlockError::NotEnrolled);
    assert_eq!(provider.derives(), 0, "no envelope, no prompt");
    assert_eq!(account.status(), locked(false));
}

#[test]
fn a_cancelled_or_failed_prompt_keeps_the_envelope() {
    let harness = Harness::new("qu-keep");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let before = stored_entry(&harness).unwrap();
    for (failure, expected) in [
        (ProviderError::Cancelled, QuickUnlockError::Cancelled),
        (
            ProviderError::Unavailable { reason: "the sensor is busy".into() },
            QuickUnlockError::ProviderUnavailable { reason: "the sensor is busy".into() },
        ),
        (
            ProviderError::Failed { reason: "the TPM timed out".into() },
            QuickUnlockError::ProviderFailed { reason: "the TPM timed out".into() },
        ),
    ] {
        provider.fail_next_derive(failure);
        let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
        assert_eq!(quick_error(error), expected);
        assert_eq!(account.status(), locked(false));
        assert_eq!(stored_entry(&harness).unwrap(), before, "(envelope after {expected})");
    }
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
}

#[test]
fn a_lost_system_credential_deletes_the_envelope() {
    let harness = Harness::new("qu-credential-gone");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    provider.lose_credential();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the system credential is gone")),
        "(lost credential): expected an invalidation | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), locked(false));
    // The master password still works.
    account.unlock(PASSWORD).unwrap();
}

#[test]
fn a_credential_replaced_by_a_new_enrolment_cannot_open_the_old_envelope() {
    let harness = Harness::new("qu-credential-replaced");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    // Hello was reset and enrolled again elsewhere: another credential, same name.
    provider.enrol(&[1; CHALLENGE_LEN], &context()).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Invalidated { .. }), "{error}");
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn an_envelope_older_than_the_age_limit_is_deleted_without_asking_the_provider() {
    let harness = Harness::new("qu-expired");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    harness.clock.advance(14 * DAY);
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled { created_at: NOW, unlocks: 0, password_proved_at: NOW },
        "the limit day itself is allowed"
    );
    harness.clock.advance(1);
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Unusable {
            reason: "the master password was last proved 1209601 seconds ago, the limit is \
                     1209600"
                .into()
        }
    );
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert_eq!(error, QuickUnlockError::Expired { max_age_seconds: 14 * DAY });
    assert_eq!(
        error.to_string(),
        "(quick unlock): expected the master password typed within the last 1209600 seconds | \
         received: longer ago; quick unlock turned off, unlock with the master password and \
         turn it on again"
    );
    assert_eq!(provider.derives(), 0, "an expired envelope does not prompt");
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(stored_proof(&harness), None, "the record goes with the envelope");
    assert_eq!(account.status(), locked(false));
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
}

#[test]
fn the_caller_sets_the_age_limit() {
    let harness = Harness::new("qu-custom-age");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    harness.clock.advance(2 * DAY);
    let strict = QuickUnlockLimits { max_age_seconds: DAY, ..limits() };
    assert_eq!(
        quick_error(account.quick_unlock(&provider, &strict, &context()).unwrap_err()),
        QuickUnlockError::Expired { max_age_seconds: DAY }
    );
    // A caller that allows a month would have kept it, but the envelope is gone now.
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn a_clock_set_back_does_not_stretch_the_age_limit() {
    let harness = Harness::new("qu-future");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    // An envelope made by a clock a day ahead of this one.
    harness.clock.advance(DAY);
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    account.lock();
    let behind = ManualClock::new(NOW);
    let mut later = Account::open(
        Arc::clone(&harness.server),
        ServerUrl::parse(BASE).unwrap(),
        &harness.dir.0,
        &harness.store,
        &behind,
        HashRng::new(7),
    )
    .unwrap();
    let error = quick_error(later.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.contains("ahead of the clock")),
        "(future-dated envelope): expected an invalidation | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn an_envelope_edited_to_look_younger_does_not_open() {
    let harness = Harness::new("qu-edited-age");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    harness.clock.advance(10 * DAY);
    let edited = stored_entry(&harness)
        .unwrap()
        .replace(&format!("\"createdAt\":{NOW}"), &format!("\"createdAt\":{}", NOW + 9 * DAY));
    harness.store.set(ENTRY, edited.as_bytes()).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the envelope did not open")),
        "(edited age): expected the envelope to fail to open | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), locked(false));
}

#[test]
fn unreadable_and_foreign_envelopes_are_deleted() {
    let harness = Harness::new("qu-unreadable");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    for (stored, reason) in
        [("not json", "an unreadable envelope"), ("{\"v\":2}", "an unreadable envelope")]
    {
        harness.store.set(ENTRY, stored.as_bytes()).unwrap();
        let error =
            quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
        assert!(
            matches!(&error, QuickUnlockError::Invalidated { reason: got } if got.starts_with(reason)),
            "({stored}): expected an invalidation naming {reason} | received: {error}"
        );
        assert_eq!(stored_entry(&harness), None);
    }
    assert_eq!(provider.derives(), 0);
}

#[test]
fn an_unreadable_token_store_is_an_error_that_keeps_whatever_is_there() {
    let harness = Harness::new("qu-store-read");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let failing = FailingTokenStore::new(&harness.store, &[ENTRY]);
    let mut other = Account::open(
        Arc::clone(&harness.server),
        ServerUrl::parse(BASE).unwrap(),
        &harness.dir.0,
        &failing,
        &harness.clock,
        HashRng::new(7),
    )
    .unwrap();
    let error = other.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert!(matches!(error, AccountError::TokenStore(_)), "{error}");
    assert!(other.quick_unlock_status(&limits()).is_err());
    assert!(stored_entry(&harness).is_some(), "a read failure deletes nothing");
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
}

#[test]
fn a_master_password_change_invalidates_the_envelope() {
    // The change arrives as a new wrapped user key and, with real servers, a new security
    // stamp; here the key is re-wrapped under another KDF, which a sync accepts as an
    // upgrade and the binding notices on its own.
    let harness = Harness::new("qu-kdf-change");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert_eq!(
        account.sync().unwrap().warnings,
        [
            AccountWarning::KdfBelowRecommended { iterations: STRONGER_ITERATIONS },
            AccountWarning::KdfChanged,
        ]
    );
    account.lock();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the envelope did not open")),
        "(KDF change): expected the binding to refuse the envelope | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    account.unlock(PASSWORD).unwrap();
}

#[test]
fn a_changed_salt_or_user_id_in_the_cache_invalidates_the_envelope() {
    let harness = Harness::new("qu-binding");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.salt = "another@example.com".into();
    cache.store_index(&index).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Invalidated { .. }), "{error}");
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn a_user_key_that_does_not_open_the_account_keys_deletes_the_envelope() {
    let harness = Harness::new("qu-wrong-key");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    // The account keys are not part of the binding: a cache whose keys no longer fit the
    // user key has to be caught where the keys open.
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.account_keys.security_state = Some("unexpected".into());
    cache.store_index(&index).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the account keys did not open")),
        "(account keys): expected an invalidation | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), locked(false));
}

#[test]
fn a_security_stamp_change_deletes_the_envelope() {
    let harness = Harness::new("qu-stamp");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    harness.remote.borrow_mut().security_stamp = "stamp-2".into();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert!(matches!(account.sync(), Err(AccountError::LoginRequired { .. })));
    assert_eq!(account.status(), locked(true));
    assert_eq!(stored_entry(&harness), None, "the session end takes the envelope along");
    assert_eq!(stored_proof(&harness), None, "and its record");
    assert_eq!(
        quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err()),
        QuickUnlockError::NotEnrolled
    );
}

#[test]
fn a_logout_deletes_the_envelope() {
    let harness = Harness::new("qu-logout");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    assert!(stored_entry(&harness).is_some());
    account.logout().unwrap();
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(stored_proof(&harness), None);
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
}

#[test]
fn disabling_deletes_the_envelope_and_the_system_credential() {
    let harness = Harness::new("qu-disable");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    account.disable_quick_unlock(&provider).unwrap();
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(stored_proof(&harness), None);
    assert_eq!(provider.forgets(), 1);
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
    // Turning it off twice is not an error.
    account.disable_quick_unlock(&provider).unwrap();
    // The password is untouched.
    account.unlock(PASSWORD).unwrap();
}

#[test]
fn the_unlock_limit_counts_each_quick_unlock_and_then_refuses() {
    let harness = Harness::new("qu-count");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let counted = QuickUnlockLimits { max_unlocks: Some(2), ..limits() };
    for used in 1..=2 {
        account.quick_unlock(&provider, &counted, &context()).unwrap();
        account.lock();
        assert_eq!(
            account.quick_unlock_status(&limits()).unwrap(),
            QuickUnlockStatus::Enrolled { created_at: NOW, unlocks: used, password_proved_at: NOW },
            "(unlock count after {used} unlocks)"
        );
    }
    let error = quick_error(account.quick_unlock(&provider, &counted, &context()).unwrap_err());
    assert_eq!(
        error,
        QuickUnlockError::Invalidated { reason: "2 quick unlocks used, the limit is 2".into() }
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(provider.derives(), 2, "the refused unlock did not prompt");
}

#[test]
fn without_an_unlock_limit_the_stored_envelope_is_not_rewritten() {
    let harness = Harness::new("qu-no-count");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let before = stored_entry(&harness).unwrap();
    for _ in 0..3 {
        account.quick_unlock(&provider, &limits(), &context()).unwrap();
        account.lock();
    }
    assert_eq!(stored_entry(&harness).unwrap(), before, "no write per unlock");
}

/// A token store whose writes of one entry can be turned off, to see a failed count write.
struct WriteGate<'a> {
    inner: &'a MemoryTokenStore,
    refuse: AtomicBool,
}

impl TokenStore for WriteGate<'_> {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
        self.inner.get(name)
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        if name == ENTRY && self.refuse.load(Ordering::SeqCst) {
            return Err(TokenStoreError {
                detail: "injected write failure of quick-unlock".into(),
            });
        }
        self.inner.set(name, value)
    }

    fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
        self.inner.delete(name)
    }
}

#[test]
fn a_count_that_cannot_be_written_stops_the_unlock() {
    let harness = Harness::new("qu-count-write");
    let provider = FakeQuickUnlockProvider::new();
    drop(enrolled(&harness, &provider));
    let gate = WriteGate { inner: &harness.store, refuse: AtomicBool::new(true) };
    let mut account = Account::open(
        Arc::clone(&harness.server),
        ServerUrl::parse(BASE).unwrap(),
        &harness.dir.0,
        &gate,
        &harness.clock,
        HashRng::new(7),
    )
    .unwrap();
    let counted = QuickUnlockLimits { max_unlocks: Some(5), ..limits() };
    let before = stored_entry(&harness).unwrap();
    let error = account.quick_unlock(&provider, &counted, &context()).unwrap_err();
    assert_eq!(
        error,
        AccountError::TokenStore(TokenStoreError {
            detail: "injected write failure of quick-unlock".into()
        })
    );
    assert_eq!(account.status(), locked(false), "an unlock that cannot be counted does not happen");
    assert_eq!(stored_entry(&harness).unwrap(), before);

    gate.refuse.store(false, Ordering::SeqCst);
    account.quick_unlock(&provider, &counted, &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
}

#[test]
fn a_quick_unlock_and_a_password_unlock_end_in_the_same_state() {
    let harness = Harness::new("qu-same-state");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    let by_quick = (
        account.status(),
        account.ssh_keys(),
        account.vault().unwrap().item("ssh-1").unwrap().name.clone(),
    );
    account.lock();
    account.unlock(PASSWORD).unwrap();
    assert_eq!(
        (
            account.status(),
            account.ssh_keys(),
            account.vault().unwrap().item("ssh-1").unwrap().name.clone()
        ),
        by_quick
    );
}

#[test]
fn a_quick_unlock_gives_the_same_vault_key_list_as_the_vault_not_the_index() {
    // As for a password unlock: the cleartext index is edited, the unlocked list is the
    // decrypted vault's.
    let harness = Harness::new("qu-index-edit");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.ssh_keys[0].name = "Edited".into();
    cache.store_index(&index).unwrap();
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    let names: Vec<String> = account.ssh_keys().into_iter().map(|key| key.name).collect();
    assert_eq!(names, ["Deploy key"]);
}

#[test]
fn the_account_error_of_a_quick_unlock_prints_as_the_quick_unlock_error() {
    let error = AccountError::from(QuickUnlockError::Cancelled);
    assert_eq!(error.to_string(), QuickUnlockError::Cancelled.to_string());
    assert_eq!(error, AccountError::QuickUnlock(QuickUnlockError::Cancelled));
}

/// Regression: a cache that vanished logged the account out but left the envelope in the
/// token store.
#[test]
fn a_cache_that_is_gone_takes_the_envelope_with_it() {
    for by_password in [false, true] {
        let harness = Harness::new(if by_password { "qu-cache-gone-pw" } else { "qu-cache-gone" });
        let provider = FakeQuickUnlockProvider::new();
        let mut account = enrolled(&harness, &provider);
        CacheDir::open(&harness.dir.0).unwrap().clear().unwrap();
        let error = if by_password {
            account.unlock(PASSWORD).unwrap_err()
        } else {
            account.quick_unlock(&provider, &limits(), &context()).unwrap_err()
        };
        assert_eq!(error, AccountError::Cache { detail: "the cache is gone".into() });
        assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
        assert_eq!(stored_entry(&harness), None, "(envelope, by password: {by_password})");
        assert_eq!(stored_proof(&harness), None, "(record, by password: {by_password})");
    }
}

#[test]
fn an_unusable_cache_takes_the_envelope_with_it() {
    let harness = Harness::new("qu-cache-unusable");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    // An index that points at a sync file that is not there.
    index.sync_file = "sync-0123456789abcdef.json".into();
    cache.store_index(&index).unwrap();
    let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert!(matches!(error, AccountError::Cache { .. }), "{error}");
    assert!(matches!(account.status(), AccountStatus::LoggedOut { reason: Some(_) }));
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(stored_proof(&harness), None);
}

/// Regression: one failed read of the cache deleted the envelope and its record.
#[test]
fn a_cache_that_fails_to_read_once_keeps_the_envelope() {
    for by_password in [false, true] {
        let harness = Harness::new(if by_password { "qu-unread-pw" } else { "qu-unread" });
        let provider = FakeQuickUnlockProvider::new();
        let mut account = enrolled(&harness, &provider);
        let restore = make_unreadable(&harness, "index.json");
        let error = if by_password {
            account.unlock(PASSWORD).unwrap_err()
        } else {
            account.quick_unlock(&provider, &limits(), &context()).unwrap_err()
        };
        assert!(
            matches!(error, AccountError::Cache { .. }),
            "(by password: {by_password}): expected a cache error | received: {error}"
        );
        assert!(
            stored_entry(&harness).is_some() && stored_proof(&harness).is_some(),
            "(by password: {by_password}): expected the envelope and its record kept"
        );
        restore();
        account.quick_unlock(&provider, &limits(), &context()).unwrap();
    }
}

/// A password unlock restarts the age limit; the envelope of an account that is opened
/// with the password every week does not run out.
#[test]
fn a_password_unlock_extends_the_window_and_a_quick_unlock_does_not() {
    let harness = Harness::new("qu-window");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);

    harness.clock.advance(10 * DAY);
    account.unlock(PASSWORD).unwrap();
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled {
            created_at: NOW,
            unlocks: 0,
            password_proved_at: NOW + 10 * DAY
        }
    );
    account.lock();

    // 20 days after the enrolment, 10 after the password: inside the window.
    harness.clock.advance(10 * DAY);
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    account.lock();
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled {
            created_at: NOW,
            unlocks: 0,
            password_proved_at: NOW + 10 * DAY
        },
        "a quick unlock never moves the date"
    );

    // 15 days after the password, the quick unlock of day 20 notwithstanding.
    harness.clock.advance(5 * DAY);
    let derives = provider.derives();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert_eq!(
        error,
        QuickUnlockError::Expired { max_age_seconds: 14 * DAY },
        "(15 days after the password): expected it expired"
    );
    assert_eq!(provider.derives(), derives, "no prompt for a window that has closed");
    assert_eq!(stored_entry(&harness), None);
    account.unlock(PASSWORD).unwrap();
}

#[test]
fn quick_unlocks_alone_never_extend_the_window() {
    let harness = Harness::new("qu-no-refresh");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let record = stored_proof(&harness).unwrap();
    harness.clock.advance(10 * DAY);
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    account.lock();
    assert_eq!(stored_proof(&harness).unwrap(), record, "the record is not rewritten");
    harness.clock.advance(5 * DAY);
    assert_eq!(
        quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err()),
        QuickUnlockError::Expired { max_age_seconds: 14 * DAY }
    );
}

#[test]
fn a_password_unlock_writes_the_record_only_when_quick_unlock_is_on() {
    let harness = Harness::new("qu-record-only-when-on");
    drop(harness.logged_in());
    let mut account = harness.open();
    account.unlock(PASSWORD).unwrap();
    assert_eq!(stored_proof(&harness), None, "no envelope, no record");
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn restoring_an_older_record_only_shortens_the_window() {
    let harness = Harness::new("qu-restored-record");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let first = stored_proof(&harness).unwrap();

    harness.clock.advance(10 * DAY);
    account.unlock(PASSWORD).unwrap();
    account.lock();
    assert_ne!(stored_proof(&harness).unwrap(), first, "the password unlock rewrote it");

    // Someone with the store puts the record of the enrolment back.
    harness.store.set(PROOF_ENTRY, first.as_bytes()).unwrap();
    harness.clock.advance(5 * DAY);
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert_eq!(
        error,
        QuickUnlockError::Expired { max_age_seconds: 14 * DAY },
        "(older record): expected the window counted from it"
    );
    assert_eq!(provider.derives(), 0, "the old date is refused before the prompt");
}

#[test]
fn a_record_that_does_not_verify_fails_closed_to_the_master_password() {
    let harness = Harness::new("qu-bad-record");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    harness.clock.advance(10 * DAY);
    let good = stored_proof(&harness).unwrap();
    let (before, after) = good.split_once("\"mac\":\"").unwrap();
    let zeroes = crate::crypto::encoding::b64_encode(&[0u8; 32]);
    let forged_mac = format!("{before}\"mac\":\"{zeroes}\"}}");
    // A younger date under the old MAC, and a date and MAC that were never made together.
    let younger =
        good.replace(&format!("\"provedAt\":{NOW}"), &format!("\"provedAt\":{}", NOW + 9 * DAY));
    for (what, edited) in [("zero MAC", forged_mac), ("younger date", younger)] {
        assert_ne!(edited, good, "(fixture {what}): expected an edit; after = {after}");
        harness.store.set(PROOF_ENTRY, edited.as_bytes()).unwrap();
        harness
            .store
            .set(ENTRY, stored_entry(&harness).unwrap_or_else(|| "x".into()).as_bytes())
            .unwrap();
        let error =
            quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
        assert!(
            matches!(&error, QuickUnlockError::Invalidated { reason } if reason.contains("did not verify")),
            "({what}): expected the record to fail verification | received: {error}"
        );
        assert_eq!(stored_entry(&harness), None, "({what})");
        assert_eq!(stored_proof(&harness), None, "({what})");
        assert_eq!(account.status(), locked(false));
        // Quick unlock has to be turned on again, with the password.
        account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    }
}

#[test]
fn a_missing_or_unreadable_record_fails_closed_before_the_prompt() {
    let harness = Harness::new("qu-no-record");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    for (what, record) in [("missing", None), ("unreadable", Some("not json"))] {
        match record {
            Some(text) => harness.store.set(PROOF_ENTRY, text.as_bytes()).unwrap(),
            None => harness.store.delete(PROOF_ENTRY).unwrap(),
        }
        let error =
            quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
        assert!(matches!(error, QuickUnlockError::Invalidated { .. }), "({what}) {error}");
        assert_eq!(stored_entry(&harness), None, "({what})");
        assert_eq!(provider.derives(), 0, "({what}): expected no prompt");
        account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    }
}

#[test]
fn the_status_reads_a_missing_record_as_unusable() {
    let harness = Harness::new("qu-status-record");
    let provider = FakeQuickUnlockProvider::new();
    let account = enrolled(&harness, &provider);
    harness.store.delete(PROOF_ENTRY).unwrap();
    assert!(matches!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Unusable { reason } if reason.starts_with("no record of the last master password unlock")
    ));
    harness.store.set(PROOF_ENTRY, b"nope").unwrap();
    assert!(matches!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Unusable { reason } if reason.starts_with("an unreadable master password record")
    ));
}

#[test]
fn a_result_from_before_a_lock_logout_or_unlock_is_thrown_away() {
    let harness = Harness::new("qu-superseded");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);

    // The account is free while the prompt is open.
    let ticket = account.start_quick_unlock(&limits()).unwrap();
    assert_eq!(account.status(), locked(false));
    let attempt = ticket.derive(&provider, &context());
    // Unlocked by the password in the meantime.
    account.unlock(PASSWORD).unwrap();
    let error = quick_error(account.finish_quick_unlock(attempt).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Superseded { .. }), "{error}");
    assert!(stored_entry(&harness).is_some(), "a discarded result deletes nothing");

    // Locked, started, then the account is logged out before the prompt answers.
    account.lock();
    let attempt = account.start_quick_unlock(&limits()).unwrap().derive(&provider, &context());
    account.logout().unwrap();
    let error = quick_error(account.finish_quick_unlock(attempt).unwrap_err());
    assert_eq!(
        error.to_string(),
        "(quick unlock result): expected the vault as the prompt found it | received: the \
         account logged out, changed since; nothing applied, try again"
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
}

#[test]
fn a_failed_prompt_from_before_a_change_deletes_nothing() {
    let harness = Harness::new("qu-superseded-failure");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    provider.lose_credential();
    let attempt = account.start_quick_unlock(&limits()).unwrap().derive(&provider, &context());
    account.unlock(PASSWORD).unwrap();
    account.lock();
    let error = quick_error(account.finish_quick_unlock(attempt).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Superseded { .. }), "{error}");
    assert!(stored_entry(&harness).is_some(), "the result of a stale prompt is not acted on");
}

#[test]
fn an_enrolment_from_before_a_logout_stores_nothing() {
    let harness = Harness::new("qu-enable-superseded");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    let ticket = account.start_enable_quick_unlock().unwrap();
    // The account is free while the key is derived and the prompt is open.
    assert_eq!(account.status(), unlocked(false));
    let enabled = ticket.enrol(PASSWORD, &provider, &context()).unwrap();
    account.logout().unwrap();
    let error = quick_error(account.finish_enable_quick_unlock(enabled).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Superseded { .. }), "{error}");
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(stored_proof(&harness), None);
}

/// The agent syncs after an unlock, at intervals and when the server says so, any of which
/// can end while the dialogs of an enrolment are open.
#[test]
fn an_enrolment_is_stored_after_a_sync_that_ended_meanwhile() {
    let harness = Harness::new("qu-enable-sync");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    let ticket = account.start_enable_quick_unlock().unwrap();
    let enabled = ticket.enrol(PASSWORD, &provider, &context()).unwrap();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    let finished = account.finish_enable_quick_unlock(enabled);
    assert!(finished.is_ok(), "(after a sync): expected it stored | received: {finished:?}");
    assert!(stored_entry(&harness).is_some(), "(after a sync): expected an envelope");
}

#[test]
fn an_enrolment_from_before_a_lock_a_disable_or_new_key_settings_stores_nothing() {
    let harness = Harness::new("qu-enable-stale");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    let refused = |account: &mut TestAccount, enabled, case: &str| {
        let finished = account.finish_enable_quick_unlock(enabled);
        assert!(
            matches!(finished, Err(AccountError::QuickUnlock(QuickUnlockError::Superseded { .. }))),
            "({case}): expected it superseded | received: {finished:?}"
        );
        assert_eq!(stored_entry(&harness), None, "({case}): expected no envelope");
    };
    let enrol = |account: &mut TestAccount| {
        let ticket = account.start_enable_quick_unlock().unwrap();
        ticket.enrol(PASSWORD, &provider, &context()).unwrap()
    };

    let enabled = enrol(&mut account);
    account.lock();
    refused(&mut account, enabled, "a lock");
    account.unlock(PASSWORD).unwrap();

    let enabled = enrol(&mut account);
    account.disable_quick_unlock(&provider).unwrap();
    refused(&mut account, enabled, "turned off");

    // The password was proved against settings that a sync has replaced since.
    let enabled = enrol(&mut account);
    harness.remote.borrow_mut().set_iterations(STRONGER_ITERATIONS);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    account.sync().unwrap();
    refused(&mut account, enabled, "new key settings");
}

#[test]
fn an_enrolment_with_a_wrong_password_never_reaches_the_provider() {
    let harness = Harness::new("qu-enable-ticket-password");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    let ticket = account.start_enable_quick_unlock().unwrap();
    assert_eq!(
        ticket.enrol("wrong password", &provider, &context()).unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    assert_eq!(provider.enrols(), 0);
    let mut logged_out = harness.open();
    drop(account);
    logged_out.logout().unwrap();
    assert!(matches!(
        logged_out.start_enable_quick_unlock().unwrap_err(),
        AccountError::WrongState { .. }
    ));
}

/// Regression guard: with a count limit, a quick unlock that finished after the user
/// turned quick unlock off would write the envelope back.
#[test]
fn turning_quick_unlock_off_during_a_prompt_keeps_it_off() {
    let harness = Harness::new("qu-disable-in-flight");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let counted = QuickUnlockLimits { max_unlocks: Some(5), ..limits() };
    let attempt = account.start_quick_unlock(&counted).unwrap().derive(&provider, &context());
    account.disable_quick_unlock(&provider).unwrap();
    let error = quick_error(account.finish_quick_unlock(attempt).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Superseded { .. }), "{error}");
    assert_eq!(stored_entry(&harness), None, "the envelope stays deleted");
    assert_eq!(account.status(), locked(false));

    let enabled = {
        let ticket = account.start_enable_quick_unlock().unwrap();
        ticket.enrol(PASSWORD, &provider, &context()).unwrap()
    };
    account.disable_quick_unlock(&provider).unwrap();
    let error = quick_error(account.finish_enable_quick_unlock(enabled).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Superseded { .. }), "{error}");
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn the_tickets_name_the_challenge_the_provider_is_asked_for() {
    let harness = Harness::new("qu-challenge");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    let ticket = account.start_enable_quick_unlock().unwrap();
    let enrolment_challenge = *ticket.challenge();
    // What a provider in another process gets: the challenge, and nothing else.
    let relayed = provider.enrol(&enrolment_challenge, &context()).unwrap();
    let enabled = ticket.enrol(PASSWORD, &provider, &context()).unwrap();
    account.finish_enable_quick_unlock(enabled).unwrap();
    account.lock();

    let ticket = account.start_quick_unlock(&limits()).unwrap();
    assert_eq!(
        *ticket.challenge(),
        enrolment_challenge,
        "(unlock challenge): expected the one the envelope was made for"
    );
    let derived = provider.derive(ticket.challenge(), &context()).unwrap();
    assert_ne!(derived.expose(), relayed.expose(), "a new enrolment is a new credential");
    account.finish_quick_unlock(ticket.derive(&provider, &context())).unwrap();
    assert_eq!(account.status(), unlocked(false));
}

#[test]
fn the_credential_id_is_stable_per_account_and_absent_when_logged_out() {
    let harness = Harness::new("qu-credential-id");
    let account = harness.open();
    assert_eq!(account.quick_unlock_credential_id(), None);
    drop(account);
    let mut account = harness.logged_in();
    let id = account.quick_unlock_credential_id().unwrap();
    assert_eq!(id.len(), 16, "(credential id {id}): expected 16 hex digits");
    assert!(id.chars().all(|digit| digit.is_ascii_hexdigit()), "(credential id): {id}");
    account.lock();
    assert_eq!(account.quick_unlock_credential_id().as_deref(), Some(id.as_str()));
    drop(account);
    assert_eq!(harness.open().quick_unlock_credential_id(), Some(id));
}

/// The credential ids a [`QuickUnlockForget`] hook was called with.
#[derive(Default)]
struct ForgetRecorder(Mutex<Vec<String>>);

impl ForgetRecorder {
    fn hook(self: &Arc<Self>) -> QuickUnlockForget {
        let recorder = Arc::clone(self);
        Arc::new(move |credential: &str| {
            recorder.0.lock().unwrap().push(credential.to_owned());
        })
    }

    fn forgotten(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

#[test]
fn the_system_credential_is_forgotten_when_the_account_drops_the_envelope() {
    // A logout.
    let harness = Harness::new("qu-forget-logout");
    let provider = FakeQuickUnlockProvider::new();
    let recorder = Arc::new(ForgetRecorder::default());
    let mut account = enrolled(&harness, &provider);
    account.on_quick_unlock_dropped(recorder.hook());
    let id = account.quick_unlock_credential_id().unwrap();
    account.logout().unwrap();
    assert_eq!(recorder.forgotten(), [id.as_str()], "(logout): expected the credential forgotten");
    // Nothing to forget: no second call.
    account.logout().unwrap();
    assert_eq!(recorder.forgotten().len(), 1, "(second logout): expected no second call");

    // A session the server ended.
    let harness = Harness::new("qu-forget-stamp");
    let recorder = Arc::new(ForgetRecorder::default());
    let mut account = harness.logged_in();
    account.on_quick_unlock_dropped(recorder.hook());
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    harness.remote.borrow_mut().security_stamp = "stamp-2".into();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert!(matches!(account.sync(), Err(AccountError::LoginRequired { .. })));
    assert_eq!(recorder.forgotten(), [id.as_str()], "(session end): expected it forgotten");

    // An envelope that no longer opens.
    let harness = Harness::new("qu-forget-invalid");
    let recorder = Arc::new(ForgetRecorder::default());
    let mut account = enrolled(&harness, &provider);
    account.on_quick_unlock_dropped(recorder.hook());
    provider.lose_credential();
    assert!(matches!(
        quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err()),
        QuickUnlockError::Invalidated { .. }
    ));
    assert_eq!(recorder.forgotten(), [id.as_str()], "(invalidated): expected it forgotten");

    // A cache that is gone.
    let harness = Harness::new("qu-forget-cache");
    let recorder = Arc::new(ForgetRecorder::default());
    let mut account = enrolled(&harness, &provider);
    account.on_quick_unlock_dropped(recorder.hook());
    CacheDir::open(&harness.dir.0).unwrap().clear().unwrap();
    assert!(account.unlock(PASSWORD).is_err());
    assert_eq!(recorder.forgotten(), [id], "(cache gone): expected it forgotten");
}

#[test]
fn a_cancelled_prompt_or_turning_it_off_leaves_the_hook_alone() {
    let harness = Harness::new("qu-forget-nothing");
    let provider = FakeQuickUnlockProvider::new();
    let recorder = Arc::new(ForgetRecorder::default());
    let mut account = enrolled(&harness, &provider);
    account.on_quick_unlock_dropped(recorder.hook());
    provider.fail_next_derive(ProviderError::Cancelled);
    assert_eq!(
        quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err()),
        QuickUnlockError::Cancelled
    );
    // Turning it off asks the provider itself, not the hook.
    account.disable_quick_unlock(&provider).unwrap();
    assert_eq!(recorder.forgotten(), Vec::<String>::new());
}

#[test]
fn a_logout_without_an_envelope_still_forgets_the_credential() {
    // An enrolment that never finished can leave a system credential and no envelope.
    let harness = Harness::new("qu-forget-no-envelope");
    let recorder = Arc::new(ForgetRecorder::default());
    let mut account = harness.logged_in();
    account.on_quick_unlock_dropped(recorder.hook());
    let id = account.quick_unlock_credential_id().unwrap();
    assert_eq!(stored_entry(&harness), None, "(setup): expected no envelope");
    account.logout().unwrap();
    assert_eq!(
        recorder.forgotten(),
        [id],
        "(logout without an envelope): expected the credential forgotten anyway"
    );

    // A session the server ended.
    let harness = Harness::new("qu-forget-no-envelope-stamp");
    let recorder = Arc::new(ForgetRecorder::default());
    let mut account = harness.logged_in();
    account.on_quick_unlock_dropped(recorder.hook());
    let id = account.quick_unlock_credential_id().unwrap();
    harness.remote.borrow_mut().security_stamp = "stamp-2".into();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert!(matches!(account.sync(), Err(AccountError::LoginRequired { .. })));
    assert_eq!(
        recorder.forgotten(),
        [id],
        "(session ended without an envelope): expected the credential forgotten anyway"
    );
}

#[test]
fn a_password_check_refreshes_a_record_older_than_an_hour() {
    let harness = Harness::new("qu-check-refresh");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    let proved_at = |account: &TestAccount<'_>| match account.quick_unlock_status(&limits()) {
        Ok(QuickUnlockStatus::Enrolled { password_proved_at, .. }) => password_proved_at,
        other => panic!("(status): expected an envelope | received: {other:?}"),
    };

    // Within the hour: a read, no write.
    harness.clock.advance(30 * 60);
    let record = stored_proof(&harness).unwrap();
    account.check_password(PASSWORD).unwrap();
    assert_eq!(stored_proof(&harness).unwrap(), record, "(30 min): expected no rewrite");

    // Past it: the check counts as a password unlock.
    harness.clock.advance(DAY);
    account.check_password(PASSWORD).unwrap();
    assert_eq!(proved_at(&account), NOW + 30 * 60 + DAY);

    // A wrong password proves nothing.
    harness.clock.advance(DAY);
    assert!(account.check_password("wrong password").is_err());
    assert_eq!(proved_at(&account), NOW + 30 * 60 + DAY);

    // The refreshed record opens a quick unlock 13 days after it, 15 after the enrolment.
    harness.clock.advance(12 * DAY);
    account.lock();
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
}

#[test]
fn a_password_check_rewrites_a_record_that_does_not_verify_and_writes_none_without_quick_unlock() {
    let harness = Harness::new("qu-check-bad-record");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.check_password(PASSWORD).unwrap();
    assert_eq!(stored_proof(&harness), None, "no envelope, no record");

    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    let record = stored_proof(&harness).unwrap();
    let forged = record.replace("\"mac\":\"", "\"mac\":\"AAAA");
    harness.store.set(PROOF_ENTRY, forged.as_bytes()).unwrap();
    account.check_password(PASSWORD).unwrap();
    assert_eq!(stored_proof(&harness).unwrap(), record, "(forged record): expected a fresh one");
}

/// Not a check: prints how long the start of a quick unlock takes on a 5,000-item vault,
/// the part that runs under the account before the dialog opens. Run with
/// `cargo nextest run -p chaveiro-vault --release --run-ignored only --no-capture -E
/// 'test(start_time_on_a_large_vault)'`.
#[test]
#[ignore = "a measurement, not a check"]
fn start_time_on_a_large_vault() {
    let harness = Harness::new("qu-start-time");
    let ssh_item = harness.remote().ssh_item.clone();
    let items: Vec<Value> = (0..5_000)
        .map(|n| {
            let mut item = ssh_item.clone();
            item["id"] = json!(format!("item-{n}"));
            item
        })
        .collect();
    let provider = FakeQuickUnlockProvider::new();
    let mut account = write::logged_in_with(&harness, &items);
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    account.lock();
    let mut times: Vec<std::time::Duration> = (0..21)
        .map(|_| {
            let started = std::time::Instant::now();
            let ticket = account.start_quick_unlock(&limits()).unwrap();
            let took = started.elapsed();
            drop(ticket);
            took
        })
        .collect();
    times.sort();
    println!(
        "start_quick_unlock on 5,000 items: median {:?}, min {:?}, max {:?}",
        times[times.len() / 2],
        times[0],
        times[times.len() - 1]
    );
}
