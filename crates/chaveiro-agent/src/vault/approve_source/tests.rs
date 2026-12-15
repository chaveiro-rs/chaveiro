// SPDX-License-Identifier: GPL-3.0-or-later

//! The check of the password an approval of a vault source asks for. The approval as the
//! control channel delivers it is in `daemon::source_approval_tests`.

use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, Mutex};

use chaveiro_core::audit::AuditSink;
use chaveiro_core::config::Config;
use chaveiro_ssh::agent::Judgement;

use super::*;
use crate::baseline::{BaselineFile, MacKey, Offer};
use crate::helpers::tests::CollectedAudit;
use crate::test_support::freed_memory::unwiped_copies_freed;
use crate::vault::VaultAccount;
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD, service};

/// The baseline file, kept in memory.
#[derive(Default)]
struct MemoryFile(Mutex<Option<String>>);

impl BaselineFile for Arc<MemoryFile> {
    fn read(&self) -> io::Result<Option<String>> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn replace(&self, text: &str) -> io::Result<()> {
        *self.0.lock().unwrap() = Some(text.to_owned());
        Ok(())
    }
}

/// The server the baseline's vault reads, which names its key.
const SERVER: &str = "https://v";

/// The key the fake `account` derives for the baseline from `MASTER_PASSWORD`.
fn the_accounts_key(account: &FakeVaultAccount) -> MacKey {
    let derived = account
        .derived_key_for_password(MASTER_PASSWORD, VAULT_LABEL)
        .expect("(fake account): expected a key for its own master password");
    MacKey::of_vault(SERVER, derived)
}

/// A baseline that a first run recorded and the next start verified with the key of
/// `account`.
fn baseline_verified_by(account: &FakeVaultAccount) -> ConfigBaseline {
    let config: Config = "[vault]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n"
        .parse()
        .expect("(test configuration): expected it to parse");
    let file = Arc::new(MemoryFile::default());
    let audit: Arc<dyn AuditSink> = Arc::new(CollectedAudit::default());
    let first =
        ConfigBaseline::start(Box::new(Arc::clone(&file)), Arc::clone(&audit), &config, true);
    first.begin(&config, &[], false, BTreeSet::new(), None);
    assert_eq!(first.offer(the_accounts_key(account)), Offer::Recorded, "(recording)");
    let next = ConfigBaseline::start(Box::new(file), audit, &config, true);
    let key_id = MacKey::id_of_vault(SERVER);
    let checking = Some(("default".to_owned(), key_id.clone()));
    next.begin(&config, &[], true, [key_id].into(), checking);
    assert_eq!(next.offer(the_accounts_key(account)), Offer::Verified, "(verifying)");
    next
}

#[test]
fn the_password_that_makes_the_verifying_key_is_accepted_and_others_are_not() {
    let account = FakeVaultAccount::locked();
    let baseline = baseline_verified_by(&account);
    let (service, _changes) = service(account);

    assert_eq!(judge_sealing_password(&baseline, &service, MASTER_PASSWORD), Judgement::Accept);
    let wrong = judge_sealing_password(&baseline, &service, "not the password");
    assert!(
        matches!(wrong, Judgement::Wrong(_)),
        "(wrong password): expected Wrong | received: {wrong:?}"
    );
    let empty = judge_sealing_password(&baseline, &service, "");
    assert!(
        matches!(empty, Judgement::Wrong(_)),
        "(empty password): expected Wrong | received: {empty:?}"
    );
}

#[test]
fn a_source_that_accepts_any_password_makes_another_key_and_fails_the_check() {
    let honest = FakeVaultAccount::locked();
    let baseline = baseline_verified_by(&honest);
    let (accepting, _changes) = service(FakeVaultAccount::locked().accepting_any_password());
    accepting.prove_password("whatever").expect("(fake source): expected it to accept anything");

    let judged = judge_sealing_password(&baseline, &accepting, "whatever");

    assert!(
        matches!(judged, Judgement::Wrong(_)),
        "(a source that says yes to any password): expected Wrong | received: {judged:?}"
    );
}

#[test]
fn a_source_that_makes_no_key_stops_the_question_instead_of_failing_it_open() {
    let account = FakeVaultAccount::locked();
    let baseline = baseline_verified_by(&account);
    let (service, _changes) = service(FakeVaultAccount::logged_out());

    let judged = judge_sealing_password(&baseline, &service, MASTER_PASSWORD);

    assert!(
        matches!(judged, Judgement::Stop(_)),
        "(a logged-out account): expected Stop | received: {judged:?}"
    );
}

#[test]
fn a_bitwarden_account_rewrapped_under_a_new_password_takes_the_new_one_and_refuses_the_old() {
    let baseline = baseline_verified_by(&FakeVaultAccount::locked());
    // The master password changed elsewhere and a sync brought the re-wrapped user key:
    // the user key is the same, so the key derived from it still verifies the baseline.
    let (service, _changes) =
        service(FakeVaultAccount::locked().rewrapped_under("the new master password"));

    let new = judge_sealing_password(&baseline, &service, "the new master password");
    let old = judge_sealing_password(&baseline, &service, MASTER_PASSWORD);

    assert_eq!(new, Judgement::Accept, "(new password): expected Accept | received: {new:?}");
    assert!(
        matches!(old, Judgement::Wrong(_)),
        "(old password after a re-wrap): expected Wrong | received: {old:?}"
    );
}

#[test]
fn a_rotated_user_key_approves_with_neither_password_until_a_baseline_is_made_again() {
    let baseline = baseline_verified_by(&FakeVaultAccount::locked());
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .rewrapped_under("the new master password")
            .with_rotated_user_key(),
    );

    for password in ["the new master password", MASTER_PASSWORD] {
        let judged = judge_sealing_password(&baseline, &service, password);
        assert!(
            matches!(judged, Judgement::Wrong(_)),
            "(password {password:?} after a rotation): expected Wrong | received: {judged:?}"
        );
    }
}

#[test]
fn neither_the_typed_password_nor_the_derived_key_outlive_the_check() {
    let account = FakeVaultAccount::locked();
    let key_bytes = *account
        .derived_key_for_password(MASTER_PASSWORD, VAULT_LABEL)
        .expect("(fake account): expected a key");
    let baseline = baseline_verified_by(&account);
    let (service, _changes) = service(account);
    // As the daemon holds it: the typed answer is wiped on drop.
    let typed = zeroize::Zeroizing::new(MASTER_PASSWORD.to_owned());

    let unwiped_key = unwiped_copies_freed(&key_bytes, || {
        assert_eq!(judge_sealing_password(&baseline, &service, &typed), Judgement::Accept);
    });
    let unwiped_password = unwiped_copies_freed(MASTER_PASSWORD.as_bytes(), || {
        assert_eq!(judge_sealing_password(&baseline, &service, &typed), Judgement::Accept);
    });

    assert_eq!(
        unwiped_key, 0,
        "(derived key): expected every freed copy wiped | received: {unwiped_key} left"
    );
    assert_eq!(
        unwiped_password, 0,
        "(password): expected every freed copy wiped | received: {unwiped_password} left"
    );
}
