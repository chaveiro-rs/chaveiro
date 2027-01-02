// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock of a KeePass database through [`TouchIdSystem`]: the account's own envelope,
//! the provider that keeps its secret under a Secure Enclave key, and what a Mac does to
//! both. The enclave is the fake of `chaveiro-ssh` unless a test says it is the real one.

use std::sync::{Arc, Mutex};

use chaveiro_core::quick_unlock::credential_name;
use chaveiro_platform::enclave_key::{EnclaveAccess, EnclaveFailure, EnclaveKeys};
use chaveiro_ssh::enclave::testing::FakeEnclaveKeys;
use chaveiro_vault::account::{
    MemoryTokenStore, ProviderContext, QuickUnlockLimits, QuickUnlockStatus,
};
use sha2::{Digest, Sha256};

use super::*;
use crate::vault::quick_unlocking::tests::typed;
use crate::vault::touch_id::testing::SharedMaterialStore;
use crate::vault::{
    QuickUnlockFailure, QuickUnlockSystem, TouchIdSystem, VaultQuickUnlocking, VaultState,
};

const LIMITS: QuickUnlockLimits = QuickUnlockLimits { max_age_seconds: 3600, max_unlocks: None };

/// What the daemon names the credentials of a sandbox's vaults after.
const NAMESPACE: &str = "chaveiro-test-touch-id";

/// Set to `1` to make the real-enclave test fail, instead of noting the reason, where this
/// Mac's Secure Enclave gives no key.
const REQUIRE_VARIABLE: &str = "CHAVEIRO_TEST_SECURE_ENCLAVE";

/// A database whose quick unlock is Touch ID in `system`, with its envelope store, and what
/// the account asked the system to forget.
struct TouchIdVault {
    scratch: Scratch,
    system: Arc<TouchIdSystem>,
    tokens: &'static MemoryTokenStore,
    account: KeePassAccount,
    forgotten: Arc<Mutex<Vec<String>>>,
}

impl TouchIdVault {
    /// A fixture database, in its own directory, whose forgotten credentials go to `system`
    /// as the daemon's go.
    fn new(label: &str, system: &Arc<TouchIdSystem>) -> Self {
        let scratch = Scratch::new(label);
        scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
        let tokens: &'static MemoryTokenStore = Box::leak(Box::new(MemoryTokenStore::new()));
        let forgotten = Arc::new(Mutex::new(Vec::new()));
        let account = scratch.account().with_quick_unlock(Box::new(tokens), {
            let (system, forgotten) = (Arc::clone(system), Arc::clone(&forgotten));
            Arc::new(move |id: &str| {
                forgotten.lock().unwrap().push(id.to_owned());
                system.forget(&credential_name(NAMESPACE, id));
            })
        });
        Self { scratch, system: Arc::clone(system), tokens, account, forgotten }
    }

    /// The name of this database's credential in the system.
    fn credential(&self) -> String {
        credential_name(NAMESPACE, &self.account.quick_unlock_credential_id().unwrap())
    }

    /// The account as the daemon opens it again, over the same envelope store.
    fn restart(&mut self) {
        let (system, forgotten) = (Arc::clone(&self.system), Arc::clone(&self.forgotten));
        self.account = self.scratch.account().with_quick_unlock(
            Box::new(self.tokens),
            Arc::new(move |id: &str| {
                forgotten.lock().unwrap().push(id.to_owned());
                system.forget(&credential_name(NAMESPACE, id));
            }),
        );
    }

    fn enable(&mut self, password: &str) -> Result<(), QuickUnlockFailure> {
        let credential = self.credential();
        let provider = self.system.local_provider(&credential).expect("(Touch ID): a provider");
        let enrolment = self.account.start_enable_quick_unlock()?;
        let enrolled = (enrolment.enrol)(typed(password), &*provider, &ProviderContext::default())?;
        self.account.finish_enable_quick_unlock(enrolled)
    }

    /// A quick unlock whose prompt is answered by the key of `credential`, which is this
    /// database's own unless a test says another.
    fn quick_unlock_with(
        &mut self,
        credential: &str,
    ) -> Result<Vec<VaultWarning>, QuickUnlockFailure> {
        let provider = self.system.local_provider(credential).expect("(Touch ID): a provider");
        let prompt = self.account.start_quick_unlock(&LIMITS)?;
        let answer = (prompt.derive)(&*provider, &ProviderContext::default());
        self.account.finish_quick_unlock(answer)
    }

    fn quick_unlock(&mut self) -> Result<Vec<VaultWarning>, QuickUnlockFailure> {
        let credential = self.credential();
        self.quick_unlock_with(&credential)
    }

    fn enrolled(&self) -> bool {
        matches!(self.account.quick_unlock_status(&LIMITS), Ok(QuickUnlockStatus::Enrolled { .. }))
    }
}

/// A Mac with a fake enclave, and the store its Touch ID material lives in.
fn a_mac() -> (Arc<FakeEnclaveKeys>, SharedMaterialStore, Arc<TouchIdSystem>) {
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let material = SharedMaterialStore::default();
    let system = Arc::new(TouchIdSystem::new(
        Arc::clone(&enclave) as Arc<dyn EnclaveKeys>,
        Box::new(material.clone()),
    ));
    (enclave, material, system)
}

#[test]
fn touch_id_unlocks_a_database_after_the_password_was_proved_and_the_database_was_locked() {
    let (enclave, material, system) = a_mac();
    let mut vault = TouchIdVault::new("touch-id-unlock", &system);

    assert_eq!(vault.enable("not it"), Err(QuickUnlockFailure::WrongPassword));
    assert_eq!(enclave.key_count(), 0, "(wrong password): expected no key made");
    vault.enable(FIXTURE_PASSWORD).unwrap();
    assert!(vault.enrolled());
    assert!(matches!(vault.account.state(), VaultState::Locked { .. }));
    assert_eq!(material.names(), [vault.credential()], "(stored material): expected its entry");

    let warnings = vault.quick_unlock().unwrap();
    assert!(matches!(warnings.as_slice(), [VaultWarning::KdfWeak { .. }]));
    assert_eq!(vault.account.items().unwrap().len(), 5);
    assert_eq!(
        enclave.decrypted().len(),
        2,
        "(enclave decryptions): expected the proof at enrolment and the unlock"
    );

    // After a restart of the daemon.
    vault.account.lock();
    vault.restart();
    vault.quick_unlock().unwrap();
    assert_eq!(vault.account.ssh_keys().len(), 2);
    assert_eq!(*vault.forgotten.lock().unwrap(), [] as [String; 0]);
}

#[test]
fn two_databases_get_two_keys_and_the_key_of_one_does_not_open_the_other() {
    let (enclave, material, system) = a_mac();
    let mut first = TouchIdVault::new("touch-id-first", &system);
    let mut second = TouchIdVault::new("touch-id-second", &system);
    first.enable(FIXTURE_PASSWORD).unwrap();
    second.enable(FIXTURE_PASSWORD).unwrap();
    assert_eq!(enclave.key_count(), 2, "(enclave keys): expected one per database");
    assert_ne!(first.credential(), second.credential(), "(credentials): expected two names");
    assert_eq!(material.names().len(), 2, "(stored material): expected two entries");

    // The second database's prompt answered by the first one's key: that key was made for
    // another envelope, so nothing opens, and nothing is deleted either: a key that is not
    // this envelope's is not a key that is gone.
    let intruder = first.credential();
    let refused = second.quick_unlock_with(&intruder);
    assert!(
        matches!(&refused, Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains("this envelope's challenge")),
        "(second database, first database's key): expected Unavailable naming the challenge | received: {refused:?}"
    );
    assert!(matches!(second.account.state(), VaultState::Locked { .. }));
    assert!(second.enrolled(), "(second database): expected its envelope kept");

    // Both open with their own keys, and both materials are kept.
    first.quick_unlock().unwrap();
    second.quick_unlock().unwrap();
    assert_eq!(material.names().len(), 2, "(stored material after the refusal): expected both");
}

#[test]
fn an_enable_that_cannot_write_its_envelope_leaves_the_old_one_its_key() {
    let (_enclave, material, system) = a_mac();
    let mut vault = TouchIdVault::new("touch-id-failed-commit", &system);
    vault.enable(FIXTURE_PASSWORD).unwrap();
    let credential = vault.credential();
    let old_challenge = material.newest_challenge(&credential).unwrap();

    // Enabling again: the new key is made, then the database is unlocked with the password
    // while the prompt was open, so the new envelope is refused (superseded).
    let provider = system.local_provider(&credential).unwrap();
    let enrolment = vault.account.start_enable_quick_unlock().unwrap();
    let enrolled =
        (enrolment.enrol)(typed(FIXTURE_PASSWORD), &*provider, &ProviderContext::default())
            .unwrap();
    vault.account.unlock(FIXTURE_PASSWORD).unwrap();
    let refused = vault.account.finish_enable_quick_unlock(enrolled);
    assert!(
        matches!(refused, Err(QuickUnlockFailure::Superseded(_))),
        "(finish of an enable after an unlock): expected Superseded | received: {refused:?}"
    );
    assert_ne!(
        material.newest_challenge(&credential).unwrap(),
        old_challenge,
        "(setup): expected the new key stored before the envelope was refused"
    );

    // The envelope of the first enable is still there and still opens with its own key.
    vault.account.lock();
    assert!(vault.enrolled(), "(old envelope): expected it kept");
    vault.quick_unlock().expect("(quick unlock with the old envelope): expected it to open");
    assert_eq!(*vault.forgotten.lock().unwrap(), [] as [String; 0], "(forgotten): expected none");
}

#[test]
fn a_new_fingerprint_turns_quick_unlock_off_and_the_next_unlock_says_why() {
    let (enclave, material, system) = a_mac();
    let mut vault = TouchIdVault::new("touch-id-fingerprint", &system);
    vault.enable(FIXTURE_PASSWORD).unwrap();

    enclave.invalidate_every_key();
    let failure = vault.quick_unlock();
    let Err(QuickUnlockFailure::Invalidated(reason)) = failure else {
        panic!("(unlock after a new fingerprint): expected Invalidated | received: {failure:?}");
    };
    assert!(
        reason.contains("fingerprints changed"),
        "(reason): expected the enclave's words | received: {reason}"
    );
    assert!(!vault.enrolled(), "(after a new fingerprint): expected quick unlock off");
    assert_eq!(material.names(), [] as [String; 0], "(stored material): expected it deleted");
    assert_eq!(
        *vault.forgotten.lock().unwrap(),
        [vault.account.quick_unlock_credential_id().unwrap()]
    );
    assert!(matches!(vault.account.state(), VaultState::Locked { .. }));
    // Nothing is left to try: the next unlock is the password's.
    assert_eq!(vault.quick_unlock(), Err(QuickUnlockFailure::NotEnrolled));
}

#[test]
fn a_cancelled_touch_id_prompt_keeps_the_envelope_and_the_key() {
    let (enclave, material, system) = a_mac();
    let mut vault = TouchIdVault::new("touch-id-cancelled", &system);
    vault.enable(FIXTURE_PASSWORD).unwrap();

    enclave.fail_the_next_decryption_with(EnclaveFailure::Cancelled("the user cancelled".into()));
    assert_eq!(vault.quick_unlock(), Err(QuickUnlockFailure::Cancelled));
    enclave.fail_the_next_decryption_with(EnclaveFailure::NotAuthenticated("no match".into()));
    assert!(matches!(vault.quick_unlock(), Err(QuickUnlockFailure::Unavailable(_))));
    assert!(vault.enrolled());
    assert_eq!(material.names().len(), 1, "(stored material): expected it kept");

    vault.quick_unlock().unwrap();
}

#[test]
fn a_mac_without_an_enclave_cannot_turn_quick_unlock_on_and_keeps_nothing() {
    let enclave: Arc<dyn EnclaveKeys> =
        Arc::new(FakeEnclaveKeys::without_enclave("no Secure Enclave on this Mac"));
    let material = SharedMaterialStore::default();
    let system = Arc::new(TouchIdSystem::new(enclave, Box::new(material.clone())));
    let mut vault = TouchIdVault::new("touch-id-no-enclave", &system);

    let refused = vault.enable(FIXTURE_PASSWORD);
    assert!(
        matches!(&refused, Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains("no Secure Enclave on this Mac")),
        "(enable without an enclave): expected Unavailable with the system's words | received: {refused:?}"
    );
    assert!(!vault.enrolled());
    assert_eq!(material.names(), [] as [String; 0], "(stored material): expected none");
}

#[test]
fn turning_it_off_deletes_the_envelope_and_the_key_material() {
    let (_enclave, material, system) = a_mac();
    let mut vault = TouchIdVault::new("touch-id-off", &system);
    vault.enable(FIXTURE_PASSWORD).unwrap();
    let credential = vault.credential();

    let provider = system.local_provider(&credential).unwrap();
    vault.account.disable_quick_unlock(&*provider).unwrap();

    assert_eq!(vault.account.quick_unlock_status(&LIMITS), Ok(QuickUnlockStatus::NotEnrolled));
    assert_eq!(vault.tokens.names(), [] as [String; 0], "(envelope store): expected none");
    assert_eq!(material.names(), [] as [String; 0], "(stored material): expected none");
}

#[test]
fn a_touch_id_unlock_leaves_no_unwiped_copy_of_the_secret_or_the_database_key() {
    let (_enclave, material, system) = a_mac();
    assert_unlock_leaves_no_unwiped_copy("touch-id-freed", &system, &material);
}

/// Turns Touch ID on for a database over `system`, then unlocks and locks it under the
/// freed-memory watch, looking for the secret the enclave gives back and for the database
/// key the envelope seals. The watch is on the allocator of this program: what the
/// platform's own allocator (Core Foundation's, for the copy of a decryption it makes
/// before it is wiped) frees is not seen by it.
fn assert_unlock_leaves_no_unwiped_copy(
    label: &str,
    system: &Arc<TouchIdSystem>,
    material: &SharedMaterialStore,
) {
    use crate::test_support::freed_memory::unwiped_copies_freed;

    let mut vault = TouchIdVault::new(label, system);
    vault.enable(FIXTURE_PASSWORD).unwrap();

    // What the enclave gives back for this database, and the composite key of its password
    // (the SHA-256 of the SHA-256 of it, as KeePass makes it), which the envelope seals.
    let credential = vault.credential();
    let challenge = material.newest_challenge(&credential).unwrap();
    let secret = system
        .local_provider(&credential)
        .unwrap()
        .derive(&challenge, &ProviderContext::default())
        .unwrap();
    let composite_key = Sha256::digest(Sha256::digest(FIXTURE_PASSWORD.as_bytes()));

    // The watch sees a plain copy of what it looks for: a count of zero below means no
    // copy was left, not that the watch looked at nothing.
    let control = unwiped_copies_freed(composite_key.as_slice(), || {
        drop(std::hint::black_box(composite_key.to_vec()));
    });
    assert!(
        control > 0,
        "(control: a plain copy of the database key freed): expected it counted | received: {control}"
    );

    for (what, needle) in [
        ("the secret the enclave gives back", secret.expose()),
        ("the database key the envelope seals", composite_key.as_slice()),
    ] {
        let freed = unwiped_copies_freed(needle, || {
            vault.quick_unlock().unwrap();
            vault.account.lock();
        });
        assert_eq!(
            freed, 0,
            "(quick unlock and lock of {what}): expected no freed copy that was not wiped | \
             received: {freed}"
        );
    }
}

/// The real Secure Enclave of the machine, asked for a key that prompts for nothing, or
/// `None` where this machine gives none (printed for the CI log, and a failure when the
/// variable says the machine must).
fn the_real_enclave() -> Option<Arc<dyn EnclaveKeys>> {
    let keys = chaveiro_ssh::enclave::platform_enclave();
    let probe = keys.and_then(|keys| keys.create_key(EnclaveAccess::Unprompted).map(|_| keys));
    match probe {
        Ok(keys) => Some(keys),
        Err(failure) => {
            println!(
                "::notice title=Touch ID quick unlock::no enclave key from this machine: {failure}"
            );
            assert!(
                std::env::var_os(REQUIRE_VARIABLE).is_none(),
                "({REQUIRE_VARIABLE} set): expected a Secure Enclave key | received: {failure}"
            );
            None
        }
    }
}

/// The same watch over the decryption of the real enclave: the copy `decrypt` makes into
/// Rust's memory, and what the unlock does with it, leave nothing unwiped.
#[test]
fn the_real_enclave_decryption_leaves_no_unwiped_copy_of_the_secret_or_the_database_key() {
    let Some(keys) = the_real_enclave() else { return };
    let material = SharedMaterialStore::default();
    let system = Arc::new(TouchIdSystem::with_access(
        keys,
        Box::new(material.clone()),
        EnclaveAccess::Unprompted,
    ));
    assert_unlock_leaves_no_unwiped_copy("touch-id-real-freed", &system, &material);
}

#[test]
fn the_secure_enclave_of_this_mac_unlocks_a_database_and_keeps_two_databases_apart() {
    let Some(keys) = the_real_enclave() else { return };
    let material = SharedMaterialStore::default();
    // A key whose access control asks nothing, so the test needs no fingerprint; the key,
    // the encryption and the decryption are the ones a prompting key uses.
    let system = Arc::new(TouchIdSystem::with_access(
        keys,
        Box::new(material.clone()),
        EnclaveAccess::Unprompted,
    ));
    let mut first = TouchIdVault::new("touch-id-real-first", &system);
    let mut second = TouchIdVault::new("touch-id-real-second", &system);

    first.enable(FIXTURE_PASSWORD).unwrap();
    second.enable(FIXTURE_PASSWORD).unwrap();
    assert_eq!(material.names().len(), 2, "(stored material): expected one entry per database");

    // Lock, and open with the key of the database itself.
    first.quick_unlock().unwrap();
    first.account.lock();
    first.quick_unlock().unwrap();
    assert_eq!(first.account.items().unwrap().len(), 5);

    // The key of the first does not open the second's envelope, and costs it nothing.
    let intruder = first.credential();
    let refused = second.quick_unlock_with(&intruder);
    assert!(
        matches!(refused, Err(QuickUnlockFailure::Unavailable(_))),
        "(second database, first database's key): expected Unavailable | received: {refused:?}"
    );
    assert!(second.enrolled(), "(second database): expected its envelope kept");
    second.quick_unlock().unwrap();
    first.account.lock();
    first.quick_unlock().unwrap();
}
