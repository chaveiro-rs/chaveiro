// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::Arc;

use chaveiro_ssh::enclave::testing::FakeEnclaveKeys;

use super::testing::{SharedMaterialStore, WatchingEnclave};
use super::*;
use crate::test_support::freed_memory::following_live_blocks;

const CHALLENGE: [u8; CHALLENGE_LEN] = [7; CHALLENGE_LEN];
const VAULT_A: &str = "chaveiro-quick-unlock-aaaaaaaaaaaaaaaa";
const VAULT_B: &str = "chaveiro-quick-unlock-bbbbbbbbbbbbbbbb";

struct Setup {
    enclave: Arc<FakeEnclaveKeys>,
    store: SharedMaterialStore,
    system: TouchIdSystem,
}

fn setup() -> Setup {
    setup_over(FakeEnclaveKeys::new())
}

fn setup_over(enclave: FakeEnclaveKeys) -> Setup {
    let enclave = Arc::new(enclave);
    let store = SharedMaterialStore::default();
    let system = TouchIdSystem::new(enclave.clone(), Box::new(store.clone()));
    Setup { enclave, store, system }
}

fn provider<'system>(
    system: &'system TouchIdSystem,
    credential: &str,
) -> Box<dyn QuickUnlockKeyProvider + 'system> {
    system
        .local_provider(credential)
        .expect("(Touch ID system): expected a provider that runs in the daemon | received: none")
}

fn enrol(system: &TouchIdSystem, credential: &str) -> SecretBytes {
    provider(system, credential)
        .enrol(&CHALLENGE, &ProviderContext::default())
        .expect("(enrol): expected the secret | received: an error")
}

fn enrol_with(
    system: &TouchIdSystem,
    credential: &str,
    challenge: &[u8; CHALLENGE_LEN],
) -> SecretBytes {
    provider(system, credential)
        .enrol(challenge, &ProviderContext::default())
        .expect("(enrol): expected the secret | received: an error")
}

fn derive(system: &TouchIdSystem, credential: &str) -> Result<SecretBytes, ProviderError> {
    derive_with(system, credential, &CHALLENGE)
}

fn derive_with(
    system: &TouchIdSystem,
    credential: &str,
    challenge: &[u8; CHALLENGE_LEN],
) -> Result<SecretBytes, ProviderError> {
    provider(system, credential).derive(challenge, &ProviderContext::default())
}

fn only_slots(store: &SharedMaterialStore, credential: &str) -> Vec<Slot> {
    let stored = store.stored(credential).expect("(stored material): expected an entry");
    Material::decode(&stored).expect("(stored material): expected it to decode").slots
}

/// The one key stored for `credential`.
fn only_slot(store: &SharedMaterialStore, credential: &str) -> Slot {
    let mut slots = only_slots(store, credential);
    assert_eq!(slots.len(), 1, "(slots of {credential}): expected one | received: {slots:?}");
    slots.remove(0)
}

fn store_slots(store: &SharedMaterialStore, credential: &str, slots: Vec<Slot>) {
    store.put(credential, &Material { slots }.encode().unwrap());
}

#[test]
fn the_system_runs_in_the_daemon_with_touch_id_words() {
    let setup = setup();
    assert!(setup.system.runs_in_daemon(), "(runs in the daemon): expected true | received: false");
    assert_eq!(setup.system.mechanism(), Mechanism::TouchId);
    assert_eq!(setup.system.ready(), Ok(()));
    assert_eq!(setup.system.availability(), Availability::Available);
}

#[test]
fn enrolling_gives_a_secret_that_deriving_gives_back_after_the_enclave_decrypts() {
    let setup = setup();
    let enrolled = enrol(&setup.system, VAULT_A);
    assert_eq!(
        enrolled.len(),
        SECRET_LENGTH,
        "(enrolled secret): expected {SECRET_LENGTH} bytes | received: {}",
        enrolled.len()
    );
    let derived = derive(&setup.system, VAULT_A).expect("(derive): expected the secret");
    assert_eq!(derived.expose(), enrolled.expose(), "(derived secret): expected the enrolled one");
    assert_eq!(
        setup.enclave.decrypted().len(),
        2,
        "(enclave decryptions): expected one to prove the key and one to derive | received: {:?}",
        setup.enclave.decrypted()
    );
}

#[test]
fn the_secret_is_never_stored_as_it_is() {
    let setup = setup();
    let enrolled = enrol(&setup.system, VAULT_A);
    let stored = setup.store.stored(VAULT_A).expect("(stored material): expected an entry");
    assert!(
        !stored.windows(SECRET_LENGTH).any(|window| window == enrolled.expose()),
        "(stored material): expected the secret absent | received: {stored:02x?}"
    );
}

#[test]
fn enrolling_makes_a_key_that_a_new_fingerprint_invalidates() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    assert_eq!(
        setup.enclave.accesses(),
        vec![EnclaveAccess::BiometryCurrentSet],
        "(access control of the key): expected the fingerprints enrolled now only"
    );
}

#[test]
fn a_system_made_for_the_passcode_makes_its_keys_so() {
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let system = TouchIdSystem::with_access(
        enclave.clone(),
        Box::new(SharedMaterialStore::default()),
        EnclaveAccess::BiometryCurrentSetOrPasscode,
    );
    enrol(&system, VAULT_A);
    assert_eq!(enclave.accesses(), vec![EnclaveAccess::BiometryCurrentSetOrPasscode]);
}

#[test]
fn two_vaults_get_two_keys_and_two_secrets() {
    let setup = setup();
    let secret_a = enrol(&setup.system, VAULT_A);
    let secret_b = enrol(&setup.system, VAULT_B);
    assert_eq!(setup.enclave.key_count(), 2, "(enclave keys): expected one per vault");
    assert_ne!(secret_a.expose(), secret_b.expose(), "(secrets): expected two of them");
    assert_eq!(setup.store.names(), vec![VAULT_A.to_owned(), VAULT_B.to_owned()]);
    assert_eq!(derive(&setup.system, VAULT_A).unwrap().expose(), secret_a.expose());
    assert_eq!(derive(&setup.system, VAULT_B).unwrap().expose(), secret_b.expose());
}

#[test]
fn the_ciphertext_of_one_vault_does_not_open_with_the_key_of_another() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    enrol(&setup.system, VAULT_B);
    let a = only_slot(&setup.store, VAULT_A);
    let b = only_slot(&setup.store, VAULT_B);
    // Vault A's key with what was sealed for vault B.
    store_slots(&setup.store, VAULT_A, vec![Slot { sealed: b.sealed, ..a }]);
    let outcome = derive(&setup.system, VAULT_A);
    assert!(
        matches!(outcome, Err(ProviderError::Failed { .. })),
        "(derive with another vault's ciphertext): expected Failed | received: {outcome:?}"
    );
}

#[test]
fn an_entry_copied_under_another_vaults_name_fails_and_keeps_its_material() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    // The same key and ciphertext, as stored under the name of vault B.
    let stored = setup.store.stored(VAULT_A).unwrap();
    setup.store.put(VAULT_B, &stored);
    let outcome = derive(&setup.system, VAULT_B);
    let Err(ProviderError::Failed { reason }) = outcome else {
        panic!(
            "(derive of an entry sealed for another vault): expected Failed | received: {outcome:?}"
        );
    };
    assert!(
        reason.contains(VAULT_B) && reason.contains("another entry"),
        "(failure reason): expected the entry named and the mismatch | received: {reason}"
    );
    assert_eq!(
        setup.store.stored(VAULT_B),
        Some(stored),
        "(material of the mismatched entry): expected it kept"
    );
}

#[test]
fn a_secret_sealed_without_a_vault_name_fails() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    let slot = only_slot(&setup.store, VAULT_A);
    let sealed = setup.enclave.encrypt(&slot.blob, &[1; SECRET_LENGTH]).unwrap();
    store_slots(&setup.store, VAULT_A, vec![Slot { sealed, ..slot }]);
    let outcome = derive(&setup.system, VAULT_A);
    assert!(
        matches!(outcome, Err(ProviderError::Failed { .. })),
        "(derive of a secret with no vault name): expected Failed | received: {outcome:?}"
    );
}

#[test]
fn enrolling_again_keeps_the_key_of_the_envelope_still_in_use() {
    let setup = setup();
    let old_challenge = [1; CHALLENGE_LEN];
    let new_challenge = [2; CHALLENGE_LEN];
    let old_secret = enrol_with(&setup.system, VAULT_A, &old_challenge);
    // Enabling again makes a key before the new envelope is written; until an unlock shows
    // the new envelope is the one in use, the old one (the old challenge) keeps its key.
    let new_secret = enrol_with(&setup.system, VAULT_A, &new_challenge);
    assert_ne!(old_secret.expose(), new_secret.expose(), "(second secret): expected a new one");
    let after_failure = derive_with(&setup.system, VAULT_A, &old_challenge)
        .expect("(derive of the old envelope after a failed re-enable): expected its secret");
    assert_eq!(after_failure.expose(), old_secret.expose(), "(old envelope's secret)");
    assert_eq!(
        only_slots(&setup.store, VAULT_A).len(),
        2,
        "(slots): expected both while the new envelope is not in use"
    );
}

#[test]
fn the_first_unlock_with_the_new_envelope_drops_the_older_keys() {
    let setup = setup();
    let old_challenge = [1; CHALLENGE_LEN];
    let new_challenge = [2; CHALLENGE_LEN];
    enrol_with(&setup.system, VAULT_A, &old_challenge);
    let new_secret = enrol_with(&setup.system, VAULT_A, &new_challenge);
    let derived = derive_with(&setup.system, VAULT_A, &new_challenge).unwrap();
    assert_eq!(derived.expose(), new_secret.expose());
    let slots = only_slots(&setup.store, VAULT_A);
    assert_eq!(
        slots.iter().map(|slot| slot.challenge).collect::<Vec<_>>(),
        vec![new_challenge],
        "(slots after unlocking with the new envelope): expected only its key"
    );
    let outcome = derive_with(&setup.system, VAULT_A, &old_challenge);
    assert!(
        matches!(outcome, Err(ProviderError::Failed { .. })),
        "(derive of the replaced envelope): expected Failed | received: {outcome:?}"
    );
}

#[test]
fn an_envelope_with_no_key_of_its_challenge_fails_and_keeps_the_material() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    let before = setup.store.stored(VAULT_A).unwrap();
    let outcome = derive_with(&setup.system, VAULT_A, &[9; CHALLENGE_LEN]);
    let Err(ProviderError::Failed { reason }) = outcome else {
        panic!("(derive of an unknown challenge): expected Failed | received: {outcome:?}");
    };
    assert!(
        reason.contains(VAULT_A) && reason.contains("this envelope's challenge"),
        "(failure reason): expected the entry and the challenge named | received: {reason}"
    );
    assert_eq!(setup.store.stored(VAULT_A), Some(before), "(material): expected it kept");
}

#[test]
fn only_the_newest_keys_are_kept_when_enabling_keeps_failing() {
    let setup = setup();
    for number in 1..=(MAX_SLOTS as u8 + 2) {
        enrol_with(&setup.system, VAULT_A, &[number; CHALLENGE_LEN]);
    }
    let kept: Vec<u8> =
        only_slots(&setup.store, VAULT_A).iter().map(|slot| slot.challenge[0]).collect();
    assert_eq!(kept, vec![3, 4, 5], "(kept slots): expected the newest {MAX_SLOTS}");
}

#[test]
fn a_store_that_cannot_read_stops_an_enrolment_and_drops_nothing() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    let before = setup.store.stored(VAULT_A).unwrap();
    setup.store.fail_reads();
    let outcome =
        provider(&setup.system, VAULT_A).enrol(&[2; CHALLENGE_LEN], &ProviderContext::default());
    assert!(
        matches!(outcome, Err(ProviderError::Unavailable { .. })),
        "(enrol over a store that cannot read): expected Unavailable | received: {outcome:?}"
    );
    assert_eq!(setup.store.stored(VAULT_A), Some(before), "(material): expected it kept");
}

#[test]
fn enrolling_again_replaces_the_key_and_the_secret() {
    let setup = setup();
    let first = enrol(&setup.system, VAULT_A);
    let second = enrol(&setup.system, VAULT_A);
    assert_ne!(first.expose(), second.expose(), "(second secret): expected a new one");
    assert_eq!(derive(&setup.system, VAULT_A).unwrap().expose(), second.expose());
    assert_eq!(setup.store.names(), vec![VAULT_A.to_owned()]);
}

#[test]
fn a_mac_without_an_enclave_cannot_enrol_and_stores_nothing() {
    let setup = setup_over(FakeEnclaveKeys::without_enclave("no Secure Enclave on this Mac"));
    let outcome = provider(&setup.system, VAULT_A).enrol(&CHALLENGE, &ProviderContext::default());
    assert_eq!(
        outcome.unwrap_err(),
        ProviderError::Unavailable { reason: "no Secure Enclave on this Mac".to_owned() }
    );
    assert!(setup.store.names().is_empty(), "(stored material): expected none");
}

#[test]
fn a_cancelled_proof_at_enrolment_stores_nothing() {
    let setup = setup();
    setup.enclave.fail_the_next_decryption_with(EnclaveFailure::Cancelled("cancelled".into()));
    let outcome = provider(&setup.system, VAULT_A).enrol(&CHALLENGE, &ProviderContext::default());
    assert_eq!(outcome.unwrap_err(), ProviderError::Cancelled);
    assert!(setup.store.names().is_empty(), "(stored material): expected none");
}

#[test]
fn a_store_that_cannot_write_fails_the_enrolment() {
    let setup = setup();
    setup.store.fail_writes();
    let outcome = provider(&setup.system, VAULT_A).enrol(&CHALLENGE, &ProviderContext::default());
    let Err(ProviderError::Failed { reason }) = outcome else {
        panic!("(enrol over a store that cannot write): expected Failed | received: {outcome:?}");
    };
    assert!(
        reason.contains(VAULT_A) && reason.contains("injected write failure"),
        "(failure reason): expected the entry and the store's words | received: {reason}"
    );
}

#[test]
fn deriving_without_material_says_the_key_is_gone() {
    let setup = setup();
    let outcome = derive(&setup.system, VAULT_A);
    let Err(ProviderError::CredentialGone { reason }) = outcome else {
        panic!("(derive without material): expected CredentialGone | received: {outcome:?}");
    };
    assert!(reason.contains(VAULT_A), "(reason): expected the entry named | received: {reason}");
}

#[test]
fn damaged_material_says_the_key_is_gone() {
    let setup = setup();
    setup.store.put(VAULT_A, b"not material");
    let outcome = derive(&setup.system, VAULT_A);
    assert!(
        matches!(outcome, Err(ProviderError::CredentialGone { .. })),
        "(derive over damaged material): expected CredentialGone | received: {outcome:?}"
    );
}

#[test]
fn a_store_that_cannot_read_is_a_try_later_and_not_a_lost_key() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    setup.store.fail_reads();
    let outcome = derive(&setup.system, VAULT_A);
    assert!(
        matches!(outcome, Err(ProviderError::Unavailable { .. })),
        "(derive over a store that cannot read): expected Unavailable | received: {outcome:?}"
    );
}

#[test]
fn a_new_fingerprint_makes_the_key_gone() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    setup.enclave.invalidate_the_key_of(&only_slot(&setup.store, VAULT_A).blob);
    let outcome = derive(&setup.system, VAULT_A);
    assert!(
        matches!(outcome, Err(ProviderError::CredentialGone { .. })),
        "(derive after a new fingerprint): expected CredentialGone | received: {outcome:?}"
    );
}

#[test]
fn a_cancelled_touch_id_prompt_leaves_the_key_be() {
    let setup = setup();
    let secret = enrol(&setup.system, VAULT_A);
    setup.enclave.fail_the_next_decryption_with(EnclaveFailure::Cancelled("cancelled".into()));
    assert_eq!(derive(&setup.system, VAULT_A).unwrap_err(), ProviderError::Cancelled);
    assert_eq!(derive(&setup.system, VAULT_A).unwrap().expose(), secret.expose());
}

#[test]
fn what_the_enclave_says_becomes_what_the_account_acts_on() {
    type IsExpected = fn(&ProviderError) -> bool;
    let table: [(EnclaveFailure, IsExpected); 6] = [
        (EnclaveFailure::NoEnclave("a".into()), |e| matches!(e, ProviderError::Unavailable { .. })),
        (EnclaveFailure::Cancelled("b".into()), |e| matches!(e, ProviderError::Cancelled)),
        (EnclaveFailure::NotAuthenticated("c".into()), |e| {
            matches!(e, ProviderError::Unavailable { .. })
        }),
        (EnclaveFailure::BlobRejected("d".into()), |e| {
            matches!(e, ProviderError::CredentialGone { .. })
        }),
        (EnclaveFailure::BlobUnreadable("f".into()), |e| matches!(e, ProviderError::Failed { .. })),
        (EnclaveFailure::Failed("e".into()), |e| matches!(e, ProviderError::Failed { .. })),
    ];
    for (failure, expected) in table {
        let described = format!("{failure:?}");
        let mapped = provider_error(failure);
        assert!(
            expected(&mapped),
            "(provider_error of {described}): wrong variant | received: {mapped:?}"
        );
    }
}

#[test]
fn a_fingerprint_that_does_not_match_says_what_a_new_one_does() {
    let ProviderError::Unavailable { reason } =
        provider_error(EnclaveFailure::NotAuthenticated("no match".into()))
    else {
        panic!("(provider_error): expected Unavailable");
    };
    assert!(
        reason.starts_with("no match") && reason.contains("fingerprint enrolled since"),
        "(reason): expected the system's words and the hint | received: {reason}"
    );
}

#[test]
fn forgetting_deletes_the_material_of_that_vault_only() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    enrol(&setup.system, VAULT_B);
    setup.system.forget(VAULT_A);
    assert_eq!(setup.store.names(), vec![VAULT_B.to_owned()]);
    setup.system.forget(VAULT_A);
    assert_eq!(
        setup.store.names(),
        vec![VAULT_B.to_owned()],
        "(a second forget): expected no error"
    );
}

#[test]
fn the_provider_forgets_its_own_credential() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    provider(&setup.system, VAULT_A).forget();
    assert!(setup.store.names().is_empty(), "(stored material): expected none");
}

#[test]
fn a_store_that_cannot_delete_does_not_stop_forgetting() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    setup.store.fail_deletes();
    setup.system.forget(VAULT_A);
    assert_eq!(setup.store.names(), vec![VAULT_A.to_owned()]);
}

fn slot(number: u8, blob: Vec<u8>, sealed: Vec<u8>) -> Slot {
    Slot { challenge: [number; CHALLENGE_LEN], accepts_login_password: false, blob, sealed }
}

#[test]
fn material_comes_back_as_it_was_encoded() {
    let material =
        Material { slots: vec![slot(1, vec![1, 2, 3], vec![4, 5]), slot(2, vec![6], vec![7, 8])] };
    assert_eq!(Material::decode(&material.encode().unwrap()).unwrap(), material);
}

#[test]
fn material_that_is_cut_or_of_another_version_is_refused_with_what_was_wrong() {
    let good = Material { slots: vec![slot(1, vec![1, 2, 3], vec![4, 5])] }.encode().unwrap();
    // A layout with the checksum a well-formed file ends with, so what is wrong is the layout.
    let with_checksum = |body: Vec<u8>| {
        let digest = Sha256::digest(&body);
        [body, digest.to_vec()].concat()
    };
    let header = |count: u8| vec![MATERIAL_VERSION, count];
    let mut cut_slot = header(1);
    cut_slot.extend_from_slice(&[0; CHALLENGE_LEN - 1]);
    let mut blob_past_the_end = header(1);
    blob_past_the_end.extend_from_slice(&[0; CHALLENGE_LEN]);
    blob_past_the_end.extend_from_slice(&[ACCESS_FINGERPRINTS, 0, 9, 0, 1, 1, 2]);
    let mut cipher_past_the_end = header(1);
    cipher_past_the_end.extend_from_slice(&[0; CHALLENGE_LEN]);
    cipher_past_the_end.extend_from_slice(&[ACCESS_FINGERPRINTS, 0, 1, 0, 9, 1, 2]);
    let mut empty_blob = header(1);
    empty_blob.extend_from_slice(&[0; CHALLENGE_LEN]);
    empty_blob.extend_from_slice(&[ACCESS_FINGERPRINTS, 0, 0, 0, 1, 9]);
    let mut unknown_access = header(1);
    unknown_access.extend_from_slice(&[0; CHALLENGE_LEN]);
    unknown_access.extend_from_slice(&[7, 0, 1, 0, 1, 1, 2]);
    let mut trailing = good[..good.len() - DIGEST_LENGTH].to_vec();
    trailing.push(0);
    let mut flipped = good.clone();
    flipped[CHALLENGE_LEN + 7] ^= 1;
    let cases: [(&str, Vec<u8>, &str); 14] = [
        ("nothing", vec![], "nothing"),
        ("another version", [vec![1], good[1..].to_vec()].concat(), "version 1"),
        ("no checksum", vec![MATERIAL_VERSION, 1], "a cut-off header"),
        ("no count", with_checksum(vec![MATERIAL_VERSION]), "a cut-off header"),
        ("no keys", with_checksum(header(0)), "0 keys"),
        ("too many keys", with_checksum(header(MAX_SLOTS as u8 + 1)), "4 keys"),
        ("a cut slot", with_checksum(cut_slot), "a cut-off header"),
        (
            "a blob past the end",
            with_checksum(blob_past_the_end),
            "a blob longer than what is stored",
        ),
        (
            "a ciphertext past the end",
            with_checksum(cipher_past_the_end),
            "a ciphertext longer than",
        ),
        ("an empty blob", with_checksum(empty_blob), "a blob or a ciphertext of no bytes"),
        ("an unknown access control", with_checksum(unknown_access), "access control 7"),
        ("trailing bytes", with_checksum(trailing), "bytes after the last key"),
        ("a flipped byte of the blob", flipped, "a checksum that does not match"),
        ("a cut-off end", good[..good.len() - 1].to_vec(), "a checksum that does not match"),
    ];
    for (label, stored, expected) in cases {
        let error = Material::decode(&stored).unwrap_err();
        assert!(
            error.starts_with(&format!(
                "(Touch ID key material): expected version {MATERIAL_VERSION} | received: "
            )) && error.contains(expected),
            "({label}): expected a message naming {expected:?} | received: {error}"
        );
    }
}

#[test]
fn material_with_a_flipped_byte_says_the_key_is_gone_without_asking_the_enclave() {
    let setup = setup();
    enrol(&setup.system, VAULT_A);
    let decrypted_before = setup.enclave.decrypted().len();
    let mut stored = setup.store.stored(VAULT_A).unwrap();
    stored[CHALLENGE_LEN + 7] ^= 1;
    setup.store.put(VAULT_A, &stored);
    let outcome = derive(&setup.system, VAULT_A);
    let Err(ProviderError::CredentialGone { reason }) = outcome else {
        panic!("(derive over a flipped byte): expected CredentialGone | received: {outcome:?}");
    };
    assert!(
        reason.contains("a checksum that does not match"),
        "(reason): expected the checksum named | received: {reason}"
    );
    assert_eq!(
        setup.enclave.decrypted().len(),
        decrypted_before,
        "(enclave decryptions): expected none for material that fails its checksum"
    );
}

fn enrol_accepting_the_login_password(
    system: &TouchIdSystem,
    credential: &str,
    challenge: &[u8; CHALLENGE_LEN],
) -> SecretBytes {
    provider(system, credential)
        .enrol(challenge, &ProviderContext::default().accepting_device_password())
        .expect("(enrol): expected the secret | received: an error")
}

#[test]
fn each_value_of_the_login_password_setting_makes_its_own_access_control() {
    let setup = setup();
    enrol_with(&setup.system, VAULT_A, &[1; CHALLENGE_LEN]);
    enrol_accepting_the_login_password(&setup.system, VAULT_A, &[2; CHALLENGE_LEN]);
    assert_eq!(
        setup.enclave.accesses(),
        vec![EnclaveAccess::BiometryCurrentSet, EnclaveAccess::BiometryCurrentSetOrPasscode],
        "(access controls of the keys, off then on): expected the fingerprints only, then \
         the fingerprints or the login password"
    );
}

#[test]
fn a_system_made_for_the_passcode_keeps_it_when_the_setting_is_off() {
    // `with_access` is the base the setting adds to: an enrolment that does not ask for the
    // login password gets the base, whatever it is.
    let enclave = Arc::new(FakeEnclaveKeys::new());
    let system = TouchIdSystem::with_access(
        enclave.clone(),
        Box::new(SharedMaterialStore::default()),
        EnclaveAccess::BiometryCurrentSetOrPasscode,
    );
    enrol(&system, VAULT_A);
    enrol_accepting_the_login_password(&system, VAULT_B, &CHALLENGE);
    assert_eq!(enclave.accesses(), vec![EnclaveAccess::BiometryCurrentSetOrPasscode; 2]);
}

#[test]
fn the_key_variant_is_what_the_key_was_made_with_and_not_what_the_setting_says_now() {
    let setup = setup();
    assert_eq!(
        setup.system.key_accepts_login_password(VAULT_A),
        None,
        "(key of a vault with none): expected no variant"
    );
    enrol_with(&setup.system, VAULT_A, &[1; CHALLENGE_LEN]);
    assert_eq!(setup.system.key_accepts_login_password(VAULT_A), Some(false));
    enrol_accepting_the_login_password(&setup.system, VAULT_A, &[2; CHALLENGE_LEN]);
    assert_eq!(
        setup.system.key_accepts_login_password(VAULT_A),
        Some(true),
        "(key variant after enrolling again with the login password): expected the new key's"
    );
    assert_eq!(
        setup.system.key_accepts_login_password(VAULT_B),
        None,
        "(key variant of another vault): expected none"
    );
}

#[test]
fn changing_the_setting_stages_the_new_key_and_drops_the_old_one_at_the_first_unlock() {
    let setup = setup();
    let old_challenge = [1; CHALLENGE_LEN];
    let new_challenge = [2; CHALLENGE_LEN];
    let old_secret = enrol_with(&setup.system, VAULT_A, &old_challenge);
    let new_secret = enrol_accepting_the_login_password(&setup.system, VAULT_A, &new_challenge);
    // The new envelope may not have been written: the old one still opens with its key.
    assert_eq!(
        derive_with(&setup.system, VAULT_A, &old_challenge).unwrap().expose(),
        old_secret.expose(),
        "(old envelope while the new one is not in use): expected its own secret"
    );
    assert_eq!(
        only_slots(&setup.store, VAULT_A)
            .iter()
            .map(|slot| slot.accepts_login_password)
            .collect::<Vec<_>>(),
        vec![false, true],
        "(variants of the staged keys): expected the old one, then the new one"
    );
    // The first unlock with the new envelope, the setting on, drops the key that did not
    // take the password.
    let derived = provider(&setup.system, VAULT_A)
        .derive(&new_challenge, &ProviderContext::default().accepting_device_password())
        .unwrap();
    assert_eq!(derived.expose(), new_secret.expose());
    let kept = only_slots(&setup.store, VAULT_A);
    assert_eq!(
        kept.iter().map(|slot| (slot.challenge, slot.accepts_login_password)).collect::<Vec<_>>(),
        vec![(new_challenge, true)],
        "(keys after the first unlock with the new envelope): expected only the new one"
    );
}

#[test]
fn a_key_that_takes_the_login_password_is_refused_while_the_setting_is_off() {
    let setup = setup();
    enrol_accepting_the_login_password(&setup.system, VAULT_A, &CHALLENGE);

    let refused = derive_with(&setup.system, VAULT_A, &CHALLENGE);

    match refused {
        Err(ProviderError::Failed { reason }) => assert!(
            reason.contains("quick_unlock_login_password is off")
                && reason.contains("also opens with the Mac's login password"),
            "(reason): expected the setting and the key named | received: {reason}"
        ),
        other => panic!(
            "(derive with the setting off): expected ProviderError::Failed | received: {:?}",
            other.map(|secret| secret.len())
        ),
    }
    assert_eq!(
        setup.enclave.decrypted().len(),
        1,
        "(decryptions): expected only the enrolment's own, no sheet for the refused key"
    );
    assert_eq!(only_slots(&setup.store, VAULT_A).len(), 1, "(key): expected it kept, not deleted");
}

#[test]
fn the_key_variant_counts_every_kept_key_until_the_others_are_dropped() {
    let setup = setup();
    let loose = [1; CHALLENGE_LEN];
    let strict = [2; CHALLENGE_LEN];
    enrol_accepting_the_login_password(&setup.system, VAULT_A, &loose);
    enrol_with(&setup.system, VAULT_A, &strict);
    // The new envelope may not have been written: the old key may still open it.
    assert_eq!(
        setup.system.key_accepts_login_password(VAULT_A),
        Some(true),
        "(variant while the old key is kept): expected the loosest"
    );

    setup.system.drop_other_enrolments(VAULT_A, &strict);

    assert_eq!(setup.system.key_accepts_login_password(VAULT_A), Some(false));
    assert_eq!(
        only_slot(&setup.store, VAULT_A).challenge,
        strict,
        "(kept key): expected the one whose envelope was written"
    );
}

#[test]
fn dropping_the_other_enrolments_keeps_everything_when_no_key_has_that_challenge() {
    let setup = setup();
    enrol_accepting_the_login_password(&setup.system, VAULT_A, &[1; CHALLENGE_LEN]);
    enrol_with(&setup.system, VAULT_A, &[2; CHALLENGE_LEN]);

    setup.system.drop_other_enrolments(VAULT_A, &[3; CHALLENGE_LEN]);

    assert_eq!(only_slots(&setup.store, VAULT_A).len(), 2, "(keys): expected both kept");
}

#[test]
fn each_variant_of_a_key_is_kept_through_the_stored_material() {
    let material = Material {
        slots: vec![
            Slot { accepts_login_password: true, ..slot(1, vec![1], vec![2]) },
            slot(2, vec![3], vec![4]),
        ],
    };
    let decoded = Material::decode(&material.encode().unwrap()).unwrap();
    assert_eq!(
        decoded.slots.iter().map(|slot| slot.accepts_login_password).collect::<Vec<_>>(),
        vec![true, false]
    );
}

#[test]
fn material_stored_before_the_setting_existed_is_read_as_fingerprints_only() {
    // The layout of version 2: no access byte in a slot.
    let mut body = vec![MATERIAL_VERSION_WITHOUT_ACCESS, 1];
    body.extend_from_slice(&[5; CHALLENGE_LEN]);
    body.extend_from_slice(&[0, 2, 0, 1, 0xAA, 0xBB, 0xCC]);
    let stored = [body.clone(), Sha256::digest(&body).to_vec()].concat();
    let decoded = Material::decode(&stored).expect("(version 2 material): expected it to decode");
    assert_eq!(
        decoded.slots,
        vec![Slot {
            challenge: [5; CHALLENGE_LEN],
            accepts_login_password: false,
            blob: vec![0xAA, 0xBB],
            sealed: vec![0xCC],
        }]
    );
    // It is written back in the current layout, which keeps the variant.
    assert_eq!(decoded.encode().unwrap()[0], MATERIAL_VERSION);
}

#[test]
fn a_blob_too_long_for_its_header_is_refused() {
    let material = Material { slots: vec![slot(1, vec![0; usize::from(u16::MAX) + 1], vec![1])] };
    let error = material.encode().unwrap_err();
    assert!(
        error.contains("a key blob of at most 65535 bytes") && error.contains("65536"),
        "(encode): expected the limit and the length | received: {error}"
    );
}

#[test]
fn more_keys_than_the_limit_are_refused() {
    let slots = (0..=u8::try_from(MAX_SLOTS).unwrap())
        .map(|number| slot(number, vec![1], vec![1]))
        .collect();
    // Eight bits of count fit them; the decoder is what holds the limit.
    let stored = Material { slots }.encode().unwrap();
    let error = Material::decode(&stored).unwrap_err();
    assert!(error.contains("4 keys"), "(decode): expected the count named | received: {error}");
}

/// Regression: the new secret was held in the clear while Touch ID's sheet was open.
#[test]
fn an_enrolment_holds_no_secret_while_the_sheet_is_open() {
    let enclave = Arc::new(WatchingEnclave::default());
    let system = TouchIdSystem::new(enclave.clone(), Box::new(SharedMaterialStore::default()));

    let (secret, derived) = following_live_blocks(|| {
        let secret = enrol(&system, VAULT_A);
        let derived = derive(&system, VAULT_A).unwrap();
        (secret, derived)
    });

    // The sheet of the unlock opens while this test holds the secret it was given.
    assert_eq!(
        enclave.copies_held(),
        [0, 1],
        "(copies of the secret as each sheet opens): expected none at the enrolment, and the \
         test's own at the unlock"
    );
    assert_eq!(
        secret.expose(),
        derived.expose(),
        "(secret of the enrolment): expected the one the key gives back"
    );
}
