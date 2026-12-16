// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::Arc;

use chaveiro_ssh::enclave::testing::FakeEnclaveKeys;

use super::testing::SharedMaterialStore;
use super::*;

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

fn derive(system: &TouchIdSystem, credential: &str) -> Result<SecretBytes, ProviderError> {
    provider(system, credential).derive(&CHALLENGE, &ProviderContext::default())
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
    let a = Material::decode(&setup.store.stored(VAULT_A).unwrap()).unwrap();
    let b = Material::decode(&setup.store.stored(VAULT_B).unwrap()).unwrap();
    // Vault A's key with what was sealed for vault B.
    setup.store.put(VAULT_A, &Material { blob: a.blob, sealed: b.sealed }.encode().unwrap());
    let outcome = derive(&setup.system, VAULT_A);
    assert!(
        matches!(outcome, Err(ProviderError::Failed { .. })),
        "(derive with another vault's ciphertext): expected Failed | received: {outcome:?}"
    );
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
    let blob = Material::decode(&setup.store.stored(VAULT_A).unwrap()).unwrap().blob;
    setup.enclave.invalidate_the_key_of(&blob);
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
    let table: [(EnclaveFailure, IsExpected); 5] = [
        (EnclaveFailure::NoEnclave("a".into()), |e| matches!(e, ProviderError::Unavailable { .. })),
        (EnclaveFailure::Cancelled("b".into()), |e| matches!(e, ProviderError::Cancelled)),
        (EnclaveFailure::NotAuthenticated("c".into()), |e| {
            matches!(e, ProviderError::Unavailable { .. })
        }),
        (EnclaveFailure::BlobRejected("d".into()), |e| {
            matches!(e, ProviderError::CredentialGone { .. })
        }),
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

#[test]
fn material_comes_back_as_it_was_encoded() {
    let material = Material { blob: vec![1, 2, 3], sealed: vec![4, 5] };
    assert_eq!(Material::decode(&material.encode().unwrap()).unwrap(), material);
}

#[test]
fn material_that_is_cut_or_of_another_version_is_refused_with_what_was_wrong() {
    let good = Material { blob: vec![1, 2, 3], sealed: vec![4, 5] }.encode().unwrap();
    let cases: [(&str, Vec<u8>, &str); 5] = [
        ("nothing", vec![], "nothing"),
        ("another version", [vec![2], good[1..].to_vec()].concat(), "version 2"),
        ("a cut header", vec![1, 0], "a cut-off header"),
        ("a blob past the end", vec![1, 0, 9, 1, 2], "a blob longer than what is stored"),
        ("no ciphertext", vec![1, 0, 1, 9], "a blob or a ciphertext of no bytes"),
    ];
    for (label, stored, expected) in cases {
        let error = Material::decode(&stored).unwrap_err();
        assert!(
            error.starts_with("(Touch ID key material): expected version 1 | received: ")
                && error.contains(expected),
            "({label}): expected a message naming {expected:?} | received: {error}"
        );
    }
}

#[test]
fn a_blob_too_long_for_its_header_is_refused() {
    let material = Material { blob: vec![0; usize::from(u16::MAX) + 1], sealed: vec![1] };
    let error = material.encode().unwrap_err();
    assert!(
        error.contains("at most 65535 bytes") && error.contains("65536"),
        "(encode): expected the limit and the length | received: {error}"
    );
}
