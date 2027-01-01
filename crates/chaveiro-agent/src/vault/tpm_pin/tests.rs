// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::touch_id::testing::SharedMaterialStore;
use super::fake::FakeSealer;
use super::*;

const NAME: &str = "chaveiro-quick-unlock-aaaaaaaaaaaaaaaa";
const OTHER: &str = "chaveiro-quick-unlock-bbbbbbbbbbbbbbbb";
const FIRST: [u8; CHALLENGE_LEN] = [1; CHALLENGE_LEN];
const SECOND: [u8; CHALLENGE_LEN] = [2; CHALLENGE_LEN];

fn system(store: &SharedMaterialStore) -> TpmPinSystem {
    let tpm: Arc<dyn TpmSealer> = Arc::new(FakeSealer::default());
    TpmPinSystem::new(Arc::new(move || Ok(Arc::clone(&tpm))), Box::new(store.clone()))
}

fn enrol(
    system: &TpmPinSystem,
    name: &str,
    pin: &str,
    challenge: &[u8; CHALLENGE_LEN],
) -> SecretBytes {
    system
        .provider_with_pin(name, Zeroizing::new(pin.to_owned()))
        .unwrap()
        .enrol(challenge, &ProviderContext::default())
        .unwrap()
}

fn derive(
    system: &TpmPinSystem,
    name: &str,
    pin: &str,
    challenge: &[u8; CHALLENGE_LEN],
) -> Result<SecretBytes, ProviderError> {
    system
        .provider_with_pin(name, Zeroizing::new(pin.to_owned()))
        .unwrap()
        .derive(challenge, &ProviderContext::default())
}

#[test]
fn the_secret_comes_back_for_the_pin_and_each_enrolment_until_the_new_one_is_written() {
    let store = SharedMaterialStore::default();
    let system = system(&store);
    let first = enrol(&system, NAME, "1111", &FIRST);
    let second = enrol(&system, NAME, "2222", &SECOND);

    // The envelope of the first stays usable while the second's may not have been written.
    assert_eq!(derive(&system, NAME, "1111", &FIRST).unwrap().expose(), first.expose());
    system.drop_other_enrolments(NAME, &SECOND);

    assert_eq!(derive(&system, NAME, "2222", &SECOND).unwrap().expose(), second.expose());
    assert!(matches!(
        derive(&system, NAME, "1111", &FIRST),
        Err(ProviderError::CredentialGone { .. })
    ));
}

#[test]
fn a_wrong_pin_and_a_lockout_keep_the_envelope() {
    let system = system(&SharedMaterialStore::default());
    enrol(&system, NAME, "1111", &FIRST);

    for _ in 0..3 {
        assert_eq!(
            derive(&system, NAME, "0000", &FIRST).unwrap_err(),
            ProviderError::Unavailable { reason: WRONG_PIN.to_owned() }
        );
    }

    let locked = derive(&system, NAME, "1111", &FIRST).unwrap_err();
    assert_eq!(
        locked,
        ProviderError::Unavailable { reason: TpmFailure::LockedOut.to_string() },
        "(a right PIN while the TPM is locked out)"
    );
}

#[test]
fn a_password_on_the_tpms_owner_is_named_and_not_taken_for_a_wrong_pin() {
    let failure = TpmFailure::ResponseCode { call: "TPM2_CreatePrimary", code: 0x9A2 };
    let received = provider_error(failure);
    assert!(
        matches!(&received, ProviderError::Unavailable { reason }
            if reason.contains("expected a TPM whose owner has no password")),
        "(owner with a password): expected Unavailable with the TPM's reason | received: {received:?}"
    );
}

#[test]
fn a_blob_under_another_vaults_name_opens_nothing_and_a_forgotten_one_is_gone() {
    let store = SharedMaterialStore::default();
    let system = system(&store);
    enrol(&system, NAME, "1111", &FIRST);
    let copied = store.get(NAME).unwrap().unwrap();
    store.set(OTHER, copied.expose()).unwrap();

    assert!(matches!(derive(&system, OTHER, "1111", &FIRST), Err(ProviderError::Failed { .. })));
    system.forget(NAME);
    assert!(matches!(
        derive(&system, NAME, "1111", &FIRST),
        Err(ProviderError::CredentialGone { .. })
    ));
}
