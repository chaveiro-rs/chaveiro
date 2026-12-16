// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::Mutex;

use chaveiro_ssh_parse::wire::Reader;
use sha2::Sha512;

use super::testing::{EXPORTABLE, FakeTpmKeyStore};
use super::*;

const KEY_NAME: &str = "chaveiro-ssh-julio-deploy";
const PIN: &str = "2468";

/// Answers a PIN question with the PINs a user types, in order, and says how the dialog ends
/// when they run out.
struct TypedPins {
    typed: Vec<&'static str>,
    ends_with: PinAsked,
    asked: Mutex<u32>,
    rejections: Mutex<Vec<String>>,
}

impl TypedPins {
    fn typing(typed: &[&'static str]) -> Self {
        Self {
            typed: typed.to_vec(),
            ends_with: PinAsked::Declined,
            asked: Mutex::new(0),
            rejections: Mutex::new(Vec::new()),
        }
    }

    fn then(mut self, ends_with: PinAsked) -> Self {
        self.ends_with = ends_with;
        self
    }

    fn times_asked(&self) -> u32 {
        *self.asked.lock().unwrap()
    }

    fn rejections(&self) -> Vec<String> {
        self.rejections.lock().unwrap().clone()
    }
}

impl PinAsker for TypedPins {
    fn can_ask(&self) -> bool {
        true
    }

    fn ask(
        &self,
        _question: &PinQuestion,
        _cancelled: &dyn Fn() -> bool,
        check: &mut dyn FnMut(&[u8]) -> PinCheck,
    ) -> PinAsked {
        *self.asked.lock().unwrap() += 1;
        for pin in &self.typed {
            match check(pin.as_bytes()) {
                PinCheck::Accepted => return PinAsked::Done,
                PinCheck::Rejected(message) => self.rejections.lock().unwrap().push(message),
                PinCheck::Stop => return PinAsked::Declined,
            }
        }
        self.ends_with.clone()
    }
}

/// A provider that reports one key and signs with another: what a swapped key is.
struct SignsAsAnotherKey {
    shown: FakeTpmKeyStore,
    signer: FakeTpmKeyStore,
}

impl SignsAsAnotherKey {
    fn new() -> Self {
        let this = Self { shown: FakeTpmKeyStore::new(), signer: FakeTpmKeyStore::new() };
        this.signer.create_key("another key", None).unwrap();
        this
    }
}

impl TpmKeyStore for SignsAsAnotherKey {
    fn create_key(
        &self,
        key_name: &str,
        pin: Option<&str>,
    ) -> Result<TpmKeyDescription, TpmFailure> {
        self.shown.create_key(key_name, pin)
    }

    fn open_key(&self, key_name: &str) -> Result<TpmKeyDescription, TpmFailure> {
        self.shown.open_key(key_name)
    }

    fn sign_digest(
        &self,
        _key_name: &str,
        digest: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, TpmFailure> {
        self.signer.sign_digest("another key", digest, pin)
    }

    fn delete_key(&self, key_name: &str) -> Result<(), TpmFailure> {
        self.shown.delete_key(key_name)
    }
}

/// A provider whose signatures have the wrong length.
struct ShortSignatures(FakeTpmKeyStore);

impl TpmKeyStore for ShortSignatures {
    fn create_key(
        &self,
        key_name: &str,
        pin: Option<&str>,
    ) -> Result<TpmKeyDescription, TpmFailure> {
        self.0.create_key(key_name, pin)
    }

    fn open_key(&self, key_name: &str) -> Result<TpmKeyDescription, TpmFailure> {
        self.0.open_key(key_name)
    }

    fn sign_digest(
        &self,
        key_name: &str,
        digest: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, TpmFailure> {
        let mut raw = self.0.sign_digest(key_name, digest, pin)?;
        raw.pop();
        Ok(raw)
    }

    fn delete_key(&self, key_name: &str) -> Result<(), TpmFailure> {
        self.0.delete_key(key_name)
    }
}

/// A source for a key just made in `store`.
fn source_over(store: Arc<dyn TpmKeyStore>, pin: Option<&str>) -> (TpmKeySource, CreatedTpmKey) {
    let created = create_tpm_key(store.as_ref(), KEY_NAME, pin).unwrap();
    let source = TpmKeySource::listing(store, KEY_NAME, created.public.clone());
    (source, created)
}

fn fake_source(pin: Option<&str>) -> (TpmKeySource, Arc<FakeTpmKeyStore>, CreatedTpmKey) {
    let store = Arc::new(FakeTpmKeyStore::new());
    let (source, created) = source_over(store.clone(), pin);
    (source, store, created)
}

/// The `r` and `s` of an SSH ECDSA signature, as the bodies of their two `mpint`s.
fn mpints_of(signature: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut outer = Reader::new(signature);
    assert_eq!(outer.string("name").unwrap(), TPM_ALGORITHM.as_bytes());
    let inner = outer.string("signature").unwrap();
    outer.finish("signature").unwrap();
    let mut inner = Reader::new(inner);
    let r = inner.string("r").unwrap().to_vec();
    let s = inner.string("s").unwrap().to_vec();
    inner.finish("r and s").unwrap();
    (r, s)
}

/// A raw signature of `r` and `s`, each left-padded with zeros to 32 bytes.
fn raw(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut raw = vec![0; 32 - r.len()];
    raw.extend_from_slice(r);
    raw.extend(std::iter::repeat_n(0, 32 - s.len()));
    raw.extend_from_slice(s);
    raw
}

fn verifies(public: &PublicKeyInfo, data: &[u8], signature: &[u8]) -> bool {
    let key = PublicKey::from_bytes(&public.blob).unwrap();
    let signature = Signature::try_from(signature).unwrap();
    key.key_data().verify(data, &signature).is_ok()
}

#[test]
fn an_r_with_the_top_bit_set_gains_a_zero_byte_and_a_short_s_loses_its_leading_zeros() {
    let r = [0xC3; 32];
    let s = [0x05];
    let signature = ssh_signature_from_raw(&raw(&r, &s)).unwrap();
    let (encoded_r, encoded_s) = mpints_of(&signature);
    let mut expected_r = vec![0];
    expected_r.extend_from_slice(&r);
    assert_eq!(
        encoded_r, expected_r,
        "(r with the top bit set): expected a 33-byte mpint, a zero byte then r | received: {encoded_r:02x?}"
    );
    assert_eq!(
        encoded_s,
        [5],
        "(s of one byte, 31 zero bytes before it): expected the mpint [05] | received: {encoded_s:02x?}"
    );
}

#[test]
fn an_s_with_a_leading_zero_byte_and_no_top_bit_keeps_no_zero_byte() {
    let mut s = vec![0x00, 0x7F];
    s.extend_from_slice(&[0x11; 30]);
    let signature = ssh_signature_from_raw(&raw(&[0x01; 32], &s)).unwrap();
    let (encoded_r, encoded_s) = mpints_of(&signature);
    assert_eq!(encoded_r, [0x01; 32], "(r below the top bit): expected the 32 bytes unchanged");
    assert_eq!(
        encoded_s,
        s[1..],
        "(s with a leading zero byte): expected 31 bytes, the zero dropped | received: {encoded_s:02x?}"
    );
}

#[test]
fn an_s_with_the_top_bit_set_after_leading_zero_bytes_gains_exactly_one() {
    let mut s = vec![0x00, 0x00, 0x80];
    s.extend_from_slice(&[0x22; 29]);
    let signature = ssh_signature_from_raw(&raw(&[0x7F; 32], &s)).unwrap();
    let (_, encoded_s) = mpints_of(&signature);
    let mut expected = vec![0x00, 0x80];
    expected.extend_from_slice(&[0x22; 29]);
    assert_eq!(encoded_s, expected, "(s of 30 bytes with the top bit set): {encoded_s:02x?}");
}

#[test]
fn a_raw_signature_that_is_not_r_and_s_of_32_bytes_each_is_refused_with_its_length() {
    for length in [0, 63, 65, 71] {
        let error = ssh_signature_from_raw(&vec![1; length]).unwrap_err();
        assert!(
            matches!(&error, DeviceError::Failed(reason)
                if reason.contains("expected 64 bytes") && reason.contains(&format!("received: {length} bytes"))),
            "(raw signature of {length} bytes): expected a Failed naming 64 and {length} | received: {error:?}"
        );
    }
}

#[test]
fn signatures_of_many_messages_cover_every_mpint_shape_and_all_verify_as_sshd_does() {
    let (source, _store, created) = fake_source(None);
    let (mut r_high, mut r_short, mut s_high, mut s_short) = (0, 0, 0, 0);
    for index in 0..1000_u32 {
        let data = format!("message {index}").into_bytes();
        let signature = source.sign(&data, SignFlags(0), &|| false).unwrap();
        assert!(
            verifies(&created.public, &data, &signature),
            "(message {index}): expected ssh-key to verify the signature as sshd does | received: it does not"
        );
        let (r, s) = mpints_of(&signature);
        r_high += usize::from(r.len() == 33);
        r_short += usize::from(r.len() < 32);
        s_high += usize::from(s.len() == 33);
        s_short += usize::from(s.len() < 32);
    }
    assert!(
        r_high > 0 && r_short > 0 && s_high > 0 && s_short > 0,
        "(mpint shapes in 1000 signatures): expected each of r 33 bytes, r short, s 33 bytes, s short | received: {r_high}, {r_short}, {s_high}, {s_short}"
    );
}

#[test]
fn the_key_name_is_per_user_and_entry_and_only_safe_characters() {
    assert_eq!(tpm_key_name("julio", "deploy"), "chaveiro-ssh-julio-deploy");
    assert_ne!(tpm_key_name("julio", "deploy"), tpm_key_name("ana", "deploy"));
    assert_ne!(tpm_key_name("julio", "deploy"), tpm_key_name("julio", "backup"));
    let odd = tpm_key_name("DOMAIN\\julio é", "a b/c\"d");
    assert!(
        odd.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "(key name): expected only [A-Za-z0-9_-] | received: {odd}"
    );
    assert!(
        odd.starts_with("chaveiro-ssh-"),
        "(key name): expected the chaveiro-ssh- prefix | received: {odd}"
    );
}

#[test]
fn a_point_of_the_provider_becomes_an_ecdsa_p256_public_key() {
    let (_source, store, created) = fake_source(None);
    let point = store.open_key(KEY_NAME).unwrap().public_point;
    let info = public_key_of_point(&point).unwrap();
    assert_eq!(info, created.public);
    assert_eq!(info.algorithm, "ECDSA P-256");
    assert!(info.authorized_keys_line("deploy").unwrap().starts_with("ecdsa-sha2-nistp256 "));
}

#[test]
fn a_point_that_is_not_p256_is_refused_with_what_it_is() {
    for point in [vec![], vec![4; 64], vec![4; 97]] {
        let error = public_key_of_point(&point).unwrap_err();
        assert!(
            matches!(&error, KeyError::Malformed(reason) if reason.contains("(TPM public key): expected a P-256 point")),
            "(point of {} bytes): expected Malformed naming a P-256 point | received: {error:?}",
            point.len()
        );
    }
}

// --- create ---

#[test]
fn creating_a_key_reads_it_back_and_lists_its_public_half() {
    let store = FakeTpmKeyStore::new();
    let created = create_tpm_key(&store, KEY_NAME, None).unwrap();
    assert_eq!(created.key_name, KEY_NAME);
    assert!(!created.pin_required, "(key made without a PIN): expected no PIN required");
    assert_eq!(created.public.algorithm, "ECDSA P-256");
    assert_eq!(store.key_names(), [KEY_NAME]);
    let read = store.open_key(KEY_NAME).unwrap();
    assert_eq!(read.export_policy, 0, "(export policy read back): expected none");
}

#[test]
fn creating_a_key_with_a_pin_says_it_requires_one() {
    let store = FakeTpmKeyStore::new();
    let created = create_tpm_key(&store, KEY_NAME, Some(PIN)).unwrap();
    assert!(created.pin_required, "(key made with a PIN): expected the provider to require it");
}

#[test]
fn creating_over_an_existing_key_leaves_that_key_alone() {
    let store = FakeTpmKeyStore::new();
    let first = create_tpm_key(&store, KEY_NAME, None).unwrap();
    let error = create_tpm_key(&store, KEY_NAME, None).unwrap_err();
    assert_eq!(error, TpmFailure::KeyExists);
    assert!(store.deleted_key_names().is_empty(), "(existing key): expected no deletion");
    let again = public_key_of_point(&store.open_key(KEY_NAME).unwrap().public_point).unwrap();
    assert_eq!(again, first.public, "(existing key): expected the same key");
}

#[test]
fn a_key_the_provider_would_export_is_deleted_and_refused() {
    let store = FakeTpmKeyStore::new();
    store.make_keys_with_export_policy(EXPORTABLE);
    let error = create_tpm_key(&store, KEY_NAME, None).unwrap_err();
    assert!(
        matches!(&error, TpmFailure::Malformed(reason)
            if reason.contains("export policy): expected none (0) | received: 0x1")),
        "(exportable key): expected Malformed naming the export policy | received: {error:?}"
    );
    assert!(store.key_names().is_empty(), "(refused key): expected it deleted");
    assert_eq!(store.deleted_key_names(), [KEY_NAME]);
}

#[test]
fn a_key_of_another_algorithm_is_deleted_and_refused() {
    let store = FakeTpmKeyStore::new();
    store.make_keys_of_algorithm("RSA");
    let error = create_tpm_key(&store, KEY_NAME, None).unwrap_err();
    assert!(
        matches!(&error, TpmFailure::Malformed(reason)
            if reason.contains("algorithm): expected ECDSA_P256 | received: RSA")),
        "(wrong algorithm): expected Malformed naming ECDSA_P256 and RSA | received: {error:?}"
    );
    assert!(store.key_names().is_empty(), "(refused key): expected it deleted");
}

#[test]
fn a_key_made_without_the_pin_that_was_asked_for_is_deleted_and_refused() {
    let store = FakeTpmKeyStore::new();
    store.ignore_the_pin_at_creation();
    let error = create_tpm_key(&store, KEY_NAME, Some(PIN)).unwrap_err();
    assert!(
        matches!(&error, TpmFailure::Malformed(reason)
            if reason.contains("PIN): expected the provider to require the PIN")),
        "(PIN not applied): expected Malformed naming the PIN | received: {error:?}"
    );
    assert!(!format!("{error:?}{error}").contains(PIN), "(error): expected no PIN in it");
    assert!(store.key_names().is_empty(), "(refused key): expected it deleted");
}

#[test]
fn creating_without_a_tpm_is_refused_with_the_providers_reason() {
    let reason = "(Microsoft Platform Crypto Provider): expected a TPM 2.0 | received: none";
    let store = FakeTpmKeyStore::without_tpm(reason);
    let error = create_tpm_key(&store, KEY_NAME, None).unwrap_err();
    assert_eq!(error, TpmFailure::NoTpm(reason.to_owned()));
}

// --- sign ---

#[test]
fn a_signature_verifies_against_the_listed_key_and_carries_the_nistp256_name() {
    let (source, store, created) = fake_source(None);
    let data = b"session identifier and login request";
    let signature = source.sign(data, SignFlags(0), &|| false).unwrap();
    assert!(
        verifies(&created.public, data, &signature),
        "(login signature): expected it to verify"
    );
    assert!(
        !verifies(&created.public, b"other data", &signature),
        "(other data): expected it not to verify"
    );
    let parsed = Signature::try_from(signature.as_slice()).unwrap();
    assert_eq!(parsed.algorithm().as_str(), TPM_ALGORITHM);
    let signed = store.signed();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].0, KEY_NAME);
    assert_eq!(
        signed[0].1.as_slice(),
        Sha256::digest(data).as_slice(),
        "(digest): expected SHA-256 of the data"
    );
}

#[test]
fn sign_asking_without_a_pin_signs_without_asking() {
    let (source, _store, created) = fake_source(None);
    let pins = TypedPins::typing(&[]);
    let signature = source.sign_asking(b"data", SignFlags(0), &|| false, &pins).unwrap();
    assert!(verifies(&created.public, b"data", &signature));
    assert_eq!(pins.times_asked(), 0, "(key without a PIN): expected no question");
}

#[test]
fn a_pin_key_asks_once_and_then_signs_silently_with_the_providers_cache() {
    let (source, store, created) = fake_source(Some(PIN));
    let pins = TypedPins::typing(&[PIN]);
    let first = source.sign_asking(b"one", SignFlags(0), &|| false, &pins).unwrap();
    assert!(verifies(&created.public, b"one", &first));
    let second = source.sign_asking(b"two", SignFlags(0), &|| false, &pins).unwrap();
    assert!(verifies(&created.public, b"two", &second));
    assert_eq!(
        pins.times_asked(),
        1,
        "(PIN questions for two signatures): expected 1, the provider caches"
    );
    assert_eq!(store.pins_given(), 1);
    store.forget_the_cached_pin();
    source.sign_asking(b"three", SignFlags(0), &|| false, &pins).unwrap();
    assert_eq!(pins.times_asked(), 2, "(after the cache is lost): expected the PIN asked again");
}

#[test]
fn a_wrong_pin_is_rejected_with_a_message_and_asked_again() {
    let (source, store, created) = fake_source(Some(PIN));
    let pins = TypedPins::typing(&["0000", "1111", PIN]);
    let signature = source.sign_asking(b"data", SignFlags(0), &|| false, &pins).unwrap();
    assert!(verifies(&created.public, b"data", &signature));
    assert_eq!(pins.rejections(), ["Wrong PIN. Try again.", "Wrong PIN. Try again."]);
    assert_eq!(store.pins_given(), 3);
}

/// #397: what the TPM check says to a PIN is a `Rejection`, so the dialog and the client
/// word it in their language. Rewording the sentence here fails this test.
#[test]
fn what_the_pin_check_rejects_with_is_a_rejection() {
    let (source, _store, _created) = fake_source(Some(PIN));
    let pins = TypedPins::typing(&["0000", PIN]);
    source.sign_asking(b"data", SignFlags(0), &|| false, &pins).unwrap();
    let reasons: Vec<_> =
        pins.rejections().iter().map(|line| Rejection::from_english(line)).collect();
    assert_eq!(
        reasons,
        [Some(Rejection::WrongPin)],
        "(reasons of the sentences the check rejected with): expected WrongPin"
    );
}

#[test]
fn a_pin_key_without_a_dialog_is_refused_with_the_reason() {
    let (source, store, _created) = fake_source(Some(PIN));
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Failed(reason) if reason.contains("expected a dialog to ask the PIN in")),
        "(PIN key, no dialog): expected Failed naming the dialog | received: {error:?}"
    );
    assert!(store.signed().is_empty(), "(refused signature): expected nothing signed");
}

#[test]
fn a_locked_out_tpm_stops_the_question_and_says_why() {
    let (source, store, _created) = fake_source(Some(PIN));
    store.lock_out_after_wrong_pins(2);
    let pins = TypedPins::typing(&["0000", "1111", "2222", PIN]);
    let error = source.sign_asking(b"data", SignFlags(0), &|| false, &pins).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Failed(reason) if reason.contains("in lockout")),
        "(TPM lockout): expected Failed naming the lockout | received: {error:?}"
    );
    assert_eq!(store.pins_given(), 2, "(PINs tried): expected the third and fourth never sent");
    assert!(store.signed().is_empty());
}

#[test]
fn a_declined_pin_question_is_a_refusal_and_a_timeout_is_a_timeout() {
    let (source, _store, _created) = fake_source(Some(PIN));
    let declined = TypedPins::typing(&[]).then(PinAsked::Declined);
    let error = source.sign_asking(b"data", SignFlags(0), &|| false, &declined).unwrap_err();
    assert!(
        matches!(error, DeviceError::Refused(_)),
        "(declined): expected Refused | received: {error:?}"
    );
    let cancelled = TypedPins::typing(&[]).then(PinAsked::Cancelled);
    let error = source.sign_asking(b"data", SignFlags(0), &|| false, &cancelled).unwrap_err();
    assert!(
        matches!(error, DeviceError::Refused(_)),
        "(cancelled): expected Refused | received: {error:?}"
    );
    let late = TypedPins::typing(&[]).then(PinAsked::TimedOut);
    let error = source.sign_asking(b"data", SignFlags(0), &|| false, &late).unwrap_err();
    assert!(
        matches!(error, DeviceError::TimedOut(_)),
        "(timeout): expected TimedOut | received: {error:?}"
    );
    let broken = TypedPins::typing(&[]).then(PinAsked::Failed("no display".to_owned()));
    let error = source.sign_asking(b"data", SignFlags(0), &|| false, &broken).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Failed(reason) if reason.contains("no display")),
        "(dialog failed): expected Failed naming the reason | received: {error:?}"
    );
}

#[test]
fn a_missing_key_is_unavailable() {
    let (source, store, _created) = fake_source(None);
    store.delete_key(KEY_NAME).unwrap();
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyUnavailable(reason) if reason.contains(KEY_NAME)),
        "(deleted key): expected KeyUnavailable naming the key | received: {error:?}"
    );
}

#[test]
fn a_machine_without_a_tpm_is_a_missing_device_with_the_reason() {
    let reason = "(Microsoft Platform Crypto Provider): expected a TPM 2.0 | received: none";
    let public = fake_source(None).2.public;
    let store = Arc::new(FakeTpmKeyStore::without_tpm(reason));
    let source = TpmKeySource::listing(store, KEY_NAME, public);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Missing(received) if received.contains("expected a TPM 2.0")),
        "(no TPM): expected Missing with the provider's reason | received: {error:?}"
    );
}

#[test]
fn a_key_replaced_under_the_same_name_is_refused_as_changed() {
    let (source, store, _created) = fake_source(None);
    store.replace_the_key_named(KEY_NAME);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyChanged(reason) if reason.contains("expected the key that was listed")),
        "(replaced key): expected KeyChanged | received: {error:?}"
    );
    assert!(store.signed().is_empty(), "(replaced key): expected nothing signed");
}

#[test]
fn a_key_that_became_exportable_is_not_served() {
    let (source, store, _created) = fake_source(None);
    store.change_the_key_named(KEY_NAME, |_, policy| *policy = EXPORTABLE);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyChanged(reason) if reason.contains("export policy")),
        "(exportable key): expected KeyChanged naming the export policy | received: {error:?}"
    );
    assert!(store.signed().is_empty(), "(exportable key): expected nothing signed");
}

#[test]
fn a_key_of_another_algorithm_under_the_name_is_not_served() {
    let (source, store, _created) = fake_source(None);
    store.change_the_key_named(KEY_NAME, |algorithm, _| *algorithm = "ECDSA_P384".to_owned());
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyChanged(reason) if reason.contains("expected ECDSA_P256 | received: ECDSA_P384")),
        "(wrong algorithm): expected KeyChanged naming both | received: {error:?}"
    );
}

#[test]
fn a_cancelled_system_prompt_is_a_refusal() {
    let (source, store, _created) = fake_source(None);
    store.cancel_the_next_signature();
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Refused(reason) if reason.contains("it was cancelled")),
        "(cancelled prompt): expected Refused | received: {error:?}"
    );
    assert!(
        source.sign(b"data", SignFlags(0), &|| false).is_ok(),
        "(after the cancel): expected the next request to sign"
    );
}

#[test]
fn a_client_that_left_gets_no_signature() {
    let (source, store, _created) = fake_source(None);
    let error = source.sign(b"data", SignFlags(0), &|| true).unwrap_err();
    assert!(
        matches!(error, DeviceError::Refused(_)),
        "(client left): expected Refused | received: {error:?}"
    );
    assert!(store.signed().is_empty(), "(client left): expected the TPM never asked");
}

#[test]
fn a_signature_by_another_key_is_refused_before_it_is_returned() {
    let (source, _created) = source_over(Arc::new(SignsAsAnotherKey::new()), None);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyChanged(reason) if reason.contains("expected one the listed key")),
        "(signature by another key): expected KeyChanged | received: {error:?}"
    );
}

#[test]
fn a_signature_of_the_wrong_length_is_refused_with_it() {
    let (source, _created) = source_over(Arc::new(ShortSignatures(FakeTpmKeyStore::new())), None);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::Failed(reason) if reason.contains("received: 63 bytes")),
        "(short signature): expected Failed naming 63 bytes | received: {error:?}"
    );
}

#[test]
fn the_debug_of_a_source_names_the_key_and_no_secret() {
    let (source, _store, created) = fake_source(Some(PIN));
    let text = format!("{source:?}");
    assert!(text.contains(KEY_NAME) && text.contains(&created.public.fingerprint), "{text}");
    assert!(!text.contains(PIN), "(debug): expected no PIN | received: {text}");
}

// --- the real provider of this machine ---

#[test]
fn the_platform_provider_is_a_tpm_or_refuses_with_a_reason_in_the_expected_form() {
    match platform_tpm() {
        Ok(store) => {
            // A TPM: asking for a key that cannot exist must say it is missing.
            let error = store.open_key("chaveiro-ssh-test-no-such-key").unwrap_err();
            assert_eq!(error, TpmFailure::KeyMissing, "(a key that was never made)");
        }
        Err(TpmFailure::NoTpm(reason)) => {
            assert!(
                reason.starts_with("(")
                    && reason.contains("): expected ")
                    && reason.contains(" | received: "),
                "(no TPM): expected a reason as (what): expected X | received: Y | received: {reason}"
            );
            if cfg!(not(windows)) {
                assert!(
                    reason.contains("Windows only"),
                    "(TPM off Windows): expected it to say so | received: {reason}"
                );
            }
        }
        Err(other) => panic!("(platform TPM): expected a provider or NoTpm | received: {other:?}"),
    }
}

/// Interop with OpenSSH: `ssh-keygen -Y verify` accepts what the source signs and refuses it
/// for other data. The provider is the fake, whose keys are software P-256 keys, so what this
/// checks is the encoding of `r` and `s`, which is the part that is this crate's.
#[test]
fn ssh_keygen_verifies_a_signature_made_through_the_source() {
    use base64::Engine as _;
    use std::io::Write as _;

    let Ok(version) = std::process::Command::new("ssh").arg("-V").output() else {
        eprintln!("(ssh-keygen interop): skipped, no OpenSSH on the path");
        return;
    };
    let version = String::from_utf8_lossy(&version.stderr).trim().to_owned();
    let (source, _store, created) = fake_source(None);
    let directory =
        std::env::temp_dir().join(format!("chaveiro-ssh-test-tpm-keygen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let signers = directory.join("allowed_signers");
    let line = created.public.authorized_keys_line("").unwrap();
    std::fs::write(&signers, format!("signer@example.com namespaces=\"git\" {line}\n")).unwrap();

    // Several messages, so signatures of every mpint shape are among those OpenSSH reads.
    for index in 0..40 {
        let message = format!("a commit signed with the TPM key, {index}\n");
        let mut signed = b"SSHSIG".to_vec();
        Writer::new(&mut signed)
            .string(b"git")
            .string(b"")
            .string(b"sha512")
            .string(&Sha512::digest(message.as_bytes()));
        let signature = source.sign(&signed, SignFlags(0), &|| false).unwrap();
        let mut blob = b"SSHSIG".to_vec();
        Writer::new(&mut blob)
            .u32(1)
            .string(&created.public.blob)
            .string(b"git")
            .string(b"")
            .string(b"sha512")
            .string(&signature);
        let encoded = base64::engine::general_purpose::STANDARD.encode(blob);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(70)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect();
        let signature_path = directory.join("message.sig");
        std::fs::write(
            &signature_path,
            format!(
                "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
                lines.join("\n")
            ),
        )
        .unwrap();

        let verify = |text: &str| {
            let mut child = std::process::Command::new("ssh-keygen")
                .args(["-Y", "verify", "-I", "signer@example.com", "-n", "git", "-f"])
                .arg(&signers)
                .arg("-s")
                .arg(&signature_path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            child.wait_with_output().unwrap()
        };
        let accepted = verify(&message);
        assert!(
            accepted.status.success(),
            "(message {index}, {version}): expected ssh-keygen to accept the signature | received: {}{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        assert!(
            !verify("another message\n").status.success(),
            "(message {index}, {version}): expected ssh-keygen to refuse the signature for other data"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}

/// On a machine with a TPM 2.0: a key made in the real provider signs and OpenSSH's ECDSA
/// check (through `ssh-key`) accepts it, and the key is deleted at the end. Run by hand with
/// `cargo test -p chaveiro-ssh tpm_hardware -- --ignored`.
#[test]
#[ignore = "needs a TPM 2.0; makes and deletes a key in it"]
fn tpm_hardware_key_signs_and_verifies_and_is_not_exportable() {
    let store = platform_tpm().expect("(TPM): expected a provider on this machine");
    let name = tpm_key_name("hardware-test", &std::process::id().to_string());
    let created = create_tpm_key(store.as_ref(), &name, None).expect("(create): expected a key");
    let source = TpmKeySource::listing(Arc::clone(&store), &name, created.public.clone());
    let result = (|| {
        let signature =
            source.sign(b"data", SignFlags(0), &|| false).map_err(|error| format!("{error:?}"))?;
        verifies(&created.public, b"data", &signature)
            .then_some(())
            .ok_or("signature does not verify".to_owned())
    })();
    store.delete_key(&name).expect("(delete): expected the key gone");
    result.expect("(sign): expected a signature the listed key verifies");
}
