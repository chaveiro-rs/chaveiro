// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use chaveiro_core::seal::{SEAL_TAG_LEN, SealingSession};

use super::*;

/// A Secure Enclave in the test's memory: each key is a random AES key that wraps with
/// AES-GCM. It counts the keys alive and the unwraps, and can be told to refuse, as a Mac
/// without an enclave or a process the system turns away would.
struct FakeSecureEnclave {
    refuse_keys: AtomicBool,
    refuse_unwraps: Arc<AtomicBool>,
    live_keys: Arc<AtomicUsize>,
    unwraps: Arc<AtomicUsize>,
}

impl FakeSecureEnclave {
    fn new() -> Self {
        Self {
            refuse_keys: AtomicBool::new(false),
            refuse_unwraps: Arc::new(AtomicBool::new(false)),
            live_keys: Arc::new(AtomicUsize::new(0)),
            unwraps: Arc::new(AtomicUsize::new(0)),
        }
    }
}

const FAKE_NONCE: [u8; SEAL_NONCE_LEN] = [0; SEAL_NONCE_LEN];

fn fake_refusal(step: &'static str) -> SealError {
    SealError::Backend { backend: BACKEND, step, detail: "refused by the fake enclave".to_owned() }
}

struct FakeEnclaveKey {
    chip_key: SecretBytes,
    refuse_unwraps: Arc<AtomicBool>,
    live_keys: Arc<AtomicUsize>,
    unwraps: Arc<AtomicUsize>,
}

impl SecureEnclave for FakeSecureEnclave {
    fn create_key(&self) -> Result<Box<dyn EnclaveKey>, SealError> {
        if self.refuse_keys.load(Ordering::Relaxed) {
            return Err(fake_refusal("create a key in the Secure Enclave"));
        }
        let mut chip_key = SecretBytes::new(vec![0; SESSION_KEY_LEN]);
        random_bytes("fake enclave", chip_key.expose_mut())?;
        self.live_keys.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(FakeEnclaveKey {
            chip_key,
            refuse_unwraps: Arc::clone(&self.refuse_unwraps),
            live_keys: Arc::clone(&self.live_keys),
            unwraps: Arc::clone(&self.unwraps),
        }))
    }
}

impl EnclaveKey for FakeEnclaveKey {
    fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, SealError> {
        // One wrap per key: the fixed nonce never repeats under a chip key.
        aes256_gcm_seal("fake enclave", self.chip_key.expose(), &FAKE_NONCE, b"", key)
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<SecretBytes, SealError> {
        if self.refuse_unwraps.load(Ordering::Relaxed) {
            return Err(fake_refusal("decrypt the session key in the Secure Enclave"));
        }
        self.unwraps.fetch_add(1, Ordering::Relaxed);
        aes256_gcm_open("fake enclave", 0, self.chip_key.expose(), &FAKE_NONCE, b"", wrapped)
    }
}

impl Drop for FakeEnclaveKey {
    fn drop(&mut self) {
        self.live_keys.fetch_sub(1, Ordering::Relaxed);
    }
}

#[test]
fn each_operation_asks_the_enclave_and_the_session_keeps_only_the_wrapped_key() {
    let sealer = EnclaveSealer { enclave: FakeSecureEnclave::new() };
    let session = SealingSession::with_sealer(&sealer).unwrap();
    assert_eq!(session.backend(), BACKEND);
    assert_eq!(sealer.enclave.live_keys.load(Ordering::Relaxed), 1);

    let sealed = session.seal(b"vault user key").unwrap();
    assert_eq!(sealed.unseal().unwrap().expose(), b"vault user key");
    assert_eq!(
        sealer.enclave.unwraps.load(Ordering::Relaxed),
        2,
        "(unwraps for one seal and one open): expected one each, nothing cached"
    );

    let key = sealer.session_key().unwrap();
    let nonce = [4; SEAL_NONCE_LEN];
    let sealed = key.seal(&nonce, b"aad", b"payload").unwrap();
    assert_eq!(sealed.len(), b"payload".len() + SEAL_TAG_LEN);
    assert_eq!(key.open(&nonce, b"aad", &sealed).unwrap().expose(), b"payload");
}

#[test]
fn a_batch_of_seals_asks_the_enclave_once() {
    let sealer = EnclaveSealer { enclave: FakeSecureEnclave::new() };
    let session = SealingSession::with_sealer(&sealer).unwrap();
    let plaintexts: Vec<&[u8]> = vec![b"password", b"notes", b"attachment"];
    let sealed = session.seal_all(&plaintexts).unwrap();
    assert_eq!(
        sealer.enclave.unwraps.load(Ordering::Relaxed),
        1,
        "(unwraps for a batch of three seals): expected 1"
    );
    for (value, plaintext) in sealed.iter().zip(&plaintexts) {
        assert_eq!(value.unseal().unwrap().expose(), *plaintext);
    }

    sealer.enclave.refuse_unwraps.store(true, Ordering::Relaxed);
    assert_eq!(
        session.seal_all(&plaintexts).unwrap_err(),
        fake_refusal("decrypt the session key in the Secure Enclave")
    );
}

#[test]
fn dropping_the_session_releases_the_enclave_key_and_its_values_fail() {
    let sealer = EnclaveSealer { enclave: FakeSecureEnclave::new() };
    let session = SealingSession::with_sealer(&sealer).unwrap();
    let other = SealingSession::with_sealer(&sealer).unwrap();
    let sealed = session.seal(b"gone with the session").unwrap();
    assert!(other.unseal(&sealed).is_err(), "(another session's enclave key): expected a failure");

    drop(session);
    assert_eq!(
        sealer.enclave.live_keys.load(Ordering::Relaxed),
        1,
        "(enclave keys after one of two sessions ended): expected 1"
    );
    assert_eq!(
        sealed.unseal().unwrap_err(),
        SealError::SessionEnded { session: sealed.session_id() }
    );
}

#[test]
fn an_enclave_that_refuses_is_named_in_the_error() {
    let sealer = EnclaveSealer { enclave: FakeSecureEnclave::new() };
    let session = SealingSession::with_sealer(&sealer).unwrap();
    let sealed = session.seal(b"x").unwrap();

    sealer.enclave.refuse_unwraps.store(true, Ordering::Relaxed);
    assert_eq!(
        sealed.unseal().unwrap_err().to_string(),
        "(memory sealing, Secure Enclave): expected to decrypt the session key in the Secure \
         Enclave | received: refused by the fake enclave"
    );

    sealer.enclave.refuse_keys.store(true, Ordering::Relaxed);
    assert_eq!(
        SealingSession::with_sealer(&sealer).unwrap_err(),
        fake_refusal("create a key in the Secure Enclave")
    );
}

#[test]
fn detection_takes_a_working_enclave_and_falls_back_from_a_refusing_one_with_the_reason() {
    let working: &'static EnclaveSealer<FakeSecureEnclave> =
        Box::leak(Box::new(EnclaveSealer { enclave: FakeSecureEnclave::new() }));
    let detected = super::super::detect(Some(working)).map(|sealer| sealer.backend());
    assert_eq!(detected, Ok(BACKEND));

    let refusing: &'static EnclaveSealer<FakeSecureEnclave> =
        Box::leak(Box::new(EnclaveSealer { enclave: FakeSecureEnclave::new() }));
    refusing.enclave.refuse_keys.store(true, Ordering::Relaxed);
    let detected = super::super::detect(Some(refusing)).map(|sealer| sealer.backend());
    assert_eq!(
        detected,
        Err("(memory sealing, Secure Enclave): expected to create a key in the Secure Enclave | \
             received: refused by the fake enclave"
            .to_owned())
    );
}

#[test]
fn a_session_key_wrapped_from_given_bytes_seals_with_those_bytes() {
    let enclave = FakeSecureEnclave::new();
    let key =
        WrappedSessionKey::wrap(enclave.create_key().unwrap(), &[6; SESSION_KEY_LEN]).unwrap();
    let nonce = [2; SEAL_NONCE_LEN];
    let sealed = key.seal(&nonce, b"aad", b"payload").unwrap();
    assert_eq!(
        sealed,
        aes256_gcm_seal("test", &[6; SESSION_KEY_LEN], &nonce, b"aad", b"payload").unwrap(),
        "(a value sealed by the wrapped key): expected AES-256-GCM under the given bytes"
    );
    assert_ne!(key.wrapped, [6; SESSION_KEY_LEN], "(the kept key): expected it wrapped");
}
