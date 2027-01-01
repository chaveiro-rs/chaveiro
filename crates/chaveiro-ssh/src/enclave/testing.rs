// SPDX-License-Identifier: GPL-3.0-or-later

//! [`FakeEnclaveKeys`]: the Secure Enclave as a test sees it.
//!
//! The keys are real P-256 keys, derived from a counter so that a test is repeatable, and the
//! signatures are real X9.62 DER signatures over the SHA-256 of the data, so a test can check
//! them with the public key as `sshd` does. A blob is the name of the key, and only a blob the
//! fake made is taken, as the real enclave takes only its own. What the fake leaves out is the
//! chip: its knobs are the ways the enclave answers that the agent must act on (no enclave, a
//! blob it does not take, a prompt the user cancelled or failed, a key that is not the one
//! listed, a signature that is not one).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::enclave_key::{
    CreatedEnclaveKey, EnclaveAccess, EnclaveFailure, EnclaveKeys,
};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use signature::hazmat::PrehashSigner;

struct FakeKey {
    signing_key: SigningKey,
}

#[derive(Default)]
struct State {
    no_enclave: Option<String>,
    made: u32,
    keys: BTreeMap<Vec<u8>, FakeKey>,
    every_load_is: Option<EnclaveFailure>,
    /// Keys that are made from now on have a blob that gives back another key.
    makes_blobs_of_another_key: bool,
    next_signature_is: Option<EnclaveFailure>,
    signs_as_another_key: bool,
    signature_override: Option<Vec<u8>>,
    accesses: Vec<EnclaveAccess>,
    signed: Vec<(Vec<u8>, Vec<u8>)>,
    /// Encryptions so far, which is also each one's nonce.
    encrypted: u64,
    /// The blobs of the keys that decrypted, in order.
    decrypted: Vec<Vec<u8>>,
    next_decryption_is: Option<EnclaveFailure>,
    /// Keys whose fingerprints changed: they load and never decrypt.
    invalidated: Vec<Vec<u8>>,
    /// Every key, made now or later, is one whose fingerprints changed.
    every_key_invalidated: bool,
}

/// An enclave that keeps its keys in memory.
#[derive(Default)]
pub struct FakeEnclaveKeys {
    state: Mutex<State>,
}

impl FakeEnclaveKeys {
    /// A Mac with a Secure Enclave, and no keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A Mac without a Secure Enclave: every call fails with [`EnclaveFailure::NoEnclave`] and
    /// `reason`.
    #[must_use]
    pub fn without_enclave(reason: &str) -> Self {
        let this = Self::new();
        this.lock().no_enclave = Some(reason.to_owned());
        this
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The enclave takes no blob from now on, as one holding the keys of another Mac would.
    pub fn reject_every_blob(&self) {
        self.fail_every_load_with(EnclaveFailure::BlobRejected(
            "(Secure Enclave): expected a blob of this chip | received: one the fake rejects"
                .to_owned(),
        ));
    }

    /// Every load of a key from its blob fails with `failure` from now on.
    pub fn fail_every_load_with(&self, failure: EnclaveFailure) {
        self.lock().every_load_is = Some(failure);
    }

    /// The enclave forgets the key `blob` gives back, as a reset of the chip would.
    pub fn forget_the_key_of(&self, blob: &[u8]) {
        self.lock().keys.remove(blob);
    }

    /// Keys made from now on are listed with a blob that loads another key, as a framework
    /// that makes a new key when it is not given the blob right would.
    pub fn make_blobs_that_give_back_another_key(&self) {
        self.lock().makes_blobs_of_another_key = true;
    }

    /// The next signature fails with `failure`, as a prompt the user cancelled or failed.
    pub fn fail_the_next_signature_with(&self, failure: EnclaveFailure) {
        self.lock().next_signature_is = Some(failure);
    }

    /// From now on a signature is made by another key than the blob's, as a swapped key would.
    pub fn sign_with_another_key(&self) {
        self.lock().signs_as_another_key = true;
    }

    /// From now on every signature is `bytes`, whatever was asked, as an enclave that answers
    /// with something that is not a signature would.
    pub fn answer_signatures_with(&self, bytes: &[u8]) {
        self.lock().signature_override = Some(bytes.to_vec());
    }

    /// The next decryption fails with `failure`, as a prompt the user cancelled or failed.
    pub fn fail_the_next_decryption_with(&self, failure: EnclaveFailure) {
        self.lock().next_decryption_is = Some(failure);
    }

    /// The key `blob` gives back opens nothing from now on, as a key whose fingerprints
    /// changed since it was made: the enclave still loads it and refuses it.
    pub fn invalidate_the_key_of(&self, blob: &[u8]) {
        self.lock().invalidated.push(blob.to_vec());
    }

    /// Every key opens nothing from now on, as after a new fingerprint: the enclave loads
    /// them and refuses them all.
    pub fn invalidate_every_key(&self) {
        self.lock().every_key_invalidated = true;
    }

    /// The blobs of the keys that decrypted something, in order.
    #[must_use]
    pub fn decrypted(&self) -> Vec<Vec<u8>> {
        self.lock().decrypted.clone()
    }

    /// The access controls the keys were made with, in order.
    #[must_use]
    pub fn accesses(&self) -> Vec<EnclaveAccess> {
        self.lock().accesses.clone()
    }

    /// The blobs and data the enclave signed, in order.
    #[must_use]
    pub fn signed(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.lock().signed.clone()
    }

    /// How many keys the enclave holds.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.lock().keys.len()
    }

    fn refuse_without_enclave(state: &State) -> Result<(), EnclaveFailure> {
        match &state.no_enclave {
            Some(reason) => Err(EnclaveFailure::NoEnclave(reason.clone())),
            None => Ok(()),
        }
    }

    /// The key a blob gives back, or why the enclave does not take it.
    fn key_of<'state>(
        state: &'state State,
        blob: &[u8],
    ) -> Result<&'state FakeKey, EnclaveFailure> {
        Self::refuse_without_enclave(state)?;
        if let Some(failure) = &state.every_load_is {
            return Err(failure.clone());
        }
        state.keys.get(blob).ok_or_else(|| {
            EnclaveFailure::BlobRejected(format!(
                "(Secure Enclave): expected a blob of this chip | received: {} bytes it does not know",
                blob.len()
            ))
        })
    }
}

/// A key derived from `seed`: the same seed, the same key. The seed's hash is a valid scalar
/// but for a chance of about 2^-128, which would fail the test loudly.
fn key_for(seed: &str) -> SigningKey {
    let scalar = Sha256::digest(seed.as_bytes());
    SigningKey::from_slice(&scalar).expect(
        "(fake Secure Enclave key): expected a valid P-256 scalar from a SHA-256 hash | received: none",
    )
}

/// What a ciphertext made for `key` starts with, so another key refuses it.
fn key_tag(key: &SigningKey) -> [u8; 32] {
    Sha256::digest([b"fake enclave key tag".as_slice(), point_of(key).as_slice()].concat()).into()
}

/// `data` XOR a stream of SHA-256 blocks of `key` and `nonce`: a stand-in for ECIES that is
/// not secure, and need not be, with the property tests rely on: the same plaintext
/// encrypts differently each time and opens only with the key it was made for.
fn xor_with_stream(key: &SigningKey, nonce: u64, data: &[u8]) -> Vec<u8> {
    // One output buffer, so a plaintext is never copied into a block that is freed unwiped:
    // the tests that look for freed copies of a secret must not find the fake's.
    let mut out = Vec::with_capacity(data.len());
    for (chunk, block) in data.chunks(32).zip(0_u64..) {
        let stream = Sha256::digest(
            [key.to_bytes().as_slice(), &nonce.to_be_bytes(), &block.to_be_bytes()].concat(),
        );
        out.extend(chunk.iter().zip(stream).map(|(byte, mask)| byte ^ mask));
    }
    out
}

fn point_of(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

impl EnclaveKeys for FakeEnclaveKeys {
    fn create_key(&self, access: EnclaveAccess) -> Result<CreatedEnclaveKey, EnclaveFailure> {
        let mut state = self.lock();
        Self::refuse_without_enclave(&state)?;
        state.made += 1;
        let blob = format!("fake-enclave-key-{}", state.made).into_bytes();
        let key = FakeKey { signing_key: key_for(&format!("fake enclave key {}", state.made)) };
        let public_point = point_of(&key.signing_key);
        let stored = if state.makes_blobs_of_another_key {
            FakeKey { signing_key: key_for(&format!("another key than {}", state.made)) }
        } else {
            key
        };
        state.keys.insert(blob.clone(), stored);
        state.accesses.push(access);
        Ok(CreatedEnclaveKey { blob, public_point })
    }

    fn public_point(&self, blob: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        let state = self.lock();
        Ok(point_of(&Self::key_of(&state, blob)?.signing_key))
    }

    fn encrypt(&self, blob: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        let mut state = self.lock();
        let key = Self::key_of(&state, blob)?;
        let (tag, signing_key) = (key_tag(&key.signing_key), key.signing_key.clone());
        state.encrypted += 1;
        let nonce = state.encrypted;
        let mut ciphertext = tag.to_vec();
        ciphertext.extend_from_slice(&nonce.to_be_bytes());
        ciphertext.extend(xor_with_stream(&signing_key, nonce, plaintext));
        Ok(ciphertext)
    }

    fn decrypt(&self, blob: &[u8], ciphertext: &[u8]) -> Result<SecretBytes, EnclaveFailure> {
        let mut state = self.lock();
        Self::key_of(&state, blob)?;
        if state.every_key_invalidated || state.invalidated.iter().any(|invalid| invalid == blob) {
            return Err(EnclaveFailure::BlobRejected(
                "(Secure Enclave decryption): expected a key the enclave still lets open | \
                 received: the fake's fingerprints changed"
                    .to_owned(),
            ));
        }
        if let Some(failure) = state.next_decryption_is.take() {
            return Err(failure);
        }
        let signing_key = Self::key_of(&state, blob)?.signing_key.clone();
        let wrong_key = || {
            EnclaveFailure::Failed(
                "(Secure Enclave decryption): expected a ciphertext made for this key | \
                 received: one the fake's key does not open"
                    .to_owned(),
            )
        };
        let (tag, rest) = ciphertext.split_at_checked(32).ok_or_else(wrong_key)?;
        let (nonce, body) = rest.split_at_checked(8).ok_or_else(wrong_key)?;
        if tag != key_tag(&signing_key) {
            return Err(wrong_key());
        }
        let nonce = u64::from_be_bytes(nonce.try_into().map_err(|_| wrong_key())?);
        state.decrypted.push(blob.to_vec());
        Ok(SecretBytes::new(xor_with_stream(&signing_key, nonce, body)))
    }

    fn sign(&self, blob: &[u8], data: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        let mut state = self.lock();
        Self::key_of(&state, blob)?;
        if let Some(failure) = state.next_signature_is.take() {
            return Err(failure);
        }
        let signing_key = if state.signs_as_another_key {
            key_for("a key that is not the blob's")
        } else {
            Self::key_of(&state, blob)?.signing_key.clone()
        };
        state.signed.push((blob.to_vec(), data.to_vec()));
        if let Some(bytes) = &state.signature_override {
            return Ok(bytes.clone());
        }
        let digest = Sha256::digest(data);
        signing_key
            .sign_prehash(&digest)
            .map(|signature: p256::ecdsa::Signature| signature.to_der().as_bytes().to_vec())
            .map_err(|error| EnclaveFailure::Failed(format!("(fake Secure Enclave): {error}")))
    }
}
