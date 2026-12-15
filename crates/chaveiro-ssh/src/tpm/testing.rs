// SPDX-License-Identifier: GPL-3.0-or-later

//! [`FakeTpmKeyStore`]: the Platform Crypto Provider as a test sees it.
//!
//! The keys are real P-256 keys, derived from the name of the key so that a test is
//! repeatable, and the signatures are real, so a test can check them with the public key as
//! `sshd` does. What the fake leaves out is the hardware: its knobs are the ways a provider
//! answers that the agent must act on (no TPM, a PIN, a lockout, a key that is exportable or
//! of another algorithm, a key that vanished, a prompt the user cancelled).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chaveiro_platform::tpm::{ECDSA_P256, TpmFailure, TpmKeyDescription, TpmKeyStore};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use signature::hazmat::PrehashSigner;

/// The export policy `NCRYPT_ALLOW_EXPORT_FLAG` of a key the provider would give out.
pub const EXPORTABLE: u32 = 1;

struct FakeKey {
    signing_key: SigningKey,
    algorithm: String,
    export_policy: u32,
    pin: Option<String>,
    /// The PIN was given once in this process: the provider keeps it.
    pin_cached: bool,
}

#[derive(Default)]
struct State {
    no_tpm: Option<String>,
    keys: BTreeMap<String, FakeKey>,
    /// How the next keys are made, when the fake plays a provider that gets it wrong.
    made_algorithm: Option<String>,
    made_export_policy: u32,
    ignores_pin_at_creation: bool,
    pin_attempts_before_lockout: Option<u32>,
    wrong_pins: u32,
    cancel_next_sign: bool,
    signed: Vec<(String, [u8; 32])>,
    deleted: Vec<String>,
    unlock_attempts: u32,
}

/// A provider that keeps its keys in memory.
#[derive(Default)]
pub struct FakeTpmKeyStore {
    state: Mutex<State>,
}

impl FakeTpmKeyStore {
    /// A machine with a TPM, and no keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A machine without a TPM: every call fails with [`TpmFailure::NoTpm`] and `reason`.
    #[must_use]
    pub fn without_tpm(reason: &str) -> Self {
        let this = Self::new();
        this.lock().no_tpm = Some(reason.to_owned());
        this
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keys that are made from now on get `algorithm` instead of `ECDSA_P256`.
    pub fn make_keys_of_algorithm(&self, algorithm: &str) {
        self.lock().made_algorithm = Some(algorithm.to_owned());
    }

    /// The keys that are made from now on get this export policy, as a provider that
    /// ignores the request for none would give.
    pub fn make_keys_with_export_policy(&self, policy: u32) {
        self.lock().made_export_policy = policy;
    }

    /// The keys that are made from now on drop the PIN they were given, as a provider that
    /// does not apply it would.
    pub fn ignore_the_pin_at_creation(&self) {
        self.lock().ignores_pin_at_creation = true;
    }

    /// After `attempts` wrong PINs the TPM locks out: it answers [`TpmFailure::LockedOut`].
    pub fn lock_out_after_wrong_pins(&self, attempts: u32) {
        self.lock().pin_attempts_before_lockout = Some(attempts);
    }

    /// The next signature is cancelled by the system, as a prompt the user closed.
    pub fn cancel_the_next_signature(&self) {
        self.lock().cancel_next_sign = true;
    }

    /// Puts another key under `key_name`: the name stays and the key it names changes.
    pub fn replace_the_key_named(&self, key_name: &str) {
        let mut state = self.lock();
        if let Some(existing) = state.keys.get_mut(key_name) {
            existing.signing_key = key_for(&format!("{key_name}, replaced"));
        }
    }

    /// Changes what the provider says about the key named `key_name`.
    pub fn change_the_key_named(&self, key_name: &str, change: impl FnOnce(&mut String, &mut u32)) {
        let mut state = self.lock();
        if let Some(existing) = state.keys.get_mut(key_name) {
            change(&mut existing.algorithm, &mut existing.export_policy);
        }
    }

    /// Forgets the PIN the provider cached, as a new process of the agent would.
    pub fn forget_the_cached_pin(&self) {
        for key in self.lock().keys.values_mut() {
            key.pin_cached = false;
        }
    }

    /// The names of the keys the provider holds.
    #[must_use]
    pub fn key_names(&self) -> Vec<String> {
        self.lock().keys.keys().cloned().collect()
    }

    /// The names of the keys deleted, in order.
    #[must_use]
    pub fn deleted_key_names(&self) -> Vec<String> {
        self.lock().deleted.clone()
    }

    /// The key names and digests the provider signed, in order.
    #[must_use]
    pub fn signed(&self) -> Vec<(String, [u8; 32])> {
        self.lock().signed.clone()
    }

    /// How many PINs the provider was given to open a key: right or wrong.
    #[must_use]
    pub fn pins_given(&self) -> u32 {
        self.lock().unlock_attempts
    }

    /// The PIN the key named `key_name` was made with; `None` for a key without one or a key
    /// the provider does not hold.
    #[must_use]
    pub fn pin_of(&self, key_name: &str) -> Option<String> {
        self.lock().keys.get(key_name).and_then(|key| key.pin.clone())
    }

    /// The key a call named, or why the provider has none.
    fn key<'state>(
        state: &'state mut State,
        key_name: &str,
    ) -> Result<&'state mut FakeKey, TpmFailure> {
        if let Some(reason) = &state.no_tpm {
            return Err(TpmFailure::NoTpm(reason.clone()));
        }
        state.keys.get_mut(key_name).ok_or(TpmFailure::KeyMissing)
    }
}

/// A key derived from `seed`: the same seed, the same key. The seed's hash is a valid scalar
/// but for a chance of about 2^-128, which would fail the test loudly.
fn key_for(seed: &str) -> SigningKey {
    let scalar = Sha256::digest(seed.as_bytes());
    SigningKey::from_slice(&scalar).expect(
        "(fake TPM key): expected a valid P-256 scalar from a SHA-256 hash | received: none",
    )
}

fn describe(key: &FakeKey) -> TpmKeyDescription {
    TpmKeyDescription {
        algorithm: key.algorithm.clone(),
        export_policy: key.export_policy,
        public_point: key.signing_key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        pin_required: key.pin.is_some(),
    }
}

impl TpmKeyStore for FakeTpmKeyStore {
    fn create_key(
        &self,
        key_name: &str,
        pin: Option<&str>,
    ) -> Result<TpmKeyDescription, TpmFailure> {
        let mut state = self.lock();
        if let Some(reason) = &state.no_tpm {
            return Err(TpmFailure::NoTpm(reason.clone()));
        }
        if state.keys.contains_key(key_name) {
            return Err(TpmFailure::KeyExists);
        }
        let key = FakeKey {
            signing_key: key_for(key_name),
            algorithm: state.made_algorithm.clone().unwrap_or_else(|| ECDSA_P256.to_owned()),
            export_policy: state.made_export_policy,
            pin: if state.ignores_pin_at_creation { None } else { pin.map(str::to_owned) },
            pin_cached: false,
        };
        let description = describe(&key);
        state.keys.insert(key_name.to_owned(), key);
        Ok(description)
    }

    fn open_key(&self, key_name: &str) -> Result<TpmKeyDescription, TpmFailure> {
        let mut state = self.lock();
        Ok(describe(Self::key(&mut state, key_name)?))
    }

    fn sign_digest(
        &self,
        key_name: &str,
        digest: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, TpmFailure> {
        let mut state = self.lock();
        if state.cancel_next_sign {
            state.cancel_next_sign = false;
            return Err(TpmFailure::Cancelled);
        }
        let lockout = state.pin_attempts_before_lockout;
        let wrong_pins = state.wrong_pins;
        let key = Self::key(&mut state, key_name)?;
        let mut wrong = false;
        let mut given = false;
        let mut answer = None;
        if let Some(wanted) = &key.pin
            && !key.pin_cached
        {
            match pin {
                None => answer = Some(TpmFailure::PinRequired),
                Some(_) if lockout.is_some_and(|limit| wrong_pins >= limit) => {
                    answer = Some(TpmFailure::LockedOut);
                }
                Some(typed) if typed == wanted => {
                    key.pin_cached = true;
                    given = true;
                }
                Some(_) => {
                    given = true;
                    wrong = true;
                    answer = Some(TpmFailure::WrongPin);
                }
            }
        }
        let signature = match answer {
            Some(failure) => Err(failure),
            None => key
                .signing_key
                .sign_prehash(digest)
                .map(|signature: p256::ecdsa::Signature| signature.to_bytes().to_vec())
                .map_err(|error| TpmFailure::Malformed(format!("(fake TPM): {error}"))),
        };
        state.unlock_attempts += u32::from(given);
        state.wrong_pins += u32::from(wrong);
        if signature.is_ok() {
            state.signed.push((key_name.to_owned(), *digest));
        }
        signature
    }

    fn delete_key(&self, key_name: &str) -> Result<(), TpmFailure> {
        let mut state = self.lock();
        Self::key(&mut state, key_name)?;
        state.keys.remove(key_name);
        state.deleted.push(key_name.to_owned());
        Ok(())
    }
}
