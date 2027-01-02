// SPDX-License-Identifier: GPL-3.0-or-later

//! [`SharedMaterialStore`]: where the credential store of Touch ID's key material is in a test.
//! [`WatchingEnclave`]: an enclave that looks at the memory as its prompt opens.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::credentials::CredentialStore;
use chaveiro_platform::enclave_key::{
    CreatedEnclaveKey, EnclaveAccess, EnclaveFailure, EnclaveKeys,
};
use chaveiro_ssh::enclave::testing::FakeEnclaveKeys;

use super::SECRET_LENGTH;
use crate::test_support::freed_memory::live_copies;

/// A credential store in memory whose handle the test keeps, to look at what the provider
/// stored and to make the store fail. Clones share the entries.
#[derive(Clone, Default)]
pub(crate) struct SharedMaterialStore {
    inner: Arc<Mutex<StoreState>>,
}

#[derive(Default)]
struct StoreState {
    entries: BTreeMap<String, Vec<u8>>,
    reads_fail: bool,
    writes_fail: bool,
    deletes_fail: bool,
}

impl SharedMaterialStore {
    fn lock(&self) -> MutexGuard<'_, StoreState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is stored under `name`.
    pub(crate) fn stored(&self, name: &str) -> Option<Vec<u8>> {
        self.lock().entries.get(name).cloned()
    }

    /// The challenge of the newest enrolment stored under `name`, the one of the envelope
    /// that was written last.
    pub(crate) fn newest_challenge(&self, name: &str) -> Option<[u8; super::CHALLENGE_LEN]> {
        let stored = self.stored(name)?;
        let material = super::Material::decode(&stored).ok()?;
        material.slots.last().map(|slot| slot.challenge)
    }

    /// Stores `bytes` under `name`, as a store that holds something else would.
    pub(crate) fn put(&self, name: &str, bytes: &[u8]) {
        self.lock().entries.insert(name.to_owned(), bytes.to_vec());
    }

    /// The names stored, in order.
    pub(crate) fn names(&self) -> Vec<String> {
        self.lock().entries.keys().cloned().collect()
    }

    /// Every read fails from now on.
    pub(crate) fn fail_reads(&self) {
        self.lock().reads_fail = true;
    }

    /// Every write fails from now on.
    pub(crate) fn fail_writes(&self) {
        self.lock().writes_fail = true;
    }

    /// Every delete fails from now on.
    pub(crate) fn fail_deletes(&self) {
        self.lock().deletes_fail = true;
    }
}

impl CredentialStore for SharedMaterialStore {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        let state = self.lock();
        if state.reads_fail {
            return Err(io::Error::other("(fake store): injected read failure"));
        }
        Ok(state.entries.get(name).cloned().map(SecretBytes::new))
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        let mut state = self.lock();
        if state.writes_fail {
            return Err(io::Error::other("(fake store): injected write failure"));
        }
        state.entries.insert(name.to_owned(), secret.to_vec());
        Ok(())
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        let mut state = self.lock();
        if state.deletes_fail {
            return Err(io::Error::other("(fake store): injected delete failure"));
        }
        Ok(state.entries.remove(name).is_some())
    }
}

/// An enclave that counts the live copies of the secret it was last given to encrypt when it
/// is asked to decrypt, as the system's sheet opens. For a test inside
/// [`following_live_blocks`](crate::test_support::freed_memory::following_live_blocks).
#[derive(Default)]
pub(crate) struct WatchingEnclave {
    inner: FakeEnclaveKeys,
    /// The secret, each byte inverted, so that this copy is not one of those counted.
    inverted: Mutex<[u8; SECRET_LENGTH]>,
    held: Mutex<Vec<usize>>,
}

impl WatchingEnclave {
    /// The copies counted, each time.
    pub(crate) fn copies_held(&self) -> Vec<usize> {
        self.held.lock().unwrap().clone()
    }
}

impl EnclaveKeys for WatchingEnclave {
    fn create_key(&self, access: EnclaveAccess) -> Result<CreatedEnclaveKey, EnclaveFailure> {
        self.inner.create_key(access)
    }

    fn public_point(&self, blob: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        self.inner.public_point(blob)
    }

    fn sign(&self, blob: &[u8], data: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        self.inner.sign(blob, data)
    }

    fn encrypt(&self, blob: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EnclaveFailure> {
        *self.inverted.lock().unwrap() = std::array::from_fn(|index| !plaintext[index]);
        self.inner.encrypt(blob, plaintext)
    }

    fn decrypt(&self, blob: &[u8], ciphertext: &[u8]) -> Result<SecretBytes, EnclaveFailure> {
        let secret = self.inverted.lock().unwrap().map(|byte| !byte);
        self.held.lock().unwrap().push(live_copies(&secret));
        self.inner.decrypt(blob, ciphertext)
    }
}
