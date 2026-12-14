// SPDX-License-Identifier: GPL-3.0-or-later

//! Session keys wrapped by an ephemeral Secure Enclave key (macOS).
//!
//! A session asks the enclave for a new P-256 key that is not permanent: no keychain item,
//! and no access control that would ask the user. It draws a random AES-256 key, encrypts
//! it to the enclave key's public half and wipes it, and keeps the ciphertext beside a
//! reference to the enclave key, whose private half never leaves the chip.
//!
//! Each seal and open asks the enclave to decrypt the AES key into a pinned buffer, runs
//! AES-256-GCM with it and wipes it, with the stack the call used; a batch of seals asks
//! once for all of them. Dropping the session releases the enclave key, and
//! the wrapped key opens nothing from then on. A dump of the agent holds the wrapped key
//! and the sealed values, and nothing that opens either.
//!
//! The enclave is reached through [`SecureEnclave`], so this logic is tested with a named
//! fake on every system; `system::SystemSecureEnclave` is the real one, on macOS.

use chaveiro_core::seal::{
    BatchValue, MemorySealer, SEAL_NONCE_LEN, SESSION_KEY_LEN, SealError, SessionKey,
    aes256_gcm_open, aes256_gcm_seal, aes256_gcm_seal_batch, random_bytes,
};
use chaveiro_core::secret::{SecretBytes, scrub_call_stack};

#[cfg(target_os = "macos")]
mod system;

#[cfg(target_os = "macos")]
pub(super) use system::SystemSecureEnclave;

/// The backend's name in the status and in errors.
pub(super) const BACKEND: &str = "Secure Enclave";

/// What the backend needs from the Secure Enclave: a new key for each session.
pub(super) trait SecureEnclave: Send + Sync {
    /// Creates an ephemeral key in the enclave.
    ///
    /// # Errors
    /// [`SealError::Backend`] when there is no enclave or the system refuses.
    fn create_key(&self) -> Result<Box<dyn EnclaveKey>, SealError>;
}

/// A key in the enclave: wraps a session key to its public half and unwraps it with its
/// private half, which the enclave keeps. Dropping it releases the key.
pub(super) trait EnclaveKey: Send + Sync {
    /// Encrypts `key` to the public half.
    ///
    /// # Errors
    /// [`SealError::Backend`] when the system refuses.
    fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, SealError>;

    /// Asks the enclave to decrypt what [`EnclaveKey::wrap`] returned, into a pinned buffer.
    ///
    /// # Errors
    /// [`SealError::Backend`] when the enclave refuses.
    fn unwrap(&self, wrapped: &[u8]) -> Result<SecretBytes, SealError>;
}

/// The sealer whose session keys an enclave key wraps.
pub(super) struct EnclaveSealer<E> {
    pub(super) enclave: E,
}

impl<E: SecureEnclave> MemorySealer for EnclaveSealer<E> {
    fn backend(&self) -> &'static str {
        BACKEND
    }

    fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
        let enclave_key = self.enclave.create_key()?;
        // Pinned by the registered memory guard, and wiped when dropped, also on failure.
        let mut key = SecretBytes::new(vec![0; SESSION_KEY_LEN]);
        random_bytes(BACKEND, key.expose_mut())?;
        Ok(Box::new(WrappedSessionKey::wrap(enclave_key, key.expose())?))
    }
}

/// A session key as the session keeps it: wrapped, beside the enclave key that unwraps it.
struct WrappedSessionKey {
    enclave_key: Box<dyn EnclaveKey>,
    wrapped: Vec<u8>,
}

impl WrappedSessionKey {
    /// `key` wrapped by `enclave_key`. The caller wipes `key`.
    fn wrap(enclave_key: Box<dyn EnclaveKey>, key: &[u8]) -> Result<Self, SealError> {
        let wrapped = enclave_key.wrap(key)?;
        Ok(Self { enclave_key, wrapped })
    }

    /// Runs `operation` with the key unwrapped by the enclave, and wipes it after, with the
    /// stack the unwrap and `operation` used: AES-GCM leaves its key schedule there, which
    /// begins with the key itself.
    #[inline(never)]
    fn with_key<T>(
        &self,
        operation: impl FnOnce(&[u8]) -> Result<T, SealError>,
    ) -> Result<T, SealError> {
        let result = self.enclave_key.unwrap(&self.wrapped).and_then(|key| operation(key.expose()));
        scrub_call_stack();
        result
    }
}

impl SessionKey for WrappedSessionKey {
    fn seal(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        self.with_key(|key| aes256_gcm_seal(BACKEND, key, nonce, aad, plaintext))
    }

    fn open(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, SealError> {
        // The session id is the associated data, so the error can name it.
        let session = aad.try_into().map_or(0, u64::from_le_bytes);
        self.with_key(|key| aes256_gcm_open(BACKEND, session, key, nonce, aad, sealed))
    }

    /// One unwrap by the enclave for the whole batch: each is a round trip to the chip.
    fn seal_batch(&self, aad: &[u8], values: &[BatchValue<'_>]) -> Result<Vec<Vec<u8>>, SealError> {
        self.with_key(|key| aes256_gcm_seal_batch(BACKEND, key, aad, values))
    }
}

#[cfg(test)]
mod tests;
