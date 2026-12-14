// SPDX-License-Identifier: GPL-3.0-or-later

//! Session keys under `CryptProtectMemory` with `CRYPTPROTECTMEMORY_SAME_PROCESS`.
//!
//! Each session key is 32 random bytes in a pinned buffer, encrypted in place by the system
//! under a key it keeps in the kernel. An operation takes the session's lock, decrypts the
//! buffer in place, runs AES-256-GCM, and encrypts the buffer again before the lock is let
//! go. A dump of the process holds the encrypted buffer and nothing that decrypts it; another
//! process cannot decrypt it either, since the system's key is tied to this process.

#![allow(unsafe_code)]

use std::sync::{Mutex, PoisonError};

use chaveiro_core::seal::{
    BatchValue, MemorySealer, SEAL_NONCE_LEN, SESSION_KEY_LEN, SealError, SessionKey,
    aes256_gcm_open, aes256_gcm_seal, aes256_gcm_seal_batch, random_bytes,
};
use chaveiro_core::secret::{SecretBytes, scrub_call_stack};
use windows_sys::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
    CryptUnprotectMemory,
};
use zeroize::Zeroize;

/// The backend's name in the status and in errors.
pub(super) const BACKEND: &str = "CryptProtectMemory";

// `CryptProtectMemory` takes whole blocks.
const _: () = assert!(SESSION_KEY_LEN.is_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize));

/// The sealer that keeps session keys under `CryptProtectMemory`.
pub(super) struct ProtectedMemorySealer;

impl MemorySealer for ProtectedMemorySealer {
    fn backend(&self) -> &'static str {
        BACKEND
    }

    fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
        Ok(Box::new(ProtectedSessionKey::generate()?))
    }
}

/// One session key, encrypted in place between operations.
struct ProtectedSessionKey {
    /// The lock serialises operations: the buffer is in the clear while one runs.
    state: Mutex<ProtectedKey>,
}

struct ProtectedKey {
    buffer: SecretBytes,
    /// Set when the buffer could not be encrypted again and was wiped instead: the session
    /// opens nothing from then on.
    wiped: bool,
}

impl ProtectedSessionKey {
    /// A new random key, protected before anything else sees it.
    fn generate() -> Result<Self, SealError> {
        // Pinned by the registered memory guard, and wiped when dropped, also on failure.
        let mut key = SecretBytes::new(vec![0; SESSION_KEY_LEN]);
        random_bytes(BACKEND, key.expose_mut())?;
        protect(key.expose_mut())?;
        Ok(Self { state: Mutex::new(ProtectedKey { buffer: key, wiped: false }) })
    }

    /// Runs `operation` with the key in the clear, encrypts the key again before
    /// returning, and wipes the stack the operation used: AES-GCM leaves its key schedule
    /// there, which begins with the key itself. The Secure Enclave backend does the same.
    #[inline(never)]
    fn with_key<T>(
        &self,
        operation: impl FnOnce(&[u8]) -> Result<T, SealError>,
    ) -> Result<T, SealError> {
        let result = self.with_key_in_the_clear(operation);
        scrub_call_stack();
        result
    }

    /// [`Self::with_key`] without the stack wipe.
    fn with_key_in_the_clear<T>(
        &self,
        operation: impl FnOnce(&[u8]) -> Result<T, SealError>,
    ) -> Result<T, SealError> {
        let mut key = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if key.wiped {
            return Err(SealError::Backend {
                backend: BACKEND,
                step: "use the session key",
                detail: "it was wiped when the system failed to protect it again".to_owned(),
            });
        }
        unprotect(key.buffer.expose_mut())?;
        let mut clear = ReprotectOnUnwind { key: &mut key, reprotected: false };
        let result = operation(clear.key.buffer.expose());
        clear.reprotected = true;
        clear.key.reprotect()?;
        result
    }
}

impl ProtectedKey {
    /// Encrypts the buffer again, or wipes it when the system refuses: a key the system will
    /// not take back must not stay in the clear.
    fn reprotect(&mut self) -> Result<(), SealError> {
        protect(self.buffer.expose_mut()).inspect_err(|_| {
            self.buffer.expose_mut().zeroize();
            self.wiped = true;
        })
    }
}

/// A key decrypted for one operation. If the operation panics and unwinds (test and debug
/// builds; releases abort), the drop encrypts the key again, or wipes it, so the poisoned
/// lock does not guard a key in the clear.
struct ReprotectOnUnwind<'a> {
    key: &'a mut ProtectedKey,
    /// Set once the caller reprotects the key itself, and reports the outcome.
    reprotected: bool,
}

impl Drop for ReprotectOnUnwind<'_> {
    fn drop(&mut self) {
        if !self.reprotected {
            // Nobody is left to report a failure to; `reprotect` wipes the key on one.
            let _ = self.key.reprotect();
        }
    }
}

impl SessionKey for ProtectedSessionKey {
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

    /// One unprotect and one protect for the whole batch; [`ProtectedSessionKey::with_key`]
    /// wipes the stack the cipher used after it.
    fn seal_batch(&self, aad: &[u8], values: &[BatchValue<'_>]) -> Result<Vec<Vec<u8>>, SealError> {
        self.with_key(|key| aes256_gcm_seal_batch(BACKEND, key, aad, values))
    }
}

/// Encrypts `buffer` in place under the system's key of this process.
fn protect(buffer: &mut [u8]) -> Result<(), SealError> {
    let length = block_length(buffer)?;
    // SAFETY: `buffer` is a live, writable region of `length` bytes, a whole number of
    // blocks, which the call encrypts in place and does not keep.
    let done = unsafe {
        CryptProtectMemory(buffer.as_mut_ptr().cast(), length, CRYPTPROTECTMEMORY_SAME_PROCESS)
    };
    system_result(done, "protect the session key")
}

/// Decrypts what [`protect`] encrypted, in place.
fn unprotect(buffer: &mut [u8]) -> Result<(), SealError> {
    let length = block_length(buffer)?;
    // SAFETY: as in `protect`.
    let done = unsafe {
        CryptUnprotectMemory(buffer.as_mut_ptr().cast(), length, CRYPTPROTECTMEMORY_SAME_PROCESS)
    };
    system_result(done, "unprotect the session key")
}

/// The length of `buffer` as the calls take it, when it is whole blocks.
fn block_length(buffer: &[u8]) -> Result<u32, SealError> {
    u32::try_from(buffer.len())
        .ok()
        .filter(|length| length.is_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE))
        .ok_or_else(|| SealError::Backend {
            backend: BACKEND,
            step: "size the session key",
            detail: format!(
                "{} bytes, expected a multiple of {CRYPTPROTECTMEMORY_BLOCK_SIZE}",
                buffer.len()
            ),
        })
}

fn system_result(done: i32, step: &'static str) -> Result<(), SealError> {
    if done != 0 {
        return Ok(());
    }
    Err(SealError::Backend {
        backend: BACKEND,
        step,
        detail: std::io::Error::last_os_error().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use chaveiro_core::seal::SealingSession;

    use super::*;

    #[test]
    fn a_session_key_round_trips_and_is_not_in_the_clear_between_operations() {
        let session = SealingSession::with_sealer(&ProtectedMemorySealer).unwrap();
        assert_eq!(session.backend(), BACKEND);
        let sealed = session.seal(b"vault user key").unwrap();
        assert_eq!(sealed.unseal().unwrap().expose(), b"vault user key");

        // Run the cipher by hand on what the buffer holds between operations: it is not
        // the key that sealed the value.
        let key = ProtectedSessionKey::generate().unwrap();
        let sealed = key.seal(&[7; SEAL_NONCE_LEN], b"aad", b"payload").unwrap();
        let protected = key.state.lock().unwrap().buffer.expose().to_vec();
        assert!(
            aes256_gcm_open(BACKEND, 0, &protected, &[7; SEAL_NONCE_LEN], b"aad", &sealed).is_err(),
            "(buffer between operations): expected the key encrypted, not in the clear"
        );
        assert_eq!(key.open(&[7; SEAL_NONCE_LEN], b"aad", &sealed).unwrap().expose(), b"payload");
    }

    #[test]
    fn two_sessions_have_two_keys() {
        let first = SealingSession::with_sealer(&ProtectedMemorySealer).unwrap();
        let second = SealingSession::with_sealer(&ProtectedMemorySealer).unwrap();
        let sealed = first.seal(b"first's").unwrap();
        assert!(second.unseal(&sealed).is_err());
        drop(first);
        assert!(sealed.unseal().is_err(), "(after the session): expected no way to open");
    }

    #[test]
    fn a_buffer_of_part_of_a_block_is_refused_by_name() {
        let error = protect(&mut [0; 20]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(memory sealing, CryptProtectMemory): expected to size the session key | \
             received: 20 bytes, expected a multiple of 16"
        );
    }

    /// An operation that panics with the key in the clear leaves it encrypted again: the
    /// buffer is not the clear key, and the session still seals and opens.
    #[test]
    fn a_panicking_operation_leaves_the_key_protected() {
        let key = ProtectedSessionKey::generate().unwrap();
        let mut clear_key = Vec::new();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            key.with_key(|clear| -> Result<(), SealError> {
                clear_key = clear.to_vec();
                panic!("an operation that panics with the key in the clear");
            })
        }));
        assert!(unwound.is_err(), "(the operation): expected a panic | received: a return");
        assert_eq!(clear_key.len(), SESSION_KEY_LEN, "(the key the operation saw)");

        let state = key.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(!state.wiped, "(the key after the panic): expected protected | received: wiped");
        assert_ne!(
            state.buffer.expose(),
            clear_key.as_slice(),
            "(the buffer after the panic): expected the key encrypted | received: the clear key"
        );
        drop(state);
        let sealed = key.seal(&[1; SEAL_NONCE_LEN], b"aad", b"after").unwrap();
        assert_eq!(key.open(&[1; SEAL_NONCE_LEN], b"aad", &sealed).unwrap().expose(), b"after");
    }

    /// Where the system will not encrypt the key again on unwind, the guard wipes it.
    #[test]
    fn a_key_the_system_will_not_reprotect_is_wiped_on_unwind() {
        // A buffer of part of a block, which `protect` refuses, stands in for a refusal.
        let mut refused = ProtectedKey { buffer: SecretBytes::new(vec![0x5a; 20]), wiped: false };
        drop(ReprotectOnUnwind { key: &mut refused, reprotected: false });
        assert!(refused.wiped, "(a key protect refused): expected wiped | received: not wiped");
        assert_eq!(refused.buffer.expose(), [0; 20], "(its buffer): expected zeroes");
    }

    #[test]
    fn a_wiped_key_opens_nothing_and_says_why() {
        let key = ProtectedSessionKey {
            state: Mutex::new(ProtectedKey {
                buffer: SecretBytes::new(vec![0; SESSION_KEY_LEN]),
                wiped: true,
            }),
        };
        assert_eq!(
            key.seal(&[0; SEAL_NONCE_LEN], b"", b"x").unwrap_err().to_string(),
            "(memory sealing, CryptProtectMemory): expected to use the session key | received: \
             it was wiped when the system failed to protect it again"
        );
        let batch = [BatchValue { nonce: [0; SEAL_NONCE_LEN], plaintext: b"x" }];
        assert!(key.seal_batch(b"", &batch).is_err(), "(wiped key, batch): expected an error");
    }

    #[test]
    fn a_batch_seals_each_value_and_leaves_the_key_protected() {
        let key = ProtectedSessionKey::generate().unwrap();
        let values = [
            BatchValue { nonce: [1; SEAL_NONCE_LEN], plaintext: b"first" },
            BatchValue { nonce: [2; SEAL_NONCE_LEN], plaintext: b"second" },
        ];
        let sealed = key.seal_batch(b"aad", &values).unwrap();
        assert_eq!(sealed.len(), 2);
        for (sealed, value) in sealed.iter().zip(&values) {
            assert_eq!(key.open(&value.nonce, b"aad", sealed).unwrap().expose(), value.plaintext);
        }
        let protected = key.state.lock().unwrap().buffer.expose().to_vec();
        assert!(
            aes256_gcm_open(BACKEND, 0, &protected, &values[0].nonce, b"aad", &sealed[0]).is_err(),
            "(buffer after a batch): expected the key encrypted again, not in the clear"
        );

        let session = SealingSession::with_sealer(&ProtectedMemorySealer).unwrap();
        let sealed = session.seal_all(&[b"vault", b"entries"]).unwrap();
        assert_eq!(sealed[1].unseal().unwrap().expose(), b"entries");
    }
}
