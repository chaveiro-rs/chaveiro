// SPDX-License-Identifier: GPL-3.0-or-later

//! The [`MemorySealer`] of this system: where the key that seals the secrets of an unlocked
//! vault and of a retained SSH key lives.
//!
//! The daemon calls [`detect_memory_sealer`] once at startup and registers what it returns
//! with [`chaveiro_core::seal::set_memory_sealer`]. Detection is a real seal and open of a
//! test value, so a backend the system refuses (a policy, a sandbox) is found before a vault
//! unlocks. Without one, sessions keep their keys in the process's pinned memory, and the
//! daemon says so in its status.

use chaveiro_core::seal::{MemorySealer, SealingSession};

#[cfg(target_os = "linux")]
mod linux;
// The enclave logic builds everywhere, so its tests with a fake enclave run on every CI
// system; only its `system` module, the real enclave, is macOS's.
#[cfg(any(target_os = "macos", test))]
mod secure_enclave;
#[cfg(windows)]
mod windows;

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use linux::refuse_af_alg_sockets;

/// A value sealed and opened at detection. Not a secret.
const PROBE: &[u8] = b"chaveiro memory sealing probe";

/// The length of a second, longer value sealed and opened at detection: longer than a
/// backend that bounds its requests takes in one (AF_ALG), so its parts are tried too.
const LONG_PROBE_LEN: usize = 64 * 1024 + 1;

/// The sealer of this system, after a seal and an open with it worked.
///
/// # Errors
/// Why there is none: this system has no backend yet (a short phrase, which the agent puts
/// after "only pinned, not sealed:"), or the backend failed its seal and open, in
/// `expected | received` words.
pub fn detect_memory_sealer() -> Result<&'static dyn MemorySealer, String> {
    detect(system_sealer())
}

/// `sealer` if it seals and opens, else why not; [`detect_memory_sealer`] with the
/// system's backend.
fn detect(sealer: Option<&'static dyn MemorySealer>) -> Result<&'static dyn MemorySealer, String> {
    match sealer {
        Some(sealer) => probe(sealer).map(|()| sealer),
        None => Err(format!("no backend on {} yet", std::env::consts::OS)),
    }
}

/// The backend of this system, untried.
#[cfg(windows)]
fn system_sealer() -> Option<&'static dyn MemorySealer> {
    static SEALER: windows::ProtectedMemorySealer = windows::ProtectedMemorySealer;
    Some(&SEALER)
}

/// The backend of this system, untried.
#[cfg(target_os = "linux")]
fn system_sealer() -> Option<&'static dyn MemorySealer> {
    static SEALER: linux::AfAlgSealer = linux::AfAlgSealer;
    Some(&SEALER)
}

/// The backend of this system, untried.
#[cfg(target_os = "macos")]
fn system_sealer() -> Option<&'static dyn MemorySealer> {
    static SEALER: secure_enclave::EnclaveSealer<secure_enclave::SystemSecureEnclave> =
        secure_enclave::EnclaveSealer { enclave: secure_enclave::SystemSecureEnclave };
    Some(&SEALER)
}

/// The backend of this system, untried: none here yet.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn system_sealer() -> Option<&'static dyn MemorySealer> {
    None
}

/// Seals [`PROBE`] and a value of [`LONG_PROBE_LEN`] bytes with `sealer`, one at a time and
/// as a batch, and opens them again.
fn probe(sealer: &dyn MemorySealer) -> Result<(), String> {
    let session = SealingSession::with_sealer(sealer).map_err(|error| error.to_string())?;
    let long_probe = vec![0xa5; LONG_PROBE_LEN];
    let values: [&[u8]; 2] = [PROBE, &long_probe];
    let mut sealed = Vec::with_capacity(2 * values.len());
    for value in values {
        sealed.push(session.seal(value).map_err(|error| error.to_string())?);
    }
    sealed.extend(session.seal_all(&values).map_err(|error| error.to_string())?);
    // The values one at a time, then the same values as a batch.
    for (value, sealed) in values.iter().cycle().zip(&sealed) {
        match sealed.unseal() {
            Ok(opened) if opened.expose() == *value => {}
            Ok(_) => {
                return Err(format!(
                    "(memory sealing, {}): expected a sealed value of {} bytes to open to what \
                     was sealed | received: other bytes",
                    sealer.backend(),
                    value.len()
                ));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chaveiro_core::seal::{BatchValue, InProcessSealer, SEAL_NONCE_LEN, SealError, SessionKey};
    use chaveiro_core::secret::SecretBytes;

    use super::*;

    /// A sealer whose keys open everything to the same wrong bytes, as a broken backend
    /// would.
    struct GarblingSealer;

    struct GarblingKey;

    impl SessionKey for GarblingKey {
        fn seal(
            &self,
            _nonce: &[u8; SEAL_NONCE_LEN],
            _aad: &[u8],
            plaintext: &[u8],
        ) -> Result<Vec<u8>, SealError> {
            Ok(vec![0; plaintext.len() + 16])
        }

        fn open(
            &self,
            _nonce: &[u8; SEAL_NONCE_LEN],
            _aad: &[u8],
            sealed: &[u8],
        ) -> Result<SecretBytes, SealError> {
            Ok(SecretBytes::new(vec![0; sealed.len().saturating_sub(16)]))
        }

        fn seal_batch(
            &self,
            aad: &[u8],
            values: &[BatchValue<'_>],
        ) -> Result<Vec<Vec<u8>>, SealError> {
            values.iter().map(|value| self.seal(&value.nonce, aad, value.plaintext)).collect()
        }
    }

    impl MemorySealer for GarblingSealer {
        fn backend(&self) -> &'static str {
            "garbling"
        }

        fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
            Ok(Box::new(GarblingKey))
        }
    }

    /// A sealer whose single seals work and whose batches seal zeros in place of the
    /// values, as a backend broken in its batch path alone would.
    struct BatchGarblingSealer;

    struct BatchGarblingKey {
        inner: Box<dyn SessionKey>,
    }

    impl SessionKey for BatchGarblingKey {
        fn seal(
            &self,
            nonce: &[u8; SEAL_NONCE_LEN],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<Vec<u8>, SealError> {
            self.inner.seal(nonce, aad, plaintext)
        }

        fn open(
            &self,
            nonce: &[u8; SEAL_NONCE_LEN],
            aad: &[u8],
            sealed: &[u8],
        ) -> Result<SecretBytes, SealError> {
            self.inner.open(nonce, aad, sealed)
        }

        fn seal_batch(
            &self,
            aad: &[u8],
            values: &[BatchValue<'_>],
        ) -> Result<Vec<Vec<u8>>, SealError> {
            values
                .iter()
                .map(|value| self.inner.seal(&value.nonce, aad, &vec![0; value.plaintext.len()]))
                .collect()
        }
    }

    impl MemorySealer for BatchGarblingSealer {
        fn backend(&self) -> &'static str {
            "batch-garbling"
        }

        fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
            Ok(Box::new(BatchGarblingKey { inner: InProcessSealer.session_key()? }))
        }
    }

    #[test]
    fn the_probe_passes_a_working_sealer_and_names_a_broken_one() {
        assert_eq!(probe(&InProcessSealer), Ok(()));
        assert_eq!(
            probe(&GarblingSealer).unwrap_err(),
            "(memory sealing, garbling): expected a sealed value of 29 bytes to open to what \
             was sealed | received: other bytes"
        );
        assert_eq!(
            probe(&BatchGarblingSealer).unwrap_err(),
            "(memory sealing, batch-garbling): expected a sealed value of 29 bytes to open to \
             what was sealed | received: other bytes",
            "(a sealer broken in its batches alone): expected the probe to find it"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_detects_af_alg_with_a_real_seal_and_open_or_says_why_not() {
        match detect_memory_sealer() {
            Ok(sealer) => assert_eq!(sealer.backend(), "AF_ALG"),
            Err(reason) => {
                assert!(
                    std::env::var_os("CHAVEIRO_TEST_AF_ALG").is_none(),
                    "(CHAVEIRO_TEST_AF_ALG set): expected AF_ALG detected | received: {reason}"
                );
                assert!(
                    reason.starts_with("(memory sealing, AF_ALG): expected to "),
                    "(fallback reason): expected the AF_ALG step that failed | received: {reason}"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_detects_crypt_protect_memory_with_a_real_seal_and_open() {
        let sealer = detect_memory_sealer().unwrap();
        assert_eq!(sealer.backend(), "CryptProtectMemory");
        let session = SealingSession::with_sealer(sealer).unwrap();
        assert_eq!(session.seal(b"x").unwrap().unseal().unwrap().expose(), b"x");
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    #[test]
    fn a_system_without_a_backend_says_so() {
        let reason = detect_memory_sealer().map(|sealer| sealer.backend()).unwrap_err();
        assert_eq!(reason, format!("no backend on {} yet", std::env::consts::OS));
    }
}
