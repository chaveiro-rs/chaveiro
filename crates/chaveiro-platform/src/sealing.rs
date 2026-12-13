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

#[cfg(windows)]
mod windows;

/// A value sealed and opened at detection. Not a secret.
const PROBE: &[u8] = b"chaveiro memory sealing probe";

/// The sealer of this system, after a seal and an open with it worked.
///
/// # Errors
/// Why there is none, in `expected | received` words: this system has no backend, or the
/// system refused it.
pub fn detect_memory_sealer() -> Result<&'static dyn MemorySealer, String> {
    match system_sealer() {
        Some(sealer) => probe(sealer).map(|()| sealer),
        None => Err(format!(
            "(memory sealing): expected a backend that keeps the session key out of the agent's \
             memory | received: none on {} yet",
            std::env::consts::OS
        )),
    }
}

/// The backend of this system, untried.
#[cfg(windows)]
fn system_sealer() -> Option<&'static dyn MemorySealer> {
    static SEALER: windows::ProtectedMemorySealer = windows::ProtectedMemorySealer;
    Some(&SEALER)
}

/// The backend of this system, untried: none here yet.
#[cfg(not(windows))]
fn system_sealer() -> Option<&'static dyn MemorySealer> {
    None
}

/// Seals [`PROBE`] with `sealer` and opens it again.
fn probe(sealer: &dyn MemorySealer) -> Result<(), String> {
    let session = SealingSession::with_sealer(sealer).map_err(|error| error.to_string())?;
    let opened = session.seal(PROBE).and_then(|sealed| sealed.unseal());
    match opened {
        Ok(opened) if opened.expose() == PROBE => Ok(()),
        Ok(_) => Err(format!(
            "(memory sealing, {}): expected a sealed value to open to what was sealed | \
             received: other bytes",
            sealer.backend()
        )),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_core::seal::{InProcessSealer, SEAL_NONCE_LEN, SealError, SessionKey};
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
    }

    impl MemorySealer for GarblingSealer {
        fn backend(&self) -> &'static str {
            "garbling"
        }

        fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
            Ok(Box::new(GarblingKey))
        }
    }

    #[test]
    fn the_probe_passes_a_working_sealer_and_names_a_broken_one() {
        assert_eq!(probe(&InProcessSealer), Ok(()));
        assert_eq!(
            probe(&GarblingSealer).unwrap_err(),
            "(memory sealing, garbling): expected a sealed value to open to what was sealed | \
             received: other bytes"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_detects_crypt_protect_memory_with_a_real_seal_and_open() {
        let sealer = detect_memory_sealer().unwrap();
        assert_eq!(sealer.backend(), "CryptProtectMemory");
        let session = SealingSession::with_sealer(sealer).unwrap();
        assert_eq!(session.seal(b"x").unwrap().unseal().unwrap().expose(), b"x");
    }

    #[cfg(not(windows))]
    #[test]
    fn a_system_without_a_backend_says_so() {
        let reason = detect_memory_sealer().map(|sealer| sealer.backend()).unwrap_err();
        assert!(
            reason.starts_with(
                "(memory sealing): expected a backend that keeps the session key out of the \
                 agent's memory | received: none on "
            ),
            "received: {reason}"
        );
    }
}
