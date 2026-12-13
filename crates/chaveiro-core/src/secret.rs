// SPDX-License-Identifier: GPL-3.0-or-later

//! Byte buffers for key material: wiped on drop, never printed, and pinned in RAM when the
//! platform layer registers a way to do it.

use std::fmt;
use std::sync::OnceLock;

use zeroize::Zeroize;

/// Pins and unpins memory so it is not written to swap or a crash dump.
///
/// `chaveiro-core` has no operating system code. The daemon registers an implementation
/// from the platform layer at startup with [`set_memory_guard`]; without one, buffers are
/// only wiped on drop.
pub trait MemoryGuard: Send + Sync {
    /// Pins the pages holding `region`. Failure is not fatal: the buffer still works and is
    /// still wiped, so the implementation reports it through its own logging.
    fn lock(&self, region: &[u8]);
    /// Releases what [`MemoryGuard::lock`] pinned. Called after the region was wiped.
    fn unlock(&self, region: &[u8]);
}

static MEMORY_GUARD: OnceLock<&'static dyn MemoryGuard> = OnceLock::new();

/// Registers the process-wide memory guard. Only the first call has an effect; it returns
/// false when a guard was already registered.
pub fn set_memory_guard(guard: &'static dyn MemoryGuard) -> bool {
    MEMORY_GUARD.set(guard).is_ok()
}

/// A secret byte buffer of fixed size.
///
/// The contents are wiped when the value is dropped, `Debug` prints only the length, and
/// the type is deliberately not `Clone`: every copy of a secret is one more place to wipe,
/// so a copy has to be asked for with [`SecretBytes::duplicate`].
pub struct SecretBytes {
    // A boxed slice never reallocates, so the bytes stay where the guard pinned them.
    bytes: Box<[u8]>,
}

impl SecretBytes {
    /// Takes ownership of `bytes`. The vector's spare capacity is dropped first, which may
    /// move the bytes; build the vector with its final capacity to avoid that.
    #[must_use]
    pub fn new(mut bytes: Vec<u8>) -> Self {
        let boxed = if bytes.len() == bytes.capacity() {
            bytes.into_boxed_slice()
        } else {
            // Shrinking can reallocate and leave the old allocation behind unwiped, so
            // copy into an exact allocation and wipe the original instead.
            let exact: Box<[u8]> = bytes.as_slice().into();
            bytes.zeroize();
            exact
        };
        if let Some(guard) = MEMORY_GUARD.get() {
            guard.lock(&boxed);
        }
        Self { bytes: boxed }
    }

    /// The secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }

    /// The secret bytes, to change in place: for a platform call that encrypts a buffer
    /// where it lies, such as `CryptProtectMemory`. The length is fixed.
    #[must_use]
    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Number of bytes held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// True when the buffer holds no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Makes a second, independently wiped copy.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::new(self.bytes.to_vec())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if let Some(guard) = MEMORY_GUARD.get() {
            guard.unlock(&self.bytes);
        }
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<{} bytes redacted>)", self.bytes.len())
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<String> for SecretBytes {
    fn from(text: String) -> Self {
        Self::new(text.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Records what the buffer asked the platform to pin, standing in for mlock.
    struct RecordingMemoryGuard {
        calls: Mutex<Vec<(&'static str, usize, bool)>>,
    }

    impl MemoryGuard for RecordingMemoryGuard {
        fn lock(&self, region: &[u8]) {
            self.calls.lock().unwrap().push(("lock", region.len(), false));
        }

        fn unlock(&self, region: &[u8]) {
            let wiped = region.iter().all(|byte| *byte == 0);
            self.calls.lock().unwrap().push(("unlock", region.len(), wiped));
        }
    }

    static GUARD: RecordingMemoryGuard = RecordingMemoryGuard { calls: Mutex::new(Vec::new()) };

    #[test]
    fn exposes_bytes_and_redacts_debug() {
        let secret = SecretBytes::from("hunter2".to_owned());
        assert_eq!(secret.expose(), b"hunter2");
        assert_eq!(secret.len(), 7);
        assert!(!secret.is_empty());
        assert_eq!(format!("{secret:?}"), "SecretBytes(<7 bytes redacted>)");
        assert!(SecretBytes::new(Vec::new()).is_empty());
    }

    #[test]
    fn spare_capacity_is_dropped_without_changing_contents() {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(b"key material");
        let secret = SecretBytes::new(bytes);
        assert_eq!(secret.expose(), b"key material");
    }

    #[test]
    fn expose_mut_changes_the_bytes_in_place() {
        let mut secret = SecretBytes::from(vec![1, 2, 3]);
        let before = secret.expose().as_ptr();
        secret.expose_mut().copy_from_slice(&[7, 8, 9]);
        assert_eq!(secret.expose(), [7, 8, 9]);
        assert_eq!(secret.expose().as_ptr(), before, "(buffer address): expected it unchanged");
    }

    #[test]
    fn duplicate_is_an_independent_copy() {
        let original = SecretBytes::from(vec![1, 2, 3]);
        let copy = original.duplicate();
        drop(original);
        assert_eq!(copy.expose(), [1, 2, 3]);
    }

    #[test]
    fn registered_guard_sees_a_lock_and_an_unlock_of_wiped_memory() {
        // The guard is process-wide and other tests in this binary create secrets too, so
        // this test looks only for its own distinctive length.
        const LENGTH: usize = 4099;
        assert!(set_memory_guard(&GUARD) || MEMORY_GUARD.get().is_some());
        drop(SecretBytes::new(vec![0xAB; LENGTH]));

        let calls = GUARD.calls.lock().unwrap();
        let mine: Vec<_> = calls.iter().filter(|(_, length, _)| *length == LENGTH).collect();
        assert_eq!(
            mine,
            [&("lock", LENGTH, false), &("unlock", LENGTH, true)],
            "expected lock then unlock of wiped bytes"
        );
    }
}
