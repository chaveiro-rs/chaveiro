// SPDX-License-Identifier: GPL-3.0-or-later

//! Where login tokens live between runs, and the clock that decides when they expire.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

/// Why the token store failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenStoreError {
    /// What the store said, without the stored value.
    pub detail: String,
}

impl fmt::Display for TokenStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "(token store): expected the store to answer | received: {}", self.detail)
    }
}

impl std::error::Error for TokenStoreError {}

/// Secret storage for tokens: the OS keyring in the daemon, memory in tests.
///
/// One store serves one account; the account picks the entry names. Values are opaque
/// bytes. The master password and keys derived from it never go here.
pub trait TokenStore: Send + Sync {
    /// The value stored under `name`, if any.
    ///
    /// # Errors
    /// When the store cannot be read.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError>;

    /// Stores `value` under `name`, replacing any previous value.
    ///
    /// # Errors
    /// When the store cannot be written.
    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError>;

    /// Removes `name`; removing a missing entry is not an error.
    ///
    /// # Errors
    /// When the store cannot be written.
    fn delete(&self, name: &str) -> Result<(), TokenStoreError>;
}

/// A [`TokenStore`] in memory, wiped on drop. For tests and for running without a keyring.
#[derive(Default)]
pub struct MemoryTokenStore {
    entries: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for MemoryTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names = self.names();
        names.sort();
        f.debug_struct("MemoryTokenStore").field("names", &names).finish()
    }
}

impl MemoryTokenStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The names of the stored entries.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.entries.lock().map(|entries| entries.keys().cloned().collect()).unwrap_or_default()
    }

    fn poisoned() -> TokenStoreError {
        TokenStoreError { detail: "a poisoned lock".into() }
    }
}

impl TokenStore for MemoryTokenStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
        let entries = self.entries.lock().map_err(|_| Self::poisoned())?;
        Ok(entries.get(name).map(|value| Zeroizing::new(value.to_vec())))
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        let mut entries = self.entries.lock().map_err(|_| Self::poisoned())?;
        entries.insert(name.to_owned(), Zeroizing::new(value.to_vec()));
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
        self.entries.lock().map_err(|_| Self::poisoned())?.remove(name);
        Ok(())
    }
}

/// A [`TokenStore`] over `inner` whose reads of chosen names fail, as Credential Manager
/// or a keyring can when the system is busy. Writes and deletes go through. For tests.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct FailingTokenStore<S> {
    inner: S,
    failing_reads: Mutex<Vec<String>>,
}

#[cfg(test)]
impl<S: TokenStore> FailingTokenStore<S> {
    /// `inner`, with every read of a name in `failing_reads` failing until
    /// [`FailingTokenStore::heal`].
    #[must_use]
    pub(crate) fn new(inner: S, failing_reads: &[&str]) -> Self {
        let names = failing_reads.iter().map(|&name| name.to_owned()).collect();
        Self { inner, failing_reads: Mutex::new(names) }
    }

    /// Lets every read through from now on.
    pub(crate) fn heal(&self) {
        self.failing_reads.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }
}

#[cfg(test)]
impl<S: TokenStore> TokenStore for FailingTokenStore<S> {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
        let failing = self.failing_reads.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if failing.iter().any(|failing| failing == name) {
            return Err(TokenStoreError { detail: format!("injected read failure of {name}") });
        }
        drop(failing);
        self.inner.get(name)
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        self.inner.set(name, value)
    }

    fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
        self.inner.delete(name)
    }
}

impl<T: TokenStore + ?Sized> TokenStore for &T {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
        (**self).get(name)
    }
    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        (**self).set(name, value)
    }
    fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
        (**self).delete(name)
    }
}

/// The current time, as seconds since the Unix epoch.
pub trait Clock: Send + Sync {
    /// Now.
    fn now_unix(&self) -> u64;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
    }
}

/// A clock that moves only when told. For tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct ManualClock {
    now: AtomicU64,
}

#[cfg(test)]
impl ManualClock {
    /// A clock at `unix_seconds`.
    #[must_use]
    pub(crate) fn new(unix_seconds: u64) -> Self {
        Self { now: AtomicU64::new(unix_seconds) }
    }

    /// Moves the clock forward by `seconds`.
    pub(crate) fn advance(&self, seconds: u64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }
}

#[cfg(test)]
impl Clock for ManualClock {
    fn now_unix(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

impl<T: Clock + ?Sized> Clock for &T {
    fn now_unix(&self) -> u64 {
        (**self).now_unix()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_sets_gets_and_deletes() {
        let store = MemoryTokenStore::new();
        assert_eq!(store.get("a").unwrap(), None);
        store.set("a", b"one").unwrap();
        store.set("a", b"two").unwrap();
        assert_eq!(store.get("a").unwrap().unwrap().as_slice(), b"two");
        assert_eq!(format!("{store:?}"), "MemoryTokenStore { names: [\"a\"] }");
        store.delete("a").unwrap();
        store.delete("a").unwrap();
        assert!(store.names().is_empty());
        assert_eq!(
            TokenStoreError { detail: "locked".into() }.to_string(),
            "(token store): expected the store to answer | received: locked"
        );
    }

    #[test]
    fn failing_store_fails_the_chosen_reads_until_healed() {
        let store = FailingTokenStore::new(MemoryTokenStore::new(), &["api-key"]);
        store.set("api-key", b"key").unwrap();
        store.set("session", b"session").unwrap();
        assert_eq!(
            store.get("api-key").unwrap_err().detail,
            "injected read failure of api-key",
            "(read of a failing name): expected the injected error"
        );
        assert_eq!(store.get("session").unwrap().unwrap().as_slice(), b"session");
        store.heal();
        assert_eq!(store.get("api-key").unwrap().unwrap().as_slice(), b"key");
        store.delete("api-key").unwrap();
        assert_eq!(store.get("api-key").unwrap(), None);
    }

    #[test]
    fn clocks_tell_the_time() {
        let clock = ManualClock::new(100);
        clock.advance(5);
        fn read(clock: impl Clock) -> u64 {
            clock.now_unix()
        }
        assert_eq!(read(&clock), 105);
        assert!(SystemClock.now_unix() > 1_700_000_000);
    }
}
