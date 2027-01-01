// SPDX-License-Identifier: GPL-3.0-or-later

//! A store that moves entries out of an older one as they are first used.

use std::collections::HashSet;
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chaveiro_core::secret::SecretBytes;

use super::CredentialStore;

/// A store a migration can move entries into without overwriting one that is there.
pub(super) trait MigrationTarget: CredentialStore {
    /// Stores `secret` under `name` unless an entry already exists. Returns false, and
    /// changes nothing, when there is one: another writer got there first, and its value is
    /// the newer one.
    ///
    /// # Errors
    ///
    /// As [`CredentialStore::set`].
    fn add_if_absent(&self, name: &str, secret: &[u8]) -> io::Result<bool>;
}

/// A `current` store backed by a `legacy` one: macOS kept its secrets as files before the
/// Keychain, and a token a user logged in with must survive the upgrade.
///
/// An entry moves on its first `get` that finds nothing in `current`: it is added to
/// `current` without overwriting, read back and compared, and only then removed from
/// `legacy`. Any step that fails leaves the legacy entry in place and returns an error
/// naming the entry, so the secret is never held by neither store. A read that finds the
/// entry in `current` already tries once per process to remove a legacy entry a failed
/// migration left behind. `set` and `delete` clear the legacy entry too, or a deleted token
/// would come back from the old file; `delete` removes the legacy entry first, for the
/// same reason.
///
/// One lock is held for the whole of each `get`, `set` and `delete`, so within this
/// process a migration cannot interleave with a write or a delete: a `get` that read the
/// old file before a `delete` would otherwise write it back afterwards. Between processes
/// only the add-only write protects a newer token; the agent is the one writer of
/// credentials, so two processes do not normally race.
///
/// When an entry is in both stores, `current` wins by default: the legacy copy is a leftover
/// of a migration that did not finish. On macOS, `legacy_wins_conflicts` sets
/// [`legacy_wins`](Self::legacy_wins) to reverse that for a legacy store that an older
/// program keeps writing to. The method is not linked: Linux builds leave it out.
#[derive(Debug)]
pub(super) struct MigratingStore<Current, Legacy> {
    current: Current,
    legacy: Legacy,
    /// Whether an entry in both stores is the legacy one's: see `legacy_wins_conflicts`.
    legacy_wins: bool,
    /// Names whose legacy entry this process has already dealt with, so a read removes
    /// a leftover file once and not on every call. The lock around it is the one that
    /// serializes the operations.
    swept: Mutex<HashSet<String>>,
}

impl<Current: MigrationTarget, Legacy: CredentialStore> MigratingStore<Current, Legacy> {
    pub(super) fn new(current: Current, legacy: Legacy) -> Self {
        Self { current, legacy, legacy_wins: false, swept: Mutex::default() }
    }

    /// Makes the legacy entry the newer one when both stores hold a name.
    ///
    /// For a legacy store that a program without access to `current` still writes to: a
    /// build that cannot use the data protection keychain logs in and out in the login
    /// keychain, after an entitled build moved the items out of it. Whatever is in the legacy
    /// store then was written after the move, so the first read of a name in a process
    /// replaces the `current` copy with it, read back, and only then removes the legacy
    /// entry. A failed step keeps the legacy entry, returns the error and is tried again on
    /// the next read: the stale `current` copy is never served meanwhile.
    // Only the Keychain layers on macOS use it; Linux builds this module for the Secret Service.
    #[cfg(any(target_os = "macos", test))]
    pub(super) fn legacy_wins_conflicts(mut self) -> Self {
        self.legacy_wins = true;
        self
    }

    /// Takes the lock that serializes operations. A panic while it was held cannot leave
    /// the names inconsistent, so a poisoned lock is still usable.
    fn serialize(&self) -> MutexGuard<'_, HashSet<String>> {
        self.swept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Moves `secret`, the legacy entry `name`, into `current` and returns what `current`
    /// holds afterwards: `secret`, or a newer value another writer stored first.
    fn migrate(&self, name: &str, secret: &SecretBytes) -> io::Result<SecretBytes> {
        let added = self
            .current
            .add_if_absent(name, secret.expose())
            .map_err(|error| migration_error(name, "write", &error))?;
        let stored =
            self.current.get(name).map_err(|error| migration_error(name, "read back", &error))?;
        let stored = match stored {
            Some(stored) if !added || stored.expose() == secret.expose() => stored,
            Some(stored) => {
                return Err(io::Error::other(format!(
                    "(credential migration of {name}): expected the {} bytes written to read \
                     back | received: {} other bytes; the old entry is kept",
                    secret.len(),
                    stored.len()
                )));
            }
            None => {
                return Err(io::Error::other(format!(
                    "(credential migration of {name}): expected the {} bytes written to read \
                     back | received: no entry; the old entry is kept",
                    secret.len()
                )));
            }
        };
        self.legacy
            .delete(name)
            .map_err(|error| migration_error(name, "remove the old entry", &error))?;
        Ok(stored)
    }

    /// Makes `newer`, the legacy entry `name`, the entry of `current` that `held` is, and
    /// returns what `current` holds afterwards.
    fn replace_with_legacy(
        &self,
        name: &str,
        held: SecretBytes,
        newer: &SecretBytes,
    ) -> io::Result<SecretBytes> {
        let stored = if held.expose() == newer.expose() {
            // Both stores agree: only the legacy copy is left to remove.
            held
        } else {
            self.current
                .set(name, newer.expose())
                .map_err(|error| replacement_error(name, "write the newer entry", &error))?;
            let read_back = self
                .current
                .get(name)
                .map_err(|error| replacement_error(name, "read back", &error))?;
            match read_back {
                Some(read_back) if read_back.expose() == newer.expose() => read_back,
                other => {
                    return Err(io::Error::other(format!(
                        "(credential replacement of {name}): expected the {} bytes written to \
                         read back | received: {}; the newer entry is kept",
                        newer.len(),
                        other.map_or("no entry".to_owned(), |other| format!(
                            "{} other bytes",
                            other.len()
                        ))
                    )));
                }
            }
        };
        self.legacy
            .delete(name)
            .map_err(|error| replacement_error(name, "remove the old entry", &error))?;
        Ok(stored)
    }
}

/// An error for the `step` of replacing `name` with the legacy entry that failed with
/// `cause`, of the same kind.
fn replacement_error(name: &str, step: &str, cause: &io::Error) -> io::Error {
    io::Error::new(
        cause.kind(),
        format!(
            "(credential replacement of {name}): expected to {step} | received: {cause}; the \
             newer entry is kept"
        ),
    )
}

/// An error for the `step` of moving `name` that failed with `cause`, of the same kind.
fn migration_error(name: &str, step: &str, cause: &io::Error) -> io::Error {
    io::Error::new(
        cause.kind(),
        format!(
            "(credential migration of {name}): expected to {step} | received: {cause}; the old \
             entry is kept"
        ),
    )
}

impl<Current: MigrationTarget, Legacy: CredentialStore> CredentialStore
    for MigratingStore<Current, Legacy>
{
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        let mut swept = self.serialize();
        if let Some(secret) = self.current.get(name)? {
            if self.legacy_wins {
                if swept.contains(name) {
                    return Ok(Some(secret));
                }
                let newer = self
                    .legacy
                    .get(name)
                    .map_err(|error| replacement_error(name, "read the newer entry", &error))?;
                let secret = match newer {
                    Some(newer) => self.replace_with_legacy(name, secret, &newer)?,
                    None => secret,
                };
                // Only a read that got through is final; a failure above is tried again.
                swept.insert(name.to_owned());
                return Ok(Some(secret));
            }
            // A migration whose last step, removing the file, failed leaves this read
            // serving the Keychain copy next to a plaintext one. The first read of a name
            // in this process tries once more to remove it.
            if swept.insert(name.to_owned()) {
                self.legacy
                    .delete(name)
                    .map_err(|error| migration_error(name, "remove the old entry", &error))?;
            }
            return Ok(Some(secret));
        }
        let Some(old) = self
            .legacy
            .get(name)
            .map_err(|error| migration_error(name, "read the old entry", &error))?
        else {
            return Ok(None);
        };
        let stored = self.migrate(name, &old)?;
        // The file is gone: nothing left to sweep for this name.
        swept.insert(name.to_owned());
        Ok(Some(stored))
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        let _serialized = self.serialize();
        self.current.set(name, secret)?;
        // The new secret is stored. An old file left behind would hold a stale token.
        self.legacy.delete(name).map(|_| ()).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "(credential {name}): expected the old entry removed after the write | \
                     received: {error}"
                ),
            )
        })
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        let _serialized = self.serialize();
        // The old file first: were the Keychain item gone and the file left, the next `get`
        // would migrate the file back and the deleted secret would be live again.
        let removed_legacy = self.legacy.delete(name)?;
        let removed = self.current.delete(name)?;
        Ok(removed || removed_legacy)
    }
}

// Visible to the sibling modules that build on a `MigratingStore`, so they test against the
// same in-memory fake.
#[cfg(test)]
pub(super) mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::credentials::file::FileCredentialStore;
    use crate::credentials::tests::{check_invalid_names_are_refused, check_store_contract};
    use crate::scratch_directory::ScratchDirectory;

    #[derive(Default)]
    struct MemoryState {
        entries: Mutex<HashMap<String, Vec<u8>>>,
        /// `set` reports success and stores nothing.
        forget_writes: AtomicBool,
        /// `set` stores five other bytes in place of the secret.
        corrupt_writes: AtomicBool,
        fail_writes: AtomicBool,
        fail_deletes: AtomicBool,
        /// Runs once, in the next `get` that finds an entry, after the value was read and
        /// before `get` returns it: what another writer does in that window.
        after_get: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl std::fmt::Debug for MemoryState {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("MemoryState")
        }
    }

    /// An in-memory store whose state the test keeps a handle to.
    #[derive(Clone, Default, Debug)]
    pub(in crate::credentials) struct MemoryStore(Arc<MemoryState>);

    impl MemoryStore {
        pub(in crate::credentials) fn holds(&self, name: &str) -> bool {
            self.0.entries.lock().unwrap().contains_key(name)
        }

        /// Makes every later write fail, as a keychain that refuses the app does.
        pub(in crate::credentials) fn fail_writes(&self) {
            self.0.fail_writes.store(true, Ordering::Relaxed);
        }
    }

    impl MemoryStore {
        /// A write that replaces an entry when `replace`, and otherwise leaves an existing
        /// one alone and returns false.
        fn store(&self, name: &str, secret: &[u8], replace: bool) -> io::Result<bool> {
            crate::credentials::validate_name(name)?;
            crate::credentials::validate_secret_length(secret)?;
            if self.0.fail_writes.load(Ordering::Relaxed) {
                return Err(io::Error::other("(fake store): injected write failure"));
            }
            let mut entries = self.0.entries.lock().unwrap();
            if !replace && entries.contains_key(name) {
                return Ok(false);
            }
            if self.0.corrupt_writes.load(Ordering::Relaxed) {
                entries.insert(name.to_owned(), b"other".to_vec());
            } else if !self.0.forget_writes.load(Ordering::Relaxed) {
                entries.insert(name.to_owned(), secret.to_vec());
            }
            Ok(true)
        }
    }

    impl MigrationTarget for MemoryStore {
        fn add_if_absent(&self, name: &str, secret: &[u8]) -> io::Result<bool> {
            self.store(name, secret, false)
        }
    }

    impl CredentialStore for MemoryStore {
        fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
            crate::credentials::validate_name(name)?;
            let value = self.0.entries.lock().unwrap().get(name).cloned();
            if value.is_some() {
                let hook = self.0.after_get.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook();
                }
            }
            Ok(value.map(SecretBytes::new))
        }

        fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
            self.store(name, secret, true).map(|_| ())
        }

        fn delete(&self, name: &str) -> io::Result<bool> {
            crate::credentials::validate_name(name)?;
            if self.0.fail_deletes.load(Ordering::Relaxed) {
                return Err(io::Error::other("(fake store): injected delete failure"));
            }
            Ok(self.0.entries.lock().unwrap().remove(name).is_some())
        }
    }

    fn pair() -> (MemoryStore, MemoryStore, MigratingStore<MemoryStore, MemoryStore>) {
        let (current, legacy) = (MemoryStore::default(), MemoryStore::default());
        let store = MigratingStore::new(current.clone(), legacy.clone());
        (current, legacy, store)
    }

    #[test]
    fn a_migrating_store_meets_the_store_contract() {
        let (_, _, store) = pair();
        check_store_contract(&store, "");
        check_invalid_names_are_refused(&store);
    }

    #[test]
    fn a_legacy_entry_moves_on_first_read() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"old token");
        assert!(current.holds("api-key"), "(current): expected the entry written");
        assert!(!legacy.holds("api-key"), "(legacy): expected the entry removed");
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"old token");
    }

    #[test]
    fn an_entry_in_both_stores_reads_from_the_current_one() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"stale").unwrap();
        current.set("api-key", b"fresh").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"fresh");
    }

    /// Regression: the secret went through a plain vector on its way out, which a failed
    /// removal of the legacy entry freed without a wipe.
    #[test]
    fn a_secret_both_stores_agree_on_is_returned_without_a_copy() {
        let store = MigratingStore::new(MemoryStore::default(), MemoryStore::default());
        let held = SecretBytes::new(b"token".to_vec());
        let address = held.expose().as_ptr();
        let newer = held.duplicate();

        let returned = store.replace_with_legacy("api-key", held, &newer).unwrap();

        assert_eq!(returned.expose(), b"token");
        assert_eq!(
            returned.expose().as_ptr(),
            address,
            "(returned secret): expected the buffer that was passed in | received: another one"
        );
    }

    #[test]
    fn a_legacy_entry_that_wins_conflicts_replaces_the_current_one_and_is_removed() {
        let (current, legacy) = (MemoryStore::default(), MemoryStore::default());
        let store = MigratingStore::new(current.clone(), legacy.clone()).legacy_wins_conflicts();
        current.set("api-key", b"stale").unwrap();
        legacy.set("api-key", b"newer").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"newer");
        assert!(!legacy.holds("api-key"), "(legacy): expected the entry removed");
        // The replacement is final: the next read is served by `current` alone.
        assert_eq!(current.get("api-key").unwrap().unwrap().expose(), b"newer");
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"newer");
    }

    #[test]
    fn equal_copies_leave_one_and_a_current_entry_alone_is_kept() {
        let (current, legacy) = (MemoryStore::default(), MemoryStore::default());
        let store = MigratingStore::new(current.clone(), legacy.clone()).legacy_wins_conflicts();
        current.set("same", b"value").unwrap();
        legacy.set("same", b"value").unwrap();
        current.set("alone", b"only").unwrap();
        assert_eq!(store.get("same").unwrap().unwrap().expose(), b"value");
        assert!(!legacy.holds("same"), "(legacy): expected the duplicate removed");
        assert_eq!(store.get("alone").unwrap().unwrap().expose(), b"only");
        assert!(current.holds("alone"), "(current): expected the lone entry kept");
    }

    #[test]
    fn a_missing_entry_is_none_in_both() {
        let (_, _, store) = pair();
        assert!(store.get("api-key").unwrap().is_none());
    }

    #[test]
    fn a_failed_write_keeps_the_old_entry_and_names_it() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        current.0.fail_writes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(credential migration of api-key): expected to write | received: (fake store): \
             injected write failure; the old entry is kept"
        );
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_write_that_does_not_read_back_keeps_the_old_entry() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        current.0.forget_writes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(credential migration of api-key): expected the 9 bytes written to read back | \
             received: no entry; the old entry is kept"
        );
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_write_that_reads_back_other_bytes_keeps_the_old_entry() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        current.0.corrupt_writes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert!(
            error.to_string().ends_with("received: 5 other bytes; the old entry is kept"),
            "(error): expected the length found | received: {error}"
        );
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_legacy_entry_that_cannot_be_removed_is_an_error_naming_it() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(credential migration of api-key): expected to remove the old entry | received:"
            ),
            "(error): expected the entry and the step | received: {error}"
        );
        assert!(current.holds("api-key"), "(current): expected the verified copy kept");
        assert!(legacy.holds("api-key"));

        // The next read finds the Keychain copy; it must still retry removing the file.
        legacy.0.fail_deletes.store(false, Ordering::Relaxed);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"old token");
        assert!(
            !legacy.holds("api-key"),
            "(legacy after the retry): expected the plaintext entry removed"
        );
    }

    #[test]
    fn a_legacy_entry_that_still_cannot_be_removed_is_reported_once_per_process() {
        let (current, legacy, store) = pair();
        current.set("api-key", b"kept").unwrap();
        legacy.set("api-key", b"old token").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(credential migration of api-key): expected to remove the old entry | received:"
            ),
            "(first read): expected the entry and the step | received: {error}"
        );
        // Tried once for this name: later reads serve the Keychain copy.
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_name_without_a_legacy_entry_is_not_swept_again() {
        let (current, legacy, store) = pair();
        current.set("api-key", b"kept").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
        // A file that appears later is not this process's to remove on every read.
        legacy.set("api-key", b"late").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
    }

    #[test]
    fn an_unreadable_legacy_entry_is_an_error_naming_it() {
        let state = ScratchDirectory::new("migrating-unreadable");
        let legacy = FileCredentialStore::new(state.path());
        // A directory in place of the file is refused by the file store.
        std::fs::create_dir_all(state.path().join("credentials").join("api-key")).unwrap();
        let store = MigratingStore::new(MemoryStore::default(), legacy);
        let error = store.get("api-key").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
        assert!(
            error.to_string().starts_with(
                "(credential migration of api-key): expected to read the old entry | received:"
            ),
            "(error): expected the entry and the step | received: {error}"
        );
    }

    #[test]
    fn a_file_entry_moves_and_its_file_is_removed() {
        let state = ScratchDirectory::new("migrating-file");
        let legacy = FileCredentialStore::new(state.path());
        legacy.set("api-key", b"from a file").unwrap();
        let current = MemoryStore::default();
        let store = MigratingStore::new(current.clone(), legacy);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"from a file");
        assert!(current.holds("api-key"));
        assert!(
            !state.path().join("credentials").join("api-key").exists(),
            "(old file): expected it removed after the move"
        );
    }

    #[test]
    fn set_removes_a_legacy_entry_so_it_cannot_return() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old").unwrap();
        store.set("api-key", b"new").unwrap();
        assert!(!legacy.holds("api-key"), "(legacy): expected it removed by set");
        assert_eq!(current.get("api-key").unwrap().unwrap().expose(), b"new");
    }

    #[test]
    fn a_failed_legacy_removal_after_set_names_the_entry() {
        let (_, legacy, store) = pair();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.set("api-key", b"new").unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(credential api-key): expected the old entry removed after the write | received:"
            ),
            "(error): expected the entry | received: {error}"
        );
    }

    /// A delete that cannot remove the old file must leave the Keychain item alone: with the
    /// item gone and the file left, the next `get` migrates the file back and a logged-out
    /// token is live again.
    #[test]
    fn a_failed_delete_does_not_bring_the_old_entry_back() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old file").unwrap();
        current.set("api-key", b"in the keychain").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.delete("api-key").unwrap_err();
        assert!(
            error.to_string().contains("injected delete failure"),
            "(delete): expected the legacy failure | received: {error}"
        );
        legacy.0.fail_deletes.store(false, Ordering::Relaxed);
        let after = store.get("api-key").unwrap().map(|secret| secret.expose().to_vec());
        assert_eq!(
            after.as_deref(),
            Some(&b"in the keychain"[..]),
            "(get after a failed delete): expected the Keychain item, not the old file's value"
        );
    }

    /// Another process (or thread) sets a new token between this `get` reading the old file
    /// and writing the Keychain: the migration must not overwrite the newer token.
    #[test]
    fn a_migration_does_not_overwrite_a_token_written_meanwhile() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old file").unwrap();
        let (writer_current, writer_legacy) = (current.clone(), legacy.clone());
        *legacy.0.after_get.lock().unwrap() = Some(Box::new(move || {
            // What `set("api-key", "newer")` does in the other writer.
            writer_current.set("api-key", b"newer").unwrap();
            writer_legacy.delete("api-key").unwrap();
        }));
        let got = store.get("api-key").unwrap().map(|secret| secret.expose().to_vec());
        assert_eq!(
            got.as_deref(),
            Some(&b"newer"[..]),
            "(get during a concurrent set): expected the newer token"
        );
        assert_eq!(
            current.get("api-key").unwrap().unwrap().expose(),
            b"newer",
            "(Keychain after the race): expected the newer token, not the old file's"
        );
    }

    /// A `delete` on another thread lands while `get` holds the old file's value: the
    /// migration must not write that value back after the delete.
    #[test]
    fn a_delete_during_a_migration_is_not_undone() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old file").unwrap();
        let (started, start_signal) = mpsc::channel::<()>();
        let (finished, finish_signal) = mpsc::channel::<()>();
        // The reader waits this long for the deleter. With the store serialized, the
        // deleter cannot finish until the reader does, so the wait always runs out.
        *legacy.0.after_get.lock().unwrap() = Some(Box::new(move || {
            started.send(()).unwrap();
            let _ = finish_signal.recv_timeout(Duration::from_millis(300));
        }));
        std::thread::scope(|scope| {
            let deleter_store = &store;
            scope.spawn(move || {
                start_signal.recv().unwrap();
                deleter_store.delete("api-key").unwrap();
                let _ = finished.send(());
            });
            // May be the old file's value or None, depending on the order; either is fine.
            let _ = store.get("api-key").unwrap();
        });
        assert!(
            store.get("api-key").unwrap().is_none(),
            "(get after delete): expected None, the deleted token came back"
        );
        assert!(!current.holds("api-key") && !legacy.holds("api-key"));
    }

    #[test]
    fn delete_removes_both_copies() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old").unwrap();
        assert!(store.delete("api-key").unwrap(), "(delete of a legacy-only entry): expected true");
        assert!(store.get("api-key").unwrap().is_none(), "(get after delete): expected None");
        current.set("api-key", b"new").unwrap();
        legacy.set("api-key", b"old").unwrap();
        assert!(store.delete("api-key").unwrap());
        assert!(!current.holds("api-key") && !legacy.holds("api-key"));
        assert!(!store.delete("api-key").unwrap(), "(second delete): expected false");
    }
}
