// SPDX-License-Identifier: GPL-3.0-or-later

//! A small store for the few named secrets that must survive a restart, such as the API
//! key and the refresh token.
//!
//! On Windows the secrets go to Credential Manager (`CredentialManagerStore`), which
//! encrypts them with the user's logon credentials; on macOS to the Keychain
//! (`KeychainStore`: the data protection keychain for a binary with the keychain access
//! group entitlement, the login keychain for any other), with the files of earlier versions
//! and login keychain items moved over on first use. On Linux
//! they go to the default collection of the Secret Service (GNOME Keyring, KWallet,
//! KeePassXC) when a provider answers on the session bus and the collection can be used
//! without a prompt, with the files moved over the same way. Where none does (no session
//! bus, no provider, a collection that is locked and needs a prompt, a test run) they are
//! files only the user can read ([`FileCredentialStore`]).
//!
//! Only the daemon writes credentials; the CLI and the GUI go through it. Credential
//! Manager loses writes and deletes when several processes change it at once, which two
//! daemons with directories of their own, or a test run beside the user's daemon, still
//! do: `CredentialManagerStore` holds a per-user named mutex around every change and reads
//! each change back before it returns.
//!
//! Names are `[a-z0-9._-]+`, at most [`MAX_NAME_LENGTH`] bytes and not starting with a
//! dot, so a name is always a plain file name. Secrets are at most [`MAX_SECRET_LENGTH`]
//! bytes, the Credential Manager limit, so a secret that fits one store fits the other.

use std::ffi::OsStr;
use std::io;
use std::path::Path;

use chaveiro_core::secret::SecretBytes;
use sha2::{Digest, Sha256};

use crate::paths::System;

// Crate-visible for the scratch directory its tests share with the configuration file's.
pub(crate) mod file;
#[cfg(target_os = "macos")]
mod keychain;
// Which Keychain the secrets go to and how the older places move into it; the system calls
// are in `keychain`, so every system tests the choice.
#[cfg(any(target_os = "macos", test))]
mod keychain_selection;
// Built everywhere under test: its logic has no system calls, so Linux and Windows run it.
#[cfg(any(
    target_os = "macos",
    test,
    all(unix, not(target_vendor = "apple"), not(target_os = "android"))
))]
mod migrating;
// The Secret Service logic is built under test everywhere, like `migrating`; only the D-Bus
// calls (`secret_service::bus`) need the desktop Unix systems that have `zbus`.
#[cfg(any(test, all(unix, not(target_vendor = "apple"), not(target_os = "android"))))]
mod secret_service;
#[cfg(windows)]
mod windows;

pub use file::FileCredentialStore;
#[cfg(target_os = "macos")]
pub use keychain::KeychainStore;
#[cfg(windows)]
pub use windows::CredentialManagerStore;

/// Longest accepted name, in bytes.
pub const MAX_NAME_LENGTH: usize = 64;

/// Largest accepted secret, in bytes: `CRED_MAX_CREDENTIAL_BLOB_SIZE` on Windows.
pub const MAX_SECRET_LENGTH: usize = 2560;

/// Named secrets that persist across restarts.
pub trait CredentialStore: Send + Sync {
    /// The secret stored under `name`, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a name outside the rules in the module docs,
    /// [`io::ErrorKind::PermissionDenied`] when the stored secret is not private to the
    /// user, and the system's error when it cannot be read.
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>>;

    /// Stores `secret` under `name`, replacing any previous one.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for an invalid name or a secret over
    /// [`MAX_SECRET_LENGTH`], and the system's error when it cannot be written. On
    /// Windows also [`io::ErrorKind::TimedOut`] when another process holds the write
    /// lock too long, and an error naming the entry when the write does not read back.
    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()>;

    /// Removes the secret under `name`. Returns false when there was none.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for an invalid name, and the system's error when
    /// it cannot be removed. On Windows also [`io::ErrorKind::TimedOut`] when another
    /// process holds the write lock too long, and an error naming the entry when it is
    /// still there afterwards.
    fn delete(&self, name: &str) -> io::Result<bool>;
}

/// The one namespace that names credentials as every earlier version did: Credential
/// Manager targets `chaveiro/<name>`, Keychain service `chaveiro`, and Windows Hello keys
/// `chaveiro-quick-unlock-<id>`.
pub const LEGACY_NAMESPACE: &str = chaveiro_core::quick_unlock::LEGACY_NAMESPACE;

/// What every namespace a test uses starts with, and what a leftover entry of a killed
/// test run is recognised by: Credential Manager targets `chaveiro-test-<label>/<name>`,
/// Keychain service `chaveiro-test-<label>`, Windows Hello keys
/// `chaveiro-test-<label>-quick-unlock-<id>`. A derived namespace is `chaveiro-` and 16
/// hex digits, and `t` is no hex digit, so this never meets a real instance's names.
pub const TEST_NAMESPACE_PREFIX: &str = chaveiro_core::quick_unlock::TEST_NAMESPACE_PREFIX;

/// Set to `1` to make a plain `cargo test` a test run, as nextest is one by itself
/// (`NEXTEST_RUN_ID`). Only a debug build reads it; release binaries ignore it, so a stray
/// variable cannot stop a real install from using its credentials.
pub const TEST_RUN_VARIABLE: &str = "CHAVEIRO_TEST_RUN";

/// The namespace for the test named `label`: [`TEST_NAMESPACE_PREFIX`] and `label` with
/// anything but `[a-z0-9-]` made a `-` (a Windows Hello key name takes no more). `label`
/// should be unique to the run, such as a process id with a start time or random digits.
///
/// The first call in a process also deletes, on Windows, the entries a killed test run left
/// under `chaveiro-test-*` an hour ago or more ([`sweep_leftover_test_entries`]): a test
/// killed on a timeout runs no cleanup, and every test that has a namespace of its own
/// comes through here.
#[must_use]
pub fn test_namespace(label: &str) -> String {
    sweep_leftovers_once();
    let label: String = label
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    format!("{TEST_NAMESPACE_PREFIX}{label}")
}

/// A test run does not outlast this, so an entry older than it is a leftover and a younger
/// one may belong to a run going on in another checkout.
const LEFTOVER_AGE: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Sweeps the leftovers of killed test runs, once per process. A failed sweep changes
/// nothing: the tests refuse a real namespace anyway.
fn sweep_leftovers_once() {
    static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    SWEPT.get_or_init(|| {
        let _ = sweep_leftover_test_entries(LEFTOVER_AGE);
    });
}

/// Whether this process is part of a test run, which is when a credential store and
/// Windows Hello refuse a name outside [`TEST_NAMESPACE_PREFIX`]: this crate's own unit
/// tests, and in a debug build a process nextest started (`NEXTEST_RUN_ID`, which the
/// daemons and programs its tests start inherit) or one that has [`TEST_RUN_VARIABLE`]
/// set to `1`.
///
/// Release binaries ignore both variables, so a stray one cannot stop a real install from
/// using its credentials. The `test-release` CI job therefore runs without this guard, and
/// is kept apart from real credentials by `Paths::sandboxed` alone.
pub(crate) fn is_test_run() -> bool {
    cfg!(test)
        || (cfg!(debug_assertions)
            && (std::env::var_os("NEXTEST_RUN_ID").is_some()
                || std::env::var_os(TEST_RUN_VARIABLE).is_some_and(|value| value == "1")))
}

/// What is wrong with using `namespace` in a run that is (`under_test`) or is not a test run.
fn namespace_problem(namespace: &str, under_test: bool) -> Option<String> {
    (under_test && !namespace.starts_with(TEST_NAMESPACE_PREFIX)).then(|| {
        format!(
            "(credential namespace): expected one starting with {TEST_NAMESPACE_PREFIX} in a \
             test run | received: {namespace:?}, which would read, write and delete the entries \
             of a real install; name the test's namespace with `test_namespace`"
        )
    })
}

/// Panics when this is a test run and `namespace` is not a test namespace. Called where a
/// store for the user's own Credential Manager or Keychain is made, before any entry is
/// touched.
#[allow(clippy::panic, reason = "a test run that reaches a real install's entries must stop")]
pub(crate) fn refuse_real_namespace_in_a_test_run(namespace: &str) {
    if let Some(problem) = namespace_problem(namespace, is_test_run()) {
        panic!("{problem}");
    }
}

/// Hex digits of the hash a derived namespace carries.
const NAMESPACE_DIGITS: usize = 16;

/// Which names the credentials of one instance go under, in the stores the user's profile
/// keeps (Credential Manager, the Keychain) and as Windows Hello keys.
///
/// Those stores are shared by every instance of the user, whatever directories it moved, so
/// a second instance given its own directories needs names of its own too, or it reads,
/// overwrites and deletes the real install's tokens, API key and quick unlock keys.
///
/// With no override this is [`LEGACY_NAMESPACE`], so an existing install finds what it
/// stored. With `CHAVEIRO_STATE_DIR` set, or on Windows `CHAVEIRO_PIPE_PREFIX`, it is
/// `chaveiro-<16 hex>`: a domain-separated SHA-256 of the two overrides, so two instances
/// that differ in either get different names, and the same overrides always give the same
/// one.
///
/// The inputs are the overrides, not the directories they resolve to: the daemon, the
/// command line and the dialog read the same variables, and a directory that does not exist
/// yet (the daemon makes it at start) must not change the name once it does. The state
/// directory is written in one form without asking the file system
/// (`normalized_directory`), so `C:/Sandbox/state/` and `c:\sandbox\state` are one
/// instance. The pipe prefix is taken as [`Paths`](crate::paths::Paths) cleans it for the
/// pipe names. Only Windows has a pipe prefix, and it is ignored elsewhere.
///
/// An override that names what the system would pick anyway (`defaults`) is no override:
/// an install that exported `CHAVEIRO_STATE_DIR` for its real directory before this
/// existed keeps the names it stored under. A default that is not known (`None`) never
/// matches.
///
/// The names this produces are `[a-z0-9-]`, which Windows Hello keys need.
#[must_use]
pub fn namespace(system: System, given: Overrides<'_>, defaults: Overrides<'_>) -> String {
    let windows = system == System::Windows;
    let state_dir = given.state_dir.filter(|directory| {
        defaults.state_dir.is_none_or(|default| {
            normalized_directory(system, directory) != normalized_directory(system, default)
        })
    });
    let pipe_prefix = given
        .pipe_prefix
        .filter(|prefix| windows && defaults.pipe_prefix.is_none_or(|default| *prefix != default));
    if state_dir.is_none() && pipe_prefix.is_none() {
        return LEGACY_NAMESPACE.to_owned();
    }
    let mut hash = Sha256::new();
    // Domain separation: no other use of SHA-256 in chaveiro hashes this label first.
    hash.update(b"chaveiro credential namespace v1");
    // Length-prefixed, with a presence byte, so no pair of inputs can read as another.
    for field in [
        state_dir.map(|directory| normalized_directory(system, directory)),
        pipe_prefix.map(str::to_owned),
    ] {
        match field {
            None => hash.update([0_u8]),
            Some(text) => {
                hash.update([1_u8]);
                hash.update((text.len() as u64).to_be_bytes());
                hash.update(text.as_bytes());
            }
        }
    }
    let digest = hash.finalize();
    let hex: String =
        digest.iter().take(NAMESPACE_DIGITS / 2).map(|b| format!("{b:02x}")).collect();
    format!("{LEGACY_NAMESPACE}-{hex}")
}

/// The two overrides a namespace depends on, or the values the system picks without them.
#[derive(Debug, Clone, Copy, Default)]
pub struct Overrides<'a> {
    /// `CHAVEIRO_STATE_DIR`: the state directory.
    pub state_dir: Option<&'a OsStr>,
    /// `CHAVEIRO_PIPE_PREFIX` as the pipe names carry it (Windows only).
    pub pipe_prefix: Option<&'a str>,
}

/// `directory` in one form for comparing, without asking the file system, so it holds
/// before the directory exists and no symbolic link is followed:
///
/// - `.` parts and repeated and trailing separators are dropped, and `..` removes the part
///   before it (never a drive or a share, and at a root it does nothing);
/// - on Windows, `/` is `\`, the `\\?\` and `\\?\UNC\` prefixes go (the latter leaves the
///   `\\` of a share), and case is folded, which the file system ignores;
/// - on macOS case is folded too, as on the default (case-insensitive) volumes. A
///   case-sensitive volume would call two such directories different, and they get one
///   namespace; Linux compares case as it is.
fn normalized_directory(system: System, directory: &OsStr) -> String {
    let lossy = directory.to_string_lossy();
    let text = if system == System::Windows { without_verbatim_prefix(&lossy) } else { lossy };
    let parts = if system == System::Windows {
        // The drive is one root part, and a share is two: the server and its name.
        let roots = if text.starts_with(r"\\") || text.starts_with("//") { 2 } else { 1 };
        collapsed(text.split(['/', '\\']), roots)
    } else {
        collapsed(text.split('/'), 0)
    };
    match system {
        System::Windows => parts.join("\\").to_lowercase(),
        System::MacOs => format!("/{}", parts.join("/")).to_lowercase(),
        System::Linux => format!("/{}", parts.join("/")),
    }
}

/// `text` without the `\\?\` prefix `std::fs::canonicalize` gives a path on Windows.
/// `\\?\UNC\server\share` is `\\server\share`.
pub(crate) fn without_verbatim_prefix(text: &str) -> std::borrow::Cow<'_, str> {
    let Some(rest) = text.strip_prefix(r"\\?\") else { return text.into() };
    match (rest.get(..4), rest.get(4..)) {
        (Some(unc), Some(share)) if unc.eq_ignore_ascii_case(r"UNC\") => {
            format!(r"\\{share}").into()
        }
        _ => rest.into(),
    }
}

/// The parts of a path, without `.` and empty ones, with each `..` applied to the part
/// before it unless that is one of the first `roots`.
fn collapsed<'a>(parts: impl Iterator<Item = &'a str>, roots: usize) -> Vec<&'a str> {
    let mut kept: Vec<&str> = Vec::new();
    for part in parts {
        match part {
            "" | "." => {}
            ".." => {
                if kept.len() > roots {
                    kept.pop();
                }
            }
            other => kept.push(other),
        }
    }
    kept
}

/// A [`CredentialStore`] and what to call it.
pub struct SelectedStore {
    /// The store.
    pub store: Box<dyn CredentialStore>,
    /// Which store it is, for `chaveiro status` and the daemon's log: `Windows Credential
    /// Manager`, `macOS login Keychain`, `Secret Service, collection "Login"`, or the
    /// files, with the reason the Secret Service was not used.
    pub description: String,
    /// Why the Secret Service was tried and not used, when it was: a keyring that is
    /// locked, no provider, no `default` collection. Secrets an earlier run kept in the
    /// keyring are out of reach while this is set. `None` when the Secret Service is the
    /// store, and where it is not an option (Windows, macOS, a test run).
    pub keyring_problem: Option<String>,
    /// Whether the store is the files under the state directory, whose entries are kept as
    /// they are, not encrypted: `chaveiro status` notes it.
    pub in_files: bool,
}

impl std::fmt::Debug for SelectedStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SelectedStore")
            .field("description", &self.description)
            .field("keyring_problem", &self.keyring_problem)
            .field("in_files", &self.in_files)
            .finish()
    }
}

/// The store for this system: Credential Manager on Windows, the login Keychain on macOS,
/// and on Linux the Secret Service when a provider offers a collection the agent can use,
/// files under `<state_dir>/credentials/` otherwise. See [`select_store`].
#[must_use]
pub fn default_store(state_dir: &Path, namespace: &str) -> Box<dyn CredentialStore> {
    select_store(state_dir, namespace).store
}

/// [`default_store`], with the words that say which store it is.
///
/// `namespace` (see [`namespace`]) names the entries on Windows, macOS and in the Secret
/// Service, where the stores belong to the user and not to the state directory. Files
/// under `state_dir` are the instance's own already, so they ignore it.
///
/// The files an earlier version wrote under `state_dir` move into the Keychain on macOS and
/// into the Secret Service on Linux, one entry at a time, when each is first read.
///
/// On macOS the Keychain is the data protection keychain when the running binary carries
/// the `keychain-access-groups` entitlement (the Developer ID build), and the login keychain
/// otherwise. Items an earlier version put in the login keychain move into the data
/// protection keychain the same way the files do.
///
/// On Linux the Secret Service is used when, on the session bus, a provider answers for
/// `org.freedesktop.secrets` and its `default` collection is unlocked or unlocks without
/// a prompt. The agent never shows a provider's prompt: it has no window to put it in, and
/// a prompt nobody answers would hold a request. A collection that is locked and needs
/// one, no session bus, no provider and no `default` collection each leave the files, and
/// the description says which. The choice is made here, once, and kept until the process
/// ends, so a keyring unlocked later is used from the next start; entries stored in the
/// files in between move into it then.
///
/// A test run, and any [`test_namespace`], never reaches the session bus: they keep files
/// under `state_dir`, so a test cannot write to the keyring of whoever runs it, even in a
/// release build, which does not tell a test run by its variables.
///
/// # Panics
///
/// In a test run (see [`TEST_RUN_VARIABLE`]) when `namespace` is not a [`test_namespace`].
#[must_use]
pub fn select_store(state_dir: &Path, namespace: &str) -> SelectedStore {
    // Checked on every system, not only where the namespace names entries: a test that
    // reaches the legacy namespace on Linux would on Windows write to the user's store.
    refuse_real_namespace_in_a_test_run(namespace);
    #[cfg(windows)]
    {
        // Credential Manager keeps the secrets in the user profile, not the state directory.
        let _ = state_dir;
        SelectedStore {
            store: Box::new(CredentialManagerStore::in_namespace(namespace)),
            description: "Windows Credential Manager".to_owned(),
            keyring_problem: None,
            in_files: false,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let kind = keychain_selection::choose_keychain(&keychain::RunningBinaryEntitlements);
        SelectedStore {
            store: keychain_selection::layered_store(
                kind,
                KeychainStore::in_namespace(namespace),
                KeychainStore::data_protection_in_namespace(namespace),
                FileCredentialStore::new(state_dir),
            ),
            description: kind.description().to_owned(),
            keyring_problem: None,
            in_files: false,
        }
    }
    #[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
    {
        // A release build's test run is no `is_test_run`, but its namespace says it is one.
        if is_test_run() || namespace.starts_with(TEST_NAMESPACE_PREFIX) {
            return files_selected(state_dir, "this is a test run");
        }
        secret_service_or_files(secret_service::bus::BusCalls::session_bus(), state_dir, namespace)
    }
    #[cfg(not(any(
        windows,
        target_os = "macos",
        all(unix, not(target_vendor = "apple"), not(target_os = "android"))
    )))]
    {
        let _ = namespace;
        files_selected(state_dir, "this system has no other store")
    }
}

/// The files under `state_dir`, as the store, because of `reason`.
#[cfg(any(test, not(any(windows, target_os = "macos")),))]
fn files_selected(state_dir: &Path, reason: &str) -> SelectedStore {
    SelectedStore {
        store: Box::new(FileCredentialStore::new(state_dir)),
        description: format!(
            "files in {} (not the Secret Service: {reason})",
            state_dir.join("credentials").display()
        ),
        keyring_problem: None,
        in_files: true,
    }
}

/// The Secret Service behind `calls` with the files of earlier versions moving into it, or
/// the files when it cannot be used.
#[cfg(any(test, all(unix, not(target_vendor = "apple"), not(target_os = "android"))))]
fn secret_service_or_files<Calls: secret_service::SecretServiceCalls + 'static>(
    calls: Calls,
    state_dir: &Path,
    namespace: &str,
) -> SelectedStore {
    match secret_service::SecretServiceStore::open(calls, namespace) {
        Ok(store) => {
            let description = format!("Secret Service, collection {:?}", store.collection_label());
            SelectedStore {
                store: Box::new(migrating::MigratingStore::new(
                    store,
                    FileCredentialStore::new(state_dir),
                )),
                description,
                keyring_problem: None,
                in_files: false,
            }
        }
        Err(reason) => SelectedStore {
            keyring_problem: Some(reason.clone()),
            ..files_selected(state_dir, &reason)
        },
    }
}

/// Deletes every entry of the test namespace `namespace` (see [`test_namespace`]) from the
/// user's Credential Manager, whatever its name, and returns how many there were. A test
/// calls it when it ends, passed or failed, so a name its code made and the test never
/// heard of does not stay. The Keychain and the files under a state directory are left
/// alone: the first is covered by the tests' own cleanup, the second goes with the directory.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] when `namespace` is not a test namespace, so this can
/// never delete a real install's entries, and the system's error when it cannot list or
/// delete them.
pub fn delete_test_namespace(namespace: &str) -> io::Result<usize> {
    require_test_namespace(namespace)?;
    #[cfg(windows)]
    {
        windows::delete_namespace(&format!("{namespace}/"))
    }
    #[cfg(not(windows))]
    {
        Ok(0)
    }
}

/// Deletes the entries of every test namespace that nothing wrote to for `older_than`, and
/// returns how many there were: what a test run killed on a timeout left behind, since a
/// killed test runs no cleanup. The age keeps a run that is going on, in another checkout
/// or in another process of this one, from losing its entries. One listing and one delete
/// per entry: with an age in hours, an entry the listing misses is caught by a later run.
/// Windows only (Credential Manager); elsewhere it does nothing.
///
/// # Errors
///
/// The system's error when it cannot list or delete the entries.
pub fn sweep_leftover_test_entries(older_than: std::time::Duration) -> io::Result<usize> {
    #[cfg(windows)]
    {
        windows::sweep(TEST_NAMESPACE_PREFIX, older_than)
    }
    #[cfg(not(windows))]
    {
        let _ = older_than;
        Ok(0)
    }
}

/// Refuses a namespace that does not start with [`TEST_NAMESPACE_PREFIX`].
fn require_test_namespace(namespace: &str) -> io::Result<()> {
    match namespace_problem(namespace, true) {
        None => Ok(()),
        Some(problem) => Err(io::Error::new(io::ErrorKind::InvalidInput, problem)),
    }
}

/// Refuses a name outside `[a-z0-9._-]+`, longer than [`MAX_NAME_LENGTH`], or starting
/// with a dot (which also rules out `.` and `..`, and the store's own temporary files).
fn validate_name(name: &str) -> io::Result<()> {
    let allowed =
        |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte);
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_LENGTH
        && !name.starts_with('.')
        && name.bytes().all(|byte| allowed(&byte));
    if valid {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "(credential name): expected [a-z0-9._-]+, 1 to {MAX_NAME_LENGTH} bytes, not \
             starting with '.' | received: {name:?}"
        ),
    ))
}

/// Refuses a secret over [`MAX_SECRET_LENGTH`].
fn validate_secret_length(secret: &[u8]) -> io::Result<()> {
    if secret.len() <= MAX_SECRET_LENGTH {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "(credential length): expected at most {MAX_SECRET_LENGTH} bytes | received: {} bytes",
            secret.len()
        ),
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const INVALID_NAMES: [&str; 9] =
        ["", ".", "..", ".hidden", "Upper", "a/b", "a\\b", "space d", "ção"];

    /// The contract every store must meet, run against `store` with names under `prefix`.
    pub(crate) fn check_store_contract(store: &dyn CredentialStore, prefix: &str) {
        let name = format!("{prefix}round-trip");
        assert!(store.get(&name).unwrap().is_none(), "(get {name}): expected None before set");
        assert!(!store.delete(&name).unwrap(), "(delete {name}): expected false before set");

        store.set(&name, b"first secret").unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().expose(), b"first secret");
        store.set(&name, b"second").unwrap();
        assert_eq!(
            store.get(&name).unwrap().unwrap().expose(),
            b"second",
            "(get after overwrite): expected the newer, shorter secret"
        );

        let empty = format!("{prefix}empty");
        store.set(&empty, b"").unwrap();
        assert!(store.get(&empty).unwrap().unwrap().is_empty());
        assert!(store.delete(&empty).unwrap());

        let largest = vec![0xC3_u8; MAX_SECRET_LENGTH];
        store.set(&name, &largest).unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().expose(), largest);
        let error = store.set(&name, &[0; MAX_SECRET_LENGTH + 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");

        assert!(store.delete(&name).unwrap(), "(first delete): expected true");
        assert!(!store.delete(&name).unwrap(), "(second delete): expected false");
        assert!(store.get(&name).unwrap().is_none(), "(get after delete): expected None");
    }

    /// Every operation refuses every invalid name before touching the system.
    pub(crate) fn check_invalid_names_are_refused(store: &dyn CredentialStore) {
        for name in INVALID_NAMES {
            for (operation, result) in [
                ("get", store.get(name).map(|_| ())),
                ("set", store.set(name, b"x")),
                ("delete", store.delete(name).map(|_| ())),
            ] {
                let error = result.unwrap_err();
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::InvalidInput,
                    "({operation} {name:?}): expected InvalidInput | received: {error}"
                );
            }
        }
    }

    #[test]
    fn names_follow_the_file_name_rules() {
        for name in ["api-key", "refresh_token", "v1.2", "0", &"a".repeat(MAX_NAME_LENGTH)] {
            assert!(validate_name(name).is_ok(), "(name {name:?}): expected valid");
        }
        for name in INVALID_NAMES.iter().copied().chain([&*"a".repeat(MAX_NAME_LENGTH + 1)]) {
            let error = validate_name(name).unwrap_err();
            assert!(
                error.to_string().contains(&format!("received: {name:?}")),
                "(error for {name:?}): expected the name in the message | received: {error}"
            );
        }
    }

    #[test]
    fn secret_length_is_capped_at_the_credential_manager_limit() {
        assert!(validate_secret_length(&[0; MAX_SECRET_LENGTH]).is_ok());
        let error = validate_secret_length(&[0; MAX_SECRET_LENGTH + 1]).unwrap_err();
        assert!(error.to_string().contains("received: 2561 bytes"), "received: {error}");
    }

    /// Process id and start time: Windows reuses process ids quickly, so the id alone could
    /// meet a credential an earlier, killed test run left behind.
    pub(crate) fn unique_test_label() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        format!("{}-{nanos}", std::process::id())
    }

    /// A namespace nothing but this test uses, so the store it names holds this test's
    /// entries only, on the systems where the user's own store is shared.
    pub(crate) fn unique_test_namespace(label: &str) -> String {
        test_namespace(&format!("{}-{label}", unique_test_label()))
    }

    #[test]
    fn a_test_namespace_carries_the_marker_and_a_hello_safe_label() {
        assert_eq!(test_namespace("Daemon_7/x"), "chaveiro-test-daemon-7-x");
        let derived = given(System::Windows, Some(r"C:\sandbox\state"), Some("sandbox"));
        for real in [LEGACY_NAMESPACE, derived.as_str()] {
            assert!(
                !real.starts_with(TEST_NAMESPACE_PREFIX),
                "(namespace {real}): expected it apart from the test marker | received: marked"
            );
        }
    }

    #[test]
    fn a_test_run_refuses_every_namespace_but_a_test_one() {
        let derived = given(System::Windows, Some(r"C:\sandbox\state"), Some("sandbox"));
        for real in [LEGACY_NAMESPACE, derived.as_str(), "", "chaveiro-testing"] {
            let problem = namespace_problem(real, true);
            assert!(
                problem
                    .as_deref()
                    .is_some_and(|text| text.contains(&format!("received: {real:?}"))),
                "(namespace {real:?} in a test run): expected a problem naming it | received: \
                 {problem:?}"
            );
        }
        let own = test_namespace("mine");
        assert_eq!(
            namespace_problem(&own, true),
            None,
            "(namespace {own} in a test run): expected none"
        );
        // Outside a test run nothing changes: the real namespaces stay usable.
        assert_eq!(namespace_problem(LEGACY_NAMESPACE, false), None);
    }

    #[test]
    #[should_panic(expected = "expected one starting with chaveiro-test-")]
    fn the_default_store_refuses_the_legacy_namespace_in_a_test() {
        // The check comes before any store is made, so nothing is read or written.
        let state_dir = file::tests::ScratchDirectory::new("default-store-legacy");
        let _ = default_store(state_dir.path(), LEGACY_NAMESPACE);
    }

    #[test]
    fn deleting_a_namespace_refuses_one_that_is_not_a_test_namespace() {
        for real in [LEGACY_NAMESPACE, "chaveiro-0123456789abcdef"] {
            let error = delete_test_namespace(real).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "(delete_test_namespace {real}): expected InvalidInput | received: {error}"
            );
        }
    }

    #[test]
    fn default_store_keeps_a_secret_until_it_is_deleted() {
        let state_dir = file::tests::ScratchDirectory::new("default-store");
        let store = default_store(state_dir.path(), &unique_test_namespace("default"));
        let name = format!("default-store-test-{}", unique_test_label());
        // Credential Manager is shared with the rest of the system: delete even on failure.
        let _cleanup = DeleteOnDrop { store: &*store, name: &name };
        store.set(&name, b"kept").unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().expose(), b"kept");
        assert!(store.delete(&name).unwrap());
    }

    /// A test must never write to the keyring of whoever runs it.
    #[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
    #[test]
    fn a_test_run_selects_the_files_and_does_not_reach_the_session_bus() {
        let state_dir = file::tests::ScratchDirectory::new("select-test-run");
        let selected = select_store(state_dir.path(), &unique_test_namespace("select"));
        assert!(
            selected.description.ends_with("(not the Secret Service: this is a test run)"),
            "(description in a test run): expected the files and the reason | received: {}",
            selected.description
        );
    }

    #[test]
    fn a_usable_secret_service_collection_is_the_store_and_takes_over_the_files() {
        use secret_service::tests::FakeProvider;

        let state_dir = file::tests::ScratchDirectory::new("select-secret-service");
        FileCredentialStore::new(state_dir.path()).set("api-key", b"from a file").unwrap();
        let provider = FakeProvider::new();
        let selected =
            secret_service_or_files(provider.clone(), state_dir.path(), &test_namespace("ss"));
        assert_eq!(selected.description, "Secret Service, collection \"Login\"");
        assert!(!selected.in_files, "(Secret Service): expected it not counted as the files");
        assert_eq!(selected.store.get("api-key").unwrap().unwrap().expose(), b"from a file");
        assert_eq!(provider.items().len(), 1, "(items in the collection): expected the file moved");
        assert!(
            !state_dir.path().join("credentials").join("api-key").exists(),
            "(old file): expected it removed after the move"
        );
    }

    #[test]
    fn files_are_the_store_when_the_secret_service_cannot_be_used_and_the_reason_is_said() {
        use secret_service::tests::FakeProvider;

        let state_dir = file::tests::ScratchDirectory::new("select-files");
        let provider = FakeProvider::new();
        {
            let mut state = provider.state.lock().unwrap();
            state.locked = true;
            state.unlock_needs_prompt = true;
        }
        let selected = secret_service_or_files(provider, state_dir.path(), &test_namespace("fb"));
        let directory = state_dir.path().join("credentials");
        assert!(
            selected.description.starts_with(&format!(
                "files in {} (not the Secret Service: ",
                directory.display()
            )) && selected.description.contains("would unlock it only with a prompt"),
            "(description of the fallback): expected the directory and the prompt | received: {}",
            selected.description
        );
        assert!(selected.in_files, "(fallback): expected it counted as the files");
        selected.store.set("api-key", b"kept in a file").unwrap();
        assert!(directory.join("api-key").exists(), "(file store): expected the secret in a file");
    }

    /// The agent tells a user whose tokens sit in a locked keyring why no session is found;
    /// that needs the reason apart from the description, and only when the files are a
    /// fallback.
    #[test]
    fn the_keyring_problem_is_set_only_when_the_secret_service_was_tried_and_failed() {
        use secret_service::tests::FakeProvider;

        let state_dir = file::tests::ScratchDirectory::new("select-keyring-problem");
        let locked = FakeProvider::new();
        {
            let mut state = locked.state.lock().unwrap();
            state.locked = true;
            state.unlock_needs_prompt = true;
        }
        let fell_back =
            secret_service_or_files(locked, state_dir.path(), &test_namespace("kp-locked"));
        let problem = fell_back.keyring_problem.as_deref().unwrap_or("none");
        assert!(
            problem.contains("would unlock it only with a prompt")
                && fell_back.description.contains(problem),
            "(keyring problem of a locked collection): expected the reason the description gives | received: {problem}"
        );

        let used = secret_service_or_files(
            FakeProvider::new(),
            state_dir.path(),
            &test_namespace("kp-usable"),
        );
        assert_eq!(
            used.keyring_problem, None,
            "(keyring problem of a usable collection): expected none"
        );

        let test_run = files_selected(state_dir.path(), "this is a test run");
        assert_eq!(
            test_run.keyring_problem, None,
            "(keyring problem of files chosen without trying the keyring): expected none"
        );
    }

    /// Where the stores are the user's own (Credential Manager, the Keychain), the state
    /// directory is no help and the namespace alone keeps two instances apart.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn default_stores_of_different_namespaces_do_not_see_each_others_entries() {
        let state_dir = file::tests::ScratchDirectory::new("default-store-namespaces");
        let first = default_store(state_dir.path(), &unique_test_namespace("first"));
        let second = default_store(state_dir.path(), &unique_test_namespace("second"));
        let _first = DeleteOnDrop { store: &*first, name: "api-key" };
        let _second = DeleteOnDrop { store: &*second, name: "api-key" };

        first.set("api-key", b"real").unwrap();
        assert!(
            second.get("api-key").unwrap().is_none(),
            "(entry of another namespace): expected None"
        );
        // A logout in the second instance, which has nothing, removes nothing of the first.
        assert!(
            !second.delete("api-key").unwrap(),
            "(delete in the other namespace): expected false"
        );
        assert_eq!(first.get("api-key").unwrap().unwrap().expose(), b"real");
    }

    fn os(text: &str) -> &OsStr {
        OsStr::new(text)
    }

    /// The namespace of `system` given these overrides and no known defaults.
    fn given(system: System, state_dir: Option<&str>, pipe_prefix: Option<&str>) -> String {
        namespace(
            system,
            Overrides { state_dir: state_dir.map(os), pipe_prefix },
            Overrides::default(),
        )
    }

    #[test]
    fn no_override_gives_the_legacy_namespace_on_every_system() {
        for system in [System::Linux, System::MacOs, System::Windows] {
            assert_eq!(
                given(system, None, None),
                "chaveiro",
                "(namespace of {system:?} with no override): expected the legacy one"
            );
        }
        assert_eq!(LEGACY_NAMESPACE, "chaveiro", "(LEGACY_NAMESPACE): expected chaveiro");
        // The pipe prefix means nothing off Windows, so setting it moves no credentials.
        for system in [System::Linux, System::MacOs] {
            assert_eq!(
                given(system, None, Some("sandbox")),
                "chaveiro",
                "(pipe prefix on {system:?}): expected the legacy namespace"
            );
        }
    }

    #[test]
    fn an_override_gives_chaveiro_and_16_hex_digits_that_fit_a_hello_key_name() {
        for (system, state, prefix) in [
            (System::Linux, Some("/srv/state"), None),
            (System::MacOs, Some("/srv/state"), None),
            (System::Windows, Some(r"C:\sandbox\state"), None),
            (System::Windows, None, Some("sandbox")),
            (System::Windows, Some(r"C:\sandbox\state"), Some("sandbox")),
        ] {
            let found = given(system, state, prefix);
            let digits = found.strip_prefix("chaveiro-").unwrap_or_default();
            assert!(
                digits.len() == 16
                    && digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "({system:?} {state:?} {prefix:?}): expected chaveiro-<16 lowercase hex> | \
                 received: {found}"
            );
        }
    }

    #[test]
    fn the_namespace_is_pinned_so_a_sandbox_keeps_finding_its_credentials() {
        // A change here renames every sandbox's credentials: only do it on purpose.
        assert_eq!(
            given(System::Windows, Some(r"C:\sandbox\state"), Some("sandbox")),
            "chaveiro-f17d65b429037d5c",
            "(namespace of a pinned sandbox): expected the value earlier versions of this \
             code gave"
        );
    }

    #[test]
    fn instances_that_differ_in_either_override_get_different_namespaces() {
        let both = given(System::Windows, Some(r"C:\a"), Some("p"));
        let others = [
            given(System::Windows, Some(r"C:\b"), Some("p")),
            given(System::Windows, Some(r"C:\a"), Some("q")),
            given(System::Windows, Some(r"C:\a"), None),
            given(System::Windows, None, Some("p")),
        ];
        for other in &others {
            assert_ne!(&both, other, "(namespaces): expected the two to differ | received: {both}");
        }
        // The state directory alone and the prefix alone never read as one another.
        let (state_only, prefix_only) =
            (given(System::Windows, Some("x"), None), given(System::Windows, None, Some("x")));
        assert_ne!(
            state_only, prefix_only,
            "(state directory x vs pipe prefix x): expected different namespaces"
        );
    }

    /// `normalized_directory` of each input, per system.
    #[test]
    fn a_directory_is_compared_in_one_form() {
        let cases: &[(System, &str, &str)] = &[
            // Separators, `.` parts, repeats and the trailing one.
            (System::Windows, r"C:\Sandbox\state", r"c:\sandbox\state"),
            (System::Windows, "c:/sandbox/state/", r"c:\sandbox\state"),
            (System::Windows, r"c:\sandbox\.\state\\", r"c:\sandbox\state"),
            (System::Linux, "/srv//state/./", "/srv/state"),
            (System::MacOs, "/Srv/State/", "/srv/state"),
            // `..` removes the part before it, and stops at a root.
            (System::Linux, "/srv/other/../state", "/srv/state"),
            (System::Linux, "/srv/state/..", "/srv"),
            (System::Linux, "/../srv", "/srv"),
            (System::Windows, r"C:\sandbox\old\..\state", r"c:\sandbox\state"),
            (System::Windows, r"C:\..\sandbox", r"c:\sandbox"),
            (System::Windows, r"\\server\share\..\..\x", r"server\share\x"),
            // Verbatim paths are the same directory as the plain ones.
            (System::Windows, r"\\?\C:\Sandbox\state", r"c:\sandbox\state"),
            (System::Windows, r"\\?\UNC\Server\Share\state", r"server\share\state"),
            (System::Windows, r"\\?\unc\Server\Share\state", r"server\share\state"),
            (System::Windows, r"\\Server\Share\state", r"server\share\state"),
            // Case: folded where the file system is case-insensitive by default.
            (System::Windows, r"C:\SANDBOX", r"c:\sandbox"),
            (System::Linux, "/srv/State", "/srv/State"),
        ];
        for (system, text, expected) in cases {
            assert_eq!(
                normalized_directory(*system, os(text)),
                *expected,
                "(normalized {text:?} on {system:?}): expected {expected:?}"
            );
        }
    }

    #[test]
    fn case_counts_on_linux_and_not_on_windows_or_macos() {
        let state = |system: System, text: &str| given(system, Some(text), None);
        assert_ne!(
            state(System::Linux, "/srv/State"),
            state(System::Linux, "/srv/state"),
            "(Linux, /srv/State vs /srv/state): expected different namespaces"
        );
        assert_eq!(
            state(System::MacOs, "/srv/State"),
            state(System::MacOs, "/srv/state"),
            "(macOS, /srv/State vs /srv/state): expected one namespace"
        );
        assert_eq!(
            state(System::Windows, r"C:\Srv\State"),
            state(System::Windows, r"c:\srv\state"),
            "(Windows, C:\\Srv\\State vs c:\\srv\\state): expected one namespace"
        );
        assert_ne!(
            state(System::Windows, r"C:\sandbox\state"),
            state(System::Windows, r"C:\sandbox\state2"),
            "(Windows, state vs state2): expected different namespaces"
        );
    }

    #[test]
    fn the_same_directory_written_two_ways_is_one_namespace() {
        let windows = |directory: &str| given(System::Windows, Some(directory), None);
        assert_eq!(
            windows(r"C:\Sandbox\state"),
            windows(r"\\?\c:/sandbox/./x/../state/"),
            "(Windows, plain vs verbatim with dots): expected one namespace"
        );
    }

    #[test]
    fn an_override_that_names_the_default_is_no_override() {
        // What `Paths` gives for a directory and a pipe prefix nobody overrode.
        let defaults = |state_dir: &'static str, pipe_prefix: Option<&'static str>| Overrides {
            state_dir: Some(os(state_dir)),
            pipe_prefix,
        };
        let cases = [
            // Each system's own default, written the way a shell might.
            (System::Linux, "/home/ana/.local/state/chaveiro/", "/home/ana/.local/state/chaveiro"),
            (System::MacOs, "/Users/ana/Library/Logs/chaveiro", "/Users/ana/Library/Logs/chaveiro"),
            (
                System::Windows,
                "c:/users/ana/appdata/local/chaveiro",
                r"C:\Users\Ana\AppData\Local\chaveiro",
            ),
        ];
        for (system, given_directory, default_directory) in cases {
            let found = namespace(
                system,
                Overrides { state_dir: Some(os(given_directory)), pipe_prefix: None },
                defaults(default_directory, None),
            );
            assert_eq!(
                found, "chaveiro",
                "(state directory {given_directory} on {system:?} equal to its default): \
                 expected the legacy namespace"
            );
        }
        // The default pipe prefix, on Windows, with and without the directory.
        let windows_defaults =
            defaults(r"C:\Users\Ana\AppData\Local\chaveiro", Some("chaveiro-ana"));
        let found = namespace(
            System::Windows,
            Overrides { state_dir: None, pipe_prefix: Some("chaveiro-ana") },
            windows_defaults,
        );
        assert_eq!(
            found, "chaveiro",
            "(pipe prefix chaveiro-ana equal to its default): expected the legacy namespace"
        );
        // One override at its default and the other not: only the other counts.
        let both = namespace(
            System::Windows,
            Overrides {
                state_dir: Some(os(r"C:\Users\Ana\AppData\Local\chaveiro")),
                pipe_prefix: Some("sandbox"),
            },
            windows_defaults,
        );
        assert_eq!(
            both,
            given(System::Windows, None, Some("sandbox")),
            "(state directory at its default, pipe prefix not): expected the prefix alone to count"
        );
        // A directory other than the default, and an unknown default, are overrides.
        let other = namespace(
            System::Linux,
            Overrides { state_dir: Some(os("/srv/state")), pipe_prefix: None },
            defaults("/home/ana/.local/state/chaveiro", None),
        );
        assert_eq!(
            other,
            given(System::Linux, Some("/srv/state"), None),
            "(state directory other than the default): expected a derived namespace"
        );
        assert_ne!(other, "chaveiro", "(state directory /srv/state): expected not legacy");
    }

    /// Deletes a credential when the test ends, passing or not.
    pub(crate) struct DeleteOnDrop<'a> {
        pub(crate) store: &'a dyn CredentialStore,
        pub(crate) name: &'a str,
    }

    impl Drop for DeleteOnDrop<'_> {
        fn drop(&mut self) {
            let _ = self.store.delete(self.name);
        }
    }
}
