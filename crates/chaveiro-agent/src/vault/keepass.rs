// SPDX-License-Identifier: GPL-3.0-or-later

//! A KeePass database file as the daemon's vault: read, and written back by the commands
//! that change an entry.
//!
//! The file is opened with its master password, a key file or both. Its key derivation
//! settings are read from the header and judged before anything is derived
//! ([`KdfLimits::FILE`]): above a maximum the file is refused, below a minimum it is
//! refused unless the configuration accepts it (`accept_weak_kdf`), and under the
//! recommendation it opens with a warning.
//!
//! While unlocked, the account keeps the entries and the *composite key*: the digest of
//! the password and the key file. KeePass clients draw new seeds on every save, so the key
//! the derivation gives opens one save only; the composite key opens the next one too,
//! which is what lets the daemon follow the file ([`VaultSync`]) without asking again.
//! Locking drops both.
//!
//! The keys are sealed ([`chaveiro_core::seal`]) in a session of the read, which a lock,
//! the vault's timeout or the next read of the file ends: the composite key, the key the
//! derivation gave for the file as read, and the values of the entries (see `entries`).
//! A write keeps no editor between two requests: it opens the transformed key, and its job
//! decrypts the bytes that were read, which are kept as they came, encrypted. A password
//! check, a reread, a write, a change of master key and a derived key open the composite
//! key, and each wipes it after. A sealer that fails while the database is unlocked locks
//! it ([`VaultAccount::sealer_failure`]).
//!
//! What only a server has is absent: there is no login, and nothing is uploaded. See
//! `entries` for what an entry is here, `mapping` for how an item becomes the strings of
//! one, and `write` for how a change reaches the file: it is replayed on the file as it is
//! on disk, written beside it, opened again and only then put in its place.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use chaveiro_core::kdf::{Argon2Variant, KdfComparison, KdfCost, KdfLimits};
use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::seal::{MemorySealer, SealError, SealedValue, SealingSession};
use chaveiro_core::secret::SecretBytes;
use chaveiro_core::vault_item::SecretField;
use chaveiro_kdbx::{
    CompositeKey, Database, Editor, GroupSummary, Header, KdbxError, Kdf, ParseLimits,
    TransformLimits, TransformedKey,
};
use chaveiro_platform::file_identity::FileStamp;
use chaveiro_platform::safe_replace::{ReplaceSteps, SystemSteps};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use self::entries::ReadEntries;
use self::remembered::Remembered;
use crate::diagnostics;
use crate::unix_now;
use crate::vault::{
    DerivedPassword, FetchedVault, KeyDerive, NewerCopyWatch, PasswordDerive, PasswordFinishError,
    RevealedSecret, SyncError, VaultAccount, VaultDatabaseWriting, VaultError, VaultFetch,
    VaultItem, VaultKeyChanging, VaultQuickUnlocking, VaultSshKey, VaultState, VaultSync,
    VaultWarning, VaultWriting, WriteError, foreign_derivation, read_wiped,
};
use chaveiro_vault::account::{QuickUnlockForget, TokenStore};
use std::collections::BTreeMap;

pub use self::backup::Backups;
pub(crate) use self::create::create_database_holding;
pub use self::create::{
    CreatedDatabase, NewDatabaseFile, check_key_file, check_key_file_for, check_new_database,
    create_database, make_key_file, new_database_key_derivation,
};

mod backup;
mod create;
mod entries;
mod entry_totp;
mod mapping;
mod move_check;
mod otp;
mod quick;
mod rekey;
mod remembered;
mod time_otp;
mod typed;
mod write;

/// The largest key file read. KeePass takes any file as a key file and hashes it; one
/// larger than this is a mistake in the configuration more likely than a key.
const MAX_KEY_FILE_BYTES: u64 = 16 << 20;

/// Where a database is and how the configuration says to open it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeePassLocation {
    /// The `.kdbx` file.
    pub database: PathBuf,
    /// The key file, when the database takes one.
    pub key_file: Option<PathBuf>,
    /// Open the database even when its key derivation is below the minimum.
    pub accept_weak_kdf: bool,
}

/// What an unlocked database holds in memory between two requests. Everything in it is
/// wiped when dropped, and the keys are sealed in `_session`: dropping it, as a lock does,
/// leaves them unopenable.
struct Unlocked {
    /// The session the keys are sealed in: one per read of the file.
    _session: SealingSession,
    /// The composite key's digest.
    key: SealedValue,
    /// Nothing secret, sealed in the same session: what [`VaultAccount::sealer_failure`]
    /// opens to tell whether the sealer still works, without opening a key.
    canary: SealedValue,
    /// The file as it was read, still encrypted, and the key its derivation gave.
    copy: ReadCopy,
    entries: ReadEntries,
    /// What a write needs to know of the file before it opens it, or why the file cannot be
    /// changed.
    editable: Result<Editable, String>,
    /// What the file was when it was read: a write checks the file still is that before it
    /// replaces it.
    file: FileRead,
    /// When the file was read, in Unix seconds.
    read_at: u64,
}

/// The bytes of the database file as read, and the transformed key that opens exactly
/// them, sealed. A write opens an editor from the two at the moment it needs one, so no
/// decrypted document waits in memory between requests.
struct ReadCopy {
    /// Ciphertext, as on disk: no wiping needed. Shared with the write that opens it.
    bytes: Arc<[u8]>,
    transformed: SealedValue,
}

/// What a write takes from the account to open the file as it was read: the bytes and the
/// transformed key, opened. Taking it is cheap; the decryption and the parse happen in the
/// write's job ([`ReadForWrite::open`]), which runs without the account.
pub(super) struct ReadForWrite {
    bytes: Arc<[u8]>,
    transformed: TransformedKey,
}

impl ReadForWrite {
    /// The file as read, opened as an editor. Its cost is logged at debug level.
    ///
    /// # Errors
    /// Why the bytes do not open, in `expected | received` words.
    pub(super) fn open(&self) -> Result<Editor, String> {
        let started = std::time::Instant::now();
        let editor = Header::parse(&self.bytes)
            .and_then(|header| {
                Editor::open(&self.bytes, &header, &self.transformed, &ParseLimits::default())
            })
            .map_err(|error| format!("(database as read): {error}"))?;
        diagnostics::debug(format_args!(
            "timing: database of {} bytes opened for a write in {} µs",
            self.bytes.len(),
            started.elapsed().as_micros()
        ));
        Ok(editor)
    }
}

/// What a write asks of the file without opening it, worked out when it was read.
#[derive(Debug, Clone)]
struct Editable {
    /// Whether removing an entry deletes it for good: the file has no recycle bin.
    remove_deletes_for_good: bool,
    /// The groups, for a write that puts an item in a folder. Their names are not secret:
    /// KeePass never protects them.
    groups: Vec<GroupSummary>,
}

impl Editable {
    fn of(editor: &Editor) -> Self {
        Self { remove_deletes_for_good: editor.remove_deletes_for_good(), groups: editor.groups() }
    }
}

impl Unlocked {
    /// The composite key, opened for one use.
    ///
    /// # Errors
    /// Why it does not open, in `expected | received` words.
    fn composite_key(&self) -> Result<CompositeKey, String> {
        with_opened_key(&self.key, CompositeKey::copied_from_digest)
    }

    /// What one write needs to open the file as read: the transformed key unsealed, and the
    /// bytes. The write opens them in its job ([`ReadForWrite::open`]).
    ///
    /// # Errors
    /// Why the file cannot be changed, as found when it was read; why the key does not open
    /// now, in `expected | received` words.
    fn for_write(&self) -> Result<ReadForWrite, String> {
        if let Err(reason) = &self.editable {
            return Err(reason.clone());
        }
        let transformed = with_opened_key(&self.copy.transformed, TransformedKey::copied_from)?;
        Ok(ReadForWrite { bytes: Arc::clone(&self.copy.bytes), transformed })
    }

    /// The file as read, opened as an editor, for a test to look at.
    #[cfg(test)]
    fn editor(&self) -> Result<Editor, String> {
        self.for_write()?.open()
    }
}

/// Opens a 32-byte key sealed here for one use: `use_key` reads it where it was unsealed,
/// and that buffer is wiped when this returns. Handing out a reference rather than an array
/// keeps the key from being copied to the stack on its way to the boxed key types.
///
/// # Errors
/// Why it does not open (the session ended, the backend failed), or a value of another
/// length, in `expected | received` words.
fn with_opened_key<T>(
    sealed: &SealedValue,
    use_key: impl FnOnce(&[u8; 32]) -> T,
) -> Result<T, String> {
    let opened = sealed.unseal().map_err(|error| error.to_string())?;
    let key = <&[u8; 32]>::try_from(opened.expose()).map_err(|_| {
        format!("(sealed database key): expected 32 bytes | received: {}", opened.len())
    })?;
    Ok(use_key(key))
}

/// What [`Unlocked::canary`] holds: no secret.
const CANARY: &[u8] = b"canary";

/// What identifies the bytes of a database file that were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileRead {
    /// The SHA-256 of the bytes.
    digest: [u8; 32],
    /// The file's size, modification time and identity at the read.
    stamp: FileStamp,
}

/// One KeePass database file.
pub struct KeePassAccount {
    location: KeePassLocation,
    /// The key file the configuration named. A change of master key can move `location`
    /// to another; the configuration keeps naming this one until the user edits it.
    configured_key_file: Option<PathBuf>,
    /// What the status and the dialogs call the vault: the file's name.
    name: String,
    remembered_file: PathBuf,
    remembered: Remembered,
    watch: Arc<DatabaseWatch>,
    unlocked: Option<Unlocked>,
    /// Whether the composite key of the current unlock holds a password, which no program of
    /// the user's can read for itself. A database opened by its key file alone does not:
    /// the file is the whole key, and [`VaultAccount::derived_key`] offers nothing then.
    password_in_key: bool,
    /// Where the quick unlock envelope is kept, for an account that offers quick unlock.
    quick_unlock: Option<quick::QuickUnlockStore>,
    /// Counts the locks and unlocks, so a reload that comes back after one is not applied
    /// to another unlock than the one that started it.
    generation: u64,
    /// How a saved database gets in place; the tests swap in one that fails.
    replace_steps: Arc<dyn ReplaceSteps + Send + Sync>,
    /// The copies made before a save. `None` for an account that makes none.
    backups: Option<Arc<Backups>>,
    /// The sealer of the sessions of each read; `None` is the one the daemon registered
    /// ([`SealingSession::start`]). The tests swap in one that fails.
    sealer: Option<&'static dyn MemorySealer>,
}

/// A read with its keys sealed in a session of its own, which the account has not taken yet.
/// Sealing comes first because it can fail: nothing of the account changes until it did not.
struct SealedRead {
    session: SealingSession,
    key: SealedValue,
    canary: SealedValue,
    transformed: SealedValue,
    entries: ReadEntries,
    editable: Result<Editable, String>,
    cost: KdfCost,
    stamp: FileStamp,
    digest: [u8; 32],
    bytes: Arc<[u8]>,
}

impl std::fmt::Debug for KeePassAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeePassAccount")
            .field("database", &self.location.database)
            .field("unlocked", &self.unlocked.is_some())
            .finish_non_exhaustive()
    }
}

impl KeePassAccount {
    /// The database at `location`, locked. Nothing is read but what the last unlock left
    /// in `cache_directory`: a database that is not there yet is a state, not an error.
    #[must_use]
    pub fn open(location: KeePassLocation, cache_directory: &Path) -> Self {
        let remembered_file = cache_directory.join(remembered::FILE_NAME);
        let remembered = Remembered::load(&remembered_file, &location.database);
        let name = location.database.file_name().map_or_else(
            || location.database.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        let watch = Arc::new(DatabaseWatch::of(&location.database));
        Self {
            configured_key_file: location.key_file.clone(),
            location,
            name,
            remembered_file,
            remembered,
            watch,
            unlocked: None,
            password_in_key: false,
            quick_unlock: None,
            generation: 0,
            replace_steps: Arc::new(SystemSteps::new()),
            backups: None,
            sealer: None,
        }
    }

    /// The same database, copied to `backups` before it is changed.
    #[must_use]
    pub fn with_backups(mut self, backups: Backups) -> Self {
        self.backups = Some(Arc::new(backups)).filter(|backups| backups.enabled());
        self
    }

    /// The same database, put in place by `steps` when it is saved.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_replace_steps(mut self, steps: Arc<dyn ReplaceSteps + Send + Sync>) -> Self {
        self.replace_steps = steps;
        self
    }

    /// The same database, sealing what it reads with `sealer` alone: no fallback to the
    /// process's memory when it fails, which is what a test of that failure needs.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_memory_sealer(mut self, sealer: &'static dyn MemorySealer) -> Self {
        self.sealer = Some(sealer);
        self
    }

    /// A session for the values of one read.
    fn start_session(&self) -> Result<SealingSession, SealError> {
        match self.sealer {
            Some(sealer) => SealingSession::with_sealer(sealer),
            None => SealingSession::start(),
        }
    }

    /// The same database, offering quick unlock: the envelope is kept in `tokens`, and
    /// `forget` deletes the system credential of the id it is given when the account
    /// drops an envelope by itself.
    #[must_use]
    pub fn with_quick_unlock(
        mut self,
        tokens: Box<dyn TokenStore>,
        forget: QuickUnlockForget,
    ) -> Self {
        self.quick_unlock = Some(quick::QuickUnlockStore { tokens, forget });
        self
    }

    /// What the header of the database at `database` says without a key: the format and
    /// the key derivation, in words. For `chaveiro check`, which opens nothing.
    ///
    /// # Errors
    /// Why the file cannot be read or is not a database chaveiro opens, in `expected |
    /// received` words. Key derivation below the minimum is an error unless
    /// `accept_weak_kdf`.
    pub fn describe_file(database: &Path, accept_weak_kdf: bool) -> Result<String, String> {
        let (bytes, _stamp) = read_database_file(database)?;
        let header = Header::parse(&bytes).map_err(|error| in_database(database, &error))?;
        let cost = accepted_cost(&header, accept_weak_kdf)
            .map_err(|reason| format!("{reason}; in the database {}", database.display()))?;
        let version = header.version();
        let weak = match cost.weakness(&KdfLimits::FILE) {
            Some(_) => ", weaker than recommended",
            None => "",
        };
        Ok(format!("KDBX {}.{} with {cost}{weak}", version.major, version.minor))
    }

    /// Takes a database that was read and opened: its entries and its keys sealed in a new
    /// session, and what there is to remember and to warn about. The session of the read
    /// before, if any, ends here.
    ///
    /// # Errors
    /// Why a value did not seal, in `expected | received` words; the account is then as it
    /// was.
    fn take(&mut self, opened: OpenedFile, key: CompositeKey) -> Result<Vec<VaultWarning>, String> {
        let sealed = self.seal_read(opened, &key).map_err(|error| error.to_string())?;
        drop(key);
        Ok(self.take_sealed(sealed))
    }

    /// Seals the keys and the entries of a read in a new session, and changes nothing of the
    /// account: a caller with more to do on an unlock (count it, note the password) does it
    /// once this went through, so a failure here leaves no trace.
    ///
    /// # Errors
    /// The sealer's.
    fn seal_read(&self, opened: OpenedFile, key: &CompositeKey) -> Result<SealedRead, SealError> {
        let started = std::time::Instant::now();
        let OpenedFile { database, editor, cost, stamp, digest, bytes, transformed } = opened;
        let write_refusal = editor.as_ref().err().cloned();
        let session = self.start_session()?;
        let [sealed_key, canary, sealed_transformed] =
            session.seal_each([key.expose_digest(), CANARY, transformed.as_bytes()])?;
        drop(transformed);
        let entries = ReadEntries::new(database, write_refusal.as_deref(), &session)?;
        let (entry_count, sealed_count) = entries.sealed_counts();
        diagnostics::debug(format_args!(
            "timing: vault {}: sealed {sealed_count} values of {entry_count} entries and the \
             keys in {} µs",
            self.name,
            started.elapsed().as_micros()
        ));
        Ok(SealedRead {
            session,
            key: sealed_key,
            canary,
            transformed: sealed_transformed,
            entries,
            editable: editor.map(|editor| Editable::of(&editor)),
            cost,
            stamp,
            digest,
            bytes,
        })
    }

    /// Makes a sealed read what the account holds, and does what a read is followed by:
    /// the warnings, the record of the keys, the watch of the file.
    fn take_sealed(&mut self, sealed: SealedRead) -> Vec<VaultWarning> {
        let SealedRead {
            session,
            key: sealed_key,
            canary,
            transformed: sealed_transformed,
            entries,
            editable,
            cost,
            stamp,
            digest,
            bytes,
        } = sealed;
        for note in entries.notes() {
            diagnostics::warning(format_args!("vault {}: {note}", self.name));
        }
        let warnings = kdf_warnings(cost, self.remembered.kdf);
        let remembered =
            Remembered { kdf: Some(cost), keys: Remembered::keys_of(&entries.ssh_keys()) };
        if remembered != self.remembered {
            // Best effort: without the record a locked vault lists no keys, and the next
            // unlock writes it again.
            if let Err(error) = remembered.store(
                &self.remembered_file,
                &self.location.database,
                &SystemSteps::new(),
            ) {
                diagnostics::warning(format_args!(
                    "vault {}: (key list {}): expected to write it | received: {error}",
                    self.name,
                    self.remembered_file.display()
                ));
            }
            self.remembered = remembered;
        }
        self.watch.read(stamp);
        self.unlocked = Some(Unlocked {
            _session: session,
            key: sealed_key,
            canary,
            copy: ReadCopy { bytes, transformed: sealed_transformed },
            entries,
            editable,
            file: FileRead { digest, stamp },
            read_at: unix_now(),
        });
        warnings
    }

    /// The unlocked database, or `what` refused because the vault is locked.
    fn unlocked(&self, what: &str) -> Result<&Unlocked, VaultError> {
        self.unlocked.as_ref().ok_or_else(|| {
            VaultError::Unavailable(format!(
                "({what}): expected an unlocked vault | received: locked"
            ))
        })
    }

    /// [`KeePassAccount::unlocked`], for a write and what is asked about one.
    fn unlocked_to_write(&self, what: &str) -> Result<&Unlocked, WriteError> {
        self.unlocked.as_ref().ok_or_else(|| WriteError::not_unlocked(what, &self.state()))
    }

    fn entries(&self, what: &str) -> Result<&ReadEntries, VaultError> {
        self.unlocked(what).map(|unlocked| &unlocked.entries)
    }
}

/// Whether two keys are the same, in the same time whatever their bytes are.
pub(crate) fn same_key_bytes(ours: &[u8; 32], theirs: &[u8; 32]) -> bool {
    // XOR of every byte pair, so a mismatch does not end the comparison early.
    let differing =
        ours.iter().zip(theirs).fold(0u8, |differing, (ours, theirs)| differing | (ours ^ theirs));
    std::hint::black_box(differing) == 0
}

/// The composite keys `password` can mean for the database at `location`, the likeliest
/// first. A database opened by a key file alone has no password in its key, and one opened
/// by both may have an empty one: an empty answer is tried as each.
fn candidate_keys(
    location: &KeePassLocation,
    password: &str,
) -> Result<Vec<CompositeKey>, VaultError> {
    let key_file = location.key_file.as_deref().map(read_key_file).transpose()?;
    let key_file = key_file.as_ref().map(|bytes| bytes.as_slice());
    let invalid = |error: KdbxError| VaultError::Unavailable(error.to_string());
    let mut keys = Vec::new();
    if password.is_empty() && key_file.is_some() {
        keys.push(CompositeKey::new(None, key_file).map_err(invalid)?);
    }
    keys.push(CompositeKey::new(Some(password), key_file).map_err(invalid)?);
    Ok(keys)
}

/// The key for `label` that [`VaultAccount::derived_key`] gives out of the database's key.
fn key_for_label(
    key: &CompositeKey,
    label: &[u8],
) -> Result<Zeroizing<[u8; 32]>, hkdf::InvalidLength> {
    let mut derived = Zeroizing::new([0u8; 32]);
    // A 32-byte output is far below the HKDF limit, so this cannot fail.
    hkdf::Hkdf::<Sha256>::new(None, key.expose_digest()).expand(label, derived.as_mut_slice())?;
    Ok(derived)
}

/// The key of [`VaultAccount::start_derived_key`] for the database at `location`.
fn derived_key_of(
    location: &KeePassLocation,
    password: &str,
    label: &[u8],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    // An empty password is no secret, as it is for `derived_key`: it derives nothing.
    if password.is_empty() {
        return Err(VaultError::WrongPassword);
    }
    // The key a password makes with the key file as it reads now: the file is part of
    // what the password stands for, and a file swapped for another makes another key.
    // With a password, the last candidate is the one that has it.
    let candidates = candidate_keys(location, password)?;
    let Some(composite) = candidates.last() else {
        return Err(VaultError::WrongPassword);
    };
    key_for_label(composite, label).map_err(|error| VaultError::Unavailable(error.to_string()))
}

/// Whether `key`, which opened the database at `location`, was made with a password
/// somebody has to know. The key of a database with no password, or of one opened by its key
/// file alone, is a digest anyone who can read the file works out, and derives no secret.
///
/// False too when that cannot be told, because the key file does not read now: a key is
/// derived only from what is known to be secret.
fn password_is_in_key(location: &KeePassLocation, key: &CompositeKey) -> bool {
    candidate_keys(location, "").is_ok_and(|without_one| {
        without_one.iter().all(|candidate| candidate.expose_digest() != key.expose_digest())
    })
}

/// What the derivation of an unlock brought back, for [`VaultAccount::finish_unlock`].
struct DerivedDatabase {
    generation: u64,
    outcome: Result<ProvedDatabase, VaultError>,
}

/// A database a typed password opened, with the key that did it.
struct ProvedDatabase {
    key: CompositeKey,
    opened: OpenedFile,
    /// An empty password is no secret: it may have been tried as "none".
    has_password: bool,
}

/// The database at `location`, read now and opened with what `password` can mean for it.
/// Costs a key derivation for each meaning tried.
fn open_with_password(
    location: &KeePassLocation,
    password: &str,
) -> Result<ProvedDatabase, VaultError> {
    let (bytes, stamp) = read_database_file(&location.database).map_err(VaultError::Unavailable)?;
    let mut keys = candidate_keys(location, password)?.into_iter().peekable();
    while let Some(key) = keys.next() {
        match open_database(location, &bytes, stamp, &key) {
            Ok(opened) => {
                return Ok(ProvedDatabase { key, opened, has_password: !password.is_empty() });
            }
            // The other meaning of an empty password is still to try.
            Err(OpenFailure::WrongKey) if keys.peek().is_some() => {}
            Err(OpenFailure::WrongKey) => return Err(VaultError::WrongPassword),
            Err(OpenFailure::Unavailable(reason)) => {
                return Err(VaultError::Unavailable(reason));
            }
        }
    }
    Err(VaultError::WrongPassword)
}

impl VaultAccount for KeePassAccount {
    fn state(&self) -> VaultState {
        if self.unlocked.is_some() {
            return VaultState::Unlocked { email: self.name.clone(), login_required: false };
        }
        // A look at the file each time: it may be on a drive that was just plugged in.
        match fs::metadata(&self.location.database) {
            Ok(metadata) if metadata.is_file() => {
                VaultState::Locked { email: self.name.clone(), login_required: false }
            }
            Ok(_) => VaultState::LoggedOut {
                reason: Some(format!(
                    "(database {}): expected a file | received: a directory or a device",
                    self.location.database.display()
                )),
            },
            Err(error) => VaultState::LoggedOut {
                reason: Some(format!(
                    "(database {}): expected a file that can be read | received: {error}",
                    self.location.database.display()
                )),
            },
        }
    }

    fn ssh_keys(&self) -> Vec<VaultSshKey> {
        match &self.unlocked {
            Some(unlocked) => unlocked.entries.ssh_keys(),
            None if matches!(self.state(), VaultState::Locked { .. }) => self.remembered.ssh_keys(),
            None => Vec::new(),
        }
    }

    fn ssh_key_policy(&self, item_id: &str) -> Option<KeyPolicy> {
        // A locked database lists its remembered keys without a policy.
        self.unlocked.as_ref()?.entries.ssh_key_policy(item_id)
    }

    fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        self.unlocked
            .as_ref()
            .map(|unlocked| unlocked.entries.ssh_key_certificates())
            .unwrap_or_default()
    }

    fn ssh_key_problems(&self) -> BTreeMap<String, String> {
        self.unlocked
            .as_ref()
            .map(|unlocked| unlocked.entries.ssh_key_problems())
            .unwrap_or_default()
    }

    fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError> {
        if self.unlocked.is_some() {
            return Err(VaultError::Unavailable(
                "(vault unlock): expected a locked vault | received: unlocked".to_owned(),
            ));
        }
        let (generation, location) = (self.generation, self.location.clone());
        Ok(Box::new(move |password| {
            let outcome = open_with_password(&location, password);
            DerivedPassword::new(DerivedDatabase { generation, outcome })
        }))
    }

    fn finish_unlock(
        &mut self,
        derived: DerivedPassword,
    ) -> Result<Vec<VaultWarning>, PasswordFinishError> {
        let DerivedDatabase { generation, outcome } =
            derived.into_inner().ok_or_else(foreign_derivation)?;
        if generation != self.generation || self.unlocked.is_some() {
            let changed = "the database unlocked or changed since".to_owned();
            return Err(PasswordFinishError::Superseded(changed));
        }
        let ProvedDatabase { key, opened, has_password } = outcome?;
        // Sealed first: an unlock that fails there changes nothing.
        let sealed = self
            .seal_read(opened, &key)
            .map_err(|error| VaultError::Unavailable(error.to_string()))?;
        self.generation += 1;
        self.password_in_key = has_password;
        self.password_proved(&key, true);
        Ok(self.take_sealed(sealed))
    }

    fn verify_password(&self, password: &str) -> Result<(), VaultError> {
        let unlocked = self.unlocked("master password")?;
        // The key in memory opened the file, so a password that makes the same key is the
        // right one, and nothing has to be derived to know.
        let held = unlocked.composite_key().map_err(VaultError::Unavailable)?;
        let same = candidate_keys(&self.location, password)?
            .iter()
            .any(|candidate| same_key_bytes(candidate.expose_digest(), held.expose_digest()));
        if !same {
            return Err(VaultError::WrongPassword);
        }
        self.password_proved(&held, false);
        Ok(())
    }

    fn lock(&mut self) {
        // Dropping what was unlocked ends its sealing session.
        if self.unlocked.take().is_some() {
            self.generation += 1;
        }
    }

    #[cfg(test)]
    fn sealing_probe(&self) -> Option<SealedValue> {
        self.unlocked.as_ref().and_then(|unlocked| unlocked._session.seal(b"probe").ok())
    }

    fn sealer_failure(&self) -> Option<String> {
        // Only a backend failure: an ended session is a lock, which is what is asked for.
        match self.unlocked.as_ref()?.canary.unseal() {
            Err(error @ SealError::Backend { .. }) => Some(error.to_string()),
            _ => None,
        }
    }

    fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let unlocked = self.unlocked.as_ref().filter(|_| self.password_in_key)?;
        key_for_label(&unlocked.composite_key().ok()?, label).ok()
    }

    fn start_derived_key(&self, label: &[u8]) -> Result<KeyDerive, VaultError> {
        let (location, label) = (self.location.clone(), label.to_vec());
        Ok(Box::new(move |password| derived_key_of(&location, password, &label)))
    }

    fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        self.entries("private key")?.ssh_private_key(item_id)
    }

    fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
        Ok(self.entries("vault items")?.items(false))
    }

    fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
        Ok(self.entries("vault trash")?.items(true))
    }

    fn start_attachment(
        &mut self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<VaultFetch, VaultError> {
        // The file is in the database: there is nothing to wait for.
        let content = self.entries("vault attachment")?.attachment(item_id, attachment_id);
        Ok(Box::new(move || FetchedVault::new(content)))
    }

    fn finish_attachment(
        &mut self,
        fetched: FetchedVault,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        fetched.into_inner::<Result<Zeroizing<Vec<u8>>, VaultError>>().unwrap_or_else(|| {
            Err(VaultError::Unavailable(
                "(attachment): expected what this database's own read made | received: \
                 something else"
                    .to_owned(),
            ))
        })
    }

    fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
        Ok(self.entries("vault trash")?.trashed_ssh_key(item_id))
    }

    fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        self.entries("vault field")?.reveal(item_id, field, unix_seconds)
    }

    fn sync_capability(&mut self) -> Option<&mut dyn VaultSync> {
        Some(self)
    }

    fn quick_unlock_capability(&mut self) -> Option<&mut dyn VaultQuickUnlocking> {
        self.quick_unlock.is_some().then_some(self as &mut dyn VaultQuickUnlocking)
    }

    fn write_capability(&mut self) -> Option<&mut dyn VaultWriting> {
        // A file the user made read-only is not written, whatever the replacement could do:
        // a rename over it would succeed on Unix, and leave a copy behind on Windows.
        if read_only_reason(&self.location.database).is_some() {
            return None;
        }
        Some(self)
    }

    fn write_unavailable(&self) -> Option<String> {
        read_only_reason(&self.location.database)
    }

    fn database_capability(&mut self) -> Option<&mut dyn VaultDatabaseWriting> {
        // A read-only file is refused before this is asked for, by `write_unavailable`.
        Some(self)
    }

    fn key_change_capability(&mut self) -> Option<&mut dyn VaultKeyChanging> {
        // Even read-only: a change that saved the file must still be finished. The start
        // checks `write_unavailable` first.
        Some(self)
    }
}

/// Why the database file is not written: the user made it read-only (no write permission
/// on Unix, the read-only attribute on Windows, which the file's link points to as well).
/// `None` when it can be written, and when it cannot be looked at, which a write reports
/// in its own words.
fn read_only_reason(database: &Path) -> Option<String> {
    let metadata = fs::metadata(database).ok()?;
    metadata.permissions().readonly().then(|| {
        format!(
            "(database {}): expected a file that is not read-only | received: a read-only file; \
             make it writable to change it from here",
            database.display()
        )
    })
}

/// What reading the file again brought back, for [`VaultSync::finish_sync`].
struct Reread {
    generation: u64,
    key: CompositeKey,
    outcome: Result<OpenedFile, OpenFailure>,
}

/// The "sync" of a database file is reading it again: another program saved it.
impl VaultSync for KeePassAccount {
    fn last_sync(&self) -> Option<u64> {
        self.unlocked.as_ref().map(|unlocked| unlocked.read_at)
    }

    fn start_sync(&mut self) -> Result<VaultFetch, SyncError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(SyncError::Superseded(
                "(database reload): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let generation = self.generation;
        let key = unlocked.composite_key().map_err(SyncError::Unavailable)?;
        let location = self.location.clone();
        // Reading and deriving run without the account: a second for a large Argon2.
        Ok(Box::new(move || {
            let outcome = read_database_file(&location.database)
                .map_err(OpenFailure::Unavailable)
                .and_then(|(bytes, stamp)| open_database(&location, &bytes, stamp, &key));
            FetchedVault::new(Reread { generation, key, outcome })
        }))
    }

    fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError> {
        let Some(Reread { generation, key, outcome }) = fetched.into_inner::<Reread>() else {
            return Err(SyncError::Unavailable(
                "(database reload): expected what this database read | received: the answer of \
                 another vault"
                    .to_owned(),
            ));
        };
        if generation != self.generation || self.unlocked.is_none() {
            return Err(SyncError::Superseded(
                "(database reload): expected the vault as it was when the file was read | \
                 received: locked or unlocked again since"
                    .to_owned(),
            ));
        }
        match outcome {
            Ok(opened) => self.take(opened, key).map_err(SyncError::Unavailable),
            Err(OpenFailure::WrongKey) => Err(SyncError::Unavailable(format!(
                "(database {}): expected the file to open with the password that unlocked it | \
                 received: a file saved under another password or key file; the entries read \
                 before stay until the vault is locked, then unlock it with the new one",
                self.location.database.display()
            ))),
            Err(OpenFailure::Unavailable(reason)) => Err(SyncError::Unavailable(reason)),
        }
    }

    fn newer_copy_watch(&self) -> Option<Arc<dyn NewerCopyWatch>> {
        Some(Arc::clone(&self.watch) as Arc<dyn NewerCopyWatch>)
    }
}

/// The look at whether the database file changed since it was read.
#[derive(Debug)]
struct DatabaseWatch {
    database: PathBuf,
    /// The stamp of the file as last read, or as last reported changed.
    seen: Mutex<Option<FileStamp>>,
}

impl DatabaseWatch {
    fn of(database: &Path) -> Self {
        Self { database: database.to_owned(), seen: Mutex::new(None) }
    }

    /// Notes that the file was read when it looked like `stamp`.
    fn read(&self, stamp: FileStamp) {
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(stamp);
    }
}

impl NewerCopyWatch for DatabaseWatch {
    fn has_newer_copy(&self) -> bool {
        // A file that cannot be looked at now is not a newer copy: what was read stays.
        let Some(now) = stamp_of(&self.database) else { return false };
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = *seen != Some(now);
        *seen = Some(now);
        changed
    }
}

fn stamp_of(database: &Path) -> Option<FileStamp> {
    let file = fs::File::open(database).ok()?;
    let metadata = file.metadata().ok()?;
    Some(FileStamp::of(&file, &metadata))
}

/// An error of the reader, with the file it is about.
fn in_database(database: &Path, error: &KdbxError) -> String {
    format!("{error}; in the database {}", database.display())
}

/// Reads the database file whole, and takes its stamp from the handle it was read
/// through, so the stamp is of the bytes read and not of a file that replaced them.
fn read_database_file(database: &Path) -> Result<(Vec<u8>, FileStamp), String> {
    let unreadable = |error: std::io::Error| {
        format!(
            "(database {}): expected a file that can be read | received: {error}",
            database.display()
        )
    };
    let file = fs::File::open(database).map_err(unreadable)?;
    let metadata = file.metadata().map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(format!(
            "(database {}): expected a file | received: a directory or a device",
            database.display()
        ));
    }
    let limit = ParseLimits::HARD.max_file_bytes as u64;
    if metadata.len() > limit {
        return Err(format!(
            "(database {}): expected at most {limit} bytes | received: {}",
            database.display(),
            metadata.len()
        ));
    }
    let stamp = FileStamp::of(&file, &metadata);
    let mut bytes = Vec::new();
    // One byte past the limit shows a file that grew since its size was read.
    file.take(limit + 1).read_to_end(&mut bytes).map_err(unreadable)?;
    Ok((bytes, stamp))
}

/// Reads the key file. Wiped when dropped: it is half of the key, or all of it.
fn read_key_file(key_file: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let unavailable = |received: String| {
        VaultError::Unavailable(format!(
            "(key file {}): expected a file of at most {MAX_KEY_FILE_BYTES} bytes | received: \
             {received}",
            key_file.display()
        ))
    };
    let file = fs::File::open(key_file).map_err(|error| unavailable(error.to_string()))?;
    let metadata = file.metadata().map_err(|error| unavailable(error.to_string()))?;
    if !metadata.is_file() {
        return Err(unavailable("a directory or a device".to_owned()));
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(unavailable(format!("{} bytes", metadata.len())));
    }
    read_wiped(file, metadata.len()).map_err(|error| unavailable(error.to_string()))
}

/// The key derivation of a database as the shared limits measure it.
fn cost_of(kdf: Kdf) -> Result<KdfCost, String> {
    match kdf {
        Kdf::AesKdf { rounds } => Ok(KdfCost::AesKdf { rounds }),
        Kdf::Argon2 { variant, memory_bytes, iterations, parallelism, .. } => Ok(KdfCost::Argon2 {
            variant: match variant {
                chaveiro_kdbx::Argon2Variant::D => Argon2Variant::D,
                chaveiro_kdbx::Argon2Variant::Id => Argon2Variant::Id,
            },
            iterations,
            memory_kib: memory_bytes / 1024,
            parallelism: u64::from(parallelism),
        }),
        other => Err(format!(
            "(key derivation): expected AES-KDF, Argon2d or Argon2id | received: {other:?}"
        )),
    }
}

/// The key derivation cost of `header` when chaveiro runs it: never above a maximum,
/// and below a minimum only when the configuration accepts that. Nothing is derived here.
fn accepted_cost(header: &Header, accept_weak_kdf: bool) -> Result<KdfCost, String> {
    let cost = cost_of(header.kdf())?;
    cost.exceeds(&KdfLimits::FILE)
        .map_err(|error| format!("{error}; a file that asks for this much is not opened"))?;
    if let Some(shortfall) = cost.shortfall(&KdfLimits::FILE)
        && !accept_weak_kdf
    {
        return Err(format!(
            "{shortfall}; a key derived this cheaply is easy to guess: raise it in the \
             database's security settings with your KeePass client, or set `accept_weak_kdf = \
             true` in this vault's table of the configuration and restart the agent to open it \
             as it is"
        ));
    }
    Ok(cost)
}

/// The most the reader may spend on a derivation: the maximums of [`KdfLimits::FILE`],
/// which [`accepted_cost`] already checked in the same units.
fn transform_limits() -> TransformLimits {
    let limits = KdfLimits::FILE;
    TransformLimits {
        max_aes_rounds: limits.aes_kdf_rounds.max,
        max_argon2_memory_bytes: limits.argon2_memory_kib.max.saturating_mul(1024),
        max_argon2_iterations: limits.argon2_iterations.max,
        max_argon2_parallelism: u32::try_from(limits.argon2_parallelism.max).unwrap_or(u32::MAX),
    }
}

/// A database file opened with a key, on its way to the account, which seals what it keeps
/// of it ([`KeePassAccount::take`]).
struct OpenedFile {
    /// The entries as read, in plain until the account seals them.
    database: Database,
    /// The file as a write changes it, or why it cannot be written. The account keeps
    /// what a write asks of it, not the editor.
    editor: Result<Editor, String>,
    cost: KdfCost,
    stamp: FileStamp,
    /// The SHA-256 of the bytes read.
    digest: [u8; 32],
    /// The bytes read: ciphertext.
    bytes: Arc<[u8]>,
    /// The key the derivation gave for exactly these bytes.
    transformed: TransformedKey,
}

/// Why a database did not open.
#[derive(Debug)]
enum OpenFailure {
    /// The key is not the one the file was saved under.
    WrongKey,
    /// Anything else, in `expected | received` words.
    Unavailable(String),
}

/// Opens the database in `bytes` with `key`: judges the key derivation, runs it, checks
/// the key and reads the entries.
fn open_database(
    location: &KeePassLocation,
    bytes: &[u8],
    stamp: FileStamp,
    key: &CompositeKey,
) -> Result<OpenedFile, OpenFailure> {
    let failure = |error: KdbxError| {
        if error.is_wrong_key() {
            OpenFailure::WrongKey
        } else {
            OpenFailure::Unavailable(in_database(&location.database, &error))
        }
    };
    let header = Header::parse(bytes).map_err(failure)?;
    let cost = accepted_cost(&header, location.accept_weak_kdf).map_err(|reason| {
        OpenFailure::Unavailable(format!(
            "{reason}; in the database {}",
            location.database.display()
        ))
    })?;
    let transformed = header.transform(key, &transform_limits()).map_err(failure)?;
    open_transformed(bytes, &header, transformed, cost, stamp).map_err(failure)
}

/// Opens the database in `bytes` with the key `header` and the composite key made, for a
/// reader and for an editor.
fn open_transformed(
    bytes: &[u8],
    header: &Header,
    transformed: TransformedKey,
    cost: KdfCost,
    stamp: FileStamp,
) -> Result<OpenedFile, KdbxError> {
    // One decryption for both. A file that reads and cannot be rewritten stays readable,
    // and says why it is not written.
    let (database, editor) =
        Database::open_with_editor(bytes, header, &transformed, &ParseLimits::default())?;
    let editor = editor.map_err(|error| error.to_string());
    Ok(OpenedFile {
        database,
        editor,
        cost,
        stamp,
        digest: Sha256::digest(bytes).into(),
        bytes: Arc::from(bytes),
        transformed,
    })
}

/// What the key derivation of a database that just opened warrants a warning for:
/// settings under the recommendation, and settings weaker than the last time.
fn kdf_warnings(now: KdfCost, before: Option<KdfCost>) -> Vec<VaultWarning> {
    let mut warnings = Vec::new();
    if now.weakness(&KdfLimits::FILE).is_some() {
        warnings.push(VaultWarning::KdfWeak { settings: now.to_string() });
    }
    let weakened = before.is_some_and(|before| match now.compare_with(&before) {
        KdfComparison::Weaker => true,
        // Argon2 has no common measure with AES-KDF, but going back to it is a step down
        // by what a guess then costs on a graphics card.
        KdfComparison::DifferentAlgorithm => {
            matches!(now, KdfCost::AesKdf { .. }) && !matches!(before, KdfCost::AesKdf { .. })
        }
        KdfComparison::Same | KdfComparison::Stronger => false,
    });
    if let (true, Some(before)) = (weakened, before) {
        warnings
            .push(VaultWarning::KdfWeakened { before: before.to_string(), now: now.to_string() });
    }
    warnings
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
pub(crate) mod tests;
