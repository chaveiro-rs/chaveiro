// SPDX-License-Identifier: GPL-3.0-or-later

//! What the updater keeps in the state directory, and how it keeps it.
//!
//! ```text
//! <state>/update-state.json          the last manifest seen per channel, the last attempt
//! <state>/update/lock                the lock one process holds while it checks, stages or applies
//! <state>/update/latest/manifest.json, manifest.json.sig
//!                                    the newest manifest that verified, as fetched
//! <state>/update/staged/             a downloaded asset with the manifest that vouches for it
//! ```
//!
//! Every file is written whole and put in place by a rename ([`replace_file`]), so a crash
//! leaves the old file or the new one. Every read is bounded and refuses what is not a plain
//! file. The files are the user's: a program running as the user can write them, which this
//! design does not defend against beyond what it can check again. Nothing read back is
//! trusted on its word: the manifest is verified again with the embedded keys each time it
//! is read, and the staged asset is hashed again before it is used.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chaveiro_platform::safe_replace::{SystemSteps, replace_file};
use serde::{Deserialize, Serialize};

use crate::Channel;
use crate::manifest::{LONGEST_MANIFEST, SignedManifest, read_timestamp};
use crate::signers::LONGEST_SIGNATURE;
use crate::version::Version;

/// The largest `update-state.json` read. It holds two channels and a time.
const LONGEST_STATE: usize = 16 * 1024;

/// What the store says of something else where one of its files should be.
const NOT_A_STORE_FILE: &str = "a link, a directory or a device where a plain file is expected";

/// The newest manifest of a channel the updater has verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// Its version.
    pub version: String,
    /// Its `published_at`, as signed.
    pub published_at: String,
}

impl Seen {
    /// The version and the time this entry records.
    ///
    /// # Errors
    ///
    /// What field is not a semantic version or a UTC time, and its value.
    pub fn parsed(&self) -> Result<(Version, SystemTime), String> {
        let version = self.version.parse().map_err(|_| {
            format!("expected a semantic version in seen.version | received: {:?}", self.version)
        })?;
        let published_at = read_timestamp(&self.published_at).ok_or_else(|| {
            format!("expected a UTC time in seen.published_at | received: {:?}", self.published_at)
        })?;
        Ok((version, published_at))
    }

    /// Whether `self` is not older than `other`, in version and in publication time, so that
    /// keeping it never lowers what the machine has seen.
    fn is_at_least(&self, other: &Seen) -> bool {
        match (self.parsed(), other.parsed()) {
            (Ok((version, time)), Ok((other_version, other_time))) => {
                version >= other_version && time >= other_time
            }
            // An entry that cannot be read is never better than one that can.
            (Ok(_), Err(_)) => true,
            (Err(_), _) => false,
        }
    }
}

/// The updater's memory between runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    /// The newest manifest verified on each channel (`stable`, `beta`). A manifest published
    /// before it, or for a lower version, is refused: the feed serving an old, validly signed
    /// manifest again is how an update is rolled back to a release with a known flaw.
    #[serde(default)]
    pub seen: BTreeMap<String, Seen>,
    /// When the last check began, in seconds since the epoch. It is written before the first
    /// request, so a check that fails is not tried again for the day.
    #[serde(default)]
    pub last_attempt: Option<u64>,
}

impl UpdateState {
    /// The newest manifest seen on `channel`.
    #[must_use]
    pub fn seen_on(&self, channel: Channel) -> Option<&Seen> {
        self.seen.get(channel.as_str())
    }

    /// Records that `channel` was seen at `seen`, unless the state already holds a manifest
    /// that is newer in version or in publication time: what was seen only goes up, so a
    /// process that read the state long ago cannot lower the floor a newer one raised.
    pub fn remember(&mut self, channel: Channel, seen: Seen) {
        match self.seen.get(channel.as_str()) {
            Some(kept) if !seen.is_at_least(kept) => {}
            _ => {
                self.seen.insert(channel.as_str().to_owned(), seen);
            }
        }
    }

    /// When the last check began.
    #[must_use]
    pub fn last_attempt_at(&self) -> Option<SystemTime> {
        self.last_attempt.map(|seconds| UNIX_EPOCH + Duration::from_secs(seconds))
    }
}

/// What reading or writing the updater's files failed on.
#[derive(Debug, PartialEq, Eq)]
pub struct StoreError {
    path: PathBuf,
    what: &'static str,
    detail: String,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "({}): expected to {} | received: {}",
            self.path.display(),
            self.what,
            self.detail
        )
    }
}

impl std::error::Error for StoreError {}

/// The updater's files in a state directory.
#[derive(Debug, Clone)]
pub struct UpdateStore {
    state_dir: PathBuf,
}

impl UpdateStore {
    /// The store in `state_dir`, the agent's state directory.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self { state_dir: state_dir.to_path_buf() }
    }

    /// `update-state.json`.
    #[must_use]
    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("update-state.json")
    }

    fn latest_directory(&self) -> PathBuf {
        self.state_dir.join("update").join("latest")
    }

    /// The directory a downloaded asset waits in.
    #[must_use]
    pub fn staged_directory(&self) -> PathBuf {
        self.state_dir.join("update").join("staged")
    }

    /// What the last runs recorded. A file that is not there is an empty memory; one that is
    /// there and cannot be read is an error, never an empty memory, so a damaged file does not
    /// switch the refusal of an old manifest off.
    ///
    /// # Errors
    ///
    /// The file cannot be read, is too large, or is not what [`save_state`](Self::save_state)
    /// writes. The message names the file, which the user may delete to start over.
    pub fn load_state(&self) -> Result<UpdateState, StoreError> {
        let path = self.state_file();
        let fail = |detail: String| StoreError {
            path: path.clone(),
            what: "read the update state; delete the file to forget it",
            detail,
        };
        let Some(bytes) = read_plain_file(&path, LONGEST_STATE, NOT_A_STORE_FILE)
            .map_err(|error| fail(error.to_string()))?
        else {
            return Ok(UpdateState::default());
        };
        let state: UpdateState =
            serde_json::from_slice(&bytes).map_err(|error| fail(format!("{error}")))?;
        // A value that cannot be read back would switch the refusal of an old manifest off
        // for its channel, so it stops every user of the state, not just the check.
        for (channel, seen) in &state.seen {
            seen.parsed().map_err(|problem| fail(format!("{problem} (channel {channel})")))?;
        }
        Ok(state)
    }

    /// `update/lock`, the file [`try_lock`](Self::try_lock) locks.
    #[must_use]
    pub fn lock_file(&self) -> PathBuf {
        self.state_dir.join("update").join("lock")
    }

    /// Takes the lock every process that checks, stages or applies holds for the whole run,
    /// without waiting. Two runs at once could each read the state, and the slower one write
    /// back an older `seen`; both could unpack into the same `.part` file.
    ///
    /// The operating system releases it when its holder ends, however it ends.
    ///
    /// # Errors
    ///
    /// The lock file cannot be made or is not a plain file.
    pub fn try_lock(&self) -> Result<Option<UpdateLock>, StoreError> {
        let path = self.lock_file();
        let fail = |error: io::Error| StoreError {
            path: path.clone(),
            what: "open the update lock file",
            detail: error.to_string(),
        };
        if let Some(directory) = path.parent() {
            make_private_directory(directory).map_err(fail)?;
        }
        // A link or a directory at the path is refused, as for every file of the store.
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(fail(io::Error::new(io::ErrorKind::InvalidData, NOT_A_STORE_FILE)));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(fail(error)),
        }
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(fail)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(UpdateLock { _file: file })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(error)) => Err(fail(error)),
        }
    }

    /// Writes the state whole, replacing the old one by a rename.
    ///
    /// # Errors
    ///
    /// The directory or the file cannot be written.
    pub fn save_state(&self, state: &UpdateState) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(state).map_err(|error| StoreError {
            path: self.state_file(),
            what: "write the update state",
            detail: error.to_string(),
        })?;
        write_whole(&self.state_file(), &bytes)
    }

    /// The newest manifest that verified, with its signature, as it was fetched. `None` when
    /// no check has found one. The caller verifies it again.
    ///
    /// # Errors
    ///
    /// A file cannot be read or is too large.
    pub fn load_latest(&self) -> Result<Option<SignedManifest>, StoreError> {
        let directory = self.latest_directory();
        read_signed_manifest(&directory)
    }

    /// Keeps `signed`, which verified, as the newest manifest.
    ///
    /// # Errors
    ///
    /// A file cannot be written.
    pub fn save_latest(&self, signed: &SignedManifest) -> Result<(), StoreError> {
        let directory = self.latest_directory();
        write_signed_manifest(&directory, signed)
    }

    /// The staged manifest and signature, which sit beside the downloaded asset.
    ///
    /// # Errors
    ///
    /// A file cannot be read or is too large.
    pub fn load_staged_manifest(&self) -> Result<Option<SignedManifest>, StoreError> {
        read_signed_manifest(&self.staged_directory())
    }

    /// Makes an empty staging directory, removing whatever an earlier update left in it.
    ///
    /// # Errors
    ///
    /// The directory cannot be removed or made.
    pub fn reset_staged_directory(&self) -> Result<PathBuf, StoreError> {
        let directory = self.staged_directory();
        let fail = |what, error: io::Error| StoreError {
            path: directory.clone(),
            what,
            detail: error.to_string(),
        };
        match fs::remove_dir_all(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(fail("clear the staging directory", error)),
        }
        make_private_directory(&directory)
            .map_err(|error| fail("make the staging directory", error))?;
        Ok(directory)
    }

    /// Keeps `signed` in the staging directory, next to the asset it vouches for. Written
    /// last: a directory with a manifest holds a complete download.
    ///
    /// # Errors
    ///
    /// A file cannot be written.
    pub fn save_staged_manifest(&self, signed: &SignedManifest) -> Result<(), StoreError> {
        write_signed_manifest(&self.staged_directory(), signed)
    }
}

/// The lock of the update files, held while the value lives.
#[derive(Debug)]
pub struct UpdateLock {
    _file: fs::File,
}

const MANIFEST_FILE: &str = "manifest.json";
const SIGNATURE_FILE: &str = "manifest.json.sig";

fn read_signed_manifest(directory: &Path) -> Result<Option<SignedManifest>, StoreError> {
    let fail = |path: &Path, error: io::Error| StoreError {
        path: path.to_path_buf(),
        what: "read the stored manifest",
        detail: error.to_string(),
    };
    let manifest_path = directory.join(MANIFEST_FILE);
    let signature_path = directory.join(SIGNATURE_FILE);
    let Some(bytes) = read_plain_file(&manifest_path, LONGEST_MANIFEST, NOT_A_STORE_FILE)
        .map_err(|error| fail(&manifest_path, error))?
    else {
        return Ok(None);
    };
    let Some(signature) = read_plain_file(&signature_path, LONGEST_SIGNATURE, NOT_A_STORE_FILE)
        .map_err(|error| fail(&signature_path, error))?
    else {
        return Ok(None);
    };
    let signature = String::from_utf8(signature).map_err(|_| {
        fail(&signature_path, io::Error::new(io::ErrorKind::InvalidData, "not text"))
    })?;
    Ok(Some(SignedManifest { bytes, signature }))
}

fn write_signed_manifest(directory: &Path, signed: &SignedManifest) -> Result<(), StoreError> {
    // The signature first: a reader that finds the manifest finds the signature too.
    write_whole(&directory.join(SIGNATURE_FILE), signed.signature.as_bytes())?;
    write_whole(&directory.join(MANIFEST_FILE), &signed.bytes)
}

/// Reads at most `limit` bytes of the plain file at `path`. `None` when it is not there. A
/// link, a directory or a device is refused with the message `refusal`, and so is a file
/// longer than `limit`: its length is never trusted, only what was read.
pub(crate) fn read_plain_file(
    path: &Path,
    limit: usize,
    refusal: &'static str,
) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, refusal)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut bytes = Vec::new();
    let read = fs::File::open(path)?.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if read > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("more than {limit} bytes")));
    }
    Ok(Some(bytes))
}

fn write_whole(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let fail = |error: io::Error| StoreError {
        path: path.to_path_buf(),
        what: "write the file",
        detail: error.to_string(),
    };
    if let Some(directory) = path.parent() {
        make_private_directory(directory).map_err(fail)?;
    }
    replace_file(path, bytes, &SystemSteps::new(), &mut |_| Ok(())).map_err(fail)
}

/// Makes `directory` and its missing parents, closed to other users where the system has a
/// mode to say so.
pub(crate) fn make_private_directory(directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::TempState;

    fn state_with_a_stable_release() -> UpdateState {
        let mut state = UpdateState { last_attempt: Some(1_770_000_000), ..UpdateState::default() };
        state.seen.insert(
            "stable".into(),
            Seen { version: "0.2.0".into(), published_at: "2026-02-01T12:00:00Z".into() },
        );
        state
    }

    #[test]
    fn a_state_that_was_never_written_is_empty() {
        let temp = TempState::new("store-empty");
        let state = temp.store().load_state().unwrap();
        assert_eq!(state, UpdateState::default());
        assert_eq!(state.last_attempt_at(), None);
    }

    #[test]
    fn the_state_round_trips_and_leaves_no_temporary_file() {
        let temp = TempState::new("store-round-trip");
        let store = temp.store();
        let state = state_with_a_stable_release();
        store.save_state(&state).unwrap();
        assert_eq!(store.load_state().unwrap(), state);
        assert_eq!(state.last_attempt_at(), Some(UNIX_EPOCH + Duration::from_secs(1_770_000_000)));
        assert_eq!(state.seen_on(Channel::Stable).unwrap().version, "0.2.0");
        assert!(state.seen_on(Channel::Beta).is_none());
        let names: Vec<String> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["update-state.json"], "(state directory): expected only the state");
    }

    #[test]
    fn a_damaged_state_is_an_error_that_names_the_file_not_an_empty_memory() {
        let temp = TempState::new("store-damaged");
        fs::write(temp.path().join("update-state.json"), b"{ not json").unwrap();
        let error = temp.store().load_state().unwrap_err().to_string();
        assert!(
            error.contains("update-state.json")
                && error.contains("expected to read the update state; delete the file"),
            "(damaged state): expected the file named and the way out | received: {error}"
        );
    }

    #[test]
    fn a_state_over_the_bound_is_refused_without_reading_it_all() {
        let temp = TempState::new("store-large");
        fs::write(temp.path().join("update-state.json"), vec![b' '; LONGEST_STATE + 1]).unwrap();
        let error = temp.store().load_state().unwrap_err().to_string();
        assert!(error.contains(&format!("more than {LONGEST_STATE} bytes")), "{error}");
    }

    #[test]
    fn a_directory_where_the_state_belongs_is_refused() {
        let temp = TempState::new("store-directory");
        fs::create_dir(temp.path().join("update-state.json")).unwrap();
        let error = temp.store().load_state().unwrap_err().to_string();
        assert!(error.contains("a plain file is expected"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_where_the_state_belongs_is_refused() {
        let temp = TempState::new("store-link");
        let target = temp.path().join("elsewhere");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, temp.path().join("update-state.json")).unwrap();
        let error = temp.store().load_state().unwrap_err().to_string();
        assert!(error.contains("a plain file is expected"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn the_state_is_written_for_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempState::new("store-mode");
        let store = temp.store();
        store.save_state(&UpdateState::default()).unwrap();
        let mode = fs::metadata(store.state_file()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "(update-state.json mode): expected 0o600 | received: {mode:o}");
    }

    #[test]
    fn the_latest_manifest_round_trips_with_its_signature() {
        let temp = TempState::new("store-latest");
        let store = temp.store();
        assert_eq!(store.load_latest().unwrap(), None);
        let signed = SignedManifest { bytes: b"{\"schema\":1}".to_vec(), signature: "sig".into() };
        store.save_latest(&signed).unwrap();
        assert_eq!(store.load_latest().unwrap(), Some(signed));
    }

    #[test]
    fn a_manifest_without_its_signature_is_not_a_manifest() {
        let temp = TempState::new("store-half");
        let store = temp.store();
        store
            .save_latest(&SignedManifest { bytes: b"{}".to_vec(), signature: "sig".into() })
            .unwrap();
        fs::remove_file(temp.path().join("update").join("latest").join(SIGNATURE_FILE)).unwrap();
        assert_eq!(store.load_latest().unwrap(), None);
    }

    #[test]
    fn resetting_the_staging_directory_removes_the_earlier_update() {
        let temp = TempState::new("store-staged");
        let store = temp.store();
        let directory = store.reset_staged_directory().unwrap();
        fs::write(directory.join("chaveiro-0.1.0-x.tar.gz"), b"old").unwrap();
        store
            .save_staged_manifest(&SignedManifest { bytes: b"{}".to_vec(), signature: "s".into() })
            .unwrap();
        assert!(store.load_staged_manifest().unwrap().is_some());
        let again = store.reset_staged_directory().unwrap();
        assert_eq!(again, directory);
        assert_eq!(fs::read_dir(&again).unwrap().count(), 0, "(staged): expected it empty");
        assert_eq!(store.load_staged_manifest().unwrap(), None);
    }

    #[test]
    fn a_seen_entry_that_cannot_be_read_is_refused_when_the_state_is_loaded() {
        let temp = TempState::new("store-unreadable-seen");
        for (field, text) in [
            (
                "seen.version",
                r#"{"seen":{"stable":{"version":"x","published_at":"2026-02-01T12:00:00Z"}}}"#,
            ),
            (
                "seen.published_at",
                r#"{"seen":{"beta":{"version":"0.2.0","published_at":"yesterday"}}}"#,
            ),
        ] {
            fs::write(temp.path().join("update-state.json"), text).unwrap();
            let error = temp.store().load_state().unwrap_err().to_string();
            assert!(
                error.contains(field) && error.contains("update-state.json"),
                "(state with a bad {field}): expected the field and the file named | received: {error}"
            );
        }
    }

    fn seen(version: &str, published_at: &str) -> Seen {
        Seen { version: version.into(), published_at: published_at.into() }
    }

    #[test]
    fn what_was_seen_only_goes_up() {
        let mut state = UpdateState::default();
        state.remember(Channel::Stable, seen("0.3.0", "2026-03-01T12:00:00Z"));
        // Older in version, older in time, or both: none of them lowers the floor.
        state.remember(Channel::Stable, seen("0.2.0", "2026-03-01T12:00:00Z"));
        state.remember(Channel::Stable, seen("0.3.0", "2026-02-01T12:00:00Z"));
        state.remember(Channel::Stable, seen("0.2.0", "2026-02-01T12:00:00Z"));
        assert_eq!(state.seen_on(Channel::Stable), Some(&seen("0.3.0", "2026-03-01T12:00:00Z")));
        state.remember(Channel::Stable, seen("0.3.1", "2026-03-02T12:00:00Z"));
        assert_eq!(state.seen_on(Channel::Stable), Some(&seen("0.3.1", "2026-03-02T12:00:00Z")));
        assert_eq!(state.seen_on(Channel::Beta), None, "(beta): expected the other channel alone");
    }

    #[test]
    fn the_lock_is_held_by_one_taker_at_a_time_and_freed_when_dropped() {
        let temp = TempState::new("store-lock");
        let store = temp.store();
        let first = store.try_lock().unwrap();
        assert!(first.is_some(), "(first taker): expected the lock");
        assert!(
            store.try_lock().unwrap().is_none(),
            "(second taker while the first holds it): expected none | the lock file is {}",
            store.lock_file().display()
        );
        drop(first);
        assert!(
            store.try_lock().unwrap().is_some(),
            "(after the first is dropped): expected it free"
        );
    }

    #[test]
    fn a_directory_where_the_lock_file_belongs_is_refused() {
        let temp = TempState::new("store-lock-directory");
        let store = temp.store();
        fs::create_dir_all(store.lock_file()).unwrap();
        let error = store.try_lock().unwrap_err().to_string();
        assert!(error.contains("a plain file is expected"), "{error}");
    }
}
