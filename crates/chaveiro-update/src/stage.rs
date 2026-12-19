// SPDX-License-Identifier: GPL-3.0-or-later

//! Downloading the asset of an update into the state directory, and checking it.
//!
//! The asset to fetch is the one of this machine's target and of the package kind the
//! install receipt names. Its URL, SHA-256 and size come from the signed manifest, which is
//! verified again here. The download is written to a `.part` file inside a private staging
//! directory, hashed as it arrives, stopped at the size the manifest states, and renamed to
//! its final name only when its length and hash match exactly. The signed manifest is
//! stored beside it last, so a staging directory that holds a manifest holds a complete,
//! checked download, which `update apply` verifies again before it uses it.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use chaveiro_platform::self_update::open_for_verification;

use crate::manifest::{AssetKind, ManifestProblem, SignedManifest};
use crate::signers::TrustedSigners;
use crate::source::{SourceError, UpdateSource};
use crate::store::{StoreError, UpdateStore};
use crate::version::Version;

/// A downloaded asset that matched the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    /// The release.
    pub version: Version,
    /// What the asset is.
    pub kind: AssetKind,
    /// Where the file is.
    pub path: PathBuf,
    /// Its size, as the manifest states.
    pub size: u64,
    /// Its SHA-256, as the manifest states.
    pub sha256: String,
}

/// Why an asset was not staged.
#[derive(Debug, PartialEq, Eq)]
pub enum StageError {
    /// The manifest did not verify when it was read again.
    Manifest(ManifestProblem),
    /// The manifest offers a version that is not newer than the installed one.
    NotNewer {
        /// The offered version, as written.
        offered: String,
        /// The installed version, as written.
        installed: String,
    },
    /// The release has no asset of this kind for this target.
    NoAsset {
        /// The target.
        target: String,
        /// The package kind.
        kind: AssetKind,
    },
    /// The download failed.
    Download(SourceError),
    /// The file that arrived is not the one the manifest describes.
    Mismatch {
        /// What differed: `size` or `sha256`.
        what: &'static str,
        /// What the manifest states.
        expected: String,
        /// What arrived.
        received: String,
    },
    /// A file or directory could not be made, written or renamed.
    Io {
        /// The path.
        path: PathBuf,
        /// What the system said.
        detail: String,
    },
    /// The staging directory could not be prepared.
    Store(StoreError),
    /// Nothing complete is staged: no manifest beside a download, or no download.
    NothingStaged {
        /// The staging directory.
        directory: PathBuf,
    },
}

impl fmt::Display for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest(problem) => problem.fmt(f),
            Self::NotNewer { offered, installed } => write!(
                f,
                "(update): expected a release newer than {installed} | received: {offered}"
            ),
            Self::NoAsset { target, kind } => write!(
                f,
                "(update manifest): expected a {} asset for {target} | received: none; this \
                 release has no package of that kind for this system",
                kind.as_str()
            ),
            Self::Download(error) => error.fmt(f),
            Self::Mismatch { what, expected, received } => write!(
                f,
                "(downloaded update {what}): expected {expected} | received: {received}; the \
                 download was discarded"
            ),
            Self::Io { path, detail } => {
                write!(
                    f,
                    "({}): expected to write the download | received: {detail}",
                    path.display()
                )
            }
            Self::Store(error) => error.fmt(f),
            Self::NothingStaged { directory } => write!(
                f,
                "({}): expected a downloaded update with its manifest | received: nothing; run \
                 `chaveiro update stage` first",
                directory.display()
            ),
        }
    }
}

impl std::error::Error for StageError {}

/// A file that hashes and counts what is written to it.
struct HashingFile {
    file: File,
    hasher: Sha256,
    written: u64,
}

impl Write for HashingFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let count = self.file.write(buffer)?;
        self.hasher.update(buffer.get(..count).unwrap_or_default());
        self.written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Downloads the asset of `kind` for `target` that `signed` describes, if it is newer than
/// `installed`, into the staging directory of `store`.
///
/// Whatever the staging directory held before is removed first, and it is removed again if
/// this fails, so it never holds a partial download.
///
/// # Errors
///
/// [`StageError`]: a manifest that no longer verifies, a release that is not newer, no
/// asset for this target and kind, a failed download, a size or hash that differs from the
/// manifest's, or a file that could not be written.
pub fn stage_asset(
    source: &dyn UpdateSource,
    signers: &TrustedSigners,
    store: &UpdateStore,
    signed: &SignedManifest,
    target: &str,
    kind: AssetKind,
    installed: &Version,
) -> Result<Staged, StageError> {
    let (manifest, _signer) = signed.open(signers).map_err(StageError::Manifest)?;
    if manifest.version <= *installed {
        return Err(StageError::NotNewer {
            offered: manifest.version.to_string(),
            installed: installed.to_string(),
        });
    }
    let asset = manifest
        .asset(target, kind)
        .ok_or_else(|| StageError::NoAsset { target: target.to_owned(), kind })?;
    let directory = store.reset_staged_directory().map_err(StageError::Store)?;
    let result = download_checked(source, store, signed, &directory, asset);
    if result.is_err() {
        let _ = fs::remove_dir_all(&directory);
    }
    result.map(|path| Staged {
        version: manifest.version.clone(),
        kind,
        path,
        size: asset.size,
        sha256: asset.sha256.clone(),
    })
}

/// A staged asset that matched the manifest, with what was hashed kept.
///
/// What is installed must be what was hashed, not what the path holds when the install gets
/// to it: the staging directory belongs to the user, and so does any program of theirs that
/// could put another file there between the check and the use. So the check keeps what it
/// hashed. An archive is read into memory (at most [`crate::manifest::LARGEST_ASSET`] bytes,
/// and exactly the size the signed manifest states) and unpacked from there, and for a
/// package that another program must open by its path (the MSI, for `msiexec`) the check keeps
/// the file open. On Windows that handle is opened so that nobody can write, rename or delete
/// the file while it is held. On Unix another program of the same user could still write to
/// an open file, which is why archives are not left to be read from it.
#[derive(Debug)]
pub struct Verified {
    staged: Staged,
    held: Held,
}

#[derive(Debug)]
enum Held {
    /// The hashed bytes of an archive.
    Bytes(Vec<u8>),
    /// The open file of a package that is used by its path.
    Handle(#[allow(dead_code, reason = "held open so that the file cannot change")] File),
}

impl Verified {
    /// A verified asset whose hashed `bytes` the caller already holds. The hash is not
    /// checked again here: this is for a caller that has just verified them, or a test.
    #[must_use]
    pub fn from_bytes(staged: Staged, bytes: Vec<u8>) -> Self {
        Self { staged, held: Held::Bytes(bytes) }
    }

    /// The asset, as the manifest describes it.
    #[must_use]
    pub fn staged(&self) -> &Staged {
        &self.staged
    }

    /// The bytes that were hashed, for an archive; `None` for a package kept open by path.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        match &self.held {
            Held::Bytes(bytes) => Some(bytes),
            Held::Handle(_) => None,
        }
    }
}

/// The staged asset, checked again from disk: the manifest beside it must still verify, the
/// release must still be newer than `installed`, and the file must still have the size and
/// SHA-256 the manifest states.
///
/// The staging directory is the user's, so nothing in it is trusted because `stage` put it
/// there: a program that wrote to it since is caught here, before the file is unpacked. The
/// returned [`Verified`] keeps the bytes that were hashed (or, on Windows, the file open and
/// locked against writes), so a swap after this check changes nothing that is installed.
///
/// # Errors
///
/// [`StageError`]: nothing staged, a manifest that does not verify, a release that is not
/// newer, no asset of this target and kind, or a file that is not the one the manifest
/// describes.
pub fn verify_staged(
    signers: &TrustedSigners,
    store: &UpdateStore,
    target: &str,
    kind: AssetKind,
    installed: &Version,
) -> Result<Verified, StageError> {
    let result = check_staged(signers, store, target, kind, installed);
    if matches!(result, Err(StageError::Mismatch { .. })) {
        // What the message says: a file that is not the one the manifest describes is gone.
        let _ = store.reset_staged_directory();
    }
    result
}

fn check_staged(
    signers: &TrustedSigners,
    store: &UpdateStore,
    target: &str,
    kind: AssetKind,
    installed: &Version,
) -> Result<Verified, StageError> {
    let directory = store.staged_directory();
    let signed = store
        .load_staged_manifest()
        .map_err(StageError::Store)?
        .ok_or_else(|| StageError::NothingStaged { directory: directory.clone() })?;
    let (manifest, _signer) = signed.open(signers).map_err(StageError::Manifest)?;
    if manifest.version <= *installed {
        return Err(StageError::NotNewer {
            offered: manifest.version.to_string(),
            installed: installed.to_string(),
        });
    }
    let asset = manifest
        .asset(target, kind)
        .ok_or_else(|| StageError::NoAsset { target: target.to_owned(), kind })?;
    let path = directory.join(&asset.file_name);
    let io_error =
        |error: io::Error| StageError::Io { path: path.clone(), detail: error.to_string() };
    // A link or a directory in the file's place is not the file `stage` wrote. This look is
    // for the message: the open below does not follow a link either.
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            StageError::NothingStaged { directory: directory.clone() }
        } else {
            io_error(error)
        }
    })?;
    if !metadata.is_file() {
        return Err(not_a_regular_file());
    }
    let mut file = open_for_verification(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            StageError::NothingStaged { directory: directory.clone() }
        } else if error.kind() == io::ErrorKind::InvalidInput {
            not_a_regular_file()
        } else {
            io_error(error)
        }
    })?;
    // From here on only this handle is looked at: its size, and the bytes read from it.
    let length = file.metadata().map_err(io_error)?.len();
    if length != asset.size {
        return Err(StageError::Mismatch {
            what: "size",
            expected: format!("{} bytes", asset.size),
            received: format!("{length} bytes"),
        });
    }
    let mut hasher = Sha256::new();
    // Read at most the stated size plus one byte: a file that grew meanwhile is not read to
    // its end.
    let mut reader = io::Read::take(&mut file, asset.size.saturating_add(1));
    let held = if kind == AssetKind::Msi {
        io::copy(&mut reader, &mut hasher_writer(&mut hasher)).map_err(io_error)?;
        None
    } else {
        let capacity = usize::try_from(asset.size).unwrap_or(0);
        let mut bytes = Vec::with_capacity(capacity);
        io::Read::read_to_end(&mut reader, &mut bytes).map_err(io_error)?;
        hasher.update(&bytes);
        Some(bytes)
    };
    let digest: String = hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
    if digest != asset.sha256 {
        return Err(StageError::Mismatch {
            what: "sha256",
            expected: asset.sha256.clone(),
            received: digest,
        });
    }
    Ok(Verified {
        staged: Staged {
            version: manifest.version.clone(),
            kind,
            path,
            size: asset.size,
            sha256: asset.sha256.clone(),
        },
        held: held.map_or(Held::Handle(file), Held::Bytes),
    })
}

fn not_a_regular_file() -> StageError {
    StageError::Mismatch {
        what: "file type",
        expected: "a regular file".to_owned(),
        received: "a link, a directory or a device".to_owned(),
    }
}

/// A writer that feeds a hash.
fn hasher_writer(hasher: &mut Sha256) -> impl Write + '_ {
    struct Feed<'a>(&'a mut Sha256);
    impl Write for Feed<'_> {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0.update(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    Feed(hasher)
}

fn download_checked(
    source: &dyn UpdateSource,
    store: &UpdateStore,
    signed: &SignedManifest,
    directory: &std::path::Path,
    asset: &crate::manifest::Asset,
) -> Result<PathBuf, StageError> {
    let io_error = |path: &std::path::Path, error: io::Error| StageError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    };
    // The file name was built by the manifest check from the version and target, so it has
    // no separator and cannot leave the directory.
    let part = directory.join(format!("{}.part", asset.file_name));
    let final_path = directory.join(&asset.file_name);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&part).map_err(|error| io_error(&part, error))?;
    let mut sink = HashingFile { file, hasher: Sha256::new(), written: 0 };
    // The limit is the size the manifest states: a server that sends more is cut off.
    source.download(&asset.url, asset.size, &mut sink).map_err(StageError::Download)?;
    sink.file.sync_all().map_err(|error| io_error(&part, error))?;

    if sink.written != asset.size {
        return Err(StageError::Mismatch {
            what: "size",
            expected: format!("{} bytes", asset.size),
            received: format!("{} bytes", sink.written),
        });
    }
    let digest: String = sink.hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
    if digest != asset.sha256 {
        return Err(StageError::Mismatch {
            what: "sha256",
            expected: asset.sha256.clone(),
            received: digest,
        });
    }
    fs::rename(&part, &final_path).map_err(|error| io_error(&final_path, error))?;
    // Last: the manifest marks the download as complete.
    store.save_staged_manifest(signed).map_err(StageError::Store)?;
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{AssetSpec, ScriptedFeed, TempState, TestKey, manifest_json, sha256_hex};

    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const ARCHIVE: &[u8] = b"pretend archive bytes";

    fn url(version: &str) -> String {
        url_of(version, "tar.gz")
    }

    fn url_of(version: &str, extension: &str) -> String {
        format!(
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v{version}/chaveiro-{version}-{TARGET}.{extension}"
        )
    }

    fn signed_release(key: &TestKey, version: &str, asset: AssetSpec) -> SignedManifest {
        key.sign_manifest(&manifest_json(version, "stable", "2026-02-01T12:00:00Z", &[asset]))
    }

    fn stage(
        key: &TestKey,
        feed: &ScriptedFeed,
        state: &TempState,
        signed: &SignedManifest,
        installed: &str,
    ) -> Result<Staged, StageError> {
        stage_asset(
            feed,
            &key.trusted(),
            &state.store(),
            signed,
            TARGET,
            AssetKind::TarGz,
            &installed.parse().unwrap(),
        )
    }

    fn files_in(directory: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[test]
    fn the_asset_is_downloaded_checked_and_staged_with_its_manifest() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        let feed = ScriptedFeed::empty().serving(&url("0.2.0"), ARCHIVE);
        let state = TempState::new("stage-ok");

        let staged = stage(&key, &feed, &state, &signed, "0.1.0").unwrap();
        assert_eq!(staged.version.as_str(), "0.2.0");
        assert_eq!(staged.kind, AssetKind::TarGz);
        assert_eq!(staged.size, ARCHIVE.len() as u64);
        assert_eq!(staged.sha256, sha256_hex(ARCHIVE));
        assert_eq!(fs::read(&staged.path).unwrap(), ARCHIVE);
        assert_eq!(
            files_in(&state.store().staged_directory()),
            [
                "chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
                "manifest.json",
                "manifest.json.sig"
            ]
        );
        assert_eq!(state.store().load_staged_manifest().unwrap(), Some(signed));
        assert_eq!(feed.requests(), [url("0.2.0")]);
    }

    #[test]
    fn a_download_with_another_hash_is_discarded() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        // Same length, other bytes.
        let tampered = b"pretend archive BYTES";
        assert_eq!(tampered.len(), ARCHIVE.len());
        let feed = ScriptedFeed::empty().serving(&url("0.2.0"), tampered);
        let state = TempState::new("stage-hash");

        let error = stage(&key, &feed, &state, &signed, "0.1.0").unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "(downloaded update sha256): expected {} | received: {}; the download was \
                 discarded",
                sha256_hex(ARCHIVE),
                sha256_hex(tampered)
            )
        );
        assert_eq!(files_in(&state.store().staged_directory()), Vec::<String>::new());
        assert_eq!(state.store().load_staged_manifest().unwrap(), None);
    }

    #[test]
    fn a_download_shorter_than_the_stated_size_is_discarded() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        let feed = ScriptedFeed::empty().serving(&url("0.2.0"), &ARCHIVE[..5]);
        let state = TempState::new("stage-short");
        let error = stage(&key, &feed, &state, &signed, "0.1.0").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(downloaded update size): expected 21 bytes | received: 5 bytes; the download was \
             discarded"
        );
        assert_eq!(files_in(&state.store().staged_directory()), Vec::<String>::new());
    }

    #[test]
    fn a_download_longer_than_the_stated_size_is_cut_off() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        let longer = [ARCHIVE, b"extra"].concat();
        let feed = ScriptedFeed::empty().serving(&url("0.2.0"), &longer);
        let state = TempState::new("stage-long");
        let error = stage(&key, &feed, &state, &signed, "0.1.0").unwrap_err();
        assert!(
            matches!(error, StageError::Download(SourceError::TooLarge { limit: 21, .. })),
            "(long download): expected it cut at the stated 21 bytes | received: {error}"
        );
        assert_eq!(files_in(&state.store().staged_directory()), Vec::<String>::new());
    }

    #[test]
    fn a_failed_download_leaves_nothing_staged() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        let state = TempState::new("stage-failed");
        // An earlier update, which the new attempt replaces even when it fails.
        let earlier = state.store().reset_staged_directory().unwrap();
        fs::write(earlier.join("chaveiro-0.1.5-x.tar.gz"), b"old").unwrap();
        let error = stage(&key, &ScriptedFeed::empty(), &state, &signed, "0.1.0").unwrap_err();
        assert!(
            matches!(&error, StageError::Download(source) if source.is_not_found()),
            "(missing asset): expected a 404 | received: {error}"
        );
        assert_eq!(files_in(&state.store().staged_directory()), Vec::<String>::new());
    }

    #[test]
    fn a_release_that_is_not_newer_is_not_downloaded() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        for installed in ["0.2.0", "0.3.0"] {
            let feed = ScriptedFeed::empty().serving(&url("0.2.0"), ARCHIVE);
            let state = TempState::new("stage-not-newer");
            let error = stage(&key, &feed, &state, &signed, installed).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("(update): expected a release newer than {installed} | received: 0.2.0")
            );
            assert_eq!(
                feed.requests(),
                Vec::<String>::new(),
                "(installed {installed}): no request"
            );
        }
    }

    #[test]
    fn a_manifest_that_no_longer_verifies_is_not_trusted_for_a_download() {
        let key = TestKey::from_seed(1);
        let mut signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        signed.bytes.push(b' ');
        let feed = ScriptedFeed::empty().serving(&url("0.2.0"), ARCHIVE);
        let state = TempState::new("stage-tampered");
        let error = stage(&key, &feed, &state, &signed, "0.1.0").unwrap_err();
        assert!(matches!(error, StageError::Manifest(_)), "{error}");
        assert_eq!(feed.requests(), Vec::<String>::new());
    }

    #[test]
    fn a_release_without_an_asset_for_this_install_is_reported() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(
            &key,
            "0.2.0",
            AssetSpec::of("aarch64-apple-darwin", "app.tar.gz", ARCHIVE),
        );
        let feed = ScriptedFeed::empty();
        let state = TempState::new("stage-no-asset");
        let error = stage(&key, &feed, &state, &signed, "0.1.0").unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(update manifest): expected a tar.gz asset for x86_64-unknown-linux-gnu | received: none"
            ),
            "{error}"
        );
        assert_eq!(feed.requests(), Vec::<String>::new());
    }

    #[test]
    fn an_unwritable_staging_directory_is_an_io_error_naming_the_path() {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        let feed = ScriptedFeed::empty().serving(&url("0.2.0"), ARCHIVE);
        let state = TempState::new("stage-io");
        // A file where the directory `update` must be.
        fs::write(state.path().join("update"), b"in the way").unwrap();
        let error = stage(&key, &feed, &state, &signed, "0.1.0").unwrap_err();
        assert!(
            matches!(&error, StageError::Store(store) if store.to_string().contains("staging directory")),
            "(staging directory): expected a store error naming it | received: {error}"
        );
    }

    fn verify(key: &TestKey, state: &TempState, installed: &str) -> Result<Verified, StageError> {
        verify_staged(
            &key.trusted(),
            &state.store(),
            TARGET,
            AssetKind::TarGz,
            &installed.parse().unwrap(),
        )
    }

    /// A release staged in a fresh state directory, and the path of its file.
    fn staged_release(key: &TestKey, name: &str) -> (TempState, PathBuf) {
        let signed = signed_release(key, "0.2.0", AssetSpec::of(TARGET, "tar.gz", ARCHIVE));
        let feed = ScriptedFeed::empty().serving(&url("0.2.0"), ARCHIVE);
        let state = TempState::new(name);
        let staged = stage(key, &feed, &state, &signed, "0.1.0").unwrap();
        (state, staged.path)
    }

    #[test]
    fn a_staged_download_verifies_again_from_disk() {
        let key = TestKey::from_seed(1);
        let (state, path) = staged_release(&key, "verify-ok");
        let verified = verify(&key, &state, "0.1.0").unwrap();
        assert_eq!(verified.staged().path, path);
        assert_eq!(verified.staged().version.as_str(), "0.2.0");
        assert_eq!(verified.staged().sha256, sha256_hex(ARCHIVE));
        assert_eq!(verified.bytes(), Some(ARCHIVE), "(archive bytes): expected the hashed ones");
    }

    /// The staged file swapped for other bytes after it verified, as a program of the user's
    /// could: renamed over it, where a rename is allowed.
    #[test]
    fn what_is_installed_is_what_was_hashed_when_the_file_is_swapped_after_the_check() {
        let key = TestKey::from_seed(1);
        let (state, path) = staged_release(&key, "verify-swapped");
        let verified = verify(&key, &state, "0.1.0").unwrap();
        let evil = vec![b'!'; ARCHIVE.len()];
        let other = path.with_extension("other");
        fs::write(&other, &evil).unwrap();
        fs::rename(&other, &path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), evil, "(setup): expected the swap to have happened");
        assert_eq!(
            verified.bytes(),
            Some(ARCHIVE),
            "(archive bytes after a swap): expected the hashed ones, not the file's"
        );
    }

    /// The same, written in place through another handle: the bytes kept in memory do not
    /// follow the file.
    #[test]
    fn what_is_installed_is_what_was_hashed_when_the_file_is_written_after_the_check() {
        let key = TestKey::from_seed(1);
        let (state, path) = staged_release(&key, "verify-rewritten");
        let verified = verify(&key, &state, "0.1.0").unwrap();
        fs::write(&path, vec![b'!'; ARCHIVE.len()]).unwrap();
        assert_eq!(verified.bytes(), Some(ARCHIVE), "(archive bytes after a rewrite)");
    }

    /// A package used by its path (the MSI) stays open after the check, and on Windows that
    /// handle denies every other program a write, a rename and a delete.
    #[cfg(windows)]
    #[test]
    fn a_package_used_by_its_path_cannot_be_changed_or_reached_another_way_while_the_check_holds_it()
     {
        let key = TestKey::from_seed(1);
        let signed = signed_release(&key, "0.2.0", AssetSpec::of(TARGET, "msi", ARCHIVE));
        let feed = ScriptedFeed::empty().serving(&url_of("0.2.0", "msi"), ARCHIVE);
        let state = TempState::new("verify-held");
        stage_asset(
            &feed,
            &key.trusted(),
            &state.store(),
            &signed,
            TARGET,
            AssetKind::Msi,
            &"0.1.0".parse().unwrap(),
        )
        .unwrap();
        let verified = verify_staged(
            &key.trusted(),
            &state.store(),
            TARGET,
            AssetKind::Msi,
            &"0.1.0".parse().unwrap(),
        )
        .unwrap();
        let path = verified.staged().path.clone();
        assert_eq!(verified.bytes(), None, "(msi): expected the file kept open, not read");
        assert!(fs::write(&path, b"other").is_err(), "(write while held): expected a violation");
        assert!(
            fs::rename(&path, path.with_extension("moved")).is_err(),
            "(rename while held): expected a violation"
        );
        // The path is what `msiexec` opens, so what leads to it must not change either: no
        // directory above the file can be renamed (to put another one in its place) while the
        // file is held, up to and including the state directory.
        let mut directory = path.parent();
        while let Some(above) = directory {
            let renamed = above
                .with_file_name(format!("{}-moved", above.file_name().unwrap().to_string_lossy()));
            assert!(
                fs::rename(above, &renamed).is_err(),
                "(rename of {} while the file under it is held): expected a violation",
                above.display()
            );
            if above == state.path() {
                break;
            }
            directory = above.parent();
        }
        drop(verified);
        assert!(fs::write(&path, b"other").is_ok(), "(write after release): expected success");
        // The control for the renames above: the same rename works once nothing is held, so
        // it was the held file that stopped it and not something else about the directory.
        let staging = path.parent().unwrap();
        let renamed = staging.with_file_name("staged-moved");
        assert!(
            fs::rename(staging, &renamed).is_ok(),
            "(rename of the directory after release): expected success"
        );
    }

    #[test]
    fn a_staged_file_that_changed_since_it_was_checked_is_refused() {
        let key = TestKey::from_seed(1);
        for (what, replacement) in [
            ("same size, other bytes", vec![b'x'; ARCHIVE.len()]),
            ("shorter", b"short".to_vec()),
            ("longer", vec![b'y'; ARCHIVE.len() + 10]),
        ] {
            let (state, path) = staged_release(&key, "verify-changed");
            fs::write(&path, &replacement).unwrap();
            let error = verify(&key, &state, "0.1.0").unwrap_err();
            assert!(
                matches!(&error, StageError::Mismatch { what: field, .. } if *field == "size" || *field == "sha256"),
                "({what}): expected a size or sha256 mismatch | received: {error}"
            );
        }
    }

    #[test]
    fn a_staged_manifest_that_does_not_verify_or_is_not_newer_is_refused() {
        let key = TestKey::from_seed(1);
        let (state, _path) = staged_release(&key, "verify-manifest");
        // Signed by another key: the embedded keys of the program do not know it.
        let stranger = TestKey::from_seed(2);
        let error = verify_staged(
            &stranger.trusted(),
            &state.store(),
            TARGET,
            AssetKind::TarGz,
            &"0.1.0".parse().unwrap(),
        )
        .unwrap_err();
        assert!(matches!(error, StageError::Manifest(_)), "(wrong keys): {error}");
        let error = verify(&key, &state, "0.2.0").unwrap_err();
        assert!(matches!(error, StageError::NotNewer { .. }), "(installed 0.2.0): {error}");
    }

    #[test]
    fn nothing_staged_and_a_link_in_the_files_place_are_refused() {
        let key = TestKey::from_seed(1);
        let empty = TempState::new("verify-empty");
        let error = verify(&key, &empty, "0.1.0").unwrap_err();
        assert!(
            matches!(&error, StageError::NothingStaged { .. })
                && error.to_string().contains("chaveiro update stage"),
            "(nothing staged): expected the instruction | received: {error}"
        );

        let (state, path) = staged_release(&key, "verify-directory");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let error = verify(&key, &state, "0.1.0").unwrap_err();
        assert!(
            matches!(&error, StageError::Mismatch { what: "file type", .. }),
            "(a directory in the file's place): {error}"
        );
        assert!(
            fs::read_dir(state.store().staged_directory()).unwrap().next().is_none(),
            "(staging directory): expected it emptied after a mismatch"
        );
    }
}
