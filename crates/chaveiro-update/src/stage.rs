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
#[derive(Debug)]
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
        format!(
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v{version}/chaveiro-{version}-{TARGET}.tar.gz"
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
}
