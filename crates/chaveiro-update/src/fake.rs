// SPDX-License-Identifier: GPL-3.0-or-later

//! Fakes and fixtures for the tests of the updater and of the crates that use it: a source
//! that serves what a test hands it and records what was asked ([`ScriptedFeed`]), signing
//! keys that exist only in the test ([`TestKey`]), a manifest builder, and a state
//! directory that removes itself ([`TempState`]).
//!
//! No test reaches the real feed: the source is always this fake, or a loopback server in
//! `http`'s own tests.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{HashAlg, LineEnding, PrivateKey};

use crate::manifest::SignedManifest;
use crate::signers::{NAMESPACE, TrustedSigners};
use crate::source::{SourceError, UpdateSource};
use crate::store::UpdateStore;

/// An Ed25519 key made from a seed, which signs like `ssh-keygen -Y sign` does.
pub struct TestKey {
    private: PrivateKey,
}

impl TestKey {
    /// The key whose seed is 32 bytes of `seed`. Two seeds make two keys.
    #[must_use]
    pub fn from_seed(seed: u8) -> Self {
        let keypair = Ed25519Keypair::from_seed(&[seed; 32]);
        Self { private: PrivateKey::from(keypair) }
    }

    /// The armored signature of `message` in `namespace`.
    ///
    /// # Panics
    ///
    /// When the library cannot sign, which only an empty namespace causes.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn sign(&self, namespace: &str, message: &[u8]) -> String {
        self.private
            .sign(namespace, HashAlg::Sha512, message)
            .expect("(test signature): expected a signature | received: the library refused")
            .to_pem(LineEnding::LF)
            .expect("(test signature): expected PEM | received: the library refused")
    }

    /// `message` signed in the update namespace.
    #[must_use]
    pub fn sign_manifest(&self, message: &str) -> SignedManifest {
        SignedManifest {
            bytes: message.as_bytes().to_vec(),
            signature: self.sign(NAMESPACE, message.as_bytes()),
        }
    }

    /// `ssh-ed25519 AAAA...`, as `ssh-keygen` writes a public key without its comment.
    ///
    /// # Panics
    ///
    /// Never for a key this type made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn public_openssh(&self) -> String {
        self.private.public_key().to_openssh().expect("(test key): expected an OpenSSH line")
    }

    /// A line of an `allowed_signers` file that trusts this key for updates.
    #[must_use]
    pub fn allowed_signers_line(&self, principal: &str) -> String {
        format!("{principal} namespaces=\"{NAMESPACE}\" {}", self.public_openssh())
    }

    /// The signers that trust this key alone, as `chaveiro-sign`.
    ///
    /// # Panics
    ///
    /// Never for a key this type made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn trusted(&self) -> TrustedSigners {
        TrustedSigners::parse(&self.allowed_signers_line("chaveiro-sign"))
            .expect("(test signers): expected the line to parse")
    }

    /// The `SHA256:...` fingerprint of the public key.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.private.public_key().fingerprint(HashAlg::Sha256).to_string()
    }
}

/// A file of `tests/fixtures`: the manifest, signature, assets and signers that the
/// repository's own `sign-release.sh` made with throwaway keys.
///
/// # Panics
///
/// When the file is missing.
#[cfg(test)]
#[must_use]
#[allow(clippy::expect_used)]
pub fn fixture_text(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("(fixture {}): expected it to exist | received: {error}", path.display())
    })
}

/// The hexadecimal SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One asset line of a test manifest: the target, the kind (`tar.gz`, `zip`, `msi`,
/// `app.tar.gz`), the SHA-256 and the size it states.
pub struct AssetSpec {
    /// The target triple.
    pub target: &'static str,
    /// The kind name.
    pub kind: &'static str,
    /// The stated SHA-256.
    pub sha256: String,
    /// The stated size.
    pub size: u64,
}

impl AssetSpec {
    /// An asset that states the hash and size of `bytes`.
    #[must_use]
    pub fn of(target: &'static str, kind: &'static str, bytes: &[u8]) -> Self {
        Self { target, kind, sha256: sha256_hex(bytes), size: bytes.len() as u64 }
    }
}

/// The text of a schema 1 manifest, as the generator writes it.
#[must_use]
pub fn manifest_json(
    version: &str,
    channel: &str,
    published_at: &str,
    assets: &[AssetSpec],
) -> String {
    let mut targets: BTreeMap<&str, Vec<serde_json::Value>> = BTreeMap::new();
    for asset in assets {
        let extension = if asset.kind == "app.tar.gz" { "tar.gz" } else { asset.kind };
        targets.entry(asset.target).or_default().push(serde_json::json!({
            "kind": asset.kind,
            "url": format!(
                "https://github.com/chaveiro-rs/chaveiro/releases/download/v{version}/chaveiro-{version}-{}.{extension}",
                asset.target
            ),
            "sha256": asset.sha256,
            "size": asset.size,
        }));
    }
    let manifest = serde_json::json!({
        "schema": 1,
        "version": version,
        "channel": channel,
        "published_at": published_at,
        "targets": targets,
    });
    serde_json::to_string_pretty(&manifest).unwrap_or_default() + "\n"
}

/// A manifest of `version` on `channel` with one Linux archive, published on 2026-02-01.
#[must_use]
pub fn manifest_text(version: &str, channel: &str) -> String {
    manifest_json(
        version,
        channel,
        "2026-02-01T12:00:00Z",
        &[AssetSpec {
            target: "x86_64-unknown-linux-gnu",
            kind: "tar.gz",
            sha256: "a".repeat(64),
            size: 32,
        }],
    )
}

/// A manifest that lists the Linux archive twice.
#[must_use]
pub fn manifest_with_asset_twice() -> String {
    let asset = || AssetSpec {
        target: "x86_64-unknown-linux-gnu",
        kind: "tar.gz",
        sha256: "a".repeat(64),
        size: 32,
    };
    manifest_json("0.2.0", "stable", "2026-02-01T12:00:00Z", &[asset(), asset()])
}

/// The URL of a feed file under `base`.
#[must_use]
pub fn feed_url(base: &str, file: &str) -> String {
    format!("{base}/{file}")
}

/// A source that answers from a table and records every URL asked for. A URL the table does
/// not have is a 404, as a channel with no release is.
pub struct ScriptedFeed {
    answers: Mutex<BTreeMap<String, Result<Vec<u8>, SourceError>>>,
    asked: Mutex<Vec<String>>,
}

impl ScriptedFeed {
    /// A feed that has nothing.
    #[must_use]
    pub fn empty() -> Self {
        Self { answers: Mutex::new(BTreeMap::new()), asked: Mutex::new(Vec::new()) }
    }

    /// Serves `bytes` at `url`.
    #[must_use]
    pub fn serving(self, url: &str, bytes: &[u8]) -> Self {
        self.lock_answers().insert(url.to_owned(), Ok(bytes.to_vec()));
        self
    }

    /// Serves a signed manifest as `<base>/<channel>.json` and `.json.sig`.
    #[must_use]
    pub fn serving_channel(self, base: &str, channel: &str, signed: &SignedManifest) -> Self {
        self.serving(&feed_url(base, &format!("{channel}.json")), &signed.bytes)
            .serving(&feed_url(base, &format!("{channel}.json.sig")), signed.signature.as_bytes())
    }

    /// Fails `url` with `error`.
    #[must_use]
    pub fn failing(self, url: &str, error: SourceError) -> Self {
        self.lock_answers().insert(url.to_owned(), Err(error));
        self
    }

    /// Every URL asked for, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.lock_asked().clone()
    }

    #[allow(clippy::expect_used)]
    fn lock_answers(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<String, Result<Vec<u8>, SourceError>>> {
        self.answers.lock().expect("(ScriptedFeed): expected an unpoisoned table")
    }

    #[allow(clippy::expect_used)]
    fn lock_asked(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.asked.lock().expect("(ScriptedFeed): expected an unpoisoned log")
    }

    fn answer(&self, url: &str, limit: u64) -> Result<Vec<u8>, SourceError> {
        self.lock_asked().push(url.to_owned());
        match self.lock_answers().get(url) {
            None => Err(SourceError::Status { url: url.to_owned(), status: 404 }),
            Some(Err(error)) => Err(error.clone()),
            Some(Ok(bytes)) if bytes.len() as u64 > limit => {
                Err(SourceError::TooLarge { url: url.to_owned(), limit })
            }
            Some(Ok(bytes)) => Ok(bytes.clone()),
        }
    }
}

impl UpdateSource for ScriptedFeed {
    fn fetch(&self, url: &str, limit: usize) -> Result<Vec<u8>, SourceError> {
        self.answer(url, limit as u64)
    }

    fn download(&self, url: &str, limit: u64, sink: &mut dyn Write) -> Result<u64, SourceError> {
        let bytes = self.answer(url, limit)?;
        sink.write_all(&bytes).map_err(|error| SourceError::Sink {
            url: url.to_owned(),
            detail: error.to_string(),
        })?;
        Ok(bytes.len() as u64)
    }
}

/// A state directory in the system's temporary directory, removed when dropped.
pub struct TempState {
    path: PathBuf,
}

impl TempState {
    /// A new, empty directory. `name` says which test it is for.
    ///
    /// # Panics
    ///
    /// When the directory cannot be made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "chaveiro-update-test-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("(TempState): expected the directory to be made");
        Self { path }
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The updater's store in it.
    #[must_use]
    pub fn store(&self) -> UpdateStore {
        UpdateStore::new(&self.path)
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripted_feed_answers_and_records() {
        let feed = ScriptedFeed::empty().serving("https://feed/a", b"abc").failing(
            "https://feed/b",
            SourceError::Status { url: "https://feed/b".into(), status: 500 },
        );
        assert_eq!(feed.fetch("https://feed/a", 3).unwrap(), b"abc");
        assert!(matches!(feed.fetch("https://feed/a", 2), Err(SourceError::TooLarge { .. })));
        assert!(matches!(
            feed.fetch("https://feed/b", 9),
            Err(SourceError::Status { status: 500, .. })
        ));
        assert!(feed.fetch("https://feed/missing", 9).unwrap_err().is_not_found());
        let mut sink = Vec::new();
        assert_eq!(feed.download("https://feed/a", 10, &mut sink).unwrap(), 3);
        assert_eq!(sink, b"abc");
        assert_eq!(
            feed.requests(),
            [
                "https://feed/a",
                "https://feed/a",
                "https://feed/b",
                "https://feed/missing",
                "https://feed/a"
            ]
        );
    }

    #[test]
    fn a_temporary_state_removes_itself() {
        let path = {
            let temp = TempState::new("fake-drop");
            std::fs::write(temp.path().join("x"), b"x").unwrap();
            temp.path().to_path_buf()
        };
        assert!(
            !path.exists(),
            "(TempState): expected {} removed | received: it exists",
            path.display()
        );
    }

    #[test]
    fn test_keys_differ_by_seed_and_sign_what_openssh_verifies() {
        assert_ne!(TestKey::from_seed(1).public_openssh(), TestKey::from_seed(2).public_openssh());
        let key = TestKey::from_seed(3);
        assert!(key.sign(NAMESPACE, b"x").starts_with("-----BEGIN SSH SIGNATURE-----"));
        assert!(key.fingerprint().starts_with("SHA256:"));
    }

    #[test]
    fn the_manifest_builder_states_the_hash_and_size_of_the_asset() {
        let text = manifest_json(
            "0.2.0",
            "stable",
            "2026-02-01T12:00:00Z",
            &[AssetSpec::of("x86_64-unknown-linux-gnu", "tar.gz", b"abc")],
        );
        assert!(text.contains(&sha256_hex(b"abc")), "{text}");
        assert!(text.contains("\"size\": 3"), "{text}");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
