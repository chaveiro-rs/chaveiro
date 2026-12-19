// SPDX-License-Identifier: GPL-3.0-or-later

//! The update manifest, `update-manifest.json` of a release (schema 1), written by
//! `.github/scripts/update_manifest.py` and signed on the maintainer's machine.
//!
//! A manifest is parsed only from bytes whose signature has been verified
//! ([`SignedManifest::open`]), and then checked for the shapes the rest of the updater relies
//! on: a version, the channel that version implies, a publication time, the time the
//! signature expires (checked against the clock by [`Manifest::expired_at`], not here, since
//! a staged manifest is read again days after it was fetched), optionally the oldest
//! installed version the release updates from, and for each target
//! assets whose URL, hash and size are bounded and well formed. The signature already says
//! the maintainer wrote it; these checks keep a mistake of theirs (or of the generator) from
//! reaching a download, and hold the URL to this repository's release downloads.

use std::collections::BTreeMap;
use std::time::SystemTime;

use chaveiro_core::timestamp::parse_rfc3339_utc;
use serde::Deserialize;

use crate::Channel;
use crate::signers::{SignatureProblem, TrustedSigners};
use crate::version::Version;

/// The longest manifest read. A release with a few dozen assets is under 10 KiB.
pub const LONGEST_MANIFEST: usize = 256 * 1024;
/// The largest asset an update downloads. Releases are tens of megabytes; this bounds what a
/// signed manifest may ask a machine to download and keep.
pub const LARGEST_ASSET: u64 = 512 * 1024 * 1024;

/// How many targets, and assets of a target, a manifest may list.
const MOST_TARGETS: usize = 32;
const MOST_ASSETS_PER_TARGET: usize = 8;

/// Where the release assets are downloaded from: the repository's own releases.
const DOWNLOAD_HOST: &str = "github.com";
const DOWNLOAD_PATH_PREFIX: &str = "/chaveiro-rs/chaveiro/releases/download/";

/// What an asset is, and so how an install of that kind is updated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetKind {
    /// A Linux archive: a directory of programs.
    TarGz,
    /// A Windows archive.
    Zip,
    /// A Windows installer.
    Msi,
    /// A macOS archive holding `Chaveiro.app`.
    AppTarGz,
}

impl AssetKind {
    /// The name the manifest and the install receipt give it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
            Self::Msi => "msi",
            Self::AppTarGz => "app.tar.gz",
        }
    }

    /// The kind called `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::TarGz, Self::Zip, Self::Msi, Self::AppTarGz]
            .into_iter()
            .find(|kind| kind.as_str() == name)
    }

    /// The extension of the release file: `app.tar.gz` is a `.tar.gz` file.
    fn file_extension(self) -> &'static str {
        match self {
            Self::TarGz | Self::AppTarGz => "tar.gz",
            Self::Zip => "zip",
            Self::Msi => "msi",
        }
    }
}

/// One downloadable file of a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// What it is.
    pub kind: AssetKind,
    /// Where it is downloaded from: an `https://github.com/chaveiro-rs/chaveiro/releases/...`
    /// URL of this release and this target.
    pub url: String,
    /// The SHA-256 of the file, 64 lowercase hexadecimal digits.
    pub sha256: String,
    /// The size of the file in bytes.
    pub size: u64,
    /// The file name in the URL, which is `chaveiro-<version>-<target>.<extension>`.
    pub file_name: String,
}

/// A manifest whose signature was verified and whose contents passed the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The release it offers.
    pub version: Version,
    /// The channel it is published on, which is the one its version implies.
    pub channel: Channel,
    /// When CI assembled the draft.
    pub published_at: SystemTime,
    /// The `published_at` text, as signed.
    pub published_at_text: String,
    /// Until when the signature holds. A client that reads the manifest after this time
    /// refuses it ([`Manifest::expired_at`]), so a feed nobody refreshes stops offering
    /// updates instead of offering an old one for ever.
    pub expires: SystemTime,
    /// The `expires` text, as signed.
    pub expires_text: String,
    /// The oldest installed version that may be updated straight to this release, when the
    /// maintainer set one. A release that changes something a running install cannot cross
    /// (a state format, say) names the release to install first. Absent: any older version
    /// may update. See [`Manifest::install_first`].
    pub minimum_installed: Option<Version>,
    targets: BTreeMap<String, Vec<Asset>>,
}

#[derive(Deserialize)]
struct RawManifest {
    schema: Option<u64>,
    version: Option<String>,
    channel: Option<String>,
    published_at: Option<String>,
    expires: Option<String>,
    minimum_installed: Option<String>,
    targets: Option<BTreeMap<String, Vec<RawAsset>>>,
}

#[derive(Deserialize)]
struct RawAsset {
    kind: Option<String>,
    url: Option<String>,
    sha256: Option<String>,
    size: Option<u64>,
}

/// Why a manifest was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestProblem {
    /// More bytes than [`LONGEST_MANIFEST`].
    TooLarge(usize),
    /// The signature did not verify; nothing in the manifest was read.
    Signature(SignatureProblem),
    /// The signed bytes are not a manifest this program understands.
    Malformed(String),
}

impl std::fmt::Display for ManifestProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(size) => write!(
                f,
                "(manifest): expected at most {LONGEST_MANIFEST} bytes | received: {size} bytes"
            ),
            Self::Signature(problem) => problem.fmt(f),
            Self::Malformed(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for ManifestProblem {}

impl Manifest {
    /// Verifies `signature` over `bytes` against `signers`, and only then reads `bytes` as a
    /// manifest. Returns the manifest and the principal that signed it.
    ///
    /// # Errors
    ///
    /// [`ManifestProblem`]: too large, a signature that does not verify, or contents that
    /// are not a schema 1 manifest.
    pub fn open<'a>(
        bytes: &[u8],
        signature: &str,
        signers: &'a TrustedSigners,
    ) -> Result<(Self, &'a str), ManifestProblem> {
        // The bound comes before the hash of the signature check reads the bytes.
        if bytes.len() > LONGEST_MANIFEST {
            return Err(ManifestProblem::TooLarge(bytes.len()));
        }
        let principal = signers.verify(signature, bytes).map_err(ManifestProblem::Signature)?;
        Ok((Self::from_signed_bytes(bytes)?, principal))
    }

    /// Reads bytes that were already verified.
    fn from_signed_bytes(bytes: &[u8]) -> Result<Self, ManifestProblem> {
        let malformed = |what: &str, received: &str| {
            ManifestProblem::Malformed(format!(
                "(manifest {what}): expected {} | received: {received}",
                expectation_of(what)
            ))
        };
        let raw: RawManifest = serde_json::from_slice(bytes)
            .map_err(|error| malformed("JSON", &format!("unreadable: {error}")))?;
        if raw.schema != Some(1) {
            return Err(malformed("schema", &format!("{:?}", raw.schema)));
        }
        let version_text = raw.version.ok_or_else(|| malformed("version", "none"))?;
        let version: Version =
            version_text.parse().map_err(|error: String| ManifestProblem::Malformed(error))?;
        let channel = match raw.channel.as_deref() {
            Some("stable") => Channel::Stable,
            Some("beta") => Channel::Beta,
            other => return Err(malformed("channel", &format!("{other:?}"))),
        };
        if channel != version.channel() {
            return Err(ManifestProblem::Malformed(format!(
                "(manifest channel): expected {}, which version {version} implies | received: {}",
                version.channel().as_str(),
                channel.as_str()
            )));
        }
        let published_at_text =
            raw.published_at.ok_or_else(|| malformed("published_at", "none"))?;
        let published_at = read_timestamp(&published_at_text)
            .ok_or_else(|| malformed("published_at", &format!("{published_at_text:?}")))?;
        // Required: no release was published before the field existed, so a manifest
        // without it is not one the maintainer made, and one nothing expires would be the
        // old signed manifest the expiry is there to stop.
        let expires_text = raw.expires.ok_or_else(|| malformed("expires", "none"))?;
        let expires = read_timestamp(&expires_text)
            .ok_or_else(|| malformed("expires", &format!("{expires_text:?}")))?;
        if expires <= published_at {
            return Err(ManifestProblem::Malformed(format!(
                "(manifest expires): expected a time after published_at, {published_at_text} | \
                 received: {expires_text}"
            )));
        }
        // Optional. A step that is not below the release itself would block it for every
        // install, itself included, so it is not one the maintainer can have meant.
        let minimum_installed = match raw.minimum_installed {
            None => None,
            Some(text) => {
                let minimum: Version = text
                    .parse()
                    .map_err(|_| malformed("minimum_installed", &format!("{text:?}")))?;
                if minimum >= version {
                    return Err(ManifestProblem::Malformed(format!(
                        "(manifest minimum_installed): expected a version lower than {version} | \
                         received: {minimum}"
                    )));
                }
                Some(minimum)
            }
        };
        let raw_targets = raw.targets.ok_or_else(|| malformed("targets", "none"))?;
        if raw_targets.is_empty() || raw_targets.len() > MOST_TARGETS {
            return Err(malformed("targets", &format!("{} targets", raw_targets.len())));
        }
        let mut targets = BTreeMap::new();
        for (target, assets) in raw_targets {
            if !is_target_triple(&target) {
                return Err(malformed("target", &format!("{target:?}")));
            }
            if assets.is_empty() || assets.len() > MOST_ASSETS_PER_TARGET {
                return Err(malformed("assets", &format!("{} assets for {target}", assets.len())));
            }
            let mut parsed: Vec<Asset> = Vec::new();
            for asset in assets {
                let asset = read_asset(asset, &version, &target)?;
                if parsed.iter().any(|earlier| earlier.kind == asset.kind) {
                    return Err(ManifestProblem::Malformed(format!(
                        "(manifest assets of {target}): expected one {} asset | received: a \
                         second one",
                        asset.kind.as_str()
                    )));
                }
                parsed.push(asset);
            }
            targets.insert(target, parsed);
        }
        Ok(Self {
            version,
            channel,
            published_at,
            published_at_text,
            expires,
            expires_text,
            minimum_installed,
            targets,
        })
    }

    /// The release to install by hand first, when `installed` is older than the oldest
    /// version this release updates from. `None`: it may be staged over `installed`.
    #[must_use]
    pub fn install_first(&self, installed: &Version) -> Option<&Version> {
        self.minimum_installed.as_ref().filter(|minimum| installed < *minimum)
    }

    /// Whether the signature no longer holds at `clock`, the time to compare against.
    ///
    /// A manifest is expired from the very instant `expires` names, not after it.
    #[must_use]
    pub fn expired_at(&self, clock: SystemTime) -> bool {
        clock >= self.expires
    }

    /// The page of `version` on GitHub, where a person finds the release that has to be
    /// installed first. Built from the version, so a manifest cannot point it elsewhere.
    #[must_use]
    pub fn release_page(version: &Version) -> String {
        format!("https://github.com/chaveiro-rs/chaveiro/releases/tag/v{version}")
    }

    /// The asset of `kind` built for `target`, when the release has one.
    #[must_use]
    pub fn asset(&self, target: &str, kind: AssetKind) -> Option<&Asset> {
        self.targets.get(target)?.iter().find(|asset| asset.kind == kind)
    }

    /// The targets the release has assets for.
    pub fn targets(&self) -> impl Iterator<Item = &str> {
        self.targets.keys().map(String::as_str)
    }
}

/// What a field of the manifest has to be, for the message of a refusal.
fn expectation_of(field: &str) -> &'static str {
    match field {
        "JSON" => "a JSON manifest",
        "schema" => "1",
        "version" | "minimum_installed" => "a semantic version string",
        "channel" => "stable or beta",
        "published_at" | "expires" => "a UTC time such as 2026-01-31T12:00:00Z",
        "targets" => "between 1 and 32 targets",
        "target" => "a target triple such as x86_64-unknown-linux-gnu",
        "assets" => "between 1 and 8 assets",
        _ => "a valid value",
    }
}

/// `2026-01-31T12:00:00Z` exactly, as the generator writes it.
pub(crate) fn read_timestamp(text: &str) -> Option<SystemTime> {
    if text.len() != 20 || !text.ends_with('Z') {
        return None;
    }
    parse_rfc3339_utc(text)
}

/// A target triple: lowercase letters, digits, underscores and hyphens, as the build's.
fn is_target_triple(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn read_asset(raw: RawAsset, version: &Version, target: &str) -> Result<Asset, ManifestProblem> {
    let problem = |field: &str, expected: &str, received: String| {
        ManifestProblem::Malformed(format!(
            "(manifest asset {field} of {target}): expected {expected} | received: {received}"
        ))
    };
    let kind_text = raw.kind.unwrap_or_default();
    let kind = AssetKind::from_name(&kind_text).ok_or_else(|| {
        problem("kind", "tar.gz, zip, msi or app.tar.gz", format!("{kind_text:?}"))
    })?;
    let sha256 = raw.sha256.unwrap_or_default();
    if sha256.len() != 64 || !sha256.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(problem(
            "sha256",
            "64 lowercase hexadecimal digits",
            format!("{:?}", sha256.chars().take(80).collect::<String>()),
        ));
    }
    let size = raw.size.unwrap_or(0);
    if size == 0 || size > LARGEST_ASSET {
        return Err(problem("size", &format!("1 to {LARGEST_ASSET} bytes"), size.to_string()));
    }
    let url = raw.url.unwrap_or_default();
    let expected_name = format!("chaveiro-{}-{target}.{}", version.as_str(), kind.file_extension());
    let expected_url = format!(
        "https://{DOWNLOAD_HOST}{DOWNLOAD_PATH_PREFIX}v{}/{expected_name}",
        version.as_str()
    );
    // The one URL an asset of this release and this target has: a manifest that points
    // anywhere else, with a query, a port or another host, is not one this updater follows.
    if url != expected_url {
        return Err(problem(
            "url",
            &expected_url,
            format!("{:?}", url.chars().take(200).collect::<String>()),
        ));
    }
    Ok(Asset { kind, url, sha256, size, file_name: expected_name })
}

/// A manifest and its signature, as they were fetched or stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    /// The manifest's bytes, exactly as signed.
    pub bytes: Vec<u8>,
    /// The armored signature.
    pub signature: String,
}

impl SignedManifest {
    /// Verifies and reads the manifest.
    ///
    /// # Errors
    ///
    /// As [`Manifest::open`].
    pub fn open<'a>(
        &self,
        signers: &'a TrustedSigners,
    ) -> Result<(Manifest, &'a str), ManifestProblem> {
        Manifest::open(&self.bytes, &self.signature, signers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{
        AssetSpec, FAR_FUTURE_EXPIRES, TestKey, fixture_text, manifest_json_expiring,
        manifest_json_requiring, manifest_text,
    };

    fn open_with(key: &TestKey, text: &str) -> Result<Manifest, ManifestProblem> {
        let signature = key.sign(crate::signers::NAMESPACE, text.as_bytes());
        Manifest::open(text.as_bytes(), &signature, &key.trusted()).map(|(manifest, _)| manifest)
    }

    #[test]
    fn the_manifest_the_signing_script_made_is_read() {
        let signers = TrustedSigners::parse(&fixture_text("signers")).unwrap();
        let signed = SignedManifest {
            bytes: fixture_text("update-manifest.json").into_bytes(),
            signature: fixture_text("update-manifest.json.sig"),
        };
        let (manifest, principal) = signed.open(&signers).unwrap();
        assert_eq!(principal, "chaveiro-sign");
        assert_eq!(manifest.version.as_str(), "0.2.0");
        assert_eq!(manifest.channel, Channel::Stable);
        assert_eq!(manifest.published_at_text, "2026-02-01T12:00:00Z");
        // Stamped by sign-release.sh itself (`--expires`), as it stamps a real release.
        assert_eq!(manifest.expires_text, FAR_FUTURE_EXPIRES);
        assert_eq!(
            manifest.targets().collect::<Vec<_>>(),
            ["aarch64-apple-darwin", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"]
        );
        let linux = manifest.asset("x86_64-unknown-linux-gnu", AssetKind::TarGz).unwrap();
        assert_eq!(linux.size, 32);
        assert_eq!(linux.file_name, "chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz");
        assert_eq!(
            linux.url,
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz"
        );
        assert!(manifest.asset("aarch64-apple-darwin", AssetKind::AppTarGz).is_some());
        assert!(manifest.asset("x86_64-unknown-linux-gnu", AssetKind::Zip).is_none());
        assert!(manifest.asset("riscv64-unknown-linux-gnu", AssetKind::TarGz).is_none());
    }

    #[test]
    fn nothing_is_read_from_a_manifest_whose_signature_fails() {
        let key = TestKey::from_seed(1);
        // Not even JSON: the signature is what is refused, not the parse.
        let signature = key.sign(crate::signers::NAMESPACE, b"something else");
        let problem = Manifest::open(b"{ not json", &signature, &key.trusted()).unwrap_err();
        assert_eq!(problem, ManifestProblem::Signature(SignatureProblem::DoesNotMatch));
    }

    #[test]
    fn a_manifest_over_the_bound_is_refused_before_it_is_hashed() {
        let key = TestKey::from_seed(1);
        let big = vec![b' '; LONGEST_MANIFEST + 1];
        let problem = Manifest::open(&big, "", &key.trusted()).unwrap_err();
        assert_eq!(problem, ManifestProblem::TooLarge(LONGEST_MANIFEST + 1));
    }

    #[test]
    fn a_signed_manifest_that_is_not_one_is_refused_naming_the_field() {
        let key = TestKey::from_seed(1);
        let good = manifest_text("0.2.0", "stable");
        assert!(open_with(&key, &good).is_ok(), "(good manifest): expected to open");
        let cases = [
            (good.replace("\"schema\": 1", "\"schema\": 2"), "(manifest schema): expected 1"),
            (
                good.replace("\"stable\"", "\"beta\""),
                "(manifest channel): expected stable, which version 0.2.0 implies | received: beta",
            ),
            (
                good.replace("\"stable\"", "\"nightly\""),
                "(manifest channel): expected stable or beta",
            ),
            (
                good.replace("2026-02-01T12:00:00Z", "2026-02-01 12:00:00"),
                "(manifest published_at)",
            ),
            (
                good.replace("2026-02-01T12:00:00Z", "2026-02-01T12:00:00.5Z"),
                "(manifest published_at)",
            ),
            (
                good.replace("2026-02-01T12:00:00Z", "2026-13-01T12:00:00Z"),
                "(manifest published_at)",
            ),
            (
                good.replace("2099-12-31T00:00:00Z", "2099-12-31 00:00:00"),
                "(manifest expires): expected a UTC time",
            ),
            (
                good.replace("2099-12-31T00:00:00Z", "2099-12-31T00:00:00+00:00"),
                "(manifest expires)",
            ),
            (
                good.replace("2099-12-31T00:00:00Z", "2026-02-01T12:00:00Z"),
                "(manifest expires): expected a time after published_at, 2026-02-01T12:00:00Z | received: 2026-02-01T12:00:00Z",
            ),
            (good.replace("\"0.2.0\"", "\"0.2\""), "(version): expected a semantic version"),
            (
                good.replace("\"size\": 32", "\"size\": 0"),
                "(manifest asset size of x86_64-unknown-linux-gnu): expected 1 to",
            ),
            (good.replace("\"size\": 32", "\"size\": 99999999999"), "(manifest asset size"),
            (good.replace("\"tar.gz\"", "\"exe\""), "(manifest asset kind"),
            (good.replace(&"a".repeat(64), &"A".repeat(64)), "(manifest asset sha256"),
            (good.replace(&"a".repeat(64), "abc"), "(manifest asset sha256"),
            ("[]".to_owned(), "(manifest JSON)"),
            ("{}".to_owned(), "(manifest schema): expected 1 | received: None"),
            (
                good.replace("\"targets\"", "\"nothing\""),
                "(manifest targets): expected between 1 and 32",
            ),
            (good.replace("x86_64-unknown-linux-gnu\":", "X86 64\":"), "(manifest target)"),
        ];
        for (text, expected) in cases {
            let problem = open_with(&key, &text).unwrap_err();
            assert!(
                matches!(&problem, ManifestProblem::Malformed(message) if message.contains(expected)),
                "(manifest): expected a refusal containing {expected:?} | received: {problem}\nfor:\n{text}"
            );
        }
    }

    #[test]
    fn a_signed_manifest_without_expires_is_refused_not_read_as_one_that_never_ends() {
        let key = TestKey::from_seed(1);
        let text = manifest_json_expiring(
            "0.2.0",
            "stable",
            "2026-02-01T12:00:00Z",
            None,
            &[AssetSpec::of("x86_64-unknown-linux-gnu", "tar.gz", b"archive")],
        );
        assert!(!text.contains("expires"), "(fixture): expected no expires field in {text}");
        let problem = open_with(&key, &text).unwrap_err();
        assert_eq!(
            problem.to_string(),
            "(manifest expires): expected a UTC time such as 2026-01-31T12:00:00Z | received: none"
        );
    }

    #[test]
    fn a_manifest_is_expired_from_the_instant_it_names() {
        let key = TestKey::from_seed(1);
        let manifest = open_with(&key, &manifest_text("0.2.0", "stable")).unwrap();
        assert_eq!(manifest.expires_text, FAR_FUTURE_EXPIRES);
        let second = std::time::Duration::from_secs(1);
        assert!(
            !manifest.expired_at(manifest.expires - second),
            "(a second before): expected valid"
        );
        assert!(manifest.expired_at(manifest.expires), "(at the instant): expected expired");
        assert!(
            manifest.expired_at(manifest.expires + second),
            "(a second after): expected expired"
        );
    }

    fn spec() -> [AssetSpec; 1] {
        [AssetSpec::of("x86_64-unknown-linux-gnu", "tar.gz", b"archive")]
    }

    #[test]
    fn a_manifest_without_a_minimum_installed_updates_from_any_older_version() {
        let key = TestKey::from_seed(1);
        let manifest = open_with(&key, &manifest_text("0.4.0", "stable")).unwrap();
        assert_eq!(manifest.minimum_installed, None);
        let oldest: Version = "0.0.1".parse().unwrap();
        assert_eq!(manifest.install_first(&oldest), None);
    }

    #[test]
    fn a_minimum_installed_names_the_release_to_install_first_until_it_is_reached() {
        let key = TestKey::from_seed(1);
        let text =
            manifest_json_requiring("0.4.0", "stable", "2026-02-01T12:00:00Z", "0.3.0", &spec());
        let manifest = open_with(&key, &text).unwrap();
        let version = |text: &str| text.parse::<Version>().unwrap();
        assert_eq!(manifest.minimum_installed, Some(version("0.3.0")));
        for (installed, first) in [
            ("0.2.9", Some("0.3.0")),
            ("0.3.0-beta.1", Some("0.3.0")),
            ("0.3.0", None),
            ("0.3.1", None),
            ("0.4.0-beta.2", None),
        ] {
            assert_eq!(
                manifest.install_first(&version(installed)),
                first.map(version).as_ref(),
                "(install_first of {installed} for a release needing 0.3.0)"
            );
        }
    }

    #[test]
    fn the_release_page_is_made_from_the_version() {
        let version: Version = "0.3.0-beta.2".parse().unwrap();
        assert_eq!(
            Manifest::release_page(&version),
            "https://github.com/chaveiro-rs/chaveiro/releases/tag/v0.3.0-beta.2"
        );
    }

    #[test]
    fn a_minimum_installed_that_is_not_below_the_release_or_not_a_version_is_refused() {
        let key = TestKey::from_seed(1);
        for (minimum, expected) in [
            (
                "0.4.0",
                "(manifest minimum_installed): expected a version lower than 0.4.0 | received: 0.4.0",
            ),
            (
                "0.5.0",
                "(manifest minimum_installed): expected a version lower than 0.4.0 | received: 0.5.0",
            ),
            (
                "later",
                "(manifest minimum_installed): expected a semantic version string | received: \"later\"",
            ),
        ] {
            let text = manifest_json_requiring(
                "0.4.0",
                "stable",
                "2026-02-01T12:00:00Z",
                minimum,
                &spec(),
            );
            let error = open_with(&key, &text).unwrap_err().to_string();
            assert_eq!(error, expected, "(minimum_installed {minimum:?})");
        }
    }

    #[test]
    fn an_asset_url_that_is_not_this_releases_download_is_refused() {
        let key = TestKey::from_seed(1);
        let good = manifest_text("0.2.0", "stable");
        let linux = "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz";
        assert!(good.contains(linux), "(fixture): expected the linux URL in the manifest text");
        for url in [
            "http://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://example.com/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://github.com.evil.example/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://github.com/other/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.1.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz?x=1",
            "https://github.com:444/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://user@github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/../v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-aarch64-unknown-linux-gnu.tar.gz",
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-x86_64-unknown-linux-gnu.zip",
        ] {
            let text = good.replace(linux, url);
            let problem = open_with(&key, &text).unwrap_err();
            assert!(
                matches!(&problem, ManifestProblem::Malformed(message)
                    if message.contains("(manifest asset url of x86_64-unknown-linux-gnu)")),
                "(url {url}): expected the URL refused | received: {problem}"
            );
        }
    }

    #[test]
    fn two_assets_of_one_kind_for_a_target_are_refused() {
        let key = TestKey::from_seed(1);
        let text = crate::fake::manifest_with_asset_twice();
        let problem = open_with(&key, &text).unwrap_err();
        assert!(
            matches!(&problem, ManifestProblem::Malformed(message) if message.contains("expected one tar.gz asset")),
            "(duplicate asset): expected a refusal | received: {problem}"
        );
    }

    #[test]
    fn a_beta_manifest_names_the_beta_channel() {
        let key = TestKey::from_seed(1);
        let manifest = open_with(&key, &manifest_text("0.3.0-beta.1", "beta")).unwrap();
        assert_eq!(manifest.channel, Channel::Beta);
        assert!(manifest.version.is_pre_release());
        let wrong = open_with(&key, &manifest_text("0.3.0-beta.1", "stable")).unwrap_err();
        assert!(wrong.to_string().contains("(manifest channel): expected beta"), "{wrong}");
    }

    #[test]
    fn asset_kinds_round_trip_through_their_names() {
        for kind in [AssetKind::TarGz, AssetKind::Zip, AssetKind::Msi, AssetKind::AppTarGz] {
            assert_eq!(AssetKind::from_name(kind.as_str()), Some(kind));
        }
        assert_eq!(AssetKind::from_name("deb"), None);
    }
}
