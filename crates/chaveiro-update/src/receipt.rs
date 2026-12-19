// SPDX-License-Identifier: GPL-3.0-or-later

//! The install receipt: what an install made by one of our packages says about itself.
//!
//! The Linux and Windows archives, the macOS bundle and the MSI each carry
//! `install-receipt.json` beside the programs (in `Contents/Resources` of the macOS bundle).
//! It names the package kind the install came from, which is the asset an update downloads
//! and how it is put in place. An install without one (a distribution package, a build from
//! source, a copy somebody made) is not ours to modify: the updater says so and stops, and
//! the package manager or the user who built it does the update.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::manifest::AssetKind;
use crate::version::Version;

/// The file's name.
pub const RECEIPT_FILE: &str = "install-receipt.json";

/// A receipt is a few lines; this bounds what a hostile file makes us read.
const LONGEST_RECEIPT: usize = 4096;

/// What a receipt says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReceipt {
    /// The package the install came from, which is the asset an update of it downloads.
    pub kind: AssetKind,
    /// The version that package installed.
    pub version: Version,
    /// The target triple of its programs.
    pub target: String,
}

#[derive(Deserialize)]
struct RawReceipt {
    schema: Option<u64>,
    kind: Option<String>,
    version: Option<String>,
    target: Option<String>,
}

/// Why a receipt was not accepted.
#[derive(Debug, PartialEq, Eq)]
pub struct ReceiptError {
    path: PathBuf,
    detail: String,
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "({}): expected an install receipt of this program's package | received: {}",
            self.path.display(),
            self.detail
        )
    }
}

impl std::error::Error for ReceiptError {}

/// Where the receipt of the install that `executable` belongs to is: beside it, or in
/// `Contents/Resources` of a macOS bundle (`Chaveiro.app/Contents/MacOS/<program>`).
#[must_use]
pub fn receipt_path(executable: &Path) -> PathBuf {
    let directory = executable.parent().unwrap_or_else(|| Path::new("."));
    let in_bundle = directory.file_name().is_some_and(|name| name == "MacOS")
        && directory.parent().and_then(Path::file_name).is_some_and(|name| name == "Contents");
    match directory.parent() {
        Some(contents) if in_bundle => contents.join("Resources").join(RECEIPT_FILE),
        _ => directory.join(RECEIPT_FILE),
    }
}

/// The receipt at `path`, for a program built for `target`.
///
/// `Ok(None)` when there is no receipt: the install is not one of ours.
///
/// # Errors
///
/// A receipt that exists and cannot be trusted: unreadable, too long, not a plain file, not
/// schema 1, of an unknown package kind, or for another target than this program's. That
/// is an error and not `None` so that a damaged receipt is never taken for "no receipt, so
/// treat it as ours" or for "not ours, so say nothing".
pub fn read_receipt(path: &Path, target: &str) -> Result<Option<InstallReceipt>, ReceiptError> {
    let fail = |detail: String| ReceiptError { path: path.to_path_buf(), detail };
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(fail("a link, a directory or a device".to_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fail(error.to_string())),
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(LONGEST_RECEIPT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| fail(error.to_string()))?;
    if bytes.len() > LONGEST_RECEIPT {
        return Err(fail(format!("more than {LONGEST_RECEIPT} bytes")));
    }
    let raw: RawReceipt = serde_json::from_slice(&bytes)
        .map_err(|error| fail(format!("unreadable JSON: {error}")))?;
    if raw.schema != Some(1) {
        return Err(fail(format!("schema {:?}, which is not 1", raw.schema)));
    }
    let kind_text = raw.kind.unwrap_or_default();
    let kind = AssetKind::from_name(&kind_text).ok_or_else(|| {
        fail(format!("kind {kind_text:?}, which is not tar.gz, zip, msi or app.tar.gz"))
    })?;
    let version = raw.version.unwrap_or_default().parse::<Version>().map_err(fail)?;
    let receipt_target = raw.target.unwrap_or_default();
    if receipt_target != target {
        return Err(fail(format!(
            "target {receipt_target:?}, which is not this program's {target:?}"
        )));
    }
    Ok(Some(InstallReceipt { kind, version, target: receipt_target }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::TempState;

    const TARGET: &str = "x86_64-unknown-linux-gnu";

    fn write_receipt(temp: &TempState, text: &str) -> PathBuf {
        let path = temp.path().join(RECEIPT_FILE);
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn a_receipt_beside_the_program_is_read() {
        let temp = TempState::new("receipt-ok");
        let path = write_receipt(
            &temp,
            r#"{"schema":1,"kind":"tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#,
        );
        let receipt = read_receipt(&path, TARGET).unwrap().unwrap();
        assert_eq!(receipt.kind, AssetKind::TarGz);
        assert_eq!(receipt.version.as_str(), "0.1.0");
        assert_eq!(receipt.target, TARGET);
    }

    #[test]
    fn an_install_without_a_receipt_is_not_ours() {
        let temp = TempState::new("receipt-none");
        assert_eq!(read_receipt(&temp.path().join(RECEIPT_FILE), TARGET), Ok(None));
    }

    #[test]
    fn a_receipt_that_cannot_be_trusted_is_an_error_naming_the_problem() {
        let temp = TempState::new("receipt-bad");
        for (text, expected) in [
            ("", "unreadable JSON"),
            ("not json", "unreadable JSON"),
            (
                r#"{"schema":2,"kind":"tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#,
                "schema Some(2)",
            ),
            (
                r#"{"kind":"tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#,
                "schema None",
            ),
            (
                r#"{"schema":1,"kind":"deb","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#,
                "kind \"deb\"",
            ),
            (
                r#"{"schema":1,"kind":"tar.gz","version":"one","target":"x86_64-unknown-linux-gnu"}"#,
                "(version): expected a semantic version",
            ),
            (
                r#"{"schema":1,"kind":"tar.gz","version":"0.1.0","target":"aarch64-apple-darwin"}"#,
                "target \"aarch64-apple-darwin\"",
            ),
            (r#"{"schema":1,"kind":"tar.gz","version":"0.1.0"}"#, "target \"\""),
        ] {
            let path = write_receipt(&temp, text);
            let error = read_receipt(&path, TARGET).unwrap_err().to_string();
            assert!(
                error.contains(expected) && error.contains(RECEIPT_FILE),
                "(receipt {text:?}): expected a refusal containing {expected:?} | received: {error}"
            );
        }
    }

    #[test]
    fn a_receipt_over_the_bound_is_refused() {
        let temp = TempState::new("receipt-large");
        let path = write_receipt(&temp, &" ".repeat(LONGEST_RECEIPT + 1));
        let error = read_receipt(&path, TARGET).unwrap_err().to_string();
        assert!(error.contains(&format!("more than {LONGEST_RECEIPT} bytes")), "{error}");
    }

    #[test]
    fn a_directory_where_the_receipt_belongs_is_refused() {
        let temp = TempState::new("receipt-dir");
        fs::create_dir(temp.path().join(RECEIPT_FILE)).unwrap();
        let error = read_receipt(&temp.path().join(RECEIPT_FILE), TARGET).unwrap_err().to_string();
        assert!(error.contains("a link, a directory or a device"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_where_the_receipt_belongs_is_refused() {
        let temp = TempState::new("receipt-link");
        let real = temp.path().join("real.json");
        fs::write(
            &real,
            r#"{"schema":1,"kind":"tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, temp.path().join(RECEIPT_FILE)).unwrap();
        let error = read_receipt(&temp.path().join(RECEIPT_FILE), TARGET).unwrap_err().to_string();
        assert!(error.contains("a link, a directory or a device"), "{error}");
    }

    #[test]
    fn the_receipt_sits_beside_the_program_or_in_the_bundles_resources() {
        assert_eq!(
            receipt_path(Path::new("/opt/chaveiro/chaveiro")),
            Path::new("/opt/chaveiro").join(RECEIPT_FILE)
        );
        assert_eq!(
            receipt_path(Path::new("/Applications/Chaveiro.app/Contents/MacOS/chaveiro")),
            Path::new("/Applications/Chaveiro.app/Contents/Resources").join(RECEIPT_FILE)
        );
        // A folder that is only called MacOS is not a bundle.
        assert_eq!(
            receipt_path(Path::new("/opt/MacOS/chaveiro")),
            Path::new("/opt/MacOS").join(RECEIPT_FILE)
        );
    }
}
