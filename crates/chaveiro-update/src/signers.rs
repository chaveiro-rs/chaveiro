// SPDX-License-Identifier: GPL-3.0-or-later

//! Who may sign an update, and the check of a signature against them.
//!
//! The keys are `packaging/update-signers`, in OpenSSH's `allowed_signers` format, embedded
//! at build time: the maintainer's `sign-release.sh` and the publishing workflow read the
//! same file, so what the feed accepts is what an install accepts. A manifest is signed with
//! `ssh-keygen -Y sign -n chaveiro-update`, which makes an SSH signature (`SshSig`) over the
//! SHA-512 or SHA-256 of the file. Nothing else is trusted: a signature in another namespace,
//! by a key not in the file, or over other bytes is refused, and so is a key that is not
//! Ed25519 or whose line does not limit it to the update namespace.

use std::fmt;

use ssh_key::{Algorithm, PublicKey, SshSig};

/// The namespace the manifest is signed in. A signature the same key made for another
/// purpose (a Git commit, say) is not an update.
pub const NAMESPACE: &str = "chaveiro-update";

/// The signers file of the repository, as built.
const EMBEDDED_SIGNERS: &str = include_str!("../../../packaging/update-signers");

/// The longest armored signature read. An Ed25519 signature is about 300 bytes.
pub const LONGEST_SIGNATURE: usize = 4096;

/// A key that may sign an update.
#[derive(Debug, Clone)]
struct TrustedKey {
    principal: String,
    key: PublicKey,
}

/// The keys an update is trusted for.
#[derive(Debug, Clone)]
pub struct TrustedSigners {
    keys: Vec<TrustedKey>,
}

/// Why a signature was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureProblem {
    /// The signature is not an armored SSH signature, or is too long to be one.
    Unreadable(String),
    /// It is in another namespace than [`NAMESPACE`].
    WrongNamespace(String),
    /// Its key is not in the signers file.
    UnknownKey(String),
    /// The key is trusted, and the signature does not match the manifest's bytes.
    DoesNotMatch,
}

impl fmt::Display for SignatureProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(detail) => write!(
                f,
                "(signature): expected an armored SSH signature (ssh-keygen -Y sign) of at most \
                 {LONGEST_SIGNATURE} bytes | received: {detail}"
            ),
            Self::WrongNamespace(found) => write!(
                f,
                "(signature namespace): expected {NAMESPACE} | received: {found:?}; the \
                 signature was made for another purpose"
            ),
            Self::UnknownKey(fingerprint) => write!(
                f,
                "(signature key): expected a key of the update signers | received: \
                 {fingerprint}, which is not one of them"
            ),
            Self::DoesNotMatch => f.write_str(
                "(signature): expected a valid signature over the manifest's bytes | received: \
                 one that does not match; the manifest changed after it was signed, or the \
                 signature is not for it",
            ),
        }
    }
}

impl std::error::Error for SignatureProblem {}

impl TrustedSigners {
    /// The keys built into this program.
    ///
    /// # Panics
    ///
    /// Never in a build that passed its tests: `embedded_signers_parse` reads the same file.
    #[must_use]
    pub fn embedded() -> Self {
        // A file that does not parse would trust nobody, which refuses every update: the safe
        // failure. The test of this crate says it parses.
        Self::parse(EMBEDDED_SIGNERS).unwrap_or(Self { keys: Vec::new() })
    }

    /// The keys of an `allowed_signers` file. Every line has the form
    /// `principal namespaces="chaveiro-update" ssh-ed25519 <key> [comment]`; a blank line or
    /// one that starts with `#` is skipped.
    ///
    /// # Errors
    ///
    /// The line number and what is wrong with it: a key that is not Ed25519, a line with no
    /// `namespaces` limit to the update namespace, or an option other than that.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let number = index + 1;
            let bad = |what: &str| {
                format!("(update signers, line {number}): expected {what} | received: {line:?}")
            };
            let mut fields = line.split_whitespace();
            let principal = fields.next().ok_or_else(|| bad("a principal"))?;
            let options = fields.next().ok_or_else(|| bad("options and a key"))?;
            let namespaces = options
                .strip_prefix("namespaces=\"")
                .and_then(|rest| rest.strip_suffix('"'))
                .ok_or_else(|| bad("the option namespaces=\"chaveiro-update\" and no other"))?;
            if namespaces != NAMESPACE {
                return Err(bad("the key limited to the namespace chaveiro-update"));
            }
            let key_type = fields.next().ok_or_else(|| bad("a key type"))?;
            let key_body = fields.next().ok_or_else(|| bad("a key"))?;
            let key = PublicKey::from_openssh(&format!("{key_type} {key_body}"))
                .map_err(|error| bad(&format!("a valid OpenSSH public key ({error})")))?;
            if key.algorithm() != Algorithm::Ed25519 {
                return Err(bad("an ssh-ed25519 key"));
            }
            keys.push(TrustedKey { principal: principal.to_owned(), key });
        }
        Ok(Self { keys })
    }

    /// How many keys are trusted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no key is trusted, which refuses every signature.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Checks that `signature` is a signature by one of the keys, in the update namespace,
    /// over exactly `message`. Returns the principal that signed.
    ///
    /// Nothing about the message is looked at before this passes; the caller parses it only
    /// afterwards.
    ///
    /// # Errors
    ///
    /// [`SignatureProblem`], naming what was wrong.
    pub fn verify(&self, signature: &str, message: &[u8]) -> Result<&str, SignatureProblem> {
        if signature.len() > LONGEST_SIGNATURE {
            return Err(SignatureProblem::Unreadable(format!("{} bytes", signature.len())));
        }
        let parsed = SshSig::from_pem(signature)
            .map_err(|error| SignatureProblem::Unreadable(error.to_string()))?;
        if parsed.namespace() != NAMESPACE {
            return Err(SignatureProblem::WrongNamespace(
                parsed.namespace().chars().take(64).collect(),
            ));
        }
        let signer = self
            .keys
            .iter()
            .find(|trusted| trusted.key.key_data() == parsed.public_key())
            .ok_or_else(|| {
                SignatureProblem::UnknownKey(
                    PublicKey::from(parsed.public_key().clone())
                        .fingerprint(ssh_key::HashAlg::Sha256)
                        .to_string(),
                )
            })?;
        signer
            .key
            .verify(NAMESPACE, message, &parsed)
            .map_err(|_| SignatureProblem::DoesNotMatch)?;
        Ok(&signer.principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{TestKey, fixture_text};

    #[test]
    fn embedded_signers_parse() {
        let text = EMBEDDED_SIGNERS;
        let signers = TrustedSigners::parse(text).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            signers.len(),
            2,
            "(packaging/update-signers): expected the primary and the backup key"
        );
        let principals: Vec<&str> =
            signers.keys.iter().map(|trusted| trusted.principal.as_str()).collect();
        assert_eq!(principals, ["chaveiro-sign", "chaveiro-backup"]);
        assert_eq!(TrustedSigners::embedded().len(), 2);
    }

    #[test]
    fn a_signature_made_by_the_repositorys_signing_script_verifies() {
        let signers = TrustedSigners::parse(&fixture_text("signers")).unwrap();
        let manifest = fixture_text("update-manifest.json");
        let signature = fixture_text("update-manifest.json.sig");
        assert_eq!(signers.verify(&signature, manifest.as_bytes()), Ok("chaveiro-sign"));
    }

    #[test]
    fn a_manifest_changed_after_signing_does_not_verify() {
        let signers = TrustedSigners::parse(&fixture_text("signers")).unwrap();
        let signature = fixture_text("update-manifest.json.sig");
        let changed = fixture_text("update-manifest.json").replace("0.2.0", "0.9.9");
        assert_eq!(
            signers.verify(&signature, changed.as_bytes()),
            Err(SignatureProblem::DoesNotMatch)
        );
        // One byte more, at the end.
        let longer = format!("{}\n", fixture_text("update-manifest.json"));
        assert_eq!(
            signers.verify(&signature, longer.as_bytes()),
            Err(SignatureProblem::DoesNotMatch)
        );
    }

    #[test]
    fn the_real_keys_refuse_a_signature_by_the_throwaway_one() {
        let signature = fixture_text("update-manifest.json.sig");
        let manifest = fixture_text("update-manifest.json");
        let real_keys = TrustedSigners::embedded();
        let problem = real_keys.verify(&signature, manifest.as_bytes());
        assert!(
            matches!(problem, Err(SignatureProblem::UnknownKey(ref fingerprint)) if fingerprint.starts_with("SHA256:")),
            "(unknown key): expected UnknownKey with a SHA256 fingerprint | received: {problem:?}"
        );
    }

    #[test]
    fn a_signature_in_another_namespace_is_refused() {
        let key = TestKey::from_seed(1);
        let signers = key.trusted();
        let signature = key.sign("git", b"{}");
        assert_eq!(
            signers.verify(&signature, b"{}"),
            Err(SignatureProblem::WrongNamespace("git".into()))
        );
    }

    #[test]
    fn a_key_that_is_not_listed_is_refused_by_fingerprint() {
        let signers = TestKey::from_seed(1).trusted();
        let stranger = TestKey::from_seed(2);
        let problem = signers.verify(&stranger.sign(NAMESPACE, b"{}"), b"{}").unwrap_err();
        assert_eq!(problem, SignatureProblem::UnknownKey(stranger.fingerprint()));
    }

    #[test]
    fn a_signature_that_is_not_armored_is_unreadable() {
        let signers = TestKey::from_seed(1).trusted();
        for text in [
            "",
            "not a signature",
            "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
        ] {
            assert!(
                matches!(signers.verify(text, b"{}"), Err(SignatureProblem::Unreadable(_))),
                "(signature {text:?}): expected Unreadable"
            );
        }
        let huge = "A".repeat(LONGEST_SIGNATURE + 1);
        assert_eq!(
            signers.verify(&huge, b"{}"),
            Err(SignatureProblem::Unreadable(format!("{} bytes", LONGEST_SIGNATURE + 1)))
        );
    }

    #[test]
    fn the_backup_key_verifies_like_the_primary() {
        let primary = TestKey::from_seed(1);
        let backup = TestKey::from_seed(2);
        let signers = TrustedSigners::parse(&format!(
            "{}\n{}\n",
            primary.allowed_signers_line("chaveiro-sign"),
            backup.allowed_signers_line("chaveiro-backup")
        ))
        .unwrap();
        assert_eq!(signers.verify(&backup.sign(NAMESPACE, b"{}"), b"{}"), Ok("chaveiro-backup"));
    }

    #[test]
    fn a_signers_file_that_cannot_limit_a_key_to_updates_is_refused() {
        let key = TestKey::from_seed(1);
        let public = key.public_openssh();
        for (line, expected) in [
            (format!("name {public}"), "the option namespaces"),
            (format!("name namespaces=\"git\" {public}"), "namespace chaveiro-update"),
            (
                format!("name namespaces=\"chaveiro-update,git\" {public}"),
                "namespace chaveiro-update",
            ),
            (
                format!("name cert-authority namespaces=\"chaveiro-update\" {public}"),
                "the option namespaces",
            ),
            (
                "name namespaces=\"chaveiro-update\" ssh-ed25519 AAAA".to_owned(),
                "a valid OpenSSH public key",
            ),
            ("name".to_owned(), "options and a key"),
        ] {
            let error = TrustedSigners::parse(&line).unwrap_err();
            assert!(
                error.contains(expected) && error.contains("line 1"),
                "(line {line:?}): expected a refusal containing {expected:?} | received: {error}"
            );
        }
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let key = TestKey::from_seed(1);
        let text = format!("# a comment\n\n{}\n", key.allowed_signers_line("x"));
        assert_eq!(TrustedSigners::parse(&text).unwrap().len(), 1);
        assert!(TrustedSigners::parse("").unwrap().is_empty());
    }
}
