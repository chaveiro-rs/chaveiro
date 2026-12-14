// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys for a new vault SSH key item: generated here, or read from a key file and
//! decrypted, then written out as the three texts the item stores.
//!
//! The texts are what the official clients store (`bitwarden/sdk-internal`,
//! `crates/bitwarden-ssh/src/lib.rs`, `ssh_private_key_to_data`), made with the same
//! `ssh-key` encoder: the private key as an unencrypted `openssh-key-v1` PEM with LF line
//! endings, the public key as `ssh-keygen` prints it, and the `SHA256:` fingerprint. The
//! encoder writes the private section as `ssh-keygen` does: two equal check ints, the key,
//! the comment, and the padding bytes 1, 2, 3… up to the 8-byte block of cipher `none`.
//! A generated key has no comment, as the official clients make it; an imported key keeps
//! its own.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use ssh_key::rand_core::CryptoRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;

use crate::key::{
    KeyError, PublicKeyInfo, UnlockError, ensure_supported, parse_private_key, read_key_file_bytes,
};

/// The algorithms a key can be generated with. RSA and ECDSA keys can be imported, not
/// generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewKeyAlgorithm {
    /// Ed25519, the default.
    Ed25519,
}

impl NewKeyAlgorithm {
    /// The name on the command line and on the wire.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
        }
    }
}

impl FromStr for NewKeyAlgorithm {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "ed25519" => Ok(Self::Ed25519),
            _ => Err(format!(
                "(key type): expected ed25519 (RSA and ECDSA keys can be imported, not generated) \
                 | received: {:?}",
                text.chars().take(40).collect::<String>()
            )),
        }
    }
}

/// A key for a new SSH key item, as the item stores it. The private key is wiped when
/// this is dropped and left out of `Debug`.
pub struct NewKey {
    private_key: Zeroizing<String>,
    public: PublicKeyInfo,
    public_key_line: String,
}

impl fmt::Debug for NewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewKey")
            .field("public_key", &self.public_key_line)
            .field("fingerprint", &self.public.fingerprint)
            .finish_non_exhaustive()
    }
}

impl NewKey {
    /// Generates a key with `algorithm`, from `rng`, which should be the system's.
    ///
    /// # Errors
    /// [`KeyError::Malformed`] when the new key does not encode, which does not happen.
    pub fn generate(
        algorithm: NewKeyAlgorithm,
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> Result<Self, KeyError> {
        let algorithm = match algorithm {
            NewKeyAlgorithm::Ed25519 => Algorithm::Ed25519,
        };
        let private_key = PrivateKey::random(rng, algorithm)
            .map_err(|error| KeyError::Malformed(format!("the new key: {error}")))?;
        Self::from_private_key(&private_key)
    }

    /// The key in `text`, an unencrypted OpenSSH private key, as a client sends one to
    /// import.
    ///
    /// # Errors
    /// [`KeyError::Malformed`] for text that is not an unencrypted OpenSSH private key,
    /// [`KeyError::UnsupportedAlgorithm`] for a key the agent does not sign with. Neither
    /// carries any of the text.
    pub fn from_openssh_text(text: &str) -> Result<Self, KeyError> {
        let private_key = PrivateKey::from_openssh(text.trim().as_bytes())
            .map_err(|_| KeyError::Malformed(describe_unparsed(text)))?;
        if private_key.is_encrypted() {
            return Err(KeyError::Malformed(
                "a key with a passphrase; decrypt it before it is sent".to_owned(),
            ));
        }
        Self::from_private_key(&private_key)
    }

    /// The texts of `private_key`, which has to be unencrypted.
    fn from_private_key(private_key: &PrivateKey) -> Result<Self, KeyError> {
        ensure_supported(private_key)?;
        if private_key.is_encrypted() {
            return Err(KeyError::Malformed("a key that is still encrypted".to_owned()));
        }
        let malformed = |error: ssh_key::Error| KeyError::Malformed(format!("encoding: {error}"));
        let pem = private_key.to_openssh(LineEnding::LF).map_err(malformed)?;
        let public_key_line = private_key.public_key().to_openssh().map_err(malformed)?;
        let public = PublicKeyInfo::new(private_key.public_key())?;
        debug_assert_eq!(
            public.fingerprint,
            private_key.fingerprint(HashAlg::Sha256).to_string(),
            "the item's fingerprint is the public key's"
        );
        Ok(Self { private_key: pem, public, public_key_line })
    }

    /// The private key as an unencrypted OpenSSH PEM, LF line endings.
    #[must_use]
    pub fn private_key(&self) -> &str {
        &self.private_key
    }

    /// The private key, handed over to be stored.
    #[must_use]
    pub fn into_private_key(self) -> Zeroizing<String> {
        self.private_key
    }

    /// The public key line: algorithm, base64 key and the key's comment, if it has one.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public_key_line
    }

    /// The `SHA256:` fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.public.fingerprint
    }

    /// The algorithm in words: `ED25519`, `ECDSA P-256`, `RSA 3072`.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.public.algorithm
    }

    /// The key's comment; empty for a generated key.
    #[must_use]
    pub fn comment(&self) -> &str {
        &self.public.comment
    }
}

/// What a private key that did not parse looks like, without a byte of it: the PEM label
/// of another key format says how to convert it.
fn describe_unparsed(text: &str) -> String {
    legacy_pem_hint(text).unwrap_or_else(|| match pem_label(text) {
        Some("OPENSSH PRIVATE KEY") => "an OpenSSH key that does not parse".to_owned(),
        _ => "text that is not a private key".to_owned(),
    })
}

/// The label of the first PEM block of `text`, such as `OPENSSH PRIVATE KEY`.
fn pem_label(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("-----BEGIN ")?.strip_suffix("-----"))
}

/// How to convert `text` when it is a PEM private key of a format other than OpenSSH's.
fn legacy_pem_hint(text: &str) -> Option<String> {
    match pem_label(text)? {
        label
        @ ("RSA PRIVATE KEY" | "EC PRIVATE KEY" | "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY") => Some(
            format!("a {label} PEM file; `ssh-keygen -p -f <file>` rewrites it as an OpenSSH key"),
        ),
        _ => None,
    }
}

/// A private key file read to be imported into the vault.
pub struct KeyFile {
    private_key: PrivateKey,
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyFile").field("encrypted", &self.is_encrypted()).finish_non_exhaustive()
    }
}

impl KeyFile {
    /// Reads the OpenSSH private key at `path` as the agent reads its key files: at most
    /// 64 KiB, refused when other users can read it (on Unix), of an algorithm the agent
    /// signs with.
    ///
    /// # Errors
    /// As [`crate::key::FileKeySource::open`]: the size limit, a cipher or KDF the parser
    /// does not know, and so on, as the parser says them. A PEM file of another key format
    /// gets a hint to convert it instead.
    pub fn read(path: &Path) -> Result<Self, KeyError> {
        // Read once, bounded and wiped; a parse error looks at these bytes, not the file.
        let bytes = read_key_file_bytes(path)?;
        Self::from_bytes(&bytes)
    }

    /// The OpenSSH private key in `bytes`, the content of a key file a client read and
    /// sent, checked as [`KeyFile::read`] checks a file: at most 64 KiB, of an algorithm
    /// the agent signs with. Nothing is decrypted.
    ///
    /// # Errors
    /// As [`KeyFile::read`], without the file's own errors.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > crate::key::MAX_KEY_FILE_SIZE {
            return Err(KeyError::Malformed(format!(
                "{size} bytes, more than the {} byte limit",
                crate::key::MAX_KEY_FILE_SIZE
            )));
        }
        let private_key = parse_private_key(bytes).map_err(|error| match error {
            KeyError::Malformed(original) => {
                // Borrowed, not copied: text that is not UTF-8 has no PEM label to name.
                let label = std::str::from_utf8(bytes).ok().and_then(legacy_pem_hint);
                KeyError::Malformed(label.unwrap_or(original))
            }
            other => other,
        })?;
        Ok(Self { private_key })
    }

    /// Whether the file is protected by a passphrase.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.private_key.is_encrypted()
    }

    /// The key, decrypted with `passphrase` when the file has one.
    ///
    /// # Errors
    /// [`UnlockError::WrongSecret`] for a wrong passphrase, [`UnlockError::SecretRequired`]
    /// when none is given for an encrypted file.
    pub fn into_new_key(self, passphrase: Option<&str>) -> Result<NewKey, UnlockError> {
        let private_key = if self.private_key.is_encrypted() {
            let passphrase = passphrase.ok_or(UnlockError::SecretRequired)?;
            // The cipher and KDF parsed when the file was read; what is left to go wrong
            // is the check ints, which a wrong passphrase breaks.
            self.private_key.decrypt(passphrase).map_err(|_| UnlockError::WrongSecret)?
        } else {
            self.private_key
        };
        NewKey::from_private_key(&private_key)
            .map_err(|error| UnlockError::Unavailable(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use ssh_key::PublicKey;

    use super::*;
    use crate::key::private_key_from_openssh_text;
    use crate::key::tests::{FixtureKey, PASSPHRASE, fixture_public_blob};

    /// The system's random source, as the agent uses it.
    fn system_rng() -> impl CryptoRng {
        ssh_key::rand_core::UnwrapErr(getrandom::SysRng)
    }

    fn generated() -> NewKey {
        NewKey::generate(NewKeyAlgorithm::Ed25519, &mut system_rng()).unwrap()
    }

    #[test]
    fn a_key_file_sent_as_bytes_reads_as_the_file_does_and_keeps_the_size_limit() {
        let fixture = FixtureKey::new("id_ed25519");
        let bytes = std::fs::read(&fixture.path).unwrap();
        let from_bytes = KeyFile::from_bytes(&bytes).unwrap();
        assert!(from_bytes.is_encrypted(), "(encrypted fixture): expected it encrypted");
        let key = from_bytes.into_new_key(Some(PASSPHRASE)).unwrap();
        let read = KeyFile::read(&fixture.path).unwrap().into_new_key(Some(PASSPHRASE)).unwrap();
        assert_eq!(key.fingerprint(), read.fingerprint());

        let too_large = vec![b'a'; 64 * 1024 + 1];
        let error = KeyFile::from_bytes(&too_large).unwrap_err();
        assert!(error.to_string().contains("more than the 65536 byte limit"), "{error}");
    }

    #[test]
    fn a_generated_key_has_the_shape_the_official_clients_store() {
        let key = generated();
        let pem = key.private_key();
        assert!(
            pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
                && pem.ends_with("-----END OPENSSH PRIVATE KEY-----\n")
                && !pem.contains('\r'),
            "(private key): expected an OpenSSH PEM with LF endings | received: another shape"
        );
        let words: Vec<&str> = key.public_key().split(' ').collect();
        assert_eq!(words.len(), 2, "(public key): expected no comment | received: {words:?}");
        assert_eq!(words[0], "ssh-ed25519");
        assert!(words[1].starts_with("AAAAC3NzaC1lZDI1NTE5"), "received: {}", words[1]);
        assert!(key.fingerprint().starts_with("SHA256:") && key.fingerprint().len() == 50);
        assert_eq!((key.algorithm(), key.comment()), ("ED25519", ""));
        assert_ne!(key.fingerprint(), generated().fingerprint(), "two keys are two keys");
    }

    /// The private section as `ssh-keygen` writes it: cipher `none`, two equal check ints,
    /// and padding 1, 2, 3… to a multiple of 8.
    #[test]
    fn the_private_section_has_equal_check_ints_and_counting_padding() {
        use base64::Engine as _;
        let key = generated();
        let body: String =
            key.private_key().lines().filter(|line| !line.starts_with("-----")).collect();
        let bytes = base64::engine::general_purpose::STANDARD.decode(body).unwrap();
        let mut reader = &bytes[..];
        let mut take = |count: usize| {
            let (head, rest) = reader.split_at(count);
            reader = rest;
            head.to_vec()
        };
        assert_eq!(take(15), b"openssh-key-v1\0");
        let string = |take: &mut dyn FnMut(usize) -> Vec<u8>| {
            let length = u32::from_be_bytes(take(4).try_into().unwrap()) as usize;
            take(length)
        };
        assert_eq!(string(&mut take), b"none", "cipher");
        assert_eq!(string(&mut take), b"none", "kdf");
        assert_eq!(string(&mut take), b"", "kdf options");
        assert_eq!(take(4), [0, 0, 0, 1], "one key");
        string(&mut take);
        let private = string(&mut take);
        assert_eq!(private.len() % 8, 0, "(private section): expected whole 8-byte blocks");
        assert_eq!(private[..4], private[4..8], "(check ints): expected them equal");
        // Key type, public key, private key, empty comment, then the padding.
        let unpadded = 8 + (4 + 11) + (4 + 32) + (4 + 64) + 4;
        let padding: Vec<u8> = private[unpadded..].to_vec();
        let counting: Vec<u8> = (1..=u8::try_from(padding.len()).unwrap()).collect();
        assert_eq!(padding, counting, "(padding): expected 1, 2, 3…");
    }

    #[test]
    fn the_agents_parser_reads_a_generated_key_back() {
        let key = generated();
        let public = PublicKeyInfo::from_openssh_line(key.public_key()).unwrap();
        assert_eq!(public.fingerprint, key.fingerprint());
        let material = private_key_from_openssh_text(key.private_key(), &public.blob).unwrap();
        let parsed = PrivateKey::from_bytes(material.expose()).unwrap();
        assert_eq!(parsed.public_key().to_bytes().unwrap(), public.blob);
        let again = NewKey::from_openssh_text(key.private_key()).unwrap();
        assert_eq!(again.private_key(), key.private_key(), "(re-encoding): expected the same PEM");
    }

    /// Needs OpenSSH: skipped when `ssh-keygen` is not on PATH.
    #[test]
    fn ssh_keygen_derives_the_same_public_key_from_a_generated_key() {
        let key = generated();
        let path = std::env::temp_dir().join(format!(
            "chaveiro-ssh-new-key-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, key.private_key()).unwrap();
        restrict(&path);
        let output = Command::new("ssh-keygen").arg("-y").arg("-f").arg(&path).output();
        let _ = std::fs::remove_file(&path);
        let output = match output {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipped: ssh-keygen is not on PATH");
                return;
            }
            Err(error) => panic!("(ssh-keygen): expected it to run | received: {error}"),
        };
        assert!(
            output.status.success(),
            "(ssh-keygen -y): expected success | received: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let derived = String::from_utf8(output.stdout).unwrap();
        assert_eq!(derived.trim(), key.public_key(), "(ssh-keygen -y): expected our public key");
    }

    #[cfg(unix)]
    fn restrict(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// Win32-OpenSSH refuses a key another account can read, and a file in the temp
    /// directory inherits whatever that directory grants. Gives the file a list of its own:
    /// no inherited entries, full control for the current user.
    #[cfg(windows)]
    fn restrict(path: &Path) {
        let user = format!(
            "{}\\{}:F",
            std::env::var("USERDOMAIN").unwrap(),
            std::env::var("USERNAME").unwrap()
        );
        let output = Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &user])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "(icacls {}): expected success | received: {} {}",
            path.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[cfg(not(any(unix, windows)))]
    fn restrict(_path: &Path) {}

    #[test]
    fn an_encrypted_file_is_decrypted_with_its_passphrase_and_keeps_its_comment() {
        for (name, algorithm) in
            [("id_ed25519", "ED25519"), ("id_ecdsa_p384", "ECDSA P-384"), ("id_rsa", "RSA 2048")]
        {
            let fixture = FixtureKey::new(name);
            let file = KeyFile::read(&fixture.path).unwrap();
            assert!(file.is_encrypted(), "({name}): expected an encrypted fixture");
            let key = file.into_new_key(Some(PASSPHRASE)).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            let public = PublicKey::from_openssh(key.public_key()).unwrap();
            assert_eq!(public.to_bytes().unwrap(), fixture_public_blob(name), "({name})");
            assert!(!key.comment().is_empty(), "({name}): expected the file's comment");
            assert!(key.public_key().ends_with(key.comment()), "({name})");
            let back = PrivateKey::from_openssh(key.private_key()).unwrap();
            assert!(!back.is_encrypted(), "({name}): expected the stored key unencrypted");
        }
    }

    #[test]
    fn a_wrong_or_missing_passphrase_is_named() {
        let fixture = FixtureKey::new("id_ed25519");
        let wrong = KeyFile::read(&fixture.path).unwrap().into_new_key(Some("wrong"));
        assert!(matches!(wrong, Err(UnlockError::WrongSecret)), "received: {wrong:?}");
        let missing = KeyFile::read(&fixture.path).unwrap().into_new_key(None);
        assert!(matches!(missing, Err(UnlockError::SecretRequired)), "received: {missing:?}");
    }

    #[test]
    fn an_unencrypted_file_needs_no_passphrase() {
        let fixture = FixtureKey::new("id_ed25519_plain");
        let file = KeyFile::read(&fixture.path).unwrap();
        assert!(!file.is_encrypted());
        let key = file.into_new_key(None).unwrap();
        assert_eq!(key.comment(), "fixture unencrypted");
        let debug = format!("{key:?}");
        assert!(!debug.contains("PRIVATE"), "(Debug): expected no private key | received: {debug}");
    }

    #[test]
    fn other_pem_formats_are_named_with_how_to_convert_them_and_never_quoted() {
        let fixture = FixtureKey::new("id_ed25519_plain");
        let secret_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        std::fs::write(
            &fixture.path,
            format!(
                "-----BEGIN RSA PRIVATE KEY-----\n{secret_body}\n-----END RSA PRIVATE KEY-----\n"
            ),
        )
        .unwrap();
        let error = KeyFile::read(&fixture.path).unwrap_err().to_string();
        assert_eq!(
            error,
            "(key file): expected an OpenSSH private key | received: a RSA PRIVATE KEY PEM \
             file; `ssh-keygen -p -f <file>` rewrites it as an OpenSSH key"
        );
        let sent = NewKey::from_openssh_text(&format!("garbage {secret_body}")).unwrap_err();
        assert!(
            !sent.to_string().contains(secret_body),
            "(error): expected no key material | received: {sent}"
        );
        assert!(sent.to_string().ends_with("text that is not a private key"), "{sent}");
    }

    #[test]
    fn a_file_past_the_size_limit_says_so_and_is_not_read_whole() {
        let fixture = FixtureKey::new("id_ed25519_plain");
        std::fs::write(&fixture.path, vec![b'A'; 70_000]).unwrap();
        assert_eq!(
            KeyFile::read(&fixture.path).unwrap_err().to_string(),
            "(key file): expected an OpenSSH private key | received: a file of 70000 bytes, \
             more than the 65536 byte limit"
        );
    }

    #[test]
    fn a_cipher_the_parser_does_not_know_keeps_the_parsers_own_error() {
        use base64::Engine as _;
        let fixture = FixtureKey::new("id_ed25519");
        let text = std::fs::read_to_string(&fixture.path).unwrap();
        let body: String = text.lines().filter(|line| !line.starts_with("-----")).collect();
        let engine = base64::engine::general_purpose::STANDARD;
        let mut bytes = engine.decode(body).unwrap();
        // The cipher name comes right after the magic; rename it, keeping its length.
        let at = bytes.windows(10).position(|window| window == b"aes256-ctr").unwrap();
        bytes[at..at + 10].copy_from_slice(b"aes999-ctr");
        std::fs::write(
            &fixture.path,
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                engine.encode(&bytes)
            ),
        )
        .unwrap();

        let error = KeyFile::read(&fixture.path).unwrap_err().to_string();

        let parser = PrivateKey::from_openssh(std::fs::read(&fixture.path).unwrap().as_slice())
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!("(key file): expected an OpenSSH private key | received: {parser}")
        );
        assert!(!error.contains("text that is not a private key"), "{error}");
    }

    #[test]
    fn an_encrypted_key_sent_to_import_is_refused() {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/id_ed25519"),
        )
        .unwrap();
        let error = NewKey::from_openssh_text(&text).unwrap_err();
        assert!(error.to_string().contains("a key with a passphrase"), "received: {error}");
    }

    #[test]
    fn only_ed25519_is_generated() {
        assert_eq!("Ed25519".parse(), Ok(NewKeyAlgorithm::Ed25519));
        assert_eq!(NewKeyAlgorithm::Ed25519.name(), "ed25519");
        assert_eq!(
            "rsa".parse::<NewKeyAlgorithm>(),
            Err("(key type): expected ed25519 (RSA and ECDSA keys can be imported, not \
                 generated) | received: \"rsa\""
                .to_owned())
        );
    }
}
