// SPDX-License-Identifier: GPL-3.0-or-later

//! The files that hold the TPM-wrapped keys: one per key, in a directory only the user
//! reaches.
//!
//! A file holds the two structures `TPM2_Create` returned, the wrapped private part and the
//! public area, and whether the key has a PIN. Nothing in it is secret off the TPM that made
//! it: the private part is encrypted under that TPM's storage key, which no other TPM has.
//! The directory and the files are still private to the user, so that no other account can
//! ask this one's key to sign through a copy.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use super::commands::WrappedKey;
use super::wire::{Reader, Writer};
use crate::safe_replace::{SystemSteps, replace_file};
use crate::tpm::TpmFailure;

/// The first bytes of a key file: the format and its version.
const MAGIC: &[u8; 5] = b"CTPM\x01";

/// The flag bit of a key that asks for a PIN.
const FLAG_PIN: u8 = 0x01;

/// The longest key name a file is made for.
const MAX_NAME_LENGTH: usize = 128;

/// A key as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KeyFile {
    pub(super) wrapped: WrappedKey,
    pub(super) pin_required: bool,
}

impl KeyFile {
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Writer::new();
        bytes
            .raw(MAGIC)
            .u8(if self.pin_required { FLAG_PIN } else { 0 })
            .raw(&self.wrapped.private)
            .raw(&self.wrapped.public);
        bytes.into_bytes()
    }

    /// Reads a key file.
    ///
    /// # Errors
    ///
    /// What the file is instead of a key file, as `(what): expected X | received: Y`.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes);
        let magic = reader.take("TPM key file header", MAGIC.len())?;
        if magic != MAGIC {
            return Err(
                "(TPM key file header): expected CTPM and version 1 | received: other bytes"
                    .to_owned(),
            );
        }
        let flags = reader.u8("TPM key file flags")?;
        if flags & !FLAG_PIN != 0 {
            return Err(format!(
                "(TPM key file flags): expected only the PIN bit | received: {flags:#04x}"
            ));
        }
        let private = reader.sized_with_size("TPM key file private part")?.to_vec();
        let public = reader.sized_with_size("TPM key file public part")?.to_vec();
        if !reader.rest().is_empty() {
            return Err(format!(
                "(TPM key file): expected nothing after the public part | received: {} more bytes",
                reader.rest().len()
            ));
        }
        Ok(Self { wrapped: WrappedKey { private, public }, pin_required: flags & FLAG_PIN != 0 })
    }
}

/// The directory of key files.
#[derive(Debug, Clone)]
pub(super) struct KeyDirectory {
    path: PathBuf,
}

impl KeyDirectory {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// The file of the key `key_name`.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::Malformed`] for a name that is not one a file can be named after.
    fn file_of(&self, key_name: &str) -> Result<PathBuf, TpmFailure> {
        let usable = !key_name.is_empty()
            && key_name.len() <= MAX_NAME_LENGTH
            && key_name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        if !usable {
            return Err(TpmFailure::Malformed(format!(
                "(TPM key name): expected 1 to {MAX_NAME_LENGTH} characters of A-Z, a-z, 0-9, - and _ | received: {key_name:?}"
            )));
        }
        Ok(self.path.join(format!("{key_name}.tpmkey")))
    }

    fn io_failure(&self, what: &str, path: &Path, error: &io::Error) -> TpmFailure {
        TpmFailure::Malformed(format!(
            "({}): expected to {what} the TPM key file | received: {error}",
            path.display()
        ))
    }

    /// Reads the key `key_name`.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyMissing`] when there is no file, and [`TpmFailure::Malformed`] when
    /// there is one that is not a key file.
    pub(super) fn read(&self, key_name: &str) -> Result<KeyFile, TpmFailure> {
        let path = self.file_of(key_name)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(TpmFailure::KeyMissing);
            }
            Err(error) => return Err(self.io_failure("read", &path, &error)),
        };
        KeyFile::parse(&bytes)
            .map_err(|reason| TpmFailure::Malformed(format!("({}): {reason}", path.display())))
    }

    /// Checks that no key is named `key_name` yet.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyExists`] when there is a file already, and [`TpmFailure::Malformed`]
    /// for a name no file can be named after.
    pub(super) fn ensure_unused(&self, key_name: &str) -> Result<(), TpmFailure> {
        let path = self.file_of(key_name)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => Err(TpmFailure::KeyExists),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(self.io_failure("look at", &path, &error)),
        }
    }

    /// Writes the key `key_name`, which must not exist, in a directory made for the user
    /// alone (mode 0700) and a file nobody else reads (0600). A crash leaves no half-written
    /// file: it is written aside and moved into place.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyExists`] when there is a file already (nothing is replaced).
    pub(super) fn write_new(&self, key_name: &str, key: &KeyFile) -> Result<(), TpmFailure> {
        let path = self.file_of(key_name)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.path)
            .map_err(|error| self.io_failure("create the directory of", &self.path, &error))?;
        self.ensure_unused(key_name)?;
        replace_file(&path, &key.to_bytes(), &SystemSteps::new(), &mut |_| Ok(())).map_err(
            |error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    TpmFailure::KeyExists
                } else {
                    self.io_failure("write", &path, &error)
                }
            },
        )
    }

    /// Deletes the key `key_name`'s file.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyMissing`] when there is none.
    pub(super) fn remove(&self, key_name: &str) -> Result<(), TpmFailure> {
        let path = self.file_of(key_name)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(TpmFailure::KeyMissing),
            Err(error) => Err(self.io_failure("delete", &path, &error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn sample() -> KeyFile {
        KeyFile {
            wrapped: WrappedKey {
                private: Writer::new().sized(&[1, 2, 3]).to_bytes(),
                public: Writer::new().sized(&[4, 5]).to_bytes(),
            },
            pin_required: true,
        }
    }

    /// A directory of its own under the system's temporary one, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("chaveiro-tpm-blob-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_key_file_reads_back_what_was_written() {
        let key = sample();
        assert_eq!(KeyFile::parse(&key.to_bytes()), Ok(key));
        let without_pin = KeyFile { pin_required: false, ..sample() };
        assert_eq!(KeyFile::parse(&without_pin.to_bytes()), Ok(without_pin));
    }

    #[test]
    fn a_file_that_is_not_a_key_file_is_refused_with_what_it_is() {
        let mut good = sample().to_bytes();
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("empty", Vec::new(), "(TPM key file header): expected 5 more bytes"),
            ("another format", b"NOPE\x01\x00".to_vec(), "expected CTPM and version 1"),
            (
                "an unknown flag",
                {
                    let mut bytes = good.clone();
                    bytes[5] = 0x80;
                    bytes
                },
                "expected only the PIN bit | received: 0x80",
            ),
            ("cut short", good[..good.len() - 1].to_vec(), "(TPM key file public part)"),
            (
                "trailing bytes",
                {
                    good.push(0);
                    good
                },
                "received: 1 more bytes",
            ),
        ];
        for (label, bytes, expected) in cases {
            let error = KeyFile::parse(&bytes).unwrap_err();
            assert!(
                error.contains(expected),
                "({label}): expected {expected:?} | received: {error}"
            );
        }
    }

    #[test]
    fn a_key_is_written_once_private_to_the_user_and_read_and_removed_by_name() {
        let scratch = Scratch::new("lifecycle");
        let directory = KeyDirectory::new(scratch.0.join("tpm-keys"));
        assert_eq!(directory.read("chaveiro-ssh-a-b"), Err(TpmFailure::KeyMissing));

        directory.write_new("chaveiro-ssh-a-b", &sample()).unwrap();
        assert_eq!(directory.read("chaveiro-ssh-a-b"), Ok(sample()));
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&scratch.0.join("tpm-keys")), 0o700, "(directory mode)");
        assert_eq!(mode(&scratch.0.join("tpm-keys/chaveiro-ssh-a-b.tpmkey")), 0o600, "(file mode)");

        let other = KeyFile { pin_required: false, ..sample() };
        assert_eq!(
            directory.write_new("chaveiro-ssh-a-b", &other),
            Err(TpmFailure::KeyExists),
            "(second write of a name): expected the first key left alone"
        );
        assert_eq!(directory.read("chaveiro-ssh-a-b"), Ok(sample()));

        directory.remove("chaveiro-ssh-a-b").unwrap();
        assert_eq!(directory.remove("chaveiro-ssh-a-b"), Err(TpmFailure::KeyMissing));
        assert_eq!(directory.read("chaveiro-ssh-a-b"), Err(TpmFailure::KeyMissing));
    }

    #[test]
    fn a_name_that_could_leave_the_directory_is_refused_before_any_file_is_touched() {
        let directory = KeyDirectory::new(PathBuf::from("/nonexistent-chaveiro-test/keys"));
        for name in ["", "../escape", "a/b", "a.b", "a b", "é", &"x".repeat(129)] {
            let error = directory.read(name).unwrap_err();
            assert!(
                matches!(&error, TpmFailure::Malformed(text) if text.starts_with("(TPM key name): expected 1 to 128 characters")),
                "(name {name:?}): expected a refusal naming the allowed characters | received: {error:?}"
            );
        }
    }

    #[test]
    fn a_damaged_file_is_named_with_its_path_and_what_is_wrong() {
        let scratch = Scratch::new("damaged");
        let keys = scratch.0.join("tpm-keys");
        fs::create_dir_all(&keys).unwrap();
        fs::write(keys.join("chaveiro-ssh-x.tpmkey"), b"garbage").unwrap();
        let error = KeyDirectory::new(keys.clone()).read("chaveiro-ssh-x").unwrap_err();
        assert!(
            matches!(&error, TpmFailure::Malformed(text)
                if text.starts_with(&format!("({}):", keys.join("chaveiro-ssh-x.tpmkey").display()))
                    && text.contains("expected CTPM")),
            "{error:?}"
        );
    }
}
