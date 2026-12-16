// SPDX-License-Identifier: GPL-3.0-or-later

//! The files that hold the TPM-wrapped keys: one per key, in a directory only the user
//! reaches.
//!
//! A file holds the two structures `TPM2_Create` returned, the wrapped private part and the
//! public area, whether the key has a PIN, and the Name of the storage key the key was made
//! under. Nothing in it is secret off the TPM that made it: the private part is encrypted
//! under that TPM's storage key, which no other TPM has. The Name is what lets every later
//! use tell that the storage key the TPM hands back is the same one (see
//! `SystemTpm::with_storage_key`).
//!
//! The directory and the files are private to the user, so that no other account can ask this
//! one's key to sign through a copy, and they are checked on every use: a file or directory
//! that another account owns or can write is not trusted, since whoever writes it chooses
//! the Name the TPM's answer is compared with.

use std::fs;
use std::io;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::commands::WrappedKey;
use super::wire::{Reader, Writer};
use crate::ipc::effective_user_id;
use crate::safe_replace::{SystemSteps, replace_file};
use crate::tpm::TpmFailure;

/// The first bytes of a key file: the format and its version. Version 2 added the storage
/// key's Name.
const MAGIC: &[u8; 5] = b"CTPM\x02";

/// The first bytes of a version 1 file, which has no storage key Name to hold the TPM to.
const MAGIC_VERSION_1: &[u8; 5] = b"CTPM\x01";

/// The size of a Name of a SHA-256 object: the algorithm (two bytes) and the digest.
const NAME_LENGTH: usize = 34;

/// The most a key file holds: a wrapped key is a few hundred bytes. A file past this is not
/// read.
const MAX_FILE_LENGTH: u64 = 16 * 1024;

/// The flag bit of a key that asks for a PIN.
const FLAG_PIN: u8 = 0x01;

/// The longest key name a file is made for.
const MAX_NAME_LENGTH: usize = 128;

/// A key as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KeyFile {
    /// The Name of the storage key the key was made under, as the TPM computed it when the
    /// file was written. Trust on first use: nothing vouches for it at that moment.
    pub(super) storage_name: Vec<u8>,
    pub(super) wrapped: WrappedKey,
    pub(super) pin_required: bool,
}

impl KeyFile {
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Writer::new();
        bytes
            .raw(MAGIC)
            .u8(if self.pin_required { FLAG_PIN } else { 0 })
            .sized(&self.storage_name)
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
        if magic == MAGIC_VERSION_1 {
            return Err("(TPM key file header): expected version 2, which records the storage key | received: version 1, made before it did; make the key again".to_owned());
        }
        if magic != MAGIC {
            return Err(
                "(TPM key file header): expected CTPM and version 2 | received: other bytes"
                    .to_owned(),
            );
        }
        let flags = reader.u8("TPM key file flags")?;
        if flags & !FLAG_PIN != 0 {
            return Err(format!(
                "(TPM key file flags): expected only the PIN bit | received: {flags:#04x}"
            ));
        }
        let storage_name = reader.sized("TPM key file storage key name")?.to_vec();
        if storage_name.len() != NAME_LENGTH {
            return Err(format!(
                "(TPM key file storage key name): expected {NAME_LENGTH} bytes | received: {} bytes",
                storage_name.len()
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
        Ok(Self {
            storage_name,
            wrapped: WrappedKey { private, public },
            pin_required: flags & FLAG_PIN != 0,
        })
    }
}

/// Refuses `metadata` (of `path`, which is `what`) unless it is the kind asked for, owned by
/// the current user, and writable by neither group nor others.
fn check_private(path: &Path, metadata: &fs::Metadata, what: &str) -> Result<(), TpmFailure> {
    let kind_is_right = if what == "a directory" { metadata.is_dir() } else { metadata.is_file() };
    let owner = effective_user_id();
    let mode = metadata.mode() & 0o7777;
    if kind_is_right && metadata.uid() == owner && mode & 0o022 == 0 {
        return Ok(());
    }
    let found = if kind_is_right {
        format!("owner uid {}, mode {mode:04o}", metadata.uid())
    } else {
        "something else (a symlink or another kind of file)".to_owned()
    };
    Err(TpmFailure::Malformed(format!(
        "({}): expected {what} owned by uid {owner} that no group or other can write (mode 0700 or 0600) | received: {found}",
        path.display()
    )))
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

    /// Refuses the directory unless it is a real directory (not a symlink) that the current
    /// user owns and nobody else can write to: whoever can add or replace a file in it
    /// chooses the keys, and the Name the TPM is held to, that the agent signs with.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyMissing`] when there is no directory yet.
    fn check_directory(&self) -> Result<(), TpmFailure> {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) => check_private(&self.path, &metadata, "a directory"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(TpmFailure::KeyMissing),
            Err(error) => Err(self.io_failure("look at", &self.path, &error)),
        }
    }

    /// Reads `path` without following a symlink, and only when the file that was opened (not
    /// the name it was found under) belongs to the current user and no one else can write it.
    fn read_private_file(&self, path: &Path) -> Result<Vec<u8>, TpmFailure> {
        let missing_or = |what: &str, error: io::Error| {
            if error.kind() == io::ErrorKind::NotFound {
                TpmFailure::KeyMissing
            } else {
                self.io_failure(what, path, &error)
            }
        };
        // By path first, which names a symlink for what it is; then again on the opened file
        // (`O_NOFOLLOW` refuses a link swapped in between), so the file read is the one
        // checked.
        let by_path = fs::symlink_metadata(path).map_err(|error| missing_or("look at", error))?;
        check_private(path, &by_path, "a file")?;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| missing_or("open", error))?;
        let opened = file.metadata().map_err(|error| missing_or("look at", error))?;
        check_private(path, &opened, "a file")?;
        if opened.len() > MAX_FILE_LENGTH {
            return Err(TpmFailure::Malformed(format!(
                "({}): expected at most {MAX_FILE_LENGTH} bytes | received: {} bytes",
                path.display(),
                opened.len()
            )));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|error| missing_or("read", error))?;
        Ok(bytes)
    }

    /// Reads the key `key_name`.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyMissing`] when there is no file, and [`TpmFailure::Malformed`] when
    /// there is one that is not a key file, is a symlink, or is not private to the user.
    pub(super) fn read(&self, key_name: &str) -> Result<KeyFile, TpmFailure> {
        let path = self.file_of(key_name)?;
        self.check_directory()?;
        let bytes = self.read_private_file(&path)?;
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
        // A directory that was there already is held to the same rule as one made here.
        self.check_directory()?;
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
            storage_name: [&[0x00, 0x0B][..], &[0xAB; 32][..]].concat(),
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
        let mut version_1 = good.clone();
        version_1[4] = 1;
        let mut short_name = Writer::new();
        short_name.raw(MAGIC).u8(0).sized(&[0x00, 0x0B, 1]);
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("empty", Vec::new(), "(TPM key file header): expected 5 more bytes"),
            ("another format", b"NOPE\x02\x00".to_vec(), "expected CTPM and version 2"),
            (
                "version 1, which has no storage key name",
                version_1,
                "expected version 2, which records the storage key | received: version 1",
            ),
            (
                "a storage key name of the wrong size",
                short_name.into_bytes(),
                "(TPM key file storage key name): expected 34 bytes | received: 3 bytes",
            ),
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

    /// The refusal a key directory or file gets, as the text a user reads.
    fn refusal_text(result: Result<impl std::fmt::Debug, TpmFailure>) -> String {
        match result {
            Err(TpmFailure::Malformed(text)) => text,
            other => panic!("expected a Malformed refusal | received: {other:?}"),
        }
    }

    fn make_directory(path: &Path, mode: u32) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_directory_others_can_write_is_refused_for_reading_and_for_writing_with_its_mode() {
        let scratch = Scratch::new("group-writable-directory");
        let keys = scratch.0.join("tpm-keys");
        make_directory(&keys, 0o770);
        let directory = KeyDirectory::new(keys.clone());

        let read = refusal_text(directory.read("chaveiro-ssh-a"));
        let write = refusal_text(directory.write_new("chaveiro-ssh-a", &sample()));
        for text in [read, write] {
            assert!(
                text.starts_with(&format!(
                    "({}): expected a directory owned by uid",
                    keys.display()
                )) && text.contains("no group or other can write")
                    && text.contains("mode 0770"),
                "(group-writable directory): expected the path and mode 0770 | received: {text}"
            );
        }
        assert!(
            !keys.join("chaveiro-ssh-a.tpmkey").exists(),
            "(refused write): expected no file written into the directory"
        );

        // Closing the directory is what makes the same calls work.
        make_directory(&keys, 0o700);
        directory.write_new("chaveiro-ssh-a", &sample()).unwrap();
        assert_eq!(directory.read("chaveiro-ssh-a"), Ok(sample()));
    }

    #[test]
    fn a_key_file_others_can_write_is_refused_with_its_path_and_mode() {
        let scratch = Scratch::new("group-writable-file");
        let keys = scratch.0.join("tpm-keys");
        let directory = KeyDirectory::new(keys.clone());
        directory.write_new("chaveiro-ssh-a", &sample()).unwrap();
        let file = keys.join("chaveiro-ssh-a.tpmkey");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();

        let text = refusal_text(directory.read("chaveiro-ssh-a"));
        assert!(
            text.starts_with(&format!("({}): expected a file owned by uid", file.display()))
                && text.contains("mode 0666"),
            "(world-writable file): expected the path and mode 0666 | received: {text}"
        );
    }

    #[test]
    fn a_symlink_in_place_of_a_key_file_or_of_the_directory_is_refused_not_followed() {
        let scratch = Scratch::new("symlinks");
        let keys = scratch.0.join("tpm-keys");
        let directory = KeyDirectory::new(keys.clone());
        directory.write_new("chaveiro-ssh-real", &sample()).unwrap();

        std::os::unix::fs::symlink(
            keys.join("chaveiro-ssh-real.tpmkey"),
            keys.join("chaveiro-ssh-link.tpmkey"),
        )
        .unwrap();
        let text = refusal_text(directory.read("chaveiro-ssh-link"));
        assert!(
            text.contains("chaveiro-ssh-link.tpmkey): expected a file owned by uid")
                && text.contains("received: something else (a symlink"),
            "(symlinked key file): expected a refusal naming the link | received: {text}"
        );

        let linked = scratch.0.join("linked-keys");
        std::os::unix::fs::symlink(&keys, &linked).unwrap();
        let linked_directory = KeyDirectory::new(linked.clone());
        for text in [
            refusal_text(linked_directory.read("chaveiro-ssh-real")),
            refusal_text(linked_directory.write_new("chaveiro-ssh-other", &sample())),
        ] {
            assert!(
                text.starts_with(&format!(
                    "({}): expected a directory owned by uid",
                    linked.display()
                )) && text.contains("received: something else (a symlink"),
                "(symlinked directory): expected a refusal naming the link | received: {text}"
            );
        }
    }

    #[test]
    fn a_directory_or_file_of_another_account_is_refused_naming_its_owner() {
        // Root owns `/` and `/etc/passwd`, and neither can be written by others; a test that
        // runs as root has no other account to be refused for.
        if effective_user_id() == 0 {
            return;
        }
        let directory = KeyDirectory::new(PathBuf::from("/"));
        let text = refusal_text(directory.read("chaveiro-ssh-a"));
        assert!(
            text.starts_with("(/): expected a directory owned by uid")
                && text.contains("received: owner uid 0, mode "),
            "(directory of root): expected a refusal naming owner uid 0 | received: {text}"
        );

        let passwd = Path::new("/etc/passwd");
        let metadata = fs::metadata(passwd).unwrap();
        let text = refusal_text(check_private(passwd, &metadata, "a file"));
        assert!(
            text.contains("received: owner uid 0, mode "),
            "(file of root): expected a refusal naming owner uid 0 | received: {text}"
        );
    }

    #[test]
    fn a_file_far_larger_than_any_key_is_refused_before_it_is_read() {
        let scratch = Scratch::new("oversize");
        let keys = scratch.0.join("tpm-keys");
        let directory = KeyDirectory::new(keys.clone());
        directory.write_new("chaveiro-ssh-a", &sample()).unwrap();
        fs::write(keys.join("chaveiro-ssh-a.tpmkey"), vec![0u8; 20_000]).unwrap();
        let text = refusal_text(directory.read("chaveiro-ssh-a"));
        assert!(text.contains("expected at most 16384 bytes | received: 20000 bytes"), "{text}");
    }
}
