// SPDX-License-Identifier: GPL-3.0-or-later

//! One file per secret, in a directory only the user can enter.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chaveiro_core::secret::SecretBytes;
use zeroize::Zeroize;

use super::{CredentialStore, MAX_SECRET_LENGTH, validate_name, validate_secret_length};

/// Secrets as files under `<state_dir>/credentials/`.
///
/// On Unix the directory is 0700 and each file 0600 from the moment it is created, and a
/// file another user owns or that grants group or other access is refused rather than
/// read. A secret is replaced by writing a temporary file next to it and renaming it over
/// the old one, so a crash leaves the old secret or the new one, never half of either.
///
/// On Windows the files inherit the access list of the state directory in the user's
/// profile; the default store there is `CredentialManagerStore`.
#[derive(Debug)]
pub struct FileCredentialStore {
    directory: PathBuf,
    /// The user id every file must belong to: this process's effective user.
    #[cfg(unix)]
    owner: u32,
    /// Flushes the directory after a rename or a removal; tests swap in a failing one.
    sync_directory: fn(&Path) -> io::Result<()>,
}

impl FileCredentialStore {
    /// A store in `<state_dir>/credentials/`. Nothing is created until the first
    /// [`CredentialStore::set`].
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self {
            directory: state_dir.join("credentials"),
            #[cfg(unix)]
            owner: crate::ipc::effective_user_id(),
            sync_directory: sync_directory_to_disk,
        }
    }

    /// Asks the system to make the last rename or removal in the directory durable.
    ///
    /// Only a hint: the change is already visible to every reader, so a failed flush is
    /// not reported as a failed `set` or `delete`. It only widens the window in which a
    /// crash can undo the change.
    fn flush_directory(&self) {
        let _ = (self.sync_directory)(&self.directory);
    }

    fn path_of(&self, name: &str) -> io::Result<PathBuf> {
        validate_name(name)?;
        Ok(self.directory.join(name))
    }

    #[cfg(unix)]
    fn prepare_directory(&self) -> io::Result<()> {
        crate::ipc::prepare_private_directory(&self.directory)
    }

    #[cfg(not(unix))]
    fn prepare_directory(&self) -> io::Result<()> {
        fs::create_dir_all(&self.directory)
    }

    /// Refuses anything but a regular file private to the user.
    fn check_private(&self, path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
        let refuse = |kind, what: &str, expected: &str, received: String| {
            Err(io::Error::new(
                kind,
                format!(
                    "({what} of {}): expected {expected} | received: {received}",
                    path.display()
                ),
            ))
        };
        if !metadata.is_file() {
            return refuse(
                io::ErrorKind::InvalidData,
                "kind",
                "a regular file",
                format!("{:?}", metadata.file_type()),
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != self.owner {
                return refuse(
                    io::ErrorKind::PermissionDenied,
                    "owner",
                    &format!("uid {}", self.owner),
                    format!("uid {}", metadata.uid()),
                );
            }
            if metadata.mode() & 0o077 != 0 {
                return refuse(
                    io::ErrorKind::PermissionDenied,
                    "mode",
                    "no group or other access (0600)",
                    format!("{:o}", metadata.mode() & 0o7777),
                );
            }
        }
        Ok(())
    }
}

/// Opens `path` for reading without following a symlink planted in its place.
fn open_for_reading(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// Creates `path`, which must not exist, private to the user from the start, writes
/// `contents` and flushes them to disk.
fn write_new_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Makes a rename or removal inside `directory` durable. Windows has no directory handle
/// to flush.
fn sync_directory_to_disk(directory: &Path) -> io::Result<()> {
    if cfg!(unix) { File::open(directory)?.sync_all() } else { Ok(()) }
}

impl CredentialStore for FileCredentialStore {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        let path = self.path_of(name)?;
        // Checked by path first, which refuses a directory or a symlink on every system;
        // Windows would otherwise fail to open a directory with a bare "access denied".
        match fs::symlink_metadata(&path) {
            Ok(metadata) => self.check_private(&path, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
        let mut file = match open_for_reading(&path) {
            Ok(file) => file,
            // Deleted between the two checks.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        // Checked again on the open file, so the file read is the file checked.
        let metadata = file.metadata()?;
        self.check_private(&path, &metadata)?;
        let length = usize::try_from(metadata.len())
            .ok()
            .filter(|length| *length <= MAX_SECRET_LENGTH)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "(size of {}): expected at most {MAX_SECRET_LENGTH} bytes | received: {} bytes",
                        path.display(),
                        metadata.len()
                    ),
                )
            })?;
        // Sized up front: a growing vector would leave copies of the secret behind.
        let mut bytes = vec![0; length];
        if let Err(error) = file.read_exact(&mut bytes) {
            bytes.zeroize();
            return Err(error);
        }
        Ok(Some(SecretBytes::new(bytes)))
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = self.path_of(name)?;
        validate_secret_length(secret)?;
        self.prepare_directory()?;
        // A leading dot keeps it out of the valid names; pid and counter keep concurrent
        // writers, in this process or another, apart.
        let temporary = self.directory.join(format!(
            ".{name}.{}.{}.tmp",
            std::process::id(),
            TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let written =
            write_new_private_file(&temporary, secret).and_then(|()| fs::rename(&temporary, &path));
        if let Err(error) = written {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        // The rename succeeded: `get` returns the new secret from here on.
        self.flush_directory();
        Ok(())
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        let path = self.path_of(name)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                // Without it, a crash can bring a deleted token back.
                self.flush_directory();
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;
    use crate::credentials::tests::{check_invalid_names_are_refused, check_store_contract};
    use crate::scratch_directory::ScratchDirectory;

    fn entries(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn file_store_meets_the_store_contract() {
        let state = ScratchDirectory::new("file-contract");
        check_store_contract(&FileCredentialStore::new(state.path()), "");
    }

    #[test]
    fn file_store_refuses_invalid_names() {
        let state = ScratchDirectory::new("file-names");
        check_invalid_names_are_refused(&FileCredentialStore::new(state.path()));
        assert!(!state.path().exists(), "(state dir): expected nothing created for invalid names");
    }

    #[test]
    fn file_store_leaves_one_file_per_name_and_no_temporary_files() {
        let state = ScratchDirectory::new("file-layout");
        let store = FileCredentialStore::new(state.path());
        store.set("api-key", b"one").unwrap();
        store.set("api-key", b"two").unwrap();
        store.set("refresh-token", b"three").unwrap();
        assert_eq!(entries(&state.path().join("credentials")), ["api-key", "refresh-token"]);
    }

    #[test]
    fn file_store_refuses_a_directory_in_place_of_a_file() {
        let state = ScratchDirectory::new("file-kind");
        let store = FileCredentialStore::new(state.path());
        fs::create_dir_all(state.path().join("credentials").join("api-key")).unwrap();
        let error = store.get("api-key").unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "(get of a directory): expected InvalidData | received: {error:?}"
        );
        assert!(error.to_string().contains("expected a regular file"), "received: {error}");
    }

    /// Calls to [`failing_directory_sync`]; only the test below installs it.
    static FAILED_DIRECTORY_SYNCS: AtomicU32 = AtomicU32::new(0);

    /// A directory flush that always fails, as `fsync` can on a full or broken disk.
    fn failing_directory_sync(_directory: &Path) -> io::Result<()> {
        FAILED_DIRECTORY_SYNCS.fetch_add(1, Ordering::Relaxed);
        Err(io::Error::other("(fsync): expected success | received: injected failure"))
    }

    #[test]
    fn failed_directory_flush_does_not_fail_an_applied_set_or_delete() {
        let state = ScratchDirectory::new("file-sync");
        let store = FileCredentialStore {
            sync_directory: failing_directory_sync,
            ..FileCredentialStore::new(state.path())
        };
        store.set("api-key", b"applied").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"applied");
        assert!(store.delete("api-key").unwrap(), "(delete): expected true");
        assert!(store.get("api-key").unwrap().is_none());
        assert_eq!(
            FAILED_DIRECTORY_SYNCS.load(Ordering::Relaxed),
            2,
            "(directory flushes): expected one after set and one after delete"
        );
    }

    #[test]
    fn file_store_refuses_a_file_over_the_size_limit() {
        let state = ScratchDirectory::new("file-size");
        let store = FileCredentialStore::new(state.path());
        store.set("api-key", b"small").unwrap();
        let path = state.path().join("credentials").join("api-key");
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[0; MAX_SECRET_LENGTH]).unwrap();
        drop(file);
        let error = store.get("api-key").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
        assert!(error.to_string().contains("received: 2565 bytes"), "received: {error}");
    }

    #[cfg(unix)]
    mod unix {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use super::*;

        fn mode_of(path: &Path) -> u32 {
            fs::symlink_metadata(path).unwrap().mode() & 0o777
        }

        #[test]
        fn directory_is_0700_and_files_are_0600() {
            let state = ScratchDirectory::new("file-modes");
            FileCredentialStore::new(state.path()).set("api-key", b"secret").unwrap();
            let directory = state.path().join("credentials");
            assert_eq!(
                mode_of(&directory),
                0o700,
                "(mode of {}): expected 700",
                directory.display()
            );
            let file = directory.join("api-key");
            assert_eq!(mode_of(&file), 0o600, "(mode of {}): expected 600", file.display());
        }

        #[test]
        fn file_readable_by_group_or_others_is_refused() {
            let state = ScratchDirectory::new("file-loose");
            let store = FileCredentialStore::new(state.path());
            store.set("api-key", b"secret").unwrap();
            let path = state.path().join("credentials").join("api-key");
            for mode in [0o640, 0o604, 0o660] {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                let error = store.get("api-key").unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "received: {error}");
                assert!(
                    error.to_string().contains(&format!("received: {mode:o}")),
                    "(error for mode {mode:o}): expected the mode in the message | received: {error}"
                );
            }
        }

        #[test]
        fn file_of_another_owner_is_refused() {
            let state = ScratchDirectory::new("file-owner");
            FileCredentialStore::new(state.path()).set("api-key", b"secret").unwrap();
            let actual_owner =
                fs::metadata(state.path().join("credentials/api-key")).unwrap().uid();
            // Only root can give a file away, so the store is told to expect someone else.
            let store = FileCredentialStore {
                owner: actual_owner + 1,
                ..FileCredentialStore::new(state.path())
            };
            let error = store.get("api-key").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "received: {error}");
            assert!(
                error.to_string().contains(&format!("received: uid {actual_owner}")),
                "(owner error): expected the actual uid | received: {error}"
            );
        }

        #[test]
        fn symlink_in_place_of_a_file_is_not_followed() {
            let state = ScratchDirectory::new("file-symlink");
            let store = FileCredentialStore::new(state.path());
            store.set("target", b"elsewhere").unwrap();
            let directory = state.path().join("credentials");
            std::os::unix::fs::symlink(directory.join("target"), directory.join("api-key"))
                .unwrap();
            assert!(store.get("api-key").is_err(), "(get through a symlink): expected an error");
        }
    }
}
