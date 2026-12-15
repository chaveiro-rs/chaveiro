// SPDX-License-Identifier: GPL-3.0-or-later

//! The configuration file, read and replaced by the agent when the user edits a key's
//! policy.
//!
//! A replacement is written to a temporary file next to the old one, with its
//! permissions, flushed to disk and renamed over it: a crash leaves the old file or the new
//! one, never a truncated mix. A configuration that is a symbolic link, as dotfile managers
//! make it, is followed, and the file it points to is the one replaced; the link stays.
//! Either way the file has to be a regular file, and on Unix one this user owns: the
//! agent does not write through a link into a file someone else controls. On Windows the
//! new contents take over the old file's access list, so a list set on the file itself
//! outlives the edit.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::safe_replace::{SystemSteps, rename_into_place, replace_file};

/// The configuration file at one path.
#[derive(Debug)]
pub struct ConfigFile {
    path: PathBuf,
    /// The user id the file must belong to: this process's effective user.
    #[cfg(unix)]
    owner: u32,
    /// Puts the temporary file in place; tests swap in a failing one.
    rename: fn(&Path, &Path) -> io::Result<()>,
}

impl ConfigFile {
    /// The file at `path`, which need not exist yet.
    #[must_use]
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            #[cfg(unix)]
            owner: crate::ipc::effective_user_id(),
            rename: rename_into_place,
        }
    }

    /// The same file, put in place by `rename`: a test of a caller makes the write fail
    /// with it, as a full disk or a file locked by another program would.
    #[must_use]
    pub fn with_rename(self, rename: fn(&Path, &Path) -> io::Result<()>) -> Self {
        Self { rename, ..self }
    }

    /// The path the agent was given.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file to read and replace: the path, or the file a link there points to. `None`
    /// when nothing is there.
    ///
    /// # Errors
    ///
    /// The path holds something other than a regular file this user owns, or cannot be
    /// examined.
    fn target(&self) -> io::Result<Option<PathBuf>> {
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let target =
            if metadata.is_symlink() { fs::canonicalize(&self.path)? } else { self.path.clone() };
        self.check(&target, &fs::metadata(&target)?)?;
        Ok(Some(target))
    }

    fn check(&self, target: &Path, metadata: &fs::Metadata) -> io::Result<()> {
        let refuse = |kind, what: &str, expected: &str, received: String| {
            Err(io::Error::new(
                kind,
                format!(
                    "({what} of the configuration {}): expected {expected} | received: {received}",
                    target.display()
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
                    &format!("uid {}, the user the agent runs as", self.owner),
                    format!("uid {}", metadata.uid()),
                );
            }
        }
        Ok(())
    }

    /// The text of the file. `None` when there is no file: the agent then runs with
    /// defaults, and a replacement creates it.
    ///
    /// # Errors
    ///
    /// See [`ConfigFile::replace`] for what is refused; the file may also not be UTF-8.
    pub fn read(&self) -> io::Result<Option<String>> {
        match self.target()? {
            Some(target) => fs::read_to_string(target).map(Some),
            None => Ok(None),
        }
    }

    /// Replaces the file with `text`, or creates it, directories included.
    ///
    /// # Errors
    ///
    /// The path holds a directory or another kind of file, a link to one, or (on Unix) a
    /// file another user owns; or a write, flush or rename failed. In every case the old
    /// file is left as it was, and no temporary file stays behind.
    pub fn replace(&self, text: &str) -> io::Result<()> {
        let target = self.target()?.unwrap_or_else(|| self.path.clone());
        if let Some(directory) = target.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(directory)?;
        }
        replace_file(&target, text.as_bytes(), &SystemSteps::with_rename(self.rename), &mut |_| {
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::file::tests::ScratchDirectory;

    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A rename that fails, as it does on a full disk or a file locked by another program.
    fn failing_rename(_from: &Path, _to: &Path) -> io::Result<()> {
        Err(io::Error::other("(rename): expected success | received: injected failure"))
    }

    #[test]
    fn a_replacement_takes_the_place_of_the_old_file_and_leaves_nothing_else() {
        let scratch = ScratchDirectory::new("config-replace");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("config.toml");
        fs::write(&path, "# old\n").unwrap();
        let file = ConfigFile::new(&path);

        file.replace("# new\n").unwrap();

        assert_eq!(file.read().unwrap().as_deref(), Some("# new\n"));
        assert_eq!(names_in(scratch.path()), ["config.toml"]);
    }

    #[test]
    fn a_failed_replacement_leaves_the_old_file_whole_and_no_temporary_file() {
        let scratch = ScratchDirectory::new("config-failed");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("config.toml");
        fs::write(&path, "# old, hand-written\n").unwrap();
        let file = ConfigFile { rename: failing_rename, ..ConfigFile::new(&path) };

        let error = file.replace("# new\n").unwrap_err();

        assert!(error.to_string().contains("injected failure"), "received: {error}");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# old, hand-written\n",
            "(config after a failed rename): expected the old text"
        );
        assert_eq!(names_in(scratch.path()), ["config.toml"]);
    }

    #[test]
    fn a_missing_file_reads_as_none_and_is_created_with_its_directory() {
        let scratch = ScratchDirectory::new("config-missing");
        let path = scratch.path().join("chaveiro").join("config.toml");
        let file = ConfigFile::new(&path);

        assert_eq!(file.read().unwrap(), None);
        file.replace("[keys.k]\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "[keys.k]\n");
    }

    #[test]
    fn a_directory_in_place_of_the_file_is_refused() {
        let scratch = ScratchDirectory::new("config-directory");
        let path = scratch.path().join("config.toml");
        fs::create_dir_all(&path).unwrap();
        let error = ConfigFile::new(&path).replace("x").unwrap_err();
        assert!(
            error.to_string().contains("expected a regular file"),
            "(directory as config): expected a refusal naming a regular file | received: {error}"
        );
    }

    #[cfg(unix)]
    mod unix {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use super::*;

        #[test]
        fn a_replacement_keeps_the_permissions_of_the_old_file() {
            let scratch = ScratchDirectory::new("config-mode");
            fs::create_dir_all(scratch.path()).unwrap();
            let path = scratch.path().join("config.toml");
            fs::write(&path, "# old\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

            ConfigFile::new(&path).replace("# new\n").unwrap();

            let mode = fs::metadata(&path).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o640, "(mode after replace): expected 640 | received: {mode:o}");
        }

        #[test]
        fn a_new_file_is_private_to_the_user() {
            let scratch = ScratchDirectory::new("config-new-mode");
            let path = scratch.path().join("config.toml");
            ConfigFile::new(&path).replace("# new\n").unwrap();
            let mode = fs::metadata(&path).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600, "(mode of a new config): expected 600 | received: {mode:o}");
        }

        #[test]
        fn a_link_is_followed_and_stays_a_link() {
            let scratch = ScratchDirectory::new("config-link");
            let dotfiles = scratch.path().join("dotfiles");
            fs::create_dir_all(&dotfiles).unwrap();
            fs::write(dotfiles.join("chaveiro.toml"), "# old\n").unwrap();
            let link = scratch.path().join("config.toml");
            std::os::unix::fs::symlink(dotfiles.join("chaveiro.toml"), &link).unwrap();

            ConfigFile::new(&link).replace("# new\n").unwrap();

            assert!(
                fs::symlink_metadata(&link).unwrap().is_symlink(),
                "(config): expected a link still"
            );
            assert_eq!(fs::read_to_string(dotfiles.join("chaveiro.toml")).unwrap(), "# new\n");
        }

        #[test]
        fn a_file_of_another_owner_is_refused() {
            let scratch = ScratchDirectory::new("config-owner");
            fs::create_dir_all(scratch.path()).unwrap();
            let path = scratch.path().join("config.toml");
            fs::write(&path, "# theirs\n").unwrap();
            let actual = fs::metadata(&path).unwrap().uid();
            // Only root can give a file away, so the writer is told to expect someone else.
            let file = ConfigFile { owner: actual + 1, ..ConfigFile::new(&path) };
            let error = file.replace("# mine\n").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "received: {error}");
            assert_eq!(fs::read_to_string(&path).unwrap(), "# theirs\n");
        }
    }
}
