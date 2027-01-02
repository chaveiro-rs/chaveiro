// SPDX-License-Identifier: GPL-3.0-or-later

//! A directory of a test's own, removed when the test ends. Test support: a build without
//! the `test-support` feature does not have it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// How long dropping a [`ScratchDirectory`] keeps trying to remove it.
const REMOVAL_DEADLINE: Duration = Duration::from_secs(5);

/// A path named `chaveiro-test-<label>-<process id>-<count>`, no other value's, removed
/// with all it holds when this is dropped.
#[derive(Debug)]
pub struct ScratchDirectory(PathBuf);

impl ScratchDirectory {
    /// A path under the system's temporary directory with nothing at it: for code that
    /// makes its own directory, or must not make one.
    #[must_use]
    pub fn new(label: &str) -> Self {
        Self::under(&std::env::temp_dir(), label)
    }

    /// [`ScratchDirectory::new`], with the directory made.
    ///
    /// # Panics
    ///
    /// When the directory cannot be made.
    #[must_use]
    #[allow(clippy::panic, reason = "test support: a failure here is a broken test")]
    pub fn created(label: &str) -> Self {
        let scratch = Self::new(label);
        if let Err(error) = fs::create_dir_all(&scratch.0) {
            panic!(
                "(scratch directory {}): expected it made | received: {error}",
                scratch.0.display()
            );
        }
        scratch
    }

    /// [`ScratchDirectory::new`] under `base`, such as
    /// [`Paths::sandbox_base_directory`](crate::paths::Paths::sandbox_base_directory) for a
    /// test whose sockets need a short path.
    #[must_use]
    pub fn under(base: &Path, label: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = base.join(format!(
            "chaveiro-test-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        // A killed run of a process that had this id can have left one.
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let deadline = Instant::now() + REMOVAL_DEADLINE;
        // Windows refuses while a process still holds a file, such as a library the test
        // loaded into another one.
        while fs::remove_dir_all(&self.0).is_err() && self.0.exists() {
            if Instant::now() > deadline {
                break;
            }
            // A test may have taken the directory's write access away.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The names of what `directory` holds, sorted.
///
/// # Panics
///
/// When the directory cannot be read.
#[must_use]
#[allow(clippy::panic, reason = "test support: a failure here is a broken test")]
pub fn names_in(directory: &Path) -> Vec<String> {
    let listed: io::Result<Vec<String>> = fs::read_dir(directory).and_then(|entries| {
        entries.map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned())).collect()
    });
    let mut names = listed.unwrap_or_else(|error| {
        panic!("(directory {}): expected it listed | received: {error}", directory.display())
    });
    names.sort();
    names
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the path")]
mod tests {
    use super::*;

    #[test]
    fn each_value_has_a_path_of_its_own_with_nothing_at_it() {
        let first = ScratchDirectory::new("scratch-unique");
        let second = ScratchDirectory::new("scratch-unique");
        assert_ne!(first.path(), second.path(), "(two of one label): expected two paths");
        assert!(first.path().starts_with(std::env::temp_dir()));
        assert!(!first.path().exists(), "(new): expected nothing at {:?}", first.path());
    }

    #[test]
    fn a_created_directory_goes_with_all_it_holds() {
        let scratch = ScratchDirectory::created("scratch-removed");
        let path = scratch.path().to_owned();
        assert!(path.is_dir(), "(created): expected a directory at {path:?}");
        fs::create_dir_all(path.join("nested")).unwrap();
        fs::write(path.join("nested").join("file"), b"content").unwrap();
        fs::write(path.join("beside"), b"content").unwrap();
        assert_eq!(names_in(&path), ["beside", "nested"], "(held): expected its own, sorted");
        drop(scratch);
        assert!(!path.exists(), "(after drop): expected nothing at {path:?}");
    }

    #[test]
    fn a_base_of_the_callers_choice_holds_the_directory() {
        let base = ScratchDirectory::created("scratch-base");
        let under = ScratchDirectory::under(base.path(), "inner");
        assert_eq!(under.path().parent(), Some(base.path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_left_unwritable_is_still_removed() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = ScratchDirectory::created("scratch-unwritable");
        let path = scratch.path().to_owned();
        fs::write(path.join("file"), b"content").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        drop(scratch);
        assert!(!path.exists(), "(unwritable, after drop): expected nothing at {path:?}");
    }
}
