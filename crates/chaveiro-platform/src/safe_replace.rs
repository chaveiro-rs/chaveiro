// SPDX-License-Identifier: GPL-3.0-or-later

//! Replacing a file whole, so that a failure at any step leaves the old file as it was.
//!
//! The new contents go to a temporary file next to the target, with the target's
//! permissions, and are flushed to disk. The caller may then look at the temporary file
//! (open it again, check that the target did not change meanwhile) and refuse; only after
//! that is it renamed over the target. A crash or a refusal leaves the old file or the new
//! one, never a truncated mix, and no temporary file stays behind. On Windows the new
//! contents take over the old file's access list, so a list set on the file itself outlives
//! the replacement; on Unix they take over its group, so a database shared through a group
//! stays shared.
//!
//! Windows can fail a replacement half way: the old file is moved aside under a backup name
//! (`ERROR_UNABLE_TO_MOVE_REPLACEMENT`, 1176, and `ERROR_UNABLE_TO_MOVE_REPLACEMENT_2`,
//! 1177) and the new one is not yet in its place, as a virus scanner or a synchronisation
//! client holding the target can cause. Then the temporary file or the backup may be the
//! only copy of the contents, so after a failed rename the files are looked at and nothing
//! is deleted that is the only copy: the new file is moved into place, or else the old one
//! is put back, or else both are left and named in the error ([`files_left_behind`]).
//!
//! Every step goes through [`ReplaceSteps`], so a test can fail one of them by name.

#[cfg(windows)]
mod windows;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
pub(crate) use windows::{flush_replacement, move_no_replace, move_replacing, rename_into_place};

/// The operations a replacement is made of, which tests swap for ones that fail.
pub trait ReplaceSteps {
    /// Creates `path`, which must not exist, with `permissions` (private to the user when
    /// `None`), writes `contents` and flushes them to disk.
    ///
    /// # Errors
    ///
    /// What the system says; the caller removes the file.
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()>;

    /// Puts `from` in place of `to`, keeping the identity of the file at `to` where the
    /// system has one to keep.
    ///
    /// # Errors
    ///
    /// What the system says. Both files are as they were, except where the system lacks an
    /// atomic replacement (Windows, which names the 1176 and 1177 codes): then the old file
    /// may be gone from `to`, and it is under [`backup_beside`]`(from)` when it still
    /// exists. [`replace_file`] looks at the files and settles it.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;

    /// Puts `from` at `to`, where nothing was when the replacement started, and fails with
    /// [`io::ErrorKind::AlreadyExists`] when something is there now: a file another program
    /// made meanwhile is never replaced. A fake that injects failures in
    /// [`rename`](Self::rename) gets them here too unless it says otherwise.
    ///
    /// # Errors
    ///
    /// What the system says; both files are as they were.
    fn rename_new(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.rename(from, to)
    }

    /// Moves `from` to `to`, replacing what is there, to finish or undo a replacement that
    /// [`rename`](Self::rename) left half done.
    ///
    /// # Errors
    ///
    /// What the system says; both files are as they were.
    fn move_after_failure(&self, from: &Path, to: &Path) -> io::Result<()> {
        move_replacing(from, to)
    }

    /// Gives the written file `temporary` the group of the file `old` that it is about to
    /// replace, so that a database shared through a group stays shared. A no-op where the
    /// system has no groups of files (Windows), and where the writer may not hand the file
    /// to that group (`EPERM`: the writer is not a member), which leaves the file in the
    /// writer's own group. `permissions` are the old file's, put back after the group
    /// changed because some systems clear the set-group-ID bit then.
    ///
    /// # Errors
    ///
    /// What the system says; the caller removes `temporary`.
    fn keep_group(
        &self,
        temporary: &Path,
        old: &Path,
        permissions: &fs::Permissions,
    ) -> io::Result<()> {
        keep_group(temporary, old, permissions)
    }

    /// Makes the replacement at `target` durable once it has been put in place. On Windows
    /// there is no directory to flush, so the file is opened again and flushed: a rename
    /// that was not flushed can be forgotten in a crash, which brings the old file back.
    /// Nothing to do elsewhere, where [`sync_directory`](Self::sync_directory) does it.
    ///
    /// # Errors
    ///
    /// What the system says; the new contents are in place all the same and are not taken
    /// back.
    fn flush_replacement(&self, target: &Path) -> io::Result<()> {
        flush_replacement(target)
    }

    /// Makes a rename inside `directory` durable.
    ///
    /// # Errors
    ///
    /// What the system says; the rename has happened all the same.
    fn sync_directory(&self, directory: &Path) -> io::Result<()>;
}

/// [`ReplaceSteps::keep_group`] on the real file system.
#[cfg(unix)]
fn keep_group(temporary: &Path, old: &Path, permissions: &fs::Permissions) -> io::Result<()> {
    keep_group_chowning(temporary, old, permissions, |path, group| {
        // Only the group: the new file belongs to the writer, as before.
        std::os::unix::fs::lchown(path, None, Some(group))
    })
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn keep_group(_: &Path, _: &Path, _: &fs::Permissions) -> io::Result<()> {
    Ok(())
}

/// [`keep_group`], changing the group with `chown(path, group)`.
///
/// The change goes by path, not by an open file: a database kept read-only (mode 0400) or
/// write-only cannot be opened again by its owner, and the save must not fail for that.
/// `chown` does not follow a link at the temporary name. A writer outside the old group is
/// refused with `EPERM`, which leaves the new file in the writer's own group: the same as
/// before groups were kept, and not worth failing a save for, so it is not an error. Any
/// other failure is.
#[cfg(unix)]
fn keep_group_chowning(
    temporary: &Path,
    old: &Path,
    permissions: &fs::Permissions,
    chown: impl Fn(&Path, u32) -> io::Result<()>,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let old_group = fs::metadata(old)?.gid();
    match chown(temporary, old_group) {
        // Some systems clear the set-group-ID bit when the group changes, so the mode is
        // put back after it.
        Ok(()) => fs::set_permissions(temporary, permissions.clone()),
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn flush_replacement(_: &Path) -> io::Result<()> {
    Ok(())
}

/// The real file system.
#[derive(Debug, Clone, Copy)]
pub struct SystemSteps {
    /// Puts the temporary file in place; the configuration's tests swap in a failing one.
    rename: fn(&Path, &Path) -> io::Result<()>,
    /// Windows: the new file admits the user alone, instead of inheriting its folder's
    /// access list. Unix creates it with mode 0600 either way.
    #[cfg_attr(not(windows), expect(dead_code, reason = "Unix needs no access list"))]
    private: bool,
}

impl SystemSteps {
    /// The real operations.
    #[must_use]
    pub const fn new() -> Self {
        Self { rename: rename_into_place, private: false }
    }

    /// The real operations, for a new file that only the current user may open, wherever
    /// it goes: one that holds secrets, such as an export.
    #[must_use]
    pub const fn private() -> Self {
        Self { private: true, ..Self::new() }
    }

    /// The real operations, but for the rename over an existing file.
    #[must_use]
    pub(crate) const fn with_rename(rename: fn(&Path, &Path) -> io::Result<()>) -> Self {
        Self { rename, ..Self::new() }
    }
}

impl Default for SystemSteps {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplaceSteps for SystemSteps {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        let mut file =
            if self.private { windows::create_private(path)? } else { options.open(path)? };
        #[cfg(not(windows))]
        let mut file = options.open(path)?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.write_all(contents)?;
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        (self.rename)(from, to)
    }

    fn rename_new(&self, from: &Path, to: &Path) -> io::Result<()> {
        move_no_replace(from, to)
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        // Windows has no directory handle to flush.
        if cfg!(unix) { File::open(directory)?.sync_all() } else { Ok(()) }
    }
}

#[cfg(not(windows))]
pub(crate) fn rename_into_place(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Moves `from` to `to` unless something is at `to`: a link at the new name, which fails
/// when the name is taken, then the old name removed.
#[cfg(not(windows))]
pub(crate) fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    move_no_replace_linking(
        from,
        to,
        |from, to| fs::hard_link(from, to),
        |from| fs::remove_file(from),
    )
}

/// [`move_no_replace`], linking with `link` and removing the old name with `unlink`. A file
/// system without links (FAT, some network shares) gets a look at `to` and a rename: the
/// window between them is the one this closes elsewhere, and no worse than before.
///
/// Once the link is made the file is at `to` and the move has happened, so a name that
/// cannot be removed is a leftover to report, not a failure: an error here would make the
/// caller undo work whose result is already in place.
#[cfg(not(windows))]
fn move_no_replace_linking(
    from: &Path,
    to: &Path,
    link: impl Fn(&Path, &Path) -> io::Result<()>,
    unlink: impl Fn(&Path) -> io::Result<()>,
) -> io::Result<()> {
    match link(from, to) {
        Ok(()) => {
            if let Err(error) = unlink(from) {
                eprintln!(
                    "warning: (remove {}): expected the old name gone after the move to {} | \
                     received: {error}; the file is in place and the old name was left",
                    from.display(),
                    to.display()
                );
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(error),
        Err(_) if fs::symlink_metadata(to).is_ok() => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("(move to {}): expected no file there | received: one", to.display()),
        )),
        Err(_) => fs::rename(from, to),
    }
}

#[cfg(not(windows))]
pub(crate) fn move_replacing(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Where the old file waits while the temporary file `temporary` is being put in its place.
/// The name is derived, so [`replace_file`] finds it again after a failed rename.
#[must_use]
pub fn backup_beside(temporary: &Path) -> PathBuf {
    let mut name = temporary.as_os_str().to_owned();
    name.push(".bak");
    PathBuf::from(name)
}

/// The files a replacement that stopped half way left behind, which hold the only copies of
/// the contents. The error's message says which is which.
#[derive(Debug)]
struct FilesLeftBehind {
    message: String,
    files: Vec<PathBuf>,
}

impl std::fmt::Display for FilesLeftBehind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for FilesLeftBehind {}

/// The files `error` left behind, when it comes from a replacement that stopped half way and
/// could not finish or undo itself; `None` for a failure that left the old file in place.
#[must_use]
pub fn files_left_behind(error: &io::Error) -> Option<&[PathBuf]> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<FilesLeftBehind>())
        .map(|left| left.files.as_slice())
}

/// The file `path` stands for: itself, or the file a link there points to, so that a
/// database kept in a synchronised folder through a link is replaced where it lives and the
/// link stays. `None` when nothing is there.
///
/// # Errors
///
/// The path cannot be examined, or is a link that does not resolve.
pub fn resolve_link(path: &Path) -> io::Result<Option<PathBuf>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_symlink() => fs::canonicalize(path).map(Some),
        Ok(_) => Ok(Some(path.to_path_buf())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Replaces the file at `target` with `contents`, or creates it.
///
/// `before_rename` runs once the temporary file is complete and on disk, and decides
/// whether it goes ahead: it gets the temporary file's path, and an error it returns
/// aborts the replacement. It is where the caller opens the new file again to check it, and
/// looks at the target once more to see that nobody else replaced it meanwhile.
///
/// # Errors
///
/// A step failed or `before_rename` refused. The message names the step and the file. The
/// old file is left as it was, and no temporary file stays behind, except when Windows
/// stopped the rename half way and neither finishing nor undoing it worked: then
/// [`files_left_behind`] names the files that hold the only copies, and they are not
/// deleted.
///
/// On Windows the replaced file is flushed once it is in place. As with the directory flush
/// elsewhere, a failure of that flush is logged and does not fail the replacement: the new
/// contents are in place, and only a crash before the disk has them can bring the old file
/// back.
pub fn replace_file(
    target: &Path,
    contents: &[u8],
    steps: &dyn ReplaceSteps,
    before_rename: &mut dyn FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);
    let directory = target.parent().filter(|parent| !parent.as_os_str().is_empty());
    let name = target
        .file_name()
        .map_or_else(|| "file".to_owned(), |name| name.to_string_lossy().into_owned());
    // A leading dot hides it; pid and counter keep concurrent writers apart.
    let temporary = target.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let permissions = match fs::metadata(target) {
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(step_error("read the permissions", target, &error)),
    };
    let existed = permissions.is_some();
    let prepared = steps
        .write_new(&temporary, contents, permissions.clone())
        .map_err(|error| step_error("write the new file", &temporary, &error))
        .and_then(|()| match &permissions {
            // Before the caller looks at the file, so that it sees what will be renamed.
            Some(permissions) => steps
                .keep_group(&temporary, target, permissions)
                .map_err(|error| step_error("keep the group of the old file", &temporary, &error)),
            None => Ok(()),
        })
        .and_then(|()| before_rename(&temporary));
    if let Err(error) = prepared {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    // A new file must not replace one another program made after the look above.
    let renamed = if existed {
        steps.rename(&temporary, target)
    } else {
        steps.rename_new(&temporary, target)
    };
    if let Err(error) = renamed {
        settle_failed_rename(steps, &temporary, target, existed, &error)?;
    }
    // The rename is visible to every reader already; the flush only makes it durable, so
    // its failure is not the replacement's.
    if let Some(directory) = directory {
        let _ = steps.sync_directory(directory);
    }
    // The same holds where the file itself is flushed (Windows). An error here would tell
    // the caller the file is unchanged while the new contents are in place: a vault would
    // keep the old state and a create would delete the key file of its new database. The
    // flush fails mostly when another program holds the new file open without sharing
    // writes (a sync client, another password manager), and then only a crash before the
    // disk takes the rename can bring the old file back.
    if let Err(error) = steps.flush_replacement(target) {
        eprintln!(
            "warning: (flush {}): expected the replacement written through | received: \
             {error}; the new contents are in place, but a crash now may bring the old file \
             back",
            target.display()
        );
    }
    Ok(())
}

/// What to do once `rename` failed, judged by which files exist rather than by the code the
/// system gave, since the codes only say how far it got.
///
/// `Ok` when the new contents ended up in place all the same; `Err` otherwise, with the old
/// file back in place, or else with the files that hold the only copies left alone.
fn settle_failed_rename(
    steps: &dyn ReplaceSteps,
    temporary: &Path,
    target: &Path,
    existed: bool,
    error: &io::Error,
) -> io::Result<()> {
    let cause = step_error("put the new file in place", target, error);
    let backup = backup_beside(temporary);
    let target_there = target.try_exists();
    let backup_there = backup.try_exists();
    // Nothing was replaced: the old file (or, when there was none, nothing) is as it was.
    if !existed || (matches!(target_there, Ok(true)) && matches!(backup_there, Ok(false))) {
        let _ = fs::remove_file(temporary);
        return Err(cause);
    }
    let left = |what: &str| left_behind(&cause, what, target, &[temporary, &backup]);
    if !matches!(target_there, Ok(false)) {
        // The old file and its backup both exist, or the disk cannot be asked: which of the
        // two is the older is not for this code to guess.
        return Err(left("the old file and its backup cannot be told apart"));
    }
    // The target is gone, so the new file or the backup holds the contents.
    if temporary.exists() && steps.move_after_failure(temporary, target).is_ok() {
        let _ = fs::remove_file(&backup);
        return Ok(());
    }
    if matches!(backup_there, Ok(true)) {
        return match steps.move_after_failure(&backup, target) {
            Ok(()) => {
                // The old file is back, so the new file is only a copy of what was refused.
                let _ = fs::remove_file(temporary);
                Err(io::Error::new(
                    error.kind(),
                    format!("{cause}; the old file was put back in place"),
                ))
            }
            Err(_) => Err(left("neither the new file nor the old one could be put in place")),
        };
    }
    Err(left("the new file could not be put in place and there is no backup of the old one"))
}

/// The error for a half-done replacement that was left as it is: `cause` and where the
/// copies of the contents are, so that the user can put one of them back at `target`.
fn left_behind(cause: &io::Error, what: &str, target: &Path, candidates: &[&Path]) -> io::Error {
    let files: Vec<PathBuf> =
        candidates.iter().filter(|path| path.exists()).map(|path| (*path).to_path_buf()).collect();
    let listed: Vec<String> = files.iter().map(|path| path.display().to_string()).collect();
    let message = format!(
        "{cause}; {what}; the contents are kept in these files, which were not deleted: {}; \
         put the right one at {}",
        listed.join(", "),
        target.display()
    );
    io::Error::new(cause.kind(), FilesLeftBehind { message, files })
}

/// `error` with the step and the file it concerned, of the same kind.
fn step_error(step: &str, path: &Path, error: &io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("(failed to {step}, {}): expected success | received: {error}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::scratch_directory::ScratchDirectory;

    #[cfg(not(windows))]
    #[test]
    fn without_links_a_new_file_still_moves_in_and_never_over_another() {
        let scratch = ScratchDirectory::new("replace-no-links");
        fs::create_dir_all(scratch.path()).unwrap();
        let (from, to) = (scratch.path().join("new.tmp"), scratch.path().join("new"));
        let no_links = |_: &Path, _: &Path| -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        fs::write(&from, b"new").unwrap();

        move_no_replace_linking(&from, &to, no_links, unlink_for_real).unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"new", "(moved without a link)");
        assert!(!from.exists(), "(temporary name): expected it gone");

        fs::write(&from, b"newer").unwrap();
        let refused = move_no_replace_linking(&from, &to, no_links, unlink_for_real).unwrap_err();
        assert_eq!(
            refused.kind(),
            io::ErrorKind::AlreadyExists,
            "(move over a file without links): expected already-exists | received: {refused}"
        );
        assert_eq!(fs::read(&to).unwrap(), b"new", "(the file there): expected it untouched");
    }

    /// The real removal of the old name.
    #[cfg(not(windows))]
    fn unlink_for_real(path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    /// A directory that refuses to give up a name, as a read-only mount or a sticky
    /// directory owned by someone else would.
    #[cfg(not(windows))]
    fn unlink_refused(_: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }

    /// The link is made and the old name cannot be removed: the file is at its new name, so
    /// the move succeeded. An `Err` here made `create_database` delete the key file of a
    /// database that was in place.
    #[cfg(not(windows))]
    #[test]
    fn a_move_whose_old_name_cannot_be_removed_has_still_happened() {
        let scratch = ScratchDirectory::new("replace-unlink-refused");
        fs::create_dir_all(scratch.path()).unwrap();
        let (from, to) = (scratch.path().join("new.tmp"), scratch.path().join("new"));
        fs::write(&from, b"new bytes").unwrap();

        let moved =
            move_no_replace_linking(&from, &to, |from, to| fs::hard_link(from, to), unlink_refused);

        assert!(moved.is_ok(), "(move with a stuck old name): expected Ok | received: {moved:?}");
        assert_eq!(fs::read(&to).unwrap(), b"new bytes", "(target): expected the new bytes");
    }

    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Which step a [`FailingSteps`] makes fail.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum FailAt {
        Write,
        PartialWrite,
        Rename,
    }

    /// The real file system with one step failing, as a full disk, a disk that dies midway
    /// or a file another program holds open would.
    struct FailingSteps {
        fail_at: FailAt,
        real: SystemSteps,
        renames: Cell<usize>,
        synced: RefCell<Vec<PathBuf>>,
    }

    impl FailingSteps {
        fn at(fail_at: FailAt) -> Self {
            Self {
                fail_at,
                real: SystemSteps::new(),
                renames: Cell::new(0),
                synced: RefCell::default(),
            }
        }
    }

    impl ReplaceSteps for FailingSteps {
        fn write_new(
            &self,
            path: &Path,
            contents: &[u8],
            permissions: Option<fs::Permissions>,
        ) -> io::Result<()> {
            match self.fail_at {
                FailAt::Write => Err(io::Error::other("injected: no space left on device")),
                FailAt::PartialWrite => {
                    // Half the contents reach the disk, then the disk fails.
                    fs::write(path, &contents[..contents.len() / 2])?;
                    Err(io::Error::other("injected: the disk failed midway"))
                }
                FailAt::Rename => self.real.write_new(path, contents, permissions),
            }
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.renames.set(self.renames.get() + 1);
            if self.fail_at == FailAt::Rename {
                return Err(io::Error::other("injected: the file is locked by another program"));
            }
            self.real.rename(from, to)
        }

        fn sync_directory(&self, directory: &Path) -> io::Result<()> {
            self.synced.borrow_mut().push(directory.to_path_buf());
            Ok(())
        }
    }

    fn never_refuses(_: &Path) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn a_replacement_takes_the_place_of_the_old_file_and_leaves_nothing_else() {
        let scratch = ScratchDirectory::new("replace-ok");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("vault.kdbx");
        fs::write(&target, b"old").unwrap();

        replace_file(&target, b"new contents", &SystemSteps::new(), &mut never_refuses).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new contents");
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
    }

    /// A file another program makes at the target after the last look and before the
    /// rename is never replaced by a new file.
    #[test]
    fn a_new_file_never_replaces_one_that_appeared_before_the_rename() {
        let scratch = ScratchDirectory::new("replace-new-raced");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("new.kdbx");

        // Regression: the second, which the configuration file uses, replaced it.
        for (steps, name) in [
            (SystemSteps::new(), "new"),
            (SystemSteps::with_rename(rename_into_place), "with_rename"),
        ] {
            let _ = fs::remove_file(&target);
            let replaced = replace_file(&target, b"ours", &steps, &mut |_| {
                fs::write(&target, b"theirs, made meanwhile")
            });

            assert_eq!(
                replaced.as_ref().err().map(io::Error::kind),
                Some(io::ErrorKind::AlreadyExists),
                "({name}: new file over one made meanwhile): expected already-exists | \
                 received: {replaced:?}"
            );
            assert_eq!(
                fs::read(&target).unwrap(),
                b"theirs, made meanwhile",
                "({name}: file made meanwhile): expected it untouched"
            );
            assert_eq!(
                names_in(scratch.path()),
                ["new.kdbx"],
                "({name}: temporary file): expected it gone"
            );
        }
    }

    #[test]
    fn every_failing_step_leaves_the_old_file_whole_and_no_temporary_file() {
        for fail_at in [FailAt::Write, FailAt::PartialWrite, FailAt::Rename] {
            let scratch = ScratchDirectory::new("replace-fail");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("vault.kdbx");
            fs::write(&target, b"old, whole").unwrap();
            let steps = FailingSteps::at(fail_at);

            let error =
                replace_file(&target, b"new contents", &steps, &mut never_refuses).unwrap_err();

            assert!(error.to_string().contains("injected"), "({fail_at:?}) received: {error}");
            assert!(
                error.to_string().contains("expected success | received:"),
                "({fail_at:?}) expected the house error shape | received: {error}"
            );
            assert_eq!(
                fs::read(&target).unwrap(),
                b"old, whole",
                "(file after a failure at {fail_at:?}): expected the old contents"
            );
            assert_eq!(names_in(scratch.path()), ["vault.kdbx"], "({fail_at:?})");
            assert!(
                steps.synced.borrow().is_empty(),
                "({fail_at:?}): no durability step after a failure"
            );
        }
    }

    #[test]
    fn a_refusal_before_the_rename_leaves_the_old_file_and_no_rename_is_tried() {
        let scratch = ScratchDirectory::new("replace-refused");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("vault.kdbx");
        fs::write(&target, b"old").unwrap();
        let steps = FailingSteps::at(FailAt::Rename);
        let seen = RefCell::new(Vec::new());

        let error = replace_file(&target, b"new contents", &steps, &mut |temporary| {
            // The temporary file is complete when the caller looks at it.
            seen.borrow_mut().push(fs::read(temporary).unwrap());
            Err(io::Error::other("(verify): expected the new file to open | received: refused"))
        })
        .unwrap_err();

        assert!(error.to_string().contains("refused"), "received: {error}");
        assert_eq!(seen.into_inner(), [b"new contents".to_vec()]);
        assert_eq!(steps.renames.get(), 0, "(renames): expected none after a refusal");
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
    }

    #[test]
    fn a_file_that_is_not_there_yet_is_created_and_the_directory_is_flushed() {
        let scratch = ScratchDirectory::new("replace-create");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("fresh.kdbx");
        let recording = RecordingSteps::default();

        replace_file(&target, b"created", &recording, &mut never_refuses).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"created");
        assert_eq!(*recording.synced.borrow(), [scratch.path().to_path_buf()]);
    }

    /// The real file system, remembering which directories were flushed.
    #[derive(Default)]
    struct RecordingSteps {
        synced: RefCell<Vec<PathBuf>>,
    }

    impl ReplaceSteps for RecordingSteps {
        fn write_new(
            &self,
            path: &Path,
            contents: &[u8],
            permissions: Option<fs::Permissions>,
        ) -> io::Result<()> {
            SystemSteps::new().write_new(path, contents, permissions)
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            SystemSteps::new().rename(from, to)
        }

        fn sync_directory(&self, directory: &Path) -> io::Result<()> {
            self.synced.borrow_mut().push(directory.to_path_buf());
            Ok(())
        }
    }

    #[test]
    fn a_failed_directory_flush_does_not_fail_a_replacement_that_happened() {
        struct FailingFlush;
        impl ReplaceSteps for FailingFlush {
            fn write_new(
                &self,
                path: &Path,
                contents: &[u8],
                permissions: Option<fs::Permissions>,
            ) -> io::Result<()> {
                SystemSteps::new().write_new(path, contents, permissions)
            }
            fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
                SystemSteps::new().rename(from, to)
            }
            fn sync_directory(&self, _: &Path) -> io::Result<()> {
                Err(io::Error::other("injected: flush failed"))
            }
        }
        let scratch = ScratchDirectory::new("replace-flush");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("vault.kdbx");
        fs::write(&target, b"old").unwrap();

        replace_file(&target, b"new", &FailingFlush, &mut never_refuses).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    /// The real file system, writing down each flush of a replaced file and what the file
    /// held at that moment; the flush itself fails when `flush_fails` is set.
    struct FlushRecording {
        flush_fails: bool,
        flushed: RefCell<Vec<(PathBuf, Vec<u8>)>>,
    }

    impl FlushRecording {
        fn new(flush_fails: bool) -> Self {
            Self { flush_fails, flushed: RefCell::default() }
        }
    }

    impl ReplaceSteps for FlushRecording {
        fn write_new(
            &self,
            path: &Path,
            contents: &[u8],
            permissions: Option<fs::Permissions>,
        ) -> io::Result<()> {
            SystemSteps::new().write_new(path, contents, permissions)
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            SystemSteps::new().rename(from, to)
        }

        fn flush_replacement(&self, target: &Path) -> io::Result<()> {
            self.flushed.borrow_mut().push((target.to_path_buf(), fs::read(target)?));
            if self.flush_fails {
                return Err(io::Error::other("injected: the flush failed"));
            }
            Ok(())
        }

        fn sync_directory(&self, _: &Path) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_replacement_is_flushed_once_it_is_in_place() {
        let (_scratch, target) = scratch_with_old_file("replace-flush-runs");
        let steps = FlushRecording::new(false);

        replace_file(&target, b"new contents", &steps, &mut never_refuses).unwrap();

        assert_eq!(
            *steps.flushed.borrow(),
            [(target.clone(), b"new contents".to_vec())],
            "(flushes): expected one, of the target, holding the new contents already"
        );
    }

    #[test]
    fn a_new_file_is_flushed_too() {
        let scratch = ScratchDirectory::new("replace-flush-new");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("fresh.kdbx");
        let steps = FlushRecording::new(false);

        replace_file(&target, b"created", &steps, &mut never_refuses).unwrap();

        assert_eq!(*steps.flushed.borrow(), [(target, b"created".to_vec())], "(flushes)");
    }

    #[test]
    fn nothing_is_flushed_when_the_replacement_did_not_happen() {
        let (_scratch, target) = scratch_with_old_file("replace-flush-refused");
        let steps = FlushRecording::new(false);

        replace_file(&target, b"new contents", &steps, &mut |_| Err(io::Error::other("refused")))
            .unwrap_err();

        assert!(
            steps.flushed.borrow().is_empty(),
            "(flushes after a refusal): expected none | received: {:?}",
            steps.flushed.borrow()
        );
    }

    /// A flush that fails after the new contents are in place must not report the
    /// replacement as failed: callers read an `Err` as "the file is unchanged", and a
    /// create then deletes the key file of the database it just put there.
    #[test]
    fn a_failed_flush_does_not_fail_a_replacement_that_happened() {
        let (scratch, target) = scratch_with_old_file("replace-flush-fails");
        let steps = FlushRecording::new(true);

        let replaced = replace_file(&target, b"new contents", &steps, &mut never_refuses);

        assert!(
            replaced.is_ok(),
            "(replace_file with a failed flush): expected Ok | received: {replaced:?}"
        );
        assert_eq!(steps.flushed.borrow().len(), 1, "(flushes): expected the one that failed");
        assert_eq!(
            fs::read(&target).unwrap(),
            b"new contents",
            "(target after a failed flush): expected the new contents, not rolled back"
        );
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"], "(files): expected no leftover");
    }

    /// How a [`HalfDoneRename`] stops.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum HalfWay {
        /// `ERROR_UNABLE_TO_MOVE_REPLACEMENT` without a backup: the old file is gone and
        /// the new one is under its temporary name.
        OldFileGone,
        /// `ERROR_UNABLE_TO_MOVE_REPLACEMENT_2`: the old file waits under the backup name
        /// and the new one is under its temporary name.
        OldFileAside,
    }

    /// The real file system, but the rename stops half way as Windows does when another
    /// program holds the file, and the moves that follow can be made to fail.
    struct HalfDoneRename {
        half_way: HalfWay,
        /// How many of the moves that settle the failure fail before one works.
        failing_moves: Cell<usize>,
        real: SystemSteps,
    }

    impl HalfDoneRename {
        fn new(half_way: HalfWay, failing_moves: usize) -> Self {
            Self { half_way, failing_moves: Cell::new(failing_moves), real: SystemSteps::new() }
        }
    }

    impl ReplaceSteps for HalfDoneRename {
        fn write_new(
            &self,
            path: &Path,
            contents: &[u8],
            permissions: Option<fs::Permissions>,
        ) -> io::Result<()> {
            self.real.write_new(path, contents, permissions)
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            match self.half_way {
                HalfWay::OldFileGone => fs::remove_file(to)?,
                HalfWay::OldFileAside => fs::rename(to, backup_beside(from))?,
            }
            Err(io::Error::from_raw_os_error(match self.half_way {
                HalfWay::OldFileGone => 1176,
                HalfWay::OldFileAside => 1177,
            }))
        }

        fn move_after_failure(&self, from: &Path, to: &Path) -> io::Result<()> {
            if self.failing_moves.get() > 0 {
                self.failing_moves.set(self.failing_moves.get() - 1);
                return Err(io::Error::other("injected: the file is locked by another program"));
            }
            self.real.move_after_failure(from, to)
        }

        fn sync_directory(&self, _: &Path) -> io::Result<()> {
            Ok(())
        }
    }

    fn scratch_with_old_file(name: &str) -> (ScratchDirectory, PathBuf) {
        let scratch = ScratchDirectory::new(name);
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("vault.kdbx");
        fs::write(&target, b"old, whole").unwrap();
        (scratch, target)
    }

    #[test]
    fn a_rename_that_removed_the_old_file_is_finished_not_cleaned_up() {
        let (scratch, target) = scratch_with_old_file("replace-gone");

        replace_file(
            &target,
            b"new contents",
            &HalfDoneRename::new(HalfWay::OldFileGone, 0),
            &mut never_refuses,
        )
        .unwrap();

        assert_eq!(
            fs::read(&target).unwrap(),
            b"new contents",
            "(target after error 1176): expected the new contents moved into place"
        );
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
    }

    #[test]
    fn a_rename_that_moved_the_old_file_aside_is_finished_and_the_backup_removed() {
        let (scratch, target) = scratch_with_old_file("replace-aside");

        replace_file(
            &target,
            b"new contents",
            &HalfDoneRename::new(HalfWay::OldFileAside, 0),
            &mut never_refuses,
        )
        .unwrap();

        assert_eq!(
            fs::read(&target).unwrap(),
            b"new contents",
            "(target after error 1177): expected the new contents moved into place"
        );
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
    }

    #[test]
    fn a_new_file_that_cannot_be_moved_in_gives_the_old_file_back() {
        let (scratch, target) = scratch_with_old_file("replace-restore");

        let error = replace_file(
            &target,
            b"new contents",
            &HalfDoneRename::new(HalfWay::OldFileAside, 1),
            &mut never_refuses,
        )
        .unwrap_err();

        assert_eq!(
            fs::read(&target).unwrap(),
            b"old, whole",
            "(target after a failed move): expected the old file put back"
        );
        assert!(files_left_behind(&error).is_none(), "received: {error}");
        assert!(error.to_string().contains("put back"), "received: {error}");
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
    }

    #[test]
    fn when_nothing_can_be_moved_both_copies_stay_and_the_error_names_them() {
        let (scratch, target) = scratch_with_old_file("replace-both-kept");

        let error = replace_file(
            &target,
            b"new contents",
            &HalfDoneRename::new(HalfWay::OldFileAside, 2),
            &mut never_refuses,
        )
        .unwrap_err();

        let kept = files_left_behind(&error).unwrap_or_else(|| {
            panic!("(error): expected the files left behind | received: {error}")
        });
        let mut contents: Vec<Vec<u8>> = kept.iter().map(|path| fs::read(path).unwrap()).collect();
        contents.sort();
        assert_eq!(
            contents,
            [b"new contents".to_vec(), b"old, whole".to_vec()],
            "(kept files): expected the new contents and the old file"
        );
        for path in kept {
            assert!(
                error.to_string().contains(&path.display().to_string()),
                "(error): expected it to name {} | received: {error}",
                path.display()
            );
            assert!(path.exists(), "(kept file {}): expected it not deleted", path.display());
        }
        assert!(!target.exists(), "(target): expected it still missing");
        assert_eq!(names_in(scratch.path()).len(), 2);
    }

    #[test]
    fn the_only_copy_of_the_new_contents_is_never_deleted() {
        let (_scratch, target) = scratch_with_old_file("replace-sole-copy");

        let error = replace_file(
            &target,
            b"new contents",
            &HalfDoneRename::new(HalfWay::OldFileGone, 1),
            &mut never_refuses,
        )
        .unwrap_err();

        let kept = files_left_behind(&error).unwrap_or_else(|| {
            panic!("(error): expected the files left behind | received: {error}")
        });
        assert_eq!(kept.len(), 1, "(kept files): expected only the temporary file");
        assert_eq!(fs::read(&kept[0]).unwrap(), b"new contents");
    }

    #[test]
    fn a_rename_that_fails_for_a_new_file_removes_the_temporary_file() {
        let scratch = ScratchDirectory::new("replace-new-fails");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("fresh.kdbx");

        let error = replace_file(
            &target,
            b"new contents",
            &FailingSteps::at(FailAt::Rename),
            &mut never_refuses,
        )
        .unwrap_err();

        assert!(files_left_behind(&error).is_none(), "received: {error}");
        assert_eq!(names_in(scratch.path()), Vec::<String>::new());
    }

    #[test]
    fn the_backup_is_named_after_the_temporary_file_beside_it() {
        let backup = backup_beside(Path::new("dir/.vault.kdbx.1.2.tmp"));
        assert_eq!(backup, Path::new("dir/.vault.kdbx.1.2.tmp.bak"));
    }

    #[test]
    fn a_link_resolves_to_the_file_it_points_at_and_a_missing_path_to_none() {
        let scratch = ScratchDirectory::new("replace-resolve");
        fs::create_dir_all(scratch.path()).unwrap();
        let file = scratch.path().join("real.kdbx");
        fs::write(&file, b"x").unwrap();
        assert_eq!(resolve_link(&file).unwrap(), Some(file.clone()));
        assert_eq!(resolve_link(&scratch.path().join("absent")).unwrap(), None);
        #[cfg(unix)]
        {
            let link = scratch.path().join("link.kdbx");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_eq!(resolve_link(&link).unwrap(), Some(fs::canonicalize(&file).unwrap()));
        }
    }

    #[cfg(unix)]
    mod unix {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use super::*;

        #[test]
        fn a_replacement_keeps_the_permissions_of_the_old_file() {
            let scratch = ScratchDirectory::new("replace-mode");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("vault.kdbx");
            fs::write(&target, b"old").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

            replace_file(&target, b"new", &SystemSteps::new(), &mut never_refuses).unwrap();

            let mode = fs::metadata(&target).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o640, "(mode after replace): expected 640 | received: {mode:o}");
        }

        /// The groups of the user running the tests, the primary one first, as `id -G`
        /// lists them.
        fn groups_of_the_current_user() -> Vec<u32> {
            let output = std::process::Command::new("id").arg("-G").output().unwrap();
            assert!(output.status.success(), "(id -G): expected success | received: {output:?}");
            String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .map(|group| group.parse().unwrap())
                .collect()
        }

        fn group_of(path: &Path) -> u32 {
            fs::metadata(path).unwrap().gid()
        }

        /// How a [`ChownFake`] answers a change of group.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum ChownAnswer {
            /// `EPERM`: the writer is not in the group.
            NotAMember,
            /// `EIO`: the disk failed.
            DiskFailed,
            /// Changes the group and clears the set-group-ID bit, as some systems do.
            ClearsSetGroupId,
        }

        /// The real file system, but the change of group is the one `answer` says, and each
        /// request for it is written down.
        struct ChownFake {
            answer: ChownAnswer,
            asked: RefCell<Vec<(PathBuf, u32)>>,
        }

        impl ChownFake {
            fn answering(answer: ChownAnswer) -> Self {
                Self { answer, asked: RefCell::default() }
            }
        }

        impl ReplaceSteps for ChownFake {
            fn write_new(
                &self,
                path: &Path,
                contents: &[u8],
                permissions: Option<fs::Permissions>,
            ) -> io::Result<()> {
                SystemSteps::new().write_new(path, contents, permissions)
            }

            fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
                SystemSteps::new().rename(from, to)
            }

            fn keep_group(
                &self,
                temporary: &Path,
                old: &Path,
                permissions: &fs::Permissions,
            ) -> io::Result<()> {
                keep_group_chowning(temporary, old, permissions, |path, group| {
                    self.asked.borrow_mut().push((path.to_path_buf(), group));
                    match self.answer {
                        ChownAnswer::NotAMember => Err(io::Error::from_raw_os_error(libc::EPERM)),
                        ChownAnswer::DiskFailed => Err(io::Error::from_raw_os_error(libc::EIO)),
                        ChownAnswer::ClearsSetGroupId => {
                            std::os::unix::fs::lchown(path, None, Some(group))?;
                            let mode = fs::metadata(path)?.mode() & !0o2000;
                            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                        }
                    }
                })
            }

            fn sync_directory(&self, _: &Path) -> io::Result<()> {
                Ok(())
            }
        }

        #[test]
        fn a_replacement_keeps_the_group_of_the_old_file() {
            let groups = groups_of_the_current_user();
            if groups.len() < 2 {
                eprintln!(
                    "(groups): only {groups:?}; a group other than the primary is not tested"
                );
            }
            for group in groups {
                let scratch = ScratchDirectory::new("replace-group");
                fs::create_dir_all(scratch.path()).unwrap();
                let target = scratch.path().join("vault.kdbx");
                fs::write(&target, b"old").unwrap();
                std::os::unix::fs::chown(&target, None, Some(group)).unwrap();

                replace_file(&target, b"new", &SystemSteps::new(), &mut never_refuses).unwrap();

                assert_eq!(fs::read(&target).unwrap(), b"new");
                assert_eq!(
                    group_of(&target),
                    group,
                    "(group after replace): expected the old file's group {group}"
                );
            }
        }

        #[test]
        fn a_group_the_writer_is_not_in_does_not_fail_the_save() {
            let scratch = ScratchDirectory::new("replace-group-refused");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("vault.kdbx");
            fs::write(&target, b"old").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
            let old_group = group_of(&target);
            let steps = ChownFake::answering(ChownAnswer::NotAMember);

            replace_file(&target, b"new", &steps, &mut never_refuses).unwrap();

            let asked = steps.asked.borrow();
            assert_eq!(
                asked.len(),
                1,
                "(group changes asked for): expected one | received: {asked:?}"
            );
            assert_eq!(asked[0].1, old_group, "(group asked for): expected the old file's");
            assert_eq!(fs::read(&target).unwrap(), b"new");
            assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
            let mode = fs::metadata(&target).unwrap().mode() & 0o7777;
            assert_eq!(mode, 0o640, "(mode after replace): expected 640 | received: {mode:o}");
        }

        #[test]
        fn a_group_change_that_fails_for_another_reason_leaves_the_old_file_whole() {
            let scratch = ScratchDirectory::new("replace-group-broken");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("vault.kdbx");
            fs::write(&target, b"old, whole").unwrap();

            let error = replace_file(
                &target,
                b"new",
                &ChownFake::answering(ChownAnswer::DiskFailed),
                &mut never_refuses,
            )
            .unwrap_err();

            assert!(
                error.to_string().contains("keep the group of the old file"),
                "(error): expected the step named | received: {error}"
            );
            assert_eq!(fs::read(&target).unwrap(), b"old, whole");
            assert_eq!(
                names_in(scratch.path()),
                ["vault.kdbx"],
                "(temporary file): expected it gone"
            );
        }

        /// A change of group that clears the set-group-ID bit must not leave the new file
        /// without it: the mode is put back after the group.
        #[test]
        fn the_mode_is_put_back_after_the_group_changed() {
            let scratch = ScratchDirectory::new("replace-group-mode");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("vault.kdbx");
            fs::write(&target, b"old").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o2660)).unwrap();
            let steps = ChownFake::answering(ChownAnswer::ClearsSetGroupId);

            replace_file(&target, b"new", &steps, &mut never_refuses).unwrap();

            let mode = fs::metadata(&target).unwrap().mode() & 0o7777;
            assert_eq!(mode, 0o2660, "(mode after replace): expected 2660 | received: {mode:o}");
        }

        #[test]
        fn a_new_file_gets_no_group_change() {
            let scratch = ScratchDirectory::new("replace-group-new");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("fresh.kdbx");
            let steps = ChownFake::answering(ChownAnswer::DiskFailed);

            replace_file(&target, b"new", &steps, &mut never_refuses).unwrap();

            assert_eq!(steps.asked.borrow().len(), 0, "(group changes asked for): expected none");
        }

        #[test]
        fn a_new_file_is_private_to_the_user() {
            let scratch = ScratchDirectory::new("replace-new-mode");
            let target = scratch.path().join("vault.kdbx");
            fs::create_dir_all(scratch.path()).unwrap();
            replace_file(&target, b"new", &SystemSteps::new(), &mut never_refuses).unwrap();
            let mode = fs::metadata(&target).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600, "(mode of a new file): expected 600 | received: {mode:o}");
        }

        #[test]
        fn a_replacement_through_a_link_leaves_the_link() {
            let scratch = ScratchDirectory::new("replace-link");
            let synced = scratch.path().join("synced");
            fs::create_dir_all(&synced).unwrap();
            fs::write(synced.join("vault.kdbx"), b"old").unwrap();
            let link = scratch.path().join("vault.kdbx");
            std::os::unix::fs::symlink(synced.join("vault.kdbx"), &link).unwrap();

            let target = resolve_link(&link).unwrap().unwrap();
            replace_file(&target, b"new", &SystemSteps::new(), &mut never_refuses).unwrap();

            assert!(
                fs::symlink_metadata(&link).unwrap().is_symlink(),
                "(path): expected a link still"
            );
            assert_eq!(fs::read(synced.join("vault.kdbx")).unwrap(), b"new");
        }
    }
}
