// SPDX-License-Identifier: GPL-3.0-or-later

//! The system calls `chaveiro update apply` needs and the standard library does not give.
//!
//! * [`open_for_verification`]: the staged download opened so that what is hashed through
//!   the handle is what the handle keeps giving. A link in the file's place is refused, and
//!   on Windows nobody else can write, rename or delete the file while the handle is open.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Opens `path`, which must be a regular file, to read it once and keep it.
///
/// A link at `path` is not followed and is refused. On Windows the file is opened with
/// `FILE_SHARE_READ` only: while the handle is open no other program can write, rename or
/// delete it, and a program that keeps the handle open (as `msiexec` is run beside it) is
/// handed exactly the bytes that were hashed. On Unix another program of the same user can
/// still write to an open file, so a caller that must use the bytes it hashed reads them
/// into memory.
///
/// # Errors
///
/// The system's error, or [`io::ErrorKind::InvalidInput`] naming what `path` is when it is
/// not a regular file.
pub fn open_for_verification(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW: a link in the place of the file fails to open. O_NONBLOCK: a FIFO put
        // there does not hold the open until someone writes to it.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ, and FILE_FLAG_OPEN_REPARSE_POINT: a link is opened as itself,
        // which the type check below refuses.
        options.share_mode(0x1).custom_flags(0x0020_0000);
    }
    let file = options.open(path).map_err(|error| open_failure(error, path))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "({}): expected a regular file | received: a link, a directory or a device",
                path.display()
            ),
        ));
    }
    Ok(file)
}

/// An error of opening `path`, said as what it is when it is a link on Unix.
fn open_failure(error: io::Error, path: &Path) -> io::Error {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("({}): expected a regular file | received: a link", path.display()),
        );
    }
    let _ = path;
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir()
            .join(format!("chaveiro-self-update-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_regular_file_opens_and_a_directory_does_not() {
        let directory = scratch("open");
        let file = directory.join("asset");
        fs::write(&file, b"bytes").unwrap();
        assert!(open_for_verification(&file).is_ok(), "(regular file): expected it to open");
        let error = open_for_verification(&directory).unwrap_err();
        assert!(
            error.kind() == io::ErrorKind::InvalidInput
                || error.kind() == io::ErrorKind::PermissionDenied,
            "(directory): expected a refusal | received: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_place_of_the_file_is_not_followed() {
        let directory = scratch("link");
        let target = directory.join("target");
        fs::write(&target, b"bytes").unwrap();
        let link = directory.join("asset");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = open_for_verification(&link).unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidInput,
            "(symbolic link): expected a refusal as a link | received: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[cfg(windows)]
    #[test]
    fn while_the_handle_is_open_nobody_can_write_rename_or_delete_the_file() {
        let directory = scratch("share");
        let file = directory.join("asset");
        fs::write(&file, b"bytes").unwrap();
        let held = open_for_verification(&file).unwrap();
        assert!(
            OpenOptions::new().write(true).open(&file).is_err(),
            "(write while held): expected a sharing violation"
        );
        assert!(
            fs::rename(&file, directory.join("moved")).is_err(),
            "(rename while held): expected a sharing violation"
        );
        assert!(fs::remove_file(&file).is_err(), "(delete while held): expected a violation");
        assert!(File::open(&file).is_ok(), "(read while held): expected readers allowed");
        drop(held);
        assert!(fs::remove_file(&file).is_ok(), "(delete after release): expected success");
        let _ = fs::remove_dir_all(&directory);
    }
}
