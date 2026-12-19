// SPDX-License-Identifier: GPL-3.0-or-later

//! The system calls `chaveiro update apply` needs and the standard library does not give.
//!
//! * [`open_for_verification`]: the staged download opened so that what is hashed through
//!   the handle is what the handle keeps giving. A link in the file's place is refused, and
//!   on Windows nobody else can write, rename or delete the file while the handle is open.
//! * [`exchange`]: two paths swapped in one step (`renameat2` with `RENAME_EXCHANGE` on
//!   Linux, `renamex_np` with `RENAME_SWAP` on macOS), so that an installed program is never
//!   missing in between.
//! * [`is_elevated`]: whether this process runs as root, or with an elevated token.

#![allow(unsafe_code)]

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

/// Swaps what `first` and `second` name in one step; both must exist.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] when this system or this file system cannot swap two paths
/// (the caller renames them one after the other instead); the system's error otherwise.
pub fn exchange(first: &Path, second: &Path) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let to_c = |path: &Path| {
            CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("({}): expected a path without a NUL | received: one", path.display()),
                )
            })
        };
        let (first_c, second_c) = (to_c(first)?, to_c(second)?);
        #[cfg(target_os = "linux")]
        // SAFETY: both paths are NUL-terminated and outlive the call.
        let status = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                first_c.as_ptr(),
                libc::AT_FDCWD,
                second_c.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        #[cfg(target_os = "macos")]
        // SAFETY: both paths are NUL-terminated and outlive the call.
        let status =
            unsafe { libc::renamex_np(first_c.as_ptr(), second_c.as_ptr(), libc::RENAME_SWAP) };
        if status == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        // The kernel, or the file system, does not know the exchange.
        Err(match error.raw_os_error() {
            Some(code)
                if [libc::ENOSYS, libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP]
                    .contains(&code) =>
            {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("(exchange of two paths): expected support | received: {error}"),
                )
            }
            _ => error,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (first, second);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "(exchange of two paths): expected Linux or macOS | received: another system",
        ))
    }
}

/// Whether this process runs as root, or with the elevated token of an administrator.
/// A process whose answer cannot be read counts as elevated, the cautious answer.
#[must_use]
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        windows::token_is_elevated().unwrap_or(true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// `TokenIsElevated` of this process's token.
    pub(super) fn token_is_elevated() -> io::Result<bool> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess has no preconditions and returns a pseudo handle.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: the process pseudo handle is valid and `token` is a writable slot.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so `token` is an open handle this code owns.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0_u32;
        // SAFETY: `elevation` is writable for the size passed.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &raw mut returned,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(elevation.TokenIsElevated != 0)
    }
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

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn two_directories_trade_places_in_one_step() {
        let directory = scratch("exchange");
        let (old, new) = (directory.join("old"), directory.join("new"));
        fs::create_dir(&old).unwrap();
        fs::create_dir(&new).unwrap();
        fs::write(old.join("which"), b"old").unwrap();
        fs::write(new.join("which"), b"new").unwrap();
        exchange(&old, &new).unwrap();
        assert_eq!(fs::read(old.join("which")).unwrap(), b"new");
        assert_eq!(fs::read(new.join("which")).unwrap(), b"old");
        let missing = exchange(&old, &directory.join("absent")).unwrap_err();
        assert_eq!(
            missing.kind(),
            io::ErrorKind::NotFound,
            "(exchange with a missing path): expected NotFound | received: {missing}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn exchange_says_unsupported_where_there_is_none() {
        let error = exchange(Path::new("a"), Path::new("b")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "received: {error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_process_is_elevated_exactly_when_it_is_root() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        assert_eq!(is_elevated(), root, "(is_elevated): expected it to follow the effective uid");
    }

    #[cfg(windows)]
    #[test]
    fn the_token_of_this_process_can_be_read() {
        // Elevated or not depends on who runs the tests; what matters is that the token is
        // read, since an unreadable one counts as elevated.
        assert!(windows::token_is_elevated().is_ok(), "(token): expected TokenElevation");
    }
}
