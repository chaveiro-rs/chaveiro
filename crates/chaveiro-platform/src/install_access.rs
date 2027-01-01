// SPDX-License-Identifier: GPL-3.0-or-later

//! What the user's own programs can do to a file or a directory: write it, and read it.
//!
//! The agent starts `chaveiro-prompt` and `chaveiro-gui` from beside its executable. A
//! directory or a program that the user's programs can write is one that they can swap, and
//! a program they can read is one they can attach to before it hardens itself (Linux; see
//! `docs/security.md`). The answers here are the system's own, asked as the process that
//! asks: the one the user's other programs share. They come from the operating system's
//! access check for the process, on Unix by `faccessat` with the effective identity, on
//! Windows by `AccessCheck` of the object's access list against the process's token, which
//! writes nothing and gives the same answer in an elevated process as in a limited one.

use std::io;
use std::path::Path;

/// Whether this process, and so the user's other programs, can write `path`: change the
/// content of a file, or add and remove the entries of a directory.
///
/// # Errors
///
/// The error of the check, such as `NotFound` for a path that is not there.
pub fn user_can_write(path: &Path) -> io::Result<bool> {
    imp::can(path, imp::Access::Write)
}

/// Whether this process, and so the user's other programs, can read `path`.
///
/// # Errors
///
/// The error of the check, such as `NotFound` for a path that is not there.
pub fn user_can_read(path: &Path) -> io::Result<bool> {
    imp::can(path, imp::Access::Read)
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    #[derive(Clone, Copy)]
    pub(super) enum Access {
        Read,
        Write,
    }

    pub(super) fn can(path: &Path, access: Access) -> io::Result<bool> {
        let text = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "(path {}): expected one without a NUL byte | received: one",
                    path.display()
                ),
            )
        })?;
        let mode = match access {
            Access::Read => libc::R_OK,
            Access::Write => libc::W_OK,
        };
        // SAFETY: `text` is a NUL-terminated string that outlives the call, and the call
        // only reads it. The effective identity is what the access check of the kernel
        // uses for what this process does; the real one would differ in a setuid program.
        let result =
            unsafe { libc::faccessat(libc::AT_FDCWD, text.as_ptr(), mode, libc::AT_EACCESS) };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        // A refusal of the access is the answer. A read-only file system refuses a write
        // with its own error, and that is also "no".
        match error.raw_os_error() {
            Some(libc::EACCES | libc::EROFS | libc::EPERM | libc::ETXTBSY) => Ok(false),
            _ => Err(error),
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        AccessCheck, DACL_SECURITY_INFORMATION, DuplicateToken, GENERIC_MAPPING,
        GROUP_SECURITY_INFORMATION, GetFileSecurityW, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
        PSECURITY_DESCRIPTOR, SecurityImpersonation, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_READ_DATA, FILE_WRITE_DATA,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::win32::{last_error, wide};

    #[derive(Clone, Copy)]
    pub(super) enum Access {
        Read,
        Write,
    }

    /// Asks the access check of the system what the access list of `path` grants this
    /// process's token, the way the kernel would when the process opens it.
    ///
    /// The access list is read and checked, and the object is not opened. Opening it
    /// with `FILE_FLAG_BACKUP_SEMANTICS`, which a directory needs, is no test of the
    /// list: in an elevated process the flag was measured to open a file whose list
    /// denies the write, where the same open without it fails with "access denied".
    /// Opening without the flag cannot stand in either, since it cannot open a directory.
    pub(super) fn can(path: &Path, access: Access) -> io::Result<bool> {
        // A missing path is `NotFound`, and a file with the read-only attribute cannot be
        // opened for writing whatever its list says.
        let metadata = std::fs::metadata(path)?;
        if matches!(access, Access::Write)
            && !metadata.is_dir()
            && metadata.permissions().readonly()
        {
            return Ok(false);
        }
        // `FILE_WRITE_DATA` is the right to change a file's content and, on a directory,
        // to add a file to it; `FILE_READ_DATA` the right to read the file or list the
        // directory.
        let wanted = match access {
            Access::Read => FILE_READ_DATA,
            Access::Write => FILE_WRITE_DATA,
        };
        let descriptor = security_descriptor_of(path)?;
        let token = impersonation_token()?;
        let mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ,
            GenericWrite: FILE_GENERIC_WRITE,
            GenericExecute: FILE_GENERIC_EXECUTE,
            GenericAll: FILE_ALL_ACCESS,
        };
        let mut privileges = PRIVILEGE_SET::default();
        let mut privileges_length = size_of::<PRIVILEGE_SET>() as u32;
        let mut granted = 0_u32;
        let mut allowed = 0;
        // SAFETY: the descriptor is a self-relative security descriptor that the system
        // wrote and that outlives the call; the token is an open impersonation token; every
        // out-pointer is a writable value of the type the call documents.
        let checked = unsafe {
            AccessCheck(
                descriptor.as_ptr().cast_mut().cast(),
                token.as_raw_handle(),
                wanted,
                &raw const mapping,
                &raw mut privileges,
                &raw mut privileges_length,
                &raw mut granted,
                &raw mut allowed,
            )
        };
        if checked == 0 {
            return Err(last_error("AccessCheck"));
        }
        Ok(allowed != 0)
    }

    /// The owner, group and access list of `path`, as the system holds them. The buffer is
    /// made of `u64` for the alignment a descriptor needs.
    fn security_descriptor_of(path: &Path) -> io::Result<Vec<u64>> {
        let name = wide(path);
        let requested =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut needed = 0_u32;
        // SAFETY: `name` is a NUL-terminated UTF-16 string; a null buffer of length 0 asks
        // only for the size, which the call writes to `needed`.
        unsafe { GetFileSecurityW(name.as_ptr(), requested, ptr::null_mut(), 0, &raw mut needed) };
        if needed == 0 {
            return Err(last_error("GetFileSecurityW(size)"));
        }
        let mut buffer = vec![0_u64; (needed as usize).div_ceil(8)];
        // SAFETY: the buffer holds at least `needed` writable bytes, which is the length
        // passed, and the string is as above.
        let read = unsafe {
            GetFileSecurityW(
                name.as_ptr(),
                requested,
                buffer.as_mut_ptr().cast::<core::ffi::c_void>() as PSECURITY_DESCRIPTOR,
                needed,
                &raw mut needed,
            )
        };
        if read == 0 {
            return Err(last_error("GetFileSecurityW"));
        }
        Ok(buffer)
    }

    /// A copy of this process's token that the access check accepts: it wants an
    /// impersonation token, and the process has a primary one.
    fn impersonation_token() -> io::Result<OwnedHandle> {
        let mut primary: HANDLE = ptr::null_mut();
        // SAFETY: the pseudo handle of the current process is always valid.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: `primary` is a writable handle slot.
        let opened =
            unsafe { OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &raw mut primary) };
        if opened == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        // SAFETY: `OpenProcessToken` succeeded, so `primary` is an open handle this code owns.
        let primary = unsafe { OwnedHandle::from_raw_handle(primary) };
        let mut copy: HANDLE = ptr::null_mut();
        // SAFETY: `primary` is an open token, and `copy` is a writable handle slot.
        if unsafe { DuplicateToken(primary.as_raw_handle(), SecurityImpersonation, &raw mut copy) }
            == 0
        {
            return Err(last_error("DuplicateToken"));
        }
        // SAFETY: `DuplicateToken` succeeded, so `copy` is an open handle this code owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(copy) })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the file")]
mod tests {
    use std::fs;

    use super::*;
    use crate::scratch_directory::ScratchDirectory;

    #[test]
    fn a_file_and_a_directory_of_this_process_can_be_written_and_read() {
        let sandbox = ScratchDirectory::created("install-access-own");
        let file = sandbox.path().join("file");
        fs::write(&file, b"content").unwrap();
        for path in [file.as_path(), sandbox.path()] {
            assert!(
                user_can_write(path).unwrap(),
                "(own {}): expected write access",
                path.display()
            );
            assert!(user_can_read(path).unwrap(), "(own {}): expected read access", path.display());
        }
    }

    #[test]
    fn a_missing_path_is_an_error_and_not_a_refusal() {
        let sandbox = ScratchDirectory::created("install-access-missing");
        let error = user_can_write(&sandbox.path().join("absent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "(missing path): received {error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_mode_without_write_or_read_says_no() {
        use std::os::unix::fs::PermissionsExt;

        let sandbox = ScratchDirectory::created("install-access-modes");
        let file = sandbox.path().join("file");
        fs::write(&file, b"content").unwrap();
        // Executable and nothing else, the install a root-owned `0711` helper has for the
        // user, here on a file the user owns: the owner bits decide.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o100)).unwrap();
        fs::set_permissions(sandbox.path(), fs::Permissions::from_mode(0o500)).unwrap();
        if fs::File::open(&file).is_ok() {
            // The account can read and write whatever the mode says, as root can.
            return;
        }
        assert!(!user_can_write(&file).unwrap(), "(mode 0100): expected no write access");
        assert!(!user_can_read(&file).unwrap(), "(mode 0100): expected no read access");
        assert!(
            !user_can_write(sandbox.path()).unwrap(),
            "(directory 0500): expected no write access"
        );
        assert!(user_can_read(sandbox.path()).unwrap(), "(directory 0500): expected read access");
    }

    /// Regression: the name was made valid text first, and then named no file.
    #[cfg(windows)]
    #[test]
    fn a_name_that_is_not_valid_text_is_found() {
        use std::os::windows::ffi::OsStringExt;

        let sandbox = ScratchDirectory::created("install-access-surrogate");
        // An unpaired surrogate, which NTFS takes in a name.
        let file = sandbox.path().join(std::ffi::OsString::from_wide(&[0x0061, 0xD800]));
        fs::write(&file, b"content").unwrap();
        let writable = user_can_write(&file);
        assert!(
            matches!(writable, Ok(true)),
            "(name with an unpaired surrogate): expected Ok(true) | received: {writable:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn an_access_list_that_denies_write_says_no() {
        let sandbox = ScratchDirectory::created("install-access-acl");
        let file = sandbox.path().join("file");
        fs::write(&file, b"content").unwrap();
        // Everyone is denied the write of data on this file: a deny entry holds for an
        // elevated administrator too, which the CI account is.
        let denied = std::process::Command::new("icacls")
            .arg(&file)
            .args(["/deny", "*S-1-1-0:(WD)"])
            .output()
            .unwrap();
        assert!(denied.status.success(), "(icacls): expected success | received: {denied:?}");
        assert!(!user_can_write(&file).unwrap(), "(deny write): expected no write access");
        assert!(user_can_read(&file).unwrap(), "(deny write): expected read access");
    }

    /// Regression test: the first version opened the object with backup semantics, which
    /// an elevated process was measured to get for a directory and a file whose access list
    /// denies the write, so the answer was "writable" in the very session that runs as
    /// administrator.
    #[cfg(windows)]
    #[test]
    fn an_access_list_that_denies_adding_files_to_a_directory_says_no() {
        let sandbox = ScratchDirectory::created("install-access-acl-directory");
        let directory = sandbox.path().join("install");
        fs::create_dir(&directory).unwrap();
        assert!(
            user_can_write(&directory).unwrap(),
            "(before the deny): expected the directory to be writable"
        );
        let denied = std::process::Command::new("icacls")
            .arg(&directory)
            .args(["/deny", "*S-1-1-0:(WD)"])
            .output()
            .unwrap();
        assert!(denied.status.success(), "(icacls): expected success | received: {denied:?}");
        assert!(
            !user_can_write(&directory).unwrap(),
            "(deny add file on a directory): expected no write access"
        );
        assert!(
            user_can_read(&directory).unwrap(),
            "(deny add file on a directory): expected read access"
        );
    }

    #[cfg(windows)]
    #[allow(
        clippy::permissions_set_readonly_false,
        reason = "Windows only: this clears the read-only attribute, not a Unix mode"
    )]
    #[test]
    fn a_read_only_file_is_not_writable_whatever_its_access_list_says() {
        let sandbox = ScratchDirectory::created("install-access-read-only");
        let file = sandbox.path().join("file");
        fs::write(&file, b"content").unwrap();
        assert!(user_can_write(&file).unwrap(), "(before the attribute): expected write access");
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions.clone()).unwrap();
        let answer = user_can_write(&file);
        permissions.set_readonly(false);
        fs::set_permissions(&file, permissions).unwrap();
        assert!(!answer.unwrap(), "(read-only attribute): expected no write access");
    }
}
