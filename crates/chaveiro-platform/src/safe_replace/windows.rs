// SPDX-License-Identifier: GPL-3.0-or-later

//! Putting a replacement file in place on Windows.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::{fs, io, ptr};

use windows_sys::Win32::Foundation::GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, ReplaceFileW, WRITE_DAC,
};

use super::backup_beside;
use crate::win32::{CurrentUser, SecurityDescriptor, last_error};

/// Moves `from` to `to`, keeping the identity of a file already at `to`.
///
/// A plain rename would leave the new file with the access list it was born with, the
/// one its directory hands down, and drop a list the user set on the file itself.
/// `ReplaceFileW` gives the new contents the old file's access list, attributes and
/// creation time.
///
/// The old file is moved to [`backup_beside`]`(from)` while the new one takes its place, and
/// the backup is deleted once that worked. Without a backup name a failure half way
/// (`ERROR_UNABLE_TO_MOVE_REPLACEMENT`, 1176, say) leaves the old file deleted and the
/// replacement under its temporary name; with one, the old file always survives under a
/// name the caller knows, which is how `replace_file` puts things right after such a
/// failure.
///
/// `ReplaceFileW` does not write the rename through; `replace_file` flushes the file
/// afterwards ([`flush_replacement`]), so that a failure of the flush is told apart from a
/// failure of the replacement.
pub(crate) fn rename_into_place(from: &Path, to: &Path) -> io::Result<()> {
    if !to.try_exists()? {
        // Written through, like the other moves: the rename is on disk when it returns.
        return move_replacing(from, to);
    }
    let replaced = wide_path(to);
    let replacement = wide_path(from);
    let backup_path = backup_beside(from);
    let backup = wide_path(&backup_path);
    // SAFETY: the paths are NUL-terminated and outlive the call; the two reserved pointers
    // must be null.
    let replaced_it = unsafe {
        ReplaceFileW(
            replaced.as_ptr(),
            replacement.as_ptr(),
            backup.as_ptr(),
            0,
            ptr::null(),
            ptr::null(),
        )
    };
    if replaced_it == 0 {
        return Err(last_error("ReplaceFileW"));
    }
    // The old file has served; a backup that stays (a scanner holds it) is only clutter.
    let _ = fs::remove_file(&backup_path);
    Ok(())
}

/// Flushes the file at `path`, which a replacement has just put in place: `ReplaceFileW`
/// does not write the rename through, and flushing the file's buffers makes it durable.
/// `FlushFileBuffers` needs a handle with write access, so the file is opened for writing;
/// nothing is written to it. The moves above are written through and need no flush.
pub(crate) fn flush_replacement(path: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()
}

/// Moves `from` to `to`, replacing what is there, and returns once the move is on disk.
pub(crate) fn move_replacing(from: &Path, to: &Path) -> io::Result<()> {
    let source = wide_path(from);
    let destination = wide_path(to);
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 { Err(last_error("MoveFileExW")) } else { Ok(()) }
}

/// Moves `from` to `to` unless something is at `to`, and returns once the move is on
/// disk. Without `MOVEFILE_REPLACE_EXISTING` the system refuses a name that is taken.
pub(crate) fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let source = wide_path(from);
    let destination = wide_path(to);
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let moved =
        unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if moved == 0 { Err(last_error("MoveFileExW")) } else { Ok(()) }
}

/// `path` as the NUL-terminated UTF-16 the system takes.
fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Asks for the right to change the new file's access list along with writing it.
pub(super) fn open_to_restrict(options: &mut OpenOptions) {
    options.access_mode(GENERIC_WRITE | WRITE_DAC);
}

/// Replaces the inherited access list of `file` with full access for the current user and
/// nobody else.
pub(super) fn restrict_to_user(file: &File) -> io::Result<()> {
    let sid = CurrentUser::query()?.sid_string()?;
    SecurityDescriptor::from_sddl(&format!("D:P(A;;FA;;;{sid})"))?
        .apply("the new file", file.as_raw_handle())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    use super::super::{SystemSteps, replace_file};
    use super::*;
    use crate::config_file::ConfigFile;
    use crate::scratch_directory::ScratchDirectory;
    use crate::win32::{LocalAllocation, from_wide_nul};

    /// The access list of the file at `path`, as SDDL.
    fn access_list_of(path: &Path) -> String {
        let name = wide_path(path);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the path is NUL-terminated; the unused outputs are null.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        assert_eq!(
            status, 0,
            "(GetNamedSecurityInfoW): expected ERROR_SUCCESS | received: {status}"
        );
        let _free_descriptor = LocalAllocation(descriptor);
        sddl_of(descriptor)
    }

    /// The access list of `descriptor`, as SDDL.
    fn sddl_of(descriptor: PSECURITY_DESCRIPTOR) -> String {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the descriptor is valid and `text` is a writable slot.
        let converted = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut text,
                ptr::null_mut(),
            )
        };
        assert_ne!(
            converted,
            0,
            "(access list as text): expected success | received: {}",
            io::Error::last_os_error()
        );
        let _free_text = LocalAllocation(text.cast());
        // SAFETY: the call succeeded, so `text` is a NUL-terminated string.
        unsafe { from_wide_nul(text) }
    }

    /// Gives the file at `path` an access list of its own: this user only, nothing
    /// handed down from the directory.
    fn restrict_to_current_user(path: &Path) {
        let user = CurrentUser::query().unwrap().sid_string().unwrap();
        let status = Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("*{user}:(F)"))
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "(icacls): expected success | received: {}",
            String::from_utf8_lossy(&status.stdout)
        );
    }

    #[test]
    fn a_replacement_keeps_the_access_list_of_the_old_file() {
        let scratch = ScratchDirectory::new("config-access-list");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("config.toml");
        fs::write(&path, "# old\n").unwrap();
        let inherited = access_list_of(&path);
        restrict_to_current_user(&path);
        let restricted = access_list_of(&path);
        assert_ne!(
            restricted, inherited,
            "(setup): expected an access list unlike the directory's"
        );

        ConfigFile::new(&path).replace("# new\n").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "# new\n");
        assert_eq!(
            access_list_of(&path),
            restricted,
            "(access list after replace): expected the old file's own list"
        );
    }

    #[test]
    fn a_replaced_file_keeps_the_access_list_it_had_before() {
        let scratch = ScratchDirectory::new("replace-access-list");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("vault.kdbx");
        fs::write(&path, b"old").unwrap();
        restrict_to_current_user(&path);
        let restricted = access_list_of(&path);

        replace_file(&path, b"new", &SystemSteps::new(), &mut |_| Ok(())).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            access_list_of(&path),
            restricted,
            "(access list after replace_file): expected the old file's own list"
        );
    }

    #[test]
    fn a_replacement_leaves_no_backup_of_the_old_file_behind() {
        let scratch = ScratchDirectory::new("replace-no-backup");
        fs::create_dir_all(scratch.path()).unwrap();
        let from = scratch.path().join("new.tmp");
        let to = scratch.path().join("vault.kdbx");
        fs::write(&from, b"new").unwrap();
        fs::write(&to, b"old").unwrap();

        rename_into_place(&from, &to).unwrap();

        assert_eq!(fs::read(&to).unwrap(), b"new");
        let names: Vec<_> = fs::read_dir(scratch.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            ["vault.kdbx"],
            "(files after the replacement): expected only the target"
        );
    }

    #[test]
    fn a_file_in_place_is_flushed_without_being_changed() {
        let scratch = ScratchDirectory::new("replace-flush-real");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("vault.kdbx");
        fs::write(&path, b"new contents").unwrap();

        flush_replacement(&path).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new contents", "(file after the flush)");
    }

    #[test]
    fn flushing_a_file_that_is_not_there_fails_and_creates_nothing() {
        let scratch = ScratchDirectory::new("replace-flush-missing");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("absent.kdbx");

        let error = flush_replacement(&path).unwrap_err();

        assert_eq!(
            error.kind(),
            io::ErrorKind::NotFound,
            "(flush of a missing file): expected not-found | received: {error}"
        );
        assert!(!path.exists(), "(missing file): expected it not created by the flush");
    }

    #[test]
    fn a_move_replaces_a_file_already_at_the_destination() {
        let scratch = ScratchDirectory::new("replace-move-over");
        fs::create_dir_all(scratch.path()).unwrap();
        let from = scratch.path().join("new.tmp");
        let to = scratch.path().join("vault.kdbx");
        fs::write(&from, b"new").unwrap();
        fs::write(&to, b"old").unwrap();

        move_replacing(&from, &to).unwrap();

        assert_eq!(fs::read(&to).unwrap(), b"new");
        assert!(!from.exists(), "(source after the move): expected it gone");
    }

    #[test]
    fn a_file_that_is_not_there_yet_is_moved_into_place() {
        let scratch = ScratchDirectory::new("config-rename-new");
        fs::create_dir_all(scratch.path()).unwrap();
        let from = scratch.path().join("new.tmp");
        let to = scratch.path().join("config.toml");
        fs::write(&from, "# new\n").unwrap();

        rename_into_place(&from, &to).unwrap();

        assert_eq!(fs::read_to_string(&to).unwrap(), "# new\n");
        assert!(!from.exists(), "(temporary file): expected it moved away");
    }

    #[test]
    fn a_missing_replacement_fails_and_names_the_call() {
        let scratch = ScratchDirectory::new("config-rename-missing");
        fs::create_dir_all(scratch.path()).unwrap();
        let to = scratch.path().join("config.toml");
        fs::write(&to, "# old\n").unwrap();

        let error = rename_into_place(&scratch.path().join("absent.tmp"), &to).unwrap_err();

        assert!(error.to_string().contains("ReplaceFileW"), "received: {error}");
        assert_eq!(fs::read_to_string(&to).unwrap(), "# old\n");
    }

    #[test]
    fn a_private_file_admits_the_current_user_and_nobody_else() {
        let scratch = ScratchDirectory::new("replace-private");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("export.json");

        replace_file(&path, b"secret", &SystemSteps::private(), &mut |_| Ok(())).unwrap();

        let user = CurrentUser::query().unwrap().sid_string().unwrap();
        let expected = SecurityDescriptor::from_sddl(&format!("D:P(A;;FA;;;{user})")).unwrap();
        let list = access_list_of(&path);
        assert_eq!(fs::read(&path).unwrap(), b"secret");
        assert_eq!(
            list,
            sddl_of(expected.as_raw()),
            "(access list): expected full access for {user} alone"
        );
    }
}
