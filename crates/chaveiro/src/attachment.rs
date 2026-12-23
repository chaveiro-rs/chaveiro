// SPDX-License-Identifier: GPL-3.0-or-later

//! Writing the file `vault attachment get` asked for. Only `--output` says where it goes:
//! the attachment's own name, which comes from the server or the database, never does.

use std::fs;
use std::io;
use std::path::Path;

use chaveiro_platform::safe_replace::{ReplaceSteps, SystemSteps, replace_file};

/// The steps of a replacement that keep nothing of the old file's permissions: the new one
/// is private to the user, whatever it replaces. Its rename is a plain one, since the one
/// that keeps a file's identity keeps its access list on Windows too.
struct PrivateSteps(SystemSteps);

impl ReplaceSteps for PrivateSteps {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        _old: Option<fs::Permissions>,
    ) -> io::Result<()> {
        self.0.write_new(path, contents, None)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn rename_new(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.0.rename_new(from, to)
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        self.0.sync_directory(directory)
    }

    fn keep_group(&self, _: &Path, _: &Path, _: &fs::Permissions) -> io::Result<()> {
        Ok(())
    }
}

/// The refusal of a file that is there and was not to be overwritten.
fn taken(path: &str) -> String {
    format!("(--output): expected no file at {path} | received: one; --force overwrites it")
}

/// Refuses `path` when something is there and `force` does not allow overwriting it, before
/// the agent asks for anything.
pub(crate) fn check_output(path: &str, force: bool) -> Result<(), String> {
    if !force && fs::symlink_metadata(path).is_ok() {
        return Err(taken(path));
    }
    Ok(())
}

/// Writes `contents` to `path`, private to the user: mode 0600 on Unix, an access list of
/// the user alone on Windows. A file already there is replaced only with `force`.
pub(crate) fn write_private(path: &str, contents: &[u8], force: bool) -> Result<(), String> {
    let failed =
        |error: io::Error| format!("(--output): expected to write {path} | received: {error}");
    if force {
        let steps = PrivateSteps(SystemSteps::private());
        return replace_file(Path::new(path), contents, &steps, &mut |_| Ok(())).map_err(failed);
    }
    match SystemSteps::private().write_new(Path::new(path), contents, None) {
        Ok(()) => Ok(()),
        // Not ours to remove.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(taken(path)),
        Err(error) => {
            let _ = fs::remove_file(path);
            Err(failed(error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_written_private_and_overwritten_only_with_force() {
        let directory =
            std::env::temp_dir().join(format!("chaveiro-attach-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let file = directory.join("codes.txt");
        let path = file.to_str().unwrap();

        check_output(path, false).unwrap();
        write_private(path, b"one", false).unwrap();
        #[cfg(windows)]
        {
            // As a file another program made, open to more than the user.
            let status = std::process::Command::new("icacls")
                .arg(&file)
                .args(["/grant", "*S-1-1-0:(R)"])
                .output()
                .unwrap()
                .status;
            assert!(status.success(), "(icacls): expected success | received: {status}");
        }
        for refused in [check_output(path, false), write_private(path, b"two", false)] {
            let error = refused.unwrap_err();
            assert!(error.contains("--force overwrites"), "(existing file): received: {error}");
        }
        assert_eq!(fs::read(&file).unwrap(), b"one");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open = fs::Permissions::from_mode(0o644);
            fs::set_permissions(&file, open).unwrap();
        }
        check_output(path, true).unwrap();
        write_private(path, b"three", true).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"three");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "(mode after --force): expected 600 | received: {mode:o}");
        }
        #[cfg(windows)]
        {
            let listed = std::process::Command::new("icacls").arg(&file).output().unwrap();
            let listed = String::from_utf8_lossy(&listed.stdout);
            let entries = listed.lines().filter(|line| line.contains(":(")).count();
            assert_eq!(entries, 1, "(access list): expected the user alone | received: {listed}");
        }
        fs::remove_dir_all(&directory).unwrap();
    }
}
