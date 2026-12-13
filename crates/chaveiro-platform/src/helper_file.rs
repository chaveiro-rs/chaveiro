// SPDX-License-Identifier: GPL-3.0-or-later

//! A helper program as one open file: what it is, and the descriptor to start it from.
//!
//! The agent starts `chaveiro-prompt` and `chaveiro-gui` from beside its own executable.
//! It opens each file when it starts, records what it is ([`HelperFingerprint`]) and keeps
//! the descriptor. Before each launch it fingerprints the open file again
//! ([`inspect_open_helper`]) and compares. On Linux the same descriptor is then what runs
//! ([`ChildRequest::executing_file`](crate::process::ChildRequest::executing_file)), so the
//! file that was checked is the file that starts, whatever happens to the path in between:
//! a package manager that renames a new file over the path leaves the agent starting the
//! program it recorded.
//!
//! The fingerprint holds the stamp of [`file_identity`](crate::file_identity), which a
//! replacement by rename changes, and the SHA-256 of the content, which an edit in place
//! changes even when it keeps the size and sets the modification time back.

use std::fs::File;
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::file_identity::FileStamp;

/// What a helper program was, at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperFingerprint {
    stamp: FileStamp,
    /// `None` for a file the user cannot read, which is what an install that keeps the
    /// helpers non-dumpable looks like (`0711`, owned by root): its content cannot be
    /// read to hash. [`open_helper`] takes such a file only when root owns it and group
    /// and others cannot write it, so the stamp is enough to tell a change.
    sha256: Option<[u8; 32]>,
}

impl HelperFingerprint {
    /// What differs between this fingerprint and `later`, in words: `file`, `size`,
    /// `modification time` and `content`. Empty when they are equal. A content that could
    /// be read once and not the next time, or the other way round, is a difference too.
    #[must_use]
    pub fn differences(&self, later: &Self) -> Vec<&'static str> {
        let mut differences = self.stamp.differences(&later.stamp);
        if self.sha256 != later.sha256 {
            differences.push("content");
        }
        differences
    }

    /// The stamp alone, which says what a look at the file gives without reading it.
    #[must_use]
    pub const fn stamp(&self) -> FileStamp {
        self.stamp
    }

    /// Whether the content was read, so that a change of it is noticed. False for a file
    /// the user's own account cannot read.
    #[must_use]
    pub const fn content_was_read(&self) -> bool {
        self.sha256.is_some()
    }
}

/// A helper program, open, and what it is.
#[derive(Debug)]
pub struct OpenHelper {
    file: File,
    fingerprint: HelperFingerprint,
    is_script: bool,
}

impl OpenHelper {
    /// Whether the file starts with `#!`. The kernel starts such a file through its
    /// interpreter, which opens it by a path, so it cannot be started from a descriptor
    /// ([`ChildRequest::executing_file`](crate::process::ChildRequest::executing_file)).
    #[must_use]
    pub const fn is_script(&self) -> bool {
        self.is_script
    }

    /// What the file was when it was opened.
    #[must_use]
    pub const fn fingerprint(&self) -> &HelperFingerprint {
        &self.fingerprint
    }

    /// The open file, to start the program from.
    #[must_use]
    pub fn into_file(self) -> File {
        self.file
    }
}

/// Opens the program at `path` once and says what it is.
///
/// On Linux a file the user may run but not read is opened as a bare reference to the
/// file (`O_PATH`), which the kernel starts from all the same; it has no content to hash,
/// so only a file that its owner cannot change behind the agent's back is accepted that
/// way: one owned by root that group and others cannot write. A file of the user's own,
/// which its owner can make writable, change and close again, is refused.
///
/// # Errors
///
/// The error of the open, `PermissionDenied` naming the file, its owner and its mode for an
/// unreadable file that root does not own or that group or others can write, or
/// `InvalidData` for something that is not a regular file or that changed while its content
/// was read.
pub fn open_helper(path: &Path) -> io::Result<OpenHelper> {
    open_helper_owned_by(path, SYSTEM_OWNER)
}

/// The owner whose unreadable files are taken for the system's own: root.
const SYSTEM_OWNER: u32 = 0;

/// [`open_helper`], with `system_owner` as the owner whose unreadable files are accepted:
/// a test cannot make a file root's, and gives its own account.
fn open_helper_owned_by(path: &Path, system_owner: u32) -> io::Result<OpenHelper> {
    #[cfg(not(target_os = "linux"))]
    let _ = system_owner;
    let file = match File::open(path) {
        Ok(file) => file,
        #[cfg(target_os = "linux")]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return open_unreadable(path, error, system_owner);
        }
        Err(error) => return Err(error),
    };
    let (fingerprint, is_script) = read_fingerprint(path, &file)?;
    Ok(OpenHelper { file, fingerprint, is_script })
}

/// What the helper `file` is now, from the descriptor alone: the path is not looked at.
/// The agent keeps the descriptor it opened at start, so this is the file it recorded even
/// after a package manager renamed another file over the path, and a write in place shows as
/// another size, time or content.
///
/// `content_was_read` says how the file was opened: a file the user cannot read is held as a
/// bare reference (`O_PATH`), which cannot be read, and its fingerprint has the stamp and no
/// content, as [`open_helper`] gave it. `path` is only for the messages.
///
/// # Errors
///
/// As [`open_helper`], for a file that is not regular or changed while it was read.
pub fn inspect_open_helper(
    path: &Path,
    file: &File,
    content_was_read: bool,
) -> io::Result<HelperFingerprint> {
    if content_was_read {
        return read_fingerprint(path, file).map(|(fingerprint, _)| fingerprint);
    }
    let stamp = look_at_open_helper(path, file)?;
    Ok(HelperFingerprint { stamp, sha256: None })
}

/// The stamp of the open helper `file`, with no read of its content: what
/// [`inspect_open_helper`] gives apart from the hash. `path` is only for the messages.
///
/// # Errors
///
/// As [`inspect_open_helper`].
pub fn look_at_open_helper(path: &Path, file: &File) -> io::Result<FileStamp> {
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    Ok(FileStamp::of(file, &metadata))
}

/// The fingerprint of `file`, read from its start, and whether it starts with `#!`. `path`
/// is only for the messages.
fn read_fingerprint(path: &Path, file: &File) -> io::Result<(HelperFingerprint, bool)> {
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    let before = FileStamp::of(file, &metadata);
    let (sha256, is_script) = hash_content(file)?;
    let after_metadata = file.metadata()?;
    let after = FileStamp::of(file, &after_metadata);
    if before != after {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(helper {}): expected a file that stays still while it is read | received: \
                 its {} changed",
                path.display(),
                before.differences(&after).join(" and ")
            ),
        ));
    }
    Ok((HelperFingerprint { stamp: after, sha256: Some(sha256) }, is_script))
}

/// The stamp of the program at `path`, from one open of it and no read of its content: what
/// [`open_helper`] gives apart from the hash. For a look that must be cheap, such as the
/// one a status report makes.
///
/// # Errors
///
/// As [`open_helper`], except for the changes while the content is read.
pub fn look_at_helper(path: &Path) -> io::Result<FileStamp> {
    let file = match File::open(path) {
        Ok(file) => file,
        #[cfg(target_os = "linux")]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            open_reference(path, error)?
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    Ok(FileStamp::of(&file, &metadata))
}

/// A file the user can run and not read: its stamp, and no content. Without content to hash
/// the stamp is all that tells a change, so it is accepted only from a file that nobody but
/// `system_owner` can write.
#[cfg(target_os = "linux")]
fn open_unreadable(path: &Path, refused: io::Error, system_owner: u32) -> io::Result<OpenHelper> {
    use std::os::unix::fs::MetadataExt;

    let file = open_reference(path, refused)?;
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    unreadable_helper_refusal(path, metadata.uid(), metadata.mode(), system_owner)?;
    let stamp = look_at_open_helper(path, &file)?;
    // Its first bytes were not read; a program the user cannot read is a program of the
    // system's own, not a wrapper script someone put together.
    Ok(OpenHelper {
        file,
        fingerprint: HelperFingerprint { stamp, sha256: None },
        is_script: false,
    })
}

/// Whether a file with this `uid` and `mode`, which the user cannot read, may be taken as it
/// is by its stamp: owned by `system_owner`, and not writable by group or others. The
/// owner of a file can make it writable, change it, set its time back and close it again
/// with no trace in the stamp, and so can anyone who can write it.
///
/// # Errors
///
/// `PermissionDenied`, naming the file, its owner and its mode and saying what is expected.
#[cfg(target_os = "linux")]
fn unreadable_helper_refusal(
    path: &Path,
    uid: u32,
    mode: u32,
    system_owner: u32,
) -> io::Result<()> {
    const GROUP_OR_OTHERS_WRITE: u32 = 0o022;
    if uid == system_owner && mode & GROUP_OR_OTHERS_WRITE == 0 {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "(helper {}): expected a file you can read, or one owned by uid {system_owner} that \
             group and others cannot write, since without its content only its owner and mode \
             keep it from changing unseen | received: owner uid {uid}, mode {:04o}",
            path.display(),
            mode & 0o7777
        ),
    ))
}

/// Only a reference to the file: no read, no write, and it needs no permission on the
/// file itself. `refused`, the error of the plain open, stays the one to report when this
/// fails too.
#[cfg(target_os = "linux")]
fn open_reference(path: &Path, refused: io::Error) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    File::options().read(true).custom_flags(libc::O_PATH).open(path).map_err(|_| refused)
}

fn require_regular_file(path: &Path, metadata: &std::fs::Metadata) -> io::Result<()> {
    if metadata.is_file() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("(helper {}): expected a regular file | received: something else", path.display()),
    ))
}

/// Reads `buffer` from `file` at `offset`, whatever the file's own position is: the
/// descriptor the agent keeps is cloned for each launch, and clones share one position. On
/// Windows `seek_read` does move it, which no one sees: the agent holds no descriptor there.
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buffer, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_read(file, buffer, offset)
    }
}

/// The SHA-256 of `file` from its first byte, and whether it starts with `#!`.
fn hash_content(file: &File) -> io::Result<([u8; 32], bool)> {
    let mut hash = Sha256::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    let mut offset = 0_u64;
    let mut script = false;
    loop {
        match read_at(file, &mut chunk, offset) {
            Ok(0) => break,
            Ok(read) => {
                let read = chunk.get(..read).unwrap_or_default();
                if offset == 0 {
                    script = read.starts_with(b"#!");
                }
                hash.update(read);
                offset += read.len() as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok((hash.finalize().into(), script))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the file")]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    /// A directory of its own that goes with the test.
    struct Sandbox(PathBuf);

    impl Sandbox {
        fn new(name: &str) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-test-helper-file-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            Self(directory)
        }

        fn file(&self, name: &str, content: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fingerprint_of(path: &Path) -> HelperFingerprint {
        *open_helper(path).unwrap().fingerprint()
    }

    #[test]
    fn a_helper_that_did_not_change_has_the_same_fingerprint() {
        let sandbox = Sandbox::new("same");
        let path = sandbox.file("helper", b"program");
        let first = fingerprint_of(&path);
        assert!(first.content_was_read());
        assert_eq!(first.differences(&fingerprint_of(&path)), Vec::<&str>::new());
    }

    #[test]
    fn an_edit_in_place_that_keeps_size_and_time_changes_the_content() {
        let sandbox = Sandbox::new("in-place");
        let path = sandbox.file("helper", b"program A");
        let first = fingerprint_of(&path);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();

        // Same length, and the modification time put back, as a program that wants to go
        // unnoticed does.
        let file = File::options().write(true).open(&path).unwrap();
        fs::write(&path, b"program B").unwrap();
        file.set_modified(modified).unwrap();
        drop(file);

        let differences = first.differences(&fingerprint_of(&path));
        assert_eq!(
            differences,
            ["content"],
            "(edit in place, size and time kept): expected only the content to differ"
        );
    }

    #[test]
    fn a_replacement_by_rename_is_another_file() {
        let sandbox = Sandbox::new("rename");
        let path = sandbox.file("helper", b"program A");
        let first = fingerprint_of(&path);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();

        let replacement = sandbox.file("replacement", b"program B");
        let held = File::options().write(true).open(&replacement).unwrap();
        held.set_modified(modified).unwrap();
        fs::rename(&replacement, &path).unwrap();

        let differences = first.differences(&fingerprint_of(&path));
        assert!(
            differences.contains(&"file") && differences.contains(&"content"),
            "(rename over it): expected `file` and `content` | received: {differences:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_open_helper_is_still_the_recorded_file_after_a_rename_over_its_path() {
        let sandbox = Sandbox::new("inspect-rename");
        let path = sandbox.file("helper", b"program A");
        let helper = open_helper(&path).unwrap();
        let recorded = *helper.fingerprint();
        let file = helper.into_file();

        // What dpkg and rpm do: a new file takes the path, and the old inode lives on
        // while the descriptor is open.
        let replacement = sandbox.file("replacement", b"program B, newer");
        fs::rename(&replacement, &path).unwrap();

        let through_descriptor = inspect_open_helper(&path, &file, true).unwrap();
        assert_eq!(
            recorded.differences(&through_descriptor),
            Vec::<&str>::new(),
            "(descriptor after a rename over the path): expected the recorded file"
        );
        let by_path = recorded.differences(&fingerprint_of(&path));
        assert!(
            by_path.contains(&"file") && by_path.contains(&"content"),
            "(control, by path): expected the new file | received: {by_path:?}"
        );
    }

    #[test]
    fn an_open_helper_written_in_place_has_another_content() {
        let sandbox = Sandbox::new("inspect-in-place");
        let path = sandbox.file("helper", b"program A");
        let helper = open_helper(&path).unwrap();
        let recorded = *helper.fingerprint();
        let file = helper.into_file();
        let modified = fs::metadata(&path).unwrap().modified().unwrap();

        // The same length, with the modification time put back.
        let writer = File::options().write(true).open(&path).unwrap();
        fs::write(&path, b"program B").unwrap();
        writer.set_modified(modified).unwrap();
        drop(writer);

        let differences = recorded.differences(&inspect_open_helper(&path, &file, true).unwrap());
        assert_eq!(
            differences,
            ["content"],
            "(descriptor after an edit in place, size and time kept): expected only the content"
        );
    }

    #[cfg(unix)]
    #[test]
    fn inspecting_an_open_helper_does_not_move_a_clone_of_its_descriptor() {
        use std::io::Read as _;

        let sandbox = Sandbox::new("inspect-position");
        let path = sandbox.file("helper", b"program A");
        let file = open_helper(&path).unwrap().into_file();
        let mut clone = file.try_clone().unwrap();
        let mut first_bytes = [0_u8; 4];
        clone.read_exact(&mut first_bytes).unwrap();

        inspect_open_helper(&path, &file, true).unwrap();

        let mut next_bytes = [0_u8; 3];
        clone.read_exact(&mut next_bytes).unwrap();
        assert_eq!(
            (&first_bytes, &next_bytes),
            (b"prog", b"ram"),
            "(clone after an inspection): expected the position to be where the clone left it"
        );
    }

    #[test]
    fn a_look_at_an_open_helper_gives_the_stamp_the_fingerprint_holds() {
        let sandbox = Sandbox::new("look-open");
        let path = sandbox.file("helper", b"program");
        let helper = open_helper(&path).unwrap();
        let stamp = helper.fingerprint().stamp();
        let file = helper.into_file();
        assert_eq!(
            stamp.differences(&look_at_open_helper(&path, &file).unwrap()),
            Vec::<&str>::new(),
            "(look at an unchanged open helper): expected the stamp of its fingerprint"
        );
        sandbox.file("helper", b"a longer program");
        assert!(
            stamp.differences(&look_at_open_helper(&path, &file).unwrap()).contains(&"size"),
            "(look after a write in place): expected the size to differ"
        );
    }

    #[test]
    fn a_file_that_starts_with_an_interpreter_line_is_a_script() {
        let sandbox = Sandbox::new("script");
        let script = sandbox.file("script", b"#!/bin/sh\nexit 0\n");
        let program = sandbox.file("program", b"\x7fELF and the rest");
        assert!(open_helper(&script).unwrap().is_script(), "(`#!` first): expected a script");
        assert!(!open_helper(&program).unwrap().is_script(), "(`ELF` first): expected a program");
    }

    #[test]
    fn a_look_gives_the_stamp_the_fingerprint_holds() {
        let sandbox = Sandbox::new("look");
        let path = sandbox.file("helper", b"program");
        let fingerprint = fingerprint_of(&path);
        assert_eq!(
            fingerprint.stamp().differences(&look_at_helper(&path).unwrap()),
            Vec::<&str>::new(),
            "(look at an unchanged helper): expected the stamp of its fingerprint"
        );
        sandbox.file("helper", b"a longer program");
        assert!(
            fingerprint.stamp().differences(&look_at_helper(&path).unwrap()).contains(&"size"),
            "(look after a write): expected the size to differ"
        );
        let error = look_at_helper(&sandbox.0.join("absent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "(look at a missing helper): {error}");
    }

    #[test]
    fn a_directory_is_not_a_helper() {
        let sandbox = Sandbox::new("directory");
        let error = open_helper(&sandbox.0).unwrap_err();
        // Windows refuses to open a directory as a file; elsewhere it opens and is refused.
        assert!(
            error.kind() == io::ErrorKind::InvalidData
                || error.kind() == io::ErrorKind::PermissionDenied,
            "(directory): expected a refusal | received: {error}"
        );
    }

    #[test]
    fn a_missing_helper_is_not_found() {
        let sandbox = Sandbox::new("missing");
        let error = open_helper(&sandbox.0.join("absent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_helper_the_user_can_run_and_not_read_has_a_stamp_and_no_content() {
        use std::os::unix::fs::PermissionsExt;

        let sandbox = Sandbox::new("unreadable");
        let path = sandbox.file("helper", b"program");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o111)).unwrap();
        if File::open(&path).is_ok() {
            // The account can read it whatever the mode says, as root can.
            return;
        }
        // The account stands for root here: it owns the file, and nothing can be chowned.
        let helper = open_helper_owned_by(&path, owner_of(&path)).unwrap();
        assert!(
            !helper.fingerprint().content_was_read(),
            "(mode 0111): expected no content to have been read"
        );
        let fingerprint_again =
            || *open_helper_owned_by(&path, owner_of(&path)).unwrap().fingerprint();

        // Still the same file at the next look, and a replacement is another file.
        assert_eq!(helper.fingerprint().differences(&fingerprint_again()), Vec::<&str>::new());
        let replacement = sandbox.file("replacement", b"program");
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o111)).unwrap();
        fs::rename(&replacement, &path).unwrap();
        let differences = helper.fingerprint().differences(&fingerprint_again());
        assert!(
            differences.contains(&"file"),
            "(unreadable helper replaced by rename): expected `file` | received: {differences:?}"
        );
    }

    /// The uid that owns `path`.
    #[cfg(target_os = "linux")]
    fn owner_of(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;

        fs::metadata(path).unwrap().uid()
    }

    /// What an install at `0711`, owned by root, is to the user: a program the kernel
    /// starts and the user cannot read. The sandbox's own copy at `0111` is the same to
    /// its owner, but a file its owner can change is not accepted as a root-owned one is:
    /// tests that need it accepted name its owner as the system's. Returns `None` for an
    /// account that can read it anyway, as root can.
    #[cfg(target_os = "linux")]
    fn unreadable_shell(sandbox: &Sandbox, name: &str) -> Option<PathBuf> {
        use std::os::unix::fs::PermissionsExt;

        let path = sandbox.0.join(name);
        fs::copy("/bin/sh", &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o111)).unwrap();
        File::open(&path).is_err().then_some(path)
    }

    /// A helper its owner can change, which the owner's account cannot read, is not taken by
    /// its stamp: the owner can `chmod u+w`, write the same number of bytes, put the time
    /// back and close the file again, and the stamp would not show it.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_helper_the_user_owns_is_refused_with_its_owner_and_mode() {
        let sandbox = Sandbox::new("unreadable-user-owned");
        let Some(path) = unreadable_shell(&sandbox, "helper") else { return };

        let error = open_helper(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "(0111, owned by the user)");
        let message = error.to_string();
        let owner = owner_of(&path);
        for expected in [
            path.display().to_string(),
            format!("received: owner uid {owner}, mode 0111"),
            "expected a file you can read, or one owned by uid 0".to_owned(),
        ] {
            assert!(
                message.contains(&expected),
                "(0111 helper owned by uid {owner}): expected the refusal to say {expected:?} \
                 | received: {message}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_helper_is_accepted_only_when_the_system_owns_it_and_others_cannot_write() {
        let path = Path::new("/usr/lib/chaveiro/chaveiro-prompt");
        for (uid, mode, accepted) in [
            (0, 0o100_711, true),
            (0, 0o100_111, true),
            (0, 0o100_755, true),
            (0, 0o100_712, false),
            (0, 0o100_721, false),
            (0, 0o100_777, false),
            (1000, 0o100_711, false),
            (1000, 0o100_111, false),
        ] {
            let result = unreadable_helper_refusal(path, uid, mode, 0);
            assert_eq!(
                result.is_ok(),
                accepted,
                "(uid {uid}, mode {:04o}): expected accepted = {accepted} | received: {result:?}",
                mode & 0o7777
            );
        }
    }

    /// The real thing, for a machine set up for it: a file owned by root that the user can
    /// run and not read, named by `CHAVEIRO_TEST_ROOT_OWNED_HELPER`. It must be an
    /// executable that exits with status 0 when started with `-c "exit 0"`, as a copy of
    /// `/bin/sh` does. Not run without it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_helper_owned_by_root_and_unreadable_is_held_by_a_reference_and_starts() {
        use crate::process::ChildRequest;

        let Some(path) = std::env::var_os("CHAVEIRO_TEST_ROOT_OWNED_HELPER").map(PathBuf::from)
        else {
            return;
        };
        let helper = open_helper(&path).unwrap();
        assert!(
            !helper.fingerprint().content_was_read(),
            "(root-owned unreadable helper {}): expected no content to have been read",
            path.display()
        );
        let status = ChildRequest::new(&path)
            .args(["-c", "exit 0"])
            .executing_file(helper.into_file())
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert!(status.success(), "(root-owned unreadable helper): expected exit 0 | {status}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_helper_is_held_by_a_reference_and_still_starts_after_a_rename() {
        use crate::process::ChildRequest;

        let sandbox = Sandbox::new("unreadable-start");
        let Some(path) = unreadable_shell(&sandbox, "helper") else { return };
        let helper = open_helper_owned_by(&path, owner_of(&path)).unwrap();
        let recorded = *helper.fingerprint();
        let file = helper.into_file();

        // A new file, one that fails when run, takes the path.
        let replacement = sandbox.file("replacement", b"not a program");
        fs::rename(&replacement, &path).unwrap();

        // The reference answers for the recorded file, with no content to read.
        assert!(!recorded.content_was_read());
        let through_descriptor = inspect_open_helper(&path, &file, false).unwrap();
        assert_eq!(
            recorded.differences(&through_descriptor),
            Vec::<&str>::new(),
            "(reference to a 0111 helper after a rename): expected the recorded file"
        );

        let status = ChildRequest::new(&path)
            .args(["-c", "exit 0"])
            .executing_file(file)
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert!(
            status.success(),
            "(0111 helper started from its reference): expected the recorded program to run \
             | received: {status}"
        );
    }
}
