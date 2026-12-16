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
    start: StartOfFile,
}

/// How a file begins, which says who loads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StartOfFile {
    /// Starts with `#!`.
    is_script: bool,
    /// An ELF executable of the machine this build runs on (see [`is_native_elf`]), or not
    /// read at all (a bare reference to a file the user cannot read), which is taken for a
    /// program of the system's own.
    is_native_elf: bool,
}

impl OpenHelper {
    /// Whether the file starts with `#!`. The kernel starts such a file through its
    /// interpreter, which opens it by a path, so it cannot be started from a descriptor
    /// ([`ChildRequest::executing_file`](crate::process::ChildRequest::executing_file)).
    #[must_use]
    pub const fn is_script(&self) -> bool {
        self.start.is_script
    }

    /// Whether the kernel loads the file itself: an ELF executable built for this machine
    /// (or a 32-bit one it runs as well, such as i386 on x86-64), or a bare reference to a
    /// file the user cannot read, which is taken for a program of the system's own. Any
    /// other file that is not a script is started, if it runs at all, through a
    /// `binfmt_misc` interpreter: a Windows `.exe`, or an ELF file for another
    /// architecture that `qemu-user` runs. The interpreter opens the file by the path the
    /// kernel gives it. From a descriptor that path is `/dev/fd/N`, which is gone once the
    /// program has started, so such a file cannot be started from a descriptor either,
    /// unless the registration has the `O` flag.
    #[must_use]
    pub const fn is_native_elf(&self) -> bool {
        self.start.is_native_elf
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
    let (fingerprint, start) = read_fingerprint(path, &file)?;
    Ok(OpenHelper { file, fingerprint, start })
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

/// The fingerprint of `file`, read from its start, and how it starts. `path` is only for
/// the messages.
fn read_fingerprint(path: &Path, file: &File) -> io::Result<(HelperFingerprint, StartOfFile)> {
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    let before = FileStamp::of(file, &metadata);
    let (sha256, start) = hash_content(file)?;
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
    Ok((HelperFingerprint { stamp: after, sha256: Some(sha256) }, start))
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
    // system's own, not a wrapper script someone put together, and one the kernel loads.
    Ok(OpenHelper {
        file,
        fingerprint: HelperFingerprint { stamp, sha256: None },
        start: StartOfFile { is_script: false, is_native_elf: true },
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

/// The first bytes of an ELF executable.
const ELF_MAGIC: &[u8] = b"\x7fELF";

/// Bytes of the ELF header that say what the file is for: `e_ident` through `e_machine`.
const ELF_HEADER_LENGTH: usize = 20;
/// Where `EI_CLASS` (32 or 64 bit) and `EI_DATA` (byte order) are in `e_ident`.
const ELF_CLASS_OFFSET: usize = 4;
const ELF_DATA_OFFSET: usize = 5;
/// Where `e_machine` is in the header.
const ELF_MACHINE_OFFSET: usize = 18;
const ELF_DATA_LITTLE: u8 = 1;
const ELF_DATA_BIG: u8 = 2;

// The classes and machines below are each used by the architectures whose table lists them.
#[allow(dead_code, reason = "used by the table of some architectures only")]
const ELF_CLASS_32: u8 = 1;
#[allow(dead_code, reason = "used by the table of some architectures only")]
const ELF_CLASS_64: u8 = 2;
/// `e_machine` values.
#[allow(dead_code, reason = "used by the table of some architectures only")]
const EM_386: u16 = 3;
#[allow(dead_code, reason = "used by the table of some architectures only")]
const EM_ARM: u16 = 40;
#[allow(dead_code, reason = "used by the table of some architectures only")]
const EM_X86_64: u16 = 62;
#[allow(dead_code, reason = "used by the table of some architectures only")]
const EM_AARCH64: u16 = 183;
#[allow(dead_code, reason = "used by the table of some architectures only")]
const EM_RISCV: u16 = 243;

/// The `(class, e_machine)` pairs the kernel of a build for this architecture loads itself:
/// its own, and the 32-bit ones it runs next to it where the kernel has the compat layer.
/// An ELF file of another pair runs only through an emulator that `binfmt_misc` names, and
/// a pair the kernel does not support fails the same whether it is started from a
/// descriptor or by its path, so listing one it lacks costs nothing.
#[cfg(target_arch = "x86_64")]
const KERNEL_LOADED_ELF: &[(u8, u16)] = &[(ELF_CLASS_64, EM_X86_64), (ELF_CLASS_32, EM_386)];
#[cfg(target_arch = "x86")]
const KERNEL_LOADED_ELF: &[(u8, u16)] = &[(ELF_CLASS_32, EM_386)];
#[cfg(target_arch = "aarch64")]
const KERNEL_LOADED_ELF: &[(u8, u16)] = &[(ELF_CLASS_64, EM_AARCH64), (ELF_CLASS_32, EM_ARM)];
#[cfg(target_arch = "arm")]
const KERNEL_LOADED_ELF: &[(u8, u16)] = &[(ELF_CLASS_32, EM_ARM)];
#[cfg(target_arch = "riscv64")]
const KERNEL_LOADED_ELF: &[(u8, u16)] = &[(ELF_CLASS_64, EM_RISCV)];
/// An architecture that is not listed: no file is taken for one the kernel loads, so it is
/// started by its path.
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64"
)))]
const KERNEL_LOADED_ELF: &[(u8, u16)] = &[];

/// The byte order of the machine this build runs on, as `EI_DATA` writes it.
const NATIVE_ELF_DATA: u8 =
    if cfg!(target_endian = "little") { ELF_DATA_LITTLE } else { ELF_DATA_BIG };

/// Whether `start`, the first bytes of a file, is the header of an ELF executable that the
/// kernel of this machine loads itself. A header cut short, an unlisted class and machine,
/// or the other byte order is not.
fn is_native_elf(start: &[u8]) -> bool {
    is_elf_loaded_by_the_kernel(start, KERNEL_LOADED_ELF, NATIVE_ELF_DATA)
}

/// [`is_native_elf`] for a machine that loads `loaded` (`(class, e_machine)`) in the byte
/// order `native_data`.
fn is_elf_loaded_by_the_kernel(start: &[u8], loaded: &[(u8, u16)], native_data: u8) -> bool {
    let Some(header) = start.get(..ELF_HEADER_LENGTH) else { return false };
    let (Some(&class), Some(&data), Some(machine)) = (
        header.get(ELF_CLASS_OFFSET),
        header.get(ELF_DATA_OFFSET),
        header
            .get(ELF_MACHINE_OFFSET..ELF_MACHINE_OFFSET + 2)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok()),
    ) else {
        return false;
    };
    if !header.starts_with(ELF_MAGIC) || data != native_data {
        return false;
    }
    // `e_machine` is in the byte order the header says, which is the native one here.
    let machine = if native_data == ELF_DATA_LITTLE {
        u16::from_le_bytes(machine)
    } else {
        u16::from_be_bytes(machine)
    };
    loaded.contains(&(class, machine))
}

/// The SHA-256 of `file` from its first byte, and how it starts.
fn hash_content(file: &File) -> io::Result<([u8; 32], StartOfFile)> {
    let mut hash = Sha256::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    let mut offset = 0_u64;
    let mut start = StartOfFile { is_script: false, is_native_elf: false };
    loop {
        match read_at(file, &mut chunk, offset) {
            Ok(0) => break,
            Ok(read) => {
                let read = chunk.get(..read).unwrap_or_default();
                if offset == 0 {
                    start = StartOfFile {
                        is_script: read.starts_with(b"#!"),
                        is_native_elf: is_native_elf(read),
                    };
                }
                hash.update(read);
                offset += read.len() as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok((hash.finalize().into(), start))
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

    /// The start of an ELF file of `class`, byte order `data` and `e_machine`, then some
    /// bytes of what follows.
    fn elf_header(class: u8, data: u8, machine: u16) -> Vec<u8> {
        let mut header = b"\x7fELF".to_vec();
        header.extend([class, data, 1, 0]);
        // The rest of `e_ident` and `e_type`, up to `e_machine`.
        header.resize(ELF_MACHINE_OFFSET, 0);
        header.extend(if data == ELF_DATA_BIG {
            machine.to_be_bytes()
        } else {
            machine.to_le_bytes()
        });
        header.extend(b"\x01\0\0\0 and the rest");
        header
    }

    /// An `e_machine` no kernel this crate builds for loads itself.
    const EM_MIPS: u16 = 8;

    #[test]
    fn only_a_native_elf_file_is_one_the_kernel_loads_itself() {
        let sandbox = Sandbox::new("elf");
        let script = sandbox.file("script", b"#!/bin/sh\nexit 0\n");
        // What binfmt_misc matches on a Windows program: the start of a PE file.
        let windows_program = sandbox.file("program.exe", b"MZ\x90\x00 and the rest");
        let empty = sandbox.file("empty", b"");
        let magic_only = sandbox.file("magic-only", b"\x7fELF and the rest");
        let foreign = sandbox.file("foreign", &elf_header(ELF_CLASS_64, NATIVE_ELF_DATA, EM_MIPS));
        let mut cases = vec![
            ("script".to_owned(), &script, false),
            ("MZ".to_owned(), &windows_program, false),
            ("empty".to_owned(), &empty, false),
            ("ELF magic and a header cut short".to_owned(), &magic_only, false),
            ("ELF of another architecture".to_owned(), &foreign, false),
        ];
        // Every pair the kernel of this build loads itself is native, the compat ones too.
        let native: Vec<_> = KERNEL_LOADED_ELF
            .iter()
            .map(|&(class, machine)| {
                let name = format!("native-{class}-{machine}");
                (name.clone(), sandbox.file(&name, &elf_header(class, NATIVE_ELF_DATA, machine)))
            })
            .collect();
        for (name, path) in &native {
            cases.push((name.clone(), path, true));
        }
        for (name, path, expected) in cases {
            let helper = open_helper(path).unwrap();
            assert_eq!(
                helper.is_native_elf(),
                expected,
                "({name} file {}): expected is_native_elf {expected}",
                path.display()
            );
        }
        assert!(
            !open_helper(&windows_program).unwrap().is_script(),
            "(`MZ` first): expected a program that is not a script"
        );
    }

    #[test]
    fn an_elf_header_is_loaded_by_the_kernel_only_for_a_pair_it_runs() {
        // An x86-64 kernel: its own pair and i386 beside it.
        let x86_64 = [(ELF_CLASS_64, EM_X86_64), (ELF_CLASS_32, EM_386)];
        // An aarch64 kernel: its own pair and 32-bit ARM beside it.
        let aarch64 = [(ELF_CLASS_64, EM_AARCH64), (ELF_CLASS_32, EM_ARM)];
        for (kernel, loaded, class, data, machine, expected) in [
            ("x86-64", &x86_64[..], ELF_CLASS_64, ELF_DATA_LITTLE, EM_X86_64, true),
            ("x86-64", &x86_64[..], ELF_CLASS_32, ELF_DATA_LITTLE, EM_386, true),
            // aarch64 on x86-64 (qemu-user through binfmt_misc).
            ("x86-64", &x86_64[..], ELF_CLASS_64, ELF_DATA_LITTLE, EM_AARCH64, false),
            // x32: the x86-64 machine in a 32-bit class is another ABI.
            ("x86-64", &x86_64[..], ELF_CLASS_32, ELF_DATA_LITTLE, EM_X86_64, false),
            ("x86-64", &x86_64[..], ELF_CLASS_64, ELF_DATA_BIG, EM_X86_64, false),
            ("aarch64", &aarch64[..], ELF_CLASS_64, ELF_DATA_LITTLE, EM_AARCH64, true),
            ("aarch64", &aarch64[..], ELF_CLASS_32, ELF_DATA_LITTLE, EM_ARM, true),
            // x86-64 on aarch64 (qemu-user the other way round).
            ("aarch64", &aarch64[..], ELF_CLASS_64, ELF_DATA_LITTLE, EM_X86_64, false),
            ("aarch64", &aarch64[..], ELF_CLASS_64, ELF_DATA_LITTLE, EM_RISCV, false),
        ] {
            let header = elf_header(class, data, machine);
            assert_eq!(
                is_elf_loaded_by_the_kernel(&header, loaded, ELF_DATA_LITTLE),
                expected,
                "({kernel} kernel, ELF class {class}, data {data}, e_machine {machine}): \
                 expected loaded by the kernel = {expected}"
            );
        }
        let complete = elf_header(ELF_CLASS_64, ELF_DATA_LITTLE, EM_X86_64);
        for length in [0, 4, ELF_HEADER_LENGTH - 1] {
            assert!(
                !is_elf_loaded_by_the_kernel(
                    complete.get(..length).unwrap(),
                    &x86_64,
                    ELF_DATA_LITTLE
                ),
                "(header of {length} bytes): expected a header cut short not to be taken"
            );
        }
        assert!(
            is_elf_loaded_by_the_kernel(&complete, &x86_64, ELF_DATA_LITTLE),
            "(complete x86-64 header): expected it to be taken"
        );
        // A big-endian kernel reads `e_machine` big-endian.
        let big_endian = [(ELF_CLASS_32, 8)];
        assert!(
            is_elf_loaded_by_the_kernel(
                &elf_header(ELF_CLASS_32, ELF_DATA_BIG, 8),
                &big_endian,
                ELF_DATA_BIG
            ),
            "(big-endian header on a big-endian kernel): expected it to be taken"
        );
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
        assert!(
            helper.is_native_elf() && !helper.is_script(),
            "(mode 0111, not readable): expected it to be taken for a program the kernel loads"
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
