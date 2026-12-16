// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux: starting a program from an open file with `execveat(fd, "", ..., AT_EMPTY_PATH)`.
//!
//! The kernel runs what the descriptor refers to, not what a path names now, so a program
//! that was checked through the descriptor cannot be swapped for another between the
//! check and the start.

#![allow(unsafe_code)]

use std::ffi::{CString, OsStr, OsString, c_char};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

/// What the child runs `execveat` with. Built before the fork, so the closure that runs in
/// the child between the fork and the start allocates nothing.
struct ExecveatCall {
    descriptor: File,
    /// The strings the two vectors below point into. Never read: they keep the text alive
    /// where the pointers can see it.
    _argument_text: Vec<CString>,
    _environment_text: Vec<CString>,
    arguments: Vec<*const c_char>,
    environment: Vec<*const c_char>,
}

// SAFETY: the pointers point into the two `_text` vectors, whose strings this value owns and
// never changes, so they stay valid wherever the value goes, and nothing writes through them.
unsafe impl Send for ExecveatCall {}
// SAFETY: as above: the value is read, never written, after it is built.
unsafe impl Sync for ExecveatCall {}

impl ExecveatCall {
    fn new(
        file: &File,
        argument_zero: &OsStr,
        arguments: &[OsString],
        inherited: &[(OsString, OsString)],
        environment: &[(OsString, OsString)],
    ) -> io::Result<Self> {
        // `try_clone` makes a descriptor above 2, so the standard streams that `Command`
        // puts on 0, 1 and 2 before the start cannot replace it. It is close-on-exec: the
        // program does not keep it.
        let descriptor = file.try_clone()?;
        let mut argument_text = vec![c_string(argument_zero)?];
        for argument in arguments {
            argument_text.push(c_string(argument)?);
        }
        let mut environment_text = Vec::new();
        for (name, value) in environment_of_the_child(inherited, environment) {
            let mut assignment = name;
            assignment.push("=");
            assignment.push(value);
            environment_text.push(c_string(&assignment)?);
        }
        let pointers = |strings: &[CString]| {
            strings
                .iter()
                .map(|string| string.as_ptr())
                .chain(std::iter::once(std::ptr::null()))
                .collect::<Vec<_>>()
        };
        Ok(Self {
            arguments: pointers(&argument_text),
            environment: pointers(&environment_text),
            _argument_text: argument_text,
            _environment_text: environment_text,
            descriptor,
        })
    }

    /// Starts the program. Returns only when the kernel refused.
    fn run(&self) -> io::Error {
        // SAFETY: the descriptor is open, the path is an empty C string, and both vectors
        // end with a null pointer and point at text this value owns.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                self.descriptor.as_raw_fd(),
                c"".as_ptr(),
                self.arguments.as_ptr(),
                self.environment.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
        io::Error::last_os_error()
    }
}

/// `inherited`, the variables of this process the child keeps, with `changes` applied,
/// which is what `Command` gives a child it set variables on.
fn environment_of_the_child(
    inherited: &[(OsString, OsString)],
    changes: &[(OsString, OsString)],
) -> Vec<(OsString, OsString)> {
    let mut environment: Vec<(OsString, OsString)> = inherited
        .iter()
        .filter(|(name, _)| !changes.iter().any(|(changed, _)| changed == name))
        .cloned()
        .collect();
    environment.extend(changes.iter().cloned());
    environment
}

fn c_string(text: &OsStr) -> io::Result<CString> {
    CString::new(text.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("(argument {text:?}): expected text without a NUL byte | received: one"),
        )
    })
}

/// Whether `file` starts with `#!`, read at offset 0 so the file position stays where it is.
/// A file open without read access (`O_PATH`) cannot be read and counts as not a script.
fn starts_with_shebang(file: &File) -> bool {
    let mut start = [0_u8; 2];
    matches!(file.read_exact_at(&mut start, 0), Ok(())) && &start == b"#!"
}

/// The error for a start from `file` that the kernel refused with `error`, naming what was
/// being started. Only `ENOENT` on a file that starts with `#!` gets the script hint: the
/// kernel then looks for the interpreter's path `/dev/fd/N`, which the child does not have.
/// Any other failure (`ETXTBSY` while a writer holds the file, `EACCES`, `ENOMEM`) is
/// reported as it is, since the hint would send the reader after the wrong cause.
pub(super) fn explain_refusal(error: io::Error, file: &File, program: &Path) -> io::Error {
    let is_script_not_found =
        error.raw_os_error() == Some(libc::ENOENT) && starts_with_shebang(file);
    refusal_message(error, program, is_script_not_found)
}

/// [`explain_refusal`] once it is known whether the failure is that of a script.
fn refusal_message(error: io::Error, program: &Path, is_script_not_found: bool) -> io::Error {
    let hint =
        if is_script_not_found { " (a script cannot be started from a descriptor)" } else { "" };
    io::Error::new(
        error.kind(),
        format!(
            "(execveat {}): expected the kernel to start the open file | received: {error}{hint}",
            program.display()
        ),
    )
}

/// Makes `command` start `file` instead of the program it names, with `argument_zero` as
/// the program's own name, `arguments` after it, and `inherited` with `environment` applied
/// as its whole environment.
pub(super) fn execute_from(
    command: &mut Command,
    file: &File,
    argument_zero: &OsStr,
    arguments: &[OsString],
    inherited: &[(OsString, OsString)],
    environment: &[(OsString, OsString)],
) -> io::Result<()> {
    let call = ExecveatCall::new(file, argument_zero, arguments, inherited, environment)?;
    // SAFETY: the closure runs in the forked child and only calls `execveat`, which is
    // async-signal-safe, on what was built before the fork. It returns only to report that
    // the kernel refused.
    unsafe {
        command.pre_exec(move || Err(call.run()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    const SCRIPT_HINT: &str = "a script cannot be started from a descriptor";

    fn message_of(errno: i32, is_script_not_found: bool) -> String {
        refusal_message(
            io::Error::from_raw_os_error(errno),
            Path::new("/x/helper"),
            is_script_not_found,
        )
        .to_string()
    }

    #[test]
    fn the_script_hint_goes_with_a_script_that_was_not_found() {
        let message = message_of(libc::ENOENT, true);
        assert!(
            message.starts_with("(execveat /x/helper)") && message.contains(SCRIPT_HINT),
            "(ENOENT on a script): expected the hint | received: {message}"
        );
    }

    #[test]
    fn another_errno_is_reported_as_it_is() {
        for errno in [libc::ETXTBSY, libc::EACCES, libc::ENOMEM, libc::ENOENT] {
            let message = message_of(errno, false);
            let os_message = io::Error::from_raw_os_error(errno).to_string();
            assert!(
                message.ends_with(&os_message) && !message.contains(SCRIPT_HINT),
                "(errno {errno} without a script): expected `{os_message}` and no hint | received: {message}"
            );
        }
    }

    #[test]
    fn only_enoent_on_a_shebang_file_counts_as_a_script_not_found() {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-test-descriptor-shebang-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let write = |name: &str, content: &[u8]| {
            let path = directory.join(name);
            File::create(&path).unwrap().write_all(content).unwrap();
            File::open(path).unwrap()
        };
        let script = write("script", b"#!/bin/sh\n");
        let elf = write("elf", b"\x7fELF");
        let short = write("short", b"#");
        let program = Path::new("/x/helper");
        let hinted = |error: io::Error, file: &File| {
            explain_refusal(error, file, program).to_string().contains(SCRIPT_HINT)
        };

        assert!(hinted(io::Error::from_raw_os_error(libc::ENOENT), &script), "(script, ENOENT)");
        assert!(!hinted(io::Error::from_raw_os_error(libc::ETXTBSY), &script), "(script, ETXTBSY)");
        assert!(!hinted(io::Error::from_raw_os_error(libc::ENOENT), &elf), "(ELF, ENOENT)");
        assert!(!hinted(io::Error::from_raw_os_error(libc::ENOENT), &short), "(one byte, ENOENT)");
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
