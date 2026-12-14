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
use std::os::unix::process::CommandExt;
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
