// SPDX-License-Identifier: GPL-3.0-or-later

//! A second handle to standard input, read without the buffer of `std::io::stdin()`.
//!
//! `std::io::stdin()` reads through one buffer for the whole process that nothing wipes.
//! [`StandardInput`] reads the same input from a copy of its handle, and keeps no more than
//! one console read in a buffer of its own, which is wiped.
//!
//! A pipe or a file is read as bytes. A Windows console is read as UTF-16 with
//! `ReadConsoleW` and decoded to UTF-8, as `std::io::stdin()` does: the bytes `ReadFile`
//! returns from a console are in its input code page, so a non-ASCII character typed there
//! would become other bytes.

use std::fs::File;
use std::io::{self, Read};

#[cfg(windows)]
mod windows;

/// Standard input, read from a handle of its own. Dropping it closes that handle only.
#[derive(Debug)]
pub struct StandardInput {
    source: Source,
}

#[derive(Debug)]
enum Source {
    /// A pipe, a file, or a terminal on Unix: read as bytes, without a buffer.
    Bytes(File),
    /// A Windows console: read as UTF-16 and handed out as UTF-8.
    #[cfg(windows)]
    Console(windows::ConsoleText<windows::ConsoleInput>),
}

impl StandardInput {
    /// Copies the handle of the process's standard input.
    ///
    /// # Errors
    /// The process has no standard input, or the system would not copy its handle.
    pub fn open() -> io::Result<Self> {
        #[cfg(unix)]
        let file = {
            use std::os::fd::AsFd;
            File::from(io::stdin().as_fd().try_clone_to_owned()?)
        };
        #[cfg(windows)]
        let file = {
            use std::os::windows::io::AsHandle;
            let file = File::from(io::stdin().as_handle().try_clone_to_owned()?);
            if windows::is_console(&file) {
                let console = windows::ConsoleText::new(windows::ConsoleInput::new(file));
                return Ok(Self { source: Source::Console(console) });
            }
            file
        };
        Ok(Self { source: Source::Bytes(file) })
    }
}

impl Read for StandardInput {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match &mut self.source {
            Source::Bytes(file) => file.read(buffer),
            #[cfg(windows)]
            Source::Console(console) => console.read(buffer),
        }
    }
}
