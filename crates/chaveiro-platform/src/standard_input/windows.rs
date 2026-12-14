// SPDX-License-Identifier: GPL-3.0-or-later

//! Standard input that is a console, read as UTF-16 and handed out as UTF-8.
//!
//! The console edits a line and hands it over when Enter is pressed, so a read returns one
//! line at most, with its `\r\n`, and a longer line over several reads. A reader therefore
//! never takes text past the line it asked for: the next line stays in the console for the
//! next reader. Only a console without line input, which also has no echo or editing,
//! could hand over more than a line at once; that rest stays in the wiped buffer of the
//! reader that took it, and is lost with it.

#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::{ERROR_OPERATION_ABORTED, SetLastError};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, CONSOLE_READCONSOLE_CONTROL, GetConsoleMode, ReadConsoleW,
};
use zeroize::{Zeroize, Zeroizing};

/// UTF-16 units asked of the console at a time.
const READ_UNITS: usize = 256;

/// Ctrl+Z, which ends console input as Ctrl+D ends a Unix terminal's.
const CTRL_Z: u16 = 0x1A;

/// Whether `file` is a console input handle: `GetConsoleMode` accepts only those, which is
/// how std tells a console from a pipe or a file.
pub(super) fn is_console(file: &File) -> bool {
    let mut mode: CONSOLE_MODE = 0;
    // SAFETY: the handle is open for the life of `file`; `mode` is writable.
    unsafe { GetConsoleMode(file.as_raw_handle(), &raw mut mode) != 0 }
}

/// Where [`ConsoleText`] reads UTF-16 from. [`ConsoleInput`] is the real console.
pub(super) trait ConsoleUnits {
    /// Reads UTF-16 units into `units`; returns how many. 0 is the end of input.
    fn read_units(&mut self, units: &mut [u16]) -> io::Result<usize>;
}

/// A console input handle, read with `ReadConsoleW`.
#[derive(Debug)]
pub(super) struct ConsoleInput {
    handle: File,
}

impl ConsoleInput {
    pub(super) fn new(handle: File) -> Self {
        Self { handle }
    }
}

impl ConsoleUnits for ConsoleInput {
    fn read_units(&mut self, units: &mut [u16]) -> io::Result<usize> {
        // As std does: the read also returns when Ctrl+Z is typed, not only at Enter.
        let control = CONSOLE_READCONSOLE_CONTROL {
            nLength: u32::try_from(size_of::<CONSOLE_READCONSOLE_CONTROL>()).unwrap_or(0),
            nInitialChars: 0,
            dwCtrlWakeupMask: 1 << CTRL_Z,
            dwControlKeyState: 0,
        };
        let count = u32::try_from(units.len()).unwrap_or(u32::MAX);
        loop {
            let mut read = 0_u32;
            // SAFETY: plain call; the error read below must be this read's.
            unsafe { SetLastError(0) };
            // SAFETY: the handle is the open console input; `units` has room for `count`
            // units, `read` is writable, and `control` lives through the call.
            let ok = unsafe {
                ReadConsoleW(
                    self.handle.as_raw_handle(),
                    units.as_mut_ptr().cast(),
                    count,
                    &raw mut read,
                    &raw const control,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            // Ctrl+C and Ctrl+Break end the read with nothing and this error, but succeed;
            // std reads again, and so does this.
            if read == 0
                && io::Error::last_os_error().raw_os_error()
                    == Some(ERROR_OPERATION_ABORTED.cast_signed())
            {
                continue;
            }
            return Ok(usize::try_from(read).unwrap_or(0).min(units.len()));
        }
    }
}

/// Text from a console as UTF-8, decoded one console read at a time into a buffer that
/// never grows and is wiped.
pub(super) struct ConsoleText<C> {
    console: C,
    /// The UTF-8 of the last console read; `handed_out` bytes of it were read already.
    pending: Zeroizing<Vec<u8>>,
    handed_out: usize,
    /// The first half of a character whose second half the next read brings.
    high_surrogate: Option<u16>,
    /// UTF-16 units received so far, to name the position of one that is not text.
    units_received: usize,
}

impl<C> std::fmt::Debug for ConsoleText<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // What it holds is a secret.
        f.write_str("ConsoleText")
    }
}

impl<C: ConsoleUnits> ConsoleText<C> {
    pub(super) fn new(console: C) -> Self {
        Self {
            console,
            // Each unit, with one carried over, takes 3 bytes of UTF-8 at most.
            pending: Zeroizing::new(Vec::with_capacity((READ_UNITS + 1) * 3)),
            handed_out: 0,
            high_surrogate: None,
            units_received: 0,
        }
    }

    /// Reads the console once and decodes what it brings into `pending`. `false` at the
    /// end of input.
    fn decode_next_read(&mut self) -> io::Result<bool> {
        // Wiped when it goes out of scope.
        let mut read_buffer = Zeroizing::new([0_u16; READ_UNITS]);
        let read = self.console.read_units(read_buffer.as_mut_slice())?;
        let mut units = read_buffer.get(..read).unwrap_or_default();
        // As std does, a read that Ctrl+Z ended drops it, and is the end of input when
        // nothing came before it.
        if let Some((&CTRL_Z, before)) = units.split_last() {
            units = before;
        }
        let decoded = if units.is_empty() {
            match self.high_surrogate.take() {
                Some(_) => Err(not_text(self.units_received)),
                None => Ok(false),
            }
        } else {
            decode_console_units(
                units,
                &mut self.high_surrogate,
                &mut self.units_received,
                &mut self.pending,
            )
            .map(|()| true)
        };
        if decoded.is_err() {
            self.pending.zeroize();
        }
        decoded
    }
}

impl<C: ConsoleUnits> Read for ConsoleText<C> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // A read may bring only the first half of a character, and so nothing yet.
        while self.handed_out == self.pending.len() {
            // Wipes the bytes handed out, keeping the allocation.
            self.pending.zeroize();
            self.handed_out = 0;
            if !self.decode_next_read()? {
                return Ok(0);
            }
        }
        let rest = self.pending.get(self.handed_out..).unwrap_or_default();
        let length = rest.len().min(buffer.len());
        if let (Some(target), Some(source)) = (buffer.get_mut(..length), rest.get(..length)) {
            target.copy_from_slice(source);
        }
        self.handed_out += length;
        Ok(length)
    }
}

/// The error for the UTF-16 unit at `position` (from 1) that is half a character without
/// its other half. It names where, never the value: the text is a secret.
fn not_text(position: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "(console input): expected UTF-16 text | received: half a character at unit \
             {position}"
        ),
    )
}

/// Decodes `units` from the console onto the end of `pending` as UTF-8. A first half of a
/// character at the end waits in `high_surrogate` for the read that brings the second.
/// `units_received` counts the units so far, to name the position of a half character
/// without its other half, which is an error.
fn decode_console_units(
    units: &[u16],
    high_surrogate: &mut Option<u16>,
    units_received: &mut usize,
    pending: &mut Vec<u8>,
) -> io::Result<()> {
    let carried = high_surrogate.take();
    let mut position = *units_received + 1 - usize::from(carried.is_some());
    *units_received += units.len();
    let mut all = Zeroizing::new(Vec::with_capacity(units.len() + 1));
    all.extend(carried);
    all.extend_from_slice(units);
    if let Some(&last) = all.last()
        && (0xD800..0xDC00).contains(&last)
    {
        *high_surrogate = all.pop();
    }
    let mut encoded = Zeroizing::new([0_u8; 4]);
    for character in char::decode_utf16(all.iter().copied()) {
        let character = character.map_err(|_| not_text(position))?;
        pending.extend_from_slice(character.encode_utf8(encoded.as_mut_slice()).as_bytes());
        position += character.len_utf16();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fs::OpenOptions;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    use windows_sys::Win32::System::Console::{STD_INPUT_HANDLE, SetStdHandle};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use super::super::StandardInput;
    use super::*;
    use crate::win32::type_on_console;

    /// A console that hands out prepared reads of UTF-16 units, then the end of input.
    #[derive(Debug, Default)]
    struct ScriptedConsole {
        reads: VecDeque<Vec<u16>>,
        reads_taken: usize,
    }

    impl ScriptedConsole {
        fn typing(reads: &[&[u16]]) -> ConsoleText<Self> {
            ConsoleText::new(Self {
                reads: reads.iter().map(|read| read.to_vec()).collect(),
                reads_taken: 0,
            })
        }
    }

    impl ConsoleUnits for ScriptedConsole {
        fn read_units(&mut self, units: &mut [u16]) -> io::Result<usize> {
            let Some(read) = self.reads.pop_front() else { return Ok(0) };
            self.reads_taken += 1;
            let target = units.get_mut(..read.len()).unwrap_or_else(|| {
                panic!(
                    "(scripted read): expected at most {READ_UNITS} units | received: {}",
                    read.len()
                )
            });
            target.copy_from_slice(&read);
            Ok(read.len())
        }
    }

    fn utf16(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// One line from `source`, a byte at a time as the secret readers take it, with its
    /// line end. Empty at the end of input.
    fn read_line_bytes(source: &mut impl Read) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        let mut byte = [0_u8; 1];
        while source.read(&mut byte)? == 1 {
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        Ok(line)
    }

    fn read_line_text(source: &mut impl Read) -> String {
        String::from_utf8(read_line_bytes(source).unwrap()).unwrap()
    }

    #[test]
    fn a_non_ascii_line_split_mid_character_is_decoded_whole() {
        let line = utf16("pão-çé€𝄞\r\n");
        // U+1D11E is the last two units before "\r\n": the first read ends between them.
        let split = line.len() - 3;
        let mut text =
            ScriptedConsole::typing(&[&line[..split], &line[split..], &utf16("segunda\r\n")]);

        assert_eq!(read_line_text(&mut text), "pão-çé€𝄞\r\n");
        assert_eq!(
            text.console.reads_taken, 2,
            "(console reads for the first line): expected 2, none past its end"
        );
        assert_eq!(read_line_text(&mut text), "segunda\r\n");
        assert_eq!(read_line_text(&mut text), "", "(after the input): expected nothing");
    }

    #[test]
    fn ctrl_z_alone_ends_the_input_and_after_text_only_ends_the_read() {
        let mut text = ScriptedConsole::typing(&[&[CTRL_Z], &utf16("never read\r\n")]);
        assert_eq!(read_line_text(&mut text), "");
        assert_eq!(text.console.reads_taken, 1);

        // As std: the text before it is handed out, and the line goes on in the next read.
        let mut text = ScriptedConsole::typing(&[&utf16("abc\u{1a}"), &utf16("def\r\n")]);
        assert_eq!(read_line_text(&mut text), "abcdef\r\n");
    }

    #[test]
    fn an_empty_buffer_reads_nothing_from_the_console() {
        let mut text = ScriptedConsole::typing(&[&utf16("x\r\n")]);
        assert_eq!(text.read(&mut []).unwrap(), 0);
        assert_eq!(text.console.reads_taken, 0);
    }

    #[test]
    fn half_a_character_is_an_error_naming_its_position_not_its_value() {
        // A second half with no first one, third unit of the input.
        let mut text = ScriptedConsole::typing(&[&[u16::from(b'a'), u16::from(b'b'), 0xDD1E]]);
        let error = read_line_bytes(&mut text).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "(console input): expected UTF-16 text | received: half a character at unit 3"
        );

        // A first half, fourth unit, whose next read does not bring the second.
        let mut text = ScriptedConsole::typing(&[&utf16("pão"), &[0xD834], &utf16("x\r\n")]);
        let error = read_line_bytes(&mut text).unwrap_err();
        assert!(error.to_string().ends_with("at unit 4"), "received: {error}");
        assert!(text.pending.is_empty(), "(after the error): expected the decoded text wiped");

        // A first half the input ends after.
        let mut text = ScriptedConsole::typing(&[&utf16("ab"), &[0xD834], &[CTRL_Z]]);
        let error = read_line_bytes(&mut text).unwrap_err();
        assert!(error.to_string().ends_with("at unit 3"), "received: {error}");
    }

    /// Set in a child of the test binary, which gets a console without a window of its own.
    const CONSOLE_CHILD_VARIABLE: &str = "CHAVEIRO_TEST_CONSOLE_STANDARD_INPUT";

    /// What the console child runs: text typed on its console, read from standard input.
    /// In the parent it does nothing.
    #[test]
    fn console_standard_input_child() {
        if std::env::var_os(CONSOLE_CHILD_VARIABLE).is_none() {
            return;
        }
        let console = OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")
            .expect("(CONIN$): expected the console of this child");
        // SAFETY: the handle stays open in `console` until the child ends.
        let set = unsafe { SetStdHandle(STD_INPUT_HANDLE, console.as_raw_handle()) };
        assert_ne!(set, 0, "(SetStdHandle): received: {}", io::Error::last_os_error());
        type_on_console(&console, "pão-çé€𝄞\rnext line\r");

        let first = read_line_bytes(&mut StandardInput::open().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&first),
            "pão-çé€𝄞\r\n",
            "(first console line): expected the text typed, as UTF-8"
        );
        // A new handle finds the second line: the first reader took nothing past its own.
        let second = read_line_bytes(&mut StandardInput::open().unwrap()).unwrap();
        assert_eq!(String::from_utf8_lossy(&second), "next line\r\n");

        type_on_console(&console, "\u{1a}");
        let rest = read_line_bytes(&mut StandardInput::open().unwrap()).unwrap();
        assert_eq!(rest, b"", "(after Ctrl+Z): expected the end of input");
    }

    #[test]
    fn a_line_typed_on_a_console_is_read_as_utf8() {
        // CREATE_NO_WINDOW gives the child a console of its own that shows no window, so
        // nobody's typing is mixed in and nothing appears on a desktop.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "standard_input::windows::tests::console_standard_input_child",
                "--nocapture",
            ])
            .env(CONSOLE_CHILD_VARIABLE, "1")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "(console child): expected 1 test passed | received: {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
