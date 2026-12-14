// SPDX-License-Identifier: GPL-3.0-or-later

//! The console, `CONIN$` and `CONOUT$`, read and written as UTF-16 so that any
//! character typed or shown survives whatever code page the console uses.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_OPERATION_ABORTED, HANDLE};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, ReadConsoleW, SetConsoleMode, WriteConsoleW,
};
use windows_sys::Win32::System::IO::CancelIoEx;
use zeroize::Zeroizing;

use super::{ReadCanceller, TerminalDevice, read_cancelled};

/// UTF-16 units read from the console at a time.
const READ_UNITS: usize = 256;

/// The mode a read in progress changed, with the input handle it belongs to as a number,
/// for [`restore_saved_mode`] on another thread.
static SAVED_MODE: Mutex<Option<(usize, CONSOLE_MODE)>> = Mutex::new(None);

/// The console this process is attached to.
#[derive(Debug)]
pub struct ControllingTerminal {
    input: File,
    output: File,
    hidden: bool,
    /// Text decoded from the console that the caller's buffer had no room for yet.
    pending: Zeroizing<Vec<u8>>,
    /// The first half of a character whose second half the next read brings.
    high_surrogate: Option<u16>,
    /// Set by the last [`ReadCanceller`]; the next read fails instead of waiting.
    cancelled: Arc<AtomicBool>,
    /// True while a thread is in `ReadConsoleW` or about to enter it, so a canceller
    /// keeps cancelling until the read has seen it.
    reading: Arc<AtomicBool>,
}

/// How often, and how many times, a canceller asks the console to end a read that has
/// not noticed yet: a read may enter `ReadConsoleW` just after a cancel went out.
const CANCEL_RETRY_INTERVAL: Duration = Duration::from_millis(20);
const CANCEL_RETRIES: u32 = 100;

impl ControllingTerminal {
    /// Opens the console's input and output.
    ///
    /// # Errors
    ///
    /// The process has no console: it was started detached, as a service, or from a
    /// program without one.
    pub fn open() -> io::Result<Self> {
        let missing = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!("(CONIN$, CONOUT$): expected a console | received: {error}"),
            )
        };
        let input = OpenOptions::new().read(true).write(true).open("CONIN$").map_err(missing)?;
        let output = OpenOptions::new().read(true).write(true).open("CONOUT$").map_err(missing)?;
        // A handle that is not a console fails here rather than at the first read.
        console_mode(&input).map_err(missing)?;
        Ok(Self {
            input,
            output,
            hidden: false,
            pending: Zeroizing::new(Vec::with_capacity(READ_UNITS * 3 + 4)),
            high_surrogate: None,
            cancelled: Arc::new(AtomicBool::new(false)),
            reading: Arc::new(AtomicBool::new(false)),
        })
    }
}

fn console_mode(console: &File) -> io::Result<CONSOLE_MODE> {
    let mut mode: CONSOLE_MODE = 0;
    // SAFETY: the handle is open for the life of `console`; `mode` is writable.
    if unsafe { GetConsoleMode(console.as_raw_handle(), &raw mut mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mode)
}

fn set_console_mode(handle: HANDLE, mode: CONSOLE_MODE) -> io::Result<()> {
    // SAFETY: the caller passes a console input handle that is still open.
    if unsafe { SetConsoleMode(handle, mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Decodes `units` from the console onto the end of `pending` as UTF-8. A first half of
/// a character at the end waits in `high_surrogate` for the read that brings the second.
/// A half without its other half becomes U+FFFD.
fn decode_console_units(pending: &mut Vec<u8>, high_surrogate: &mut Option<u16>, units: &[u16]) {
    let mut all = Zeroizing::new(Vec::with_capacity(units.len() + 1));
    all.extend(high_surrogate.take());
    all.extend_from_slice(units);
    if let Some(&last) = all.last()
        && (0xD800..0xDC00).contains(&last)
    {
        *high_surrogate = all.pop();
    }
    let mut encoded = Zeroizing::new([0_u8; 4]);
    for character in char::decode_utf16(all.iter().copied()) {
        let character = character.unwrap_or(char::REPLACEMENT_CHARACTER);
        pending.extend_from_slice(character.encode_utf8(encoded.as_mut_slice()).as_bytes());
    }
}

impl TerminalDevice for ControllingTerminal {
    fn write_text(&mut self, text: &str) -> io::Result<()> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut rest = units.as_slice();
        while !rest.is_empty() {
            let mut written = 0_u32;
            let count = u32::try_from(rest.len()).unwrap_or(u32::MAX);
            // SAFETY: the handle is the open console output; `rest` holds `count` units
            // or more, and `written` is writable.
            let ok = unsafe {
                WriteConsoleW(
                    self.output.as_raw_handle(),
                    rest.as_ptr(),
                    count,
                    &raw mut written,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "(console output): expected it to take text | received: nothing written",
                ));
            }
            rest = rest.get(usize::try_from(written).unwrap_or(usize::MAX)..).unwrap_or_default();
        }
        Ok(())
    }

    fn hide_input(&mut self) -> io::Result<()> {
        let found = console_mode(&self.input)?;
        let handle = self.input.as_raw_handle();
        // Saved before the change, so a Ctrl+C arriving right after it finds it.
        *SAVED_MODE.lock().unwrap_or_else(PoisonError::into_inner) = Some((handle as usize, found));
        // Line input stays on: the console edits the line, and echo is only allowed with it.
        set_console_mode(handle, found & !ENABLE_ECHO_INPUT)?;
        self.hidden = true;
        Ok(())
    }

    fn restore_input(&mut self) -> io::Result<()> {
        if !self.hidden {
            return Ok(());
        }
        self.hidden = false;
        let saved = SAVED_MODE.lock().unwrap_or_else(PoisonError::into_inner).take();
        match saved {
            Some((handle, mode)) => set_console_mode(handle as HANDLE, mode),
            // A termination request restored it already.
            None => Ok(()),
        }
    }

    fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            let mut units = Zeroizing::new([0_u16; READ_UNITS]);
            let mut read = 0_u32;
            // Announced before the flag is checked: a canceller that sets the flag after
            // the check sees `reading` and cancels the call below.
            self.reading.store(true, Ordering::SeqCst);
            if self.cancelled.load(Ordering::SeqCst) {
                self.reading.store(false, Ordering::SeqCst);
                return Err(read_cancelled());
            }
            // SAFETY: the handle is the open console input; `units` has room for
            // READ_UNITS units and `read` is writable. No control structure is passed.
            let ok = unsafe {
                ReadConsoleW(
                    self.input.as_raw_handle(),
                    units.as_mut_ptr().cast(),
                    READ_UNITS as u32,
                    &raw mut read,
                    std::ptr::null(),
                )
            };
            self.reading.store(false, Ordering::SeqCst);
            if ok == 0 {
                let error = io::Error::last_os_error();
                if self.cancelled.load(Ordering::SeqCst)
                    || error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32)
                {
                    return Err(read_cancelled());
                }
                return Err(error);
            }
            if self.cancelled.load(Ordering::SeqCst) {
                // The line the cancel cut short is not an answer.
                return Err(read_cancelled());
            }
            let read = usize::try_from(read).unwrap_or(0).min(READ_UNITS);
            if read == 0 {
                return Ok(0);
            }
            decode_console_units(
                &mut self.pending,
                &mut self.high_surrogate,
                units.get(..read).unwrap_or_default(),
            );
        }
        let length = self.pending.len().min(buffer.len());
        if let (Some(target), Some(source)) = (buffer.get_mut(..length), self.pending.get(..length))
        {
            target.copy_from_slice(source);
        }
        // Moves the rest to the front within the same allocation, then wipes the tail.
        self.pending.copy_within(length.., 0);
        let kept = self.pending.len() - length;
        self.pending.iter_mut().skip(kept).for_each(|byte| *byte = 0);
        self.pending.truncate(kept);
        Ok(length)
    }

    fn read_canceller(&mut self) -> io::Result<ReadCanceller> {
        // A fresh pair, so a canceller of an earlier question cannot end this one.
        self.cancelled = Arc::new(AtomicBool::new(false));
        self.reading = Arc::new(AtomicBool::new(false));
        let (cancelled, reading) = (Arc::clone(&self.cancelled), Arc::clone(&self.reading));
        let handle = self.input.as_raw_handle() as usize;
        Ok(ReadCanceller::new(move || {
            cancelled.store(true, Ordering::SeqCst);
            for _ in 0..CANCEL_RETRIES {
                if !reading.load(Ordering::SeqCst) {
                    return;
                }
                // SAFETY: the handle belongs to the terminal whose read is waiting, which
                // keeps it open while `reading` is set. A null OVERLAPPED cancels every
                // pending read on it, synchronous ones included.
                unsafe { CancelIoEx(handle as HANDLE, std::ptr::null()) };
                thread::sleep(CANCEL_RETRY_INTERVAL);
            }
        }))
    }
}

impl Drop for ControllingTerminal {
    fn drop(&mut self) {
        // The handle closes with the file; a later restore must not reach whatever reuses
        // its value.
        let _ = self.restore_input();
    }
}

/// Puts back the mode a read in progress changed, if any.
pub(super) fn restore_saved_mode() {
    let saved = SAVED_MODE.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some((handle, mode)) = saved {
        let _ = set_console_mode(handle as HANDLE, mode);
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::Console::{
        AllocConsole, COORD, FreeConsole, ReadConsoleOutputCharacterW,
    };

    use super::super::{Echo, read_line};
    use super::*;
    use crate::win32::type_on_console;

    /// The first `length` characters of the console screen.
    fn screen_text(output: &File, length: usize) -> String {
        let mut characters = vec![0_u16; length];
        let mut read = 0_u32;
        // SAFETY: `characters` has room for `length` units, and `read` is writable.
        let ok = unsafe {
            ReadConsoleOutputCharacterW(
                output.as_raw_handle(),
                characters.as_mut_ptr(),
                u32::try_from(length).unwrap(),
                COORD { X: 0, Y: 0 },
                &raw mut read,
            )
        };
        assert_ne!(
            ok,
            0,
            "(ReadConsoleOutputCharacterW): received: {}",
            io::Error::last_os_error()
        );
        String::from_utf16_lossy(&characters[..usize::try_from(read).unwrap()])
    }

    // A console of its own, so that nobody's typing is mixed in: Windows opens a window
    // for it, which is why it does not run with the others.
    #[test]
    #[ignore = "opens a console window; run with `--run-ignored only` on a desktop"]
    fn a_passphrase_typed_on_a_console_is_read_without_echo() {
        // SAFETY: plain calls about this test process's console; the result that matters
        // is checked.
        unsafe { FreeConsole() };
        // SAFETY: as above.
        let allocated = unsafe { AllocConsole() };
        assert_ne!(allocated, 0, "(AllocConsole): received: {}", io::Error::last_os_error());
        let mut terminal = ControllingTerminal::open().unwrap();
        let before = console_mode(&terminal.input).unwrap();
        type_on_console(&terminal.input, "s3cret phrase\r");

        let line = read_line(&mut terminal, "Passphrase: ", Echo::Hidden).unwrap();

        assert_eq!(line.as_deref().map(String::as_str), Some("s3cret phrase"));
        let screen = screen_text(&terminal.output, 200);
        assert!(screen.starts_with("Passphrase: "), "received: {screen:?}");
        assert!(!screen.contains("s3cret"), "(screen): expected no echo | received: {screen:?}");
        assert_eq!(
            console_mode(&terminal.input).unwrap(),
            before,
            "(after the read): expected the mode back"
        );

        // A code is shown as it is typed.
        type_on_console(&terminal.input, "123456\r");
        let code = read_line(&mut terminal, "Code: ", Echo::Shown).unwrap();
        assert_eq!(code.as_deref().map(String::as_str), Some("123456"));
        assert!(screen_text(&terminal.output, 400).contains("Code: 123456"));
    }

    #[test]
    #[ignore = "opens a console window; run with `--run-ignored only` on a desktop"]
    fn a_cancelled_console_read_ends_with_the_mode_back() {
        // SAFETY: plain calls about this test process's console; the result that matters
        // is checked.
        unsafe { FreeConsole() };
        // SAFETY: as above.
        let allocated = unsafe { AllocConsole() };
        assert_ne!(allocated, 0, "(AllocConsole): received: {}", io::Error::last_os_error());
        let mut terminal = ControllingTerminal::open().unwrap();
        let before = console_mode(&terminal.input).unwrap();
        // Typed without Enter: ReadConsoleW is left waiting for the end of the line.
        type_on_console(&terminal.input, "half typ");
        let canceller = terminal.read_canceller().unwrap();
        let reader = thread::spawn(move || {
            let result = read_line(&mut terminal, "Passphrase: ", Echo::Hidden).map(|_| ());
            (result, console_mode(&terminal.input).unwrap())
        });
        thread::sleep(Duration::from_millis(300));
        canceller.cancel();

        let (result, after) = reader.join().unwrap();
        let error = result.unwrap_err();
        assert!(
            super::super::is_read_cancelled(&error),
            "(console read): expected a cancelled read | received: {error}"
        );
        assert_eq!(after, before, "(after the cancel): expected the mode back");
    }

    #[test]
    fn opening_the_console_names_what_is_missing() {
        match ControllingTerminal::open() {
            Ok(terminal) => assert!(!terminal.hidden),
            Err(error) => assert!(
                error.to_string().starts_with("(CONIN$, CONOUT$): expected a console"),
                "received: {error}"
            ),
        }
    }

    // Changes the mode of the console the tests run in, and puts it back. A test process
    // without a console has nothing to check.
    #[test]
    fn hiding_input_turns_console_echo_off_until_restored_or_terminated() {
        let Ok(mut terminal) = ControllingTerminal::open() else { return };
        let before = console_mode(&terminal.input).unwrap();
        if before & ENABLE_ECHO_INPUT == 0 {
            return;
        }

        terminal.hide_input().unwrap();
        assert_eq!(console_mode(&terminal.input).unwrap() & ENABLE_ECHO_INPUT, 0);
        terminal.restore_input().unwrap();
        assert_eq!(console_mode(&terminal.input).unwrap(), before);

        terminal.hide_input().unwrap();
        super::super::restore_after_termination();
        assert_eq!(
            console_mode(&terminal.input).unwrap(),
            before,
            "(after a termination): expected the mode back"
        );
    }

    #[test]
    fn a_character_split_across_two_reads_is_decoded_whole() {
        let (mut pending, mut high_surrogate) = (Vec::new(), None);
        // U+1F511, a key, is two UTF-16 units.
        decode_console_units(&mut pending, &mut high_surrogate, &[u16::from(b'k'), 0xD83D]);
        assert_eq!(pending, b"k");
        decode_console_units(&mut pending, &mut high_surrogate, &[0xDD11, u16::from(b'\n')]);
        assert_eq!(std::str::from_utf8(&pending).unwrap(), "k\u{1F511}\n");
        assert_eq!(high_surrogate, None);

        // A second half with no first one is not a character.
        decode_console_units(&mut pending, &mut high_surrogate, &[0xDD11]);
        assert!(std::str::from_utf8(&pending).unwrap().ends_with('\u{FFFD}'));
    }
}
