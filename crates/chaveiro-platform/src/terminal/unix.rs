// SPDX-License-Identifier: GPL-3.0-or-later

//! The controlling terminal, `/dev/tty`, with echo switched through `termios`.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, PipeReader, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Mutex, PoisonError};

use super::{ReadCanceller, TerminalDevice, read_cancelled};

/// The mode a read in progress changed, with the descriptor it belongs to, for
/// [`restore_saved_mode`] on another thread.
static SAVED_MODE: Mutex<Option<(RawFd, libc::termios)>> = Mutex::new(None);

/// The terminal this process belongs to.
#[derive(Debug)]
pub struct ControllingTerminal {
    file: File,
    hidden: bool,
    /// The read end of the pipe the last [`ReadCanceller`] writes to. A read waits on it
    /// and on the terminal at once.
    cancel_signal: Option<PipeReader>,
}

impl ControllingTerminal {
    /// Opens `/dev/tty`.
    ///
    /// # Errors
    ///
    /// The process has no controlling terminal: it was started by a service manager, with
    /// `setsid`, or by `ssh` without `-t`.
    pub fn open() -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("(/dev/tty): expected a controlling terminal | received: {error}"),
            )
        })?;
        Ok(Self::on(file))
    }

    /// Uses `file`, a terminal device, as the controlling terminal.
    fn on(file: File) -> Self {
        Self { file, hidden: false, cancel_signal: None }
    }
}

fn terminal_mode(descriptor: RawFd) -> io::Result<libc::termios> {
    let mut mode = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `descriptor` is open for the life of the caller and `mode` is writable
    // storage of the right size, filled in on success.
    if unsafe { libc::tcgetattr(descriptor, mode.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: tcgetattr succeeded, so every field was written.
    Ok(unsafe { mode.assume_init() })
}

fn set_terminal_mode(descriptor: RawFd, mode: &libc::termios) -> io::Result<()> {
    // SAFETY: `descriptor` is open and `mode` is a complete termios read from it.
    if unsafe { libc::tcsetattr(descriptor, libc::TCSANOW, mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl TerminalDevice for ControllingTerminal {
    fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.file.write_all(text.as_bytes())?;
        self.file.flush()
    }

    fn hide_input(&mut self) -> io::Result<()> {
        let descriptor = self.file.as_raw_fd();
        let found = terminal_mode(descriptor)?;
        let mut quiet = found;
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
        // Saved before the change, so a termination arriving right after it finds it.
        *SAVED_MODE.lock().unwrap_or_else(PoisonError::into_inner) = Some((descriptor, found));
        set_terminal_mode(descriptor, &quiet)?;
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
            Some((descriptor, mode)) => set_terminal_mode(descriptor, &mode),
            // A termination request restored it already.
            None => Ok(()),
        }
    }

    fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(signal) = &self.cancel_signal else {
            return self.file.read(buffer);
        };
        let mut waiting = [
            libc::pollfd { fd: self.file.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: signal.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: `waiting` holds two pollfd structures for descriptors open for the
        // call's duration; -1 waits until one of them is ready.
        if unsafe { libc::poll(waiting.as_mut_ptr(), 2, -1) } < 0 {
            // EINTR comes back as Interrupted, which the caller retries.
            return Err(io::Error::last_os_error());
        }
        // The pipe stays readable once written, so every later read is cancelled too.
        let [_, cancel] = &waiting;
        if cancel.revents != 0 {
            return Err(read_cancelled());
        }
        // In canonical mode the terminal is readable once a whole line is there, so this
        // read does not block.
        self.file.read(buffer)
    }

    fn read_canceller(&mut self) -> io::Result<ReadCanceller> {
        let (reader, writer) = io::pipe()?;
        self.cancel_signal = Some(reader);
        let writer = Mutex::new(writer);
        Ok(ReadCanceller::new(move || {
            // One byte is enough; a full pipe already wakes the read.
            let _ = writer.lock().unwrap_or_else(PoisonError::into_inner).write(&[1]);
        }))
    }
}

impl Drop for ControllingTerminal {
    fn drop(&mut self) {
        // The descriptor closes with the file; a later restore must not reach whatever
        // reuses its number.
        let _ = self.restore_input();
    }
}

/// Puts back the mode a read in progress changed, if any.
pub(super) fn restore_saved_mode() {
    let saved = SAVED_MODE.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some((descriptor, mode)) = saved {
        let _ = set_terminal_mode(descriptor, &mode);
    }
}

// Two attributes, not `all(test, ...)`: clippy treats the module as test code only when it
// sees `cfg(test)` on its own.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::ffi::CStr;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::thread;

    use super::super::{Echo, read_line};
    use super::*;
    use crate::ipc::tests::wait_until;

    /// A pseudo-terminal: the side a terminal emulator holds, and the device a program
    /// reads from.
    struct PseudoTerminal {
        emulator: File,
        device: File,
    }

    /// Held by each test that hides input: the saved mode is one per process, as there
    /// is one terminal to ask on.
    static ONE_HIDDEN_READ_AT_A_TIME: Mutex<()> = Mutex::new(());

    impl PseudoTerminal {
        fn open() -> Self {
            // SAFETY: plain calls on a new descriptor this test owns; each result is checked.
            let emulator = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
            assert!(emulator >= 0, "(posix_openpt): received: {}", io::Error::last_os_error());
            // SAFETY: as above.
            assert_eq!(unsafe { libc::grantpt(emulator) }, 0);
            // SAFETY: as above.
            assert_eq!(unsafe { libc::unlockpt(emulator) }, 0);
            let mut name = [0 as libc::c_char; 128];
            // SAFETY: `name` is writable for its whole length.
            assert_eq!(unsafe { libc::ptsname_r(emulator, name.as_mut_ptr(), name.len()) }, 0);
            // SAFETY: ptsname_r wrote a NUL-terminated path into `name`.
            let path = unsafe { CStr::from_ptr(name.as_ptr()) }.to_str().unwrap().to_owned();
            // SAFETY: `emulator` is open and owned by nothing else.
            let emulator = File::from(unsafe { OwnedFd::from_raw_fd(emulator) });
            let device = OpenOptions::new().read(true).write(true).open(path).unwrap();
            Self { emulator, device }
        }

        fn echoes(&self) -> bool {
            terminal_mode(self.device.as_raw_fd()).unwrap().c_lflag & libc::ECHO != 0
        }

        /// Everything the program wrote so far.
        fn screen(&mut self) -> String {
            let descriptor = self.emulator.as_raw_fd();
            // SAFETY: switches the test's own descriptor to non-blocking reads.
            unsafe { libc::fcntl(descriptor, libc::F_SETFL, libc::O_NONBLOCK) };
            let mut screen = Vec::new();
            let mut chunk = [0_u8; 256];
            while let Ok(read) = self.emulator.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                screen.extend_from_slice(&chunk[..read]);
            }
            String::from_utf8_lossy(&screen).into_owned()
        }
    }

    #[test]
    fn a_passphrase_typed_on_a_pty_is_read_without_echo() {
        let _alone = ONE_HIDDEN_READ_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pty = PseudoTerminal::open();
        assert!(pty.echoes(), "(new pty): expected echo on");
        let mut terminal = ControllingTerminal::on(pty.device.try_clone().unwrap());

        let reader = thread::spawn(move || {
            let line = read_line(&mut terminal, "Passphrase: ", Echo::Hidden).unwrap();
            line.map(|line| line.to_string())
        });
        // Typed only once echo is off, as a person would after seeing the prompt.
        wait_until("echo off", || !pty.echoes());
        pty.emulator.write_all(b"s3cret phrase\n").unwrap();

        assert_eq!(reader.join().unwrap().as_deref(), Some("s3cret phrase"));
        assert!(pty.echoes(), "(after the read): expected echo back on | received: off");
        let screen = pty.screen();
        assert!(screen.starts_with("Passphrase: "), "received: {screen:?}");
        assert!(!screen.contains("s3cret"), "(screen): expected no echo | received: {screen:?}");
    }

    #[test]
    fn a_cancelled_read_on_a_pty_ends_with_echo_back_on() {
        let _alone = ONE_HIDDEN_READ_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pty = PseudoTerminal::open();
        let mut terminal = ControllingTerminal::on(pty.device.try_clone().unwrap());
        let canceller = terminal.read_canceller().unwrap();

        let reader = thread::spawn(move || {
            read_line(&mut terminal, "Passphrase: ", Echo::Hidden).map(|line| line.is_some())
        });
        wait_until("echo off", || !pty.echoes());
        // Typed but never ended with Enter: the read is still waiting when it is cancelled.
        pty.emulator.write_all(b"half typ").unwrap();
        canceller.cancel();

        let error = reader.join().unwrap().unwrap_err();
        assert!(
            super::super::is_read_cancelled(&error),
            "(read): expected a cancelled read | received: {error}"
        );
        assert!(pty.echoes(), "(after the cancel): expected echo back on | received: off");
        let screen = pty.screen();
        assert!(!screen.contains("half"), "(screen): expected no echo | received: {screen:?}");
    }

    #[test]
    fn a_termination_restores_the_mode_a_read_changed() {
        let _alone = ONE_HIDDEN_READ_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let pty = PseudoTerminal::open();
        let mut terminal = ControllingTerminal::on(pty.device.try_clone().unwrap());
        terminal.hide_input().unwrap();
        assert!(!pty.echoes());

        super::super::restore_after_termination();

        assert!(pty.echoes(), "(after a termination): expected echo back on | received: off");
        // Nothing left to restore for the read that is abandoned.
        terminal.restore_input().unwrap();
        assert!(pty.echoes());
    }

    #[test]
    fn opening_the_controlling_terminal_names_what_is_missing() {
        // Whether the test runner has a terminal depends on how it was started; both
        // answers have to be usable. The headless end-to-end run covers the refusal.
        match ControllingTerminal::open() {
            Ok(terminal) => assert!(!terminal.hidden),
            Err(error) => assert!(
                error.to_string().starts_with("(/dev/tty): expected a controlling terminal"),
                "received: {error}"
            ),
        }
    }
}
