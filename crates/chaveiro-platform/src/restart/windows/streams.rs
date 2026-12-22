// SPDX-License-Identifier: GPL-3.0-or-later

//! Letting go of the standard streams the second process of a restart shares with the
//! launcher, so that whoever reads them sees their end.

#![allow(unsafe_code)]

use std::ffi::c_int;
use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
};

/// Each standard stream with its C runtime descriptor.
const STREAMS: [(STD_HANDLE, c_int); 3] =
    [(STD_INPUT_HANDLE, 0), (STD_OUTPUT_HANDLE, 1), (STD_ERROR_HANDLE, 2)];

/// The handle of the C runtime's descriptor `fd`, which may be none.
fn descriptor_handle(fd: c_int) -> HANDLE {
    // SAFETY: the call only reads the runtime's table; a closed descriptor gives -1 or -2.
    let handle = unsafe { libc::get_osfhandle(fd) };
    std::ptr::with_exposed_provenance_mut(handle.cast_unsigned())
}

/// Points descriptor `fd` at a new handle on the null device, closing what it held.
fn point_at_null(fd: c_int) -> io::Result<()> {
    // SAFETY: a NUL-terminated name and a flag that needs no mode.
    let null = unsafe { libc::open(c"NUL".as_ptr(), libc::O_RDWR) };
    if null < 0 {
        return Err(io::Error::other(format!(
            "(standard stream {fd}): expected the null device open | received: {}",
            io::Error::last_os_error()
        )));
    }
    // A process without that stream has the descriptor free, and the open takes it.
    if null == fd {
        return Ok(());
    }
    // SAFETY: both are descriptor numbers; `null` was just opened here.
    let copied = unsafe { libc::dup2(null, fd) };
    // SAFETY: as above; `fd` keeps its own duplicate.
    unsafe { libc::close(null) };
    if copied == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "(standard stream {fd}): expected it redirected to the null device | received: {}",
            io::Error::last_os_error()
        )))
    }
}

/// Points standard input, output and error at the null device and closes the handles they
/// had. Later reads find the end, and later writes succeed and go nowhere: neither the
/// process's handle table nor the C runtime's keeps a value the system could give to the
/// next file opened.
pub(in crate::restart) fn release_standard_streams() -> io::Result<()> {
    // SAFETY: `GetStdHandle` only reads the process's table of standard handles.
    let had = STREAMS.map(|(stream, _)| unsafe { GetStdHandle(stream) });
    // Redirecting a descriptor closes its handle, so these must not be closed again.
    let descriptors = STREAMS.map(|(_, fd)| descriptor_handle(fd));
    let mut result = Ok(());
    for (stream, fd) in STREAMS {
        match point_at_null(fd) {
            // SAFETY: the handle is the descriptor's, which stays open until the process ends.
            Ok(()) => unsafe {
                SetStdHandle(stream, descriptor_handle(fd));
            },
            Err(error) => result = result.and(Err(error)),
        }
    }
    result?;
    let mut closed = Vec::new();
    for handle in had {
        if !handle.is_null()
            && handle != INVALID_HANDLE_VALUE
            && !descriptors.contains(&handle)
            // Output and error may be one handle.
            && !closed.contains(&handle)
        {
            // SAFETY: the handle was a standard stream of this process and nothing names it
            // any more.
            unsafe { CloseHandle(handle) };
            closed.push(handle);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;
    use crate::scratch_directory::ScratchDirectory;

    /// Where the releasing role writes what it found.
    const REPORT_VARIABLE: &str = "CHAVEIRO_TEST_STREAMS_REPORT";

    /// Releases the streams, then checks that writing still works and lands nowhere.
    fn play_releasing(report: &Path) -> ! {
        let released = release_standard_streams();
        // The handle values just freed are the next the system gives out.
        let other = report.with_extension("other");
        let files: Vec<_> = (0..8).map(|_| std::fs::File::create(&other).unwrap()).collect();
        let std_write = io::stdout().write_all(b"after").and(io::stderr().write_all(b"after"));
        // SAFETY: the buffer is five bytes long.
        let runtime_write = unsafe { libc::write(2, b"after".as_ptr().cast(), 5) };
        let read = io::stdin().read(&mut [0_u8; 1]);
        let landed = std::fs::metadata(&other).unwrap().len();
        drop(files);
        let text = format!("{released:?} {std_write:?} {runtime_write} {read:?} {landed}");
        std::fs::write(report.with_extension("partial"), text).unwrap();
        std::fs::rename(report.with_extension("partial"), report).unwrap();
        // Alive while the test reads the end of its streams; the test ends it.
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(0);
    }

    #[test]
    fn released_streams_end_for_their_readers_and_still_take_writes() {
        const NAME: &str = "released_streams_end_for_their_readers_and_still_take_writes";
        if let Some(report) = std::env::var_os(REPORT_VARIABLE) {
            play_releasing(Path::new(&report));
        }
        let directory = ScratchDirectory::created("streams");
        let report = directory.path().join("report");
        let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([&format!("{module}::{NAME}"), "--exact", "--nocapture", "--test-threads=1"])
            .env(REPORT_VARIABLE, &report)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (sender, receiver) = mpsc::channel();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            let (mut out, mut error) = (Vec::new(), Vec::new());
            let _ = stdout.read_to_end(&mut out);
            let _ = stderr.read_to_end(&mut error);
            let _ = sender.send((out, error));
        });

        let ended = receiver.recv_timeout(Duration::from_secs(30));
        let alive = child.try_wait().unwrap().is_none();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !report.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let found = std::fs::read_to_string(&report);
        let stdin_write = child.stdin.take().unwrap().write_all(b"x");
        let _ = child.kill();
        let _ = child.wait();

        let (out, error) = ended.expect(
            "(streams of a process that released them): expected their end | received: still \
             open after 30 s",
        );
        assert!(alive, "(releasing process): expected it still running | received: ended");
        for text in [out, error] {
            let text = String::from_utf8_lossy(&text);
            assert!(!text.contains("after"), "(stream after release): received: {text}");
        }
        assert_eq!(
            found.unwrap(),
            "Ok(()) Ok(()) 5 Ok(0) 0",
            "(release, std write, runtime write, read, bytes in a file opened after)"
        );
        assert!(
            stdin_write.is_err(),
            "(write to the released standard input): expected no reader | received: {stdin_write:?}"
        );
    }
}
