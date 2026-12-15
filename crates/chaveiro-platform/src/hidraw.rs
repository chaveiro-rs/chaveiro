// SPDX-License-Identifier: GPL-3.0-or-later

//! A HID device through its `/dev/hidraw*` node, read and written one report at a time.
//!
//! The kernel hands a FIDO security key to a program that can open its node, and delivers
//! each report as one `read`. Nothing here knows CTAP: [`HidrawDevice`] is the transport
//! the SSH side's CTAPHID framing runs over. The node is opened non-blocking and every wait
//! goes through `poll`, so a key that never answers cannot hold a thread past the time it
//! was given.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// The size of a FIDO HID report, which CTAPHID fixes at 64 bytes.
pub const REPORT_SIZE: usize = 64;

/// An open hidraw node of a FIDO device. Dropping it closes the node.
#[derive(Debug)]
pub struct HidrawDevice {
    file: File,
}

impl HidrawDevice {
    /// Opens the node at `path` for reading and writing.
    ///
    /// # Errors
    ///
    /// The kernel's error, which names `path`. [`io::ErrorKind::PermissionDenied`] means the
    /// user may not use the device: a udev rule has to grant it.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| {
                io::Error::new(error.kind(), format!("({}): {error}", path.display()))
            })?;
        Ok(Self::from_file(file))
    }

    /// Uses `file`, which must be non-blocking and speak one report per read and write, as
    /// a hidraw node does.
    #[must_use]
    pub const fn from_file(file: File) -> Self {
        Self { file }
    }

    /// Sends `report` to the device, waiting at most `timeout` for it to take it. The
    /// leading zero a hidraw write needs for a device without report IDs is added here.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::TimedOut`] when the device takes nothing for `timeout`,
    /// [`io::ErrorKind::WriteZero`] for a report written in part, and the kernel's error
    /// otherwise, which for an unplugged device is `ENODEV`.
    pub fn write_report(
        &mut self,
        report: &[u8; REPORT_SIZE],
        timeout: Duration,
    ) -> io::Result<()> {
        let mut frame = [0u8; REPORT_SIZE + 1];
        for (slot, byte) in frame.iter_mut().skip(1).zip(report) {
            *slot = *byte;
        }
        let deadline = Instant::now() + timeout;
        loop {
            match self.file.write(&frame) {
                Ok(written) if written == frame.len() => return Ok(()),
                Ok(written) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!(
                            "(hidraw write): expected {} bytes written | received: {written}",
                            frame.len()
                        ),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if !wait_for(&self.file, libc::POLLOUT, deadline)? {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "(hidraw write): expected the device to take the report within {} ms | received: nothing",
                                timeout.as_millis()
                            ),
                        ));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Waits at most `timeout` for the next report, and returns it, or `None` when none
    /// came.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for a report that is not 64 bytes,
    /// [`io::ErrorKind::UnexpectedEof`] when the node ends, and the kernel's error otherwise,
    /// which for an unplugged device is `ENODEV`.
    pub fn read_report(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT_SIZE]>> {
        let deadline = Instant::now() + timeout;
        // One byte more than a report, so a longer one is seen as longer.
        let mut buffer = [0u8; REPORT_SIZE + 1];
        loop {
            match self.file.read(&mut buffer) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "(hidraw read): expected a report | received: the end of the device",
                    ));
                }
                Ok(read) if read == REPORT_SIZE => {
                    let mut report = [0u8; REPORT_SIZE];
                    for (slot, byte) in report.iter_mut().zip(&buffer) {
                        *slot = *byte;
                    }
                    return Ok(Some(report));
                }
                Ok(read) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "(hidraw read): expected a report of {REPORT_SIZE} bytes | received: {read} bytes"
                        ),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if !wait_for(&self.file, libc::POLLIN, deadline)? {
                        return Ok(None);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// Waits until `file` is ready for `events` or `deadline` passes; false when it passed.
/// A hang-up or an error counts as ready, so that the read or write that follows reports it.
fn wait_for(file: &File, events: libc::c_short, deadline: Instant) -> io::Result<bool> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        // Rounded up, so a wait of under a millisecond is not a busy loop.
        let millis = remaining.as_micros().div_ceil(1000);
        let millis = libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX);
        let mut poll = libc::pollfd { fd: file.as_raw_fd(), events, revents: 0 };
        // SAFETY: `poll` points to one valid pollfd for the duration of the call, and the
        // descriptor stays open because `file` is borrowed for it.
        let ready = unsafe { libc::poll(&raw mut poll, 1, millis) };
        match ready {
            0 => return Ok(false),
            n if n > 0 => return Ok(true),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
                if Instant::now() >= deadline {
                    return Ok(false);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::thread;

    use super::*;

    /// A device over one end of a datagram socket pair, which keeps one report per
    /// message as hidraw does, and the other end to play the key.
    fn device_and_key() -> (HidrawDevice, UnixDatagram) {
        let (device_end, key_end) = UnixDatagram::pair().unwrap();
        device_end.set_nonblocking(true).unwrap();
        (HidrawDevice::from_file(File::from(OwnedFd::from(device_end))), key_end)
    }

    #[test]
    fn a_report_written_reaches_the_key_with_the_zero_report_id_in_front() {
        let (mut device, key) = device_and_key();
        let mut report = [0u8; REPORT_SIZE];
        report[0] = 0xff;
        report[63] = 0x42;

        device.write_report(&report, Duration::from_secs(1)).unwrap();

        let mut received = [0u8; 100];
        let length = key.recv(&mut received).unwrap();
        assert_eq!(length, 65, "(bytes on the wire): expected 65 | received: {length}");
        assert_eq!(received[0], 0, "(report ID): expected 0");
        assert_eq!(&received[1..65], &report[..]);
    }

    #[test]
    fn a_report_read_is_the_64_bytes_the_key_sent() {
        let (mut device, key) = device_and_key();
        let mut report = [7u8; REPORT_SIZE];
        report[10] = 9;
        key.send(&report).unwrap();

        let received = device.read_report(Duration::from_secs(1)).unwrap();

        assert_eq!(received, Some(report));
    }

    #[test]
    fn a_read_with_nothing_to_read_gives_none_after_the_timeout_and_not_before() {
        let (mut device, _key) = device_and_key();
        let started = Instant::now();

        let received = device.read_report(Duration::from_millis(80)).unwrap();

        assert_eq!(received, None);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(70) && waited < Duration::from_secs(5),
            "(wait): expected about 80 ms | received: {waited:?}"
        );
    }

    #[test]
    fn a_report_that_arrives_during_the_wait_ends_it() {
        let (mut device, key) = device_and_key();
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            key.send(&[1u8; REPORT_SIZE]).unwrap();
            key
        });
        let started = Instant::now();

        let received = device.read_report(Duration::from_secs(10)).unwrap();

        assert_eq!(received, Some([1u8; REPORT_SIZE]));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "(wait): expected the report to end it early | received: {:?}",
            started.elapsed()
        );
        drop(sender.join().unwrap());
    }

    #[test]
    fn a_report_of_the_wrong_size_is_refused_with_its_size() {
        let (mut device, key) = device_and_key();
        key.send(&[1u8; 20]).unwrap();

        let error = device.read_report(Duration::from_secs(1)).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("received: 20 bytes"), "received: {error}");
    }

    #[test]
    fn a_report_longer_than_64_bytes_is_refused_not_cut() {
        let (mut device, key) = device_and_key();
        key.send(&[1u8; 90]).unwrap();

        let error = device.read_report(Duration::from_secs(1)).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
    }

    #[test]
    fn a_node_that_ends_reads_as_the_end_of_the_device() {
        // `/dev/null` reads as an end at once, and takes what is written to it. (A socket
        // pair whose peer is gone just stays quiet, so it cannot play this.)
        let mut device = HidrawDevice::open(Path::new("/dev/null")).unwrap();

        let error = device.read_report(Duration::from_secs(1)).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "received: {error}");
        assert!(device.write_report(&[0; REPORT_SIZE], Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn a_node_that_does_not_exist_names_its_path() {
        let path = std::env::temp_dir().join("chaveiro-hidraw-test-no-such-node");

        let error = HidrawDevice::open(&path).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error.to_string().contains("chaveiro-hidraw-test-no-such-node"),
            "(open error): expected the path | received: {error}"
        );
    }

    #[test]
    fn a_node_the_user_may_not_open_says_permission_denied() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir()
            .join(format!("chaveiro-hidraw-test-denied-{}", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        let outcome = HidrawDevice::open(&path);
        let _ = std::fs::remove_file(&path);

        // Root opens it anyway, as it would a node no udev rule has opened up.
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let error = outcome.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "received: {error}");
    }
}
