// SPDX-License-Identifier: GPL-3.0-or-later

//! How a command reaches a TPM: the kernel's resource manager device, `/dev/tpmrm0`.
//!
//! The kernel's resource manager (`tpm_tis` and the other drivers, since Linux 4.12) gives
//! each open file its own context: objects and sessions it loads are swapped in and out of
//! the TPM for it, and cannot be reached through another file. A user in the `tss` group, or
//! whoever the distribution's udev rule names, opens it with no other privilege.
//!
//! Source: the Linux kernel's `Documentation/security/tpm/tpm_tis.rst`, the
//! `drivers/char/tpm/tpmrm-dev.c` interface (a command is one `write`, its answer one
//! `read`), and the TCG "TPM 2.0 Access Broker and Resource Manager" specification.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::tpm::TpmFailure;

/// The resource-managed TPM device.
pub const DEVICE_PATH: &str = "/dev/tpmrm0";

/// The largest answer the kernel's driver hands back in one read (`TPM_BUFSIZE`).
const MAX_ANSWER: usize = 4096;

/// A way to send one TPM command and read its answer. One command at a time: the answer to
/// a command is read before the next is sent.
pub trait TpmTransport: Send {
    /// Sends `command` (a complete TPM command, header included) and returns the complete
    /// answer, header included.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::NoTpm`] when the exchange broke: the TPM went away, or the device
    /// refused the command.
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmFailure>;
}

/// `/dev/tpmrm0`, or the path of another resource-managed TPM device, kept open.
#[derive(Debug)]
pub struct DeviceTransport {
    path: PathBuf,
    device: File,
}

impl DeviceTransport {
    /// Opens the device for reading and writing.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::NoTpm`] naming the device and why it did not open: there is none (no
    /// TPM 2.0, or its driver is not loaded), or the user may not open it (not in the `tss`
    /// group).
    pub fn open(path: &Path) -> Result<Self, TpmFailure> {
        match OpenOptions::new().read(true).write(true).open(path) {
            Ok(device) => Ok(Self { path: path.to_path_buf(), device }),
            Err(error) => Err(TpmFailure::NoTpm(open_failure_reason(path, &error))),
        }
    }
}

/// The reason a TPM device did not open, as `(what): expected X | received: Y`, with what
/// the user can do about it.
fn open_failure_reason(path: &Path, error: &io::Error) -> String {
    let device = path.display();
    match error.kind() {
        io::ErrorKind::NotFound => format!(
            "({device}): expected a TPM 2.0 resource manager device | received: none; this machine has no TPM 2.0, or the kernel has no driver for it (a TPM 1.2 has no {device})"
        ),
        io::ErrorKind::PermissionDenied => format!(
            "({device}): expected read and write access to the TPM | received: permission denied; add this user to the `tss` group (`sudo usermod -aG tss $USER`, then log in again) or have udev give the device to it"
        ),
        _ => format!("({device}): expected the TPM device to open | received: {error}"),
    }
}

impl TpmTransport for DeviceTransport {
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmFailure> {
        let broken = |step: &str, error: &io::Error| {
            TpmFailure::NoTpm(format!(
                "({}): expected the TPM to take the command and answer | received: {step} failed: {error}",
                self.path.display()
            ))
        };
        // The driver takes one command per write and answers it in one read.
        self.device.write_all(command).map_err(|error| broken("the write", &error))?;
        let mut answer = vec![0u8; MAX_ANSWER];
        let length = self.device.read(&mut answer).map_err(|error| broken("the read", &error))?;
        answer.truncate(length);
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_device_is_named_as_no_tpm_with_the_reason() {
        let path = Path::new("/nonexistent-chaveiro-test/tpmrm0");
        let TpmFailure::NoTpm(reason) = DeviceTransport::open(path).unwrap_err() else {
            panic!("(missing device): expected NoTpm");
        };
        assert!(
            reason.starts_with("(/nonexistent-chaveiro-test/tpmrm0): expected a TPM 2.0 resource manager device | received: none;"),
            "{reason}"
        );
    }

    #[test]
    fn a_device_file_the_user_has_no_access_to_is_refused_naming_the_group() {
        use std::os::unix::fs::PermissionsExt;
        let directory =
            std::env::temp_dir().join(format!("chaveiro-tpm-no-access-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let device = directory.join("tpmrm0");
        std::fs::write(&device, b"").unwrap();
        std::fs::set_permissions(&device, std::fs::Permissions::from_mode(0o000)).unwrap();
        // root opens anything: the check is for a user without the access.
        let is_root = crate::ipc::effective_user_id() == 0;
        let outcome = DeviceTransport::open(&device);
        let _ = std::fs::remove_dir_all(&directory);
        if is_root {
            assert!(outcome.is_ok(), "(root): expected the file to open");
            return;
        }
        let Err(TpmFailure::NoTpm(reason)) = outcome else {
            panic!("(file with mode 000): expected NoTpm | received: {outcome:?}");
        };
        assert!(
            reason.contains("received: permission denied") && reason.contains("`tss` group"),
            "{reason}"
        );
    }

    #[test]
    fn a_device_the_user_may_not_open_names_the_tss_group() {
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        let reason = open_failure_reason(Path::new("/dev/tpmrm0"), &error);
        assert!(
            reason.contains(
                "expected read and write access to the TPM | received: permission denied"
            ) && reason.contains("`tss` group"),
            "{reason}"
        );
    }

    #[test]
    fn any_other_failure_to_open_is_named_with_the_system_error() {
        let error = io::Error::other("busy");
        let reason = open_failure_reason(Path::new("/dev/tpmrm0"), &error);
        assert_eq!(reason, "(/dev/tpmrm0): expected the TPM device to open | received: busy");
    }
}
