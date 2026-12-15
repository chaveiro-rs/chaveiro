// SPDX-License-Identifier: GPL-3.0-or-later

//! The real hidraw nodes of a Linux system, as the transport of [`HidAuthenticator`].

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chaveiro_platform::hidraw::HidrawDevice;

use super::authenticator::HidAuthenticator;
use super::ctaphid::{HidDevice, HidOpener, Report};
use super::discovery::Discovery;

/// Opens `/dev/hidraw*` nodes.
#[derive(Debug, Clone, Copy, Default)]
pub struct HidrawOpener;

/// An open node, as a [`HidDevice`].
struct OpenNode(HidrawDevice);

impl HidDevice for OpenNode {
    fn write_report(&mut self, report: &Report, timeout: Duration) -> io::Result<()> {
        self.0.write_report(report, timeout)
    }

    fn read_report(&mut self, timeout: Duration) -> io::Result<Option<Report>> {
        self.0.read_report(timeout)
    }
}

impl HidOpener for HidrawOpener {
    fn open(&self, node: &Path) -> io::Result<Box<dyn HidDevice>> {
        Ok(Box::new(OpenNode(HidrawDevice::open(node)?)))
    }
}

/// The authenticator for this system's FIDO devices: the ones `/sys/class/hidraw` lists,
/// opened through `/dev`.
#[must_use]
pub fn system_authenticator() -> HidAuthenticator {
    HidAuthenticator::new(Discovery::system(), Arc::new(HidrawOpener))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_that_is_not_there_is_an_error_naming_it() {
        let node = std::env::temp_dir().join("chaveiro-ssh-test-no-such-hidraw");

        let error = HidrawOpener.open(&node).err().expect("a missing node cannot be opened");

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("no-such-hidraw"), "received: {error}");
    }

    #[test]
    fn the_system_authenticator_opens_no_device_for_a_client_that_is_already_gone() {
        use crate::security_key::{AssertionRequest, Authenticator, AuthenticatorError};

        // Whatever security keys the machine has, none is touched for nobody.
        let request = AssertionRequest {
            application: "ssh:",
            client_data: b"data",
            key_handle: b"a handle no device holds",
            user_presence: true,
            user_verification: false,
            timeout: Duration::from_millis(100),
        };
        let outcome = system_authenticator().get_assertion(&request, &|| true);

        assert_eq!(outcome.unwrap_err(), AuthenticatorError::Cancelled);
    }

    /// Signs with a real security key over its real hidraw node, and checks the signature as
    /// `sshd` does. For a person with a key, on Linux, with the udev rule of "Security keys
    /// on Linux" in `docs/security.md` in place:
    ///
    /// ```text
    /// export CHAVEIRO_TEST_SECURITY_KEY=/path/to/id_ed25519_sk
    /// cargo test -p chaveiro-ssh --lib -- --ignored a_real_security_key_signs
    /// ```
    ///
    /// The file is one made with `ssh-keygen -t ed25519-sk` (or `ecdsa-sk`) for the key
    /// plugged in, without a passphrase. Touch the key when it blinks.
    #[test]
    #[ignore = "needs a security key and a person to touch it; see the doc comment"]
    fn a_real_security_key_signs_over_hidraw_as_sshd_verifies_it() {
        use chaveiro_ssh_parse::SignFlags;

        use crate::device::SigningSource;
        use crate::security_key::SecurityKeySource;
        use crate::security_key::tests::verify_as_sshd;

        let path = std::env::var_os("CHAVEIRO_TEST_SECURITY_KEY").unwrap_or_else(|| {
            panic!("(CHAVEIRO_TEST_SECURITY_KEY): expected the path of an id_*_sk file | received: unset")
        });
        let authenticator = Arc::new(system_authenticator());
        let (source, public) = SecurityKeySource::open(Path::new(&path), authenticator)
            .unwrap_or_else(|error| panic!("(security key file): expected it to open | {error}"));
        let data = b"the bytes a real device signs under the hash OpenSSH uses";

        let signature = source.sign(data, SignFlags(0), &|| false).unwrap_or_else(|error| {
            panic!("(signature): expected the touched key to sign | {error}")
        });

        verify_as_sshd(&public.blob, data, &signature, true)
            .unwrap_or_else(|error| panic!("(signature): expected sshd to accept it | {error}"));
    }
}
