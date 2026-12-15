// SPDX-License-Identifier: GPL-3.0-or-later

//! The FIDO devices of a Mac, as the transport of [`HidAuthenticator`].
//!
//! macOS has no hidraw nodes, so a device is named by the registry entry ID IOKit gives it
//! (`iohid-` and 16 hexadecimal digits, which is not a file) and opened through an
//! `IOHIDManager` owned by `chaveiro-platform`. [`IoHidBus`] is the manager as this module
//! needs it: the IDs of the devices that are plugged in, and one opened. The tests give it
//! a scripted one, so the listing, the naming and the whole signature run on every system;
//! only the manager itself runs on macOS.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chaveiro_platform::iohid::DeviceId;

use super::authenticator::HidAuthenticator;
use super::ctaphid::{HidDevice, HidOpener};
use super::discovery::HidDiscovery;

/// The devices of an `IOHIDManager`, as far as the SSH side needs them.
pub trait IoHidBus: Send + Sync {
    /// The IDs of the FIDO devices that are plugged in, lowest first.
    ///
    /// # Errors
    ///
    /// The manager's, when it cannot list them.
    fn device_ids(&self) -> io::Result<Vec<DeviceId>>;

    /// Opens the device `id`.
    ///
    /// # Errors
    ///
    /// The manager's: [`io::ErrorKind::NotFound`] for a device that is not plugged in.
    fn open_device(&self, id: DeviceId) -> io::Result<Box<dyn HidDevice>>;
}

/// An [`IoHidBus`] as the list and the opener of a [`HidAuthenticator`].
#[derive(Clone)]
pub struct IoHidSystem {
    bus: Arc<dyn IoHidBus>,
}

impl IoHidSystem {
    /// The devices of `bus`.
    #[must_use]
    pub fn new(bus: Arc<dyn IoHidBus>) -> Self {
        Self { bus }
    }
}

impl HidDiscovery for IoHidSystem {
    fn devices(&self) -> Vec<PathBuf> {
        // A manager that cannot list is, to a request, a machine without keys: the opener
        // names the reason when there is a device to open.
        self.bus
            .device_ids()
            .map(|ids| ids.into_iter().map(DeviceId::node).collect())
            .unwrap_or_default()
    }

    fn permission_advice(&self) -> String {
        "Allow chaveiro-agent under System Settings, Privacy & Security, Input Monitoring, \
         then restart the agent; see \"Security keys on macOS\" in docs/security.md"
            .to_owned()
    }
}

impl HidOpener for IoHidSystem {
    fn open(&self, node: &Path) -> io::Result<Box<dyn HidDevice>> {
        let id = DeviceId::from_node(node).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "({}): expected a device named iohid- and 16 hexadecimal digits | received: another path",
                    node.display()
                ),
            )
        })?;
        self.bus.open_device(id)
    }
}

/// The authenticator over `bus`.
#[must_use]
pub fn authenticator_over(bus: Arc<dyn IoHidBus>) -> HidAuthenticator {
    let system = IoHidSystem::new(bus);
    HidAuthenticator::new(system.clone(), Arc::new(system))
}

/// The authenticator for this Mac's FIDO devices, through a new `IOHIDManager`.
///
/// # Errors
///
/// The manager's, which names the IOKit call that failed. [`io::ErrorKind::PermissionDenied`]
/// means macOS wants the agent allowed under Input Monitoring.
#[cfg(target_os = "macos")]
pub fn system_authenticator() -> io::Result<HidAuthenticator> {
    let manager = chaveiro_platform::iohid::IoHidManager::start()?;
    Ok(authenticator_over(Arc::new(manager)))
}

#[cfg(target_os = "macos")]
impl IoHidBus for chaveiro_platform::iohid::IoHidManager {
    fn device_ids(&self) -> io::Result<Vec<DeviceId>> {
        self.devices()
    }

    fn open_device(&self, id: DeviceId) -> io::Result<Box<dyn HidDevice>> {
        Ok(Box::new(OpenIoHidDevice(self.open(id)?)))
    }
}

/// An open device, as a [`HidDevice`].
#[cfg(target_os = "macos")]
struct OpenIoHidDevice(chaveiro_platform::iohid::IoHidDevice);

#[cfg(target_os = "macos")]
impl HidDevice for OpenIoHidDevice {
    fn write_report(
        &mut self,
        report: &super::ctaphid::Report,
        timeout: std::time::Duration,
    ) -> io::Result<()> {
        self.0.write_report(report, timeout)
    }

    fn read_report(
        &mut self,
        timeout: std::time::Duration,
    ) -> io::Result<Option<super::ctaphid::Report>> {
        self.0.read_report(timeout)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;
    use crate::security_key::ctap::ctaphid::is_unplugged;
    use crate::security_key::ctap::scripted::{
        APPLICATION, Event, Node, ScriptedHidDevice, ScriptedHidOpener, Touch, quick_timing,
    };
    use crate::security_key::tests::{KEY_HANDLE, ScriptedAuthenticator};
    use crate::security_key::{AssertionRequest, Authenticator, AuthenticatorError};

    /// A manager with the devices a test gives it, which plays the key behind each ID
    /// with the scripted device of the other tests.
    struct FakeIoHidBus {
        listed: Mutex<io::Result<Vec<DeviceId>>>,
        opener: ScriptedHidOpener,
    }

    impl FakeIoHidBus {
        fn with_devices(devices: Vec<(DeviceId, Node)>) -> Self {
            let ids = devices.iter().map(|(id, _)| *id).collect();
            let mut opener = ScriptedHidOpener::default();
            for (id, behind) in devices {
                opener = opener.with(&id.node(), behind);
            }
            Self { listed: Mutex::new(Ok(ids)), opener }
        }

        fn failing_to_list(error_kind: io::ErrorKind) -> Self {
            Self {
                listed: Mutex::new(Err(io::Error::new(error_kind, "scripted list failure"))),
                opener: ScriptedHidOpener::default(),
            }
        }
    }

    impl IoHidBus for FakeIoHidBus {
        fn device_ids(&self) -> io::Result<Vec<DeviceId>> {
            match &*self.listed.lock().unwrap() {
                Ok(ids) => Ok(ids.clone()),
                Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
            }
        }

        fn open_device(&self, id: DeviceId) -> io::Result<Box<dyn HidDevice>> {
            self.opener.open(&id.node())
        }
    }

    fn request() -> AssertionRequest<'static> {
        AssertionRequest {
            application: APPLICATION,
            client_data: b"session id and userauth request",
            key_handle: KEY_HANDLE,
            user_presence: true,
            user_verification: false,
            timeout: Duration::from_secs(30),
        }
    }

    fn authenticator_with_quick_timing(bus: FakeIoHidBus) -> HidAuthenticator {
        let system = IoHidSystem::new(Arc::new(bus));
        HidAuthenticator::with_timing(system.clone(), Arc::new(system), quick_timing())
    }

    #[test]
    fn the_devices_are_listed_as_nodes_named_by_their_ids() {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let bus = FakeIoHidBus::with_devices(vec![
            (DeviceId(2), Node::Device(ScriptedHidDevice::holding(&signer))),
            (DeviceId(0xabc), Node::Device(ScriptedHidDevice::holding(&signer))),
        ]);

        let nodes = IoHidSystem::new(Arc::new(bus)).devices();

        assert_eq!(nodes, [DeviceId(2).node(), DeviceId(0xabc).node()]);
    }

    #[test]
    fn a_manager_that_cannot_list_is_a_machine_without_keys() {
        let bus = FakeIoHidBus::failing_to_list(io::ErrorKind::TimedOut);

        assert!(IoHidSystem::new(Arc::new(bus)).devices().is_empty());
    }

    #[test]
    fn a_path_that_is_not_a_node_is_not_opened_and_is_named() {
        let system = IoHidSystem::new(Arc::new(FakeIoHidBus::with_devices(Vec::new())));

        let error = system.open(Path::new("/dev/hidraw0")).err().expect("not a node");

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("/dev/hidraw0"), "(error): expected the path | {error}");
    }

    #[test]
    fn a_node_opens_the_device_of_its_id() {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let device = ScriptedHidDevice::holding(&signer);
        let bus = FakeIoHidBus::with_devices(vec![(DeviceId(7), Node::Device(device.clone()))]);
        let system = IoHidSystem::new(Arc::new(bus));

        let opened = system.open(&DeviceId(7).node()).expect("a device behind the node");

        assert_eq!(device.open_handles(), 1, "(handles on the device of ID 7): expected one open");
        drop(opened);
        assert_eq!(device.open_handles(), 0, "(handles after the drop): expected none");
        assert_eq!(
            system.open(&DeviceId(8).node()).err().map(|error| error.kind()),
            Some(io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn a_key_signs_through_the_ids_the_manager_lists() {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let device = ScriptedHidDevice::holding(&signer);
        let bus = FakeIoHidBus::with_devices(vec![(DeviceId(5), Node::Device(device.clone()))]);

        let outcome = authenticator_with_quick_timing(bus).get_assertion(&request(), &|| false);

        assert!(outcome.is_ok(), "(assertion): expected a signature | received: {outcome:?}");
        assert_eq!(device.events().first(), Some(&Event::Init));
    }

    #[test]
    fn no_device_listed_is_no_device() {
        let bus = FakeIoHidBus::with_devices(Vec::new());

        let outcome = authenticator_with_quick_timing(bus).get_assertion(&request(), &|| false);

        assert_eq!(outcome.unwrap_err(), AuthenticatorError::NoDevice);
    }

    #[test]
    fn a_device_macos_will_not_let_the_agent_open_names_input_monitoring() {
        let bus = FakeIoHidBus::with_devices(vec![(
            DeviceId(9),
            Node::OpenFails(io::ErrorKind::PermissionDenied),
        )]);

        let error =
            authenticator_with_quick_timing(bus).get_assertion(&request(), &|| false).unwrap_err();

        let AuthenticatorError::Failed(message) = &error else {
            panic!("(error): expected a failure | received: {error:?}");
        };
        assert!(
            message.contains("expected permission to use")
                && message.contains(&DeviceId(9).node().display().to_string())
                && message.contains("Input Monitoring")
                && message.contains("Security keys on macOS"),
            "(message): expected the node and the way out | received: {message}"
        );
    }

    #[test]
    fn a_key_unplugged_while_it_waits_for_the_touch_is_no_device() {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let device = ScriptedHidDevice::holding(&signer).touched(Touch::Never);
        device.unplug_after_reads(6);
        let bus = FakeIoHidBus::with_devices(vec![(DeviceId(5), Node::Device(device))]);

        let outcome = authenticator_with_quick_timing(bus).get_assertion(&request(), &|| false);

        assert_eq!(outcome.unwrap_err(), AuthenticatorError::NoDevice);
    }

    /// Signs with a real security key over IOKit, and checks the signature as `sshd` does.
    /// For a person with a key on a Mac, following "Trying a security key on macOS" in
    /// `docs/security.md`:
    ///
    /// ```text
    /// export CHAVEIRO_TEST_SECURITY_KEY=/path/to/id_ed25519_sk
    /// cargo test -p chaveiro-ssh --lib -- --ignored a_real_security_key_signs
    /// ```
    ///
    /// The file is one made with `ssh-keygen -t ed25519-sk` (or `ecdsa-sk`) for the key
    /// plugged in, without a passphrase. Touch the key when it blinks.
    #[test]
    #[cfg(target_os = "macos")]
    #[ignore = "needs a security key and a person to touch it; see the doc comment"]
    fn a_real_security_key_signs_over_iokit_as_sshd_verifies_it() {
        use chaveiro_ssh_parse::SignFlags;

        use crate::device::SigningSource;
        use crate::security_key::SecurityKeySource;
        use crate::security_key::tests::verify_as_sshd;

        let path = std::env::var_os("CHAVEIRO_TEST_SECURITY_KEY").unwrap_or_else(|| {
            panic!("(CHAVEIRO_TEST_SECURITY_KEY): expected the path of an id_*_sk file | received: unset")
        });
        let authenticator =
            Arc::new(system_authenticator().unwrap_or_else(|error| {
                panic!("(IOKit HID manager): expected it to start | {error}")
            }));
        let (source, public) = SecurityKeySource::open(Path::new(&path), authenticator)
            .unwrap_or_else(|error| panic!("(security key file): expected it to open | {error}"));
        let data = b"the bytes a real device signs under the hash OpenSSH uses";

        let signature = source.sign(data, SignFlags(0), &|| false).unwrap_or_else(|error| {
            panic!("(signature): expected the touched key to sign | {error}")
        });

        verify_as_sshd(&public.blob, data, &signature, true)
            .unwrap_or_else(|error| panic!("(signature): expected sshd to accept it | {error}"));
    }

    #[test]
    fn what_iokit_says_for_a_device_that_went_away_reads_as_an_unplugged_key() {
        use chaveiro_platform::iohid::io_return_error;

        for code in [0xe000_02c0_u32, 0xe000_02d9, 0xe000_02cd] {
            let error = io_return_error("IOHIDDeviceSetReportWithCallback", code.cast_signed());

            assert!(
                is_unplugged(&error),
                "(IOReturn {code:#x}): expected an unplugged key | {error}"
            );
        }
        let timeout =
            io_return_error("IOHIDDeviceSetReportWithCallback", 0xe000_02d6_u32.cast_signed());
        assert!(!is_unplugged(&timeout), "(timeout): expected a device that is still there");
    }
}
