// SPDX-License-Identifier: GPL-3.0-or-later

//! The authenticator over a fake `sysfs` and scripted devices: what the user's agent does
//! when the SSH client asks for a signature, end to end up to the bytes on the wire.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use chaveiro_ssh_parse::SignFlags;
use sha2::{Digest, Sha256};

use super::*;
use crate::device::{DeviceError, SigningSource};
use crate::key::PublicKeyInfo;
use crate::security_key::ctap::scripted::{
    APPLICATION, Event, FIDO_DESCRIPTOR, FakeSysfs, Fault, Node, ScriptedHidDevice,
    ScriptedHidOpener, Touch, quick_timing,
};
use crate::security_key::tests::{
    KEY_HANDLE, Scripted, ScriptedAuthenticator, SecurityKeyFixture, verify_as_sshd,
};
use crate::security_key::{
    AUTHENTICATOR_DATA_USER_PRESENT, AUTHENTICATOR_DATA_USER_VERIFIED, FLAG_USER_PRESENCE_REQUIRED,
    FLAG_USER_VERIFICATION_REQUIRED, SecurityKeySource,
};

/// Builds a device's key of one algorithm.
type MakeSigner = fn() -> ScriptedAuthenticator;

const DATA: &[u8] = b"session id and userauth request";

/// A keyboard's descriptor start: not a FIDO device, and never opened.
const KEYBOARD_DESCRIPTOR: &[u8] = &[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01];

/// A system with FIDO devices at some nodes.
struct Rig {
    system: FakeSysfs,
    opener: Arc<ScriptedHidOpener>,
    authenticator: Arc<HidAuthenticator>,
}

impl Rig {
    /// A system whose hidraw entries `devices` are all FIDO devices.
    fn new(label: &str, devices: Vec<(&str, Node)>) -> Self {
        let system = FakeSysfs::new(label);
        let mut opener = ScriptedHidOpener::default();
        for (name, behind) in devices {
            system.add(name, FIDO_DESCRIPTOR);
            opener = opener.with(&system.node(name), behind);
        }
        let opener = Arc::new(opener);
        let authenticator = Arc::new(HidAuthenticator::with_timing(
            system.discovery(),
            Arc::clone(&opener) as Arc<dyn HidOpener>,
            quick_timing(),
        ));
        Self { system, opener, authenticator }
    }

    fn node(&self, name: &str) -> PathBuf {
        self.system.node(name)
    }

    fn opened(&self) -> Vec<PathBuf> {
        self.opener.opened()
    }

    /// The SSH source for `signer`'s key file with `flags`, which signs through this system.
    fn source(
        &self,
        label: &str,
        signer: &ScriptedAuthenticator,
        flags: u8,
    ) -> (SecurityKeySource, PublicKeyInfo, SecurityKeyFixture) {
        let fixture = SecurityKeyFixture::write(label, &signer.key_file_text(flags));
        let authenticator = Arc::clone(&self.authenticator) as Arc<dyn Authenticator>;
        let (source, public) = SecurityKeySource::open(&fixture.path, authenticator).unwrap();
        (source, public, fixture)
    }
}

fn request(user_presence: bool, user_verification: bool) -> AssertionRequest<'static> {
    AssertionRequest {
        application: APPLICATION,
        client_data: DATA,
        key_handle: KEY_HANDLE,
        user_presence,
        user_verification,
        timeout: Duration::from_secs(30),
    }
}

fn never_cancelled() -> bool {
    false
}

fn holding(signer: &Arc<ScriptedAuthenticator>) -> ScriptedHidDevice {
    ScriptedHidDevice::holding(signer)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The events of `device` that asked for an assertion, with the touch they asked for.
fn assertions_asked(device: &ScriptedHidDevice) -> Vec<(bool, [u8; 32])> {
    device
        .events()
        .into_iter()
        .filter_map(|event| match event {
            Event::GetAssertion { user_presence, hash, .. } => Some((user_presence, hash)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_signature_of_each_algorithm_and_protocol_verifies_as_sshd_checks_it() {
    let makers: [(&str, MakeSigner); 2] =
        [("ed25519", ScriptedAuthenticator::ed25519), ("p256", ScriptedAuthenticator::ecdsa_p256)];
    for (label, make) in makers {
        for u2f in [false, true] {
            let signer = Arc::new(make());
            let device = if u2f { holding(&signer).u2f_only() } else { holding(&signer) };
            let rig = Rig::new(label, vec![("hidraw0", Node::Device(device.clone()))]);
            let (source, public, _file) =
                rig.source(&format!("{label}-{u2f}"), &signer, FLAG_USER_PRESENCE_REQUIRED);

            let signature =
                source.sign(DATA, SignFlags(0), &never_cancelled).unwrap_or_else(|error| {
                    panic!("({label}, u2f {u2f}): expected a signature | received: {error}")
                });

            let (flags, counter) = verify_as_sshd(&public.blob, DATA, &signature, true)
                .unwrap_or_else(|error| panic!("({label}, u2f {u2f}) signature: {error}"));
            assert_eq!(flags, AUTHENTICATOR_DATA_USER_PRESENT, "({label}, u2f {u2f})");
            // A CTAP2 device signs the check as well as the request, and counts both; a U2F
            // device's check-only authenticate signs nothing.
            assert_eq!(counter, if u2f { 42 } else { 43 }, "({label}, u2f {u2f})");
            assert_eq!(device.open_handles(), 0, "({label}, u2f {u2f}): expected the node closed");
            assert_eq!(rig.opened(), [rig.node("hidraw0")]);
        }
    }
}

#[test]
fn a_ctap2_key_is_asked_without_a_touch_first_and_then_with_one_for_the_hash_of_the_data() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer);
    let rig = Rig::new("ctap2-order", vec![("hidraw0", Node::Device(device.clone()))]);
    let (source, _, _file) = rig.source("ctap2-order", &signer, FLAG_USER_PRESENCE_REQUIRED);

    source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    assert_eq!(
        device.events(),
        [
            Event::Init,
            // The check, as OpenSSH makes it: no touch, a hash of zeros.
            Event::GetAssertion { user_presence: false, user_verification: false, hash: [0; 32] },
            Event::GetAssertion {
                user_presence: true,
                user_verification: false,
                hash: sha256(DATA)
            },
        ]
    );
}

#[test]
fn a_u2f_key_is_checked_without_a_touch_and_then_asked_with_one() {
    let signer = Arc::new(ScriptedAuthenticator::ecdsa_p256());
    let device = holding(&signer).u2f_only().touched(Touch::After(3));
    let rig = Rig::new("u2f-order", vec![("hidraw0", Node::Device(device.clone()))]);
    let (source, public, _file) = rig.source("u2f-order", &signer, FLAG_USER_PRESENCE_REQUIRED);

    let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    verify_as_sshd(&public.blob, DATA, &signature, true).unwrap();
    let events = device.events();
    assert_eq!(events.first(), Some(&Event::Init));
    assert_eq!(events.get(1), Some(&Event::U2fAuthenticate { control: 0x07 }));
    // "Conditions not satisfied" until the touch: the request is repeated.
    let asks = events.iter().filter(|e| **e == Event::U2fAuthenticate { control: 0x03 }).count();
    assert_eq!(asks, 4, "(touch requests): expected 3 untouched and 1 touched | {events:?}");
}

#[test]
fn a_key_that_needs_no_touch_signs_without_asking_for_one() {
    for u2f in [false, true] {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let device = if u2f { holding(&signer).u2f_only() } else { holding(&signer) };
        // A device that is never touched cannot sign for a key that wants a touch.
        let device = device.touched(Touch::Never);
        let rig = Rig::new("no-touch", vec![("hidraw0", Node::Device(device.clone()))]);
        let (source, public, _file) = rig.source(&format!("no-touch-{u2f}"), &signer, 0);

        let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

        let (flags, _) = verify_as_sshd(&public.blob, DATA, &signature, false).unwrap();
        assert_eq!(flags, 0, "(u2f {u2f}): expected no user-present flag");
        assert!(
            !device.events().iter().any(|event| matches!(
                event,
                Event::GetAssertion { user_presence: true, .. }
                    | Event::U2fAuthenticate { control: 0x03 }
            )),
            "(u2f {u2f}): expected no touch asked for | received: {:?}",
            device.events()
        );
    }
}

#[test]
fn only_the_device_that_holds_the_key_is_touched_and_a_wrong_one_never_blinks() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let wrong_ctap2 = ScriptedHidDevice::holding_nothing(&signer);
    let wrong_u2f = ScriptedHidDevice::holding_nothing(&signer).u2f_only();
    let right = holding(&signer);
    let later = holding(&signer);
    let rig = Rig::new(
        "several",
        vec![
            ("hidraw1", Node::Device(wrong_ctap2.clone())),
            ("hidraw2", Node::Device(wrong_u2f.clone())),
            ("hidraw3", Node::Device(right.clone())),
            ("hidraw4", Node::Device(later.clone())),
        ],
    );
    // A keyboard among them is not opened at all.
    rig.system.add("hidraw0", KEYBOARD_DESCRIPTOR);
    let (source, public, _file) = rig.source("several", &signer, FLAG_USER_PRESENCE_REQUIRED);

    let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    verify_as_sshd(&public.blob, DATA, &signature, true).unwrap();
    assert_eq!(
        assertions_asked(&wrong_ctap2),
        [(false, [0; 32])],
        "(wrong CTAP2 key): expected only the check, without a touch"
    );
    assert_eq!(
        wrong_u2f.events(),
        [Event::Init, Event::U2fAuthenticate { control: 0x07 }],
        "(wrong U2F key): expected only the check"
    );
    assert_eq!(assertions_asked(&right), [(false, [0; 32]), (true, sha256(DATA))]);
    // The first device that holds the key is asked, and the rest are not opened.
    assert_eq!(
        rig.opened(),
        [rig.node("hidraw1"), rig.node("hidraw2"), rig.node("hidraw3")],
        "(opened nodes): expected the keyboard skipped and the second right key left alone"
    );
    assert!(later.events().is_empty());
    for device in [&wrong_ctap2, &wrong_u2f, &right, &later] {
        assert_eq!(device.open_handles(), 0, "(handles): expected every node closed");
    }
}

#[test]
fn nodes_are_tried_in_numeric_order() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new(
        "numeric",
        vec![
            ("hidraw10", Node::Device(ScriptedHidDevice::holding_nothing(&signer))),
            ("hidraw9", Node::Device(ScriptedHidDevice::holding_nothing(&signer))),
            ("hidraw2", Node::Device(ScriptedHidDevice::holding_nothing(&signer))),
        ],
    );

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert_eq!(error.unwrap_err(), AuthenticatorError::CredentialNotFound);
    assert_eq!(rig.opened(), [rig.node("hidraw2"), rig.node("hidraw9"), rig.node("hidraw10")]);
}

#[test]
fn no_fido_device_is_no_device() {
    let rig = Rig::new("none", vec![]);
    rig.system.add("hidraw0", KEYBOARD_DESCRIPTOR);

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert_eq!(error.unwrap_err(), AuthenticatorError::NoDevice);
    assert!(rig.opened().is_empty());
}

#[test]
fn keys_that_do_not_hold_the_credential_are_not_found_and_nobody_is_touched() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let first = ScriptedHidDevice::holding_nothing(&signer);
    let second = ScriptedHidDevice::holding_nothing(&signer).u2f_only();
    let rig = Rig::new(
        "not-found",
        vec![("hidraw0", Node::Device(first.clone())), ("hidraw1", Node::Device(second.clone()))],
    );

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert_eq!(error.unwrap_err(), AuthenticatorError::CredentialNotFound);
    assert!(assertions_asked(&first).iter().all(|(touch, _)| !touch));
    assert!(!second.events().contains(&Event::U2fAuthenticate { control: 0x03 }));
}

#[test]
fn a_key_for_another_application_is_not_found_on_a_device_that_holds_the_handle() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new("other-app", vec![("hidraw0", Node::Device(holding(&signer)))]);
    let other = AssertionRequest { application: "other:", ..request(true, false) };

    let error = rig.authenticator.get_assertion(&other, &never_cancelled);

    assert_eq!(error.unwrap_err(), AuthenticatorError::CredentialNotFound);
}

#[test]
fn a_node_the_user_may_not_open_names_the_fix() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig =
        Rig::new("denied", vec![("hidraw0", Node::OpenFails(io::ErrorKind::PermissionDenied))]);
    let (source, _, _file) = rig.source("denied", &signer, FLAG_USER_PRESENCE_REQUIRED);

    let error = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap_err();

    let DeviceError::Failed(message) = &error else {
        panic!("(error): expected a failure | received: {error:?}");
    };
    assert!(
        message.contains("expected permission to use")
            && message.contains(&rig.node("hidraw0").display().to_string())
            && message.contains("permission denied")
            && message.contains("udev rule")
            && message.contains("uaccess")
            && message.contains("Security keys on Linux"),
        "(message): expected the node and the fix | received: {message}"
    );
}

#[test]
fn a_device_that_may_be_opened_is_used_when_another_may_not() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let right = holding(&signer);
    let rig = Rig::new(
        "denied-then-right",
        vec![
            ("hidraw0", Node::OpenFails(io::ErrorKind::PermissionDenied)),
            ("hidraw1", Node::Device(right.clone())),
        ],
    );
    let (source, public, _file) =
        rig.source("denied-then-right", &signer, FLAG_USER_PRESENCE_REQUIRED);

    let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    verify_as_sshd(&public.blob, DATA, &signature, true).unwrap();
}

#[test]
fn a_denied_node_outranks_keys_that_do_not_hold_the_credential() {
    // The key may be the one behind the node that cannot be opened, so "not found" would
    // send the user looking in the wrong place.
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new(
        "denied-and-wrong",
        vec![
            ("hidraw0", Node::Device(ScriptedHidDevice::holding_nothing(&signer))),
            ("hidraw1", Node::OpenFails(io::ErrorKind::PermissionDenied)),
        ],
    );

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(
        matches!(&error, Err(AuthenticatorError::Failed(message)) if message.contains("permission denied")),
        "received: {error:?}"
    );
}

#[test]
fn a_node_that_cannot_be_opened_for_another_reason_is_skipped_and_named() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new("gone-node", vec![("hidraw0", Node::OpenFails(io::ErrorKind::NotFound))]);

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    let Err(AuthenticatorError::Failed(message)) = &error else {
        panic!("(error): expected a failure | received: {error:?}");
    };
    assert!(
        message.starts_with("(security key): expected a device that answers | received: ")
            && message.contains("hidraw0"),
        "received: {message}"
    );
    drop(signer);
}

#[test]
fn a_busy_device_is_skipped_and_the_next_one_signs() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let busy = holding(&signer);
    busy.fault(Fault::HidError(0x06));
    let rig = Rig::new(
        "busy",
        vec![("hidraw0", Node::Device(busy.clone())), ("hidraw1", Node::Device(holding(&signer)))],
    );
    let (source, public, _file) = rig.source("busy", &signer, FLAG_USER_PRESENCE_REQUIRED);

    let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    verify_as_sshd(&public.blob, DATA, &signature, true).unwrap();
}

#[test]
fn a_busy_device_alone_is_reported_with_the_reason() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let busy = holding(&signer);
    busy.fault(Fault::HidError(0x06));
    let rig = Rig::new("busy-alone", vec![("hidraw0", Node::Device(busy))]);

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(
        matches!(&error, Err(AuthenticatorError::Failed(message)) if message.contains("channel busy")),
        "received: {error:?}"
    );
}

#[test]
fn a_device_that_speaks_neither_protocol_is_skipped() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new(
        "neither",
        vec![
            ("hidraw0", Node::Device(holding(&signer).speaking_neither())),
            ("hidraw1", Node::Device(holding(&signer))),
        ],
    );

    let assertion = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(assertion.is_ok(), "received: {assertion:?}");
    let alone = Rig::new(
        "neither-alone",
        vec![("hidraw0", Node::Device(holding(&signer).speaking_neither()))],
    );
    let error = alone.authenticator.get_assertion(&request(true, false), &never_cancelled);
    assert!(
        matches!(&error, Err(AuthenticatorError::Failed(message)) if message.contains("neither CTAP2 nor U2F")),
        "received: {error:?}"
    );
}

#[test]
fn a_device_that_answers_the_check_with_garbage_is_skipped() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let garbage = holding(&signer);
    // A CBOR answer that is a success with a body that is not a map.
    garbage.fault(Fault::Reports(Box::new(|channel| {
        crate::security_key::ctap::ctaphid::encode_message(channel, COMMAND_CBOR, &[0x00, 0x01])
            .unwrap()
    })));
    let rig = Rig::new(
        "garbage",
        vec![("hidraw0", Node::Device(garbage)), ("hidraw1", Node::Device(holding(&signer)))],
    );

    let assertion = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(assertion.is_ok(), "received: {assertion:?}");
}

#[test]
fn a_touch_that_takes_many_keepalives_still_signs_and_nothing_is_cancelled() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer).touched(Touch::After(40));
    let rig = Rig::new("keepalive", vec![("hidraw0", Node::Device(device.clone()))]);
    let (source, public, _file) = rig.source("keepalive", &signer, FLAG_USER_PRESENCE_REQUIRED);

    let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    verify_as_sshd(&public.blob, DATA, &signature, true).unwrap();
    assert!(!device.events().contains(&Event::Cancel));
}

#[test]
fn a_client_that_leaves_cancels_the_request_on_the_device_and_closes_it() {
    for u2f in [false, true] {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let device = holding(&signer).touched(Touch::Never);
        let device = if u2f { device.u2f_only() } else { device };
        let rig = Rig::new("leaves", vec![("hidraw0", Node::Device(device.clone()))]);
        let (source, _, _file) =
            rig.source(&format!("leaves-{u2f}"), &signer, FLAG_USER_PRESENCE_REQUIRED);
        let looks = AtomicUsize::new(0);
        let gone_after_a_while = || looks.fetch_add(1, Ordering::SeqCst) >= 12;

        let error = source.sign(DATA, SignFlags(0), &gone_after_a_while).unwrap_err();

        assert!(matches!(error, DeviceError::Refused(_)), "(u2f {u2f}) received: {error:?}");
        if !u2f {
            assert!(
                device.events().contains(&Event::Cancel),
                "(events): expected CTAPHID_CANCEL | received: {:?}",
                device.events()
            );
        }
        assert!(!device.is_waiting_for_a_touch(), "(u2f {u2f}): expected the request ended");
        assert_eq!(device.open_handles(), 0, "(u2f {u2f}): expected the node closed");
    }
}

#[test]
fn a_client_gone_before_the_request_opens_no_device() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new("gone-first", vec![("hidraw0", Node::Device(holding(&signer)))]);

    let error = rig.authenticator.get_assertion(&request(true, false), &|| true);

    assert_eq!(error.unwrap_err(), AuthenticatorError::Cancelled);
    assert!(rig.opened().is_empty());
}

#[test]
fn a_client_that_leaves_while_the_keys_are_being_asked_stops_before_the_next_one() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let second = ScriptedHidDevice::holding_nothing(&signer);
    let rig = Rig::new(
        "gone-between",
        vec![
            ("hidraw0", Node::Device(ScriptedHidDevice::holding_nothing(&signer))),
            ("hidraw1", Node::Device(second.clone())),
        ],
    );
    let opener = Arc::clone(&rig.opener);
    // Gone as soon as the first device has been opened.
    let gone = move || !opener.opened().is_empty();

    let error = rig.authenticator.get_assertion(&request(true, false), &gone);

    assert_eq!(error.unwrap_err(), AuthenticatorError::Cancelled);
    assert_eq!(rig.opened(), [rig.node("hidraw0")]);
}

#[test]
fn a_client_that_leaves_once_a_device_is_open_does_not_ask_it_for_a_channel() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = ScriptedHidDevice::holding_nothing(&signer);
    let rig = Rig::new("gone-at-open", vec![("hidraw0", Node::Device(device.clone()))]);
    let opener = Arc::clone(&rig.opener);
    let gone = move || !opener.opened().is_empty();

    let error = rig.authenticator.get_assertion(&request(true, false), &gone);

    assert_eq!(error.unwrap_err(), AuthenticatorError::Cancelled);
    assert!(
        device.events().is_empty(),
        "(events): expected nothing sent | received: {:?}",
        device.events()
    );
    assert_eq!(device.open_handles(), 0, "(device): expected the node closed");
}

#[test]
fn a_touch_that_does_not_come_in_time_times_out_and_cancels() {
    for u2f in [false, true] {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let device = holding(&signer).touched(Touch::Never);
        let device = if u2f { device.u2f_only() } else { device };
        let rig = Rig::new("timeout", vec![("hidraw0", Node::Device(device.clone()))]);
        let short = AssertionRequest { timeout: Duration::from_millis(80), ..request(true, false) };

        let error = rig.authenticator.get_assertion(&short, &never_cancelled);

        assert_eq!(error.unwrap_err(), AuthenticatorError::TimedOut, "(u2f {u2f})");
        if !u2f {
            assert!(device.events().contains(&Event::Cancel), "(u2f {u2f}): expected a cancel");
        }
        assert_eq!(device.open_handles(), 0);
    }
}

#[test]
fn a_key_unplugged_while_it_waits_for_the_touch_is_no_device() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer).touched(Touch::Never);
    device.unplug_after_reads(6);
    let rig = Rig::new("unplugged", vec![("hidraw0", Node::Device(device.clone()))]);

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert_eq!(error.unwrap_err(), AuthenticatorError::NoDevice);
    assert_eq!(device.open_handles(), 0);
}

#[test]
fn a_key_unplugged_while_it_is_asked_if_it_holds_the_key_is_skipped() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let gone = holding(&signer);
    gone.unplug_after_reads(1);
    let rig = Rig::new(
        "unplugged-early",
        vec![("hidraw0", Node::Device(gone)), ("hidraw1", Node::Device(holding(&signer)))],
    );

    let assertion = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(assertion.is_ok(), "received: {assertion:?}");
}

#[test]
fn the_device_ending_the_request_is_reported_as_the_device_said() {
    // The check is the first request the signer sees, and is let through.
    for (scripted, expected) in [
        (Scripted::Fails(AuthenticatorError::Cancelled), AuthenticatorError::Cancelled),
        (Scripted::Fails(AuthenticatorError::TimedOut), AuthenticatorError::TimedOut),
        (
            Scripted::Fails(AuthenticatorError::CredentialNotFound),
            AuthenticatorError::CredentialNotFound,
        ),
    ] {
        let signer = Arc::new(ScriptedAuthenticator::ed25519());
        let rig = Rig::new("device-ends", vec![("hidraw0", Node::Device(holding(&signer)))]);
        signer.next(Scripted::SignsWithoutTouch);
        signer.next(scripted.clone());

        let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

        assert_eq!(error.unwrap_err(), expected, "(scripted {scripted:?})");
    }
}

#[test]
fn an_error_the_device_gives_without_a_name_in_this_agent_is_reported_with_its_number() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new("unspecified", vec![("hidraw0", Node::Device(holding(&signer)))]);
    signer.next(Scripted::SignsWithoutTouch);
    signer.next(Scripted::Fails(AuthenticatorError::Failed("anything".into())));

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(
        matches!(&error, Err(AuthenticatorError::Failed(message)) if message.contains("0x7f")),
        "received: {error:?}"
    );
}

#[test]
fn a_verify_required_key_signs_on_a_device_that_checks_the_user_itself() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer).with_built_in_user_verification();
    let rig = Rig::new("verify-built-in", vec![("hidraw0", Node::Device(device.clone()))]);
    let flags = FLAG_USER_PRESENCE_REQUIRED | FLAG_USER_VERIFICATION_REQUIRED;
    let (source, public, _file) = rig.source("verify-built-in", &signer, flags);

    let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    let (signed_flags, _) = verify_as_sshd(&public.blob, DATA, &signature, true).unwrap();
    assert_eq!(signed_flags, AUTHENTICATOR_DATA_USER_PRESENT | AUTHENTICATOR_DATA_USER_VERIFIED);
    assert!(device.events().contains(&Event::GetAssertion {
        user_presence: true,
        user_verification: true,
        hash: sha256(DATA)
    }));
}

#[test]
fn a_verify_required_key_on_a_device_that_needs_a_pin_is_refused_with_the_reason_and_no_touch() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer);
    let rig = Rig::new("verify-pin", vec![("hidraw0", Node::Device(device.clone()))]);
    let flags = FLAG_USER_PRESENCE_REQUIRED | FLAG_USER_VERIFICATION_REQUIRED;
    let (source, _, _file) = rig.source("verify-pin", &signer, flags);

    let error = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap_err();

    let DeviceError::Failed(message) = &error else {
        panic!("(error): expected a failure | received: {error:?}");
    };
    assert!(
        message.contains("verify-required") && message.contains("PIN"),
        "(message): expected the reason | received: {message}"
    );
    assert_eq!(
        assertions_asked(&device),
        [(false, [0; 32])],
        "(device): expected only the check, and no touch asked for"
    );
    assert_eq!(device.open_handles(), 0);
}

#[test]
fn a_verify_required_key_on_a_u2f_only_device_is_refused_with_the_reason() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer).u2f_only();
    let rig = Rig::new("verify-u2f", vec![("hidraw0", Node::Device(device.clone()))]);

    let error = rig.authenticator.get_assertion(&request(true, true), &never_cancelled);

    assert!(
        matches!(&error, Err(AuthenticatorError::Failed(message)) if message.contains("CTAP1")),
        "received: {error:?}"
    );
    assert!(!device.events().contains(&Event::U2fAuthenticate { control: 0x03 }));
}

#[test]
fn a_device_that_holds_the_key_and_wants_a_touch_even_for_the_check_still_signs() {
    // UP_REQUIRED (0x3b) in answer to the check says the credential is there.
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer);
    device.fault(Fault::Reports(Box::new(|channel| {
        crate::security_key::ctap::ctaphid::encode_message(channel, COMMAND_CBOR, &[0x3b]).unwrap()
    })));
    let rig = Rig::new("up-required", vec![("hidraw0", Node::Device(device.clone()))]);
    let (source, public, _file) = rig.source("up-required", &signer, FLAG_USER_PRESENCE_REQUIRED);

    let signature = source.sign(DATA, SignFlags(0), &never_cancelled).unwrap();

    verify_as_sshd(&public.blob, DATA, &signature, true).unwrap();
}

#[test]
fn a_device_that_wants_a_pin_it_was_not_asked_for_is_reported_with_the_status() {
    // A device that answers the check with PIN_REQUIRED (0x36) is skipped with the status.
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let wants_pin = holding(&signer);
    wants_pin.fault(Fault::Reports(Box::new(|channel| {
        crate::security_key::ctap::ctaphid::encode_message(channel, COMMAND_CBOR, &[0x36]).unwrap()
    })));
    let rig = Rig::new("wants-pin", vec![("hidraw0", Node::Device(wants_pin))]);

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(
        matches!(&error, Err(AuthenticatorError::Failed(message)) if message.contains("PIN")),
        "received: {error:?}"
    );
}

#[test]
fn a_second_request_while_one_is_open_is_refused_and_a_later_one_is_served() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let device = holding(&signer).touched(Touch::Never);
    let rig = Rig::new("in-flight", vec![("hidraw0", Node::Device(device.clone()))]);
    let leave = AtomicBool::new(false);

    thread::scope(|scope| {
        let first = scope.spawn(|| {
            rig.authenticator.get_assertion(&request(true, false), &|| leave.load(Ordering::SeqCst))
        });
        while !device.is_waiting_for_a_touch() {
            thread::yield_now();
        }

        let second = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

        assert_eq!(second.unwrap_err(), OpenRequest::refusal());
        leave.store(true, Ordering::SeqCst);
        assert_eq!(first.join().unwrap().unwrap_err(), AuthenticatorError::Cancelled);
    });

    // Once the first has ended, the devices are free again.
    let later = rig.authenticator.get_assertion(&request(false, false), &never_cancelled);
    assert!(later.is_ok(), "received: {later:?}");
}

#[test]
fn the_request_is_released_when_it_ends_with_an_error() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let rig = Rig::new("released", vec![("hidraw0", Node::Device(holding_nothing_for(&signer)))]);

    for _ in 0..3 {
        let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);
        assert_eq!(error.unwrap_err(), AuthenticatorError::CredentialNotFound);
    }
}

fn holding_nothing_for(signer: &Arc<ScriptedAuthenticator>) -> ScriptedHidDevice {
    ScriptedHidDevice::holding_nothing(signer)
}

#[test]
fn a_device_answering_with_the_wrong_command_is_a_protocol_error_not_a_signature() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    let odd = holding(&signer);
    odd.fault(Fault::Reports(Box::new(|channel| {
        crate::security_key::ctap::ctaphid::encode_message(channel, COMMAND_MSG, &[0x00]).unwrap()
    })));
    let rig = Rig::new("wrong-command", vec![("hidraw0", Node::Device(odd))]);

    let error = rig.authenticator.get_assertion(&request(true, false), &never_cancelled);

    assert!(
        matches!(&error, Err(AuthenticatorError::Failed(message)) if message.contains("in answer to a CBOR request")),
        "received: {error:?}"
    );
}

#[test]
fn describing_an_error_gives_a_reason_for_each_kind() {
    for (error, expected) in [
        (AuthenticatorError::NoDevice, "went away"),
        (AuthenticatorError::CredentialNotFound, "no such credential"),
        (AuthenticatorError::Cancelled, "refused"),
        (AuthenticatorError::TimedOut, "in time"),
        (AuthenticatorError::Failed("because".into()), "because"),
    ] {
        assert!(describe(&error).contains(expected), "(error {error:?})");
    }
}

#[test]
fn a_nonce_is_eight_random_bytes_that_differ_between_requests() {
    let first = random_nonce().unwrap();
    let second = random_nonce().unwrap();

    assert_ne!(first, second, "(nonces): expected two draws to differ");
}
