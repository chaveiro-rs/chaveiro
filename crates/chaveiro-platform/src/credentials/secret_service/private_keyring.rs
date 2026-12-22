// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of the Secret Service store against a real provider, GNOME Keyring, on a session
//! bus of its own.
//!
//! The bus is a `dbus-daemon` with a configuration that has no service directory, so
//! nothing is started on demand, listening on a socket in a scratch directory. The keyring
//! gets `HOME` and the XDG directories in the same scratch directory, an empty environment
//! otherwise, and the address of that bus: it cannot reach the user's session bus or
//! `~/.local/share/keyrings`.
//!
//! They run only with `CHAVEIRO_TEST_SECRET_SERVICE=1`, as the `sshd` tests need
//! `CHAVEIRO_TEST_SSHD=1`, and then fail when `dbus-daemon` or `gnome-keyring-daemon` is
//! missing. `CHAVEIRO_TEST_GNOME_KEYRING_DAEMON` names the keyring's executable when it is
//! not on `PATH`.

// Test-only helpers: a harness that cannot start must stop the test with its reason. Clippy's
// allowance for tests does not see through the `all(test, ...)` condition that gates this
// module.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::bus::BusCalls;
use super::{SecretServiceCalls, SecretServiceStore, attributes_of};
use crate::credentials::file::FileCredentialStore;
use crate::credentials::tests::{check_invalid_names_are_refused, check_store_contract};
use crate::credentials::{CredentialStore, MAX_SECRET_LENGTH, secret_service_or_files};
use crate::scratch_directory::ScratchDirectory;

const ENABLE_VARIABLE: &str = "CHAVEIRO_TEST_SECRET_SERVICE";
const KEYRING_VARIABLE: &str = "CHAVEIRO_TEST_GNOME_KEYRING_DAEMON";
/// The password the test keyring is created and unlocked with.
const KEYRING_PASSWORD: &str = "chaveiro-test-keyring-password";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);

/// A `dbus-daemon` and the keyring on it, both stopped and removed on drop.
struct PrivateSession {
    scratch: ScratchDirectory,
    bus: Child,
    keyring: Option<Child>,
    keyring_executable: PathBuf,
    address: String,
}

/// The first `name` on `PATH`.
fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
}

impl PrivateSession {
    /// A session with the keyring running, or `None` when these tests are not enabled.
    ///
    /// # Panics
    ///
    /// When the tests are enabled and `dbus-daemon` or the keyring is not there.
    fn start(label: &str, unlock: bool) -> Option<Self> {
        if std::env::var_os(ENABLE_VARIABLE).is_none_or(|value| value != "1") {
            eprintln!("skipped ({label}): set {ENABLE_VARIABLE}=1 to run it against GNOME Keyring");
            return None;
        }
        let dbus_daemon = on_path("dbus-daemon").unwrap_or_else(|| {
            panic!("({ENABLE_VARIABLE}=1): expected dbus-daemon on PATH | received: none")
        });
        let keyring_executable = std::env::var_os(KEYRING_VARIABLE)
            .map(PathBuf::from)
            .or_else(|| on_path("gnome-keyring-daemon"))
            .unwrap_or_else(|| {
                panic!(
                    "({ENABLE_VARIABLE}=1): expected gnome-keyring-daemon on PATH or in \
                     {KEYRING_VARIABLE} | received: none"
                )
            });
        let scratch = ScratchDirectory::new(&format!("keyring-{label}"));
        let root = scratch.path();
        for directory in ["", "home", "data", "config", "cache", "run", "run/keyring"] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root.join(directory))
                .expect("scratch directory");
        }
        let socket = root.join("bus");
        let configuration = root.join("bus.conf");
        fs::write(&configuration, bus_configuration(&socket)).expect("bus configuration");
        let bus = Command::new(dbus_daemon)
            .arg(format!("--config-file={}", configuration.display()))
            .arg("--nofork")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon starts");
        let mut session = Self {
            scratch,
            bus,
            keyring: None,
            keyring_executable,
            address: format!("unix:path={}", socket.display()),
        };
        wait_for(&format!("the bus socket {}", socket.display()), || socket.exists());
        session.start_keyring(unlock);
        Some(session)
    }

    /// Starts the keyring on the bus. With `unlock` it creates the `login` collection when
    /// there is none and opens it with [`KEYRING_PASSWORD`]; without, it leaves what is on
    /// disk locked.
    fn start_keyring(&mut self, unlock: bool) {
        let root = self.scratch.path();
        let mut command = Command::new(&self.keyring_executable);
        command
            .args(["--foreground", "--components=secrets"])
            .env_clear()
            .env("HOME", root.join("home"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("DBUS_SESSION_BUS_ADDRESS", &self.address)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // The keyring was installed beside its libraries in a scratch prefix, perhaps.
        for variable in ["PATH", "LD_LIBRARY_PATH"] {
            if let Some(value) = std::env::var_os(variable) {
                command.env(variable, value);
            }
        }
        if unlock {
            command.arg("--unlock").stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }
        let mut keyring = command.spawn().expect("gnome-keyring-daemon starts");
        if let Some(mut stdin) = keyring.stdin.take() {
            writeln!(stdin, "{KEYRING_PASSWORD}").expect("the password reaches the keyring");
        }
        self.keyring = Some(keyring);
        let address = self.address.clone();
        wait_for("the keyring to claim org.freedesktop.secrets", move || {
            BusCalls::at_address(&address).default_collection().is_ok()
        });
    }

    fn stop_keyring(&mut self) {
        if let Some(mut keyring) = self.keyring.take() {
            let _ = keyring.kill();
            let _ = keyring.wait();
        }
    }

    fn calls(&self) -> BusCalls {
        BusCalls::at_address(&self.address)
    }
}

impl Drop for PrivateSession {
    fn drop(&mut self) {
        self.stop_keyring();
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

/// A bus that listens on `socket` only, starts no service and lets its owner do anything.
fn bus_configuration(socket: &Path) -> String {
    format!(
        r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
        socket.display()
    )
}

/// Polls `ready` until it holds.
///
/// # Panics
///
/// When it does not within [`STARTUP_TIMEOUT`].
fn wait_for(what: &str, ready: impl Fn() -> bool) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "(wait for {what}): expected it within {STARTUP_TIMEOUT:?} | received: nothing"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A `Get` of `property` on `interface` of the object at `path`, on the session's bus, as
/// the text zvariant prints it.
fn read_property(session: &PrivateSession, path: &str, interface: &str, property: &str) -> String {
    let connection = zbus::blocking::connection::Builder::address(session.address.as_str())
        .and_then(zbus::blocking::connection::Builder::build)
        .expect("connection to the private bus");
    let reply = connection
        .call_method(
            Some("org.freedesktop.secrets"),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, property),
        )
        .expect("property read");
    let value: zbus::zvariant::OwnedValue = reply.body().deserialize().expect("property value");
    format!("{value:?}")
}

fn private_store(session: &PrivateSession, namespace: &str) -> SecretServiceStore<BusCalls> {
    SecretServiceStore::open(session.calls(), namespace).unwrap_or_else(|reason| {
        panic!("(open the test keyring): expected a store | received: {reason}")
    })
}

#[test]
fn a_real_provider_meets_the_store_contract() {
    let Some(session) = PrivateSession::start("contract", true) else { return };
    let store = private_store(&session, "chaveiro-test-real-contract");
    assert_eq!(store.collection_label(), "Login", "(label of the test keyring's collection)");
    check_store_contract(&store, "");
    check_invalid_names_are_refused(&store);
}

#[test]
fn a_real_provider_keeps_bytes_and_shows_a_label_and_attributes() {
    let Some(session) = PrivateSession::start("items", true) else { return };
    let namespace = "chaveiro-test-real-items";
    let store = private_store(&session, namespace);
    let binary = [0xFF, 0x00, 0xC3, 0x28];
    store.set("binary", &binary).unwrap();
    store.set("api-key", b"client-secret").unwrap();
    assert_eq!(store.get("binary").unwrap().unwrap().expose(), binary);
    assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"client-secret");

    let calls = session.calls();
    let collection = calls.default_collection().unwrap().unwrap();
    let [item] = &calls.find_items(&collection, &attributes_of(namespace, "api-key")).unwrap()[..]
    else {
        panic!("(items named api-key): expected exactly one");
    };
    let label = read_property(&session, item, "org.freedesktop.Secret.Item", "Label");
    assert!(
        label.contains("chaveiro (chaveiro-test-real-items): api-key"),
        "(label of the item): expected the application, namespace and name | received: {label}"
    );
    let attributes = read_property(&session, item, "org.freedesktop.Secret.Item", "Attributes");
    for expected in ["application", "chaveiro", "xdg:schema", "namespace", "name", "api-key"] {
        assert!(
            attributes.contains(expected),
            "(attributes of the item): expected {expected:?} | received: {attributes}"
        );
    }
    // The largest secret the stores accept fits the provider.
    let largest = vec![b'x'; MAX_SECRET_LENGTH];
    store.set("largest", &largest).unwrap();
    assert_eq!(store.get("largest").unwrap().unwrap().expose(), largest);
}

#[test]
fn a_real_provider_keeps_two_namespaces_apart() {
    let Some(session) = PrivateSession::start("namespaces", true) else { return };
    let first = private_store(&session, "chaveiro-test-real-first");
    let second = private_store(&session, "chaveiro-test-real-second");
    first.set("api-key", b"one").unwrap();
    assert!(second.get("api-key").unwrap().is_none(), "(other namespace): expected None");
    assert!(!second.delete("api-key").unwrap(), "(delete in the other namespace): expected false");
    assert_eq!(first.get("api-key").unwrap().unwrap().expose(), b"one");
}

#[test]
fn a_real_provider_gets_the_files_of_an_earlier_version() {
    let Some(session) = PrivateSession::start("migration", true) else { return };
    let state = ScratchDirectory::new("keyring-migration-state");
    let files = FileCredentialStore::new(state.path());
    files.set("api-key", b"from a file").unwrap();
    let selected =
        secret_service_or_files(session.calls(), state.path(), "chaveiro-test-real-move");
    assert_eq!(selected.description, "Secret Service, collection \"Login\"");
    assert_eq!(selected.store.get("api-key").unwrap().unwrap().expose(), b"from a file");
    assert!(
        !state.path().join("credentials").join("api-key").exists(),
        "(old file): expected it removed once the keyring held the secret"
    );
    // A second instance of the store, as after a restart, reads it from the keyring.
    let again = secret_service_or_files(session.calls(), state.path(), "chaveiro-test-real-move");
    assert_eq!(again.store.get("api-key").unwrap().unwrap().expose(), b"from a file");
}

/// The keyring is locked and needs its password: the agent does not prompt, so the store is
/// not opened, and nothing waits for an answer.
#[test]
fn a_real_locked_collection_is_left_to_the_files_without_a_prompt() {
    let Some(mut session) = PrivateSession::start("locked", true) else { return };
    private_store(&session, "chaveiro-test-real-locked").set("api-key", b"kept").unwrap();
    session.stop_keyring();
    // On disk it is `login`, locked, and the provider offers it under the default alias.
    session.start_keyring(false);

    let began = Instant::now();
    let state = ScratchDirectory::new("keyring-locked-state");
    let selected =
        secret_service_or_files(session.calls(), state.path(), "chaveiro-test-real-locked");
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "(time to give up on a locked collection): expected under 10 s | received: {:?}",
        began.elapsed()
    );
    assert!(
        selected.description.contains("not the Secret Service")
            && selected.description.contains("only with a prompt"),
        "(description with a locked collection): expected the files and the prompt | received: {}",
        selected.description
    );
    let _: io::Result<()> = selected.store.set("api-key", b"in a file");
    assert!(state.path().join("credentials").join("api-key").exists());
}

/// A provider that is not on the bus at all: no store, and the reason names the call.
#[test]
fn a_bus_without_a_provider_is_left_to_the_files() {
    let Some(mut session) = PrivateSession::start("absent", true) else { return };
    session.stop_keyring();
    let state = ScratchDirectory::new("keyring-absent-state");
    let selected =
        secret_service_or_files(session.calls(), state.path(), "chaveiro-test-real-absent");
    assert!(
        selected.description.contains("not the Secret Service")
            && selected.description.contains("secret service"),
        "(description without a provider): expected the files and the failed call | received: {}",
        selected.description
    );
}
