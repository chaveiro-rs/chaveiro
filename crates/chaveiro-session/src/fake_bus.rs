// SPDX-License-Identifier: MIT OR Apache-2.0

//! An in-process stand-in for a D-Bus daemon, for end-to-end tests of the Linux backend.
//!
//! [`FakeBus`] listens on a Unix socket in the temp directory, serves one client at a time, performs
//! the SASL handshake, and answers `Hello`, `AddMatch`, `GetNameOwner`, `GetSession` and
//! `Inhibit` the way the system bus with logind does. Tests then [`FakeBus::emit`] signals
//! built with [`FakeBus::signal`].
//!
//! An inhibitor it grants is one end of a socket pair, sent to the client with
//! `SCM_RIGHTS`; the fake keeps the other end, which reads end-of-file once the client has
//! closed its descriptor, as logind sees an inhibitor released.

// Sending a descriptor takes `sendmsg`, which std does not wrap.
#![allow(unsafe_code)]

use std::io::{self, Read, Write};
use std::mem;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use crate::dbus::{self, BusAddress, Endian, MessageType, Outgoing, Writer};
use crate::linux::{Bus, BusCandidates};
use crate::test_support::PATIENCE;

/// The unique name the fake gives logind.
pub(crate) const LOGIN1_OWNER: &str = ":1.2";
/// The object path of the caller's session.
pub(crate) const SESSION_PATH: &str = "/org/freedesktop/login1/session/_32";
/// The unique name the fake gives its client.
pub(crate) const CLIENT_NAME: &str = ":1.42";

/// How the fake bus answers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FakeBusScript {
    pub(crate) accept_auth: bool,
    /// `None` makes `GetNameOwner(org.freedesktop.login1)` fail, as without logind.
    pub(crate) login1_owner: Option<&'static str>,
    /// `None` makes `GetSession("auto")` fail, as for a process outside any session.
    pub(crate) session_path: Option<&'static str>,
    /// `false` answers `NEGOTIATE_UNIX_FD` with `ERROR`, as a bus that passes no
    /// descriptors does.
    pub(crate) agree_unix_fds: bool,
    /// `false` refuses `Inhibit` with `AccessDenied`, as polkit may.
    pub(crate) grant_inhibitors: bool,
}

impl FakeBusScript {
    /// A system bus with logind and a caller inside a session.
    pub(crate) const LOGIND: FakeBusScript = FakeBusScript {
        accept_auth: true,
        login1_owner: Some(LOGIN1_OWNER),
        session_path: Some(SESSION_PATH),
        agree_unix_fds: true,
        grant_inhibitors: true,
    };
}

/// An inhibitor the fake granted.
struct FakeInhibitor {
    /// The `ssss` arguments of the `Inhibit` call: what, who, why, mode.
    arguments: Vec<String>,
    /// The fake's end of the pair whose other end went to the client.
    kept_end: UnixStream,
}

impl FakeInhibitor {
    /// Whether the client still holds its descriptor: its end closed reads as end-of-file.
    fn is_held(&self) -> bool {
        if self.kept_end.set_nonblocking(true).is_err() {
            return false;
        }
        let mut byte = [0u8; 1];
        match (&self.kept_end).read(&mut byte) {
            Ok(0) => false,
            Ok(_) => true,
            Err(error) => error.kind() == io::ErrorKind::WouldBlock,
        }
    }
}

/// The fake daemon. Dropping it removes the socket file.
pub(crate) struct FakeBus {
    path: PathBuf,
    /// What `GetSession` answers from now on, [`FakeBusScript::session_path`] at first.
    session_path: Arc<Mutex<Option<&'static str>>>,
    /// The write side of the accepted connection, shared by replies and emitted signals so
    /// that messages never interleave.
    client: Arc<Mutex<Option<UnixStream>>>,
    /// What the client sent: the AUTH line, `NEGOTIATE_UNIX_FD` when it asked for
    /// descriptors, then `Interface.Member(first string argument)`.
    calls: Arc<Mutex<Vec<String>>>,
    /// Every inhibitor granted, oldest first.
    inhibitors: Arc<Mutex<Vec<FakeInhibitor>>>,
    next_serial: AtomicU32,
}

impl FakeBus {
    pub(crate) fn start(script: FakeBusScript) -> FakeBus {
        static NEXT_SOCKET: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "chaveiro-session-bus-{}-{}",
            std::process::id(),
            NEXT_SOCKET.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let bus = FakeBus {
            path,
            session_path: Arc::new(Mutex::new(script.session_path)),
            client: Arc::new(Mutex::new(None)),
            calls: Arc::new(Mutex::new(Vec::new())),
            inhibitors: Arc::new(Mutex::new(Vec::new())),
            next_serial: AtomicU32::new(1000),
        };
        let session_path = Arc::clone(&bus.session_path);
        let client = Arc::clone(&bus.client);
        let calls = Arc::clone(&bus.calls);
        let inhibitors = Arc::clone(&bus.inhibitors);
        thread::spawn(move || {
            // Until the test process ends, for a client that connects again.
            while let Ok((stream, _)) = listener.accept() {
                // The client hanging up ends the conversation; nothing to report.
                let _ = serve(stream, script, &session_path, &client, &calls, &inhibitors);
            }
        });
        bus
    }

    /// Changes what `GetSession("auto")` answers, as a login or a logout does.
    pub(crate) fn set_session_path(&self, path: Option<&'static str>) {
        *self.session_path.lock().unwrap() = path;
    }

    /// Waits until a client has subscribed `expected` times to the screen savers, each time
    /// over its own connection.
    pub(crate) fn expect_connections(&self, expected: usize) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let calls = self.calls();
            let received =
                calls.iter().filter(|call| call.contains("org.gnome.ScreenSaver")).count();
            if received == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "(connections): expected {expected} subscribed | received: {received}"
            );
            thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// The arguments of each inhibitor granted so far, oldest first.
    pub(crate) fn inhibitor_arguments(&self) -> Vec<Vec<String>> {
        self.inhibitors
            .lock()
            .unwrap()
            .iter()
            .map(|inhibitor| inhibitor.arguments.clone())
            .collect()
    }

    /// Whether each inhibitor granted so far is still held by the client, oldest first.
    pub(crate) fn inhibitors_held(&self) -> Vec<bool> {
        self.inhibitors.lock().unwrap().iter().map(FakeInhibitor::is_held).collect()
    }

    /// Waits until [`FakeBus::inhibitors_held`] is `expected`, and fails with what it was
    /// after [`PATIENCE`]: the client takes and releases inhibitors on its reader thread.
    pub(crate) fn expect_inhibitors_held(&self, expected: &[bool], context: &str) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let held = self.inhibitors_held();
            if held == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "({context}): expected inhibitors held {expected:?} | received: {held:?}"
            );
            thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub(crate) fn candidates(&self, bus: Bus) -> BusCandidates {
        BusCandidates {
            bus,
            addresses: vec![BusAddress::Path(self.path.clone())],
            source: "the fake bus".to_owned(),
        }
    }

    pub(crate) fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// A signal message from `sender`, in little-endian order.
    pub(crate) fn signal(
        &self,
        sender: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Vec<u8> {
        dbus::encode(
            Endian::Little,
            &Outgoing {
                message_type: MessageType::Signal,
                serial: self.next_serial.fetch_add(1, Ordering::Relaxed),
                path,
                interface,
                member,
                sender,
                signature,
                body,
                ..Outgoing::EMPTY
            },
        )
    }

    /// Sends raw bytes to the connected client.
    pub(crate) fn emit(&self, bytes: &[u8]) {
        let mut client = self.client.lock().unwrap();
        let stream = client.as_mut().expect("(FakeBus): expected a connected client");
        stream.write_all(bytes).unwrap();
    }

    /// Hangs up on the client, as a bus that restarts does.
    pub(crate) fn disconnect(&self) {
        if let Some(stream) = self.client.lock().unwrap().take() {
            stream.shutdown(Shutdown::Both).unwrap();
        }
    }
}

impl Drop for FakeBus {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn serve(
    mut stream: UnixStream,
    script: FakeBusScript,
    session_path: &Mutex<Option<&'static str>>,
    client: &Mutex<Option<UnixStream>>,
    calls: &Mutex<Vec<String>>,
    inhibitors: &Mutex<Vec<FakeInhibitor>>,
) -> io::Result<()> {
    let mut nul = [0u8; 1];
    stream.read_exact(&mut nul)?;
    assert_eq!(nul, [0], "(FakeBus): expected the credentials byte first");
    let auth = read_line(&mut stream)?;
    calls.lock().unwrap().push(auth);
    if !script.accept_auth {
        return stream.write_all(b"REJECTED EXTERNAL\r\n");
    }
    stream.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")?;
    let mut begin = read_line(&mut stream)?;
    if begin == "NEGOTIATE_UNIX_FD" {
        calls.lock().unwrap().push(begin);
        let answer: &[u8] = if script.agree_unix_fds {
            b"AGREE_UNIX_FD\r\n"
        } else {
            b"ERROR \"no descriptors here\"\r\n"
        };
        stream.write_all(answer)?;
        begin = read_line(&mut stream)?;
    }
    assert_eq!(begin, "BEGIN", "(FakeBus): expected BEGIN after OK");
    *client.lock().unwrap() = Some(stream.try_clone()?);

    let mut serial = 1u32;
    loop {
        let mut fixed = [0u8; 16];
        stream.read_exact(&mut fixed)?;
        let length = usize::try_from(dbus::framed_length(&fixed)?).unwrap();
        let mut bytes = fixed.to_vec();
        bytes.resize(length, 0);
        stream.read_exact(&mut bytes[16..])?;
        let call = dbus::decode_message(&bytes)?;
        let interface = call.interface.clone().unwrap_or_default();
        let member = call.member.clone().unwrap_or_default();
        let argument = if call.signature.starts_with('s') {
            call.body().string()?.to_owned()
        } else {
            String::new()
        };
        calls.lock().unwrap().push(format!("{interface}.{member}({argument})"));

        // The client's end of a granted inhibitor, sent with the reply.
        let mut inhibitor_end = None;
        let (signature, body, error) = match member.as_str() {
            "Hello" => ("s", string(CLIENT_NAME), None),
            "AddMatch" => ("", Vec::new(), None),
            "GetNameOwner" => match script.login1_owner {
                Some(owner) if argument == "org.freedesktop.login1" => ("s", string(owner), None),
                _ => ("s", string("no owner"), Some("org.freedesktop.DBus.Error.NameHasNoOwner")),
            },
            "GetSession" => match *session_path.lock().unwrap() {
                Some(path) => ("o", string(path), None),
                None => (
                    "s",
                    string("Caller does not belong to any known session"),
                    Some("org.freedesktop.login1.NoSuchSession"),
                ),
            },
            "Inhibit" if script.grant_inhibitors && call.signature == "ssss" => {
                let mut body = call.body();
                let arguments = (0..4)
                    .map(|_| body.string().map(str::to_owned))
                    .collect::<io::Result<Vec<String>>>()?;
                let (kept_end, client_end) = UnixStream::pair()?;
                inhibitors.lock().unwrap().push(FakeInhibitor { arguments, kept_end });
                inhibitor_end = Some(client_end);
                let mut index = Writer::new(Endian::Little);
                index.u32(0);
                ("h", index.into_bytes(), None)
            }
            "Inhibit" => {
                ("s", string("Permission denied"), Some("org.freedesktop.DBus.Error.AccessDenied"))
            }
            _ => ("s", string("unknown"), Some("org.freedesktop.DBus.Error.UnknownMethod")),
        };
        serial += 1;
        let reply = dbus::encode(
            Endian::Little,
            &Outgoing {
                message_type: if error.is_some() {
                    MessageType::Error
                } else {
                    MessageType::MethodReturn
                },
                serial,
                error_name: error.unwrap_or_default(),
                reply_serial: Some(call.serial),
                destination: CLIENT_NAME,
                sender: "org.freedesktop.DBus",
                signature,
                unix_fds: u32::from(inhibitor_end.is_some()),
                body: &body,
                ..Outgoing::EMPTY
            },
        );
        let mut client = client.lock().unwrap();
        match (client.as_mut(), inhibitor_end) {
            (Some(writer), Some(end)) => send_with_descriptor(writer, &reply, end.as_raw_fd())?,
            (Some(writer), None) => writer.write_all(&reply)?,
            (None, _) => return Ok(()),
        }
        // The client's end, if any, closes here: only the client's copy keeps it open.
    }
}

/// Writes `bytes` with `descriptor` attached to the first of them, as dbus-daemon sends a
/// message that carries descriptors.
pub(crate) fn send_with_descriptor(
    stream: &mut UnixStream,
    bytes: &[u8],
    descriptor: RawFd,
) -> io::Result<()> {
    let descriptor_size = size_of::<RawFd>() as u32;
    let mut iov = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    // Aligned for a cmsghdr, with room for one header and one descriptor.
    let mut control = [0u64; 4];
    // SAFETY: an all-zero msghdr is valid: null pointers with zero lengths.
    let mut header: libc::msghdr = unsafe { mem::zeroed() };
    header.msg_iov = &raw mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE only computes a size.
    header.msg_controllen = unsafe { libc::CMSG_SPACE(descriptor_size) } as _;
    // SAFETY: `header` names a control buffer of CMSG_SPACE(4) bytes.
    let message = unsafe { libc::CMSG_FIRSTHDR(&raw const header) };
    assert!(!message.is_null(), "(FakeBus sendmsg): expected room for a control message");
    // SAFETY: CMSG_LEN only computes a size.
    let length = unsafe { libc::CMSG_LEN(descriptor_size) };
    // SAFETY: `message` is the aligned header at the start of `control`.
    unsafe { (*message).cmsg_level = libc::SOL_SOCKET };
    // SAFETY: as above.
    unsafe { (*message).cmsg_type = libc::SCM_RIGHTS };
    // SAFETY: as above.
    unsafe { (*message).cmsg_len = length as _ };
    // SAFETY: `message` is a header inside `control`.
    let data = unsafe { libc::CMSG_DATA(message) };
    // SAFETY: `control` has room for one descriptor after the header; the data need not
    // be aligned for it.
    unsafe { data.cast::<RawFd>().write_unaligned(descriptor) };
    // SAFETY: `header` and everything it points to live across the call.
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const header, 0) };
    let sent = usize::try_from(sent).map_err(|_| io::Error::last_os_error())?;
    // The descriptor went with the first byte; anything the call did not take follows.
    stream.write_all(bytes.get(sent..).unwrap_or_default())
}

fn read_line(stream: &mut UnixStream) -> io::Result<String> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        line.push(byte[0]);
    }
    line.truncate(line.len() - 2);
    Ok(String::from_utf8(line).unwrap())
}

/// A body holding one string, which also encodes an object path.
pub(crate) fn string(value: &str) -> Vec<u8> {
    dbus::string_body(value)
}

pub(crate) fn boolean(value: bool) -> Vec<u8> {
    let mut writer = Writer::new(Endian::Little);
    writer.boolean(value);
    writer.into_bytes()
}

/// The `so` body of `SessionRemoved` and `SessionNew`.
pub(crate) fn session_removed(id: &str, path: &str) -> Vec<u8> {
    let mut writer = Writer::new(Endian::Little);
    writer.string(id);
    writer.string(path);
    writer.into_bytes()
}

/// The `sss` body of `NameOwnerChanged`.
pub(crate) fn name_owner_changed(name: &str, old_owner: &str, new_owner: &str) -> Vec<u8> {
    let mut writer = Writer::new(Endian::Little);
    for value in [name, old_owner, new_owner] {
        writer.string(value);
    }
    writer.into_bytes()
}

/// The `sa{sv}as` body of `PropertiesChanged`, with `LockedHint` among other properties
/// when given, and one invalidated property.
pub(crate) fn properties_changed(interface: &str, locked_hint: Option<bool>) -> Vec<u8> {
    properties_changed_in(Endian::Little, interface, locked_hint)
}

pub(crate) fn properties_changed_in(
    endian: Endian,
    interface: &str,
    locked_hint: Option<bool>,
) -> Vec<u8> {
    let mut writer = Writer::new(endian);
    writer.string(interface);
    let changed = writer.begin_array(8);
    writer.pad(8);
    writer.string("Name");
    writer.signature("s");
    writer.string("alice");
    writer.pad(8);
    writer.string("IdleSinceHint");
    writer.signature("t");
    writer.pad(8);
    writer.u32(0);
    writer.u32(0);
    if let Some(locked) = locked_hint {
        writer.pad(8);
        writer.string("LockedHint");
        writer.signature("b");
        writer.boolean(locked);
    }
    writer.pad(8);
    writer.string("Display");
    writer.signature("(so)");
    writer.pad(8);
    writer.string("2");
    writer.string("/org/freedesktop/login1/session/_32");
    writer.end_array(changed);
    let invalidated = writer.begin_array(4);
    writer.string("IdleHint");
    writer.end_array(invalidated);
    writer.into_bytes()
}
