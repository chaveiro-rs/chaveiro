// SPDX-License-Identifier: GPL-3.0-or-later

//! [`ScriptedHidDevice`]: a FIDO security key as the kernel hands it over hidraw, for the
//! tests.
//!
//! It is the device's side of CTAPHID, written to the specification and not by mirroring the
//! client: it reassembles the requests it is sent, allocates channels, answers `INIT`, gets
//! assertions (CTAP2) and authenticates (U2F) with a real key that signs the way a device
//! does, sends keepalives while it waits for a touch, and ends a request on `CANCEL`. The
//! test scripts what goes wrong: a touch that never comes, a status, reports that are not a
//! message, a device that goes away.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::cbor::{self, Value};
use super::ctap2::Status;
use super::ctaphid::{
    BROADCAST_CHANNEL, CAPABILITY_CBOR, CAPABILITY_NO_MSG, COMMAND_CANCEL, COMMAND_CBOR,
    COMMAND_ERROR, COMMAND_INIT, COMMAND_KEEPALIVE, COMMAND_MSG, HidDevice, HidOpener, Message,
    Progress, Reassembler, Report, Timing, encode_message,
};
use crate::security_key::tests::{KEY_HANDLE, ScriptedAuthenticator};
use crate::security_key::{AssertionRequest, AuthenticatorError};

/// The application the scripted device made its key for.
pub(crate) const APPLICATION: &str = "ssh:";

/// A YubiKey's descriptor, as the kernel exposes it: usage page 0xF1D0, usage 1, an
/// application collection with an input (usage 0x20) and an output (usage 0x21) of 64 bytes.
pub(crate) const FIDO_DESCRIPTOR: &[u8] = &[
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

/// A temporary directory with a fake `sysfs` (`sys/hidrawN/device/report_descriptor`) and a
/// fake `dev`, removed when dropped.
pub(crate) struct FakeSysfs {
    pub(crate) root: PathBuf,
}

impl FakeSysfs {
    pub(crate) fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "chaveiro-ssh-test-sysfs-{label}-{}-{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sys")).unwrap();
        std::fs::create_dir_all(root.join("dev")).unwrap();
        Self { root }
    }

    /// Lists the hidraw entry `name` with `descriptor`.
    pub(crate) fn add(&self, name: &str, descriptor: &[u8]) {
        let directory = self.root.join("sys").join(name).join("device");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("report_descriptor"), descriptor).unwrap();
    }

    pub(crate) fn discovery(&self) -> super::discovery::Discovery {
        super::discovery::Discovery::new(&self.root.join("sys"), &self.root.join("dev"))
    }

    /// The node `/dev/<name>` of this system.
    pub(crate) fn node(&self, name: &str) -> PathBuf {
        self.root.join("dev").join(name)
    }
}

impl Drop for FakeSysfs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Waits short enough for a test, with the same shape as [`Timing::default`]: a device
/// that answers does so in a few milliseconds.
pub(crate) fn quick_timing() -> Timing {
    Timing {
        poll: Duration::from_millis(2),
        write: Duration::from_millis(100),
        continuation: Duration::from_millis(60),
        quick: Duration::from_millis(300),
        cancel_grace: Duration::from_millis(150),
    }
}

/// What the host asked the device, as the device saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    /// `CTAPHID_INIT` on the broadcast channel.
    Init,
    /// `authenticatorGetInfo`.
    GetInfo,
    /// `authenticatorGetAssertion` with these options.
    GetAssertion { user_presence: bool, user_verification: bool, hash: [u8; 32] },
    /// `U2F_AUTHENTICATE` with this control byte.
    U2fAuthenticate { control: u8 },
    /// `CTAPHID_CANCEL`.
    Cancel,
    /// A request the device answered with an error, and why.
    Rejected(String),
}

/// What the device does when asked to sign with a touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Touch {
    /// Waits for this many of the host's reads, sending keepalives, then is touched.
    After(usize),
    /// Is never touched.
    Never,
}

/// What replaces the device's next answer to a CTAP2 or U2F request.
pub(crate) enum Fault {
    /// These reports, built from the channel the request came on.
    Reports(Box<dyn FnOnce(u32) -> Vec<Report> + Send>),
    /// A `CTAPHID_ERROR` with this code.
    HidError(u8),
    /// Nothing at all: the device is wedged.
    Silence,
}

struct Pending {
    channel: u32,
    request: PendingRequest,
    reads: usize,
}

enum PendingRequest {
    GetAssertion { credential: Vec<u8>, hash: [u8; 32], user_verification: bool },
}

struct State {
    signer: Arc<ScriptedAuthenticator>,
    handles: Vec<Vec<u8>>,
    capabilities: u8,
    built_in_user_verification: bool,
    touch: Touch,
    next_channel: u32,
    channels: Vec<u32>,
    incoming: HashMap<u32, Reassembler>,
    outbox: VecDeque<Report>,
    pending: Option<Pending>,
    u2f_polls: usize,
    events: Vec<Event>,
    faults: VecDeque<Fault>,
    unplugged: bool,
    unplug_after_reads: Option<usize>,
    /// Reads fail, and writes still work, after this many reads.
    read_errors_after_reads: Option<usize>,
    reads: usize,
    /// Reports sent before the answer to every `INIT`: another program's traffic.
    noise_on_init: Vec<Report>,
    ignores_cancel: bool,
}

/// A security key behind a hidraw node. Clones are the same key.
#[derive(Clone)]
pub(crate) struct ScriptedHidDevice {
    state: Arc<Mutex<State>>,
    open_handles: Arc<AtomicUsize>,
}

impl ScriptedHidDevice {
    /// A CTAP2 key with a touch that comes at once, that holds `signer`'s key under
    /// [`KEY_HANDLE`].
    pub(crate) fn holding(signer: &Arc<ScriptedAuthenticator>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                signer: Arc::clone(signer),
                handles: vec![KEY_HANDLE.to_vec()],
                // CBOR and wink, as a YubiKey says.
                capabilities: CAPABILITY_CBOR | 0x01,
                built_in_user_verification: false,
                touch: Touch::After(0),
                next_channel: 0x1000_0001,
                channels: Vec::new(),
                incoming: HashMap::new(),
                outbox: VecDeque::new(),
                pending: None,
                u2f_polls: 0,
                events: Vec::new(),
                faults: VecDeque::new(),
                unplugged: false,
                unplug_after_reads: None,
                read_errors_after_reads: None,
                reads: 0,
                noise_on_init: Vec::new(),
                ignores_cancel: false,
            })),
            open_handles: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// A key that knows no credential the host asks for.
    pub(crate) fn holding_nothing(signer: &Arc<ScriptedAuthenticator>) -> Self {
        let device = Self::holding(signer);
        device.state().handles.clear();
        device
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Makes the device a U2F-only one: no CTAP2.
    pub(crate) fn u2f_only(self) -> Self {
        self.state().capabilities = 0x01;
        self
    }

    /// Makes the device one that speaks CTAP2 and no U2F.
    pub(crate) fn ctap2_only(self) -> Self {
        self.state().capabilities = CAPABILITY_CBOR | CAPABILITY_NO_MSG;
        self
    }

    /// Makes the device one that speaks neither: no CTAP2, and no U2F either.
    pub(crate) fn speaking_neither(self) -> Self {
        self.state().capabilities = CAPABILITY_NO_MSG;
        self
    }

    /// Makes the device one that can check the user itself.
    pub(crate) fn with_built_in_user_verification(self) -> Self {
        self.state().built_in_user_verification = true;
        self
    }

    pub(crate) fn touched(self, touch: Touch) -> Self {
        self.state().touch = touch;
        self
    }

    /// Makes the device deaf to `CTAPHID_CANCEL`: a request under way goes on.
    pub(crate) fn ignoring_cancel(self) -> Self {
        self.state().ignores_cancel = true;
        self
    }

    /// Sends `report` before the answer of every `INIT`.
    pub(crate) fn noise_before_init_answers(self, report: Report) -> Self {
        self.state().noise_on_init.push(report);
        self
    }

    /// Replaces the answer to the next CTAP2 or U2F request.
    pub(crate) fn fault(&self, fault: Fault) {
        self.state().faults.push_back(fault);
    }

    /// The device goes away: every read and write fails from now on.
    pub(crate) fn unplug(&self) {
        self.state().unplugged = true;
    }

    /// The device goes away after the host has read this many reports.
    pub(crate) fn unplug_after_reads(&self, reads: usize) {
        self.state().unplug_after_reads = Some(reads);
    }

    /// Every read fails once the host has read this many reports, while writes still work: a
    /// device that is there but cannot be read.
    pub(crate) fn fail_reads_after(&self, reads: usize) {
        self.state().read_errors_after_reads = Some(reads);
    }

    /// What the host asked, in order.
    pub(crate) fn events(&self) -> Vec<Event> {
        self.state().events.clone()
    }

    /// Whether a request waits for a touch.
    pub(crate) fn is_waiting_for_a_touch(&self) -> bool {
        self.state().pending.is_some()
    }

    /// How many opened handles are still open.
    pub(crate) fn open_handles(&self) -> usize {
        self.open_handles.load(Ordering::SeqCst)
    }

    /// A new open handle onto the device, as opening its node gives.
    pub(crate) fn handle(&self) -> ScriptedHidHandle {
        self.open_handles.fetch_add(1, Ordering::SeqCst);
        ScriptedHidHandle { device: self.clone() }
    }
}

/// An open handle of a [`ScriptedHidDevice`]; dropping it closes it.
pub(crate) struct ScriptedHidHandle {
    device: ScriptedHidDevice,
}

impl Drop for ScriptedHidHandle {
    fn drop(&mut self) {
        self.device.open_handles.fetch_sub(1, Ordering::SeqCst);
    }
}

fn gone() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "(scripted device): the device was unplugged")
}

impl HidDevice for ScriptedHidHandle {
    fn write_report(&mut self, report: &Report, _timeout: Duration) -> io::Result<()> {
        let mut state = self.device.state();
        if state.unplugged {
            return Err(gone());
        }
        state.receive(report);
        Ok(())
    }

    fn read_report(&mut self, timeout: Duration) -> io::Result<Option<Report>> {
        let mut state = self.device.state();
        state.reads += 1;
        if state.unplug_after_reads.is_some_and(|limit| state.reads > limit) {
            state.unplugged = true;
        }
        if state.unplugged {
            return Err(gone());
        }
        if state.read_errors_after_reads.is_some_and(|limit| state.reads > limit) {
            return Err(io::Error::other("(scripted device): a read failed"));
        }
        if let Some(report) = state.next_report() {
            return Ok(Some(report));
        }
        drop(state);
        // Nothing to say: the time passes, as a read's timeout does.
        thread::sleep(timeout.min(Duration::from_millis(2)));
        Ok(None)
    }
}

fn cbor_answer(status: u8, body: Option<&Value>) -> Vec<u8> {
    let mut answer = vec![status];
    if let Some(body) = body {
        answer.extend_from_slice(&cbor::encode(body));
    }
    answer
}

impl State {
    fn queue(&mut self, channel: u32, command: u8, payload: &[u8]) {
        self.outbox.extend(encode_message(channel, command, payload).unwrap());
    }

    /// Takes a report from the host.
    fn receive(&mut self, report: &Report) {
        let [c0, c1, c2, c3, ..] = report;
        let channel = u32::from_be_bytes([*c0, *c1, *c2, *c3]);
        if channel != BROADCAST_CHANNEL && !self.channels.contains(&channel) {
            self.queue(channel, COMMAND_ERROR, &[0x0b]);
            return;
        }
        let reassembler = self.incoming.entry(channel).or_insert_with(|| Reassembler::new(channel));
        match reassembler.push(report) {
            Ok(Progress::Complete(message)) => {
                self.incoming.remove(&channel);
                self.handle(channel, &message);
            }
            Ok(Progress::Pending | Progress::Ignored) => {}
            Err(error) => {
                self.incoming.remove(&channel);
                self.events.push(Event::Rejected(error.to_string()));
                self.queue(channel, COMMAND_ERROR, &[0x04]);
            }
        }
    }

    fn handle(&mut self, channel: u32, message: &Message) {
        match message.command {
            COMMAND_INIT => self.handle_init(channel, &message.payload),
            COMMAND_CANCEL => {
                self.events.push(Event::Cancel);
                let pending_here =
                    self.pending.as_ref().is_some_and(|pending| pending.channel == channel);
                if pending_here && !self.ignores_cancel {
                    self.pending = None;
                    let answer = cbor_answer(Status::KEEPALIVE_CANCEL.0, None);
                    self.queue(channel, COMMAND_CBOR, &answer);
                }
            }
            COMMAND_CBOR => {
                if self.take_fault(channel) {
                    return;
                }
                self.handle_cbor(channel, &message.payload);
            }
            COMMAND_MSG => {
                if self.take_fault(channel) {
                    return;
                }
                self.handle_u2f(channel, &message.payload);
            }
            other => {
                self.events.push(Event::Rejected(format!("command {other:#04x}")));
                self.queue(channel, COMMAND_ERROR, &[0x01]);
            }
        }
    }

    /// Applies the next scripted fault, and says whether it replaced the answer.
    fn take_fault(&mut self, channel: u32) -> bool {
        let Some(fault) = self.faults.pop_front() else {
            return false;
        };
        match fault {
            Fault::Reports(build) => self.outbox.extend(build(channel)),
            Fault::HidError(code) => self.queue(channel, COMMAND_ERROR, &[code]),
            Fault::Silence => {}
        }
        true
    }

    fn handle_init(&mut self, channel: u32, nonce: &[u8]) {
        self.events.push(Event::Init);
        let allocated = if channel == BROADCAST_CHANNEL {
            let allocated = self.next_channel;
            self.next_channel += 1;
            self.channels.push(allocated);
            allocated
        } else {
            channel
        };
        let noise = self.noise_on_init.clone();
        self.outbox.extend(noise);
        let mut answer = nonce.to_vec();
        answer.extend_from_slice(&allocated.to_be_bytes());
        // Protocol 2, version 1.0.0, then the capabilities.
        answer.extend_from_slice(&[2, 1, 0, 0, self.capabilities]);
        self.queue(channel, COMMAND_INIT, &answer);
    }

    fn handle_cbor(&mut self, channel: u32, payload: &[u8]) {
        let reject = |state: &mut Self, status: u8, why: &str| {
            state.events.push(Event::Rejected(why.to_owned()));
            let answer = cbor_answer(status, None);
            state.queue(channel, COMMAND_CBOR, &answer);
        };
        if self.capabilities & CAPABILITY_CBOR == 0 {
            // CTAPHID: a device without CTAP2 answers the command as invalid.
            self.events.push(Event::Rejected("CBOR on a device without CTAP2".to_owned()));
            self.queue(channel, COMMAND_ERROR, &[0x01]);
            return;
        }
        let Some((&command, parameters)) = payload.split_first() else {
            return reject(self, 0x03, "an empty CBOR request");
        };
        match command {
            0x04 => {
                self.events.push(Event::GetInfo);
                let options = Value::Map(vec![
                    (Value::Text("up".into()), Value::Bool(true)),
                    (Value::Text("uv".into()), Value::Bool(self.built_in_user_verification)),
                ]);
                let info = Value::Map(vec![
                    (Value::Unsigned(1), Value::Array(vec![Value::Text("FIDO_2_0".into())])),
                    (Value::Unsigned(3), Value::Bytes(vec![0; 16])),
                    (Value::Unsigned(4), options),
                ]);
                let answer = cbor_answer(0, Some(&info));
                self.queue(channel, COMMAND_CBOR, &answer);
            }
            0x02 => self.handle_get_assertion(channel, parameters),
            other => reject(self, 0x01, &format!("CTAP2 command {other:#04x}")),
        }
    }

    fn handle_get_assertion(&mut self, channel: u32, parameters: &[u8]) {
        let reject = |state: &mut Self, status: u8, why: &str| {
            state.events.push(Event::Rejected(why.to_owned()));
            let answer = cbor_answer(status, None);
            state.queue(channel, COMMAND_CBOR, &answer);
        };
        let Ok(map) = cbor::decode(parameters) else {
            return reject(self, 0x12, "the parameters are not CBOR");
        };
        let rp_id = map.get_unsigned_key(1).and_then(|value| match value {
            Value::Text(text) => Some(text.as_str()),
            _ => None,
        });
        let hash: Option<[u8; 32]> = map
            .get_unsigned_key(2)
            .and_then(Value::as_bytes)
            .and_then(|bytes| bytes.try_into().ok());
        let (Some(rp_id), Some(hash)) = (rp_id, hash) else {
            return reject(self, 0x14, "a request without its relying party or its hash");
        };
        let allowed: Vec<Vec<u8>> = match map.get_unsigned_key(3) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|item| item.get_text_key("id").and_then(Value::as_bytes))
                .map(<[u8]>::to_vec)
                .collect(),
            _ => Vec::new(),
        };
        let options = map.get_unsigned_key(5);
        // `up` is true unless the request says it is not.
        let user_presence =
            options.and_then(|o| o.get_text_key("up")).and_then(Value::as_bool).unwrap_or(true);
        let user_verification =
            options.and_then(|o| o.get_text_key("uv")).and_then(Value::as_bool).unwrap_or(false);
        self.events.push(Event::GetAssertion { user_presence, user_verification, hash });

        let credential = allowed.iter().find(|id| self.handles.contains(id));
        let Some(credential) = credential.filter(|_| rp_id == APPLICATION) else {
            let answer = cbor_answer(Status::NO_CREDENTIALS.0, None);
            self.queue(channel, COMMAND_CBOR, &answer);
            return;
        };
        if user_verification && !self.built_in_user_verification {
            // Without a built-in check, the device wants a PIN token.
            let answer = cbor_answer(0x36, None);
            self.queue(channel, COMMAND_CBOR, &answer);
            return;
        }
        let request = PendingRequest::GetAssertion {
            credential: credential.clone(),
            hash,
            user_verification,
        };
        if user_presence {
            self.pending = Some(Pending { channel, request, reads: 0 });
            // The first sign of life: working on it.
            self.queue(channel, COMMAND_KEEPALIVE, &[1]);
        } else {
            self.finish(channel, &request, false);
        }
    }

    fn finish(&mut self, channel: u32, request: &PendingRequest, user_presence: bool) {
        let PendingRequest::GetAssertion { credential, hash, user_verification } = request;
        let signer = Arc::clone(&self.signer);
        let assertion_request = AssertionRequest {
            application: APPLICATION,
            client_data: &[],
            key_handle: credential,
            user_presence,
            user_verification: *user_verification,
            timeout: Duration::from_secs(30),
        };
        let answer = match signer.assert_hash(&assertion_request, *hash, &|| false) {
            Ok(assertion) => cbor_answer(
                0,
                Some(&Value::Map(vec![
                    (
                        Value::Unsigned(1),
                        Value::Map(vec![
                            (Value::Text("id".into()), Value::Bytes(credential.clone())),
                            (Value::Text("type".into()), Value::Text("public-key".into())),
                        ]),
                    ),
                    (Value::Unsigned(2), Value::Bytes(assertion.authenticator_data)),
                    (Value::Unsigned(3), Value::Bytes(assertion.signature)),
                ])),
            ),
            Err(AuthenticatorError::Cancelled) => cbor_answer(Status::OPERATION_DENIED.0, None),
            Err(AuthenticatorError::TimedOut) => cbor_answer(Status::USER_ACTION_TIMEOUT.0, None),
            Err(AuthenticatorError::CredentialNotFound) => {
                cbor_answer(Status::NO_CREDENTIALS.0, None)
            }
            Err(_) => cbor_answer(0x7f, None),
        };
        self.queue(channel, COMMAND_CBOR, &answer);
    }

    fn handle_u2f(&mut self, channel: u32, apdu: &[u8]) {
        let status = |state: &mut Self, word: [u8; 2]| state.queue(channel, COMMAND_MSG, &word);
        if self.capabilities & CAPABILITY_NO_MSG != 0 {
            self.queue(channel, COMMAND_ERROR, &[0x01]);
            return;
        }
        // CLA INS P1 P2, then three bytes of length, the data and a two-byte Le.
        let (Some(&0x02), Some(&control), Some(data)) =
            (apdu.get(1), apdu.get(2), apdu.get(7..apdu.len().saturating_sub(2)))
        else {
            self.events.push(Event::Rejected("not a U2F_AUTHENTICATE APDU".to_owned()));
            return status(self, [0x6d, 0x00]);
        };
        self.events.push(Event::U2fAuthenticate { control });
        let (Some(challenge), Some(application_hash), Some(&handle_length)) =
            (data.get(..32), data.get(32..64), data.get(64))
        else {
            return status(self, [0x67, 0x00]);
        };
        let handle = data.get(65..65 + usize::from(handle_length)).unwrap_or_default();
        let knows = self.handles.iter().any(|known| known == handle)
            && application_hash == Sha256::digest(APPLICATION.as_bytes()).as_slice();
        if !knows {
            return status(self, [0x6a, 0x80]);
        }
        if control == 0x07 {
            return status(self, [0x69, 0x85]);
        }
        let presence = control == 0x03;
        if presence {
            self.u2f_polls += 1;
            let touched = match self.touch {
                Touch::After(polls) => self.u2f_polls > polls,
                Touch::Never => false,
            };
            if !touched {
                return status(self, [0x69, 0x85]);
            }
        }
        let hash: [u8; 32] = challenge.try_into().unwrap();
        let signer = Arc::clone(&self.signer);
        let request = AssertionRequest {
            application: APPLICATION,
            client_data: &[],
            key_handle: handle,
            user_presence: presence,
            user_verification: false,
            timeout: Duration::from_secs(30),
        };
        let Ok(assertion) = signer.assert_hash(&request, hash, &|| false) else {
            return status(self, [0x6f, 0x00]);
        };
        // The authenticator data after the application hash is the flags and the counter.
        let mut answer = assertion.authenticator_data.get(32..37).unwrap_or_default().to_vec();
        answer.extend_from_slice(&assertion.signature);
        answer.extend_from_slice(&[0x90, 0x00]);
        self.queue(channel, COMMAND_MSG, &answer);
    }

    /// The next report for the host, which may move a request that waits for a touch.
    fn next_report(&mut self) -> Option<Report> {
        if let Some(report) = self.outbox.pop_front() {
            return Some(report);
        }
        let pending = self.pending.as_mut()?;
        pending.reads += 1;
        let (channel, reads) = (pending.channel, pending.reads);
        let touched = match self.touch {
            Touch::After(polls) => reads > polls,
            Touch::Never => false,
        };
        if touched {
            let Pending { request, .. } = self.pending.take()?;
            self.finish(channel, &request, true);
        } else {
            // Waiting for the touch.
            self.queue(channel, COMMAND_KEEPALIVE, &[2]);
        }
        self.outbox.pop_front()
    }
}

/// How the scripted opener treats a node.
pub(crate) enum Node {
    /// A device behind it.
    Device(ScriptedHidDevice),
    /// Opening it fails with this error.
    OpenFails(io::ErrorKind),
}

/// A [`HidOpener`] over scripted nodes.
#[derive(Default)]
pub(crate) struct ScriptedHidOpener {
    nodes: Mutex<HashMap<PathBuf, Node>>,
    opened: Mutex<Vec<PathBuf>>,
}

impl ScriptedHidOpener {
    pub(crate) fn with(self, node: &Path, behind: Node) -> Self {
        self.nodes.lock().unwrap().insert(node.to_owned(), behind);
        self
    }

    /// The nodes opened, in order.
    pub(crate) fn opened(&self) -> Vec<PathBuf> {
        self.opened.lock().unwrap().clone()
    }
}

impl HidOpener for ScriptedHidOpener {
    fn open(&self, node: &Path) -> io::Result<Box<dyn HidDevice>> {
        self.opened.lock().unwrap().push(node.to_owned());
        match self.nodes.lock().unwrap().get(node) {
            Some(Node::Device(device)) => Ok(Box::new(device.handle())),
            Some(Node::OpenFails(kind)) => {
                Err(io::Error::new(*kind, format!("({}): scripted failure", node.display())))
            }
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("({}): no such node", node.display()),
            )),
        }
    }
}
