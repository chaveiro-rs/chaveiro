// SPDX-License-Identifier: GPL-3.0-or-later

//! CTAPHID: how a FIDO device is spoken to over HID, as the FIDO Alliance's CTAP 2.1
//! specification describes in its section on USB.
//!
//! A message (a command and up to 7609 bytes) travels in 64-byte reports. The first
//! carries the channel, the command, the message's length and 57 bytes of it; each
//! further one carries the channel, a sequence number and 59 bytes. [`encode_message`] and
//! [`Reassembler`] are the pure halves: bytes in, reports out and the other way, with every
//! length and sequence number checked. [`Channel`] is the exchange over a [`HidDevice`]:
//! it asks the device for a channel of its own, sends a request, and reads until the answer
//! while it follows the device's keepalives, honours the caller's deadline and cancel, and
//! gives up on a device that stops answering.
//!
//! On Linux every program that opens a hidraw node reads every report, so a report for
//! another channel is somebody else's and is skipped.

use std::fmt;
use std::io;
use std::time::{Duration, Instant};

/// The size of a report: CTAPHID fixes it at 64 bytes.
pub const REPORT_SIZE: usize = 64;
/// One report.
pub type Report = [u8; REPORT_SIZE];

/// Message bytes in an initialization packet: the report less the channel (4), the command
/// (1) and the length (2).
const INIT_DATA: usize = REPORT_SIZE - 7;
/// Message bytes in a continuation packet: the report less the channel and the sequence.
const CONTINUATION_DATA: usize = REPORT_SIZE - 5;
/// The sequence numbers run 0 to 127, so a message holds one initialization packet and
/// at most 128 continuations.
const MAX_CONTINUATIONS: usize = 128;
/// The longest message: 57 + 128 * 59 bytes.
pub const MAX_MESSAGE: usize = INIT_DATA + MAX_CONTINUATIONS * CONTINUATION_DATA;

/// The channel a device listens on for a request for a channel of one's own.
pub const BROADCAST_CHANNEL: u32 = 0xffff_ffff;

/// The bit that marks an initialization packet's command byte.
const COMMAND_FLAG: u8 = 0x80;

/// `CTAPHID_MSG`: a U2F (CTAP1) APDU.
pub const COMMAND_MSG: u8 = 0x03;
/// `CTAPHID_INIT`: asks for a channel.
pub const COMMAND_INIT: u8 = 0x06;
/// `CTAPHID_CBOR`: a CTAP2 command.
pub const COMMAND_CBOR: u8 = 0x10;
/// `CTAPHID_CANCEL`: tells the device to abandon the request in progress. It has no answer
/// of its own: the request in progress ends with `CTAP2_ERR_KEEPALIVE_CANCEL`.
pub const COMMAND_CANCEL: u8 = 0x11;
/// `CTAPHID_KEEPALIVE`: the device says it is still working, or waiting for a touch.
pub const COMMAND_KEEPALIVE: u8 = 0x3b;
/// `CTAPHID_ERROR`: the device refuses the request, with a one-byte reason.
pub const COMMAND_ERROR: u8 = 0x3f;

/// The capability bit of a device that speaks CTAP2 (`CTAPHID_CBOR`).
pub const CAPABILITY_CBOR: u8 = 0x04;
/// The capability bit of a device that does *not* speak CTAP1 (`CTAPHID_MSG`).
pub const CAPABILITY_NO_MSG: u8 = 0x08;

/// The version of the CTAPHID protocol this speaks, which every device since U2F answers.
const PROTOCOL_VERSION: u8 = 2;

/// One CTAPHID message: its command (without the initialization bit) and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The command, as in the `COMMAND_` constants.
    pub command: u8,
    /// The message's bytes.
    pub payload: Vec<u8>,
}

/// Why reports are not a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// A message to send is longer than CTAPHID allows.
    TooLong {
        /// Its length.
        length: usize,
    },
    /// An initialization packet announces more than CTAPHID allows.
    DeclaredTooLong {
        /// The announced length.
        declared: usize,
    },
    /// A continuation packet when no message is under way.
    UnexpectedContinuation {
        /// Its sequence number.
        sequence: u8,
    },
    /// An initialization packet while a message is incomplete.
    UnexpectedInit {
        /// Its command.
        command: u8,
    },
    /// A continuation packet out of order.
    BadSequence {
        /// The number it should have.
        expected: u8,
        /// The number it has.
        received: u8,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { length } => write!(
                f,
                "(CTAPHID message): expected at most {MAX_MESSAGE} bytes | received: {length} bytes"
            ),
            Self::DeclaredTooLong { declared } => write!(
                f,
                "(CTAPHID length): expected at most {MAX_MESSAGE} bytes | received: the device announced {declared}"
            ),
            Self::UnexpectedContinuation { sequence } => write!(
                f,
                "(CTAPHID packet): expected an initialization packet | received: continuation {sequence} with no message under way"
            ),
            Self::UnexpectedInit { command } => write!(
                f,
                "(CTAPHID packet): expected a continuation packet | received: a new message (command {command:#04x}) before the last was complete"
            ),
            Self::BadSequence { expected, received } => {
                write!(f, "(CTAPHID sequence): expected {expected} | received: {received}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// The reports that carry `payload` as a message of `command` on `channel`.
///
/// # Errors
///
/// [`FrameError::TooLong`] for a payload beyond [`MAX_MESSAGE`].
pub fn encode_message(
    channel: u32,
    command: u8,
    payload: &[u8],
) -> Result<Vec<Report>, FrameError> {
    if payload.len() > MAX_MESSAGE {
        return Err(FrameError::TooLong { length: payload.len() });
    }
    // The length fits sixteen bits, as MAX_MESSAGE is below 65536.
    let length = u16::try_from(payload.len()).unwrap_or(u16::MAX).to_be_bytes();
    let mut reports = Vec::new();
    let (first, mut rest) = payload.split_at(payload.len().min(INIT_DATA));
    let mut report = [0u8; REPORT_SIZE];
    fill(&mut report, 0, &channel.to_be_bytes());
    fill(&mut report, 4, &[command | COMMAND_FLAG]);
    fill(&mut report, 5, &length);
    fill(&mut report, 7, first);
    reports.push(report);
    let mut sequence = 0u8;
    while !rest.is_empty() {
        let (chunk, after) = rest.split_at(rest.len().min(CONTINUATION_DATA));
        let mut report = [0u8; REPORT_SIZE];
        fill(&mut report, 0, &channel.to_be_bytes());
        fill(&mut report, 4, &[sequence]);
        fill(&mut report, 5, chunk);
        reports.push(report);
        rest = after;
        sequence = sequence.wrapping_add(1);
    }
    Ok(reports)
}

/// Copies `bytes` into `report` from `offset`. Callers keep within the report.
fn fill(report: &mut Report, offset: usize, bytes: &[u8]) {
    for (slot, byte) in report.iter_mut().skip(offset).zip(bytes) {
        *slot = *byte;
    }
}

/// What a report did to a [`Reassembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// The report is for another channel, and is not this message's.
    Ignored,
    /// The message needs more reports.
    Pending,
    /// The message is complete.
    Complete(Message),
}

/// A message being received on one channel.
#[derive(Debug)]
pub struct Reassembler {
    channel: u32,
    partial: Option<Partial>,
}

#[derive(Debug)]
struct Partial {
    command: u8,
    declared: usize,
    data: Vec<u8>,
    next_sequence: u8,
}

impl Reassembler {
    /// A reassembler of the messages of `channel`.
    #[must_use]
    pub const fn new(channel: u32) -> Self {
        Self { channel, partial: None }
    }

    /// Whether a message has begun and is not complete.
    #[must_use]
    pub const fn in_progress(&self) -> bool {
        self.partial.is_some()
    }

    /// Takes the next report. Reports of other channels are [`Progress::Ignored`]. The
    /// reassembler allocates only what a report brought, never what a length announces.
    ///
    /// # Errors
    ///
    /// [`FrameError`] for a length beyond [`MAX_MESSAGE`], a continuation without a message
    /// or out of order, and a new message before the last one is complete. The message
    /// under way is lost with the error, so the caller drops the reassembler.
    pub fn push(&mut self, report: &Report) -> Result<Progress, FrameError> {
        let [c0, c1, c2, c3, kind, rest @ ..] = report;
        if u32::from_be_bytes([*c0, *c1, *c2, *c3]) != self.channel {
            return Ok(Progress::Ignored);
        }
        if kind & COMMAND_FLAG != 0 {
            let command = kind & !COMMAND_FLAG;
            if self.partial.is_some() {
                return Err(FrameError::UnexpectedInit { command });
            }
            let [high, low, data @ ..] = rest;
            let declared = usize::from(u16::from_be_bytes([*high, *low]));
            if declared > MAX_MESSAGE {
                return Err(FrameError::DeclaredTooLong { declared });
            }
            let mut partial = Partial {
                command,
                declared,
                data: Vec::with_capacity(declared.min(INIT_DATA)),
                next_sequence: 0,
            };
            partial.take(data);
            return Ok(self.finish_or_keep(partial));
        }
        let Some(mut partial) = self.partial.take() else {
            return Err(FrameError::UnexpectedContinuation { sequence: *kind });
        };
        if *kind != partial.next_sequence {
            return Err(FrameError::BadSequence {
                expected: partial.next_sequence,
                received: *kind,
            });
        }
        partial.next_sequence = partial.next_sequence.wrapping_add(1);
        partial.take(rest);
        Ok(self.finish_or_keep(partial))
    }

    fn finish_or_keep(&mut self, partial: Partial) -> Progress {
        if partial.data.len() >= partial.declared {
            Progress::Complete(Message { command: partial.command, payload: partial.data })
        } else {
            self.partial = Some(partial);
            Progress::Pending
        }
    }
}

impl Partial {
    /// Takes from `bytes` what the message still needs: the rest of a report is padding.
    fn take(&mut self, bytes: &[u8]) {
        let wanted = self.declared - self.data.len();
        self.data.extend_from_slice(bytes.get(..wanted.min(bytes.len())).unwrap_or_default());
    }
}

/// A HID device that carries 64-byte reports: a hidraw node, or a scripted one in tests.
pub trait HidDevice {
    /// Sends `report`, waiting at most `timeout` for the device to take it.
    ///
    /// # Errors
    ///
    /// The device's error: [`io::ErrorKind::TimedOut`] when it took nothing, or the system's
    /// when it went away.
    fn write_report(&mut self, report: &Report, timeout: Duration) -> io::Result<()>;

    /// Waits at most `timeout` for a report, and gives `None` when none came.
    ///
    /// # Errors
    ///
    /// The device's error, such as the system's when it went away.
    fn read_report(&mut self, timeout: Duration) -> io::Result<Option<Report>>;
}

/// Opens the HID device behind a node of the system.
pub trait HidOpener: Send + Sync {
    /// Opens the device at `node`.
    ///
    /// # Errors
    ///
    /// The system's: [`io::ErrorKind::PermissionDenied`] when the user may not use the node.
    fn open(&self, node: &std::path::Path) -> io::Result<Box<dyn HidDevice>>;
}

/// How long each part of an exchange may take. [`Timing::default`] is for a device; tests
/// shorten it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// How often a wait looks at the caller's cancel.
    pub poll: Duration,
    /// How long the device has to take one report.
    pub write: Duration,
    /// How long the device has between the reports of one message.
    pub continuation: Duration,
    /// How long the device has to answer something that waits for no person: a request
    /// for a channel, its description, a check for a key.
    pub quick: Duration,
    /// How long a cancelled request is given to end.
    pub cancel_grace: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            poll: Duration::from_millis(50),
            write: Duration::from_secs(1),
            continuation: Duration::from_secs(2),
            quick: Duration::from_secs(5),
            cancel_grace: Duration::from_secs(2),
        }
    }
}

/// When to stop waiting for an answer, and how to know the client left.
pub struct Wait<'a> {
    /// The time after which the request is cancelled and given up.
    pub deadline: Instant,
    /// True once the client has gone.
    pub cancelled: &'a dyn Fn() -> bool,
}

/// Why an exchange gave no answer.
#[derive(Debug)]
pub enum ExchangeError {
    /// The device could not be read or written.
    Io(io::Error),
    /// Reports that are not a message.
    Frame(FrameError),
    /// The device answered with `CTAPHID_ERROR` and this code.
    Device(u8),
    /// The device answered something else than the protocol allows.
    Protocol(String),
    /// The device sent the start of a message and not the rest.
    Stalled,
    /// The deadline passed; the device was told to cancel.
    TimedOut,
    /// The client left; the device was told to cancel.
    Cancelled,
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => {
                write!(f, "(security key device): expected it to answer | received: {error}")
            }
            Self::Frame(error) => error.fmt(f),
            Self::Device(code) => write!(
                f,
                "(security key): expected the request accepted | received: CTAPHID error {code:#04x} ({})",
                device_error_name(*code)
            ),
            Self::Protocol(what) => {
                write!(f, "(CTAPHID): expected a valid answer | received: {what}")
            }
            Self::Stalled => write!(
                f,
                "(CTAPHID message): expected the rest of the message | received: nothing before the device went quiet"
            ),
            Self::TimedOut => {
                write!(f, "(security key): expected an answer in time | received: none")
            }
            Self::Cancelled => write!(
                f,
                "(security key): expected the request to continue | received: it was cancelled"
            ),
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<io::Error> for ExchangeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<FrameError> for ExchangeError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

/// The name of a `CTAPHID_ERROR` code.
#[must_use]
pub const fn device_error_name(code: u8) -> &'static str {
    match code {
        0x01 => "invalid command",
        0x02 => "invalid parameter",
        0x03 => "invalid length",
        0x04 => "invalid sequence",
        0x05 => "message timeout",
        0x06 => "channel busy, the device is serving another program",
        0x0a => "channel lock required",
        0x0b => "invalid channel",
        0x7f => "unspecified error",
        _ => "unknown",
    }
}

/// Whether `error` says the device went away rather than failed: unplugged mid-request.
#[must_use]
pub fn is_unplugged(error: &io::Error) -> bool {
    // ENODEV (19) and EIO (5) are what a hidraw node returns once the device is gone.
    matches!(
        error.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
    ) || matches!(error.raw_os_error(), Some(19 | 5))
}

/// A channel to one device.
pub struct Channel<'d> {
    device: &'d mut dyn HidDevice,
    id: u32,
    capabilities: u8,
    timing: Timing,
}

impl fmt::Debug for Channel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("id", &format_args!("{:#010x}", self.id))
            .field("capabilities", &format_args!("{:#04x}", self.capabilities))
            .finish_non_exhaustive()
    }
}

impl<'d> Channel<'d> {
    /// Asks `device` for a channel of its own, with `nonce` to tell the answer from another
    /// program's.
    ///
    /// Reports that are not the answer (another program's, or an older request's) are
    /// skipped until the device answers or [`Timing::quick`] passes. `cancelled` says the
    /// client left, and is looked at each [`Timing::poll`], so that a device that does not
    /// answer does not hold the caller for the whole of [`Timing::quick`].
    ///
    /// # Errors
    ///
    /// [`ExchangeError`] when the device does not answer, answers an error, or answers with
    /// a channel or a protocol version it should not; [`ExchangeError::Cancelled`] when the
    /// client left first.
    pub fn open(
        device: &'d mut dyn HidDevice,
        timing: Timing,
        nonce: [u8; 8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, ExchangeError> {
        if cancelled() {
            return Err(ExchangeError::Cancelled);
        }
        for report in encode_message(BROADCAST_CHANNEL, COMMAND_INIT, &nonce)? {
            device.write_report(&report, timing.write)?;
        }
        let deadline = Instant::now() + timing.quick;
        let mut reassembler = Reassembler::new(BROADCAST_CHANNEL);
        loop {
            if cancelled() {
                return Err(ExchangeError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(ExchangeError::TimedOut);
            }
            let Some(report) = device.read_report(timing.poll.min(deadline - now))? else {
                continue;
            };
            let Progress::Complete(message) = reassembler.push(&report)? else {
                continue;
            };
            if message.command == COMMAND_ERROR {
                return Err(ExchangeError::Device(
                    message.payload.first().copied().unwrap_or(0x7f),
                ));
            }
            // The first 8 bytes of the answer are the nonce asked with.
            if message.command != COMMAND_INIT || message.payload.get(..8) != Some(nonce.as_slice())
            {
                continue;
            }
            return Self::from_init_answer(device, timing, &message.payload);
        }
    }

    fn from_init_answer(
        device: &'d mut dyn HidDevice,
        timing: Timing,
        answer: &[u8],
    ) -> Result<Self, ExchangeError> {
        // Nonce (8), channel (4), protocol (1), version (3), capabilities (1).
        let (Some(id), Some(&protocol), Some(&capabilities)) =
            (answer.get(8..12), answer.get(12), answer.get(16))
        else {
            return Err(ExchangeError::Protocol(format!(
                "an answer to the channel request of {} bytes, expected 17",
                answer.len()
            )));
        };
        let id = id.iter().fold(0u32, |sum, byte| sum << 8 | u32::from(*byte));
        if id == 0 || id == BROADCAST_CHANNEL {
            return Err(ExchangeError::Protocol(format!(
                "the channel {id:#010x}, which is not one a device may give"
            )));
        }
        if protocol != PROTOCOL_VERSION {
            return Err(ExchangeError::Protocol(format!(
                "CTAPHID protocol version {protocol}, expected {PROTOCOL_VERSION}"
            )));
        }
        Ok(Self { device, id, capabilities, timing })
    }

    /// Whether the device speaks CTAP2.
    #[must_use]
    pub const fn supports_cbor(&self) -> bool {
        self.capabilities & CAPABILITY_CBOR != 0
    }

    /// Whether the device speaks CTAP1 (U2F).
    #[must_use]
    pub const fn supports_msg(&self) -> bool {
        self.capabilities & CAPABILITY_NO_MSG == 0
    }

    /// The channel the device gave.
    #[cfg(test)]
    pub(crate) const fn id(&self) -> u32 {
        self.id
    }

    /// Sends `payload` as a message of `command` and waits for the answer: the one message
    /// that is not a keepalive. The device's keepalives, which say it is working or waits for
    /// a touch, keep the wait going and do not extend `wait.deadline`.
    ///
    /// When the client leaves, or the deadline passes, the device is sent `CTAPHID_CANCEL`
    /// and given [`Timing::cancel_grace`] to end the request, so that it does not keep
    /// waiting for a touch nobody will give; whatever it answers then is discarded. A read
    /// error, reports that are not a message, or a message that stops half way also end the
    /// request with a `CTAPHID_CANCEL`, for the same reason.
    ///
    /// # Errors
    ///
    /// [`ExchangeError`]; see its variants.
    pub fn call(
        &mut self,
        command: u8,
        payload: &[u8],
        wait: &Wait<'_>,
    ) -> Result<Message, ExchangeError> {
        for report in encode_message(self.id, command, payload)? {
            self.device.write_report(&report, self.timing.write)?;
        }
        let mut reassembler = Reassembler::new(self.id);
        let mut partial_since = Instant::now();
        // What the end of the request will be called, once it has been cancelled, and the
        // time the device has to end it.
        let mut ending: Option<(ExchangeError, Instant)> = None;
        loop {
            let now = Instant::now();
            if ending.is_none() {
                let reason = if (wait.cancelled)() {
                    Some(ExchangeError::Cancelled)
                } else if now >= wait.deadline {
                    Some(ExchangeError::TimedOut)
                } else {
                    None
                };
                if let Some(reason) = reason {
                    self.send_cancel();
                    ending = Some((reason, now + self.timing.cancel_grace));
                }
            }
            let limit = match &ending {
                Some((_, until)) => *until,
                None => wait.deadline,
            };
            if now >= limit {
                // Only a cancelled request has a limit that ends it here: an open one
                // is cancelled above first.
                return Err(ending.map_or(ExchangeError::TimedOut, |(reason, _)| reason));
            }
            // Whatever ends the request from here on, the device may still be waiting for a
            // touch: unless it was told already, it is told before the error is returned.
            let was_cancelled = ending.is_some();
            let report = match self.device.read_report(self.timing.poll.min(limit - now)) {
                Ok(Some(report)) => report,
                Ok(None) => {
                    if reassembler.in_progress()
                        && partial_since.elapsed() >= self.timing.continuation
                    {
                        return Err(self.abandon(was_cancelled, ExchangeError::Stalled));
                    }
                    continue;
                }
                Err(error) => return Err(self.abandon(was_cancelled, error.into())),
            };
            let progress = match reassembler.push(&report) {
                Ok(progress) => progress,
                Err(error) => return Err(self.abandon(was_cancelled, error.into())),
            };
            match progress {
                Progress::Ignored => {}
                Progress::Pending => partial_since = Instant::now(),
                Progress::Complete(message) => {
                    reassembler = Reassembler::new(self.id);
                    if message.command == COMMAND_KEEPALIVE {
                        continue;
                    }
                    // The request is over, whatever the device made of it: a signature
                    // that came as the client left is for nobody.
                    if let Some((reason, _)) = ending {
                        return Err(reason);
                    }
                    if message.command == COMMAND_ERROR {
                        return Err(ExchangeError::Device(
                            message.payload.first().copied().unwrap_or(0x7f),
                        ));
                    }
                    return Ok(message);
                }
            }
        }
    }

    /// Gives up on the request with `error`, telling the device to abandon it first unless
    /// that was done already.
    fn abandon(&mut self, already_cancelled: bool, error: ExchangeError) -> ExchangeError {
        if !already_cancelled {
            self.send_cancel();
        }
        error
    }

    /// Tells the device to abandon the request under way. Best effort: a device that
    /// cannot take the report has more to worry about than this request.
    fn send_cancel(&mut self) {
        if let Ok(reports) = encode_message(self.id, COMMAND_CANCEL, &[]) {
            for report in reports {
                let _ = self.device.write_report(&report, self.timing.write);
            }
        }
    }
}

#[cfg(test)]
mod tests;
