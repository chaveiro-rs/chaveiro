// SPDX-License-Identifier: MIT OR Apache-2.0

//! Just enough D-Bus to subscribe to signals: a blocking client over a Unix socket.
//!
//! It covers the address forms `unix:path=` and `unix:abstract=`, SASL `EXTERNAL`
//! authentication, method calls with string arguments, and decoding of any message in
//! either byte order. Bodies are read with [`Reader`], which can skip a value of any
//! signature, so callers decode the few fields they need and ignore the rest.
//!
//! The connection asks to receive file descriptors (`NEGOTIATE_UNIX_FD`), which logind's
//! `Inhibit` returns, and reads the socket with `recvmsg` so that descriptors sent with a
//! message reach the caller instead of being closed by the kernel.
//!
//! Every length on the wire is checked before it is used. Malformed input is an error,
//! never a panic, and a message too large to be one of the signals this crate wants is
//! skipped without being buffered.

// `recvmsg` and its control messages have no safe wrapper in std.
#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::PathBuf;
use std::ptr;
use std::time::Duration;

/// Largest message read into memory. The signals this crate decodes are under 1 KiB, and a
/// `PropertiesChanged` for a whole logind session is a few KiB.
pub(crate) const MAX_BUFFERED_MESSAGE: usize = 64 * 1024;
/// The specification's limit for a whole message, 128 MiB. A frame claiming more means the
/// stream is not D-Bus.
const MAX_MESSAGE: u64 = 1 << 27;
/// The specification's limit for one array, 64 MiB.
const MAX_ARRAY: usize = 1 << 26;
/// The specification allows 32 levels of arrays and 32 of structs in one signature.
const MAX_DEPTH: usize = 64;
/// Signals queued while a method call waits for its reply.
const MAX_PENDING_SIGNALS: usize = 256;
const FIXED_HEADER: usize = 16;
const MAX_AUTH_LINE: usize = 512;

pub(crate) const BUS_NAME: &str = "org.freedesktop.DBus";
pub(crate) const BUS_PATH: &str = "/org/freedesktop/DBus";
pub(crate) const BUS_INTERFACE: &str = "org.freedesktop.DBus";

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;
const FIELD_UNIX_FDS: u8 = 9;
/// Room for the control message of one `recvmsg`, in `u64`s so that the `cmsghdr` in it is
/// aligned: a 16-byte header and up to 16 descriptors, the system bus's default limit per
/// message. logind's `Inhibit` sends one; the kernel closes any beyond the room.
const CONTROL_WORDS: usize = 10;

/// `(D-Bus <what>): expected <expected> | received: <received>`, as `InvalidData`.
fn invalid(what: &str, expected: &str, received: impl fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("(D-Bus {what}): expected {expected} | received: {received}"),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endian {
    Little,
    Big,
}

impl Endian {
    pub(crate) const NATIVE: Endian =
        if cfg!(target_endian = "little") { Endian::Little } else { Endian::Big };

    fn from_marker(marker: u8) -> io::Result<Endian> {
        match marker {
            b'l' => Ok(Endian::Little),
            b'B' => Ok(Endian::Big),
            other => Err(invalid("byte order", "b'l' or b'B'", format!("{other:#04x}"))),
        }
    }

    fn marker(self) -> u8 {
        match self {
            Endian::Little => b'l',
            Endian::Big => b'B',
        }
    }

    fn read_u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Endian::Little => u32::from_le_bytes(bytes),
            Endian::Big => u32::from_be_bytes(bytes),
        }
    }

    fn write_u32(self, value: u32) -> [u8; 4] {
        match self {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessageType {
    MethodCall,
    MethodReturn,
    Error,
    Signal,
}

impl MessageType {
    fn code(self) -> u8 {
        match self {
            MessageType::MethodCall => 1,
            MessageType::MethodReturn => 2,
            MessageType::Error => 3,
            MessageType::Signal => 4,
        }
    }

    fn from_code(code: u8) -> io::Result<MessageType> {
        match code {
            1 => Ok(MessageType::MethodCall),
            2 => Ok(MessageType::MethodReturn),
            3 => Ok(MessageType::Error),
            4 => Ok(MessageType::Signal),
            other => Err(invalid("message type", "1 to 4", other)),
        }
    }
}

/// A decoded message. The body stays encoded; read it with [`Message::body`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Message {
    pub(crate) message_type: MessageType,
    pub(crate) serial: u32,
    pub(crate) path: Option<String>,
    pub(crate) interface: Option<String>,
    pub(crate) member: Option<String>,
    pub(crate) error_name: Option<String>,
    pub(crate) reply_serial: Option<u32>,
    pub(crate) sender: Option<String>,
    pub(crate) signature: String,
    /// How many file descriptors came with the message; `h` values in the body index them.
    pub(crate) unix_fds: u32,
    endian: Endian,
    body: Vec<u8>,
}

impl Message {
    pub(crate) fn body(&self) -> Reader<'_> {
        Reader::new(&self.body, self.endian)
    }

    /// The first argument when it is a string, as error replies carry their description.
    fn error_text(&self) -> String {
        if self.signature.starts_with('s')
            && let Ok(text) = self.body().string()
        {
            return text.to_owned();
        }
        String::new()
    }
}

/// Reads values from a body or header, enforcing alignment, bounds and zero padding.
///
/// Offsets are relative to the start of the slice, which is 8-aligned within its message
/// (the header starts the message, and the body starts on an 8-byte boundary).
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    endian: Endian,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8], endian: Endian) -> Reader<'a> {
        Reader { bytes, position: 0, endian }
    }

    pub(crate) fn position(&self) -> usize {
        self.position
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let slice = self
            .position
            .checked_add(count)
            .and_then(|end| self.bytes.get(self.position..end))
            .ok_or_else(|| {
                invalid(
                    "message",
                    &format!("{count} more bytes at offset {}", self.position),
                    format!("{} bytes left", self.remaining()),
                )
            })?;
        self.position += count;
        Ok(slice)
    }

    fn fixed<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let slice = self.take(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| invalid("message", "a fixed-size value", N))
    }

    pub(crate) fn align(&mut self, alignment: usize) -> io::Result<()> {
        let padding = self.position.next_multiple_of(alignment) - self.position;
        let at = self.position;
        let bytes = self.take(padding)?;
        if bytes.iter().any(|&byte| byte != 0) {
            return Err(invalid("padding", "zero bytes", format!("{bytes:02x?} at offset {at}")));
        }
        Ok(())
    }

    pub(crate) fn byte(&mut self) -> io::Result<u8> {
        let [byte] = self.fixed::<1>()?;
        Ok(byte)
    }

    pub(crate) fn u32(&mut self) -> io::Result<u32> {
        self.align(4)?;
        Ok(self.endian.read_u32(self.fixed()?))
    }

    /// An `h` value: the index of a descriptor among those sent with the message.
    pub(crate) fn unix_fd_index(&mut self) -> io::Result<u32> {
        self.u32()
    }

    pub(crate) fn boolean(&mut self) -> io::Result<bool> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(invalid("boolean", "0 or 1", other)),
        }
    }

    pub(crate) fn string(&mut self) -> io::Result<&'a str> {
        let length = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        self.text(length)
    }

    pub(crate) fn object_path(&mut self) -> io::Result<&'a str> {
        let path = self.string()?;
        if !is_object_path(path) {
            return Err(invalid("object path", "/ and [A-Za-z0-9_] elements", format!("{path:?}")));
        }
        Ok(path)
    }

    pub(crate) fn signature(&mut self) -> io::Result<&'a str> {
        let length = usize::from(self.byte()?);
        self.text(length)
    }

    /// `length` bytes of UTF-8 without NUL, then the NUL terminator.
    fn text(&mut self, length: usize) -> io::Result<&'a str> {
        let bytes = self.take(length)?;
        let terminator = self.byte()?;
        if terminator != 0 || bytes.contains(&0) {
            return Err(invalid("string", "text ending in one NUL", format!("{bytes:02x?}")));
        }
        std::str::from_utf8(bytes).map_err(|error| invalid("string", "UTF-8", error))
    }

    /// Reads an array header and returns the offset where its elements end.
    pub(crate) fn array_end(&mut self, element_alignment: usize) -> io::Result<usize> {
        let length = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        if length > MAX_ARRAY {
            return Err(invalid("array", &format!("at most {MAX_ARRAY} bytes"), length));
        }
        self.align(element_alignment)?;
        if length > self.remaining() {
            return Err(invalid(
                "array",
                &format!("{length} bytes of elements"),
                format!("{} bytes left", self.remaining()),
            ));
        }
        Ok(self.position + length)
    }

    /// Skips one value whose signature is exactly one complete type.
    pub(crate) fn skip(&mut self, signature: &str) -> io::Result<()> {
        require_single_type(signature)?;
        self.skip_type(signature.as_bytes(), 0)
    }

    /// `signature` holds exactly one complete type, already validated.
    fn skip_type(&mut self, signature: &[u8], depth: usize) -> io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(invalid("value", &format!("nesting up to {MAX_DEPTH}"), depth));
        }
        let Some((&code, rest)) = signature.split_first() else {
            return Err(invalid("signature", "a type", "nothing"));
        };
        match code {
            b'y' => self.take(1).map(drop),
            b'b' => self.boolean().map(drop),
            b'n' | b'q' => self.align(2).and_then(|()| self.take(2)).map(drop),
            b'i' | b'u' | b'h' => self.u32().map(drop),
            b'x' | b't' | b'd' => self.align(8).and_then(|()| self.take(8)).map(drop),
            b's' => self.string().map(drop),
            b'o' => self.object_path().map(drop),
            b'g' => self.signature().and_then(require_signature),
            b'v' => {
                let inner = self.signature()?;
                require_single_type(inner)?;
                self.skip_type(inner.as_bytes(), depth + 1)
            }
            b'a' => {
                let element = rest.first().copied().unwrap_or(0);
                let end = self.array_end(alignment(element))?;
                // The elements need no decoding to be skipped: the length covers them.
                self.position = end;
                Ok(())
            }
            b'(' => {
                self.align(8)?;
                let mut members = rest;
                while members.first().is_some_and(|&code| code != b')') {
                    let length = complete_type_length(members, depth + 1)?;
                    let (member, after) = members
                        .split_at_checked(length)
                        .ok_or_else(|| invalid("signature", "a complete struct member", length))?;
                    self.skip_type(member, depth + 1)?;
                    members = after;
                }
                Ok(())
            }
            other => Err(invalid("signature", "a known type code", char::from(other))),
        }
    }
}

fn alignment(code: u8) -> usize {
    match code {
        b'n' | b'q' => 2,
        b'b' | b'i' | b'u' | b'h' | b's' | b'o' | b'a' => 4,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 1,
    }
}

fn is_basic(code: u8) -> bool {
    matches!(code, b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b'h' | b's')
        || matches!(code, b'o' | b'g')
}

/// Length of the complete type at the start of `signature`.
fn complete_type_length(signature: &[u8], depth: usize) -> io::Result<usize> {
    if depth > MAX_DEPTH {
        return Err(invalid("signature", &format!("nesting up to {MAX_DEPTH}"), depth));
    }
    let unexpected = |what: &str| {
        invalid("signature", what, format!("{:?}", String::from_utf8_lossy(signature)))
    };
    let Some((&code, rest)) = signature.split_first() else {
        return Err(unexpected("a type"));
    };
    match code {
        code if is_basic(code) || code == b'v' => Ok(1),
        b'a' => match rest.split_first() {
            Some((b'{', entry)) => {
                let key = entry.first().copied().filter(|&key| is_basic(key));
                let value = entry.get(1..).ok_or_else(|| unexpected("a dict entry value"))?;
                key.ok_or_else(|| unexpected("a basic dict entry key"))?;
                let value_length = complete_type_length(value, depth + 1)?;
                if value.get(value_length) != Some(&b'}') {
                    return Err(unexpected("a dict entry closed by }"));
                }
                // a, {, key, value, }
                Ok(value_length + 4)
            }
            Some(_) => Ok(1 + complete_type_length(rest, depth + 1)?),
            None => Err(unexpected("an array element type")),
        },
        b'(' => {
            let mut length = 1;
            loop {
                let member = signature.get(length..).unwrap_or_default();
                match member.first() {
                    Some(b')') if length > 1 => return Ok(length + 1),
                    Some(b')') => return Err(unexpected("a non-empty struct")),
                    Some(_) => length += complete_type_length(member, depth + 1)?,
                    None => return Err(unexpected("a struct closed by )")),
                }
            }
        }
        _ => Err(unexpected("a known type code")),
    }
}

fn require_single_type(signature: &str) -> io::Result<()> {
    if complete_type_length(signature.as_bytes(), 0)? != signature.len() {
        return Err(invalid("signature", "one complete type", format!("{signature:?}")));
    }
    Ok(())
}

/// A signature is any sequence of complete types, the empty one included.
fn require_signature(signature: &str) -> io::Result<()> {
    let mut rest = signature.as_bytes();
    while !rest.is_empty() {
        let length = complete_type_length(rest, 0)?;
        rest = rest.get(length..).unwrap_or_default();
    }
    Ok(())
}

fn is_object_path(path: &str) -> bool {
    path == "/"
        || path.strip_prefix('/').is_some_and(|elements| {
            elements.split('/').all(|element| {
                !element.is_empty()
                    && element.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
        })
}

/// Decodes one complete message.
pub(crate) fn decode_message(bytes: &[u8]) -> io::Result<Message> {
    let endian = Endian::from_marker(bytes.first().copied().unwrap_or(0))?;
    let mut reader = Reader::new(bytes, endian);
    reader.byte()?;
    let message_type = MessageType::from_code(reader.byte()?)?;
    let _flags = reader.byte()?;
    let version = reader.byte()?;
    if version != 1 {
        return Err(invalid("protocol version", "1", version));
    }
    let body_length = usize::try_from(reader.u32()?).unwrap_or(usize::MAX);
    let serial = reader.u32()?;
    if serial == 0 {
        return Err(invalid("serial", "a non-zero serial", 0));
    }
    let mut message = Message {
        message_type,
        serial,
        path: None,
        interface: None,
        member: None,
        error_name: None,
        reply_serial: None,
        sender: None,
        signature: String::new(),
        unix_fds: 0,
        endian,
        body: Vec::new(),
    };
    let fields_end = reader.array_end(8)?;
    while reader.position() < fields_end {
        reader.align(8)?;
        read_header_field(&mut reader, &mut message)?;
    }
    if reader.position() != fields_end {
        return Err(invalid(
            "header",
            &format!("fields ending at {fields_end}"),
            reader.position(),
        ));
    }
    reader.align(8)?;
    let body = reader.take(body_length)?;
    if reader.remaining() != 0 {
        return Err(invalid(
            "message",
            &format!("a body of {body_length} bytes"),
            format!("{} trailing bytes", reader.remaining()),
        ));
    }
    require_signature(&message.signature)?;
    message.body = body.to_vec();
    let missing = match message.message_type {
        MessageType::MethodCall => message.path.is_none() || message.member.is_none(),
        MessageType::Signal => {
            message.path.is_none() || message.interface.is_none() || message.member.is_none()
        }
        MessageType::MethodReturn => message.reply_serial.is_none(),
        MessageType::Error => message.reply_serial.is_none() || message.error_name.is_none(),
    };
    if missing {
        return Err(invalid(
            "header",
            "the fields its message type requires",
            format!("{:?}", message.message_type),
        ));
    }
    Ok(message)
}

fn read_header_field(reader: &mut Reader<'_>, message: &mut Message) -> io::Result<()> {
    let code = reader.byte()?;
    let signature = reader.signature()?;
    let text = |reader: &mut Reader<'_>| reader.string().map(|text| Some(text.to_owned()));
    match (code, signature) {
        (FIELD_PATH, "o") => message.path = Some(reader.object_path()?.to_owned()),
        (FIELD_INTERFACE, "s") => message.interface = text(reader)?,
        (FIELD_MEMBER, "s") => message.member = text(reader)?,
        (FIELD_ERROR_NAME, "s") => message.error_name = text(reader)?,
        (FIELD_REPLY_SERIAL, "u") => message.reply_serial = Some(reader.u32()?),
        // The bus only delivers messages addressed to this connection or broadcast.
        (FIELD_DESTINATION, "s") => drop(reader.string()?),
        (FIELD_SENDER, "s") => message.sender = text(reader)?,
        (FIELD_SIGNATURE, "g") => message.signature = reader.signature()?.to_owned(),
        (FIELD_UNIX_FDS, "u") => message.unix_fds = reader.u32()?,
        (FIELD_PATH..=FIELD_UNIX_FDS, _) => {
            return Err(invalid(
                "header field",
                &format!("the specified type for field {code}"),
                format!("{signature:?}"),
            ));
        }
        // Unknown fields must be accepted and ignored.
        (_, other) => reader.skip(other)?,
    }
    Ok(())
}

/// Total length of the message that starts with this fixed header.
pub(crate) fn framed_length(fixed: &[u8; FIXED_HEADER]) -> io::Result<u64> {
    let [marker, _, _, _, b0, b1, b2, b3, _, _, _, _, f0, f1, f2, f3] = *fixed;
    let endian = Endian::from_marker(marker)?;
    let body = u64::from(endian.read_u32([b0, b1, b2, b3]));
    let fields = u64::from(endian.read_u32([f0, f1, f2, f3]));
    let total = FIXED_HEADER as u64 + fields.next_multiple_of(8) + body;
    if total > MAX_MESSAGE {
        return Err(invalid("message length", &format!("at most {MAX_MESSAGE} bytes"), total));
    }
    Ok(total)
}

/// One message off the wire, or word that one too large to buffer went by.
#[derive(Debug)]
enum Frame {
    Message(Vec<u8>),
    Skipped,
}

fn read_frame(stream: &mut impl Read, limit: usize) -> io::Result<Frame> {
    let mut fixed = [0u8; FIXED_HEADER];
    stream.read_exact(&mut fixed)?;
    let total = framed_length(&fixed)?;
    let rest = total - FIXED_HEADER as u64;
    if total > limit as u64 {
        let discarded = io::copy(&mut stream.by_ref().take(rest), &mut io::sink())?;
        if discarded != rest {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        return Ok(Frame::Skipped);
    }
    let mut bytes = vec![0u8; usize::try_from(total).unwrap_or(usize::MAX)];
    let (head, tail) = bytes.split_at_mut(FIXED_HEADER);
    head.copy_from_slice(&fixed);
    stream.read_exact(tail)?;
    Ok(Frame::Message(bytes))
}

/// Builds values in D-Bus wire format.
pub(crate) struct Writer {
    bytes: Vec<u8>,
    endian: Endian,
}

/// Where an array's length lives, to be filled in by [`Writer::end_array`].
pub(crate) struct ArrayStart {
    length_at: usize,
    elements_at: usize,
}

impl Writer {
    pub(crate) fn new(endian: Endian) -> Writer {
        Writer { bytes: Vec::new(), endian }
    }

    pub(crate) fn pad(&mut self, alignment: usize) {
        self.bytes.resize(self.bytes.len().next_multiple_of(alignment), 0);
    }

    pub(crate) fn byte(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.pad(4);
        self.bytes.extend_from_slice(&self.endian.write_u32(value));
    }

    #[cfg(test)]
    pub(crate) fn boolean(&mut self, value: bool) {
        self.u32(u32::from(value));
    }

    /// Also writes object paths, which share the string encoding.
    pub(crate) fn string(&mut self, value: &str) {
        // Lengths over u32 only come from callers' own oversized input, which the peer
        // then rejects.
        self.u32(u32::try_from(value.len()).unwrap_or(u32::MAX));
        self.bytes.extend_from_slice(value.as_bytes());
        self.bytes.push(0);
    }

    pub(crate) fn signature(&mut self, value: &str) {
        self.byte(u8::try_from(value.len()).unwrap_or(u8::MAX));
        self.bytes.extend_from_slice(value.as_bytes());
        self.bytes.push(0);
    }

    pub(crate) fn begin_array(&mut self, element_alignment: usize) -> ArrayStart {
        self.u32(0);
        let length_at = self.bytes.len() - 4;
        self.pad(element_alignment);
        ArrayStart { length_at, elements_at: self.bytes.len() }
    }

    pub(crate) fn end_array(&mut self, start: ArrayStart) {
        let length = u32::try_from(self.bytes.len() - start.elements_at).unwrap_or(u32::MAX);
        let encoded = self.endian.write_u32(length);
        if let Some(slot) = self.bytes.get_mut(start.length_at..start.length_at + 4) {
            slot.copy_from_slice(&encoded);
        }
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// A message to encode. Empty strings leave their header field out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Outgoing<'a> {
    pub(crate) message_type: MessageType,
    pub(crate) serial: u32,
    pub(crate) path: &'a str,
    pub(crate) interface: &'a str,
    pub(crate) member: &'a str,
    pub(crate) error_name: &'a str,
    pub(crate) reply_serial: Option<u32>,
    pub(crate) destination: &'a str,
    pub(crate) sender: &'a str,
    pub(crate) signature: &'a str,
    /// Descriptors sent with the message; 0 leaves the field out.
    pub(crate) unix_fds: u32,
    pub(crate) body: &'a [u8],
}

impl Outgoing<'static> {
    /// A method call with serial 1 and nothing else, to fill in with struct update syntax.
    pub(crate) const EMPTY: Outgoing<'static> = Outgoing {
        message_type: MessageType::MethodCall,
        serial: 1,
        path: "",
        interface: "",
        member: "",
        error_name: "",
        reply_serial: None,
        destination: "",
        sender: "",
        signature: "",
        unix_fds: 0,
        body: &[],
    };
}

pub(crate) fn encode(endian: Endian, message: &Outgoing<'_>) -> Vec<u8> {
    let mut writer = Writer::new(endian);
    writer.byte(endian.marker());
    writer.byte(message.message_type.code());
    writer.byte(0);
    writer.byte(1);
    writer.u32(u32::try_from(message.body.len()).unwrap_or(u32::MAX));
    writer.u32(message.serial);
    let fields = writer.begin_array(8);
    let mut field = |code: u8, signature: &str, write: &dyn Fn(&mut Writer)| {
        writer.pad(8);
        writer.byte(code);
        writer.signature(signature);
        write(&mut writer);
    };
    let texts = [
        (FIELD_PATH, "o", message.path),
        (FIELD_INTERFACE, "s", message.interface),
        (FIELD_MEMBER, "s", message.member),
        (FIELD_ERROR_NAME, "s", message.error_name),
        (FIELD_DESTINATION, "s", message.destination),
        (FIELD_SENDER, "s", message.sender),
    ];
    for (code, signature, value) in texts.into_iter().filter(|(_, _, value)| !value.is_empty()) {
        field(code, signature, &|writer| writer.string(value));
    }
    if let Some(reply_serial) = message.reply_serial {
        field(FIELD_REPLY_SERIAL, "u", &|writer| writer.u32(reply_serial));
    }
    if !message.signature.is_empty() {
        field(FIELD_SIGNATURE, "g", &|writer| writer.signature(message.signature));
    }
    if message.unix_fds > 0 {
        field(FIELD_UNIX_FDS, "u", &|writer| writer.u32(message.unix_fds));
    }
    writer.end_array(fields);
    writer.pad(8);
    let mut bytes = writer.into_bytes();
    bytes.extend_from_slice(message.body);
    bytes
}

/// The body of a call whose only argument is a string.
pub(crate) fn string_body(value: &str) -> Vec<u8> {
    let mut writer = Writer::new(Endian::NATIVE);
    writer.string(value);
    writer.into_bytes()
}

/// A Unix socket address from a D-Bus address string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BusAddress {
    Path(PathBuf),
    Abstract(Vec<u8>),
}

impl BusAddress {
    /// The `unix:path=` and `unix:abstract=` entries of a `;`-separated address list, in
    /// order. Other transports are left out.
    pub(crate) fn parse_list(text: &str) -> Vec<BusAddress> {
        text.split(';').filter_map(BusAddress::parse).collect()
    }

    fn parse(entry: &str) -> Option<BusAddress> {
        let parameters = entry.strip_prefix("unix:")?;
        let mut found = None;
        for pair in parameters.split(',') {
            let (key, value) = pair.split_once('=')?;
            match key {
                "path" => found = Some(BusAddress::Path(unescape(value).map(path_from_bytes)?)),
                "abstract" => found = Some(BusAddress::Abstract(unescape(value)?)),
                _ => {}
            }
        }
        found
    }

    fn connect(&self) -> io::Result<UnixStream> {
        match self {
            BusAddress::Path(path) => UnixStream::connect(path),
            BusAddress::Abstract(name) => {
                UnixStream::connect_addr(&SocketAddr::from_abstract_name(name)?)
            }
        }
    }
}

impl fmt::Display for BusAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BusAddress::Path(path) => write!(formatter, "unix:path={}", path.display()),
            BusAddress::Abstract(name) => {
                write!(formatter, "unix:abstract={}", String::from_utf8_lossy(name))
            }
        }
    }
}

fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes))
}

/// Undoes the `%XX` escaping of address values.
fn unescape(value: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut input = value.bytes();
    while let Some(byte) = input.next() {
        if byte == b'%' {
            let high = char::from(input.next()?).to_digit(16)?;
            let low = char::from(input.next()?).to_digit(16)?;
            bytes.push(u8::try_from(high * 16 + low).ok()?);
        } else {
            bytes.push(byte);
        }
    }
    (!bytes.is_empty()).then_some(bytes)
}

/// Reads the socket with `recvmsg` and keeps the descriptors that arrive with the bytes. A
/// plain `read` would have the kernel close them unseen.
struct DescriptorReader<'a> {
    stream: &'a UnixStream,
    received: Vec<OwnedFd>,
}

impl Read for DescriptorReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
        let mut control = [0u64; CONTROL_WORDS];
        // SAFETY: an all-zero msghdr is valid: null pointers with zero lengths.
        let mut header: libc::msghdr = unsafe { mem::zeroed() };
        header.msg_iov = &raw mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = size_of_val(&control) as _;
        // SAFETY: `header` points at `iov` and `control`, which outlive the call. The
        // descriptors come close-on-exec, so no program the caller starts inherits them.
        let read = unsafe {
            libc::recvmsg(self.stream.as_raw_fd(), &raw mut header, libc::MSG_CMSG_CLOEXEC)
        };
        let read = usize::try_from(read).map_err(|_| io::Error::last_os_error())?;
        self.keep_descriptors(&header);
        Ok(read)
    }
}

impl DescriptorReader<'_> {
    /// Takes ownership of every descriptor in the `SCM_RIGHTS` messages of `header`.
    fn keep_descriptors(&mut self, header: &libc::msghdr) {
        // SAFETY: `header` was filled in by recvmsg; its control length bounds the walk.
        let mut message = unsafe { libc::CMSG_FIRSTHDR(header) };
        while !message.is_null() {
            // SAFETY: CMSG_FIRSTHDR and CMSG_NXTHDR return only headers that lie whole
            // within the control buffer.
            let control = unsafe { ptr::read(message) };
            if control.cmsg_level == libc::SOL_SOCKET && control.cmsg_type == libc::SCM_RIGHTS {
                // SAFETY: `message` is a header within the buffer.
                let data = unsafe { libc::CMSG_DATA(message) };
                // The data runs from `data` to the end of the header's length.
                let header_length = data as usize - message as usize;
                let count = (control.cmsg_len as usize).saturating_sub(header_length)
                    / size_of::<libc::c_int>();
                for index in 0..count {
                    let slot = data.cast::<libc::c_int>().wrapping_add(index);
                    // SAFETY: the kernel wrote `count` descriptors from `data` on, which need
                    // not be aligned for an int.
                    let descriptor = unsafe { slot.read_unaligned() };
                    // SAFETY: SCM_RIGHTS made a new descriptor for this process, which
                    // nothing else owns.
                    self.received.push(unsafe { OwnedFd::from_raw_fd(descriptor) });
                }
            }
            // SAFETY: `message` is a header within the buffer `header` describes.
            message = unsafe { libc::CMSG_NXTHDR(header, message) };
        }
    }
}

/// An authenticated connection that has said `Hello`.
pub(crate) struct Connection {
    stream: UnixStream,
    next_serial: u32,
    /// Signals that arrived while a call waited for its reply, oldest first.
    pending: VecDeque<Message>,
    /// Whether the bus agreed to pass file descriptors (`NEGOTIATE_UNIX_FD`).
    passes_descriptors: bool,
}

/// A method call to make with [`Connection::call`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Call<'a> {
    pub(crate) destination: &'a str,
    pub(crate) path: &'a str,
    pub(crate) interface: &'a str,
    pub(crate) member: &'a str,
    pub(crate) signature: &'a str,
    pub(crate) body: &'a [u8],
}

impl Connection {
    /// Connects, authenticates as `user_id` and says `Hello`. Reads and writes give up
    /// after `timeout` until [`Connection::wait_without_timeout`].
    pub(crate) fn open(
        address: &BusAddress,
        user_id: u32,
        timeout: Duration,
    ) -> io::Result<Connection> {
        let stream = address.connect()?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut connection = Connection {
            stream,
            next_serial: 1,
            pending: VecDeque::new(),
            passes_descriptors: false,
        };
        connection.authenticate(user_id)?;
        connection.call(Call {
            destination: BUS_NAME,
            path: BUS_PATH,
            interface: BUS_INTERFACE,
            member: "Hello",
            signature: "",
            body: &[],
        })?;
        Ok(connection)
    }

    pub(crate) fn wait_without_timeout(&self) -> io::Result<()> {
        self.stream.set_read_timeout(None)?;
        self.stream.set_write_timeout(None)
    }

    /// A handle to the same socket, for shutting it down from another thread.
    pub(crate) fn socket(&self) -> io::Result<UnixStream> {
        self.stream.try_clone()
    }

    /// Whether the bus agreed to pass file descriptors to this connection.
    pub(crate) fn passes_descriptors(&self) -> bool {
        self.passes_descriptors
    }

    fn authenticate(&mut self, user_id: u32) -> io::Result<()> {
        // EXTERNAL takes the user ID as decimal text, hex-encoded.
        let hex_user: String =
            user_id.to_string().bytes().map(|digit| format!("{digit:02x}")).collect();
        self.stream.write_all(format!("\0AUTH EXTERNAL {hex_user}\r\n").as_bytes())?;
        let reply = self.read_auth_line()?;
        if !reply.starts_with("OK ") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("(D-Bus auth): expected OK <guid> | received: {reply:?}"),
            ));
        }
        // logind's `Inhibit` returns a descriptor, which the bus passes only to a connection
        // that asked. A bus that cannot answers `ERROR`, and the connection goes on without.
        self.stream.write_all(b"NEGOTIATE_UNIX_FD\r\n")?;
        self.passes_descriptors = self.read_auth_line()? == "AGREE_UNIX_FD";
        self.stream.write_all(b"BEGIN\r\n")
    }

    fn read_auth_line(&mut self) -> io::Result<String> {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            if line.len() >= MAX_AUTH_LINE {
                return Err(invalid("auth", "a line under 512 bytes", line.len()));
            }
            let mut byte = [0u8; 1];
            self.stream.read_exact(&mut byte)?;
            line.extend_from_slice(&byte);
        }
        line.truncate(line.len() - 2);
        String::from_utf8(line).map_err(|error| invalid("auth", "ASCII", error))
    }

    /// Calls a method and waits for its reply. An error reply becomes an `io::Error` that
    /// names the D-Bus error.
    pub(crate) fn call(&mut self, call: Call<'_>) -> io::Result<Message> {
        self.call_with_descriptors(call).map(|(reply, _descriptors)| reply)
    }

    /// [`Connection::call`] that gives up after `timeout`, for a call made after
    /// [`Connection::wait_without_timeout`].
    pub(crate) fn call_within(
        &mut self,
        call: Call<'_>,
        timeout: Duration,
    ) -> io::Result<(Message, Vec<OwnedFd>)> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))?;
        let reply = self.call_with_descriptors(call);
        self.wait_without_timeout()?;
        reply
    }

    /// [`Connection::call`], with the descriptors the reply carries, which its `h` values
    /// index.
    fn call_with_descriptors(&mut self, call: Call<'_>) -> io::Result<(Message, Vec<OwnedFd>)> {
        let serial = self.next_serial;
        self.next_serial = serial.checked_add(1).unwrap_or(1);
        let bytes = encode(
            Endian::NATIVE,
            &Outgoing {
                message_type: MessageType::MethodCall,
                serial,
                path: call.path,
                interface: call.interface,
                member: call.member,
                destination: call.destination,
                signature: call.signature,
                body: call.body,
                ..Outgoing::EMPTY
            },
        );
        self.stream.write_all(&bytes)?;
        loop {
            let (message, descriptors) = self.receive()?;
            match message.message_type {
                MessageType::MethodReturn if message.reply_serial == Some(serial) => {
                    if usize::try_from(message.unix_fds).ok() != Some(descriptors.len()) {
                        return Err(invalid(
                            "unix fds",
                            &format!("{} descriptors with the reply", message.unix_fds),
                            descriptors.len(),
                        ));
                    }
                    return Ok((message, descriptors));
                }
                MessageType::Error if message.reply_serial == Some(serial) => {
                    return Err(io::Error::other(format!(
                        "({}.{}): expected a reply | received: {} {}",
                        call.interface,
                        call.member,
                        message.error_name.as_deref().unwrap_or_default(),
                        message.error_text()
                    )));
                }
                MessageType::Signal => {
                    if self.pending.len() == MAX_PENDING_SIGNALS {
                        self.pending.pop_front();
                    }
                    self.pending.push_back(message);
                }
                _ => {}
            }
        }
    }

    /// The next message, blocking. Messages that are malformed or too large to buffer are
    /// skipped; only a broken stream is an error.
    /// Descriptors that come with a message are closed: no signal this crate reads has any.
    pub(crate) fn next_message(&mut self) -> io::Result<Message> {
        match self.pending.pop_front() {
            Some(message) => Ok(message),
            None => self.receive().map(|(message, _descriptors)| message),
        }
    }

    /// The next message and the descriptors that came with it.
    ///
    /// The bus sends a message's descriptors with its first bytes, and a frame is read to
    /// its exact length, never into the next one, so whatever arrives while one frame is
    /// read belongs to that frame. Descriptors of a frame that is skipped or does not decode
    /// are closed with it.
    fn receive(&mut self) -> io::Result<(Message, Vec<OwnedFd>)> {
        loop {
            let mut reader = DescriptorReader { stream: &self.stream, received: Vec::new() };
            if let Frame::Message(bytes) = read_frame(&mut reader, MAX_BUFFERED_MESSAGE)?
                && let Ok(message) = decode_message(&bytes)
            {
                return Ok((message, reader.received));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN1_SENDER: &str = ":1.2";

    fn signal(endian: Endian, member: &str, signature: &str, body: &[u8]) -> Vec<u8> {
        encode(
            endian,
            &Outgoing {
                message_type: MessageType::Signal,
                serial: 7,
                path: "/org/freedesktop/login1",
                interface: "org.freedesktop.login1.Manager",
                member,
                sender: LOGIN1_SENDER,
                signature,
                body,
                ..Outgoing::EMPTY
            },
        )
    }

    fn bool_body(endian: Endian, value: bool) -> Vec<u8> {
        let mut writer = Writer::new(endian);
        writer.boolean(value);
        writer.into_bytes()
    }

    fn error_text(result: io::Result<Message>) -> String {
        match result {
            Ok(message) => panic!("expected a decode error | received: {message:?}"),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
                error.to_string()
            }
        }
    }

    #[test]
    fn signal_round_trips_in_both_byte_orders() {
        for endian in [Endian::Little, Endian::Big] {
            let bytes = signal(endian, "PrepareForSleep", "b", &bool_body(endian, true));
            assert_eq!(bytes.first(), Some(&endian.marker()));
            let message = decode_message(&bytes).unwrap();
            assert_eq!(message.message_type, MessageType::Signal);
            assert_eq!(message.serial, 7);
            assert_eq!(message.path.as_deref(), Some("/org/freedesktop/login1"));
            assert_eq!(message.interface.as_deref(), Some("org.freedesktop.login1.Manager"));
            assert_eq!(message.member.as_deref(), Some("PrepareForSleep"));
            assert_eq!(message.sender.as_deref(), Some(LOGIN1_SENDER));
            assert_eq!(message.signature, "b");
            assert!(message.body().boolean().unwrap(), "({endian:?}): expected true");
        }
    }

    #[test]
    fn big_endian_header_lengths_are_read_big_endian() {
        let bytes = signal(Endian::Big, "PrepareForSleep", "b", &bool_body(Endian::Big, false));
        // Body length 4, big-endian, at offset 4.
        assert_eq!(bytes.get(4..8), Some(&[0, 0, 0, 4][..]));
        let fixed: [u8; 16] = bytes.get(..16).unwrap().try_into().unwrap();
        assert_eq!(framed_length(&fixed).unwrap(), bytes.len() as u64);
    }

    #[test]
    fn method_return_and_error_need_a_reply_serial() {
        let reply = encode(
            Endian::Little,
            &Outgoing {
                message_type: MessageType::MethodReturn,
                reply_serial: Some(3),
                ..Outgoing::EMPTY
            },
        );
        assert_eq!(decode_message(&reply).unwrap().reply_serial, Some(3));
        let orphan = encode(
            Endian::Little,
            &Outgoing { message_type: MessageType::MethodReturn, ..Outgoing::EMPTY },
        );
        let error = error_text(decode_message(&orphan));
        assert!(error.contains("the fields its message type requires"), "received: {error}");
    }

    #[test]
    fn truncated_messages_are_errors_at_every_length() {
        let bytes =
            signal(Endian::Little, "PrepareForSleep", "b", &bool_body(Endian::Little, true));
        for length in 0..bytes.len() {
            let truncated = bytes.get(..length).unwrap();
            assert!(
                decode_message(truncated).is_err(),
                "(decode_message): expected an error for {length} of {} bytes",
                bytes.len()
            );
        }
    }

    #[test]
    fn trailing_bytes_are_an_error() {
        let mut bytes = signal(Endian::Little, "Lock", "", &[]);
        bytes.push(0);
        let error = error_text(decode_message(&bytes));
        assert!(error.contains("1 trailing bytes"), "received: {error}");
    }

    #[test]
    fn oversized_lengths_are_rejected_before_allocation() {
        let mut fixed = [0u8; 16];
        fixed[0] = b'l';
        fixed[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let error = framed_length(&fixed).unwrap_err();
        assert!(error.to_string().starts_with("(D-Bus message length)"), "received: {error}");

        // A header field array that claims more than the spec allows.
        let mut bytes = signal(Endian::Little, "Lock", "", &[]);
        bytes[12..16].copy_from_slice(&(MAX_ARRAY as u32 + 1).to_le_bytes());
        let error = error_text(decode_message(&bytes));
        assert!(error.starts_with("(D-Bus array): expected at most"), "received: {error}");

        // A string length far beyond the message.
        let mut body = Writer::new(Endian::Little);
        body.u32(u32::MAX);
        let body = body.into_bytes();
        let message = decode_message(&signal(Endian::Little, "X", "s", &body)).unwrap();
        assert!(message.body().string().is_err());
    }

    #[test]
    fn nonzero_padding_is_an_error() {
        // The header of a signal with these fields ends with padding before the body.
        let bytes = signal(Endian::Little, "Lock", "", &[]);
        let fields_length = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let padding = (16 + fields_length)..bytes.len();
        assert!(!padding.is_empty(), "(fixture): expected header padding");
        let mut corrupted = bytes.clone();
        corrupted[padding.start] = 0xAA;
        let error = error_text(decode_message(&corrupted));
        assert!(error.starts_with("(D-Bus padding): expected zero bytes"), "received: {error}");
    }

    #[test]
    fn wrongly_typed_header_field_is_an_error() {
        let mut writer = Writer::new(Endian::Little);
        for byte in [b'l', 4, 0, 1] {
            writer.byte(byte);
        }
        writer.u32(0);
        writer.u32(1);
        let fields = writer.begin_array(8);
        writer.byte(FIELD_MEMBER);
        writer.signature("u");
        writer.u32(5);
        writer.end_array(fields);
        writer.pad(8);
        let error = error_text(decode_message(&writer.into_bytes()));
        assert!(error.contains("the specified type for field 3"), "received: {error}");
    }

    #[test]
    fn unknown_header_field_is_skipped() {
        let mut writer = Writer::new(Endian::Little);
        for byte in [b'l', 2, 0, 1] {
            writer.byte(byte);
        }
        writer.u32(0);
        writer.u32(1);
        let fields = writer.begin_array(8);
        writer.pad(8);
        writer.byte(200);
        writer.signature("(su)");
        writer.pad(8);
        writer.string("future");
        writer.u32(9);
        writer.pad(8);
        writer.byte(FIELD_REPLY_SERIAL);
        writer.signature("u");
        writer.u32(41);
        writer.end_array(fields);
        writer.pad(8);
        assert_eq!(decode_message(&writer.into_bytes()).unwrap().reply_serial, Some(41));
    }

    #[test]
    fn bad_markers_versions_and_serials_are_errors() {
        let bytes = signal(Endian::Little, "Lock", "", &[]);
        for (offset, value, expected) in [
            (0, b'x', "(D-Bus byte order)"),
            (1, 9, "(D-Bus message type)"),
            (3, 2, "(D-Bus protocol version)"),
            (8, 0, "(D-Bus serial)"),
        ] {
            let mut corrupted = bytes.clone();
            corrupted[offset] = value;
            if offset == 8 {
                corrupted[8..12].fill(0);
            }
            let error = error_text(decode_message(&corrupted));
            assert!(error.starts_with(expected), "(offset {offset}): received: {error}");
        }
    }

    #[test]
    fn skip_handles_every_type_and_keeps_alignment() {
        let mut writer = Writer::new(Endian::Big);
        writer.byte(1); // y
        writer.boolean(true); // b
        writer.pad(2);
        writer.bytes.extend_from_slice(&[0, 2]); // q
        writer.pad(8);
        writer.bytes.extend_from_slice(&[0; 8]); // t
        writer.string("text"); // s
        writer.string("/a/b"); // o
        writer.signature("a{sv}"); // g
        writer.signature("u"); // v
        writer.u32(3);
        let array = writer.begin_array(8); // a(yu)
        writer.pad(8);
        writer.byte(1);
        writer.u32(2);
        writer.end_array(array);
        writer.pad(8); // (s)
        writer.string("member");
        writer.u32(77);
        let bytes = writer.into_bytes();
        let mut reader = Reader::new(&bytes, Endian::Big);
        for signature in ["y", "b", "q", "t", "s", "o", "g", "v", "a(yu)", "(s)"] {
            reader.skip(signature).unwrap_or_else(|error| panic!("({signature}): {error}"));
        }
        assert_eq!(reader.u32().unwrap(), 77);
    }

    #[test]
    fn invalid_signatures_are_rejected() {
        for signature in ["", "a", "(", "()", "(u", "a{vs}", "a{s}", "a{su", "z", "uu", "{su}"] {
            let mut reader = Reader::new(&[0; 64], Endian::Little);
            assert!(reader.skip(signature).is_err(), "({signature:?}): expected an error");
        }
        let deep = format!("{}u", "a".repeat(MAX_DEPTH + 2));
        assert!(require_single_type(&deep).is_err());
    }

    #[test]
    fn recursive_variants_stop_at_the_depth_limit() {
        // A variant holding a variant holding a variant ... without end.
        let mut bytes = Vec::new();
        for _ in 0..200 {
            bytes.extend_from_slice(&[1, b'v', 0]);
        }
        let mut reader = Reader::new(&bytes, Endian::Little);
        let error = reader.skip("v").unwrap_err();
        assert!(error.to_string().contains("nesting up to"), "received: {error}");
    }

    #[test]
    fn strings_must_be_utf8_without_inner_nul() {
        for raw in [&b"a\0b"[..], &[0xFF, 0xFE][..]] {
            let mut writer = Writer::new(Endian::Little);
            writer.u32(raw.len() as u32);
            writer.bytes.extend_from_slice(raw);
            writer.byte(0);
            let bytes = writer.into_bytes();
            assert!(Reader::new(&bytes, Endian::Little).string().is_err(), "({raw:02x?})");
        }
        let mut unterminated = Writer::new(Endian::Little);
        unterminated.u32(1);
        unterminated.bytes.extend_from_slice(b"ab");
        let bytes = unterminated.into_bytes();
        assert!(Reader::new(&bytes, Endian::Little).string().is_err());
    }

    #[test]
    fn booleans_other_than_zero_or_one_are_errors() {
        let mut writer = Writer::new(Endian::Little);
        writer.u32(2);
        let bytes = writer.into_bytes();
        let error = Reader::new(&bytes, Endian::Little).boolean().unwrap_err();
        assert_eq!(error.to_string(), "(D-Bus boolean): expected 0 or 1 | received: 2");
    }

    #[test]
    fn object_paths_are_validated() {
        for (path, valid) in [
            ("/", true),
            ("/org/a_1", true),
            ("", false),
            ("org", false),
            ("/a/", false),
            ("/a-b", false),
        ] {
            assert_eq!(is_object_path(path), valid, "({path:?})");
        }
    }

    #[test]
    fn frames_too_large_to_buffer_are_skipped_whole() {
        let big = signal(Endian::Little, "Big", "s", &string_body(&"x".repeat(200)));
        let small = signal(Endian::Little, "Lock", "", &[]);
        let mut stream = io::Cursor::new([big, small.clone()].concat());
        assert!(matches!(read_frame(&mut stream, 128).unwrap(), Frame::Skipped));
        match read_frame(&mut stream, 128).unwrap() {
            Frame::Message(bytes) => assert_eq!(bytes, small),
            Frame::Skipped => panic!("expected the small message | received: skipped"),
        }
        let error = read_frame(&mut stream, 128).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn addresses_parse_path_abstract_and_escapes() {
        assert_eq!(
            BusAddress::parse_list(
                "unix:path=/run/user/1000/bus,guid=abc;tcp:host=x;unix:abstract=%2ftmp%2Fdbus-1"
            ),
            [
                BusAddress::Path(PathBuf::from("/run/user/1000/bus")),
                BusAddress::Abstract(b"/tmp/dbus-1".to_vec()),
            ]
        );
        for unusable in ["", "unix:", "unix:path=", "unix:path=%zz", "unix:tmpdir=/tmp", "nope"] {
            assert_eq!(BusAddress::parse_list(unusable), [], "({unusable:?})");
        }
        assert_eq!(
            BusAddress::Path(PathBuf::from("/run/dbus/system_bus_socket")).to_string(),
            "unix:path=/run/dbus/system_bus_socket"
        );
        assert_eq!(BusAddress::Abstract(b"/tmp/x".to_vec()).to_string(), "unix:abstract=/tmp/x");
    }

    #[test]
    fn unix_fds_header_round_trips_and_h_reads_its_index() {
        let mut index = Writer::new(Endian::Big);
        index.u32(0);
        let reply = encode(
            Endian::Big,
            &Outgoing {
                message_type: MessageType::MethodReturn,
                reply_serial: Some(4),
                signature: "h",
                unix_fds: 1,
                body: &index.into_bytes(),
                ..Outgoing::EMPTY
            },
        );
        let message = decode_message(&reply).unwrap();
        assert_eq!(message.unix_fds, 1, "(UNIX_FDS field): expected 1");
        assert_eq!(message.body().unix_fd_index().unwrap(), 0);
        let without = encode(
            Endian::Little,
            &Outgoing {
                message_type: MessageType::MethodReturn,
                reply_serial: Some(4),
                ..Outgoing::EMPTY
            },
        );
        assert_eq!(decode_message(&without).unwrap().unix_fds, 0, "(no field): expected 0");
    }

    /// Descriptors belong to the frame whose bytes they came with: none for a frame sent
    /// without, one for the frame after it.
    #[test]
    fn descriptors_are_kept_with_the_frame_they_arrived_with() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        let (passed, mut kept) = UnixStream::pair().unwrap();
        let plain = signal(Endian::Little, "Lock", "", &[]);
        let carrying = encode(
            Endian::Little,
            &Outgoing {
                message_type: MessageType::MethodReturn,
                reply_serial: Some(2),
                unix_fds: 1,
                ..Outgoing::EMPTY
            },
        );
        sender.write_all(&plain).unwrap();
        crate::fake_bus::send_with_descriptor(&mut sender, &carrying, passed.as_raw_fd()).unwrap();
        drop(passed);

        let mut first = DescriptorReader { stream: &receiver, received: Vec::new() };
        assert!(
            matches!(read_frame(&mut first, MAX_BUFFERED_MESSAGE).unwrap(), Frame::Message(bytes) if bytes == plain)
        );
        assert_eq!(first.received.len(), 0, "(frame sent without): expected no descriptor");
        let mut second = DescriptorReader { stream: &receiver, received: Vec::new() };
        assert!(
            matches!(read_frame(&mut second, MAX_BUFFERED_MESSAGE).unwrap(), Frame::Message(bytes) if bytes == carrying)
        );
        assert_eq!(second.received.len(), 1, "(frame sent with one): expected one descriptor");
        // It is the end that was sent: what goes in comes out of its pair.
        let mut received = UnixStream::from(second.received.pop().unwrap());
        received.write_all(b"x").unwrap();
        let mut byte = [0u8; 1];
        kept.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x", "(received descriptor): expected the other end of the pair");
    }

    #[test]
    fn error_text_comes_from_a_string_body() {
        let error = encode(
            Endian::Little,
            &Outgoing {
                message_type: MessageType::Error,
                error_name: "org.freedesktop.DBus.Error.NameHasNoOwner",
                reply_serial: Some(2),
                signature: "s",
                body: &string_body("no owner"),
                ..Outgoing::EMPTY
            },
        );
        let message = decode_message(&error).unwrap();
        assert_eq!(message.error_text(), "no owner");
        assert_eq!(
            message.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.NameHasNoOwner")
        );
    }
}
