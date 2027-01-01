// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines on the stream: reading and writing them without leaving a secret in a buffer, and
//! the fields every request has besides its own.

use std::io::{self, BufRead, Read, Write};

use chaveiro_prompt_proto::wiped_line::LineLimit;
// Every line is decoded through it: `serde_json::from_slice` would leave the text of a
// secret with an escape in a buffer it frees unwiped.
use chaveiro_prompt_proto::{wiped_json, wiped_line};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::request::{KNOWN_REQUESTS, Request};
use crate::response::{ControlError, ErrorCode, Event, Response};
use crate::terminal::{TerminalAnswer, TerminalAsk};
use crate::{MAX_REQUEST_LENGTH, MAX_RESPONSE_LENGTH, PROTOCOL_VERSION};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// A request as the daemon reads it, with what its client offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingRequest {
    /// The request.
    pub request: Request,
    /// True when the client can ask the user in its terminal.
    pub terminal: bool,
    /// True when the client also makes the user type a [`TerminalAsk::confirm_word`]
    /// before it reads the secret. Only a client that offers its terminal can offer it.
    pub terminal_confirm: bool,
    /// The vault a vault request is for, by the name the configuration gives it. `None`
    /// for the default vault: the one named `default`, or the only one. A daemon that
    /// does not list [`capability::VAULT_NAMES`] reads every request as for that one.
    pub vault: Option<String>,
}

pub(super) fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads one line of at most `limit` bytes, without its newline. `Ok(None)` when the
/// stream ended before a new line started. The line may carry a secret, so it is wiped
/// when dropped.
pub(super) fn read_line(
    source: &mut impl BufRead,
    limit: usize,
    what: &str,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let limit = LineLimit::BeforeNewline(limit);
    let line = wiped_line::read(source, LINE_CAPACITY, limit, what)?;
    Ok(line.map(|mut line| {
        line.pop();
        line
    }))
}

/// What a line buffer starts with: a status, a request or a typed secret fits, so most
/// lines never grow.
const LINE_CAPACITY: usize = 1024;

pub(super) fn write_line<T: Serialize>(sink: &mut impl Write, message: &T) -> io::Result<()> {
    let line = wiped_line::serialize(message, LINE_CAPACITY)?;
    sink.write_all(&line)?;
    sink.flush()
}

/// How much a [`WipingBufReader`] reads from its stream at once.
const READ_BUFFER_CAPACITY: usize = 8 * 1024;

/// A buffered reader for connections that carry secrets. Unlike [`io::BufReader`], it wipes
/// the bytes of its buffer as they are consumed, and the whole buffer when dropped, so a
/// line read through it leaves no copy behind once its own buffer is wiped. Bytes read but
/// not yet consumed (the start of the next line) stay until they are.
#[derive(Debug)]
pub struct WipingBufReader<S> {
    inner: S,
    buffer: Zeroizing<Box<[u8]>>,
    /// The unconsumed bytes are `buffer[start..end]`.
    start: usize,
    end: usize,
}

impl<S> WipingBufReader<S> {
    /// Reads from `inner`.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            buffer: Zeroizing::new(vec![0; READ_BUFFER_CAPACITY].into_boxed_slice()),
            start: 0,
            end: 0,
        }
    }

    /// The stream, to write to it.
    pub const fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// The stream.
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Gives the stream back; bytes read but not consumed are wiped and lost.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The bytes read from the stream and not consumed yet.
    #[must_use]
    pub fn buffer(&self) -> &[u8] {
        self.buffer.get(self.start..self.end).unwrap_or_default()
    }

    /// The whole buffer, consumed or not, for tests that check what it still holds.
    #[cfg(test)]
    pub(super) fn whole_buffer(&self) -> &[u8] {
        &self.buffer
    }
}

impl<S: Read> Read for WipingBufReader<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let count = available.len().min(out.len());
        if let (Some(target), Some(source)) = (out.get_mut(..count), available.get(..count)) {
            target.copy_from_slice(source);
        }
        self.consume(count);
        Ok(count)
    }
}

impl<S: Read> BufRead for WipingBufReader<S> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            // Everything read was consumed, and so wiped: start over at the front.
            self.start = 0;
            self.end = 0;
            self.end = self.inner.read(&mut self.buffer)?;
        }
        Ok(WipingBufReader::buffer(self))
    }

    fn consume(&mut self, amount: usize) {
        let end = self.start.saturating_add(amount).min(self.end);
        if let Some(consumed) = self.buffer.get_mut(self.start..end) {
            consumed.zeroize();
        }
        self.start = end;
    }
}

/// The fields every request may have besides its own, read before the rest so that a
/// request from another version is answered with what is wrong instead of with a parse
/// error.
#[derive(Deserialize)]
struct RequestHead {
    version: Option<u64>,
    request: Option<String>,
    terminal: Option<bool>,
    terminal_confirm: Option<bool>,
    vault: Option<String>,
}

/// Reads the next request.
///
/// - `Ok(None)`: the client closed the connection.
/// - `Ok(Some(Ok(request)))`: a request to carry out.
/// - `Ok(Some(Err(error)))`: a line that is not a request this daemon serves. The caller
///   answers with the error and may go on reading.
///
/// # Errors
///
/// The stream failed, or a line is longer than [`MAX_REQUEST_LENGTH`] or was cut short;
/// the connection is of no further use.
pub fn read_request(
    source: &mut impl BufRead,
) -> io::Result<Option<Result<IncomingRequest, ControlError>>> {
    let Some(line) = read_line(source, MAX_REQUEST_LENGTH, "control request")? else {
        return Ok(None);
    };
    Ok(Some(decode_request(&line)))
}

/// Writes `ask` as one line, before the response to the request it belongs to.
pub fn write_terminal_ask(sink: &mut impl Write, ask: &TerminalAsk) -> io::Result<()> {
    write_line(sink, ask)
}

/// Reads the client's answer to a [`TerminalAsk`]. `Ok(None)` when the client closed the
/// connection instead. The line holds a secret, so it is wiped once decoded.
///
/// # Errors
///
/// The stream failed, or the line is too long, cut short or not an answer; the
/// connection is of no further use.
pub fn read_terminal_answer(source: &mut impl BufRead) -> io::Result<Option<TerminalAnswer>> {
    let Some(line) = read_line(source, MAX_REQUEST_LENGTH, "terminal answer")? else {
        return Ok(None);
    };
    wiped_json::from_slice(&line).map(Some).map_err(|error| {
        // serde_json names a line and a column and never echoes the input.
        invalid(format!(
            "(terminal answer): expected {{\"answer\":\"secret\",\"secret\":...}} | {{\"answer\":\"refused\"}} | received: {error}"
        ))
    })
}

pub(super) fn decode_request(line: &[u8]) -> Result<IncomingRequest, ControlError> {
    let malformed = |error: serde_json::Error| {
        // serde_json names a line and a column and never echoes the input.
        ControlError::new(
            ErrorCode::Malformed,
            format!(
                "(control request): expected a JSON object with \"version\" and \"request\" | received: {error}"
            ),
        )
    };
    let head: RequestHead = wiped_json::from_slice(line).map_err(malformed)?;
    if head.version != Some(u64::from(PROTOCOL_VERSION)) {
        let received =
            head.version.map_or_else(|| "none".to_owned(), |version| version.to_string());
        return Err(ControlError::new(
            ErrorCode::UnsupportedVersion,
            format!(
                "(control protocol): expected version {PROTOCOL_VERSION} | received: {received}; the daemon and this program are from different chaveiro versions"
            ),
        ));
    }
    let request = wiped_json::from_slice(line).map_err(|error| match head.request {
        Some(name) if !KNOWN_REQUESTS.contains(&name.as_str()) => ControlError::new(
            ErrorCode::UnknownRequest,
            format!(
                "(control request): expected one of {} | received: {name:?}",
                KNOWN_REQUESTS.join(" | ")
            ),
        ),
        _ => malformed(error),
    })?;
    let terminal = head.terminal.unwrap_or(false);
    Ok(IncomingRequest {
        request,
        terminal,
        // The step is asked of a terminal, so a flag beside no terminal offers nothing.
        terminal_confirm: terminal && head.terminal_confirm.unwrap_or(false),
        vault: head.vault,
    })
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
pub(super) const fn is_zero(value: &u32) -> bool {
    *value == 0
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
pub(super) const fn is_false(value: &bool) -> bool {
    !*value
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
pub(super) const fn is_true(value: &bool) -> bool {
    *value
}

/// What a request that may ask the user does when it does not say: it asks, as it did
/// before it could be told otherwise.
pub(super) const fn is_asked_by_default() -> bool {
    true
}

/// Writes `response` as one line.
pub fn write_response(sink: &mut impl Write, response: &Response) -> io::Result<()> {
    write_line(sink, response)
}

/// Writes `event` as one line, on a connection that is watching.
pub fn write_event(sink: &mut impl Write, event: &Event) -> io::Result<()> {
    write_line(sink, event)
}

pub(super) fn read_response<T: DeserializeOwned>(
    source: &mut impl BufRead,
) -> io::Result<Option<T>> {
    let Some(line) = read_line(source, MAX_RESPONSE_LENGTH, "control response")? else {
        return Ok(None);
    };
    wiped_json::from_slice(&line).map(Some).map_err(|error| {
        invalid(format!(
            "(control response): expected a response this version knows | received: {error}"
        ))
    })
}

#[cfg(test)]
mod tests;
