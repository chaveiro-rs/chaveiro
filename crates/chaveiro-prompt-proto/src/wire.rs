// SPDX-License-Identifier: MIT OR Apache-2.0

//! The framing of a message, one JSON line, and the [`Secret`] it may carry.

use std::fmt;
use std::io::{self, BufRead, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::wiped_line::{self, LineLimit};
use crate::{MAX_LINE_LENGTH, wiped_json};

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
pub(super) const fn is_false(value: &bool) -> bool {
    !*value
}

/// A passphrase or password in transit.
///
/// The buffer is wiped when the value is dropped, and `Debug` never prints it. UI toolkits
/// keep their own copies that this type cannot reach; a prompter limits their lifetime by
/// exiting as soon as the daemon accepts the response.
///
/// [`read_message`] decodes it from the line it wipes, escapes included, through
/// [`wiped_json::from_slice`]: `serde_json::from_slice` would leave the decoded text of an
/// escaped secret in a buffer it frees unwiped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps `value`.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// The secret text.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Writes `message` as one JSON line and flushes.
///
/// The serialized line is wiped after the write, since it may hold a [`Secret`]. Its buffer
/// starts at [`MAX_LINE_LENGTH`] bytes, which a line the other side accepts never
/// outgrows; a longer one, which it refuses, moves to a larger buffer and the old one is
/// wiped.
pub fn write_message<T: Serialize>(sink: &mut impl Write, message: &T) -> io::Result<()> {
    let line = serialize_line(message)?;
    sink.write_all(&line)?;
    sink.flush()
}

/// `message` as JSON and a `\n`, in a buffer wiped when it is dropped. See
/// [`write_message`] for its size.
fn serialize_line<T: Serialize>(message: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    wiped_line::serialize(message, MAX_LINE_LENGTH)
}

/// Reads one JSON line and decodes it.
///
/// Returns `Ok(None)` when the other side closed the stream before a new line started. A
/// line longer than [`MAX_LINE_LENGTH`], a line cut short by the end of the stream, or JSON
/// of the wrong shape is an [`io::ErrorKind::InvalidData`] error that names what was
/// expected. The raw line is wiped after decoding.
///
/// `source` keeps its own copy of the bytes it buffered: to leave none of a secret behind,
/// it must wipe what it hands out, as `std::io::BufReader` does not.
pub fn read_message<T: DeserializeOwned>(source: &mut impl BufRead) -> io::Result<Option<T>> {
    let Some(line) = read_line(source)? else { return Ok(None) };
    wiped_json::from_slice(&line).map(Some).map_err(|error| {
        // serde_json errors name a line and column but never echo the input, so a secret
        // in a malformed message does not leak into logs through this path.
        invalid(format!(
            "(prompt message): expected {} | received: {error}",
            std::any::type_name::<T>().rsplit("::").next().unwrap_or("message")
        ))
    })
}

/// Reads one line, its `\n` included, into a buffer wiped when it is dropped.
///
/// The buffer holds [`MAX_LINE_LENGTH`] bytes from the start, so it never moves.
fn read_line(source: &mut impl BufRead) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let limit = LineLimit::WithNewline(MAX_LINE_LENGTH);
    wiped_line::read(source, MAX_LINE_LENGTH, limit, "prompt message")
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
