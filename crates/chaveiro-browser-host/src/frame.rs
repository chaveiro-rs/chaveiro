// SPDX-License-Identifier: GPL-3.0-or-later

//! Native messaging's framing: the length of a message as 32 bits in the machine's byte
//! order, then the message as JSON in UTF-8.

use std::fmt;
use std::io::{self, Read, Write};

use chaveiro_prompt_proto::wiped_line;
use serde::Serialize;
use zeroize::Zeroizing;

/// The longest message taken from the browser. The agent reads at most 64 KiB. A page's
/// address can be longer than this, so the extension measures a message before it sends it
/// (`LONGEST_MESSAGE` in extension/src/background/host-session.js).
pub const MAX_INCOMING_LENGTH: usize = 32 * 1024;

/// The longest message a browser takes from a host; it ends the host over a longer one.
pub const MAX_OUTGOING_LENGTH: usize = 1024 * 1024;

/// Room for most answers, so that a buffer with a password in it seldom has to grow.
const ANSWER_CAPACITY: usize = 4 * 1024;

/// Why no further message can be read.
#[derive(Debug)]
pub enum FrameError {
    /// The stream failed.
    Io(io::Error),
    /// The stream ended inside a message.
    Truncated {
        /// How many bytes were still to come.
        missing: usize,
    },
    /// The message is longer than [`MAX_INCOMING_LENGTH`]. Its bytes were not read.
    TooLong {
        /// The length it stated.
        length: u32,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => {
                write!(f, "(browser message): expected to read it | received: {error}")
            }
            Self::Truncated { missing } => write!(
                f,
                "(browser message): expected {missing} more bytes | received: the end of the stream"
            ),
            Self::TooLong { length } => write!(
                f,
                "(browser message): expected at most {MAX_INCOMING_LENGTH} bytes | received: {length}"
            ),
        }
    }
}

impl std::error::Error for FrameError {}

/// Fills `buffer`; returns how many bytes were missing when the stream ended.
fn fill(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut left = buffer;
    while !left.is_empty() {
        match source.read(left) {
            Ok(0) => return Ok(left.len()),
            Ok(count) => left = left.split_at_mut(count).1,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(0)
}

/// Reads the next message. `Ok(None)` once the browser closed the port.
///
/// # Errors
///
/// See [`FrameError`]. The stream is of no further use after one.
pub fn read(source: &mut impl Read) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
    let mut length = [0; 4];
    match fill(source, &mut length).map_err(FrameError::Io)? {
        0 => {}
        missing if missing == length.len() => return Ok(None),
        missing => return Err(FrameError::Truncated { missing }),
    }
    let length = u32::from_ne_bytes(length);
    let size = usize::try_from(length).unwrap_or(usize::MAX);
    if size > MAX_INCOMING_LENGTH {
        return Err(FrameError::TooLong { length });
    }
    let mut message = Zeroizing::new(vec![0; size]);
    match fill(source, &mut message).map_err(FrameError::Io)? {
        0 => Ok(Some(message)),
        missing => Err(FrameError::Truncated { missing }),
    }
}

/// `message` with its length in front, ready to be sent; `None` when it is longer than a
/// browser takes.
///
/// # Errors
///
/// The message could not be serialized.
pub fn encode(message: &impl Serialize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    // The line's `\n` is part of the message, where JSON allows it: standard output passes
    // on what ends in one without a copy in its own buffer, which nobody wipes.
    let line = wiped_line::serialize(message, ANSWER_CAPACITY)?;
    let Some(length) = u32::try_from(line.len()).ok().filter(|_| line.len() <= MAX_OUTGOING_LENGTH)
    else {
        return Ok(None);
    };
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + line.len()));
    frame.extend_from_slice(&length.to_ne_bytes());
    frame.extend_from_slice(&line);
    Ok(Some(frame))
}

/// Sends `frame`, as [`encode`] made it.
///
/// # Errors
///
/// The browser closed the port, or the stream failed.
pub fn write(sink: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    sink.write_all(frame)?;
    sink.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out one byte at a time, as a pipe may.
    struct OneByteAtATime<'a>(&'a [u8]);

    impl Read for OneByteAtATime<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = buffer.len().min(1);
            self.0.read(&mut buffer[..count])
        }
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut bytes = u32::try_from(body.len()).unwrap().to_ne_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn messages_split_across_reads_come_out_whole() {
        let bytes = [framed(b"{\"id\":1}"), framed(b"{}")].concat();
        let mut source = OneByteAtATime(&bytes);
        assert_eq!(read(&mut source).unwrap().unwrap().as_slice(), b"{\"id\":1}");
        assert_eq!(read(&mut source).unwrap().unwrap().as_slice(), b"{}");
        assert!(read(&mut source).unwrap().is_none(), "expected the end after two messages");
    }

    #[test]
    fn a_message_cut_short_says_how_much_is_missing() {
        let whole = framed(b"{\"id\":1}");
        for (length, expected) in [(2, 2), (4, 8), (9, 3)] {
            let error = read(&mut &whole[..length]).unwrap_err();
            assert!(
                matches!(error, FrameError::Truncated { missing } if missing == expected),
                "({length} bytes): expected {expected} missing | received: {error}"
            );
        }
    }

    #[test]
    fn a_message_over_the_limit_is_refused_without_reading_it() {
        let limit = u32::try_from(MAX_INCOMING_LENGTH).unwrap();
        for length in [limit + 1, u32::MAX] {
            let bytes = [length.to_ne_bytes().as_slice(), b"rest"].concat();
            let mut source = bytes.as_slice();
            let error = read(&mut source).unwrap_err();
            assert!(matches!(error, FrameError::TooLong { length: got } if got == length));
            assert_eq!(source, b"rest", "(length {length}): expected the body left unread");
        }
        let longest = framed(&vec![b' '; MAX_INCOMING_LENGTH]);
        assert_eq!(read(&mut longest.as_slice()).unwrap().unwrap().len(), MAX_INCOMING_LENGTH);
    }

    #[test]
    fn an_encoded_message_reads_back_and_ends_in_a_newline() {
        let frame = encode(&serde_json::json!({ "id": 1, "name": "\u{e9}\n" })).unwrap().unwrap();
        assert_eq!(frame.last(), Some(&b'\n'), "standard output copies what does not");
        let body = read(&mut frame.as_slice()).unwrap().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["name"], "\u{e9}\n");
    }

    #[test]
    fn a_message_longer_than_a_browser_takes_is_not_encoded() {
        // Two quotes and the newline.
        let longest = MAX_OUTGOING_LENGTH - 3;
        assert!(encode(&"a".repeat(longest)).unwrap().is_some());
        assert!(encode(&"a".repeat(longest + 1)).unwrap().is_none());
    }
}
