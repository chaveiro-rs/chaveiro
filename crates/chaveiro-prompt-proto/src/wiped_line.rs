// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lines that may carry a secret, read and written without leaving a copy of one in freed
//! memory: a buffer that has to grow is moved by hand and the old one wiped, where a `Vec`
//! that grows by itself leaves it to the allocator as it is.

use std::io::{self, BufRead, Write};
use std::mem;

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

/// The smallest buffer a line grows to.
const SMALLEST_GROWTH: usize = 1024;

/// The longest line [`read`] takes, and how its bytes are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineLimit {
    /// At most this many bytes, the `\n` among them.
    WithNewline(usize),
    /// At most this many bytes before the `\n`.
    BeforeNewline(usize),
}

/// Reads one line, its `\n` included, into a buffer wiped when it is dropped, which starts
/// with room for `capacity` bytes. `Ok(None)` when the stream ended before a new line
/// started.
///
/// A line longer than `limit`, or one cut short by the end of the stream, is an
/// [`io::ErrorKind::InvalidData`] error that starts with `what`.
///
/// `source` keeps its own copy of the bytes it buffered: to leave none of a secret behind,
/// it must wipe what it hands out, as `std::io::BufReader` does not.
pub fn read(
    source: &mut impl BufRead,
    capacity: usize,
    limit: LineLimit,
    what: &str,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let (stated, longest) = match limit {
        LineLimit::WithNewline(bytes) => (bytes, bytes.saturating_sub(1)),
        LineLimit::BeforeNewline(bytes) => (bytes, bytes),
    };
    let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidData, message);
    let mut line = Zeroizing::new(Vec::with_capacity(capacity));
    loop {
        let available = source.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(invalid(format!(
                    "({what}): expected a line ending in \\n | received: end of stream after {} bytes",
                    line.len()
                )))
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let content = line.len() + newline.unwrap_or(available.len());
        if content > longest {
            return Err(invalid(format!(
                "({what}): expected a line of at most {stated} bytes | received: more than {content} bytes"
            )));
        }
        let take = newline.map_or(available.len(), |index| index + 1);
        extend(&mut line, available.get(..take).unwrap_or_default());
        source.consume(take);
        if newline.is_some() {
            return Ok(Some(line));
        }
    }
}

/// `message` as JSON and a `\n`, in a buffer wiped when it is dropped, which starts with
/// room for `capacity` bytes.
///
/// # Errors
///
/// `message` could not be serialized.
pub fn serialize(
    message: &(impl Serialize + ?Sized),
    capacity: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut writer = LineWriter { line: Zeroizing::new(Vec::with_capacity(capacity)) };
    serde_json::to_writer(&mut writer, message).map_err(io::Error::other)?;
    extend(&mut writer.line, b"\n");
    Ok(writer.line)
}

/// Makes room for `additional` more bytes in `line`, moving it to a larger buffer and
/// wiping the old one. Returns that retired buffer, zeroed, when it grew.
fn grow(line: &mut Vec<u8>, additional: usize) -> Option<Vec<u8>> {
    let needed = line.len().saturating_add(additional);
    if needed <= line.capacity() {
        return None;
    }
    let mut grown = Vec::with_capacity(needed.max(line.capacity() * 2).max(SMALLEST_GROWTH));
    grown.extend_from_slice(line);
    let mut retired = mem::replace(line, grown);
    // Only the first `len` bytes were ever written: the rest of the capacity holds nothing.
    retired.as_mut_slice().zeroize();
    Some(retired)
}

/// Appends `bytes` to `line`, wiping any buffer the line outgrows.
fn extend(line: &mut Vec<u8>, bytes: &[u8]) {
    drop(grow(line, bytes.len()));
    line.extend_from_slice(bytes);
}

/// A line being serialized: grows without leaving copies and is wiped when dropped.
struct LineWriter {
    line: Zeroizing<Vec<u8>>,
}

impl Write for LineWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        extend(&mut self.line, bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grow_moves_the_line_and_retires_a_zeroed_buffer() {
        let mut line = Vec::with_capacity(4);
        line.extend_from_slice(b"hunt");
        let retired = grow(&mut line, 3).unwrap();
        assert_eq!(line, b"hunt", "(grown line): expected the same bytes | received: {line:?}");
        assert!(line.capacity() >= SMALLEST_GROWTH, "capacity {} below the start", line.capacity());
        assert_eq!(retired.len(), 4, "(retired buffer): expected its 4 bytes kept to look at");
        assert!(
            retired.iter().all(|byte| *byte == 0),
            "(retired buffer): expected every byte wiped | received: {retired:?}"
        );
        assert!(grow(&mut line, 3).is_none(), "a buffer with room must not grow");
    }

    #[test]
    fn extend_keeps_every_byte_across_growth() {
        let mut line = Vec::new();
        let chunk = [b'x'; 700];
        for _ in 0..10 {
            extend(&mut line, &chunk);
        }
        assert_eq!(line.len(), 7000, "(line length): expected 7000 | received: {}", line.len());
        assert!(line.iter().all(|byte| *byte == b'x'), "(line): expected only x bytes");
    }

    #[test]
    fn a_serialized_line_is_the_serde_json_text_and_a_newline_at_any_capacity() {
        let message = vec!["long text ".repeat(400)];
        let mut expected = serde_json::to_vec(&message).unwrap();
        expected.push(b'\n');
        for capacity in [0, 16, 1 << 16] {
            let line = serialize(&message, capacity).unwrap();
            assert!(*line == expected, "(capacity {capacity}): expected the serde_json bytes");
        }
    }

    #[test]
    fn a_line_is_read_with_its_newline_and_the_next_is_left() {
        let mut source: &[u8] = b"one\ntwo\n";
        let limit = LineLimit::BeforeNewline(3);
        for expected in [Some(&b"one\n"[..]), Some(b"two\n"), None] {
            let line = read(&mut source, 0, limit, "test").unwrap();
            assert_eq!(line.as_ref().map(|line| line.as_slice()), expected, "(line)");
        }
    }
}
