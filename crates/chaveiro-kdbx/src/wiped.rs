// SPDX-License-Identifier: GPL-3.0-or-later

//! Buffers that hold a file's plaintext, or an encoding of it, while it is built and grow by
//! moving into a bigger zeroizing buffer.
//!
//! `Zeroizing<Vec<u8>>` and `Zeroizing<String>` wipe the block they hold when they drop, but
//! pushing past the capacity reallocates: the old block is freed as it was, and only the
//! last block is ever wiped. Here the old buffer is dropped, and so wiped, once the bigger
//! one holds its content.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

/// The capacity a buffer moves to at least, so the first few appends do not each move it.
const FIRST_CAPACITY: usize = 4096;

/// The capacity to move to when `additional` more bytes do not fit in a buffer of `length`
/// bytes in `capacity`: doubled, so the copies stay linear overall.
fn grown_capacity(length: usize, capacity: usize, additional: usize) -> usize {
    length.saturating_add(additional).max(capacity.saturating_mul(2)).max(FIRST_CAPACITY)
}

/// Appends `chunk` to `buffer`. When it does not fit, `buffer` moves into a bigger
/// zeroizing one first and the old block is wiped.
pub(crate) fn append_wiping_growth(buffer: &mut Zeroizing<Vec<u8>>, chunk: &[u8]) {
    if buffer.capacity() - buffer.len() < chunk.len() {
        let capacity = grown_capacity(buffer.len(), buffer.capacity(), chunk.len());
        let mut bigger = Zeroizing::new(Vec::with_capacity(capacity));
        bigger.extend_from_slice(buffer);
        // The old buffer drops here, wiped.
        *buffer = bigger;
    }
    buffer.extend_from_slice(chunk);
}

/// `bytes` as text, with a replacement character for each run that is not UTF-8, as KeePass
/// reads such a value. Unlike [`String::from_utf8_lossy`] the text is made at its final size:
/// that one outgrows the length of the bytes and frees what it held unwiped.
pub(crate) fn lossy_text(mut bytes: Zeroizing<Vec<u8>>) -> Zeroizing<String> {
    let bytes = match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => return Zeroizing::new(text),
        Err(error) => Zeroizing::new(error.into_bytes()),
    };
    let replacement = |invalid: &[u8]| (!invalid.is_empty()).then_some(char::REPLACEMENT_CHARACTER);
    let length = bytes
        .utf8_chunks()
        .map(|chunk| chunk.valid().len() + replacement(chunk.invalid()).map_or(0, char::len_utf8))
        .sum();
    let mut text = Zeroizing::new(String::with_capacity(length));
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(replacement(chunk.invalid()));
    }
    text
}

/// Text built up piece by piece whose growth leaves no unwiped block behind: a document,
/// which holds every value the file does not protect as plain text.
pub(crate) struct WipedText(Zeroizing<String>);

impl WipedText {
    pub(crate) fn new() -> Self {
        Self(Zeroizing::new(String::with_capacity(FIRST_CAPACITY)))
    }

    /// Makes room for `additional` more bytes, moving into a bigger buffer when there is
    /// not.
    fn reserve(&mut self, additional: usize) {
        if self.0.capacity() - self.0.len() < additional {
            let capacity = grown_capacity(self.0.len(), self.0.capacity(), additional);
            let mut bigger = Zeroizing::new(String::with_capacity(capacity));
            bigger.push_str(&self.0);
            // The old text drops here, wiped.
            self.0 = bigger;
        }
    }

    pub(crate) fn push_str(&mut self, text: &str) {
        self.reserve(text.len());
        self.0.push_str(text);
    }

    pub(crate) fn push(&mut self, character: char) {
        self.reserve(character.len_utf8());
        self.0.push(character);
    }

    /// Appends the base64 of `bytes` straight into the text, with no `String` of its own.
    pub(crate) fn push_base64(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len().div_ceil(3) * 4);
        STANDARD.encode_string(bytes, &mut self.0);
    }

    pub(crate) fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl fmt::Write for WipedText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push_str(text);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn bytes_that_are_not_utf_8_read_as_the_standard_library_reads_them() {
        for bytes in
            [&b"plain"[..], b"", b"a\xffb", b"\xff\xfe", b"caf\xc3", b"\xe2\x82 and \xf0\x9f\x98"]
        {
            let text = lossy_text(Zeroizing::new(bytes.to_vec()));
            let expected = String::from_utf8_lossy(bytes);
            assert_eq!(*text, expected, "({bytes:?}): expected {expected:?}");
            assert_eq!(text.capacity(), expected.len(), "({bytes:?}): expected one buffer");
        }
    }

    #[test]
    fn a_vector_appended_past_its_capacity_keeps_every_byte_in_order() {
        let mut buffer = Zeroizing::new(Vec::with_capacity(4));
        let mut expected = Vec::new();
        for round in 0..300_u32 {
            let chunk: Vec<u8> = (0..(round % 40)).map(|n| (n + round) as u8).collect();
            append_wiping_growth(&mut buffer, &chunk);
            expected.extend_from_slice(&chunk);
        }
        assert_eq!(buffer.as_slice(), expected.as_slice(), "(grown vector): expected the chunks");
        assert!(
            buffer.capacity() >= FIRST_CAPACITY,
            "(grown vector): expected at least the first capacity | received: {}",
            buffer.capacity()
        );
    }

    #[test]
    fn a_chunk_bigger_than_double_the_capacity_fits_in_one_move() {
        let mut buffer = Zeroizing::new(Vec::with_capacity(8));
        buffer.extend_from_slice(b"head");
        let chunk = vec![7_u8; 20_000];
        append_wiping_growth(&mut buffer, &chunk);
        assert_eq!(
            (buffer.len(), buffer.starts_with(b"head")),
            (20_004, true),
            "(grown vector): expected the head and the whole chunk"
        );
    }

    #[test]
    fn text_pushed_in_every_form_keeps_its_content_across_growth() {
        let mut text = WipedText::new();
        let mut expected = String::new();
        for round in 0..2_000_usize {
            text.push_str("<Item>");
            text.push('é');
            write!(text, "{round}").unwrap();
            text.push_base64(&[round as u8, 1, 2, 3, 4]);
            expected.push_str(&format!("<Item>é{round}"));
            expected.push_str(&STANDARD.encode([round as u8, 1, 2, 3, 4]));
        }
        assert_eq!(&*text.into_inner(), &expected, "(grown text): expected the pieces in order");
    }

    #[test]
    fn base64_of_nothing_and_of_odd_lengths_matches_the_engine() {
        for length in 0..8_usize {
            let bytes: Vec<u8> = (0..length as u8).collect();
            let mut text = WipedText::new();
            text.push_base64(&bytes);
            assert_eq!(
                &*text.into_inner(),
                &STANDARD.encode(&bytes),
                "(base64 of {length} bytes): expected the engine's text"
            );
        }
    }
}
