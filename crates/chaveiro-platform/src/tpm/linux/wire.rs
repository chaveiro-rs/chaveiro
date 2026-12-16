// SPDX-License-Identifier: GPL-3.0-or-later

//! The TPM 2.0 wire format, as far as the commands of this program need it: big-endian
//! integers and sized buffers (`TPM2B_*`), written to and read from byte slices.
//!
//! Source: TCG TPM 2.0 Library, Part 2 (Structures), section 4 (Notation: "all multi-octet
//! values are big-endian") and section 10.4 (the `TPM2B_*` types: a `UINT16` size, then that
//! many bytes).

use zeroize::{Zeroize, Zeroizing};

/// Appends TPM structures to a buffer. The buffer is wiped when the writer is dropped, since
/// a command can carry a key's authorization value; a command that does gives the writer the
/// capacity it needs ([`Writer::with_capacity`]) so that the buffer never moves to a larger
/// allocation that this wipe cannot reach.
#[derive(Debug, Default)]
pub(super) struct Writer {
    bytes: Vec<u8>,
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl Writer {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// A writer whose buffer holds `capacity` bytes before it grows.
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self { bytes: Vec::with_capacity(capacity) }
    }

    pub(super) fn u8(&mut self, value: u8) -> &mut Self {
        self.bytes.push(value);
        self
    }

    pub(super) fn u16(&mut self, value: u16) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub(super) fn u32(&mut self, value: u32) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Bytes as they are, with no size in front.
    pub(super) fn raw(&mut self, value: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(value);
        self
    }

    /// A `TPM2B_*`: the size as a `UINT16`, then the bytes. Sizes the TPM cannot take (more
    /// than 65535 bytes) never occur in the commands built here; one that did would be cut,
    /// and the TPM would answer `TPM_RC_SIZE`.
    pub(super) fn sized(&mut self, value: &[u8]) -> &mut Self {
        let size = u16::try_from(value.len()).unwrap_or(u16::MAX);
        self.u16(size);
        self.bytes.extend_from_slice(value.get(..usize::from(size)).unwrap_or_default());
        self
    }

    pub(super) fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }

    /// The bytes, wiped when the caller drops them.
    pub(super) fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.into_bytes())
    }

    /// A copy of the bytes written so far, for a test that builds a value in one expression.
    #[cfg(test)]
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// Reads TPM structures from a slice, failing with what was expected where the bytes end.
#[derive(Debug, Clone)]
pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// The bytes not read yet.
    pub(super) fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.position..).unwrap_or_default()
    }

    /// The next `length` bytes.
    pub(super) fn take(&mut self, what: &str, length: usize) -> Result<&'a [u8], String> {
        let end = self.position.checked_add(length);
        let taken = end.and_then(|end| self.bytes.get(self.position..end));
        match (taken, end) {
            (Some(taken), Some(end)) => {
                self.position = end;
                Ok(taken)
            }
            _ => Err(format!(
                "({what}): expected {length} more bytes | received: {} bytes left",
                self.rest().len()
            )),
        }
    }

    pub(super) fn u8(&mut self, what: &str) -> Result<u8, String> {
        self.take(what, 1).map(|bytes| bytes.first().copied().unwrap_or_default())
    }

    pub(super) fn u16(&mut self, what: &str) -> Result<u16, String> {
        let bytes = self.take(what, 2)?;
        Ok(u16::from_be_bytes([
            bytes.first().copied().unwrap_or_default(),
            bytes.get(1).copied().unwrap_or_default(),
        ]))
    }

    pub(super) fn u32(&mut self, what: &str) -> Result<u32, String> {
        let bytes = self.take(what, 4)?;
        let mut word = [0u8; 4];
        word.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(word))
    }

    /// The contents of a `TPM2B_*`.
    pub(super) fn sized(&mut self, what: &str) -> Result<&'a [u8], String> {
        let size = self.u16(what)?;
        self.take(what, usize::from(size))
    }

    /// A `TPM2B_*` together with its size field, as a command carries it.
    pub(super) fn sized_with_size(&mut self, what: &str) -> Result<&'a [u8], String> {
        let start = self.position;
        self.sized(what)?;
        Ok(self.bytes.get(start..self.position).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_sized_buffers_are_big_endian_and_read_back() {
        let mut writer = Writer::new();
        writer.u8(0xAB).u16(0x0102).u32(0x0304_0506).sized(&[9, 8, 7]);
        let bytes = writer.into_bytes();
        assert_eq!(
            bytes,
            [0xAB, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x03, 9, 8, 7],
            "(wire bytes): expected big-endian integers and a UINT16 size before the buffer"
        );
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.u8("a"), Ok(0xAB));
        assert_eq!(reader.u16("b"), Ok(0x0102));
        assert_eq!(reader.u32("c"), Ok(0x0304_0506));
        assert_eq!(reader.sized("d"), Ok(&[9u8, 8, 7][..]));
        assert!(reader.rest().is_empty(), "(reader): expected every byte read");
    }

    #[test]
    fn a_buffer_cut_short_names_what_was_expected_and_what_was_left() {
        let bytes = [0x00, 0x05, 1, 2];
        let error = Reader::new(&bytes).sized("outPublic").unwrap_err();
        assert_eq!(error, "(outPublic): expected 5 more bytes | received: 2 bytes left");
        let error = Reader::new(&[1]).u32("handle").unwrap_err();
        assert_eq!(error, "(handle): expected 4 more bytes | received: 1 bytes left");
    }

    #[test]
    fn a_sized_buffer_read_with_its_size_gives_the_bytes_a_command_carries() {
        let bytes = [0x00, 0x02, 0xAA, 0xBB, 0xCC];
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.sized_with_size("x"), Ok(&bytes[..4]));
        assert_eq!(reader.rest(), &[0xCC]);
    }
}
