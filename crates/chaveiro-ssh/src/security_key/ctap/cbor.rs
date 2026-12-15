// SPDX-License-Identifier: GPL-3.0-or-later

//! The part of CBOR (RFC 8949) that CTAP2 speaks, which is little: unsigned and negative
//! integers, byte and text strings, arrays, maps, booleans and null, with lengths written
//! out in full.
//!
//! Written here rather than taken from a crate because the request is one fixed map and the
//! answer is read for two byte strings: a general CBOR library (tags, floats, streaming,
//! serde) would be most of the dependency's weight for none of its use. What this reader
//! refuses is what CTAP2's canonical form leaves out: indefinite lengths, tags, floats and
//! `undefined`. Input comes from a device, so every length is checked against what is left
//! before anything is allocated, and nesting is limited.

use std::fmt;

/// How deep arrays and maps may nest in an answer. A getAssertion answer nests three
/// levels (the answer, the credential, its transports), so this leaves room.
pub const MAX_DEPTH: usize = 8;

/// One CBOR data item, of the kinds CTAP2 uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Unsigned(u64),
    /// Major type 1: the value is `-1 - n`, and this holds `n`.
    Negative(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, in the order the items were given or found.
    Map(Vec<(Value, Value)>),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Simple value 22.
    Null,
}

impl Value {
    /// The number, for an unsigned integer.
    #[must_use]
    pub const fn as_unsigned(&self) -> Option<u64> {
        match self {
            Self::Unsigned(number) => Some(*number),
            _ => None,
        }
    }

    /// The bytes, for a byte string.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The flag, for a boolean.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(flag) => Some(*flag),
            _ => None,
        }
    }

    /// The entries, for a map.
    #[must_use]
    pub fn as_map(&self) -> Option<&[(Self, Self)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// In a map, the value of the first entry whose key is the unsigned integer `key`.
    #[must_use]
    pub fn get_unsigned_key(&self, key: u64) -> Option<&Self> {
        self.as_map()?.iter().find(|(found, _)| found.as_unsigned() == Some(key)).map(|(_, v)| v)
    }

    /// In a map, the value of the first entry whose key is the text `key`.
    #[must_use]
    pub fn get_text_key(&self, key: &str) -> Option<&Self> {
        self.as_map()?
            .iter()
            .find(|(found, _)| matches!(found, Self::Text(text) if text == key))
            .map(|(_, v)| v)
    }
}

/// Why bytes are not CBOR this reader takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborError {
    /// The input ended inside an item, or an item claims more bytes than are left.
    Truncated {
        /// What the item needs.
        needed: u64,
        /// What is left.
        available: usize,
    },
    /// Something outside the subset: an indefinite length, a tag, a float, `undefined`, or a
    /// reserved additional-information value.
    Unsupported(String),
    /// Arrays or maps nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A text string that is not UTF-8.
    InvalidText,
    /// Bytes after the one item the input should be.
    Trailing(usize),
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "(CBOR): expected {needed} more bytes | received: {available} bytes left")
            }
            Self::Unsupported(what) => {
                write!(f, "(CBOR): expected the CTAP2 subset | received: {what}")
            }
            Self::TooDeep => {
                write!(f, "(CBOR): expected at most {MAX_DEPTH} levels | received: more")
            }
            Self::InvalidText => write!(f, "(CBOR): expected UTF-8 text | received: other bytes"),
            Self::Trailing(count) => {
                write!(f, "(CBOR): expected one item | received: {count} bytes after it")
            }
        }
    }
}

impl std::error::Error for CborError {}

/// Writes the head of an item: its major type and its argument, in the shortest form.
fn write_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    if argument < 24 {
        // Fits the five bits of additional information, by the test.
        out.push(major | u8::try_from(argument).unwrap_or(23));
    } else if let Ok(byte) = u8::try_from(argument) {
        out.extend_from_slice(&[major | 24, byte]);
    } else if let Ok(short) = u16::try_from(argument) {
        out.push(major | 25);
        out.extend_from_slice(&short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(argument) {
        out.push(major | 26);
        out.extend_from_slice(&word.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&argument.to_be_bytes());
    }
}

/// `length` as the argument of a head.
fn length_argument(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// The CBOR encoding of `value`, in CTAP2's canonical form: shortest integers and lengths,
/// and map entries ordered by their encoded keys, shorter first and then bytewise.
#[must_use]
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, value);
    out
}

fn encode_into(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Unsigned(number) => write_head(out, 0, *number),
        Value::Negative(number) => write_head(out, 1, *number),
        Value::Bytes(bytes) => {
            write_head(out, 2, length_argument(bytes.len()));
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            write_head(out, 3, length_argument(text.len()));
            out.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            write_head(out, 4, length_argument(items.len()));
            for item in items {
                encode_into(out, item);
            }
        }
        Value::Map(entries) => {
            write_head(out, 5, length_argument(entries.len()));
            let mut encoded: Vec<(Vec<u8>, &Value)> =
                entries.iter().map(|(key, value)| (encode(key), value)).collect();
            encoded.sort_by(|(left, _), (right, _)| {
                left.len().cmp(&right.len()).then_with(|| left.cmp(right))
            });
            for (key, value) in encoded {
                out.extend_from_slice(&key);
                encode_into(out, value);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

/// A cursor over the bytes being read.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: u64) -> Result<&'a [u8], CborError> {
        let available = self.rest.len();
        let truncated = CborError::Truncated { needed: count, available };
        let count = usize::try_from(count).map_err(|_| truncated.clone())?;
        let (taken, rest) = self.rest.split_at_checked(count).ok_or(truncated)?;
        self.rest = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, CborError> {
        self.take(1)?.first().copied().ok_or(CborError::Truncated { needed: 1, available: 0 })
    }

    /// The argument that follows the initial byte, per its additional information.
    fn argument(&mut self, additional: u8) -> Result<u64, CborError> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            24 => Ok(u64::from(self.byte()?)),
            25 => Ok(self.take(2)?.iter().fold(0u64, |sum, byte| sum << 8 | u64::from(*byte))),
            26 => Ok(self.take(4)?.iter().fold(0u64, |sum, byte| sum << 8 | u64::from(*byte))),
            27 => Ok(self.take(8)?.iter().fold(0u64, |sum, byte| sum << 8 | u64::from(*byte))),
            31 => Err(CborError::Unsupported("an indefinite length".to_owned())),
            reserved => {
                Err(CborError::Unsupported(format!("reserved additional information {reserved}")))
            }
        }
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        let initial = self.byte()?;
        let (major, additional) = (initial >> 5, initial & 0x1f);
        if major == 7 {
            return match additional {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                other => Err(CborError::Unsupported(format!(
                    "simple value or float with additional information {other}"
                ))),
            };
        }
        let argument = self.argument(additional)?;
        match major {
            0 => Ok(Value::Unsigned(argument)),
            1 => Ok(Value::Negative(argument)),
            2 => Ok(Value::Bytes(self.take(argument)?.to_vec())),
            3 => String::from_utf8(self.take(argument)?.to_vec())
                .map(Value::Text)
                .map_err(|_| CborError::InvalidText),
            4 => {
                let depth = nested(depth)?;
                // Each item takes a byte at least, so a count beyond what is left is a
                // lie that must not size an allocation.
                self.check_count(argument, 1)?;
                let mut items = Vec::new();
                for _ in 0..argument {
                    items.push(self.item(depth)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let depth = nested(depth)?;
                self.check_count(argument, 2)?;
                let mut entries = Vec::new();
                for _ in 0..argument {
                    let key = self.item(depth)?;
                    let value = self.item(depth)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            _ => Err(CborError::Unsupported("a tag".to_owned())),
        }
    }

    /// Checks that `count` items of at least `each` bytes can be in what is left.
    fn check_count(&self, count: u64, each: u64) -> Result<(), CborError> {
        let available = self.rest.len();
        let needed = count.saturating_mul(each);
        if needed > u64::try_from(available).unwrap_or(u64::MAX) {
            return Err(CborError::Truncated { needed, available });
        }
        Ok(())
    }
}

/// The depth inside an array or a map that begins at `depth`.
const fn nested(depth: usize) -> Result<usize, CborError> {
    if depth >= MAX_DEPTH { Err(CborError::TooDeep) } else { Ok(depth + 1) }
}

/// Reads `input` as one CBOR item.
///
/// # Errors
///
/// [`CborError`] for bytes that are not one item of the subset, and for bytes after it.
pub fn decode(input: &[u8]) -> Result<Value, CborError> {
    let mut reader = Reader { rest: input };
    let value = reader.item(0)?;
    if reader.rest.is_empty() { Ok(value) } else { Err(CborError::Trailing(reader.rest.len())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsigned(number: u64) -> Value {
        Value::Unsigned(number)
    }

    fn text(text: &str) -> Value {
        Value::Text(text.to_owned())
    }

    /// RFC 8949 appendix A, the integers: the shortest form at each boundary.
    #[test]
    fn unsigned_integers_use_the_shortest_form() {
        for (number, bytes) in [
            (0u64, &[0x00][..]),
            (1, &[0x01]),
            (10, &[0x0a]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (25, &[0x18, 0x19]),
            (100, &[0x18, 0x64]),
            (255, &[0x18, 0xff]),
            (256, &[0x19, 0x01, 0x00]),
            (1000, &[0x19, 0x03, 0xe8]),
            (65535, &[0x19, 0xff, 0xff]),
            (65536, &[0x1a, 0x00, 0x01, 0x00, 0x00]),
            (1_000_000, &[0x1a, 0x00, 0x0f, 0x42, 0x40]),
            (4_294_967_295, &[0x1a, 0xff, 0xff, 0xff, 0xff]),
            (4_294_967_296, &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
            (u64::MAX, &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ] {
            assert_eq!(encode(&unsigned(number)), bytes, "(encoding of {number})");
            assert_eq!(decode(bytes).unwrap(), unsigned(number), "(decoding of {number})");
        }
    }

    #[test]
    fn negative_integers_hold_minus_one_minus_the_argument() {
        // RFC 8949: -1 is 0x20, -10 is 0x29, -100 is 0x38 0x63, -1000 is 0x39 0x03 0xe7.
        for (n, bytes) in
            [(0u64, &[0x20][..]), (9, &[0x29]), (99, &[0x38, 0x63]), (999, &[0x39, 0x03, 0xe7])]
        {
            assert_eq!(encode(&Value::Negative(n)), bytes);
            assert_eq!(decode(bytes).unwrap(), Value::Negative(n));
        }
    }

    #[test]
    fn strings_arrays_booleans_and_null_match_the_rfc_vectors() {
        assert_eq!(encode(&Value::Bytes(vec![1, 2, 3, 4])), [0x44, 1, 2, 3, 4]);
        assert_eq!(encode(&Value::Bytes(vec![])), [0x40]);
        assert_eq!(encode(&text("IETF")), [0x64, 0x49, 0x45, 0x54, 0x46]);
        assert_eq!(encode(&text("")), [0x60]);
        assert_eq!(encode(&text("\u{fc}")), [0x62, 0xc3, 0xbc]);
        assert_eq!(encode(&Value::Array(vec![])), [0x80]);
        assert_eq!(
            encode(&Value::Array(vec![unsigned(1), unsigned(2), unsigned(3)])),
            [0x83, 1, 2, 3]
        );
        assert_eq!(encode(&Value::Bool(false)), [0xf4]);
        assert_eq!(encode(&Value::Bool(true)), [0xf5]);
        assert_eq!(encode(&Value::Null), [0xf6]);
        for value in [
            Value::Bytes(vec![1, 2, 3, 4]),
            text("IETF"),
            Value::Array(vec![unsigned(1), text("a")]),
            Value::Bool(true),
            Value::Null,
        ] {
            assert_eq!(decode(&encode(&value)).unwrap(), value);
        }
    }

    #[test]
    fn a_string_longer_than_23_bytes_takes_a_length_byte() {
        let value = Value::Bytes(vec![0xaa; 24]);
        let encoded = encode(&value);
        assert_eq!(&encoded[..2], &[0x58, 24]);
        assert_eq!(encoded.len(), 26);
        assert_eq!(decode(&encoded).unwrap(), value);
        let long = Value::Bytes(vec![0xbb; 300]);
        assert_eq!(&encode(&long)[..3], &[0x59, 0x01, 0x2c]);
    }

    #[test]
    fn map_keys_are_ordered_by_their_encoding_shorter_first() {
        // CTAP2 canonical: "id" (3 bytes encoded) before "type" (5 bytes), whatever the
        // order given; integer keys by value.
        let credential = Value::Map(vec![
            (text("type"), text("public-key")),
            (text("id"), Value::Bytes(vec![9])),
        ]);
        let mut expected = vec![0xa2, 0x62, b'i', b'd', 0x41, 9, 0x64];
        expected.extend_from_slice(b"type");
        expected.push(0x6a);
        expected.extend_from_slice(b"public-key");
        assert_eq!(encode(&credential), expected);

        let numbered = Value::Map(vec![
            (unsigned(5), Value::Bool(true)),
            (unsigned(1), text("a")),
            (unsigned(24), Value::Null),
            (unsigned(2), Value::Null),
        ]);
        assert_eq!(
            encode(&numbered),
            [0xa4, 0x01, 0x61, b'a', 0x02, 0xf6, 0x05, 0xf5, 0x18, 0x18, 0xf6]
        );
    }

    #[test]
    fn a_map_is_read_in_the_order_it_comes_and_looked_up_by_key() {
        let bytes = [0xa3, 0x02, 0x41, 0xaa, 0x01, 0x61, b'x', 0x63, b'u', b'p', b'x', 0xf5];
        let value = decode(&bytes).unwrap();
        assert_eq!(value.get_unsigned_key(2).and_then(Value::as_bytes), Some(&[0xaa][..]));
        assert_eq!(value.get_unsigned_key(1), Some(&text("x")));
        assert_eq!(value.get_unsigned_key(3), None);
        assert_eq!(value.get_text_key("upx").and_then(Value::as_bool), Some(true));
        assert_eq!(value.get_text_key("up"), None);
        assert_eq!(value.as_map().map(<[_]>::len), Some(3));
        assert_eq!(unsigned(7).get_unsigned_key(7), None, "(a non-map has no keys)");
    }

    #[test]
    fn accessors_answer_only_for_their_own_kind() {
        assert_eq!(unsigned(3).as_unsigned(), Some(3));
        assert_eq!(text("a").as_unsigned(), None);
        assert_eq!(unsigned(3).as_bytes(), None);
        assert_eq!(Value::Bytes(vec![1]).as_bytes(), Some(&[1][..]));
        assert_eq!(Value::Null.as_bool(), None);
        assert_eq!(unsigned(1).as_map(), None);
    }

    #[test]
    fn what_ctap2_leaves_out_is_refused_by_name() {
        for (bytes, reason) in [
            (&[0x5f, 0x41, 0x01, 0xff][..], "an indefinite length"),
            (&[0x9f, 0x01, 0xff], "an indefinite length"),
            (&[0xc1, 0x01], "a tag"),
            (&[0xf9, 0x3c, 0x00], "simple value or float"),
            (&[0xf7], "simple value or float"),
            (&[0xfb, 0, 0, 0, 0, 0, 0, 0, 0], "simple value or float"),
            (&[0x1c], "reserved additional information 28"),
        ] {
            let error = decode(bytes).unwrap_err();
            assert!(
                matches!(&error, CborError::Unsupported(what) if what.contains(reason)),
                "({bytes:02x?}): expected Unsupported({reason}) | received: {error:?}"
            );
        }
    }

    #[test]
    fn truncated_input_and_lying_lengths_are_refused_before_any_allocation() {
        assert!(matches!(decode(&[]), Err(CborError::Truncated { .. })));
        assert!(matches!(decode(&[0x19, 0x01]), Err(CborError::Truncated { .. })));
        assert!(matches!(decode(&[0x44, 1, 2]), Err(CborError::Truncated { needed: 4, .. })));
        // A byte string of 2^60 bytes, an array of 2^60 items, a map of 2^60 entries.
        for head in [0x5b, 0x9b, 0xbb] {
            let mut bytes = vec![head, 0x10, 0, 0, 0, 0, 0, 0, 0];
            bytes.extend_from_slice(&[0; 16]);
            assert!(
                matches!(decode(&bytes), Err(CborError::Truncated { .. })),
                "(head {head:#04x}): expected Truncated"
            );
        }
        // A map that claims 3 entries and holds the bytes of one.
        assert!(matches!(decode(&[0xa3, 0x01, 0x01]), Err(CborError::Truncated { .. })));
    }

    #[test]
    fn trailing_bytes_and_bad_text_are_refused() {
        assert_eq!(decode(&[0x01, 0x02]).unwrap_err(), CborError::Trailing(1));
        assert_eq!(decode(&[0x62, 0xc3, 0x28]).unwrap_err(), CborError::InvalidText);
    }

    #[test]
    fn nesting_beyond_the_limit_is_refused_and_the_limit_itself_is_read() {
        let nest = |levels: usize| {
            let mut bytes = vec![0x81; levels];
            bytes.push(0x00);
            bytes
        };
        assert!(decode(&nest(MAX_DEPTH)).is_ok(), "(depth {MAX_DEPTH}): expected it read");
        assert_eq!(decode(&nest(MAX_DEPTH + 1)).unwrap_err(), CborError::TooDeep);
        // A hostile answer of thousands of nested arrays does not overflow the stack.
        assert_eq!(decode(&nest(100_000)).unwrap_err(), CborError::TooDeep);
    }

    #[test]
    fn every_error_names_what_was_expected_and_received() {
        for error in [
            CborError::Truncated { needed: 5, available: 2 },
            CborError::Unsupported("a tag".to_owned()),
            CborError::TooDeep,
            CborError::InvalidText,
            CborError::Trailing(3),
        ] {
            let message = error.to_string();
            assert!(
                message.starts_with("(CBOR): expected ") && message.contains(" | received: "),
                "(message): expected the (what): expected X | received: Y form | received: {message}"
            );
        }
    }

    /// The reader never panics and never reads past its input, whatever the bytes: a
    /// deterministic walk over many pseudo-random inputs, and every prefix of a valid answer.
    #[test]
    fn arbitrary_bytes_never_panic_and_every_prefix_of_a_valid_item_is_refused() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let length = usize::try_from(next() % 40).unwrap();
            let bytes: Vec<u8> =
                (0..length).map(|_| u8::try_from(next() & 0xff).unwrap()).collect();
            let _ = decode(&bytes);
        }
        let valid = encode(&Value::Map(vec![
            (unsigned(1), Value::Map(vec![(text("id"), Value::Bytes(vec![7; 40]))])),
            (unsigned(2), Value::Bytes(vec![1; 37])),
            (unsigned(3), Value::Bytes(vec![2; 70])),
        ]));
        assert!(decode(&valid).is_ok());
        for cut in 0..valid.len() {
            assert!(
                decode(&valid[..cut]).is_err(),
                "(prefix of {cut} bytes): expected it refused | received: read"
            );
        }
    }
}
