// SPDX-License-Identifier: GPL-3.0-or-later

//! The small, strict subset of CBOR (RFC 8949) that COSE messages, COSE keys and sealed
//! item blobs use.
//!
//! The reader is zero-copy: byte and text strings borrow from the input, so decoding a
//! decrypted buffer makes no unwiped copies of its contents. It accepts unsigned and
//! negative integers, byte and text strings, arrays, maps, `true`, `false` and `null`, all
//! with definite lengths. It rejects indefinite lengths, tags, floats, other simple values,
//! duplicate map keys, trailing bytes, nesting deeper than [`MAX_DEPTH`] and any length
//! that runs past the end of the input. Integers need not be in their shortest form.

use std::collections::HashSet;

use super::CryptoError;

/// Deepest nesting of arrays and maps the reader accepts. The formats here need four.
pub(crate) const MAX_DEPTH: usize = 16;

/// Most slots an array or map reserves up front. A declared count is only bounded by the
/// remaining input, and each slot is far larger than the byte it may stand for, so sizing
/// from the wire would let a few megabytes of nested headers reserve gigabytes. Larger
/// containers grow as their items actually parse.
const PRESIZE_LIMIT: usize = 64;

/// The capacity to reserve for a container that declares `count` items.
fn initial_capacity(count: usize) -> usize {
    count.min(PRESIZE_LIMIT)
}

/// A decoded CBOR data item.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Value<'a> {
    /// Major types 0 and 1. `i128` holds the whole range, -2^64 to 2^64 - 1.
    Int(i128),
    /// Major type 2.
    Bytes(&'a [u8]),
    /// Major type 3, valid UTF-8.
    Text(&'a str),
    /// Major type 4.
    Array(Vec<Value<'a>>),
    /// Major type 5, in wire order, keys unique.
    Map(Vec<(Value<'a>, Value<'a>)>),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Simple value 22.
    Null,
}

impl<'a> Value<'a> {
    /// The entries of a map, or an error naming `what`.
    pub(crate) fn as_map(
        &self,
        what: &'static str,
    ) -> Result<&[(Value<'a>, Value<'a>)], CryptoError> {
        match self {
            Value::Map(entries) => Ok(entries),
            other => Err(CryptoError::malformed(what, "a CBOR map", other.kind())),
        }
    }

    /// The value under integer label `label`, if any.
    pub(crate) fn map_get_int<'m>(
        entries: &'m [(Value<'a>, Value<'a>)],
        label: i128,
    ) -> Option<&'m Value<'a>> {
        entries.iter().find(|(key, _)| *key == Value::Int(label)).map(|(_, value)| value)
    }

    /// The value under text key `key`, if any.
    pub(crate) fn map_get_text<'m>(
        entries: &'m [(Value<'a>, Value<'a>)],
        key: &str,
    ) -> Option<&'m Value<'a>> {
        entries
            .iter()
            .find(|(candidate, _)| matches!(candidate, Value::Text(text) if *text == key))
            .map(|(_, value)| value)
    }

    /// A short description of the item's type for error messages. Never includes content.
    pub(crate) fn kind(&self) -> String {
        match self {
            Value::Int(value) => format!("integer {value}"),
            Value::Bytes(bytes) => format!("byte string of {} bytes", bytes.len()),
            Value::Text(text) => format!("text string of {} bytes", text.len()),
            Value::Array(items) => format!("array of {} items", items.len()),
            Value::Map(entries) => format!("map of {} entries", entries.len()),
            Value::Bool(_) => "boolean".to_owned(),
            Value::Null => "null".to_owned(),
        }
    }
}

/// Decodes exactly one data item that spans all of `input`. `what` names the structure in
/// errors.
pub(crate) fn decode<'a>(what: &'static str, input: &'a [u8]) -> Result<Value<'a>, CryptoError> {
    let mut reader = Reader { what, input, position: 0 };
    let value = reader.item(0)?;
    if reader.position != input.len() {
        return Err(CryptoError::malformed(
            what,
            "a single CBOR item",
            format!("{} trailing bytes", input.len() - reader.position),
        ));
    }
    Ok(value)
}

struct Reader<'a> {
    what: &'static str,
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn error(&self, expected: &'static str, received: String) -> CryptoError {
        CryptoError::malformed(self.what, expected, format!("{received} at byte {}", self.position))
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CryptoError> {
        let end = self.position.checked_add(length).filter(|end| *end <= self.input.len());
        match end.and_then(|end| self.input.get(self.position..end).map(|bytes| (end, bytes))) {
            Some((end, bytes)) => {
                self.position = end;
                Ok(bytes)
            }
            None => Err(self.error(
                "a length within the input",
                format!("{length} bytes with {} left", self.remaining()),
            )),
        }
    }

    /// Reads an initial byte and its argument. Returns (major type, additional info, argument).
    fn head(&mut self) -> Result<(u8, u8, u64), CryptoError> {
        let initial = match self.take(1)? {
            [byte] => *byte,
            _ => return Err(self.error("one byte", "nothing".to_owned())),
        };
        let major = initial >> 5;
        let info = initial & 0x1f;
        let argument = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.uint_bytes::<1>()?[0]),
            25 => u64::from(u16::from_be_bytes(self.uint_bytes::<2>()?)),
            26 => u64::from(u32::from_be_bytes(self.uint_bytes::<4>()?)),
            27 => u64::from_be_bytes(self.uint_bytes::<8>()?),
            31 => {
                return Err(
                    self.error("a definite length", "an indefinite length or break".to_owned())
                );
            }
            _ => return Err(self.error("a valid additional-information value", format!("{info}"))),
        };
        Ok((major, info, argument))
    }

    fn uint_bytes<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let bytes = self.take(N)?;
        <[u8; N]>::try_from(bytes)
            .map_err(|_| self.error("a fixed-width integer", "a short read".to_owned()))
    }

    fn length(&self, argument: u64) -> Result<usize, CryptoError> {
        usize::try_from(argument)
            .map_err(|_| self.error("a length that fits in memory", format!("{argument}")))
    }

    fn item(&mut self, depth: usize) -> Result<Value<'a>, CryptoError> {
        let (major, info, argument) = self.head()?;
        match major {
            0 => Ok(Value::Int(i128::from(argument))),
            1 => Ok(Value::Int(-1 - i128::from(argument))),
            2 => {
                let length = self.length(argument)?;
                Ok(Value::Bytes(self.take(length)?))
            }
            3 => {
                let length = self.length(argument)?;
                let bytes = self.take(length)?;
                match std::str::from_utf8(bytes) {
                    Ok(text) => Ok(Value::Text(text)),
                    Err(error) => Err(self.error(
                        "a UTF-8 text string",
                        format!("invalid UTF-8 after {} valid bytes", error.valid_up_to()),
                    )),
                }
            }
            4 => {
                let count = self.length(argument)?;
                self.enter(depth, count)?;
                let mut items = Vec::with_capacity(initial_capacity(count));
                for _ in 0..count {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let count = self.length(argument)?;
                // Each entry needs at least two bytes.
                self.enter(depth, count.saturating_mul(2))?;
                let mut entries = Vec::with_capacity(initial_capacity(count));
                for _ in 0..count {
                    let key = self.item(depth + 1)?;
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                let unique: HashSet<&Value<'a>> = entries.iter().map(|(key, _)| key).collect();
                if unique.len() != entries.len() {
                    return Err(self.error("unique map keys", "a duplicate key".to_owned()));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(self.error("an untagged item", format!("tag {argument}"))),
            _ => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                25..=27 => Err(self.error("true, false or null", "a float".to_owned())),
                _ => Err(self.error("true, false or null", format!("simple value {argument}"))),
            },
        }
    }

    /// Checks depth and that `minimum_bytes` more bytes can exist before allocating.
    fn enter(&self, depth: usize, minimum_bytes: usize) -> Result<(), CryptoError> {
        if depth + 1 > MAX_DEPTH {
            return Err(self.error("nesting of at most 16 levels", "deeper nesting".to_owned()));
        }
        if minimum_bytes > self.remaining() {
            return Err(self.error(
                "a length within the input",
                format!("{minimum_bytes} bytes of items with {} left", self.remaining()),
            ));
        }
        Ok(())
    }
}

/// Appends CBOR items to a buffer. The caller picks the buffer, so secret content can go
/// into a zeroizing one.
pub(crate) mod write {
    fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
        let major = major << 5;
        if argument < 24 {
            out.push(major | argument as u8);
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

    fn length(length: usize) -> u64 {
        // usize is at most 64 bits on every supported target.
        length as u64
    }

    /// An integer in its shortest form.
    pub(crate) fn int(out: &mut Vec<u8>, value: i64) {
        if value >= 0 {
            head(out, 0, value.unsigned_abs());
        } else {
            // -1 - value, computed without overflow at i64::MIN.
            head(out, 1, (value + 1).unsigned_abs());
        }
    }

    /// A byte string.
    pub(crate) fn bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        head(out, 2, length(bytes.len()));
        out.extend_from_slice(bytes);
    }

    /// A text string.
    pub(crate) fn text(out: &mut Vec<u8>, text: &str) {
        head(out, 3, length(text.len()));
        out.extend_from_slice(text.as_bytes());
    }

    /// The header of an array of `count` items.
    pub(crate) fn array(out: &mut Vec<u8>, count: usize) {
        head(out, 4, length(count));
    }

    /// The header of a map of `count` entries.
    pub(crate) fn map(out: &mut Vec<u8>, count: usize) {
        head(out, 5, length(count));
    }
}

/// [`Value::kind`] of a label's value for an error message, `nothing` when it is absent.
pub(super) fn describe(value: Option<&Value<'_>>) -> String {
    value.map_or_else(|| "nothing".to_owned(), Value::kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn decodes_the_types_cose_uses() {
        // {1: 4, 2: h'0102', 3: -70010, 4: [3, 4], -1: "a", "k": null, "t": true}
        let input =
            hex("a7 01 04 02 42 0102 03 3a 00011179 04 82 03 04 20 61 61 61 6b f6 61 74 f5");
        let value = decode("test", &input).unwrap();
        let entries = value.as_map("test").unwrap();
        assert_eq!(Value::map_get_int(entries, 1), Some(&Value::Int(4)));
        assert_eq!(Value::map_get_int(entries, 2), Some(&Value::Bytes(&[1, 2])));
        assert_eq!(Value::map_get_int(entries, 3), Some(&Value::Int(-70010)));
        assert_eq!(
            Value::map_get_int(entries, 4),
            Some(&Value::Array(vec![Value::Int(3), Value::Int(4)]))
        );
        assert_eq!(Value::map_get_int(entries, -1), Some(&Value::Text("a")));
        assert_eq!(entries[5], (Value::Text("k"), Value::Null));
        assert_eq!(entries[6], (Value::Text("t"), Value::Bool(true)));
    }

    #[test]
    fn text_keys_are_looked_up_by_value() {
        // {"version": "1", 1: "x"}
        let input = hex("a2 67 76657273696f6e 61 31 01 61 78");
        let value = decode("t", &input).unwrap();
        let entries = value.as_map("t").unwrap();
        assert_eq!(Value::map_get_text(entries, "version"), Some(&Value::Text("1")));
        assert_eq!(Value::map_get_text(entries, "content"), None);
        assert_eq!(Value::map_get_int(entries, 1), Some(&Value::Text("x")));
    }

    #[test]
    fn decodes_the_integer_extremes() {
        assert_eq!(decode("t", &hex("1b ffffffffffffffff")).unwrap(), Value::Int(u64::MAX.into()));
        assert_eq!(
            decode("t", &hex("3b ffffffffffffffff")).unwrap(),
            Value::Int(-1 - i128::from(u64::MAX))
        );
        // Not the shortest form, still accepted.
        assert_eq!(decode("t", &hex("18 05")).unwrap(), Value::Int(5));
    }

    #[test]
    fn writer_output_reads_back() {
        let mut out = Vec::new();
        write::map(&mut out, 3);
        write::int(&mut out, 1);
        write::int(&mut out, -70010);
        write::int(&mut out, -1);
        write::bytes(&mut out, &[0xaa; 300]);
        write::text(&mut out, "ct");
        write::array(&mut out, 1);
        write::int(&mut out, i64::MIN);
        assert_eq!(&out[..8], hex("a3 01 3a 00011179 20").as_slice());
        let value = decode("t", &out).unwrap();
        let entries = value.as_map("t").unwrap();
        assert_eq!(Value::map_get_int(entries, 1), Some(&Value::Int(-70010)));
        assert_eq!(Value::map_get_int(entries, -1), Some(&Value::Bytes(&[0xaa; 300])));
        assert_eq!(
            entries[2],
            (Value::Text("ct"), Value::Array(vec![Value::Int(i64::MIN.into())]))
        );
    }

    /// Malformed inputs must come back as errors that say what was wrong, never as a panic.
    #[test]
    fn malformed_inputs_are_errors() {
        let deep_array = "81".repeat(MAX_DEPTH + 1) + "00";
        let cases: &[(&str, &str, &str)] = &[
            ("empty input", "", "expected a length within the input"),
            ("indefinite byte string", "5f 41 00 ff", "expected a definite length"),
            ("indefinite array", "9f 00 ff", "expected a definite length"),
            ("indefinite map", "bf 00 00 ff", "expected a definite length"),
            ("lone break", "ff", "expected a definite length"),
            ("reserved additional info", "1c", "expected a valid additional-information value"),
            ("duplicate integer key", "a2 01 00 01 01", "expected unique map keys"),
            ("duplicate text key", "a2 61 61 00 61 61 01", "expected unique map keys"),
            ("trailing byte", "00 00", "expected a single CBOR item"),
            ("byte string past the end", "45 0102", "expected a length within the input"),
            (
                "huge byte string length",
                "5b ffffffffffffffff",
                "expected a length within the input",
            ),
            ("huge array count", "9b ffffffffffffffff", "expected a length within the input"),
            ("huge map count", "bb 7fffffffffffffff", "expected a length within the input"),
            ("array shorter than its count", "83 01 02", "expected a length within the input"),
            ("map missing a value", "a1 01", "expected a length within the input"),
            ("truncated argument", "19 01", "expected a length within the input"),
            ("tag", "c0 00", "expected an untagged item"),
            ("tag 16 around COSE_Encrypt0", "d0 80", "expected an untagged item"),
            ("half float", "f9 3c00", "expected true, false or null"),
            ("double float", "fb 3ff0000000000000", "expected true, false or null"),
            ("undefined", "f7", "expected true, false or null"),
            ("simple value", "f8 20", "expected true, false or null"),
            ("invalid UTF-8", "62 c328", "expected a UTF-8 text string"),
            ("too deep", &deep_array, "expected nesting of at most 16 levels"),
        ];
        for (name, input, expected) in cases {
            let error = match decode("fuzz", &hex(input)) {
                Ok(value) => panic!("{name}: expected an error | received: {value:?}"),
                Err(error) => error.to_string(),
            };
            assert!(
                error.starts_with(&format!("(fuzz): {expected}")),
                "{name}: expected an error starting with {expected:?} | received: {error}"
            );
        }
    }

    /// Regression: a container's declared count used to size its allocation, so 16 nested
    /// headers each claiming almost the whole remaining input reserved about 2 GB from a
    /// 4 MB field before failing.
    #[test]
    fn declared_counts_do_not_size_allocations() {
        assert_eq!(initial_capacity(0), 0);
        assert_eq!(initial_capacity(3), 3);
        assert_eq!(initial_capacity(4_000_000), PRESIZE_LIMIT);
        assert_eq!(initial_capacity(usize::MAX), PRESIZE_LIMIT);

        const INPUT_SIZE: usize = 4 << 20;
        // 15 nested arrays then a map, each declaring a count of one byte less than the
        // input left after its 5-byte head, then filler that is not a valid item.
        let mut input = Vec::with_capacity(INPUT_SIZE);
        for level in 0..MAX_DEPTH {
            let remaining = INPUT_SIZE - input.len() - 5;
            let major = if level + 1 == MAX_DEPTH { 0xba } else { 0x9a };
            let count = if major == 0xba { remaining / 2 } else { remaining };
            input.push(major);
            input.extend_from_slice(&u32::try_from(count).unwrap().to_be_bytes());
        }
        input.resize(INPUT_SIZE, 0xff);

        let started = std::time::Instant::now();
        let error = decode("nested headers", &input).unwrap_err().to_string();
        let elapsed = started.elapsed();
        assert!(
            error.starts_with("(nested headers): expected a definite length"),
            "expected a parse error at the filler | received: {error}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "expected a fast failure | received: {elapsed:?}"
        );
    }

    /// Every truncation and every single-byte change of a valid message decodes or fails
    /// cleanly.
    #[test]
    fn mutated_inputs_never_panic() {
        let valid = hex(
            "a5 01 04 02 50 00112233445566778899aabbccddeeff 03 3a 00011179 04 84 03 04 05 06 20 58 20 0000000000000000000000000000000000000000000000000000000000000000",
        );
        for end in 0..valid.len() {
            let _ = decode("fuzz", &valid[..end]);
        }
        for index in 0..valid.len() {
            for byte in [0x00, 0x17, 0x18, 0x1f, 0x5f, 0x7f, 0x9f, 0xbf, 0xdf, 0xff] {
                let mut mutated = valid.clone();
                mutated[index] = byte;
                let _ = decode("fuzz", &mutated);
            }
        }
    }
}
