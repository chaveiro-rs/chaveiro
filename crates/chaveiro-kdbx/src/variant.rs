// SPDX-License-Identifier: GPL-3.0-or-later

//! The KDBX 4 variant dictionary: a typed key/value list that carries the KDF parameters
//! (and public custom data) in the outer header.
//!
//! Layout: a `u16` version (`0x0100`; the high byte is the critical part), then entries of
//! `type: u8, name length: u32, name, value length: u32, value`, then a `0` type byte.

use crate::bytes::Cursor;
use crate::error::KdbxError;
use crate::limits::MAX_VARIANT_ENTRIES;

const VERSION_CRITICAL_MASK: u16 = 0xFF00;
const SUPPORTED_VERSION: u16 = 0x0100;

/// A typed value of a variant dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Variant {
    U32(u32),
    U64(u64),
    Bool(bool),
    I32(i32),
    I64(i64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Variant {
    fn type_name(&self) -> &'static str {
        match self {
            Self::U32(_) => "UInt32",
            Self::U64(_) => "UInt64",
            Self::Bool(_) => "Bool",
            Self::I32(_) => "Int32",
            Self::I64(_) => "Int64",
            Self::Text(_) => "String",
            Self::Bytes(_) => "ByteArray",
        }
    }
}

/// The entries of a variant dictionary, in file order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct VariantDictionary {
    entries: Vec<(String, Variant)>,
}

impl VariantDictionary {
    /// Parses a dictionary that fills `bytes` up to its terminator.
    ///
    /// # Errors
    /// [`KdbxError::Unsupported`] for a newer dictionary version;
    /// [`KdbxError::Corrupt`] for a truncated entry, an unknown type, a value of the wrong
    /// width or a name that is not UTF-8; [`KdbxError::LimitExceeded`] past
    /// [`MAX_VARIANT_ENTRIES`] entries.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, KdbxError> {
        let mut cursor = Cursor::new(bytes);
        let version = cursor.u16("variant dictionary version")?;
        if version & VERSION_CRITICAL_MASK > SUPPORTED_VERSION & VERSION_CRITICAL_MASK {
            return Err(KdbxError::unsupported(
                "variant dictionary version",
                "0x01xx",
                format!("{version:#06x}"),
            ));
        }
        let mut entries = Vec::new();
        loop {
            let type_id = cursor.u8("variant type")?;
            if type_id == 0 {
                return Ok(Self { entries });
            }
            if entries.len() >= MAX_VARIANT_ENTRIES {
                return Err(KdbxError::limit(
                    "variant dictionary entries",
                    MAX_VARIANT_ENTRIES as u64,
                    "more entries",
                ));
            }
            let name_length = length(cursor.u32("variant name length")?, "variant name length")?;
            let name = std::str::from_utf8(cursor.take(name_length, "variant name")?)
                .map_err(|_| KdbxError::corrupt("variant name", "UTF-8 text", "other bytes"))?
                .to_owned();
            let value_length = length(cursor.u32("variant value length")?, "variant value length")?;
            let value = cursor.take(value_length, "variant value")?;
            entries.push((name, decode_value(type_id, value)?));
        }
    }

    /// A dictionary of `entries`, in that order.
    pub(crate) fn from_entries(entries: &[(&str, Variant)]) -> Self {
        Self {
            entries: entries
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect(),
        }
    }

    /// The value named `name`, the last one if a name repeats.
    pub(crate) fn get(&self, name: &str) -> Option<&Variant> {
        self.entries.iter().rev().find(|(key, _)| key == name).map(|(_, value)| value)
    }

    /// The dictionary as bytes, every entry as parsed and in the same order, except that
    /// the byte-array entry `name` (the KDF seed or salt) holds `replacement`. A new save
    /// draws a new seed and keeps every other parameter, including those this crate does
    /// not know.
    pub(crate) fn encode_replacing_bytes(&self, name: &str, replacement: &[u8]) -> Vec<u8> {
        let entries: Vec<(&str, Variant)> = self
            .entries
            .iter()
            .map(|(key, value)| match value {
                Variant::Bytes(_) if key == name => {
                    (key.as_str(), Variant::Bytes(replacement.to_vec()))
                }
                other => (key.as_str(), other.clone()),
            })
            .collect();
        encode(&entries)
    }

    /// A required `UInt32`.
    pub(crate) fn require_u32(&self, name: &'static str) -> Result<u32, KdbxError> {
        match self.get(name) {
            Some(Variant::U32(value)) => Ok(*value),
            other => Err(wrong_type(name, "UInt32", other)),
        }
    }

    /// A required `UInt64`.
    pub(crate) fn require_u64(&self, name: &'static str) -> Result<u64, KdbxError> {
        match self.get(name) {
            Some(Variant::U64(value)) => Ok(*value),
            other => Err(wrong_type(name, "UInt64", other)),
        }
    }

    /// A required byte array.
    pub(crate) fn require_bytes(&self, name: &'static str) -> Result<&[u8], KdbxError> {
        match self.get(name) {
            Some(Variant::Bytes(value)) => Ok(value),
            other => Err(wrong_type(name, "ByteArray", other)),
        }
    }

    /// An optional byte array; a present entry of another type is an error.
    pub(crate) fn optional_bytes(&self, name: &'static str) -> Result<Option<&[u8]>, KdbxError> {
        match self.get(name) {
            None => Ok(None),
            Some(Variant::Bytes(value)) => Ok(Some(value)),
            other => Err(wrong_type(name, "ByteArray", other)),
        }
    }
}

fn wrong_type(name: &'static str, expected: &'static str, found: Option<&Variant>) -> KdbxError {
    KdbxError::corrupt(
        "KDF parameter",
        format!("{name} as {expected}"),
        found.map_or_else(|| "missing".to_owned(), |value| value.type_name().to_owned()),
    )
}

fn length(value: u32, what: &'static str) -> Result<usize, KdbxError> {
    usize::try_from(value)
        .map_err(|_| KdbxError::corrupt(what, "a length that fits memory", value.to_string()))
}

fn decode_value(type_id: u8, value: &[u8]) -> Result<Variant, KdbxError> {
    let width = |expected: usize| -> Result<(), KdbxError> {
        if value.len() == expected {
            Ok(())
        } else {
            Err(KdbxError::corrupt(
                "variant value",
                format!("{expected} bytes for type {type_id:#04x}"),
                format!("{} bytes", value.len()),
            ))
        }
    };
    Ok(match type_id {
        0x04 => {
            width(4)?;
            Variant::U32(u32::from_le_bytes(array(value)))
        }
        0x05 => {
            width(8)?;
            Variant::U64(u64::from_le_bytes(array(value)))
        }
        0x08 => {
            width(1)?;
            Variant::Bool(value.first().is_some_and(|byte| *byte != 0))
        }
        0x0C => {
            width(4)?;
            Variant::I32(i32::from_le_bytes(array(value)))
        }
        0x0D => {
            width(8)?;
            Variant::I64(i64::from_le_bytes(array(value)))
        }
        0x18 => Variant::Text(
            std::str::from_utf8(value)
                .map_err(|_| KdbxError::corrupt("variant string", "UTF-8 text", "other bytes"))?
                .to_owned(),
        ),
        0x42 => Variant::Bytes(value.to_vec()),
        other => {
            return Err(KdbxError::corrupt(
                "variant type",
                "one of 0x04 0x05 0x08 0x0c 0x0d 0x18 0x42",
                format!("{other:#04x}"),
            ));
        }
    })
}

/// The first `N` bytes of `value`, zero-padded; callers check the width first.
fn array<const N: usize>(value: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    for (slot, byte) in out.iter_mut().zip(value) {
        *slot = *byte;
    }
    out
}

/// Serialises entries in the format [`VariantDictionary::parse`] reads.
pub(crate) fn encode(entries: &[(&str, Variant)]) -> Vec<u8> {
    let mut out = SUPPORTED_VERSION.to_le_bytes().to_vec();
    for (name, value) in entries {
        let (type_id, payload): (u8, Vec<u8>) = match value {
            Variant::U32(v) => (0x04, v.to_le_bytes().to_vec()),
            Variant::U64(v) => (0x05, v.to_le_bytes().to_vec()),
            Variant::Bool(v) => (0x08, vec![u8::from(*v)]),
            Variant::I32(v) => (0x0C, v.to_le_bytes().to_vec()),
            Variant::I64(v) => (0x0D, v.to_le_bytes().to_vec()),
            Variant::Text(v) => (0x18, v.as_bytes().to_vec()),
            Variant::Bytes(v) => (0x42, v.clone()),
        };
        out.push(type_id);
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name.as_bytes());
        out.extend((payload.len() as u32).to_le_bytes());
        out.extend(payload);
    }
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<(&'static str, Variant)> {
        vec![
            ("u32", Variant::U32(7)),
            ("u64", Variant::U64(u64::MAX)),
            ("flag", Variant::Bool(true)),
            ("i32", Variant::I32(-5)),
            ("i64", Variant::I64(-6)),
            ("text", Variant::Text("héllo".to_owned())),
            ("bytes", Variant::Bytes(vec![1, 2, 3])),
        ]
    }

    #[test]
    fn a_dictionary_built_from_entries_encodes_as_they_would() {
        let built = VariantDictionary::from_entries(&sample());
        assert_eq!(built, VariantDictionary::parse(&encode(&sample())).unwrap());
        assert_eq!(built.encode_replacing_bytes("absent", &[]), encode(&sample()));
    }

    #[test]
    fn every_type_round_trips() {
        let dictionary = VariantDictionary::parse(&encode(&sample())).unwrap();
        for (name, value) in sample() {
            assert_eq!(dictionary.get(name), Some(&value), "{name}");
        }
        assert_eq!(dictionary.require_u32("u32").unwrap(), 7);
        assert_eq!(dictionary.require_u64("u64").unwrap(), u64::MAX);
        assert_eq!(dictionary.require_bytes("bytes").unwrap(), [1, 2, 3]);
        assert_eq!(dictionary.optional_bytes("bytes").unwrap(), Some(&[1u8, 2, 3][..]));
        assert_eq!(dictionary.optional_bytes("absent").unwrap(), None);
    }

    #[test]
    fn a_repeated_name_resolves_to_the_last_entry() {
        let bytes = encode(&[("k", Variant::U32(1)), ("k", Variant::U32(2))]);
        assert_eq!(VariantDictionary::parse(&bytes).unwrap().require_u32("k").unwrap(), 2);
    }

    #[test]
    fn typed_getters_name_the_parameter_and_the_type_found() {
        let dictionary = VariantDictionary::parse(&encode(&[("R", Variant::U32(1))])).unwrap();
        assert_eq!(
            dictionary.require_u64("R").unwrap_err().to_string(),
            "(KDF parameter): expected R as UInt64 | received: UInt32"
        );
        assert_eq!(
            dictionary.require_bytes("S").unwrap_err().to_string(),
            "(KDF parameter): expected S as ByteArray | received: missing"
        );
        assert!(dictionary.require_u32("R").is_ok());
        assert!(dictionary.optional_bytes("R").is_err());
    }

    #[test]
    fn a_newer_critical_version_is_unsupported_and_a_minor_one_is_read() {
        let mut bytes = encode(&[]);
        bytes[1] = 0x02;
        assert_eq!(
            VariantDictionary::parse(&bytes).unwrap_err().to_string(),
            "(variant dictionary version): expected 0x01xx | received: 0x0200"
        );
        bytes[1] = 0x01;
        bytes[0] = 0x05;
        assert!(VariantDictionary::parse(&bytes).is_ok());
    }

    #[test]
    fn truncation_at_every_length_is_corrupt() {
        let bytes = encode(&sample());
        for length in 0..bytes.len() {
            let error = VariantDictionary::parse(&bytes[..length]).unwrap_err();
            assert!(matches!(error, KdbxError::Corrupt { .. }), "cut at {length}: {error}");
        }
    }

    #[test]
    fn a_wrong_value_width_and_an_unknown_type_are_corrupt() {
        // type 0x05 (UInt64) holding four bytes
        let mut bytes = SUPPORTED_VERSION.to_le_bytes().to_vec();
        bytes.extend([0x05, 1, 0, 0, 0, b'x', 4, 0, 0, 0, 1, 2, 3, 4, 0]);
        assert_eq!(
            VariantDictionary::parse(&bytes).unwrap_err().to_string(),
            "(variant value): expected 8 bytes for type 0x05 | received: 4 bytes"
        );
        let mut unknown = SUPPORTED_VERSION.to_le_bytes().to_vec();
        unknown.extend([0x99, 1, 0, 0, 0, b'x', 0, 0, 0, 0, 0]);
        assert_eq!(
            VariantDictionary::parse(&unknown).unwrap_err().to_string(),
            "(variant type): expected one of 0x04 0x05 0x08 0x0c 0x0d 0x18 0x42 | received: 0x99"
        );
    }

    #[test]
    fn a_length_larger_than_the_input_is_corrupt_not_an_allocation() {
        let mut bytes = SUPPORTED_VERSION.to_le_bytes().to_vec();
        bytes.extend([0x42, 1, 0, 0, 0, b'x', 0xff, 0xff, 0xff, 0xff]);
        assert!(matches!(VariantDictionary::parse(&bytes), Err(KdbxError::Corrupt { .. })));
    }

    #[test]
    fn the_entry_count_is_capped() {
        let entries: Vec<(&str, Variant)> =
            (0..=MAX_VARIANT_ENTRIES).map(|_| ("k", Variant::Bool(true))).collect();
        assert!(matches!(
            VariantDictionary::parse(&encode(&entries)),
            Err(KdbxError::LimitExceeded { what: "variant dictionary entries", .. })
        ));
    }
}
