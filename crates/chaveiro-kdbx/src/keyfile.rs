// SPDX-License-Identifier: GPL-3.0-or-later

//! Key file formats.
//!
//! The rules follow KeePassXC's `FileKey::load` (src/keys/FileKey.cpp, read at its `develop`
//! branch) and the KeePass key file specification:
//!
//! 1. An XML document whose root is `KeyFile` is read as a key file. `Meta/Version` `1.0*`
//!    means version 1: `Key/Data` is the base64 of the key. `Meta/Version` `2.0` means
//!    version 2: `Key/Data` is the hex of the key (whitespace ignored) and its `Hash`
//!    attribute holds the first four bytes of the key's SHA-256 in hex, which is checked.
//!    Any other version, malformed data or a hash mismatch is an error. XML that cannot be
//!    parsed, or has another root, is not a key file in this format and falls through.
//! 2. A file of exactly 32 bytes is the key.
//! 3. A file of exactly 64 bytes that are all hex digits is the key, hex-decoded.
//! 4. Any other file contributes its SHA-256.
//!
//! An XML key must decode to exactly 32 bytes. KeePassXC copies the first 32 bytes of a
//! longer key and zero-pads a shorter one; KeePass writes 32 bytes, so this crate refuses
//! the other sizes rather than guess which client's reading a file was made for.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::KdbxError;
use crate::xml::{Event, XmlReader};

/// Size of the key a key file yields.
const KEY_BYTES: usize = 32;
/// The XML of a key file is small and flat.
const KEY_FILE_XML_DEPTH: usize = 8;
const KEY_FILE_XML_ELEMENTS: usize = 64;
/// Upper-case hex, as KeePassXC writes the data of a key file.
const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// The 32-byte key `data` stands for.
///
/// # Errors
/// [`KdbxError::InvalidKey`] for an empty file, or a `KeyFile` XML document that is
/// malformed, of an unknown version, of the wrong size or whose hash does not match.
pub(crate) fn key_file_key(data: &[u8]) -> Result<Zeroizing<[u8; KEY_BYTES]>, KdbxError> {
    if data.is_empty() {
        return Err(KdbxError::invalid_key("key file", "a non-empty file", "0 bytes"));
    }
    if let Some(key) = xml_key(data)? {
        return Ok(key);
    }
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    if data.len() == KEY_BYTES {
        key.copy_from_slice(data);
    } else if let Some(decoded) = hex_key(data) {
        key.copy_from_slice(&decoded);
    } else {
        key.copy_from_slice(&Sha256::digest(data));
    }
    Ok(key)
}

/// A version 2.0 XML key file holding `key`, laid out as KeePassXC writes one: the hex in
/// two lines of four groups and the `Hash` attribute it checks. Every reader of key files
/// (KeePass, KeePassXC, this crate) takes it.
#[must_use]
pub fn new_key_file(key: &[u8; KEY_BYTES]) -> Zeroizing<String> {
    let digest = Sha256::digest(key);
    let hash: String = digest.iter().take(4).map(|byte| format!("{byte:02X}")).collect();
    let mut text = Zeroizing::new(String::with_capacity(320));
    text.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n    <Meta>\n        \
         <Version>2.0</Version>\n    </Meta>\n    <Key>\n        <Data Hash=\"",
    );
    text.push_str(&hash);
    text.push_str("\">\n");
    for line in key.chunks(16) {
        text.push_str("            ");
        for (index, group) in line.chunks(4).enumerate() {
            if index > 0 {
                text.push(' ');
            }
            // Digit by digit into the wiped buffer, so no other copy of the key is left.
            for byte in group {
                for nibble in [byte >> 4, byte & 0x0F] {
                    // A nibble is below 16: the digit is always there.
                    let digit = HEX_DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0');
                    text.push(char::from(digit));
                }
            }
        }
        text.push('\n');
    }
    text.push_str("        </Data>\n    </Key>\n</KeyFile>\n");
    text
}

/// A 64-byte all-hex file as the 32 bytes it spells.
fn hex_key(data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if data.len() != 2 * KEY_BYTES {
        return None;
    }
    decode_hex(data)
}

fn decode_hex(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for [high, low] in text.as_chunks::<2>().0.iter().copied() {
        let high = char::from(high).to_digit(16)?;
        let low = char::from(low).to_digit(16)?;
        out.push(u8::try_from(high * 16 + low).ok()?);
    }
    Some(out)
}

/// What an XML key file held, before it is judged.
#[derive(Default)]
struct XmlParts {
    version: Option<String>,
    hash: Option<String>,
    data: Option<Zeroizing<String>>,
}

/// `Ok(None)` when `data` is not a `KeyFile` XML document that parses.
fn xml_key(data: &[u8]) -> Result<Option<Zeroizing<[u8; KEY_BYTES]>>, KdbxError> {
    let Ok(text) = std::str::from_utf8(data) else { return Ok(None) };
    let Ok(Some(parts)) = collect_xml_parts(text) else { return Ok(None) };
    let Some(data_text) = parts.data else { return Ok(None) };
    let version = parts.version.unwrap_or_default();
    // Whitespace inside the data is layout (KeePass wraps hex in groups).
    // Sized once: a string that grows frees the digits of the key it held unwiped.
    let mut compact = Zeroizing::new(String::with_capacity(data_text.len()));
    compact.extend(data_text.chars().filter(|c| !c.is_whitespace()));

    let key = if version.trim().starts_with("1.0") {
        let mut decoded = Zeroizing::new(vec![0u8; compact.len() / 4 * 3 + 3]);
        let length = STANDARD_PAD_INDIFFERENT
            .decode_slice(compact.as_bytes(), &mut decoded)
            .map_err(|_| {
                KdbxError::invalid_key(
                    "key file data",
                    "base64 (XML key file version 1)",
                    "other text",
                )
            })?;
        decoded.truncate(length);
        decoded
    } else if version.trim() == "2.0" {
        let decoded = decode_hex(compact.as_bytes()).ok_or_else(|| {
            KdbxError::invalid_key(
                "key file data",
                "hex digits (XML key file version 2)",
                "other text",
            )
        })?;
        let digest = Sha256::digest(decoded.as_slice());
        let expected = parts.hash.as_deref().and_then(|hash| decode_hex(hash.trim().as_bytes()));
        if expected.as_deref().map(Vec::as_slice) != digest.get(..4) {
            return Err(KdbxError::invalid_key(
                "key file Hash",
                "the first 4 bytes of the key's SHA-256, in hex",
                "a missing or different hash",
            ));
        }
        decoded
    } else {
        return Err(KdbxError::invalid_key(
            "key file version",
            "1.0 or 2.0",
            version.trim().chars().take(16).collect::<String>(),
        ));
    };
    let mut array = Zeroizing::new([0u8; KEY_BYTES]);
    if key.len() != KEY_BYTES {
        return Err(KdbxError::invalid_key(
            "key file key",
            "32 bytes",
            format!("{} bytes", key.len()),
        ));
    }
    array.copy_from_slice(&key);
    Ok(Some(array))
}

/// Reads `Meta/Version` and `Key/Data` (with its `Hash` attribute) from a `KeyFile` root.
/// `Ok(None)` when the root is something else.
fn collect_xml_parts(text: &str) -> Result<Option<XmlParts>, KdbxError> {
    let mut reader = XmlReader::new(text, KEY_FILE_XML_DEPTH, KEY_FILE_XML_ELEMENTS);
    match reader.next_required()? {
        Event::Start(root) if root.name == "KeyFile" => {}
        _ => return Ok(None),
    }
    let mut parts = XmlParts::default();
    loop {
        match reader.next_required()? {
            Event::Start(section) if section.name == "Meta" => loop {
                match reader.next_required()? {
                    Event::Start(item) if item.name == "Version" => {
                        parts.version = Some(reader.read_text()?.into_owned());
                    }
                    Event::Start(_) => reader.skip_element()?,
                    Event::End => break,
                    Event::Text(_) => {}
                }
            },
            Event::Start(section) if section.name == "Key" => loop {
                match reader.next_required()? {
                    Event::Start(item) if item.name == "Data" => {
                        parts.hash = item.attribute("Hash").map(str::to_owned);
                        parts.data = Some(Zeroizing::new(reader.read_text()?.into_owned()));
                    }
                    Event::Start(_) => reader.skip_element()?,
                    Event::End => break,
                    Event::Text(_) => {}
                }
            },
            Event::Start(_) => reader.skip_element()?,
            Event::End => return Ok(Some(parts)),
            Event::Text(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEQUENTIAL_KEY: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    /// SHA-256 of `SEQUENTIAL_KEY`, first four bytes: the `Hash` of a version 2 key file.
    const SEQUENTIAL_KEY_HASH: &str = "630DCD29";
    const SEQUENTIAL_KEY_HEX: &str =
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

    fn xml_v2(hash: &str, data: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n<Meta><Version>2.0</Version></Meta>\n<Key><Data Hash=\"{hash}\">{data}</Data></Key>\n</KeyFile>"
        )
    }

    fn xml_v1(data: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{data}</Data></Key></KeyFile>"
        )
    }

    #[test]
    fn xml_version_1_is_the_base64_of_the_key() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(SEQUENTIAL_KEY);
        let key = key_file_key(xml_v1(&encoded).as_bytes()).unwrap();
        assert_eq!(*key, SEQUENTIAL_KEY);
    }

    #[test]
    fn xml_version_2_is_hex_with_layout_whitespace_and_a_checked_hash() {
        let grouped =
            "\n   00010203 04050607 08090A0B 0C0D0E0F\n   10111213 14151617 18191A1B 1C1D1E1F\n";
        let key = key_file_key(xml_v2(SEQUENTIAL_KEY_HASH, grouped).as_bytes()).unwrap();
        assert_eq!(*key, SEQUENTIAL_KEY);
        let lower = xml_v2(&SEQUENTIAL_KEY_HASH.to_lowercase(), &SEQUENTIAL_KEY_HEX.to_lowercase());
        assert_eq!(*key_file_key(lower.as_bytes()).unwrap(), SEQUENTIAL_KEY);
    }

    #[test]
    fn the_sequential_key_hash_constant_is_its_sha256_prefix() {
        let digest = Sha256::digest(SEQUENTIAL_KEY);
        let prefix: String = digest.iter().take(4).map(|byte| format!("{byte:02X}")).collect();
        assert_eq!(prefix, SEQUENTIAL_KEY_HASH);
    }

    #[test]
    fn xml_version_2_with_a_wrong_or_missing_hash_is_refused() {
        let error = key_file_key(xml_v2("00000000", SEQUENTIAL_KEY_HEX).as_bytes()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(key file Hash): expected the first 4 bytes of the key's SHA-256, in hex | received: a missing or different hash"
        );
        let no_hash = format!(
            "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>{SEQUENTIAL_KEY_HEX}</Data></Key></KeyFile>"
        );
        assert!(matches!(key_file_key(no_hash.as_bytes()), Err(KdbxError::InvalidKey { .. })));
    }

    #[test]
    fn xml_with_an_unknown_version_or_a_size_other_than_32_is_refused() {
        let version =
            "<KeyFile><Meta><Version>3.0</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>";
        assert_eq!(
            key_file_key(version.as_bytes()).unwrap_err().to_string(),
            "(key file version): expected 1.0 or 2.0 | received: 3.0"
        );
        let short = xml_v1(&base64::engine::general_purpose::STANDARD.encode([1u8; 16]));
        assert_eq!(
            key_file_key(short.as_bytes()).unwrap_err().to_string(),
            "(key file key): expected 32 bytes | received: 16 bytes"
        );
        let not_base64 = xml_v1("***");
        assert!(matches!(key_file_key(not_base64.as_bytes()), Err(KdbxError::InvalidKey { .. })));
    }

    #[test]
    fn a_new_key_file_is_version_2_xml_that_reads_back_as_its_key() {
        let text = new_key_file(&SEQUENTIAL_KEY);
        assert!(
            text.contains("<Version>2.0</Version>")
                && text.contains(&format!("Hash=\"{SEQUENTIAL_KEY_HASH}\""))
                && text.contains("00010203 04050607 08090A0B 0C0D0E0F\n"),
            "(new key file): expected version 2.0 with the hash and grouped hex | received: {}",
            *text
        );
        assert_eq!(*key_file_key(text.as_bytes()).unwrap(), SEQUENTIAL_KEY);
        let other = [0xF0u8; 32];
        assert_eq!(*key_file_key(new_key_file(&other).as_bytes()).unwrap(), other);
    }

    #[test]
    fn thirty_two_raw_bytes_are_the_key() {
        let raw = [0xA5u8; 32];
        assert_eq!(*key_file_key(&raw).unwrap(), raw);
    }

    #[test]
    fn sixty_four_hex_characters_are_the_key_in_either_case() {
        assert_eq!(*key_file_key(SEQUENTIAL_KEY_HEX.as_bytes()).unwrap(), SEQUENTIAL_KEY);
        let lower = SEQUENTIAL_KEY_HEX.to_lowercase();
        assert_eq!(*key_file_key(lower.as_bytes()).unwrap(), SEQUENTIAL_KEY);
    }

    /// SHA-256("abc"), FIPS 180-2 appendix B.1.
    #[test]
    fn any_other_file_contributes_its_sha256() {
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(*key_file_key(b"abc").unwrap(), expected);
    }

    #[test]
    fn a_64_byte_file_that_is_not_all_hex_is_hashed() {
        let mut text = SEQUENTIAL_KEY_HEX.as_bytes().to_vec();
        text[10] = b'g';
        let key = key_file_key(&text).unwrap();
        assert_eq!(key.as_slice(), Sha256::digest(&text).as_slice());
    }

    #[test]
    fn xml_that_is_not_a_key_file_is_hashed_like_any_file() {
        for other in
            ["<Other><Meta/></Other>", "<KeyFile><Meta><Version>2.0</Version>", "<KeyFile/>"]
        {
            let key = key_file_key(other.as_bytes()).unwrap();
            assert_eq!(key.as_slice(), Sha256::digest(other.as_bytes()).as_slice(), "{other}");
        }
    }

    #[test]
    fn an_empty_file_is_refused() {
        assert_eq!(
            key_file_key(b"").unwrap_err().to_string(),
            "(key file): expected a non-empty file | received: 0 bytes"
        );
    }
}
