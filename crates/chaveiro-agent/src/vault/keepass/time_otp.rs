// SPDX-License-Identifier: GPL-3.0-or-later

//! The seed of KeePass 2's `{TIMEOTP}`, which it takes from one of four strings, one per
//! encoding. What follows was observed on KeePass 2.62, through KPScript's `{TIMEOTP}`
//! placeholder, and is what this reads:
//!
//! | Order | String                  | The seed is                                        |
//! |-------|-------------------------|----------------------------------------------------|
//! | 1     | `TimeOtp-Secret`        | the UTF-8 bytes of the text, spaces included       |
//! | 2     | `TimeOtp-Secret-Hex`    | hex digits in either case, two to a byte           |
//! | 3     | `TimeOtp-Secret-Base32` | base32 in either case, padded or not               |
//! | 4     | `TimeOtp-Secret-Base64` | standard base64 with its `=` padding               |
//!
//! The first string that holds a value is the seed, whichever order the file lists them in.
//! A string that is empty is skipped, but one that cannot be decoded is not: KeePass 2 shows
//! no code for it and does not go on to the next, so neither does this.
//!
//! What the encodings take is as strict as KeePass 2's: hex has no spaces, `0x` or odd
//! length, and base64 takes the standard alphabet only (not `-` and `_`), needs its padding,
//! and ignores spaces, tabs and line breaks, as .NET's decoder does. KeePass 2 shows a code
//! for hex with a character that is not a digit, made from something that cannot be
//! reproduced; that is an error here. Base32 takes `A-Z` and `2-7` in either case, and the `=` of the padding ends
//! its block of eight characters; any other character, white space included, leaves
//! KeePass 2 with no code (see `decoded_base32`).
//!
//! `TimeOtp-Length` and `TimeOtp-Period` are read with .NET's `uint.TryParse`: a string that
//! is not a number, is `0` or does not fit 32 bits is replaced with the default, 6 digits and
//! 30 seconds. More than 8 digits is a number KeePass 2 shows no code for.
//!
//! KeePassXC reads only `TimeOtp-Secret-Base32`. It shows no code for an entry that holds
//! one of the other three alone, and the code of the base32 string where both exist.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use chaveiro_kdbx::Entry;
use chaveiro_totp::base32_encode;
use zeroize::Zeroizing;

use super::entries::{TIME_OTP_SECRET_BASE32, filled};

/// How .NET's `Convert.FromBase64String` reads: the standard alphabet, the padding required,
/// and bits past the last whole byte ignored.
const DOT_NET_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
        .with_decode_allow_trailing_bits(true),
);

/// An encoding KeePass 2 takes the seed in, in the order it prefers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SeedEncoding {
    /// The text itself, as UTF-8.
    Utf8,
    /// Hexadecimal.
    Hex,
    /// Base32.
    Base32,
    /// Base64.
    Base64,
}

impl SeedEncoding {
    pub(super) const IN_ORDER: [Self; 4] = [Self::Utf8, Self::Hex, Self::Base32, Self::Base64];

    /// The name of the string that holds a seed in this encoding.
    pub(super) fn string(self) -> &'static str {
        match self {
            Self::Utf8 => "TimeOtp-Secret",
            Self::Hex => "TimeOtp-Secret-Hex",
            Self::Base32 => TIME_OTP_SECRET_BASE32,
            Self::Base64 => "TimeOtp-Secret-Base64",
        }
    }
}

/// The seed `entry` holds in the encoding KeePass 2 reads first, and the text of it.
pub(super) fn seed_string(entry: &Entry) -> Option<(SeedEncoding, &str)> {
    SeedEncoding::IN_ORDER
        .into_iter()
        .find_map(|encoding| filled(entry, encoding.string()).map(|text| (encoding, text)))
}

/// The seed in `text`, an `encoding` of it, as canonical base32. The error is in `expected |
/// received` words and never holds the seed.
pub(super) fn seed_base32(encoding: SeedEncoding, text: &str) -> Result<Zeroizing<String>, String> {
    let bytes = match encoding {
        SeedEncoding::Utf8 => Zeroizing::new(text.as_bytes().to_vec()),
        SeedEncoding::Hex => decoded_hex(text)?,
        SeedEncoding::Base32 => decoded_base32(text)?,
        SeedEncoding::Base64 => decoded_base64(text)?,
    };
    if bytes.is_empty() {
        return Err("expected at least one byte of seed | received: none".to_owned());
    }
    Ok(base32_encode(&bytes))
}

/// The strings of `entry` that give the seed of its `{TIMEOTP}`: the one KeePass 2 reads, and
/// any other that holds the same seed, since leaving that out of a move would lose nothing.
pub(super) fn seed_strings(entry: &Entry) -> Vec<&'static str> {
    let Some((winner, text)) = seed_string(entry) else { return Vec::new() };
    let mut strings = vec![winner.string()];
    let Ok(seed) = seed_base32(winner, text) else { return strings };
    for other in SeedEncoding::IN_ORDER {
        let agrees = other != winner
            && filled(entry, other.string()).is_some_and(|other_text| {
                seed_base32(other, other_text).is_ok_and(|other_seed| *other_seed == *seed)
            });
        if agrees {
            strings.push(other.string());
        }
    }
    strings
}

/// Base32 as KeePass 2 reads it, in blocks of eight characters: the letters `A-Z` in either
/// case and the digits `2-7`, up to the first `=` of the block, after which the rest of that
/// block is not read, whatever it is. Each block gives its whole bytes and drops the bits
/// past them, so an `=` in the middle of a string gives the seed of the blocks around it
/// (a padded string is the ordinary case, with the `=` at the end of its last block). A
/// character that is no letter of the alphabet, such as `0`, `1`, `8`, `9`, a space or a line
/// break, before the `=` of its block leaves KeePass 2 with no code, and so it is an error
/// here.
///
/// The error never holds the seed; its position counts UTF-16 units, as .NET does.
fn decoded_base32(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    // Sized ahead: text takes no more UTF-16 units than UTF-8 bytes, so it does not grow.
    let mut units = Zeroizing::new(Vec::with_capacity(text.len()));
    units.extend(text.encode_utf16());
    let mut bytes = Zeroizing::new(Vec::with_capacity(units.len() * 5 / 8));
    for (block_index, block) in units.chunks(8).enumerate() {
        let mut buffer = 0u32;
        let mut bits = 0u32;
        for (offset, &unit) in block.iter().enumerate() {
            if unit == u16::from(b'=') {
                break;
            }
            let value = match u8::try_from(unit).map(|byte| byte.to_ascii_uppercase()) {
                Ok(letter @ b'A'..=b'Z') => letter - b'A',
                Ok(digit @ b'2'..=b'7') => digit - b'2' + 26,
                _ => {
                    return Err(format!(
                        "expected base32, the letters A-Z and the digits 2-7 | received: \
                         another character at position {}",
                        block_index * 8 + offset
                    ));
                }
            };
            buffer = buffer << 5 | u32::from(value);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes.push(u8::try_from(buffer >> bits & 0xff).unwrap_or_default());
                buffer &= (1 << bits) - 1;
            }
        }
    }
    Ok(bytes)
}

/// What KeePass 2's `{TIMEOTP}` shows the most digits for.
pub(super) const MAX_DIGITS: u32 = 8;
/// The number of digits and the step in seconds when `TimeOtp-Length` and `TimeOtp-Period`
/// hold nothing KeePass 2 can use.
const DEFAULT_DIGITS: u32 = 6;
const DEFAULT_PERIOD: u32 = 30;

/// `text` as .NET's `uint.TryParse` reads it, which KeePass 2 uses for both numbers: white
/// space around it (space and the control characters tab to carriage return), an optional
/// `+`, and ASCII digits that fit 32 bits. A number with a `-` is none: KeePass 2 reads only
/// `-0` of them, as 0, which it replaces with the default as well.
fn dot_net_uint(text: &str) -> Option<u32> {
    let is_white = |ch: char| matches!(ch, '\t'..='\r' | ' ');
    let digits = text.trim_matches(is_white);
    let digits = digits.strip_prefix('+').unwrap_or(digits);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The number of digits of `TimeOtp-Length`. KeePass 2 uses six when the string is empty, is
/// not a number or is `0`, and shows no code for more than eight: that is the error.
pub(super) fn digits_of(text: Option<&str>) -> Result<u32, String> {
    match text.and_then(dot_net_uint).filter(|digits| *digits != 0) {
        None => Ok(DEFAULT_DIGITS),
        Some(digits) if digits <= MAX_DIGITS => Ok(digits),
        Some(digits) => Err(format!(
            "expected at most {MAX_DIGITS} digits, the most KeePass 2 shows a code for | \
             received: {digits}"
        )),
    }
}

/// The step in seconds of `TimeOtp-Period`. KeePass 2 uses thirty when the string is empty,
/// is not a number, is `0` or does not fit 32 bits.
pub(super) fn period_of(text: Option<&str>) -> u32 {
    text.and_then(dot_net_uint).filter(|period| *period != 0).unwrap_or(DEFAULT_PERIOD)
}

fn decoded_hex(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    if !text.len().is_multiple_of(2) {
        return Err(format!(
            "expected an even number of hex digits | received: {} characters",
            text.chars().count()
        ));
    }
    let digit = |byte: u8| char::from(byte).to_digit(16).and_then(|value| u8::try_from(value).ok());
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for (index, &[high, low]) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let Some((high, low)) = digit(high).zip(digit(low)) else {
            return Err(format!(
                "expected hex digits only, 0-9 and a-f | received: another character in the \
                 byte at position {index}"
            ));
        };
        bytes.push(high << 4 | low);
    }
    Ok(bytes)
}

fn decoded_base64(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut compact = Zeroizing::new(String::with_capacity(text.len()));
    compact.extend(text.chars().filter(|ch| !matches!(ch, ' ' | '\t' | '\r' | '\n')));
    DOT_NET_BASE64.decode(compact.as_bytes()).map(Zeroizing::new).map_err(|_| {
        "expected standard base64 with its = padding | received: text that is not".to_owned()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use chaveiro_kdbx::{Field, SecretString, Times, Uuid};

    use super::*;
    use crate::test_support::freed_memory::unwiped_copies_freed;

    /// RFC 6238 appendix B's SHA-1 seed, `12345678901234567890`, in each encoding.
    const BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const HEX: &str = "3132333435363738393031323334353637383930";
    const BASE64: &str = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=";
    const UTF8: &str = "12345678901234567890";

    fn entry(strings: &[(&str, &str)]) -> Entry {
        Entry {
            uuid: Uuid::from_bytes([1; 16]),
            group: 0,
            group_path: Vec::new(),
            in_recycle_bin: false,
            fields: strings
                .iter()
                .map(|(key, value)| Field {
                    key: (*key).to_owned(),
                    value: SecretString::new((*value).to_owned()),
                    protected: false,
                })
                .collect(),
            tags: Vec::new(),
            times: Times::default(),
            attachments: Vec::new(),
        }
    }

    #[test]
    fn every_encoding_of_one_seed_gives_the_same_base32() {
        for (encoding, text) in [
            (SeedEncoding::Utf8, UTF8),
            (SeedEncoding::Hex, HEX),
            (SeedEncoding::Hex, &HEX.to_uppercase()),
            (SeedEncoding::Base32, BASE32),
            (SeedEncoding::Base32, &BASE32.to_lowercase()),
            (SeedEncoding::Base64, BASE64),
            // .NET ignores white space inside base64.
            (SeedEncoding::Base64, "MTIzNDU2\r\nNzg5MDEy MzQ1Njc4OTA="),
        ] {
            let seed = seed_base32(encoding, text);
            assert_eq!(
                seed.as_deref().map(String::as_str),
                Ok(BASE32),
                "({encoding:?} {text:?}): expected the seed in canonical base32"
            );
        }
    }

    /// Regression: the base32 text was decoded from a UTF-16 copy that was never wiped.
    #[test]
    fn decoding_a_base32_seed_leaves_no_utf_16_copy_of_it() {
        let utf_16: Vec<u8> = BASE32.encode_utf16().flat_map(u16::to_ne_bytes).collect();
        let freed = unwiped_copies_freed(&utf_16, || {
            seed_base32(SeedEncoding::Base32, BASE32).unwrap();
        });
        assert_eq!(freed, 0, "(base32 seed): expected no unwiped copy freed | received: {freed}");
    }

    #[test]
    fn the_utf8_seed_keeps_its_spaces_and_multibyte_characters() {
        let spaced = seed_base32(SeedEncoding::Utf8, " 12 ").unwrap();
        assert_eq!(spaced.as_str(), base32_encode(b" 12 ").as_str());
        let accented = seed_base32(SeedEncoding::Utf8, "p\u{e4}ss-\u{e9}").unwrap();
        assert_eq!(accented.as_str(), base32_encode("p\u{e4}ss-\u{e9}".as_bytes()).as_str());
    }

    #[test]
    fn a_seed_keepass_2_refuses_is_refused_without_the_seed_in_the_error() {
        let cases = [
            (
                SeedEncoding::Hex,
                "abc",
                "expected an even number of hex digits | received: 3 characters",
            ),
            (
                SeedEncoding::Hex,
                "3132  33",
                "expected hex digits only, 0-9 and a-f | received: another character in the \
                 byte at position 2",
            ),
            (
                SeedEncoding::Hex,
                "0x3132",
                "expected hex digits only, 0-9 and a-f | received: another character in the \
                 byte at position 0",
            ),
            (
                SeedEncoding::Base64,
                "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA",
                "expected standard base64 with its = padding | received: text that is not",
            ),
            (
                SeedEncoding::Base64,
                "-_-_",
                "expected standard base64 with its = padding | received: text that is not",
            ),
            (SeedEncoding::Base64, " \r\n", "expected at least one byte of seed | received: none"),
            (
                SeedEncoding::Base32,
                "1!",
                "expected base32, the letters A-Z and the digits 2-7 | received: another \
                 character at position 0",
            ),
            // The `=` ends its block of eight characters, not the string: position 11 is
            // in the next block, which is read.
            (
                SeedEncoding::Base32,
                "JBSWY3D=PEE1",
                "expected base32, the letters A-Z and the digits 2-7 | received: another \
                 character at position 11",
            ),
            (SeedEncoding::Base32, "J=", "expected at least one byte of seed | received: none"),
        ];
        for (encoding, text, expected) in cases {
            let error = seed_base32(encoding, text).unwrap_err();
            assert_eq!(error, expected, "({encoding:?} {text:?})");
        }
    }

    #[test]
    fn base32_is_read_as_keepass_2_reads_it() {
        // `JBSWY3DPEE` is six bytes, `Hello!`; the eight characters before it are five.
        let hello = seed_base32(SeedEncoding::Utf8, "Hello!").unwrap();
        let hello_five = seed_base32(SeedEncoding::Utf8, "Hello").unwrap();
        let hello_twice = seed_base32(SeedEncoding::Utf8, "HelloHello!").unwrap();
        let hell_and_y = base32_encode(b"Hell\x79");
        let just_y = base32_encode(b"\x79");
        for (text, expected) in [
            ("JBSWY3DPEE", &hello),
            ("jbswy3dpee", &hello),
            ("JbSwY3dPeE", &hello),
            ("JBSWY3DPEE======", &hello),
            // Padding of any length, or none, and the rest of the block after an `=` is not
            // read; `JBSWY3DP` is a whole block, so a block that starts with `=` gives nothing.
            ("JBSWY3DPEE=", &hello),
            ("JBSWY3DPEE================", &hello),
            ("JBSWY3DPEE=!! 1", &hello),
            ("JBSWY3DP=EE", &hello_five),
            ("JBSWY3DP=1", &hello_five),
            ("JBSWY3DP=1234567JBSWY3DPEE", &hello_twice),
            // The last block of `Hell` is the seven characters before the `=`, and `PEE`,
            // the next block, one more byte.
            ("JBSWY3D=PEE", &hell_and_y),
            ("=JBSWY3DPEE", &just_y),
            // Bits past the last whole byte are dropped, whatever they are.
            ("JBSWY3DPEF", &hello),
            ("JBSWY3DPE", &hello_five),
        ] {
            let seed = seed_base32(SeedEncoding::Base32, text);
            assert_eq!(
                seed.as_deref().map(String::as_str),
                Ok(expected.as_str()),
                "({text:?}): expected the seed KeePass 2 reads"
            );
        }
        // What KeePass 2 shows no code for: a character outside the alphabet, white space
        // included, before the `=` of its block, and no byte at all.
        for text in [
            "JBSWY3DPEE0",
            "JBSWY3DPEE1",
            "JBSWY3DPEE8",
            "JBSWY3DPEE9",
            "JBSWY3DP EE",
            " JBSWY3DPEE",
            "JBSWY3DPEE ",
            "JBSWY3DP-EE",
            "JBSWY3DP\nEE",
            "JBSWY3DPEE\t",
            "JBSWY3DPEE\r\n",
            "JBSWY3DP\u{e9}EE",
            "",
            "========",
            "J",
        ] {
            assert!(
                seed_base32(SeedEncoding::Base32, text).is_err(),
                "({text:?}): expected an error, KeePass 2 shows no code | received: a seed"
            );
        }
    }

    #[test]
    fn length_and_period_are_numbers_as_keepass_2_reads_them() {
        let lengths = [
            (None, Ok(6)),
            (Some("8"), Ok(8)),
            (Some("1"), Ok(1)),
            (Some("08"), Ok(8)),
            (Some("+8"), Ok(8)),
            (Some(" 8 "), Ok(8)),
            (Some("\t8\r\n"), Ok(8)),
            // Not a number, zero or too big for 32 bits: six.
            (Some("0"), Ok(6)),
            (Some("-0"), Ok(6)),
            (Some("abc"), Ok(6)),
            (Some("-5"), Ok(6)),
            (Some("8.0"), Ok(6)),
            (Some("0x8"), Ok(6)),
            (Some("8 9"), Ok(6)),
            (Some("+ 8"), Ok(6)),
            (Some("++8"), Ok(6)),
            (Some("\u{668}"), Ok(6)),
            (Some("4294967296"), Ok(6)),
            (Some("8&secret=MZXW6YTB"), Ok(6)),
            // A number past eight: no code.
            (
                Some("9"),
                Err("expected at most 8 digits, the most KeePass 2 shows a code for | received: 9"),
            ),
            (
                Some("4294967295"),
                Err("expected at most 8 digits, the most KeePass 2 shows a code for | received: \
                     4294967295"),
            ),
        ];
        for (text, expected) in lengths {
            assert_eq!(
                digits_of(text),
                expected.map_err(str::to_owned),
                "(TimeOtp-Length {text:?}): expected what KeePass 2 reads"
            );
        }
        let periods = [
            (None, 30),
            (Some("60"), 60),
            (Some("+60"), 60),
            (Some(" 60\t"), 60),
            (Some("1"), 1),
            (Some("86400"), 86400),
            (Some("3000000000"), 3_000_000_000),
            (Some("4294967295"), u32::MAX),
            (Some("0"), 30),
            (Some("abc"), 30),
            (Some("-5"), 30),
            (Some("6e1"), 30),
            (Some("60.0"), 30),
            (Some("4294967296"), 30),
            (Some("60&secret=MZXW6YTB"), 30),
            (Some("60&encoder=steam"), 30),
        ];
        for (text, expected) in periods {
            assert_eq!(
                period_of(text),
                expected,
                "(TimeOtp-Period {text:?}): expected what KeePass 2 reads"
            );
        }
    }

    #[test]
    fn the_first_string_with_a_value_is_the_seed_whatever_the_order_in_the_file() {
        // Every pair, the one KeePass 2 prefers listed second in the file.
        let order = SeedEncoding::IN_ORDER;
        for (index, preferred) in order.into_iter().enumerate() {
            for other in order.into_iter().skip(index + 1) {
                let held = entry(&[(other.string(), "AAAA"), (preferred.string(), "BBBB")]);
                let found = seed_string(&held).map(|(encoding, _)| encoding);
                assert_eq!(
                    found,
                    Some(preferred),
                    "({preferred:?} beside {other:?}): expected the one KeePass 2 prefers"
                );
            }
        }
        // An empty string is skipped; a string that cannot be decoded is the seed all the same.
        let held = entry(&[
            ("TimeOtp-Secret", ""),
            ("TimeOtp-Secret-Hex", ""),
            ("TimeOtp-Secret-Base32", BASE32),
        ]);
        assert_eq!(seed_string(&held).map(|(encoding, _)| encoding), Some(SeedEncoding::Base32));
        let held = entry(&[("TimeOtp-Secret-Hex", "zz"), ("TimeOtp-Secret-Base32", BASE32)]);
        assert_eq!(seed_string(&held).map(|(encoding, _)| encoding), Some(SeedEncoding::Hex));
        assert!(seed_string(&entry(&[("TimeOtp-Secret-Base32", "")])).is_none());
        assert!(seed_string(&entry(&[("TimeOtp-Secret-Other", BASE32)])).is_none());
    }

    #[test]
    fn a_seed_that_another_string_repeats_is_carried_with_it_and_one_that_differs_is_not() {
        let held = entry(&[
            ("TimeOtp-Secret-Hex", HEX),
            ("TimeOtp-Secret-Base32", &BASE32.to_lowercase()),
            ("TimeOtp-Secret-Base64", "MTIz"),
        ]);
        assert_eq!(seed_strings(&held), ["TimeOtp-Secret-Hex", "TimeOtp-Secret-Base32"]);
        // A seed that cannot be decoded stands alone.
        let held = entry(&[("TimeOtp-Secret-Hex", "zz"), ("TimeOtp-Secret-Base32", BASE32)]);
        assert_eq!(seed_strings(&held), ["TimeOtp-Secret-Hex"]);
        assert!(seed_strings(&entry(&[("Notes", "x")])).is_empty());
    }
}
