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
//! reproduced; that is an error here. Base32 stays as lenient as the rest of this crate reads
//! it (see [`chaveiro_totp`]), though KeePass 2 refuses spaces in it.
//!
//! KeePassXC reads only `TimeOtp-Secret-Base32`. It shows no code for an entry that holds
//! one of the other three alone, and the code of the base32 string where both exist.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use chaveiro_kdbx::Entry;
use chaveiro_totp::{Totp, base32_encode};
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
        SeedEncoding::Base32 => return canonical_base32(text),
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

/// Base32 as the parser of this crate reads it: letters and digits only, in either case.
/// Anything else is dropped before it is read, so it cannot add a parameter to the URI the
/// seed goes into.
fn canonical_base32(text: &str) -> Result<Zeroizing<String>, String> {
    let mut letters = Zeroizing::new(String::with_capacity(text.len()));
    letters.extend(text.chars().filter(char::is_ascii_alphanumeric));
    Totp::parse(&letters).map(|totp| totp.secret_base32()).map_err(|error| error.to_string())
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
                "(TOTP secret): expected at least 8 bits of base32 | received: none",
            ),
        ];
        for (encoding, text, expected) in cases {
            let error = seed_base32(encoding, text).unwrap_err();
            assert_eq!(error, expected, "({encoding:?} {text:?})");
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
