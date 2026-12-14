// SPDX-License-Identifier: GPL-3.0-or-later

//! Looks for known secret values in bytes, in the forms a leak takes: as they are, in
//! base64 (both alphabets, inside a longer blob too), in hex, in UTF-16LE, and
//! percent-encoded as a URL or a form body carries it, base64 included.
//!
//! A finding names the value's label, the place and the encoding, never the value.

use std::collections::BTreeSet;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

/// The shortest value searched. A shorter one, or the shorter base64 run left of it once
/// the characters its neighbours change are dropped, could turn up in ids and paths by
/// chance.
const MIN_SECRET_BYTES: usize = 12;

/// A value the run must not write anywhere it was not asked to, under a label that names it
/// in a failure. Several values can share a label, such as two forms of one key.
pub(crate) struct KnownSecret {
    pub(crate) label: &'static str,
    value: Vec<u8>,
}

impl KnownSecret {
    /// # Panics
    ///
    /// When `value` is shorter than [`MIN_SECRET_BYTES`]; the message names the label only.
    pub(crate) fn new(label: &'static str, value: impl Into<Vec<u8>>) -> Self {
        let value = value.into();
        assert!(
            value.len() >= MIN_SECRET_BYTES,
            "(known secret {label}): expected at least {MIN_SECRET_BYTES} bytes, so its \
             encodings cannot turn up by chance | received: {} bytes",
            value.len()
        );
        Self { label, value }
    }
}

/// The base64 alphabets: standard (`+/`) and URL-safe (`-_`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Alphabet {
    Standard,
    UrlSafe,
}

/// How a value was written where it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Encoding {
    Raw,
    /// Base64 of the value after `offset` bytes of something else, which is where it sits
    /// in a longer blob, modulo 3. Padded or not, the characters searched are the same.
    Base64 {
        alphabet: Alphabet,
        offset: usize,
    },
    HexLower,
    HexUpper,
    Utf16Le,
    /// The value percent-encoded, as in a URL or a form body: `+`, `/` and `=` of a
    /// base64 value become `%2B`, `%2F` and `%3D`.
    PercentEncoded,
    /// [`Self::Base64`] with the standard alphabet, percent-encoded.
    Base64PercentEncoded {
        offset: usize,
    },
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Raw => write!(f, "raw"),
            Self::Base64 { alphabet: Alphabet::Standard, offset } => {
                write!(f, "base64 (standard, offset {offset})")
            }
            Self::Base64 { alphabet: Alphabet::UrlSafe, offset } => {
                write!(f, "base64 (URL-safe, offset {offset})")
            }
            Self::HexLower => write!(f, "hex (lower case)"),
            Self::HexUpper => write!(f, "hex (upper case)"),
            Self::Utf16Le => write!(f, "UTF-16LE"),
            Self::PercentEncoded => write!(f, "percent-encoded"),
            Self::Base64PercentEncoded { offset } => {
                write!(f, "base64 (standard, offset {offset}), percent-encoded")
            }
        }
    }
}

/// The base64 characters of `value` that stay the same whatever surrounds it, when it
/// follows `offset` bytes (0, 1 or 2) of a longer blob. The first characters also carry
/// bits of the bytes before it and the last ones bits of the bytes after it (or the
/// padding), so they are dropped: what is left is in every encoding of a blob that holds
/// the value at that offset, padded or not.
fn base64_core(value: &[u8], offset: usize, alphabet: Alphabet) -> Vec<u8> {
    let mut blob = vec![0_u8; offset];
    blob.extend_from_slice(value);
    let engine = match alphabet {
        Alphabet::Standard => STANDARD_NO_PAD,
        Alphabet::UrlSafe => URL_SAFE_NO_PAD,
    };
    let encoded = engine.encode(&blob).into_bytes();
    // Character i holds bits 6i to 6i+5 of the blob. The value's bits run from 8 * offset
    // to 8 * (offset + len).
    let first = (8 * offset).div_ceil(6);
    let end = 8 * (offset + value.len()) / 6;
    encoded.get(first..end).unwrap_or_default().to_vec()
}

fn hex(value: &[u8], upper: bool) -> Vec<u8> {
    value
        .iter()
        .flat_map(|byte| {
            if upper { format!("{byte:02X}") } else { format!("{byte:02x}") }.into_bytes()
        })
        .collect()
}

/// `value` with every byte but the unreserved characters of RFC 3986 (`A-Z a-z 0-9 - . _
/// ~`) written as `%XX`, in the upper case the RFC recommends.
fn percent_encoded(value: &[u8]) -> Vec<u8> {
    let unreserved = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
    value
        .iter()
        .flat_map(
            |&byte| {
                if unreserved(byte) { vec![byte] } else { format!("%{byte:02X}").into_bytes() }
            },
        )
        .collect()
}

/// Every form of `value` to look for, with its encoding.
pub(crate) fn encoded_forms(value: &[u8]) -> Vec<(Encoding, Vec<u8>)> {
    let mut forms = vec![(Encoding::Raw, value.to_vec())];
    // A percent-encoded form that changed nothing is the raw form again.
    let percent = percent_encoded(value);
    if percent != value {
        forms.push((Encoding::PercentEncoded, percent));
    }
    for alphabet in [Alphabet::Standard, Alphabet::UrlSafe] {
        for offset in 0..3 {
            let core = base64_core(value, offset, alphabet);
            // Only the standard alphabet has characters a URL escapes.
            let percent = percent_encoded(&core);
            if alphabet == Alphabet::Standard && percent != core {
                forms.push((Encoding::Base64PercentEncoded { offset }, percent));
            }
            forms.push((Encoding::Base64 { alphabet, offset }, core));
        }
    }
    forms.push((Encoding::HexLower, hex(value, false)));
    forms.push((Encoding::HexUpper, hex(value, true)));
    forms.push((Encoding::Utf16Le, value.iter().flat_map(|byte| [*byte, 0]).collect()));
    forms
}

/// One value found where it should not be.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Finding {
    pub(crate) label: &'static str,
    pub(crate) place: String,
    pub(crate) encoding: Encoding,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(secret search): expected no {} in {} | received: one, {}",
            self.label, self.place, self.encoding
        )
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

/// The values of `secrets` in `haystack`, read from `place`, except those labelled in
/// `allowed`: the ones `place` was asked to hold.
pub(crate) fn findings_in(
    place: &str,
    haystack: &[u8],
    secrets: &[KnownSecret],
    allowed: &[&str],
) -> BTreeSet<Finding> {
    let mut found = BTreeSet::new();
    for secret in secrets.iter().filter(|secret| !allowed.contains(&secret.label)) {
        for (encoding, form) in encoded_forms(&secret.value) {
            if contains(haystack, &form) {
                found.insert(Finding { label: secret.label, place: place.to_owned(), encoding });
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes whose base64 has `+`, `/` and every alignment's edge characters: the two
    /// alphabets differ on it, and none of it is text.
    const VALUE: [u8; 16] = [
        0xfb, 0xef, 0xff, 0x3e, 0x10, 0x41, 0xfa, 0xbf, 0x7f, 0x00, 0x99, 0xc3, 0xfe, 0xff, 0x01,
        0x2b,
    ];

    fn secrets() -> Vec<KnownSecret> {
        vec![KnownSecret::new("test value", VALUE)]
    }

    fn found_encodings(haystack: &[u8]) -> BTreeSet<Encoding> {
        findings_in("blob", haystack, &secrets(), &[]).into_iter().map(|f| f.encoding).collect()
    }

    #[test]
    fn a_value_inside_a_longer_base64_blob_is_found_at_every_offset() {
        for before in 0..6_usize {
            for after in 0..4_usize {
                let mut blob = vec![0x5a_u8; before];
                blob.extend_from_slice(&VALUE);
                blob.extend(std::iter::repeat_n(0xa5_u8, after));
                for (alphabet, engines) in [
                    (Alphabet::Standard, [STANDARD, STANDARD_NO_PAD]),
                    (Alphabet::UrlSafe, [URL_SAFE, URL_SAFE_NO_PAD]),
                ] {
                    for engine in engines {
                        let encoded = engine.encode(&blob);
                        let expected = Encoding::Base64 { alphabet, offset: before % 3 };
                        let found = found_encodings(encoded.as_bytes());
                        assert!(
                            found.contains(&expected),
                            "(base64 of a blob with {before} bytes before and {after} after): \
                             expected {expected} found | received: {found:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_value_encoded_alone_with_padding_is_found() {
        let found = found_encodings(STANDARD.encode(VALUE).as_bytes());
        let expected = Encoding::Base64 { alphabet: Alphabet::Standard, offset: 0 };
        assert!(
            found.contains(&expected),
            "(padded base64): expected {expected} | received: {found:?}"
        );
    }

    #[test]
    fn hex_in_either_case_and_utf16_are_found() {
        let lower: String = VALUE.iter().map(|byte| format!("{byte:02x}")).collect();
        let upper = lower.to_uppercase();
        let text = "a value as text: correct-horse-1234";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let text_secret = [KnownSecret::new("text value", text)];
        for (haystack, secrets, expected) in [
            (format!("x{lower}y").into_bytes(), secrets(), Encoding::HexLower),
            (format!("x{upper}y").into_bytes(), secrets(), Encoding::HexUpper),
            (utf16, text_secret.into_iter().collect(), Encoding::Utf16Le),
        ] {
            let found: BTreeSet<Encoding> = findings_in("blob", &haystack, &secrets, &[])
                .into_iter()
                .map(|f| f.encoding)
                .collect();
            assert!(found.contains(&expected), "expected {expected} | received: {found:?}");
        }
    }

    /// A form body or a query string escapes `+`, `/` and `=`, which breaks every run of
    /// the plain base64 the search looked for before.
    #[test]
    fn percent_encoded_base64_is_found_whether_the_value_is_bytes_or_base64_text() {
        let escape = |text: &str| text.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
        let bytes_in_a_form =
            format!("grant_type=x&key={}&scope=api", escape(&STANDARD.encode(VALUE)));
        let found = found_encodings(bytes_in_a_form.as_bytes());
        let expected = Encoding::Base64PercentEncoded { offset: 0 };
        assert!(
            found == BTreeSet::from([expected]),
            "(percent-encoded base64 of the bytes): expected only {expected} | received: {found:?}"
        );

        // A secret that is base64 text already, such as a master password hash.
        let hash_text = "q8+Zr/0kT1mV3xYw==";
        let secrets = [KnownSecret::new("hash", hash_text)];
        let query = format!("?masterPasswordHash={}&x=1", escape(hash_text));
        let found: BTreeSet<Encoding> = findings_in("url", query.as_bytes(), &secrets, &[])
            .into_iter()
            .map(|finding| finding.encoding)
            .collect();
        assert!(
            found.contains(&Encoding::PercentEncoded),
            "(percent-encoded base64 text): expected {} | received: {found:?}",
            Encoding::PercentEncoded
        );
    }

    #[test]
    fn a_value_with_nothing_to_escape_has_no_percent_encoded_form() {
        let encodings: Vec<Encoding> =
            encoded_forms(b"plain-text-value").into_iter().map(|(encoding, _)| encoding).collect();
        assert!(
            !encodings.contains(&Encoding::PercentEncoded),
            "(forms of an unreserved value): expected no percent-encoded copy of the raw form | \
             received: {encodings:?}"
        );
    }

    #[test]
    fn bytes_without_the_value_have_no_finding() {
        let unrelated: Vec<u8> = (0..=255_u8).cycle().take(4096).collect();
        let mut haystack = STANDARD.encode(&unrelated).into_bytes();
        haystack.extend_from_slice(&unrelated);
        assert_eq!(findings_in("noise", &haystack, &secrets(), &[]), BTreeSet::new());
    }

    #[test]
    fn a_place_allowed_to_hold_a_label_reports_only_the_others() {
        let other = "another-secret-value";
        let secrets = [KnownSecret::new("test value", VALUE), KnownSecret::new("other", other)];
        let mut haystack = VALUE.to_vec();
        haystack.extend_from_slice(other.as_bytes());
        let labels: Vec<&str> = findings_in("stdout of get", &haystack, &secrets, &["test value"])
            .into_iter()
            .map(|finding| finding.label)
            .collect();
        assert_eq!(labels, ["other"]);
    }

    #[test]
    fn a_failure_names_the_label_the_place_and_the_encoding_and_not_the_value() {
        let value = "item-password-Zq8xW2";
        let secrets = [KnownSecret::new("item password", value)];
        let haystack = format!("info  saved {{\"password\":\"{value}\"}}\n");
        let messages: Vec<String> = findings_in("agent.log", haystack.as_bytes(), &secrets, &[])
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            messages,
            ["(secret search): expected no item password in agent.log | received: one, raw"]
        );
        for message in &messages {
            for (encoding, form) in encoded_forms(value.as_bytes()) {
                assert!(
                    !contains(message.as_bytes(), &form),
                    "(failure message): expected no form of the value | received: its {encoding}"
                );
            }
        }
    }

    #[test]
    #[should_panic(expected = "(known secret pin): expected at least 12 bytes")]
    fn a_value_too_short_to_search_is_refused() {
        let _ = KnownSecret::new("pin", "4729");
    }
}
