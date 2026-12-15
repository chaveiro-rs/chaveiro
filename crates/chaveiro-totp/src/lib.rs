// SPDX-License-Identifier: MIT OR Apache-2.0

//! TOTP codes (RFC 6238) from what users store in a login's `totp` field: a base32 secret,
//! an `otpauth://totp/…` URI, or a `steam://` secret for Steam Guard's 5-character codes.
//! KeePassXC's spelling of Steam, an `otpauth://` URI with `encoder=steam`, is read too.
//!
//! Parsing is as lenient as the official clients: base32 ignores case, padding and any
//! character outside the alphabet, and drops trailing bits that do not fill a byte; URI
//! parameters that do not parse fall back to the defaults (SHA-1, 6 digits, 30 seconds).
//!
//! ```
//! use chaveiro_totp::Totp;
//!
//! // RFC 6238 appendix B, SHA-1 seed "12345678901234567890".
//! let totp = Totp::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")?;
//! assert_eq!(totp.generate(59).as_str(), "94287082");
//! assert_eq!(totp.seconds_remaining(59), 1);
//! # Ok::<(), chaveiro_totp::TotpError>(())
//! ```

#![forbid(unsafe_code)]

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

/// Why a stored value is not a TOTP secret. Describes the shape of what arrived, never the
/// secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TotpError {
    /// A value with no secret in it.
    Malformed {
        /// What was being read.
        what: &'static str,
        /// The shape a TOTP secret has.
        expected: &'static str,
        /// What arrived instead.
        received: String,
    },
    /// A well-formed URI for another kind of one-time code, such as `otpauth://hotp`.
    Unsupported {
        /// What was being read.
        what: &'static str,
        /// What this crate generates.
        expected: &'static str,
        /// What arrived.
        received: String,
    },
}

impl TotpError {
    fn malformed(what: &'static str, expected: &'static str, received: impl Into<String>) -> Self {
        Self::Malformed { what, expected, received: received.into() }
    }

    fn unsupported(
        what: &'static str,
        expected: &'static str,
        received: impl Into<String>,
    ) -> Self {
        Self::Unsupported { what, expected, received: received.into() }
    }
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { what, expected, received }
            | Self::Unsupported { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
        }
    }
}

impl std::error::Error for TotpError {}

const DEFAULT_DIGITS: u32 = 6;
const DEFAULT_PERIOD: u32 = 30;
const STEAM_DIGITS: u32 = 5;
const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

/// HMAC hash of a TOTP generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    /// HMAC-SHA1, the default.
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
    /// HMAC-SHA1 rendered in Steam's 26-character alphabet.
    Steam,
}

/// A parsed TOTP generator. The secret is wiped on drop and not shown by `Debug`.
pub struct Totp {
    algorithm: TotpAlgorithm,
    digits: u32,
    period: u32,
    secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Totp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totp")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Totp {
    /// Parses a login's `totp` value.
    ///
    /// # Errors
    /// [`TotpError::Malformed`] when there is no secret, [`TotpError::Unsupported`] for
    /// an `otpauth://hotp` URI.
    pub fn parse(value: &str) -> Result<Self, TotpError> {
        let value = value.trim();
        if let Some(rest) = strip_prefix_ignore_case(value, "otpauth://") {
            return Self::parse_otpauth(rest);
        }
        if let Some(secret) = strip_prefix_ignore_case(value, "steam://") {
            return Ok(Self {
                algorithm: TotpAlgorithm::Steam,
                digits: STEAM_DIGITS,
                period: DEFAULT_PERIOD,
                secret: decode_base32(secret.as_bytes())?,
            });
        }
        Ok(Self {
            algorithm: TotpAlgorithm::Sha1,
            digits: DEFAULT_DIGITS,
            period: DEFAULT_PERIOD,
            secret: decode_base32(value.as_bytes())?,
        })
    }

    fn parse_otpauth(rest: &str) -> Result<Self, TotpError> {
        let (kind, rest) = rest.split_once('/').unwrap_or((rest, ""));
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(TotpError::unsupported(
                "otpauth URI",
                "otpauth://totp/…",
                format!("otpauth://{kind}/…"),
            ));
        }
        let query = rest.split_once('?').map_or("", |(_, query)| query);
        let mut totp = Self {
            algorithm: TotpAlgorithm::Sha1,
            digits: DEFAULT_DIGITS,
            period: DEFAULT_PERIOD,
            secret: Zeroizing::new(Vec::new()),
        };
        let mut secret = None;
        let mut steam_encoder = false;
        for pair in query.split('&') {
            let (name, raw) = pair.split_once('=').unwrap_or((pair, ""));
            let decoded = percent_decode(raw);
            let text = std::str::from_utf8(&decoded).unwrap_or_default();
            match name.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(decode_base32(&decoded)?),
                // KeePassXC's way to ask for Steam's alphabet; it compares the name exactly.
                "encoder" => steam_encoder = text == "steam",
                "algorithm" => {
                    totp.algorithm = match text.to_ascii_lowercase().as_str() {
                        "sha256" => TotpAlgorithm::Sha256,
                        "sha512" => TotpAlgorithm::Sha512,
                        _ => TotpAlgorithm::Sha1,
                    };
                }
                "digits" => {
                    if let Ok(digits) = text.parse::<u32>() {
                        totp.digits = digits.clamp(1, 10);
                    }
                }
                "period" => {
                    if let Ok(period) = text.parse::<u32>() {
                        totp.period = period.max(1);
                    }
                }
                _ => {}
            }
        }
        totp.secret = secret
            .ok_or_else(|| TotpError::malformed("otpauth URI", "a secret parameter", "none"))?;
        if steam_encoder {
            // Steam's generator hashes with SHA-1 only. The digit count stays what the URI
            // says (six when it says nothing), which is how KeePassXC reads it: it writes
            // `digits=5` beside `encoder=steam`.
            if totp.algorithm != TotpAlgorithm::Sha1 {
                return Err(TotpError::unsupported(
                    "otpauth URI",
                    "encoder=steam with the SHA-1 algorithm",
                    format!("encoder=steam with algorithm {:?}", totp.algorithm),
                ));
            }
            totp.algorithm = TotpAlgorithm::Steam;
        }
        Ok(totp)
    }

    /// The secret as canonical base32 (RFC 4648 alphabet, no padding): the bytes the parser
    /// decoded, so spaces, lowercase letters and stray characters of the stored value are
    /// gone and another program decodes the same secret.
    #[must_use]
    pub fn secret_base32(&self) -> Zeroizing<String> {
        base32_encode(&self.secret)
    }

    /// The hash algorithm.
    #[must_use]
    pub fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    /// Number of characters in a code.
    #[must_use]
    pub fn digits(&self) -> u32 {
        self.digits
    }

    /// Seconds each code is valid for.
    #[must_use]
    pub fn period(&self) -> u32 {
        self.period
    }

    /// Seconds until the code for `unix_seconds` changes.
    #[must_use]
    pub fn seconds_remaining(&self, unix_seconds: u64) -> u32 {
        let period = u64::from(self.period);
        // The remainder is below `period`, which came from a u32.
        u32::try_from(period - unix_seconds % period).unwrap_or(self.period)
    }

    /// The code for the time step containing `unix_seconds`.
    #[must_use]
    pub fn generate(&self, unix_seconds: u64) -> Zeroizing<String> {
        let counter = (unix_seconds / u64::from(self.period)).to_be_bytes();
        let key = self.secret.as_slice();
        let digest = match self.algorithm {
            TotpAlgorithm::Sha1 | TotpAlgorithm::Steam => {
                hmac_digest::<Hmac<sha1::Sha1>>(key, &counter)
            }
            TotpAlgorithm::Sha256 => hmac_digest::<Hmac<sha2::Sha256>>(key, &counter),
            TotpAlgorithm::Sha512 => hmac_digest::<Hmac<sha2::Sha512>>(key, &counter),
        };
        let binary = dynamic_truncation(&digest);
        let mut code = Zeroizing::new(String::with_capacity(10));
        if self.algorithm == TotpAlgorithm::Steam {
            let mut remaining = binary;
            for _ in 0..self.digits {
                let index = usize::try_from(remaining % 26).unwrap_or(0);
                code.push(char::from(STEAM_ALPHABET.get(index).copied().unwrap_or(b'2')));
                remaining /= 26;
            }
        } else {
            let value = u64::from(binary) % 10u64.pow(self.digits);
            let width = usize::try_from(self.digits).unwrap_or(6);
            let _ = fmt::Write::write_fmt(&mut *code, format_args!("{value:0width$}"));
        }
        code
    }
}

/// `secret` as canonical base32 (RFC 4648 alphabet, no padding), for a secret that arrives in
/// another encoding and is read here through [`Totp::parse`].
#[must_use]
pub fn base32_encode(secret: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    // Sized up front so growing never leaves a copy of the secret behind.
    let mut out = Zeroizing::new(String::with_capacity(secret.len() * 8 / 5 + 2));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in secret {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = usize::try_from((buffer >> bits) & 31).unwrap_or(0);
            out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'A')));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        let index = usize::try_from((buffer << (5 - bits)) & 31).unwrap_or(0);
        out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'A')));
    }
    out
}

fn hmac_digest<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    // HMAC accepts keys of any length; the fallback is unreachable in practice.
    let Ok(mut mac) = <M as KeyInit>::new_from_slice(key) else {
        return Zeroizing::new(Vec::new());
    };
    mac.update(message);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// RFC 4226 section 5.3: 31 bits at the offset named by the low nibble of the last byte.
fn dynamic_truncation(digest: &[u8]) -> u32 {
    let offset = usize::from(digest.last().copied().unwrap_or(0) & 0x0f);
    let mut word = [0u8; 4];
    if let Some(bytes) = digest.get(offset..offset + 4) {
        word.copy_from_slice(bytes);
    }
    u32::from_be_bytes(word) & 0x7fff_ffff
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| text.get(prefix.len()..).unwrap_or_default())
}

/// Decodes `%XX` escapes and `+` as space, as query strings do. Bad escapes stay as typed.
fn percent_decode(text: &str) -> Zeroizing<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let escaped = (byte == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match (byte, escaped) {
            (_, Some(value)) => {
                out.push(value);
                index += 3;
            }
            (b'+', None) => {
                out.push(b' ');
                index += 1;
            }
            (other, None) => {
                out.push(other);
                index += 1;
            }
        }
    }
    out
}

/// Lenient base32 (RFC 4648 alphabet): case-insensitive, skips anything outside the
/// alphabet, drops trailing bits that do not make a whole byte.
fn decode_base32(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8 + 1);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in text {
        let value = match byte.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => continue,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
        buffer &= (1 << bits) - 1;
    }
    if out.is_empty() {
        return Err(TotpError::malformed("TOTP secret", "at least 8 bits of base32", "none"));
    }
    Ok(Zeroizing::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base32(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let (mut buffer, mut bits) = (0u32, 0u32);
        for byte in bytes {
            buffer = (buffer << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
            }
        }
        if bits > 0 {
            out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
        }
        out
    }

    /// RFC 6238 appendix B: 8 digits, 30-second steps, a seed per hash.
    #[test]
    fn rfc6238_appendix_b() {
        let seeds = [
            ("SHA1", b"12345678901234567890".as_slice()),
            ("SHA256", b"12345678901234567890123456789012".as_slice()),
            (
                "SHA512",
                b"1234567890123456789012345678901234567890123456789012345678901234".as_slice(),
            ),
        ];
        let table: [(u64, [&str; 3]); 6] = [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ];
        for (column, (name, seed)) in seeds.iter().enumerate() {
            let uri = format!(
                "otpauth://totp/RFC:test?secret={}&algorithm={name}&digits=8",
                base32(seed)
            );
            let totp = Totp::parse(&uri).unwrap();
            for (time, codes) in &table {
                assert_eq!(totp.generate(*time).as_str(), codes[column], "{name} at {time}");
            }
        }
    }

    /// Lenient parsing cases from the official clients' tests, at 2023-01-01T00:00:00Z.
    #[test]
    fn matches_the_official_clients_on_loose_input() {
        const TIME: u64 = 1_672_531_200;
        let cases = [
            ("WQIQ25BRKZYCJVYP", "194506"),
            ("wqiq25brkzycjvyp", "194506"),
            ("PIUDISEQYA", "829846"),
            ("PIUDISEQYA======", "829846"),
            ("PIUD1IS!EQYA=", "829846"),
            ("steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", "7W6CJ"),
            ("StEam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", "7W6CJ"),
            ("steam://ABCD123", "N26DF"),
            ("ddfdf", "932653"),
            ("HJSGFJHDFDJDJKSDFD", "000034"),
            ("xvdsfasdfasdasdghsgsdfg", "403786"),
            ("KAKFJWOSFJ12NWL", "093430"),
            ("otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP", "194506"),
        ];
        for (value, expected) in cases {
            let totp = Totp::parse(value).unwrap();
            assert_eq!(totp.generate(TIME).as_str(), expected, "value {value:?}");
            assert_eq!(totp.period(), 30);
        }
    }

    #[test]
    fn uri_parameters_and_their_fallbacks() {
        let totp = Totp::parse("OTPAUTH://TOTP/Issuer:me%40example.com?SECRET=JBSWY3DPEHPK3PXP&Algorithm=SHA512&digits=7&period=60&issuer=Issuer").unwrap();
        assert_eq!(
            (totp.algorithm(), totp.digits(), totp.period()),
            (TotpAlgorithm::Sha512, 7, 60)
        );
        assert_eq!(totp.seconds_remaining(61), 59);

        let totp = Totp::parse(
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=md5&digits=many&period=0",
        )
        .unwrap();
        assert_eq!((totp.algorithm(), totp.digits(), totp.period()), (TotpAlgorithm::Sha1, 6, 1));
        assert_eq!(Totp::parse("otpauth://totp/x?secret=JBSW&digits=99").unwrap().digits(), 10);
        // %53 is 'S': the secret is JBSW, base32 of "He" plus 4 dropped bits.
        assert_eq!(Totp::parse("otpauth://totp/x?secret=JB%53W").unwrap().secret.as_slice(), b"He");
    }

    #[test]
    fn steam_codes_are_five_characters_of_the_steam_alphabet() {
        let totp = Totp::parse("steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ").unwrap();
        assert_eq!((totp.algorithm(), totp.digits()), (TotpAlgorithm::Steam, 5));
        for time in [0, 30, 1_000_000_000] {
            let code = totp.generate(time);
            assert_eq!(code.len(), 5);
            assert!(code.bytes().all(|c| STEAM_ALPHABET.contains(&c)), "{}", code.as_str());
        }
    }

    /// KeePassXC writes Steam as `encoder=steam` with `digits=5`; the codes are those of
    /// the `steam://` form of the same seed.
    #[test]
    fn keepassxc_steam_uri_gives_the_codes_of_the_steam_scheme() {
        const SEED: &str = "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ";
        let scheme = Totp::parse(&format!("steam://{SEED}")).unwrap();
        let uri = Totp::parse(&format!(
            "otpauth://totp/Steam%3Ame?secret={SEED}&period=30&digits=5&issuer=Steam&encoder=steam"
        ))
        .unwrap();
        assert_eq!((uri.algorithm(), uri.digits(), uri.period()), (TotpAlgorithm::Steam, 5, 30));
        for time in [0, 1_672_531_200, 1_700_000_000] {
            assert_eq!(uri.generate(time).as_str(), scheme.generate(time).as_str(), "at {time}");
        }
        assert_eq!(uri.generate(1_672_531_200).as_str(), "7W6CJ");
    }

    #[test]
    fn keepassxc_steam_uri_keeps_the_digit_count_it_names_and_needs_sha1() {
        // KeePassXC reads a URI without `digits` as six, Steam or not.
        let six = Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam").unwrap();
        assert_eq!((six.algorithm(), six.digits()), (TotpAlgorithm::Steam, 6));
        // Only the exact name `steam` selects it, as in KeePassXC.
        let other = Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=Steam").unwrap();
        assert_eq!(other.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!(
            Totp::parse("otpauth://totp/x?secret=JBSWY3DP&algorithm=SHA256&encoder=steam")
                .unwrap_err()
                .to_string(),
            "(otpauth URI): expected encoder=steam with the SHA-1 algorithm | received: \
             encoder=steam with algorithm Sha256"
        );
    }

    #[test]
    fn the_secret_is_given_back_as_canonical_base32() {
        for seed in [b"12345678901234567890".as_slice(), b"He", b"a", &[0, 255, 7]] {
            let canonical = base32(seed);
            for loose in [canonical.clone(), canonical.to_lowercase(), format!("{canonical}===")] {
                let totp = Totp::parse(&loose).unwrap();
                assert_eq!(totp.secret_base32().as_str(), canonical, "from {loose:?}");
            }
        }
        // Spaces, a digit outside the alphabet and trailing bits that make no byte go.
        let totp = Totp::parse("jbsw y3dp-ehpk 3pxp 1!").unwrap();
        assert_eq!(totp.secret_base32().as_str(), "JBSWY3DPEHPK3PXP");
        assert_eq!(Totp::parse("PIUDISEQYA").unwrap().secret_base32().as_str(), "PIUDISEQYA");
    }

    #[test]
    fn base32_encode_is_the_canonical_form_the_parser_reads_back() {
        // RFC 4648 section 10's vectors, without padding.
        for (bytes, expected) in [
            (b"".as_slice(), ""),
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(bytes).as_str(), expected, "(bytes {bytes:?})");
        }
        // Every length up to a few blocks, with all byte values: nothing is lost on the way.
        let bytes: Vec<u8> = (0..=255).collect();
        for length in 1..=bytes.len() {
            let secret = &bytes[..length];
            let parsed = Totp::parse(base32_encode(secret).as_str()).unwrap();
            assert_eq!(parsed.secret.as_slice(), secret, "(length {length})");
        }
    }

    #[test]
    fn rejects_values_without_a_secret_and_hotp() {
        let cases = [
            ("", "(TOTP secret): expected at least 8 bits of base32 | received: none"),
            ("!!!", "(TOTP secret): expected at least 8 bits of base32 | received: none"),
            (
                "otpauth://totp/x?issuer=me",
                "(otpauth URI): expected a secret parameter | received: none",
            ),
            (
                "otpauth://hotp/x?secret=JBSWY3DP",
                "(otpauth URI): expected otpauth://totp/… | received: otpauth://hotp/…",
            ),
        ];
        for (value, expected) in cases {
            assert_eq!(Totp::parse(value).unwrap_err().to_string(), expected, "value {value:?}");
        }
    }

    #[test]
    fn debug_hides_the_secret() {
        let text = format!("{:?}", Totp::parse("JBSWY3DPEHPK3PXP").unwrap());
        assert_eq!(text, "Totp { algorithm: Sha1, digits: 6, period: 30, secret: \"<redacted>\" }");
    }
}
