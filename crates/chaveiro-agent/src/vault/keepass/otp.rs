// SPDX-License-Identifier: GPL-3.0-or-later

//! The `otp` string of a KeePass entry and a login's TOTP value, which spell the same
//! generators differently.
//!
//! | Bitwarden holds                | The `otp` string holds                                         |
//! |--------------------------------|----------------------------------------------------------------|
//! | a bare base32 seed             | `otpauth://totp/<label>?secret=<seed>`                         |
//! | `steam://<seed>`               | `otpauth://totp/<label>?secret=<seed>&period=30&digits=5&encoder=steam` |
//! | an `otpauth://` URI            | the same URI                                                   |
//!
//! KeePassXC reads `otp` as an `otpauth://` URI only: a bare seed there gives it no code at
//! all, and it knows Steam by `encoder=steam` (with `digits=5`, or it makes six
//! characters). Bitwarden takes all three forms, but its URI parser has no `encoder`, so a
//! KeePassXC Steam URI would give it six-digit SHA-1 codes. A write converts to the
//! KeePassXC forms and a read converts back, so both programs show the same codes.
//!
//! Anything that is not one of those forms stays as it is: a value that parses as nothing,
//! an `otpauth://` URI, a Steam URI with another digit count, period or hash. Keeping it
//! loses nothing, and no conversion is better than one that changes the codes.
//!
//! # The KeeOtp form
//!
//! KeePassXC also reads, from `otp` (and `TOTP Settings`), the string the KeeOtp plugin for
//! KeePass 2 writes: `key=<base32>&size=<digits>&step=<seconds>&otpHashMode=<hash>`, with
//! `type=Hotp&counter=<n>` for a counter-based code. The key is base32 with its `=` padding
//! written `%3d`, and every parameter but the key is optional (6 digits, 30 seconds, SHA-1,
//! `type=Totp`). [`totp_of_keeotp`] reads it as KeePassXC does, with two refusals KeePassXC
//! does not make, since it would show codes KeeOtp does not: a `type=Hotp` value (it has no
//! clock to follow) and a hash other than `Sha1`, `Sha256` or `Sha512`.

use std::fmt::Write as _;

use chaveiro_totp::{Totp, TotpAlgorithm};
use zeroize::Zeroizing;

/// What a Steam generator is in KeePassXC's URI: Steam Guard's five characters every 30
/// seconds.
const STEAM_DIGITS: u32 = 5;
const STEAM_PERIOD: u32 = 30;

/// The label of a URI when the item has no name.
const FALLBACK_LABEL: &str = "entry";

/// What KeeOtp and KeePassXC take as defaults when a parameter is missing or not a number.
const KEEOTP_DEFAULT_DIGITS: u32 = 6;
const KEEOTP_DEFAULT_STEP: u32 = 30;

/// The longest step KeePassXC keeps: it cuts a longer one to this. KeePass 2 and Bitwarden
/// keep it, so for a longer step the programs would show different codes.
const KEEPASSXC_MAX_STEP: u32 = 86_400;

/// Why `totp`'s step is more than a program here can share, or `None` when it is not. The
/// error is in `expected | received` words.
pub(super) fn step_beyond_limit(totp: &Totp) -> Option<String> {
    (totp.period() > KEEPASSXC_MAX_STEP).then(|| {
        format!(
            "(TOTP period): expected at most {KEEPASSXC_MAX_STEP} seconds, the longest step \
             KeePassXC keeps | received: {} seconds",
            totp.period()
        )
    })
}

pub(super) fn is_otpauth(value: &str) -> bool {
    value.get(.."otpauth://".len()).is_some_and(|head| head.eq_ignore_ascii_case("otpauth://"))
}

/// `text` as a URI path segment: everything but RFC 3986's unreserved characters is
/// percent-encoded, as UTF-8 bytes.
fn percent_encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The `otp` string for the Bitwarden TOTP value `value` of the item named `name`.
///
/// The seed is Bitwarden's reading of it: case, spaces and characters outside the base32
/// alphabet are dropped, then written canonically.
pub(super) fn keepass_otp_of(value: &str, name: &str) -> Zeroizing<String> {
    let verbatim = || Zeroizing::new(value.to_owned());
    if is_otpauth(value) {
        return verbatim();
    }
    let Ok(totp) = Totp::parse(value) else {
        return verbatim();
    };
    let label = percent_encoded(if name.is_empty() { FALLBACK_LABEL } else { name });
    let secret = totp.secret_base32();
    let seed = secret.as_str();
    match totp.algorithm() {
        TotpAlgorithm::Sha1 => Zeroizing::new(format!("otpauth://totp/{label}?secret={seed}")),
        TotpAlgorithm::Steam => Zeroizing::new(format!(
            "otpauth://totp/{label}?secret={seed}&period={STEAM_PERIOD}&digits={STEAM_DIGITS}\
             &encoder=steam"
        )),
        // A bare seed or `steam://` never parses as another hash.
        _ => verbatim(),
    }
}

/// As [`keepass_otp_of`], for a value to write: one whose step is beyond
/// [`step_beyond_limit`] is refused, since the entry would show another code in KeePassXC.
/// A value that parses as nothing is kept as it is, as there.
pub(super) fn checked_otp_of(value: &str, name: &str) -> Result<Zeroizing<String>, String> {
    match step_of_value_beyond_limit(value) {
        Some(detail) => Err(detail),
        None => Ok(keepass_otp_of(value, name)),
    }
}

/// [`step_beyond_limit`] for the TOTP value `value`, which gives none when it parses as
/// nothing.
pub(super) fn step_of_value_beyond_limit(value: &str) -> Option<String> {
    Totp::parse(value).ok().as_ref().and_then(step_beyond_limit)
}

/// The Bitwarden TOTP value for the `otp` string `otp`: `steam://<seed>` for KeePassXC's
/// Steam URI, which Bitwarden would read as six-digit SHA-1, and the string as it is
/// otherwise.
pub(super) fn bitwarden_totp_of(otp: &str) -> Zeroizing<String> {
    if is_otpauth(otp)
        && let Ok(totp) = Totp::parse(otp)
        && totp.algorithm() == TotpAlgorithm::Steam
        && totp.digits() == STEAM_DIGITS
        && totp.period() == STEAM_PERIOD
    {
        let secret = totp.secret_base32();
        return Zeroizing::new(format!("steam://{}", secret.as_str()));
    }
    Zeroizing::new(otp.to_owned())
}

/// Whether `value` is in the KeeOtp form: not an `otpauth://` URI, and holding a `key`
/// parameter, which is how KeePassXC tells the form.
pub(super) fn is_keeotp(value: &str) -> bool {
    !is_otpauth(value)
        && value.split('&').any(|pair| pair.split_once('=').map_or(pair, |(name, _)| name) == "key")
}

/// `text` with its `%XX` escapes decoded. An escape that is not two hex digits stays as
/// typed, and bytes that are not UTF-8 become U+FFFD.
fn percent_decoded(text: &str) -> Zeroizing<String> {
    let bytes = text.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let escaped = (byte == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(value) => {
                out.push(value);
                index += 3;
            }
            None => {
                out.push(byte);
                index += 1;
            }
        }
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

/// The hash `otpHashMode` names: KeeOtp's `Sha1`, `Sha256` and `Sha512`, in any case, and
/// the `HMAC-SHA-256` spelling KeePassXC accepts too.
fn keeotp_algorithm(mode: &str) -> Option<&'static str> {
    let lower = mode.to_ascii_lowercase();
    match lower.strip_prefix("hmac-").unwrap_or(&lower).replace('-', "").as_str() {
        "sha1" => Some("SHA1"),
        "sha256" => Some("SHA256"),
        "sha512" => Some("SHA512"),
        _ => None,
    }
}

/// The generator of a KeeOtp value (see [`is_keeotp`]). The error is in `expected |
/// received` words, without the entry it came from, and never holds the key.
///
/// The first of a repeated parameter counts, as in KeePassXC. Digits are bounded to 1
/// through 10 and the step to at least 1, as it does.
pub(super) fn totp_of_keeotp(value: &str) -> Result<Totp, String> {
    let (mut key, mut kind, mut mode, mut size, mut step) = (None, None, None, None, None);
    for pair in value.split('&') {
        let (name, raw) = pair.split_once('=').unwrap_or((pair, ""));
        let slot = match name {
            "key" => &mut key,
            "type" => &mut kind,
            "otpHashMode" => &mut mode,
            "size" => &mut size,
            "step" => &mut step,
            _ => continue,
        };
        slot.get_or_insert_with(|| percent_decoded(raw));
    }
    if let Some(kind) = kind.as_deref().map(String::as_str) {
        if kind.eq_ignore_ascii_case("hotp") {
            return Err("(KeeOtp type): expected type=Totp, a code that follows the clock | \
                        received: type=Hotp, a counter-based code"
                .to_owned());
        }
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(format!("(KeeOtp type): expected Totp | received: {kind}"));
        }
    }
    let algorithm = match mode.as_deref().map(String::as_str) {
        None => "SHA1",
        Some(mode) => keeotp_algorithm(mode).ok_or_else(|| {
            format!("(KeeOtp otpHashMode): expected Sha1, Sha256 or Sha512 | received: {mode}")
        })?,
    };
    let number = |text: Option<Zeroizing<String>>, default: u32| {
        text.and_then(|text| text.trim().parse::<u32>().ok()).unwrap_or(default)
    };
    let digits = number(size, KEEOTP_DEFAULT_DIGITS).clamp(1, 10);
    let period = number(step, KEEOTP_DEFAULT_STEP).max(1);
    // Only the base32 alphabet's letters and digits go on: `%3d` padding and any other
    // character the lenient decoder would skip anyway, and none can alter the URI.
    let key = key.unwrap_or_default();
    let mut secret = Zeroizing::new(String::with_capacity(key.len()));
    secret.extend(key.chars().filter(char::is_ascii_alphanumeric));
    let uri = Zeroizing::new(format!(
        "otpauth://totp/entry?secret={}&digits={digits}&period={period}&algorithm={algorithm}",
        secret.as_str()
    ));
    Totp::parse(&uri).map_err(|error| error.to_string())
}

/// A Bitwarden TOTP value that gives the codes of `totp`, for a generator that no Bitwarden
/// form is stored as: `steam://<seed>` for Steam's, an `otpauth://` URI naming what differs
/// from six digits, thirty seconds and SHA-1 otherwise. `name` is the URI's label.
pub(super) fn bitwarden_value_of(totp: &Totp, name: &str) -> Zeroizing<String> {
    let seed = totp.secret_base32();
    if totp.algorithm() == TotpAlgorithm::Steam {
        return Zeroizing::new(format!("steam://{}", seed.as_str()));
    }
    let label = percent_encoded(if name.is_empty() { FALLBACK_LABEL } else { name });
    // Sized for the longest value, so growing never leaves a copy of the seed behind.
    let mut value = Zeroizing::new(String::with_capacity(label.len() + seed.len() + 80));
    let _ = write!(value, "otpauth://totp/{label}?secret={}", seed.as_str());
    match totp.algorithm() {
        TotpAlgorithm::Sha256 => value.push_str("&algorithm=SHA256"),
        TotpAlgorithm::Sha512 => value.push_str("&algorithm=SHA512"),
        TotpAlgorithm::Sha1 | TotpAlgorithm::Steam => {}
    }
    if totp.digits() != KEEOTP_DEFAULT_DIGITS {
        let _ = write!(value, "&digits={}", totp.digits());
    }
    if totp.period() != KEEOTP_DEFAULT_STEP {
        let _ = write!(value, "&period={}", totp.period());
    }
    value
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;

    /// 2023-01-01T00:00:00Z, and a time in another step.
    const TIMES: [u64; 2] = [1_672_531_200, 1_700_000_017];
    const SEED: &str = "JBSWY3DPEHPK3PXP";
    const STEAM_SEED: &str = "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ";

    /// The codes `value` gives for each of [`TIMES`], as Bitwarden's parser (the same one
    /// `chaveiro-totp` is checked against) reads it.
    fn codes(value: &str) -> Vec<String> {
        let totp = Totp::parse(value).unwrap_or_else(|error| {
            panic!("(totp {value:?}): expected a value that parses | received: {error}")
        });
        TIMES.iter().map(|time| totp.generate(*time).as_str().to_owned()).collect()
    }

    #[test]
    fn a_bare_seed_becomes_a_uri_with_the_same_codes() {
        let otp = keepass_otp_of(SEED, "Mail");
        assert_eq!(otp.as_str(), format!("otpauth://totp/Mail?secret={SEED}"));
        assert_eq!(codes(&otp), codes(SEED));
    }

    #[test]
    fn a_seed_is_normalized_the_way_bitwarden_reads_it() {
        // Spaces, lowercase, padding and a character outside the alphabet.
        for loose in ["jbsw y3dp ehpk 3pxp", "JBSWY3DPEHPK3PXP====", "jbsw-y3dp ehpk!3pxp 1"] {
            let otp = keepass_otp_of(loose, "x");
            assert_eq!(otp.as_str(), format!("otpauth://totp/x?secret={SEED}"), "from {loose:?}");
            assert_eq!(codes(&otp), codes(loose), "from {loose:?}");
        }
    }

    #[test]
    fn the_label_is_percent_encoded_and_never_empty() {
        let cases = [
            ("My Bank & Co", "My%20Bank%20%26%20Co"),
            ("a/b?c#d:e", "a%2Fb%3Fc%23d%3Ae"),
            ("100% sure", "100%25%20sure"),
            ("Caf\u{e9}", "Caf%C3%A9"),
            ("a-b.c_d~e", "a-b.c_d~e"),
            ("", "entry"),
        ];
        for (name, label) in cases {
            let otp = keepass_otp_of(SEED, name);
            assert_eq!(
                otp.as_str(),
                format!("otpauth://totp/{label}?secret={SEED}"),
                "(name {name:?})"
            );
            assert_eq!(codes(&otp), codes(SEED), "(name {name:?})");
        }
    }

    #[test]
    fn a_steam_value_becomes_keepassxcs_steam_uri_with_the_same_codes() {
        for scheme in [format!("steam://{STEAM_SEED}"), format!("STEAM://{}", "hxdm vjec")] {
            let otp = keepass_otp_of(&scheme, "Steam");
            let seed = Totp::parse(&scheme).unwrap().secret_base32();
            assert_eq!(
                otp.as_str(),
                format!(
                    "otpauth://totp/Steam?secret={}&period=30&digits=5&encoder=steam",
                    seed.as_str()
                )
            );
            assert_eq!(codes(&otp), codes(&scheme), "from {scheme:?}");
        }
        assert_eq!(codes(&format!("steam://{STEAM_SEED}"))[0], "7W6CJ");
    }

    #[test]
    fn an_otpauth_uri_and_what_parses_as_nothing_are_kept_as_they_are() {
        for value in [
            "otpauth://totp/Mail:me?secret=JBSWY3DPEHPK3PXP&issuer=Mail&digits=8&period=60",
            "OTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
            "otpauth://hotp/x?secret=JBSWY3DP&counter=1",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam",
            "!!!",
            "steam://",
        ] {
            assert_eq!(keepass_otp_of(value, "x").as_str(), value);
            assert_eq!(bitwarden_totp_of(value).as_str(), value, "read back of {value:?}");
        }
    }

    #[test]
    fn keepassxcs_steam_uri_reads_back_as_the_steam_scheme() {
        let kpxc = format!(
            "otpauth://totp/Steam:me?secret={STEAM_SEED}&period=30&digits=5&issuer=Steam&encoder=steam"
        );
        let back = bitwarden_totp_of(&kpxc);
        assert_eq!(back.as_str(), format!("steam://{STEAM_SEED}"));
        assert_eq!(codes(&back), codes(&kpxc));
    }

    #[test]
    fn a_steam_uri_that_the_scheme_cannot_say_is_not_converted() {
        // Six characters, or another period, or a hash: `steam://` gives other codes.
        for query in [
            "digits=6&encoder=steam",
            "digits=5&period=60&encoder=steam",
            "encoder=steam",
            "digits=5&algorithm=SHA256&encoder=steam",
        ] {
            let uri = format!("otpauth://totp/x?secret={STEAM_SEED}&{query}");
            assert_eq!(bitwarden_totp_of(&uri).as_str(), uri, "({query})");
        }
    }

    /// RFC 6238 appendix B's seeds in base32, and the 8-digit codes they give at 59 seconds
    /// with SHA-1, SHA-256 and SHA-512.
    const RFC_SEEDS: [(&str, &str, &str); 3] = [
        ("Sha1", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "94287082"),
        ("Sha256", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", "46119246"),
        (
            "Sha512",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA",
            "90693936",
        ),
    ];

    #[test]
    fn the_keeotp_form_is_told_by_its_key_parameter() {
        for (value, expected) in [
            ("key=JBSWY3DPEHPK3PXP", true),
            ("key=JBSWY3DP%3d%3d&size=8&step=60", true),
            ("size=8&key=JBSWY3DP", true),
            ("type=Hotp&key=JBSWY3DP&counter=1", true),
            ("key", true),
            // KeePassXC reads an `otpauth://` URI first, and a bare seed has no parameters.
            ("otpauth://totp/x?key=JBSWY3DP&secret=JBSWY3DP", false),
            ("JBSWY3DPEHPK3PXP", false),
            ("JBSWY3DPEHPK3PXP====", false),
            ("steam://HXDMVJEC", false),
            ("Key=JBSWY3DP", false),
            ("monkey=JBSWY3DP", false),
            ("", false),
        ] {
            assert_eq!(is_keeotp(value), expected, "(value {value:?})");
        }
    }

    #[test]
    fn a_keeotp_value_gives_the_codes_of_rfc_6238_for_each_hash() {
        for (mode, seed, code) in RFC_SEEDS {
            // KeeOtp writes the padding of base32 as `%3d`, and only what differs from the
            // defaults; spelled out here, in the case of the hash its enum uses.
            let padding = "%3d".repeat((8 - seed.len() % 8) % 8);
            for value in [
                format!("key={seed}{padding}&size=8&step=30&otpHashMode={mode}"),
                format!("key={seed}&type=Totp&size=8&otpHashMode={}", mode.to_ascii_lowercase()),
                format!("size=8&otpHashMode={mode}&key={seed}"),
            ] {
                let totp = totp_of_keeotp(&value).unwrap();
                assert_eq!(totp.generate(59).as_str(), code, "(value {value:?})");
            }
        }
    }

    #[test]
    fn a_keeotp_value_takes_the_defaults_of_keeotp_and_the_bounds_of_keepassxc() {
        let seed = RFC_SEEDS[0].1;
        let read = |extra: &str| {
            let totp = totp_of_keeotp(&format!("key={seed}{extra}")).unwrap();
            (totp.algorithm(), totp.digits(), totp.period())
        };
        assert_eq!(read(""), (TotpAlgorithm::Sha1, 6, 30));
        assert_eq!(read("&size=8&step=60"), (TotpAlgorithm::Sha1, 8, 60));
        // A parameter that is not a number is as missing; the bounds are KeePassXC's.
        assert_eq!(read("&size=x&step="), (TotpAlgorithm::Sha1, 6, 30));
        assert_eq!(read("&size=0&step=0"), (TotpAlgorithm::Sha1, 1, 1));
        assert_eq!(read("&size=99"), (TotpAlgorithm::Sha1, 10, 30));
        // The first of a repeated parameter counts, as for KeePassXC's `queryItemValue`.
        assert_eq!(read("&size=7&size=8"), (TotpAlgorithm::Sha1, 7, 30));
        // KeePassXC's own spelling of the hash is read too.
        assert_eq!(read("&otpHashMode=HMAC-SHA-512"), (TotpAlgorithm::Sha512, 6, 30));
    }

    #[test]
    fn a_keeotp_value_that_gives_codes_keeotp_does_not_is_refused_with_the_form_named() {
        let seed = RFC_SEEDS[0].1;
        for (extra, expected) in [
            (
                "&type=Hotp&counter=4",
                "(KeeOtp type): expected type=Totp, a code that follows the clock | received: \
                 type=Hotp, a counter-based code",
            ),
            ("&type=Steam", "(KeeOtp type): expected Totp | received: Steam"),
            (
                "&otpHashMode=Md5",
                "(KeeOtp otpHashMode): expected Sha1, Sha256 or Sha512 | received: Md5",
            ),
        ] {
            let error = totp_of_keeotp(&format!("key={seed}{extra}")).unwrap_err();
            assert_eq!(error, expected, "(extra {extra:?})");
            assert!(!error.contains(seed), "(error): expected no seed in it | received: {error}");
        }
        assert_eq!(
            totp_of_keeotp("key=&size=8").unwrap_err(),
            "(TOTP secret): expected at least 8 bits of base32 | received: none"
        );
    }

    #[test]
    fn a_key_cannot_add_parameters_to_the_value_it_is_read_through() {
        // `&` and `%26` in the key are not base32: they are dropped, not read as parameters.
        let seed = RFC_SEEDS[0].1;
        let sneaky = format!("key={seed}%26digits%3d10&size=8");
        assert_eq!(totp_of_keeotp(&sneaky).unwrap().digits(), 8);
    }

    #[test]
    fn a_generator_is_written_as_the_bitwarden_value_that_gives_its_codes() {
        let seed = RFC_SEEDS[0].1;
        for (value, expected) in [
            (format!("key={seed}"), format!("otpauth://totp/Item?secret={seed}")),
            (
                format!("key={seed}&size=8&step=60&otpHashMode=Sha512"),
                format!("otpauth://totp/Item?secret={seed}&algorithm=SHA512&digits=8&period=60"),
            ),
        ] {
            let totp = totp_of_keeotp(&value).unwrap();
            let bitwarden = bitwarden_value_of(&totp, "Item");
            assert_eq!(bitwarden.as_str(), expected, "(value {value:?})");
            assert_eq!(codes(&bitwarden), codes(&expected));
            assert_eq!(
                Totp::parse(&bitwarden).unwrap().generate(1_700_000_000).as_str(),
                totp.generate(1_700_000_000).as_str(),
                "(value {value:?}): the codes after the value is read again"
            );
        }
        let steam = Totp::parse("steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ").unwrap();
        assert_eq!(
            bitwarden_value_of(&steam, "Game").as_str(),
            "steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ"
        );
        // A name is a label: encoded, and never empty.
        let plain = Totp::parse(seed).unwrap();
        assert_eq!(
            bitwarden_value_of(&plain, "a b").as_str(),
            format!("otpauth://totp/a%20b?secret={seed}")
        );
        assert_eq!(
            bitwarden_value_of(&plain, "").as_str(),
            format!("otpauth://totp/entry?secret={seed}")
        );
    }

    #[test]
    fn every_form_survives_a_write_and_a_read_with_the_same_codes() {
        let steam = format!("steam://{STEAM_SEED}");
        let uri = format!("otpauth://totp/Mail?secret={SEED}&digits=8&algorithm=SHA512");
        for (value, back) in [
            (SEED.to_owned(), format!("otpauth://totp/Item?secret={SEED}")),
            (steam.clone(), steam),
            (uri.clone(), uri),
        ] {
            let otp = keepass_otp_of(&value, "Item");
            let read = bitwarden_totp_of(&otp);
            assert_eq!(read.as_str(), back, "(value {value:?})");
            assert_eq!(codes(&read), codes(&value), "(value {value:?})");
        }
    }
}
