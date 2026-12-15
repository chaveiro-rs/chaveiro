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

use chaveiro_totp::{Totp, TotpAlgorithm};
use zeroize::Zeroizing;

/// What a Steam generator is in KeePassXC's URI: Steam Guard's five characters every 30
/// seconds.
const STEAM_DIGITS: u32 = 5;
const STEAM_PERIOD: u32 = 30;

/// The label of a URI when the item has no name.
const FALLBACK_LABEL: &str = "entry";

fn is_otpauth(value: &str) -> bool {
    value.get(.."otpauth://".len()).is_some_and(|head| head.eq_ignore_ascii_case("otpauth://"))
}

/// `text` as a URI path segment: everything but RFC 3986's unreserved characters is
/// percent-encoded, as UTF-8 bytes.
fn percent_encoded(text: &str) -> String {
    use std::fmt::Write as _;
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
