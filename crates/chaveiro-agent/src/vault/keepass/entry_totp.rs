// SPDX-License-Identifier: GPL-3.0-or-later

//! Which strings of a KeePass entry hold its TOTP, which of them wins, and what an edit of
//! the TOTP leaves behind.
//!
//! Three programs define a TOTP in an entry's strings, and an entry can carry several
//! definitions at once. They are read in KeePassXC's order (`Entry::updateTotp`), so both
//! programs show the same codes for the same entry. The first that defines one wins:
//!
//! | Order | The strings                                         | Written by                 |
//! |-------|-----------------------------------------------------|----------------------------|
//! | 1     | `TOTP Settings` with `TOTP Seed`, or a URI in it    | KeePassXC's older format   |
//! | 2     | `otp`: an `otpauth://` URI or the KeeOtp form       | KeePassXC, KeeOtp          |
//! | 3     | `TimeOtp-Secret*` (see [`super::time_otp`]), `-Algorithm`, `-Length`, `-Period` | KeePass 2 |
//! | 4     | `TOTP Seed` alone, as `30;6`                        | (chaveiro only, see below) |
//!
//! KeePassXC stops at the first string that exists, even an empty one, and shows no code
//! when that one defines none. Here a string with no value defines nothing and the next
//! counts, so the only entries where this differs from KeePassXC are those where it shows
//! no code. The 4th row is not read by KeePassXC at all; it stays because chaveiro read it
//! before. `otp` also takes what KeePassXC does not: a bare base32 seed or `steam://` value,
//! the forms Bitwarden stores. KeePassXC reads only `TimeOtp-Secret-Base32` of KeePass 2's
//! seeds; the other three give a code here, as they do in KeePass 2.
//!
//! The strings of a TOTP are never shown, and the error for one that cannot be read names
//! the string it came from (`(entry "Bank" otp): ...`).
//!
//! # The step
//!
//! A TOTP whose step is longer than 86400 seconds (a day) is an error, on read and on edit
//! (see [`step_beyond_limit`]). KeePassXC cuts such a step to 86400; KeePass 2 and Bitwarden
//! keep it, so any code shown for it would be another program's wrong one.
//!
//! # What an edit of the TOTP leaves
//!
//! An edit that changes a login's TOTP makes `otp` the one definition, as KeePassXC does when
//! it sets one (`Entry::setTotp` removes `otp`, `TOTP Seed` and `TOTP Settings` first):
//!
//! - `TOTP Settings` and `TOTP Seed` are removed. Left, they would win over the new `otp`.
//! - `TimeOtp-*` strings are KeePass 2's only definition, and KeePass 2 does not read
//!   `otp`. An entry that has any gets the new TOTP in them too, when KeePass 2 can
//!   generate it: SHA-1, SHA-256 or SHA-512, up to 8 digits. They are removed when it
//!   cannot (Steam's codes, nine or ten digits), since they would show the old code.
//! - A TOTP removed removes every one of these strings.
//!
//! An edit that leaves the TOTP as it was changes none of them, whatever they hold.
//!
//! The edit writes `otp` as an `otpauth://` URI, so a KeeOtp-form `otp` that the edit
//! changes is not kept in that form, so the KeeOtp plugin stops reading it (KeePassXC reads
//! both). A form that the edit leaves alone stays as it was.
//!
//! The same read lets a move carry an entry that holds its TOTP in the strings of another
//! program: see [`carried_strings`].

use chaveiro_kdbx::{Entry, EntryEdit, NewField};
use chaveiro_totp::{Totp, TotpAlgorithm};
use zeroize::Zeroizing;

use super::entries::{
    LEGACY_TOTP_SEED, LEGACY_TOTP_SETTINGS, OTP_FIELD, TIME_OTP_PREFIX, TIME_OTP_SECRET_BASE32,
    filled, is_totp_field, name_of,
};
use super::otp::{
    bitwarden_totp_of, bitwarden_value_of, is_keeotp, is_otpauth, step_beyond_limit,
    step_of_value_beyond_limit, totp_of_keeotp,
};
use super::time_otp::{MAX_DIGITS, digits_of, period_of, seed_base32, seed_string, seed_strings};

const TIME_OTP_ALGORITHM: &str = "TimeOtp-Algorithm";
const TIME_OTP_LENGTH: &str = "TimeOtp-Length";
const TIME_OTP_PERIOD: &str = "TimeOtp-Period";
/// Every encoding of the secret KeePass 2 takes starts like this.
const TIME_OTP_SECRET_PREFIX: &str = "TimeOtp-Secret";

/// A kind of string an entry's TOTP is defined by, in the order they are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TotpSource {
    /// `TOTP Settings`, with `TOTP Seed` or a URI in it.
    TotpSettings,
    /// `otp`.
    Otp,
    /// KeePass 2's `TimeOtp-*`.
    TimeOtp,
    /// `TOTP Seed` with no `TOTP Settings`.
    TotpSeed,
}

impl TotpSource {
    const IN_ORDER: [Self; 4] = [Self::TotpSettings, Self::Otp, Self::TimeOtp, Self::TotpSeed];
}

/// Whether `entry` has a definition of `source`'s kind, by its strings alone: nothing is
/// parsed, so a listing does not copy a seed for it.
fn defines(entry: &Entry, source: TotpSource) -> bool {
    match source {
        // The settings string may hold the whole definition (a URI or the KeeOtp form), or
        // go with a seed; KeePassXC reads a seed alone with no settings string as nothing.
        TotpSource::TotpSettings => {
            entry.field(LEGACY_TOTP_SETTINGS).is_some()
                && (filled(entry, LEGACY_TOTP_SETTINGS)
                    .is_some_and(|value| is_otpauth(value) || is_keeotp(value))
                    || filled(entry, LEGACY_TOTP_SEED).is_some())
        }
        TotpSource::Otp => filled(entry, OTP_FIELD).is_some(),
        // Any encoding of the secret; one that cannot be decoded is an error that says so,
        // not no TOTP.
        TotpSource::TimeOtp => seed_string(entry).is_some(),
        TotpSource::TotpSeed => {
            filled(entry, LEGACY_TOTP_SEED).is_some() && entry.field(LEGACY_TOTP_SETTINGS).is_none()
        }
    }
}

/// The kind of string that defines `entry`'s TOTP: the first that does, in KeePassXC's order.
pub(super) fn totp_source(entry: &Entry) -> Option<TotpSource> {
    TotpSource::IN_ORDER.into_iter().find(|source| defines(entry, *source))
}

/// Whether `entry` has a TOTP, as [`entry_totp`] would find it, without parsing its seed.
pub(super) fn has_totp(entry: &Entry) -> bool {
    totp_source(entry).is_some()
}

/// The TOTP generator of `entry`. `None` when it has none; the error is in `expected |
/// received` words, names the string it came from, and never holds the seed.
pub(super) fn entry_totp(entry: &Entry) -> Option<Result<Totp, String>> {
    Some(read(entry, totp_source(entry)?))
}

/// The string of `source`'s kind that holds the period of its generator.
fn period_string(source: TotpSource) -> &'static str {
    match source {
        TotpSource::TotpSettings => LEGACY_TOTP_SETTINGS,
        TotpSource::Otp => OTP_FIELD,
        TotpSource::TimeOtp => TIME_OTP_PERIOD,
        TotpSource::TotpSeed => LEGACY_TOTP_SEED,
    }
}

/// The generator of `entry`'s definition of `source`'s kind, which must have one. A period
/// KeePassXC would cut short is an error: another program would show another code.
fn read(entry: &Entry, source: TotpSource) -> Result<Totp, String> {
    let totp = read_definition(entry, source)?;
    match step_beyond_limit(&totp) {
        Some(detail) => {
            Err(format!("(entry \"{}\" {}): {detail}", name_of(entry), period_string(source)))
        }
        None => Ok(totp),
    }
}

fn read_definition(entry: &Entry, source: TotpSource) -> Result<Totp, String> {
    let fail = |field: &str, detail: &dyn std::fmt::Display| {
        format!("(entry \"{}\" {field}): {detail}", name_of(entry))
    };
    let parse = |field: &str, value: &str| Totp::parse(value).map_err(|error| fail(field, &error));
    let keeotp =
        |field: &str, value: &str| totp_of_keeotp(value).map_err(|error| fail(field, &error));
    match source {
        TotpSource::TotpSettings => {
            let settings = filled(entry, LEGACY_TOTP_SETTINGS).unwrap_or_default();
            if is_otpauth(settings) {
                parse(LEGACY_TOTP_SETTINGS, settings)
            } else if is_keeotp(settings) {
                keeotp(LEGACY_TOTP_SETTINGS, settings)
            } else {
                legacy(entry, filled(entry, LEGACY_TOTP_SEED).unwrap_or_default(), settings)
            }
        }
        TotpSource::Otp => {
            let value = filled(entry, OTP_FIELD).unwrap_or_default();
            if is_keeotp(value) { keeotp(OTP_FIELD, value) } else { parse(OTP_FIELD, value) }
        }
        TotpSource::TimeOtp => time_otp(entry),
        TotpSource::TotpSeed => {
            legacy(entry, filled(entry, LEGACY_TOTP_SEED).unwrap_or_default(), "")
        }
    }
}

/// The URI the parser reads for a generator whose parts a layout keeps apart. `digits` and
/// `period` are numbers, never text from a string of the entry, which could add parameters.
fn assembled(
    seed: &str,
    digits: impl std::fmt::Display,
    period: impl std::fmt::Display,
    algorithm: &str,
) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "otpauth://totp/entry?secret={seed}&digits={digits}&period={period}&algorithm={algorithm}"
    ))
}

/// KeePass 2's strings: the seed in the encoding it reads first (see [`super::time_otp`]), and
/// what differs from six digits every thirty seconds with SHA-1.
///
/// The hash is one of the three names KeePass 2 takes, spelled as it does. For any other,
/// KeePass 2 shows no code, so this is an error as well; KeePassXC, which reads an unknown
/// name in a URI or in `TimeOtp-Algorithm` as SHA-1, would show a code KeePass 2 does not.
fn time_otp(entry: &Entry) -> Result<Totp, String> {
    let name = name_of(entry);
    let Some((encoding, text)) = seed_string(entry) else {
        return Err(format!(
            "(entry \"{name}\" {TIME_OTP_SECRET_PREFIX}): expected a seed in one of the \
             TimeOtp-Secret strings | received: none"
        ));
    };
    let seed_field = encoding.string();
    let seed = seed_base32(encoding, text)
        .map_err(|detail| format!("(entry \"{name}\" {seed_field}): {detail}"))?;
    let algorithm = match filled(entry, TIME_OTP_ALGORITHM) {
        None | Some("HMAC-SHA-1") => "SHA1",
        Some("HMAC-SHA-256") => "SHA256",
        Some("HMAC-SHA-512") => "SHA512",
        Some(other) => {
            return Err(format!(
                "(entry \"{name}\" {TIME_OTP_ALGORITHM}): expected HMAC-SHA-1, HMAC-SHA-256 or \
                 HMAC-SHA-512, the only names KeePass 2 shows a code for | received: {other}"
            ));
        }
    };
    let digits = digits_of(filled(entry, TIME_OTP_LENGTH))
        .map_err(|detail| format!("(entry \"{name}\" {TIME_OTP_LENGTH}): {detail}"))?;
    let period = period_of(filled(entry, TIME_OTP_PERIOD));
    Totp::parse(&assembled(seed.as_str(), digits, period, algorithm))
        .map_err(|error| format!("(entry \"{name}\" {seed_field}): {error}"))
}

/// The older plugins' layout: the seed in base32, and `period;digits` or `period;S` (Steam)
/// in the settings, which are `30;6` when empty.
fn legacy(entry: &Entry, seed: &str, settings: &str) -> Result<Totp, String> {
    let name = name_of(entry);
    let field = if settings.is_empty() { LEGACY_TOTP_SEED } else { LEGACY_TOTP_SETTINGS };
    let parse = |value: &str| {
        Totp::parse(value).map_err(|error| format!("(entry \"{name}\" {field}): {error}"))
    };
    let settings = if settings.is_empty() { "30;6" } else { settings };
    // `period;S` is Steam's generator, as KeePassXC writes it: five characters, and the
    // period is not read.
    if settings.split_once(';').is_some_and(|(_, encoder)| encoder == "S") {
        return parse(&Zeroizing::new(format!("steam://{seed}")));
    }
    let numbers = settings.split_once(';').filter(|(period, digits)| {
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        is_number(period) && is_number(digits)
    });
    match numbers {
        Some((period, digits)) => parse(&assembled(seed, digits, period, "SHA1")),
        None => Err(format!(
            "(entry \"{name}\" {LEGACY_TOTP_SETTINGS}): expected period;digits, such as 30;6 | \
             received: {settings}"
        )),
    }
}

/// The TOTP value of a login as Bitwarden holds it, for an edit or a move to start from;
/// `None` when the entry has none, or it cannot be read.
///
/// An `otp` string in a form Bitwarden takes is the value as it is, as is an `otpauth://`
/// URI in `TOTP Settings`, so an edit that leaves it alone leaves the string as written.
/// What Bitwarden cannot read (the KeeOtp form, the parts kept in several strings) is the
/// `otpauth://` URI or `steam://` value that gives the same codes.
pub(super) fn login_totp_value(entry: &Entry) -> Option<Zeroizing<String>> {
    let source = totp_source(entry)?;
    if let Some(value) = verbatim_value(entry, source) {
        return Some(bitwarden_totp_of(value));
    }
    let generator = read(entry, source).ok()?;
    Some(bitwarden_value_of(&generator, &name_of(entry)))
}

/// The string of `source` that Bitwarden reads as it is, when it is one.
fn verbatim_value(entry: &Entry, source: TotpSource) -> Option<&str> {
    match source {
        TotpSource::Otp => filled(entry, OTP_FIELD).filter(|value| !is_keeotp(value)),
        TotpSource::TotpSettings => {
            filled(entry, LEGACY_TOTP_SETTINGS).filter(|value| is_otpauth(value))
        }
        TotpSource::TimeOtp | TotpSource::TotpSeed => None,
    }
}

/// The strings that make up the definition of `source`'s kind.
fn strings_of(entry: &Entry, source: TotpSource) -> Vec<&'static str> {
    match source {
        TotpSource::TotpSettings => {
            // The seed goes with settings that are not a URI or the KeeOtp form.
            let whole = filled(entry, LEGACY_TOTP_SETTINGS)
                .is_some_and(|value| is_otpauth(value) || is_keeotp(value));
            if whole {
                vec![LEGACY_TOTP_SETTINGS]
            } else {
                vec![LEGACY_TOTP_SETTINGS, LEGACY_TOTP_SEED]
            }
        }
        TotpSource::Otp => vec![OTP_FIELD],
        TotpSource::TimeOtp => {
            let mut strings = seed_strings(entry);
            strings.extend([TIME_OTP_ALGORITHM, TIME_OTP_LENGTH, TIME_OTP_PERIOD]);
            strings
        }
        TotpSource::TotpSeed => vec![LEGACY_TOTP_SEED],
    }
}

fn same_generator(first: &Totp, second: &Totp) -> bool {
    first.algorithm() == second.algorithm()
        && first.digits() == second.digits()
        && first.period() == second.period()
        && first.secret_base32().as_str() == second.secret_base32().as_str()
}

/// The TOTP strings of a login that a move carries: the ones [`login_totp_value`] stands
/// for. That is the winning definition's, and the definition of any other kind that gives
/// the same codes (same seed, hash, digits and period). A definition that differs, one that
/// cannot be read, and any other `TimeOtp-*` or `TOTP *` string are left out, so the move
/// that would lose them is refused by name.
pub(super) fn carried_strings(entry: &Entry) -> Vec<&'static str> {
    let Some(winner) = totp_source(entry) else { return Vec::new() };
    let reference = read(entry, winner).ok();
    let mut carried = Vec::new();
    // A value that is read as it is still cannot be written when its step is too long.
    let verbatim =
        verbatim_value(entry, winner).filter(|value| step_of_value_beyond_limit(value).is_none());
    if reference.is_some() || verbatim.is_some() {
        carried.extend(strings_of(entry, winner));
    }
    let Some(reference) = reference else { return carried };
    for other in TotpSource::IN_ORDER {
        if other != winner
            && defines(entry, other)
            && read(entry, other).is_ok_and(|generator| same_generator(&reference, &generator))
        {
            carried.extend(strings_of(entry, other));
        }
    }
    carried
}

/// The strings KeePass 2 reads for `totp`, when it can generate the same codes.
fn time_otp_strings(totp: &Totp) -> Option<[NewField; 4]> {
    let algorithm = match totp.algorithm() {
        TotpAlgorithm::Sha1 => "HMAC-SHA-1",
        TotpAlgorithm::Sha256 => "HMAC-SHA-256",
        TotpAlgorithm::Sha512 => "HMAC-SHA-512",
        TotpAlgorithm::Steam => return None,
    };
    if totp.digits() > MAX_DIGITS {
        return None;
    }
    let seed = totp.secret_base32();
    Some([
        NewField::new(TIME_OTP_SECRET_BASE32, seed.as_str()).protected(true),
        NewField::new(TIME_OTP_ALGORITHM, algorithm).protected(false),
        NewField::new(TIME_OTP_LENGTH, totp.digits().to_string()).protected(false),
        NewField::new(TIME_OTP_PERIOD, totp.period().to_string()).protected(false),
    ])
}

/// Adds to `edit` what leaves the TOTP `value` (already set in `otp`) as the entry's one
/// definition: see the module docs.
pub(super) fn keep_one_definition(entry: &Entry, value: &str, edit: &mut EntryEdit) {
    for key in [LEGACY_TOTP_SETTINGS, LEGACY_TOTP_SEED] {
        if entry.field(key).is_some() {
            edit.remove_fields.push(key.to_owned());
        }
    }
    let time_otp_keys =
        || entry.fields.iter().filter(|field| field.key.starts_with(TIME_OTP_PREFIX));
    if time_otp_keys().next().is_none() {
        return;
    }
    match Totp::parse(value).ok().as_ref().and_then(time_otp_strings) {
        Some(strings) => {
            // KeePass 2 reads the UTF-8 and hex seeds before the base32 one, so they would win
            // over the new seed; the base64 one goes too, to leave one encoding.
            for field in time_otp_keys() {
                if field.key.starts_with(TIME_OTP_SECRET_PREFIX)
                    && field.key != TIME_OTP_SECRET_BASE32
                {
                    edit.remove_fields.push(field.key.clone());
                }
            }
            edit.set_fields.extend(strings);
        }
        None => edit.remove_fields.extend(time_otp_keys().map(|field| field.key.clone())),
    }
}

/// Adds to `edit` the removal of every string of `entry`'s TOTP, `otp` included.
pub(super) fn remove_definitions(entry: &Entry, edit: &mut EntryEdit) {
    edit.remove_fields.push(OTP_FIELD.to_owned());
    edit.remove_fields.extend(
        entry
            .fields
            .iter()
            .filter(|field| is_totp_field(&field.key) && field.key != OTP_FIELD)
            .map(|field| field.key.clone()),
    );
}
