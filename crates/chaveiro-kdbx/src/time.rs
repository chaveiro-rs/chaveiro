// SPDX-License-Identifier: GPL-3.0-or-later

//! The two timestamp spellings of a KDBX document, as seconds since the Unix epoch.
//!
//! KDBX 4 writes the base64 of a little-endian `i64` count of seconds since
//! 0001-01-01T00:00:00Z. KDBX 3 writes ISO 8601 (`2024-05-06T07:08:09Z`); both are accepted
//! in either version, as KeePassXC does.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT;

/// Seconds from 0001-01-01 to 1970-01-01.
const EPOCH_OFFSET_SECONDS: i64 = 62_135_596_800;

// The format's clients keep times in .NET's `DateTime`, which ends with the year 9999.
const LAST_YEAR: i64 = 9999;
/// Seconds from 0001-01-01 to the last second of [`LAST_YEAR`].
const LAST_SECOND: i64 = 315_537_897_599;

/// Seconds since the Unix epoch for `text`, or `None` if it is neither spelling.
pub(crate) fn parse_time(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.contains('T') {
        parse_iso(text)
    } else {
        let mut raw = [0u8; 12];
        let length = STANDARD_PAD_INDIFFERENT.decode_slice(text.as_bytes(), &mut raw).ok()?;
        let seconds = i64::from_le_bytes(<[u8; 8]>::try_from(raw.get(..length)?).ok()?);
        (0..=LAST_SECOND).contains(&seconds).then(|| seconds - EPOCH_OFFSET_SECONDS)
    }
}

/// `YYYY-MM-DDThh:mm:ss`, an optional fraction and an optional `Z`.
fn parse_iso(text: &str) -> Option<i64> {
    let text = text.strip_suffix('Z').unwrap_or(text);
    let (date, time) = text.split_once('T')?;
    let mut date_parts = date.splitn(3, '-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let time = time.split_once('.').map_or(time, |(whole, _fraction)| whole);
    let mut time_parts = time.splitn(3, ':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=LAST_YEAR).contains(&year)
        || !(1..=days_in_month).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?.checked_add(hour * 3600 + minute * 60 + second)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days from 1970-01-01 to the given proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The KDBX 4 spelling of `unix` seconds.
pub(crate) fn format_binary(unix: i64) -> String {
    base64::engine::general_purpose::STANDARD
        .encode(unix.saturating_add(EPOCH_OFFSET_SECONDS).to_le_bytes())
}

/// The KDBX 3 spelling of `unix` seconds: `YYYY-MM-DDThh:mm:ssZ`, as KeePass writes it.
pub(crate) fn format_iso(unix: i64) -> String {
    let (year, month, day) = civil_from_days(unix.div_euclid(86_400));
    let seconds = unix.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

/// The proleptic Gregorian date `days` after 1970-01-01 (Howard Hinnant's
/// `civil_from_days`, the inverse of [`days_from_civil`]).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// How a document spells its times: the editor writes each time the way the file's version
/// does, because KeePass 2 reads only its version's spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeSpelling {
    /// KDBX 4: base64 of the seconds since year one.
    Binary,
    /// KDBX 3: ISO 8601 text.
    Iso,
}

impl TimeSpelling {
    /// The spelling of a file of `major` version.
    pub(crate) fn of_major_version(major: u16) -> Self {
        if major >= 4 { Self::Binary } else { Self::Iso }
    }

    /// `unix` seconds in this spelling.
    pub(crate) fn format(self, unix: i64) -> String {
        match self {
            Self::Binary => format_binary(unix),
            Self::Iso => format_iso(unix),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a year too large for the calendar arithmetic overflowed in it.
    #[test]
    fn iso_years_the_format_cannot_hold_are_none() {
        for bad in ["9223372036854775807-01-01T00:00:00Z", "10000-01-01T00:00:00Z"] {
            assert_eq!(parse_time(bad), None, "({bad:?}): expected a year from 1 to 9999");
        }
        assert_eq!(parse_time("9999-12-31T23:59:59Z"), Some(253_402_300_799));
        assert_eq!(parse_time("0001-01-01T00:00:00Z"), Some(-EPOCH_OFFSET_SECONDS));
    }

    /// Regression: only the upper end of each part was checked, so a negative one gave a
    /// wrong time, and a large negative hour overflowed.
    #[test]
    fn negative_parts_of_a_time_of_day_are_none() {
        for bad in [
            "2024-01-01T-9223372036854775808:00:00Z",
            "2024-01-01T-1:00:00Z",
            "2024-01-01T00:-1:00Z",
            "2024-01-01T00:00:-1Z",
        ] {
            assert_eq!(parse_time(bad), None, "({bad:?}): expected no negative part");
        }
    }

    /// Regression: a binary time outside those years was read, and was past what a
    /// `SystemTime` holds.
    #[test]
    fn binary_times_the_format_cannot_hold_are_none() {
        let binary =
            |seconds: i64| base64::engine::general_purpose::STANDARD.encode(seconds.to_le_bytes());
        let last = 315_537_897_599;
        for bad in [i64::MAX, last + 1, -1, i64::MIN] {
            assert_eq!(parse_time(&binary(bad)), None, "({bad} s): expected 0 to {last} s");
        }
        assert_eq!(parse_time(&binary(last)), parse_time("9999-12-31T23:59:59Z"));
        assert_eq!(parse_time(&binary(0)), parse_time("0001-01-01T00:00:00Z"));
    }

    #[test]
    fn iso_times_convert_to_unix_seconds() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(parse_time("2024-02-29T12:34:56Z"), Some(1_709_210_096));
        assert_eq!(parse_time("1969-12-31T23:59:59Z"), Some(-1));
        assert_eq!(parse_time("2021-06-07T08:09:10.987Z"), parse_time("2021-06-07T08:09:10Z"));
        assert_eq!(parse_time(" 2021-06-07T08:09:10 "), parse_time("2021-06-07T08:09:10Z"));
    }

    #[test]
    fn binary_times_count_from_year_one() {
        // 63_082_281_600 seconds from 0001-01-01 is 1970-01-01 + 946_684_800 s: 2000-01-01.
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(63_082_281_600i64.to_le_bytes());
        assert_eq!(parse_time(&encoded), Some(946_684_800));
        assert_eq!(parse_time(&format_binary(1_709_210_096)), Some(1_709_210_096));
        assert_eq!(parse_time(&format_binary(-5)), Some(-5));
    }

    #[test]
    fn iso_times_are_written_as_kdbx_3_spells_them_and_read_back() {
        assert_eq!(format_iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_iso(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(format_iso(-1), "1969-12-31T23:59:59Z");
        assert_eq!(format_iso(951_868_800), "2000-03-01T00:00:00Z");
        // Every day boundary over four centuries reads back to the same second.
        for unix in (-12_000_000_000i64..12_000_000_000).step_by(86_400 * 97 + 3_601) {
            assert_eq!(
                parse_time(&format_iso(unix)),
                Some(unix),
                "(ISO time of {unix}): expected it to read back | received: {}",
                format_iso(unix)
            );
        }
    }

    #[test]
    fn each_version_writes_its_own_spelling() {
        assert_eq!(TimeSpelling::of_major_version(4), TimeSpelling::Binary);
        assert_eq!(TimeSpelling::of_major_version(3), TimeSpelling::Iso);
        assert_eq!(TimeSpelling::Iso.format(0), "1970-01-01T00:00:00Z");
        assert_eq!(TimeSpelling::Binary.format(0), format_binary(0));
    }

    #[test]
    fn invalid_times_are_none() {
        for bad in [
            "",
            "now",
            "2024-13-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-04-31T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00Z",
            "0000-01-01T00:00:00Z",
            "AAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAA",
            "2024-01-01T00:00:xxZ",
        ] {
            assert_eq!(parse_time(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn leap_years_follow_the_gregorian_rule() {
        assert!(is_leap(2000) && is_leap(2024) && !is_leap(1900) && !is_leap(2023));
        assert!(parse_time("2000-02-29T00:00:00Z").is_some());
        assert!(parse_time("1900-02-29T00:00:00Z").is_none());
    }
}
