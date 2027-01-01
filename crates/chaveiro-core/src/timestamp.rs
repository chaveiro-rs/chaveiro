// SPDX-License-Identifier: GPL-3.0-or-later

//! Timestamps for the audit log and the daemon's own log: the daemon writes them with
//! [`rfc3339_utc`], and a client that shows the log reads them back with [`parse_rfc3339_utc`].

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Formats `time` as RFC 3339 in UTC with milliseconds: `2026-12-07T17:09:14.123Z`.
///
/// A time before 1970 is written as the epoch; the daemon never produces one.
#[must_use]
pub fn rfc3339_utc(time: SystemTime) -> String {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let seconds = since_epoch.as_secs();
    let (year, month, day) = civil_from_days((seconds / 86_400).cast_signed());
    let second_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60,
        since_epoch.subsec_millis()
    )
}

/// Reads what [`rfc3339_utc`] writes: `2026-12-07T17:09:14.123Z`, with or without the
/// fraction. Anything of another shape, such as an offset instead of `Z`, a date that does
/// not exist or a time before 1970, is `None`.
#[must_use]
pub fn parse_rfc3339_utc(text: &str) -> Option<SystemTime> {
    let bytes = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<u64> {
        let part = bytes.get(range)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        part.iter().try_fold(0_u64, |number, digit| Some(number * 10 + u64::from(digit - b'0')))
    };
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if !separators.iter().all(|&(at, separator)| bytes.get(at) == Some(&separator)) {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // An optional `.fff`, then the `Z` that says UTC. Digits past the milliseconds are
    // read and dropped.
    let rest = text.get(19..)?;
    let fraction = rest.strip_suffix('Z')?;
    let milliseconds = match fraction.strip_prefix('.') {
        None if fraction.is_empty() => 0,
        Some(fraction_digits)
            if !fraction_digits.is_empty()
                && fraction_digits.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            let padded = format!("{fraction_digits:0<3}");
            padded.get(..3)?.parse::<u64>().ok()?
        }
        _ => return None,
    };
    // Never negative: the year is 1970 or later.
    let days = days_from_civil(year.cast_signed(), month.cast_signed(), day.cast_signed());
    let seconds = days.cast_unsigned() * 86_400 + hour * 3_600 + minute * 60 + second;
    Some(UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_millis(milliseconds))
}

/// `unix_seconds` as a UTC clock reads it, for people: `2026-12-07 17:09:14 UTC`.
#[must_use]
pub fn utc_time_words(unix_seconds: u64) -> String {
    format!("{} UTC", wall_clock(unix_seconds))
}

/// `unix_seconds` as a clock `offset_seconds` east of UTC reads it, then that offset:
/// `2026-12-07 14:09:14 UTC-03:00`. The offset is written even when it is zero, so a local
/// time never reads as UTC by accident.
#[must_use]
pub fn local_time_words(unix_seconds: u64, offset_seconds: i32) -> String {
    let local = unix_seconds.saturating_add_signed(i64::from(offset_seconds));
    let sign = if offset_seconds < 0 { '-' } else { '+' };
    let magnitude = offset_seconds.unsigned_abs();
    format!("{} UTC{sign}{:02}:{:02}", wall_clock(local), magnitude / 3600, magnitude % 3600 / 60)
}

/// `2026-12-07 17:09:14`, with no zone.
fn wall_clock(seconds: u64) -> String {
    let (year, month, day) = civil_from_days((seconds / 86_400).cast_signed());
    let second_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60
    )
}

/// How many days `month` (1 to 12, which the caller has checked) has in `year` of the
/// Gregorian calendar.
#[must_use]
pub fn days_in_month(year: u64, month: u64) -> u64 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar, negative before it:
/// the inverse of [`civil_from_days`].
///
/// This is the `days_from_civil` algorithm by Howard Hinnant
/// (<https://howardhinnant.github.io/date_algorithms.html>).
#[must_use]
pub const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Years count from March, so the leap day is the last day of the year.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_from_march = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The proleptic Gregorian date (year, month, day) `days` after 1970-01-01, or before it
/// when negative.
///
/// This is the `civil_from_days` algorithm by Howard Hinnant: it works in 400-year eras
/// that start on March 1st, so the leap day falls at the end.
#[must_use]
pub const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 { month_from_march + 3 } else { month_from_march - 9 };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64, milliseconds: u64) -> String {
        rfc3339_utc(UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_millis(milliseconds))
    }

    #[test]
    fn formats_known_instants() {
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400, 0), "2000-02-29T00:00:00.000Z");
        assert_eq!(at(951_868_799, 999), "2000-02-29T23:59:59.999Z");
        assert_eq!(at(1_796_663_354, 123), "2026-12-07T17:09:14.123Z");
        // 2100 is not a leap year.
        assert_eq!(at(4_107_542_400, 0), "2100-03-01T00:00:00.000Z");
        assert_eq!(at(4_107_456_000, 0), "2100-02-28T00:00:00.000Z");
    }

    #[test]
    fn days_and_dates_convert_on_both_sides_of_the_epoch() {
        for (days, date) in [
            (0, (1970, 1, 1)),
            (-1, (1969, 12, 31)),
            (11_016, (2000, 2, 29)),
            (-25_509, (1900, 2, 28)),
            (-25_508, (1900, 3, 1)),
            (-719_162, (1, 1, 1)),
        ] {
            let (year, month, day) = date;
            assert_eq!(civil_from_days(days), date, "(date of day {days})");
            assert_eq!(days_from_civil(year, month, day), days, "(day of date {date:?})");
        }
    }

    #[test]
    fn year_boundaries_roll_over() {
        assert_eq!(at(1_798_761_599, 0), "2026-12-31T23:59:59.000Z");
        assert_eq!(at(1_798_761_600, 0), "2027-01-01T00:00:00.000Z");
    }

    #[test]
    fn time_before_the_epoch_is_written_as_the_epoch() {
        let before = UNIX_EPOCH - Duration::from_secs(10);
        assert_eq!(rfc3339_utc(before), "1970-01-01T00:00:00.000Z");
    }

    fn parsed(text: &str) -> Option<u64> {
        parse_rfc3339_utc(text)
            .map(|time| time.duration_since(UNIX_EPOCH).unwrap().as_millis() as u64)
    }

    #[test]
    fn parsing_reads_back_what_formatting_writes() {
        for (seconds, milliseconds) in [
            (0, 0),
            (951_782_400, 0),
            (951_868_799, 999),
            (1_796_663_354, 123),
            (4_107_456_000, 0),
            (4_107_542_400, 7),
            (1_798_761_599, 500),
        ] {
            let text = at(seconds, milliseconds);
            assert_eq!(parsed(&text), Some(seconds * 1000 + milliseconds), "(timestamp) {text}");
        }
    }

    #[test]
    fn parsing_accepts_a_missing_or_longer_fraction() {
        assert_eq!(parsed("2026-12-07T17:09:14Z"), Some(1_796_663_354_000));
        assert_eq!(parsed("2026-12-07T17:09:14.5Z"), Some(1_796_663_354_500));
        assert_eq!(parsed("2026-12-07T17:09:14.123456Z"), Some(1_796_663_354_123));
    }

    #[test]
    fn parsing_refuses_what_is_not_a_utc_timestamp() {
        for text in [
            "",
            "yesterday",
            "2026-12-07",
            "2026-12-07 17:09:14.123Z",
            "2026-12-07T17:09:14.123",
            "2026-12-07T17:09:14.123+02:00",
            "2026-12-07T17:09:14.Z",
            "2026-13-07T17:09:14.123Z",
            "2026-02-29T17:09:14.123Z",
            "2026-12-32T17:09:14.123Z",
            "2026-12-07T24:09:14.123Z",
            "1969-12-31T23:59:59.000Z",
            "2026-12-07T17:09:14.123Zjunk",
            "20x6-12-07T17:09:14.123Z",
        ] {
            assert_eq!(parsed(text), None, "(timestamp) expected a refusal | received: {text:?}");
        }
        // 2028 is a leap year: its 29th of February exists.
        assert!(parsed("2028-02-29T00:00:00.000Z").is_some());
    }

    #[test]
    fn utc_words_read_the_utc_clock() {
        assert_eq!(utc_time_words(1_796_663_354), "2026-12-07 17:09:14 UTC");
        assert_eq!(utc_time_words(0), "1970-01-01 00:00:00 UTC");
    }

    #[test]
    fn local_words_move_the_clock_by_the_offset_and_name_it() {
        let then = 1_796_663_354; // 2026-12-07 17:09:14 UTC
        for (offset, words) in [
            (-10_800, "2026-12-07 14:09:14 UTC-03:00"),
            (0, "2026-12-07 17:09:14 UTC+00:00"),
            (3_600, "2026-12-07 18:09:14 UTC+01:00"),
            (19_800, "2026-12-07 22:39:14 UTC+05:30"),
            // Past midnight: the date moves too.
            (31_500, "2026-12-08 01:54:14 UTC+08:45"),
            (-12 * 3600 - 2 * 3600, "2026-12-07 03:09:14 UTC-14:00"),
        ] {
            assert_eq!(
                local_time_words(then, offset),
                words,
                "(local time at offset {offset}): expected {words}"
            );
        }
    }

    #[test]
    fn local_words_before_the_epoch_stop_at_the_epoch() {
        assert_eq!(local_time_words(0, -3_600), "1970-01-01 00:00:00 UTC-01:00");
    }

    #[test]
    fn timestamps_sort_as_text_in_time_order() {
        let stamps: Vec<String> =
            [1, 59, 60, 3_599, 86_400, 31_536_000].iter().map(|&s| at(s, 0)).collect();
        let mut sorted = stamps.clone();
        sorted.sort();
        assert_eq!(stamps, sorted);
    }
}
