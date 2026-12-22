// SPDX-License-Identifier: GPL-3.0-or-later

//! A span of time in words, for the window and the command line.
//!
//! Each of them includes this file by path: the text goes through the catalog of the
//! program that compiles it, so it cannot live in a library crate.

use chaveiro_i18n::tr;

/// A span of time in at most two units: `45s`, `12m`, `3h 12m`, `2d 4h`; in Portuguese the
/// minutes read `min`.
#[must_use]
pub fn human_duration(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds % 86_400 / 3600, seconds % 3600 / 60);
    match (days, hours, minutes) {
        (0, 0, 0) => tr!("{seconds}s", seconds = seconds),
        (0, 0, minutes) => tr!("{minutes}m", minutes = minutes),
        (0, hours, 0) => tr!("{hours}h", hours = hours),
        (0, hours, minutes) => tr!("{hours}h {minutes}m", hours = hours, minutes = minutes),
        (days, 0, _) => tr!("{days}d", days = days),
        (days, hours, _) => tr!("{days}d {hours}h", days = days, hours = hours),
    }
}
