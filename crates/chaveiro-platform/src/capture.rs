// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether screenshots and screen sharing may capture the dialog and the window.
//!
//! The agent decides, from `[agent] allow_screen_capture`, and tells each dialog and window
//! it starts in [`SCREEN_CAPTURE_VARIABLE`]. The programs leave their windows out of
//! captures unless the variable says [`CAPTURE_ALLOWED`], so one started any other way,
//! or by an agent that predates the setting, is left out too.
//!
//! The exclusion itself is the toolkit's (winit's content protection):
//! `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on Windows, which Windows before 10
//! version 2004 applies as `WDA_MONITOR` (the window shows black in a capture), and
//! `NSWindow.sharingType = none` on macOS. X11 and Wayland have no such call.

use std::ffi::OsStr;

/// The variable the agent sets for each dialog and window it starts.
pub const SCREEN_CAPTURE_VARIABLE: &str = "CHAVEIRO_SCREEN_CAPTURE";

/// The value of [`SCREEN_CAPTURE_VARIABLE`] that lets captures show the window.
pub const CAPTURE_ALLOWED: &str = "allowed";

/// The value of [`SCREEN_CAPTURE_VARIABLE`] that keeps the window out of captures. Any value
/// but [`CAPTURE_ALLOWED`] does; the agent writes this one.
pub const CAPTURE_EXCLUDED: &str = "excluded";

/// The value of [`SCREEN_CAPTURE_VARIABLE`] for `allowed`.
#[must_use]
pub const fn variable_value(allowed: bool) -> &'static str {
    if allowed { CAPTURE_ALLOWED } else { CAPTURE_EXCLUDED }
}

/// Whether `value`, that of [`SCREEN_CAPTURE_VARIABLE`], lets captures show the window.
#[must_use]
pub fn allowed_by(value: Option<&OsStr>) -> bool {
    value.is_some_and(|value| value == CAPTURE_ALLOWED)
}

/// Whether this process may let captures show its windows, from its environment.
#[must_use]
pub fn screen_capture_allowed() -> bool {
    allowed_by(std::env::var_os(SCREEN_CAPTURE_VARIABLE).as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_allowed_value_lets_a_capture_show_the_window() {
        for (value, expected) in [
            (None, false),
            (Some("allowed"), true),
            (Some("excluded"), false),
            (Some("Allowed"), false),
            (Some(""), false),
            (Some("1"), false),
        ] {
            assert_eq!(
                allowed_by(value.map(OsStr::new)),
                expected,
                "({SCREEN_CAPTURE_VARIABLE}={value:?}): expected allowed = {expected}"
            );
        }
    }

    #[test]
    fn the_value_the_agent_writes_reads_back_as_the_setting() {
        for allowed in [false, true] {
            assert_eq!(
                allowed_by(Some(OsStr::new(variable_value(allowed)))),
                allowed,
                "(variable_value({allowed})): expected it to read back as {allowed}"
            );
        }
    }
}
