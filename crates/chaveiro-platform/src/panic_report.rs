// SPDX-License-Identifier: GPL-3.0-or-later

//! What a panic writes to standard error.
//!
//! The default panic hook prints the panic's message, and the message of an `unwrap` on an
//! error or of an `assert_eq!` holds the values the program was working on: request data,
//! a field of the vault, a path. The agent's standard error goes to the service manager's
//! log (the journal, launchd's log file), which keeps it. [`install`] replaces the hook: a
//! release build writes the thread, the file and line, and a fixed text; a debug build
//! writes the message too. Every program calls it first thing in `main`.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::fmt::Write as _;
use std::io::Write as _;
use std::panic::{self, Location};

/// How much a panic report says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanicDetail {
    /// Where it happened and a fixed text: what a release build writes.
    LocationOnly,
    /// Where it happened and the message: what a debug build writes.
    WithMessage,
}

impl PanicDetail {
    /// What this build writes: the message only with debug assertions on.
    #[must_use]
    pub const fn of_this_build() -> Self {
        if cfg!(debug_assertions) { Self::WithMessage } else { Self::LocationOnly }
    }
}

/// What a release build writes in place of the panic's message.
pub const MESSAGE_LEFT_OUT: &str =
    "the message is left out of release builds, as it may hold secrets";

/// Replaces the panic hook with one that writes [`panic_report`] for this build. Call it
/// before anything else in `main`: a panic before it prints the message.
pub fn install() {
    let detail = PanicDetail::of_this_build();
    panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let mut report =
            panic_report(thread.name(), info.location(), info.payload_as_str(), detail);
        // A debug build follows `RUST_BACKTRACE` as the default hook does. A release build
        // has no symbols to show.
        if detail == PanicDetail::WithMessage {
            let backtrace = Backtrace::capture();
            if backtrace.status() == BacktraceStatus::Captured {
                let _ = writeln!(report, "stack backtrace:\n{backtrace}");
            }
        }
        // A closed standard error leaves nothing to do; panicking here would abort.
        let _ = std::io::stderr().lock().write_all(report.as_bytes());
    }));
}

/// The text a panic writes: `thread 'main' panicked at src/x.rs:1:2:`, then the message
/// under [`PanicDetail::WithMessage`] or [`MESSAGE_LEFT_OUT`] otherwise. `message` is the
/// payload when it is text; a panic with another payload has none.
#[must_use]
pub fn panic_report(
    thread: Option<&str>,
    location: Option<&Location<'_>>,
    message: Option<&str>,
    detail: PanicDetail,
) -> String {
    let thread = thread.unwrap_or("<unnamed>");
    let place = location.map_or_else(
        || "an unknown place".to_owned(),
        |location| format!("{}:{}:{}", location.file(), location.line(), location.column()),
    );
    match detail {
        PanicDetail::LocationOnly => {
            format!("thread '{thread}' panicked at {place}: {MESSAGE_LEFT_OUT}\n")
        }
        PanicDetail::WithMessage => format!(
            "thread '{thread}' panicked at {place}:\n{}\n",
            message.unwrap_or("a payload that is not text")
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    /// Set in the environment of the child of
    /// [`a_panicking_child_reports_what_its_build_allows`]: the child panics only then.
    const PANIC_CHILD_ENV: &str = "CHAVEIRO_TEST_PANIC_CHILD";
    /// The value the child's panic carries, which a release build must not print.
    const KNOWN_VALUE: &str = "hunter2-in-a-panic-message";
    /// What the child prints on standard output before it panics: where it will.
    const EXPECTED_AT: &str = "panic expected at ";

    #[test]
    fn a_release_report_names_the_place_and_leaves_the_message_out() {
        let here = Location::caller();
        let report =
            panic_report(Some("main"), Some(here), Some(KNOWN_VALUE), PanicDetail::LocationOnly);
        let expected = format!(
            "thread 'main' panicked at {}:{}:{}: {MESSAGE_LEFT_OUT}\n",
            here.file(),
            here.line(),
            here.column()
        );
        assert_eq!(report, expected, "(release report): expected the place and the fixed text");
    }

    #[test]
    fn a_debug_report_names_the_place_and_the_message() {
        let here = Location::caller();
        let report = panic_report(None, Some(here), Some(KNOWN_VALUE), PanicDetail::WithMessage);
        let expected = format!(
            "thread '<unnamed>' panicked at {}:{}:{}:\n{KNOWN_VALUE}\n",
            here.file(),
            here.line(),
            here.column()
        );
        assert_eq!(report, expected, "(debug report): expected the place and the message");
        let no_text = panic_report(Some("worker"), None, None, PanicDetail::WithMessage);
        assert_eq!(
            no_text,
            "thread 'worker' panicked at an unknown place:\na payload that is not text\n"
        );
    }

    #[test]
    fn this_build_selects_its_detail_by_debug_assertions() {
        let expected = if cfg!(debug_assertions) {
            PanicDetail::WithMessage
        } else {
            PanicDetail::LocationOnly
        };
        assert_eq!(PanicDetail::of_this_build(), expected);
    }

    /// The child: installs the hook and panics with [`KNOWN_VALUE`] in the message. Does
    /// nothing unless [`PANIC_CHILD_ENV`] is set, so that a plain test run passes it.
    #[test]
    fn panicking_child() {
        if std::env::var_os(PANIC_CHILD_ENV).is_none() {
            return;
        }
        install();
        println!("{EXPECTED_AT}{}:{}", file!(), line!() + 1);
        panic!("the request held {KNOWN_VALUE}");
    }

    /// Runs this test binary again as [`panicking_child`]. CI runs the tests in a debug and
    /// in a release build, so each build checks its own behaviour here.
    #[test]
    fn a_panicking_child_reports_what_its_build_allows() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["panic_report::tests::panicking_child", "--exact", "--nocapture"])
            .env(PANIC_CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(!child.status.success(), "(child): expected a failure | received: {stdout}");
        let place =
            stdout.lines().find_map(|line| line.strip_prefix(EXPECTED_AT)).unwrap_or_else(|| {
                panic!("(child stdout): expected {EXPECTED_AT:?} | received: {stdout}")
            });
        assert!(
            stderr.contains(&format!("panicked at {place}:")),
            "(child stderr): expected the place {place} | received: {stderr}"
        );
        let shows_value = stderr.contains(KNOWN_VALUE);
        if cfg!(debug_assertions) {
            assert!(
                shows_value,
                "(debug child stderr): expected {KNOWN_VALUE:?} | received: {stderr}"
            );
        } else {
            assert!(
                !shows_value && stderr.contains(MESSAGE_LEFT_OUT),
                "(release child stderr): expected the fixed text and no {KNOWN_VALUE:?} | received: {stderr}"
            );
        }
    }
}
