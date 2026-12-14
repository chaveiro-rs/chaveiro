// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's own log: what it started, what it could not do. Never a secret, and never
//! what the audit log is for.
//!
//! Lines go to standard error, which a systemd unit sends to the journal, and to a log
//! file when one is set, because a Windows process started at logon has no console.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use chaveiro_core::timestamp::rfc3339_utc;

/// A log file is started over once it is this large, keeping the previous one.
const MAX_LOG_BYTES: u64 = 1024 * 1024;

static LOG_FILE: Mutex<Option<File>> = Mutex::new(None);

/// Whether debug lines are written: off unless the environment asks for them.
static DEBUG: AtomicBool = AtomicBool::new(false);

/// The environment variable that turns debug lines on, with the value `debug`.
pub const LOG_LEVEL_VARIABLE: &str = "CHAVEIRO_LOG";

/// How much a line matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// What a developer measuring the daemon wants, such as how long a step took. Written
    /// only when [`LOG_LEVEL_VARIABLE`] is `debug`.
    Debug,
    /// Normal operation.
    Info,
    /// Something is off and the daemon carries on.
    Warning,
    /// Something the user asked for cannot be done.
    Error,
}

impl Level {
    const fn label(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warn",
            Self::Error => "error",
        }
    }
}

/// Also writes log lines to `path`, appending. A file over the size limit is first moved
/// aside to `<path>.old`, replacing the one from before.
pub fn log_to_file(path: &Path) -> std::io::Result<()> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    if fs::metadata(path).is_ok_and(|metadata| metadata.len() > MAX_LOG_BYTES) {
        let mut previous = path.as_os_str().to_owned();
        previous.push(".old");
        fs::rename(path, previous)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    *LOG_FILE.lock().unwrap_or_else(PoisonError::into_inner) = Some(file);
    Ok(())
}

/// Formats one line: timestamp, level, message, with line breaks in the message escaped so
/// a record is always one line.
fn format_line(time: SystemTime, level: Level, message: fmt::Arguments<'_>) -> String {
    let message = message.to_string().replace('\r', "\\r").replace('\n', "\\n");
    format!("{} {:<5} {message}\n", rfc3339_utc(time), level.label())
}

/// Turns debug lines on when `value`, the value of [`LOG_LEVEL_VARIABLE`], is `debug`.
pub fn set_level_from(value: Option<&str>) {
    DEBUG.store(value.is_some_and(|value| value.eq_ignore_ascii_case("debug")), Ordering::Relaxed);
}

/// Whether debug lines are written, so a caller can skip measuring what nobody reads.
pub fn debug_enabled() -> bool {
    DEBUG.load(Ordering::Relaxed)
}

/// Writes one log line.
pub fn log(level: Level, message: fmt::Arguments<'_>) {
    if level == Level::Debug && !debug_enabled() {
        return;
    }
    let line = format_line(SystemTime::now(), level, message);
    // Nowhere to report a failure to log; both writes are best effort.
    let _ = std::io::stderr().write_all(line.as_bytes());
    if let Some(file) = LOG_FILE.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
        let _ = file.write_all(line.as_bytes());
    }
}

/// Logs a measurement, when debug lines are on.
pub fn debug(message: fmt::Arguments<'_>) {
    log(Level::Debug, message);
}

/// Logs normal operation.
pub fn info(message: fmt::Arguments<'_>) {
    log(Level::Info, message);
}

/// Logs something that is off while the daemon carries on.
pub fn warning(message: fmt::Arguments<'_>) {
    log(Level::Warning, message);
}

/// Logs something that cannot be done.
pub fn error(message: fmt::Arguments<'_>) {
    log(Level::Error, message);
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn temporary_file(label: &str) -> std::path::PathBuf {
        std::env::temp_dir()
            .join(format!("chaveiro-agent-log-{label}-{}", std::process::id()))
            .join("agent.log")
    }

    #[test]
    fn line_has_time_level_and_a_single_line_message() {
        let time = UNIX_EPOCH + Duration::from_secs(1_796_663_354);
        let line = format_line(time, Level::Warning, format_args!("key {}:\nnot found", "work"));
        assert_eq!(line, "2026-12-07T17:09:14.000Z warn  key work:\\nnot found\n");
        assert!(format_line(time, Level::Info, format_args!("x")).contains(" info  x"));
        assert!(format_line(time, Level::Error, format_args!("x")).contains(" error x"));
        assert!(format_line(time, Level::Debug, format_args!("x")).contains(" debug x"));
    }

    #[test]
    fn debug_lines_are_on_only_when_the_environment_says_debug() {
        for (value, expected) in
            [(None, false), (Some("info"), false), (Some("debug"), true), (Some("DEBUG"), true)]
        {
            set_level_from(value);
            assert_eq!(
                debug_enabled(),
                expected,
                "({LOG_LEVEL_VARIABLE}={value:?}): expected debug lines {expected}"
            );
        }
        set_level_from(None);
    }

    #[test]
    fn lines_reach_the_log_file() {
        let path = temporary_file("write");
        log_to_file(&path).unwrap();
        info(format_args!("listening"));
        warning(format_args!("no session events"));
        error(format_args!("cannot bind"));
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "received: {text:?}");
        assert!(lines[0].ends_with(" info  listening"));
        assert!(lines[1].ends_with(" warn  no session events"));
        assert!(lines[2].ends_with(" error cannot bind"));
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn oversized_log_file_is_moved_aside() {
        let path = temporary_file("rotate");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![b'x'; usize::try_from(MAX_LOG_BYTES).unwrap() + 1]).unwrap();
        log_to_file(&path).unwrap();
        log(Level::Info, format_args!("fresh"));
        assert!(fs::read_to_string(&path).unwrap().ends_with(" info  fresh\n"));
        let old = path.with_extension("log.old");
        assert_eq!(fs::metadata(&old).unwrap().len(), MAX_LOG_BYTES + 1);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
