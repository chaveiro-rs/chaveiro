// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's own log: what it started, what it could not do. Never a secret, and never
//! what the audit log is for.
//!
//! Lines go to standard error, which a systemd unit sends to the journal, and to a log
//! file when one is set, because a Windows process started at logon has no console.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use chaveiro_core::timestamp::rfc3339_utc;

/// A log file is started over once it is this large, keeping the previous one.
const MAX_LOG_BYTES: u64 = 1024 * 1024;

#[cfg(not(test))]
static LOG_FILE: Mutex<Option<LogFile>> = Mutex::new(None);

// The tests of this crate share a process under `cargo test`: with one file for all, a test
// that reads its log would find the lines of the others, or lose its own to their file.
#[cfg(test)]
thread_local! {
    static LOG_FILE: Mutex<Option<LogFile>> = const { Mutex::new(None) };
}

/// Runs `work` on the log file: the one of the process, or in this crate's tests of the
/// thread.
fn with_log_file(work: impl FnOnce(&mut Option<LogFile>)) {
    let locked = |file: &Mutex<Option<LogFile>>| {
        work(&mut file.lock().unwrap_or_else(PoisonError::into_inner));
    };
    #[cfg(not(test))]
    locked(&LOG_FILE);
    #[cfg(test)]
    // A thread that is ending has no log file any more, and a line it still logs is not lost:
    // it went to standard error.
    let _ = LOG_FILE.try_with(locked);
}

/// The log file and how much it holds.
struct LogFile {
    path: PathBuf,
    file: File,
    bytes: u64,
}

impl LogFile {
    /// Opens `path` to append to. A file over the size limit is first moved aside to
    /// `<path>.old`, replacing the one from before. One that cannot be moved is written on,
    /// and counted from zero: trying again at the next line would fail for each line, and
    /// after as many bytes again is soon enough.
    fn open(path: &Path) -> std::io::Result<Self> {
        let over = fs::metadata(path).is_ok_and(|metadata| metadata.len() > MAX_LOG_BYTES);
        let mut previous = path.as_os_str().to_owned();
        previous.push(".old");
        let stays = over && fs::rename(path, previous).is_err();
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let bytes = if stays { 0 } else { file.metadata()?.len() };
        Ok(Self { path: path.to_owned(), file, bytes })
    }

    /// Appends `line`, starting the file over first when it is over the size limit.
    fn write(&mut self, line: &[u8]) {
        if self.bytes > MAX_LOG_BYTES {
            match Self::open(&self.path) {
                Ok(started_over) => *self = started_over,
                // The lines go on into the file there is, for as many bytes again.
                Err(_) => self.bytes = 0,
            }
        }
        // Nowhere to report a failure to log: best effort.
        if self.file.write_all(line).is_ok() {
            self.bytes += line.len() as u64;
        }
    }
}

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

/// Also writes log lines to `path`, appending. Each time the file is over the size limit it
/// is moved aside to `<path>.old`, replacing the one from before, and a new one started.
pub fn log_to_file(path: &Path) -> std::io::Result<()> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    let opened = LogFile::open(path)?;
    with_log_file(|log_file| *log_file = Some(opened));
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
    // Nowhere to report a failure to log: best effort.
    let _ = std::io::stderr().write_all(line.as_bytes());
    with_log_file(|log_file| {
        if let Some(file) = log_file {
            file.write(line.as_bytes());
        }
    });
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

    fn temporary_file(label: &str) -> PathBuf {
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
    fn the_log_of_a_test_holds_no_line_of_another_running_beside_it() {
        let path = temporary_file("own");
        log_to_file(&path).unwrap();
        let other = temporary_file("other");
        std::thread::scope(|scope| {
            scope.spawn(|| {
                info(format_args!("before its own file"));
                log_to_file(&other).unwrap();
                info(format_args!("in its own file"));
            });
        });
        info(format_args!("mine"));
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.lines().count() == 1 && text.ends_with(" info  mine\n"),
            "(log of this test): expected its one line | received: {text:?}"
        );
        for path in [path, other] {
            fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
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

    /// At a start too: the lines of a start are what explains it.
    #[test]
    fn an_oversized_log_file_that_cannot_be_moved_aside_is_written_on() {
        let path = temporary_file("stuck-start");
        fs::create_dir_all(path.with_extension("log.old").join("taken")).unwrap();
        fs::write(&path, vec![b'x'; usize::try_from(MAX_LOG_BYTES).unwrap() + 1]).unwrap();

        let opened = log_to_file(&path);

        assert!(opened.is_ok(), "(log file that stays): expected it open | received: {opened:?}");
        log(Level::Info, format_args!("started"));
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.ends_with(" info  started\n"), "received: {} bytes", text.len());
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// The agent runs for weeks: a fault it logs in a loop must not fill the disk.
    #[test]
    fn a_log_file_that_grows_past_the_limit_while_it_is_written_is_moved_aside() {
        let path = temporary_file("grow");
        log_to_file(&path).unwrap();
        let long = "x".repeat(usize::try_from(MAX_LOG_BYTES).unwrap());
        for message in [long.as_str(), "after the limit", "and again"] {
            log(Level::Info, format_args!("{message}"));
        }
        let text = fs::read_to_string(&path).unwrap();
        let messages: Vec<&str> =
            text.lines().filter_map(|line| Some(line.split_once(" info  ")?.1)).collect();
        assert_eq!(
            messages.iter().map(|message| &message[..message.len().min(20)]).collect::<Vec<_>>(),
            ["after the limit", "and again"],
            "(log file past its limit): expected only the lines after it"
        );
        let old = fs::read_to_string(path.with_extension("log.old")).unwrap();
        assert!(
            old.ends_with(&format!("{long}\n")),
            "(moved file): expected the long line | received: {} bytes",
            old.len()
        );
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_log_file_that_cannot_be_moved_aside_is_still_written() {
        let path = temporary_file("stuck");
        // A directory with something in it where the old file goes: no rename replaces it.
        fs::create_dir_all(path.with_extension("log.old").join("taken")).unwrap();
        log_to_file(&path).unwrap();
        log(Level::Info, format_args!("{}", "x".repeat(usize::try_from(MAX_LOG_BYTES).unwrap())));
        log(Level::Info, format_args!("after the limit"));
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.ends_with(" info  after the limit\n"),
            "(log file that stays): expected the last line in it | received: {} bytes",
            text.len()
        );

        // Nothing is in the way any more, and the next try still waits for as much again.
        fs::remove_dir_all(path.with_extension("log.old")).unwrap();
        log(Level::Info, format_args!("no try yet"));
        let moved = || path.with_extension("log.old").exists();
        assert!(!moved(), "(next line after a failed move): expected no other try yet");
        log(Level::Info, format_args!("{}", "x".repeat(usize::try_from(MAX_LOG_BYTES).unwrap())));
        log(Level::Info, format_args!("after as much again"));
        assert!(moved(), "(as many bytes again): expected the file moved aside");
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
