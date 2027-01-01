// SPDX-License-Identifier: GPL-3.0-or-later

//! The Application event log of Windows, written through `ReportEventW`.
//!
//! The source is not registered in the registry, which would take an administrator, so the
//! Event Viewer says it cannot find the description of the event and then shows the text
//! below it as "the following information". The text is all there is to the entry.

#![allow(unsafe_code)]

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};

use super::{Severity, SystemLog, SystemLogEntry};
use crate::win32::{last_error, wide};

/// The id of every entry: the audit log has one kind of event, told apart by its fields.
const EVENT_ID: u32 = 1000;

/// An event string may hold 31,839 characters. Fewer are kept, as a character can take two
/// code units.
const MAX_CHARACTERS: usize = 15_000;

/// An event source of the Application log.
#[derive(Debug)]
pub(super) struct EventLog {
    source: HANDLE,
}

// SAFETY: the handle is only passed to the event log functions, which accept it from any
// thread, and it is closed once, on drop.
unsafe impl Send for EventLog {}
// SAFETY: as above: `ReportEventW` calls on one source may overlap.
unsafe impl Sync for EventLog {}

impl EventLog {
    /// Opens the Application log as `source`.
    pub(super) fn register(source: &str) -> io::Result<Self> {
        let name = wide(source);
        // SAFETY: `name` is NUL-terminated and outlives the call; a null server name is
        // this computer.
        let handle = unsafe { RegisterEventSourceW(ptr::null(), name.as_ptr()) };
        if handle.is_null() {
            return Err(last_error("RegisterEventSourceW"));
        }
        Ok(Self { source: handle })
    }
}

impl Drop for EventLog {
    fn drop(&mut self) {
        // SAFETY: the handle came from `RegisterEventSourceW` and is closed once.
        unsafe { DeregisterEventSource(self.source) };
    }
}

/// The text of the event: the message, then each field on a line of its own.
fn text_of(entry: &SystemLogEntry<'_>) -> String {
    let mut text = entry.message.to_owned();
    for (name, value) in entry.fields {
        text.push('\n');
        text.push_str(name);
        text.push('=');
        text.push_str(value);
    }
    text.chars().take(MAX_CHARACTERS).collect()
}

impl SystemLog for EventLog {
    fn write(&self, entry: &SystemLogEntry<'_>) -> io::Result<()> {
        let event_type = match entry.severity {
            Severity::Info => EVENTLOG_INFORMATION_TYPE,
            Severity::Warning => EVENTLOG_WARNING_TYPE,
        };
        let text = wide(text_of(entry));
        let strings = [text.as_ptr()];
        // SAFETY: the source is open, `strings` holds one pointer to a NUL-terminated string
        // that outlives the call, and the other pointers may be null.
        let reported = unsafe {
            ReportEventW(
                self.source,
                event_type,
                0,
                EVENT_ID,
                ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                ptr::null(),
            )
        };
        if reported == 0 {
            return Err(last_error("ReportEventW"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_is_the_message_and_one_line_per_field() {
        let entry = SystemLogEntry {
            severity: Severity::Info,
            message: "sign allowed work",
            fields: &[("CHAVEIRO_ACTION", "sign"), ("CHAVEIRO_ENTRY_HASH", "ab12")],
        };
        assert_eq!(
            text_of(&entry),
            "sign allowed work\nCHAVEIRO_ACTION=sign\nCHAVEIRO_ENTRY_HASH=ab12"
        );
    }

    #[test]
    fn a_long_text_is_cut_to_what_an_event_string_holds() {
        let long = "é".repeat(MAX_CHARACTERS + 10);
        let entry = SystemLogEntry { severity: Severity::Info, message: &long, fields: &[] };
        let text = text_of(&entry);
        assert_eq!(text.chars().count(), MAX_CHARACTERS);
        assert!(wide(&text).len() <= 31_839, "(code units): expected at most 31839");
    }

    #[test]
    fn the_source_registers_without_an_administrator_key() {
        // Registering writes nothing; it only opens the log for this process.
        let log = EventLog::register("chaveiro-test").unwrap();
        drop(log);
    }

    /// Writes to the real Application log of the machine, so it only runs when asked:
    /// `cargo test -p chaveiro-platform event_log -- --ignored`, then look for the source
    /// `chaveiro-test` in the Event Viewer.
    #[test]
    #[ignore = "writes an entry to the machine's Application event log"]
    fn an_entry_is_written_to_the_application_log() {
        let log = EventLog::register("chaveiro-test").unwrap();
        log.write(&SystemLogEntry {
            severity: Severity::Warning,
            message: "sign refused test-key (origin-not-allowed)",
            fields: &[("CHAVEIRO_ENTRY_HASH", "00"), ("CHAVEIRO_ENTRY", "{\"test\":true}")],
        })
        .unwrap();
    }
}
