// SPDX-License-Identifier: GPL-3.0-or-later

//! The audit log on disk: one JSON object per line, appended, rotated by size.
//!
//! Each line ends in a `prev` field with the hash of the line before it, and
//! [`AuditLog::verify_chain`] reads the chain back.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use chaveiro_core::audit::{
    AuditAction, AuditChainBreak, AuditChainProblem, AuditEvent, AuditOutcome, AuditRecord,
    AuditSink,
};
use chaveiro_core::timestamp::rfc3339_utc;
use chaveiro_platform::system_log::{Severity, SystemLog, SystemLogEntry};
use serde::Serialize;

use crate::audit_chain::{ChainChecker, GENESIS, line_hash};
use crate::daemon::vault_command;
use crate::diagnostics;

/// How much audit history is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLimits {
    /// The log is rotated before it grows past this size.
    pub max_file_bytes: u64,
    /// How many rotated files are kept beside the current one.
    pub rotated_files: u32,
    /// Rotated files older than this are deleted.
    pub max_age: Duration,
}

impl Default for AuditLimits {
    /// 10 MiB per file, four rotated files, 90 days.
    fn default() -> Self {
        Self {
            max_file_bytes: 10 * 1024 * 1024,
            rotated_files: 4,
            max_age: Duration::from_secs(90 * 24 * 3600),
        }
    }
}

struct OpenLog {
    file: File,
    /// A second handle on the same file, to cut it with: an append-only handle may not
    /// truncate on Windows, and by now the path may lead to another file.
    cutter: File,
    /// The hash of the line written last, which the next line carries as `prev`. Kept in
    /// memory, not read back from the file: a line cut off the end of the file by someone
    /// else then shows at the next one the agent writes.
    head: String,
}

/// A record as written: the record and the hash of the line before it.
#[derive(Serialize)]
struct ChainedRecord<'a> {
    #[serde(flatten)]
    record: &'a AuditRecord,
    prev: &'a str,
}

/// Called after each record is written, to say that the log grew.
type AppendListener = Box<dyn Fn() + Send + Sync>;

/// The audit log file.
pub struct AuditLog {
    path: PathBuf,
    limits: AuditLimits,
    open: Mutex<OpenLog>,
    /// Set once, by whoever tells clients that the log grew.
    on_append: OnceLock<AppendListener>,
    /// Where each line is copied to as it is written, out of reach of the user's programs.
    mirror: Option<Box<dyn SystemLog>>,
    /// The last copy failed. A system log that stays down is reported once, not at every
    /// record.
    mirror_failing: AtomicBool,
    /// The last rotation failed, and is likewise reported once.
    rotation_failing: AtomicBool,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("path", &self.path)
            .field("limits", &self.limits)
            .field("mirror", &self.mirror.is_some())
            .finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Opens the log at `path` for appending, creating it and its directory, readable by
    /// the user only. Nothing is copied to the system log.
    pub fn open(path: &Path, limits: AuditLimits) -> io::Result<Self> {
        Self::open_mirrored(path, limits, None)
    }

    /// Like [`AuditLog::open`], copying every line written to `mirror`, if there is one.
    pub fn open_mirrored(
        path: &Path,
        limits: AuditLimits,
        mirror: Option<Box<dyn SystemLog>>,
    ) -> io::Result<Self> {
        if let Some(directory) = path.parent() {
            create_private_directory(directory)?;
        }
        let (mut file, cutter) = open_handles(path)?;
        // A crash can leave the last line without its end. Without one here, the next record
        // would be glued to it and neither would read.
        if !ends_in_line_end(path)? {
            file.write_all(b"\n")?;
        }
        let mut log = Self {
            path: path.to_owned(),
            limits,
            open: Mutex::new(OpenLog { file, cutter, head: GENESIS.to_owned() }),
            on_append: OnceLock::new(),
            mirror,
            mirror_failing: AtomicBool::new(false),
            rotation_failing: AtomicBool::new(false),
        };
        log.delete_expired(SystemTime::now());
        let head = log.head_on_disk()?;
        log.open.get_mut().unwrap_or_else(PoisonError::into_inner).head = head;
        Ok(log)
    }

    /// The hash of the newest line in the files, [`GENESIS`] for a log with none: where the
    /// chain goes on after the agent starts.
    fn head_on_disk(&self) -> io::Result<String> {
        let files = std::iter::once(self.path.clone())
            .chain((1..=self.limits.rotated_files).map(|index| self.rotated_path(index)));
        for path in files {
            let mut file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if let Some(line) = last_lines(&mut file, 1)?.first() {
                return Ok(line_hash(line));
            }
        }
        Ok(GENESIS.to_owned())
    }

    /// Calls `listener` after every record written from now on, on the thread that wrote
    /// it. It must not block, and it runs with the log unlocked, so it may read the log.
    /// Only the first listener is kept: there is one daemon to tell.
    pub fn on_append(&self, listener: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_append.set(Box::new(listener));
    }

    /// Appends `event`, stamped with `time`. The system log gets its copy even when the file
    /// does not take the line, and a log that cannot be rotated grows past its limit: a
    /// record is worth more than the size of the file.
    pub fn append(&self, event: &AuditEvent, time: SystemTime) -> io::Result<()> {
        let record = AuditRecord { time: rfc3339_utc(time), event: event.clone() };

        {
            let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
            let mut line = serde_json::to_vec(&ChainedRecord { record: &record, prev: &open.head })
                .map_err(io::Error::other)?;
            // The hash is of the line without its end, which is what a reader splits on.
            let hash = line_hash(&line);
            line.push(b'\n');
            self.rotate_if_full(&mut open, line.len() as u64, time);
            let OpenLog { file, cutter, .. } = &mut *open;
            let written = write_whole(file, cutter, &line);
            if written.is_ok() {
                open.head.clone_from(&hash);
            }
            // Under the lock, so the system log hears the lines in the order the file does.
            let json = line.strip_suffix(b"\n").unwrap_or(&line);
            self.copy_to_system_log(event, &hash, &String::from_utf8_lossy(json));
            written?;
        }
        // After the lock, so a listener that reads the log back does not wait for itself.
        if let Some(listener) = self.on_append.get() {
            listener();
        }
        Ok(())
    }

    /// Copies the line of `event`, whose hash is `hash`, to the system log. The copy is best
    /// effort: a system log that is down must not stop a signature.
    fn copy_to_system_log(&self, event: &AuditEvent, hash: &str, json: &str) {
        let Some(mirror) = &self.mirror else { return };
        let message = system_log_message(event);
        let fields = [
            ("CHAVEIRO_ACTION", event.action.as_str()),
            ("CHAVEIRO_OUTCOME", event.outcome.as_str()),
            ("CHAVEIRO_ENTRY_HASH", hash),
            ("CHAVEIRO_ENTRY", json),
        ];
        let severity = match event.outcome {
            AuditOutcome::Allowed => Severity::Info,
            AuditOutcome::Denied
            | AuditOutcome::Refused
            | AuditOutcome::Failed
            | AuditOutcome::Unknown => Severity::Warning,
        };
        match mirror.write(&SystemLogEntry { severity, message: &message, fields: &fields }) {
            Ok(()) => self.mirror_failing.store(false, Ordering::Relaxed),
            Err(error) => {
                if !self.mirror_failing.swap(true, Ordering::Relaxed) {
                    diagnostics::warning(format_args!(
                        "audit entry not copied to the system log (later ones are not \
                         reported until one is): {error}"
                    ));
                }
            }
        }
    }

    fn rotated_path(&self, index: u32) -> PathBuf {
        let mut name = OsString::from(self.path.as_os_str());
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }

    /// Starts a new file when a line of `length` bytes would not fit in the current one. A
    /// failure is reported once, and the record goes into the current file.
    fn rotate_if_full(&self, open: &mut OpenLog, length: u64, now: SystemTime) {
        let size = open.file.metadata().map_or(0, |metadata| metadata.len());
        if size == 0 || size + length <= self.limits.max_file_bytes {
            return;
        }
        match self.rotate(open, now) {
            Ok(()) => self.rotation_failing.store(false, Ordering::Relaxed),
            Err(error) => {
                if !self.rotation_failing.swap(true, Ordering::Relaxed) {
                    diagnostics::warning(format_args!(
                        "{} not rotated, and growing past its limit until it is: {error}",
                        self.path.display()
                    ));
                }
            }
        }
    }

    /// Shifts `audit.jsonl.N` to `N+1`, dropping the oldest, and starts a new file.
    ///
    /// Each record tries again after a failure, so a try must not cost history: the files
    /// move up only as far as the first free place, and the place an earlier try freed is
    /// still free at the next one.
    fn rotate(&self, open: &mut OpenLog, now: SystemTime) -> io::Result<()> {
        if self.limits.rotated_files == 0 {
            // Nothing is kept: start over in place.
            open.cutter.set_len(0)?;
        } else if fs::symlink_metadata(&self.path).is_ok() {
            // Without a current file there is nothing to make room for: someone deleted it,
            // or the last try moved it and could not open the new one.
            let oldest = self.limits.rotated_files;
            let free = (1..=oldest).find(|&index| {
                fs::symlink_metadata(self.rotated_path(index))
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            });
            if free.is_none() {
                fs::remove_file(self.rotated_path(oldest))?;
            }
            for index in (1..free.unwrap_or(oldest)).rev() {
                fs::rename(self.rotated_path(index), self.rotated_path(index + 1))?;
            }
            fs::rename(&self.path, self.rotated_path(1))?;
        }
        (open.file, open.cutter) = open_handles(&self.path)?;
        self.delete_expired(now);
        Ok(())
    }

    /// Deletes rotated files last written longer ago than the limit.
    fn delete_expired(&self, now: SystemTime) {
        for index in 1..=self.limits.rotated_files {
            let path = self.rotated_path(index);
            let expired = fs::metadata(&path).and_then(|metadata| metadata.modified()).is_ok_and(
                |modified| now.duration_since(modified).is_ok_and(|age| age > self.limits.max_age),
            );
            if expired {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// The last `limit` records, oldest first, reading rotated files as needed. Lines
    /// that do not parse are skipped: a log cut short by a crash still reads.
    pub fn recent(&self, limit: usize) -> io::Result<Vec<AuditRecord>> {
        // A client that follows the log asks again after every record, and signatures wait
        // for the lock: take every line for a record while reading, and parse afterwards.
        let mut tails: Vec<Vec<Vec<u8>>> = Vec::new();
        self.read_tails(limit, |file, wanted| {
            let lines = last_lines(file, wanted)?;
            let count = lines.len();
            tails.push(lines);
            Ok(count)
        })?;
        let lines: usize = tails.iter().map(Vec::len).sum();
        let mut newest_first: Vec<Vec<AuditRecord>> =
            tails.iter().map(|tail| records_of(tail)).collect();
        if newest_first.iter().map(Vec::len).sum::<usize>() < lines {
            // A line that is no record leaves room for one more, so a damaged log is read
            // again, counting records: further back in the same file, then in older ones.
            newest_first.clear();
            self.read_tails(limit, |file, wanted| {
                let mut asked = wanted;
                loop {
                    let lines = last_lines(file, asked)?;
                    let records = records_of(&lines);
                    if records.len() >= wanted || lines.len() < asked {
                        let count = records.len();
                        newest_first.push(records);
                        return Ok(count);
                    }
                    asked = asked.saturating_mul(2);
                }
            })?;
        }
        let mut records: Vec<AuditRecord> = newest_first.into_iter().rev().flatten().collect();
        let excess = records.len().saturating_sub(limit);
        records.drain(..excess);
        Ok(records)
    }

    /// Hands `keep` the current file and then each older one, with how many are still
    /// wanted, until the counts it returns reach `limit`.
    fn read_tails(
        &self,
        limit: usize,
        mut keep: impl FnMut(&mut File, usize) -> io::Result<usize>,
    ) -> io::Result<()> {
        // Keep new records out while reading, so a rotation cannot move a file mid-read.
        let _open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let mut count = 0;
        let files = std::iter::once(self.path.clone())
            .chain((1..=self.limits.rotated_files).map(|index| self.rotated_path(index)));
        for path in files {
            if count >= limit {
                break;
            }
            let mut file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            count += keep(&mut file, limit - count)?;
        }
        Ok(())
    }

    /// Reads every file kept, oldest first, and reports each place where a line does not
    /// carry the hash of the one before it, and an end of the log that is not the line the
    /// agent wrote last. The log is read whole, so this is for a person asking, not for
    /// every client that follows the log.
    ///
    /// A log cut short at its start reads as intact: nothing is left to compare the first
    /// line with, and the same happens when a rotation drops the oldest file. Likewise
    /// the end can only be checked against what this process wrote.
    pub fn verify_chain(&self) -> io::Result<Vec<AuditChainBreak>> {
        // Keep new records out while reading, so a rotation cannot move a file mid-read and
        // the end of the log is the one `head` names.
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let mut checker = ChainChecker::default();
        let mut breaks = Vec::new();
        let files = (1..=self.limits.rotated_files)
            .rev()
            .map(|index| self.rotated_path(index))
            .chain(std::iter::once(self.path.clone()));
        for path in files {
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let name = file_name_of(&path);
            let mut reader = BufReader::new(file);
            let mut line = Vec::new();
            let mut number = 0_u64;
            loop {
                line.clear();
                if reader.read_until(b'\n', &mut line)? == 0 {
                    break;
                }
                number += 1;
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                // The same lines `last_lines` skips, and the writer never hashed.
                if !line.is_empty() {
                    breaks.extend(checker.check(&name, number, &line));
                }
            }
        }
        let newest = checker.newest().unwrap_or(GENESIS);
        if newest != open.head {
            breaks.push(AuditChainBreak {
                file: file_name_of(&self.path),
                line: None,
                problem: AuditChainProblem::Tail,
                expected: open.head.clone(),
                found: checker.newest().map(str::to_owned),
            });
        }
        Ok(breaks)
    }
}

/// The records among `lines`; a line that is not one is left out.
fn records_of(lines: &[Vec<u8>]) -> Vec<AuditRecord> {
    lines.iter().filter_map(|line| serde_json::from_slice(line).ok()).collect()
}

/// The last component of `path`, for naming a file in a report.
fn file_name_of(path: &Path) -> String {
    path.file_name().map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

/// Whether the file at `path` is empty or ends in a line end.
fn ends_in_line_end(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0_u8; 1];
    file.read_exact(&mut last)?;
    Ok(last == *b"\n")
}

/// How much of a file [`last_lines`] reads at a time, from its end backwards. A record
/// is a few hundred bytes, so one block holds the few records most questions are about.
const TAIL_BLOCK_BYTES: u64 = 64 * 1024;

/// The last `wanted` lines of `file`, oldest first, without their line ends. Only as much
/// of the end of the file is read as holds them. A last line cut short, with no line end,
/// counts as a line; empty lines do not.
fn last_lines<F: Read + Seek>(file: &mut F, wanted: usize) -> io::Result<Vec<Vec<u8>>> {
    let mut start = file.seek(SeekFrom::End(0))?;
    // What was read from `start` to the end of the file, the last block first.
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    // A line is whole once the line end before it was read, or the file starts with it:
    // one more line end than lines wanted, to be sure of the first of them.
    let mut line_ends = 0;
    while start > 0 && line_ends <= wanted {
        let block = TAIL_BLOCK_BYTES.min(start);
        start -= block;
        file.seek(SeekFrom::Start(start))?;
        let mut read = vec![0; usize::try_from(block).map_err(io::Error::other)?];
        file.read_exact(&mut read)?;
        line_ends += read.iter().filter(|&&byte| byte == b'\n').count();
        blocks.push(read);
    }
    blocks.reverse();
    let tail = blocks.concat();
    let mut lines: Vec<&[u8]> = tail.split(|&byte| byte == b'\n').collect();
    if start > 0 {
        // The first piece began before what was read.
        lines.remove(0);
    }
    lines.retain(|line| !line.is_empty());
    let excess = lines.len().saturating_sub(wanted);
    Ok(lines.into_iter().skip(excess).map(<[u8]>::to_vec).collect())
}

/// The line of the system log for `event`: `sign allowed work`, or with its reason,
/// `sign refused work (origin-not-allowed)`. Names and reasons only, as in the audit file.
fn system_log_message(event: &AuditEvent) -> String {
    let mut message = format!("{} {}", event.action.as_str(), event.outcome.as_str());
    if let Some(subject) = &event.subject {
        message.push(' ');
        message.push_str(subject);
    }
    if let Some(reason) = &event.reason {
        message.push_str(" (");
        message.push_str(reason);
        message.push(')');
    }
    message
}

/// The daemon log's line for a record with a detail, such as a device's message when it
/// could not sign: the reason identifier alone does not say what went wrong.
fn detail_line(event: &AuditEvent) -> Option<String> {
    let detail = event.detail.as_deref()?;
    let subject = event.subject.as_deref().unwrap_or("-");
    let reason = event.reason.as_deref().unwrap_or("-");
    Some(format!(
        "{} with {subject:?} {} ({reason}): {detail}",
        event.action.as_str(),
        event.outcome.as_str()
    ))
}

/// What to do about a signature refused because no dialog could open, for the daemon's
/// log: on a machine without a graphical session that is every signature with a locked
/// key, and the audit reason alone does not say how to get one through.
fn headless_signature_hint(event: &AuditEvent) -> Option<String> {
    let refused_for_want_of_a_dialog = event.action == AuditAction::Sign
        && event.outcome == AuditOutcome::Refused
        && event.reason.as_deref() == Some("no-prompter");
    let key = event.subject.as_deref()?;
    refused_for_want_of_a_dialog.then(|| {
        // The record does not say where the key is kept, so both ways are given: the one
        // for a key file is refused for a vault key, and the other way round.
        format!(
            "signature with key {key:?} refused: no dialog can open. A key file: `chaveiro ssh \
             unlock {key}` asks for its passphrase in a terminal, and with gate = \"none\" the \
             key then signs without asking until its retention ends. A key of the vault: \
             {} asks for the master password in a terminal, and the key signs without asking \
             when its item says `chaveiro.gate` = `none`",
            vault_command(event.vault.as_deref(), "unlock")
        )
    })
}

impl AuditSink for AuditLog {
    fn record(&self, event: AuditEvent) {
        if let Some(hint) = headless_signature_hint(&event) {
            diagnostics::warning(format_args!("{hint}"));
        }
        if let Some(line) = detail_line(&event) {
            diagnostics::warning(format_args!("{line}"));
        }
        if let Err(error) = self.append(&event, SystemTime::now()) {
            // The request was already decided; losing its record is reported, not fatal.
            diagnostics::error(format_args!(
                "audit record not written to {}: {error}",
                self.path.display()
            ));
        }
        // Every daemon a test starts writes here, so a reason nobody listed fails its test.
        debug_assert_eq!(event.unlisted_reason(), None, "(audit reason): expected a listed one");
    }
}

/// Writes `line` to the end of `file`. When that fails, whatever part of it landed is cut off
/// through `cutter`, or the next record would be glued to it and neither would read.
fn write_whole(file: &mut impl Write, cutter: &File, line: &[u8]) -> io::Result<()> {
    let length_before = cutter.metadata()?.len();
    // One write per record: with the file in append mode the line lands whole.
    file.write_all(line).inspect_err(|_| {
        let _ = cutter.set_len(length_before);
    })
}

/// The file at `path`, created if there is none: a handle that appends, and one to cut with.
fn open_handles(path: &Path) -> io::Result<(File, File)> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok((options.open(path)?, OpenOptions::new().write(true).open(path)?))
}

#[cfg(unix)]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(directory)
}

/// On Windows a directory under the user's profile inherits an access list for that user.
#[cfg(not(unix))]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    fs::create_dir_all(directory)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;

    use super::*;

    #[test]
    fn a_signature_refused_for_want_of_a_dialog_says_how_to_unlock_the_key() {
        let refused = |reason: &str| AuditEvent {
            subject: Some("work".to_owned()),
            reason: Some(reason.to_owned()),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
        };

        let hint = headless_signature_hint(&refused("no-prompter")).unwrap();
        assert!(hint.contains("`chaveiro ssh unlock work`"), "received: {hint}");
        assert!(hint.contains("gate = \"none\""), "received: {hint}");
        // `ssh unlock` refuses a key of the vault: that one is told its own way.
        assert!(
            hint.contains("A key of the vault: `chaveiro vault unlock`")
                && hint.contains("`chaveiro.gate` = `none`"),
            "(hint): expected the way for a vault key | received: {hint}"
        );

        let of_a_named_vault =
            AuditEvent { vault: Some("home".to_owned()), ..refused("no-prompter") };
        let hint = headless_signature_hint(&of_a_named_vault).unwrap();
        assert!(hint.contains("`chaveiro vault unlock --vault home`"), "received: {hint}");

        for other in [
            refused("origin-not-allowed"),
            AuditEvent { action: AuditAction::Unlock, ..refused("no-prompter") },
            AuditEvent { outcome: AuditOutcome::Denied, ..refused("no-prompter") },
        ] {
            assert_eq!(headless_signature_hint(&other), None, "received for {other:?}");
        }
    }

    #[test]
    fn a_record_with_a_detail_puts_it_in_the_daemon_log() {
        let failed = AuditEvent {
            subject: Some("fido".to_owned()),
            reason: Some("device-timeout".to_owned()),
            detail: Some("(security key): expected a touch within 30 s | received: none".into()),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Failed)
        };

        assert_eq!(
            detail_line(&failed).as_deref(),
            Some(
                "sign with \"fido\" failed (device-timeout): (security key): expected a touch within 30 s | received: none"
            )
        );
        assert_eq!(detail_line(&AuditEvent { detail: None, ..failed }), None);
    }

    struct TemporaryLog {
        directory: PathBuf,
        path: PathBuf,
    }

    impl TemporaryLog {
        fn new(label: &str) -> Self {
            let directory =
                std::env::temp_dir().join(format!("chaveiro-audit-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            Self { path: directory.join("state").join("audit.jsonl"), directory }
        }
    }

    impl Drop for TemporaryLog {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn sign_event(subject: &str) -> AuditEvent {
        AuditEvent {
            subject: Some(subject.to_owned()),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed)
        }
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn subjects(records: &[AuditRecord]) -> Vec<&str> {
        records.iter().map(|record| record.event.subject.as_deref().unwrap()).collect()
    }

    #[test]
    fn records_are_appended_one_json_line_each() {
        let temporary = TemporaryLog::new("append");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("work"), at(1_796_663_354)).unwrap();
        log.append(&sign_event("home"), at(1_796_663_355)).unwrap();

        let text = fs::read_to_string(&temporary.path).unwrap();
        let first = format!(
            "{{\"time\":\"2026-12-07T17:09:14.000Z\",\"action\":\"sign\",\"outcome\":\"allowed\",\"subject\":\"work\",\"prev\":\"{GENESIS}\"}}"
        );
        // The second line names the first, so it carries the hash of the line above.
        let second = format!(
            "{{\"time\":\"2026-12-07T17:09:15.000Z\",\"action\":\"sign\",\"outcome\":\"allowed\",\"subject\":\"home\",\"prev\":\"{}\"}}",
            line_hash(first.as_bytes())
        );
        assert_eq!(text, format!("{first}\n{second}\n"));
    }

    /// What a [`RecordingSystemLog`] was given.
    #[derive(Debug, PartialEq, Eq)]
    struct Mirrored {
        severity: Severity,
        message: String,
        fields: Vec<(String, String)>,
    }

    impl Mirrored {
        fn field(&self, name: &str) -> &str {
            self.fields
                .iter()
                .find(|(field, _)| field == name)
                .map_or("", |(_, value)| value.as_str())
        }
    }

    /// A system log that keeps what it is given, for the test that wrote to it to read.
    #[derive(Clone, Default)]
    struct RecordingSystemLog(Arc<Mutex<Vec<Mirrored>>>);

    impl SystemLog for RecordingSystemLog {
        fn write(&self, entry: &SystemLogEntry<'_>) -> io::Result<()> {
            self.0.lock().unwrap().push(Mirrored {
                severity: entry.severity,
                message: entry.message.to_owned(),
                fields: entry
                    .fields
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            });
            Ok(())
        }
    }

    /// A system log that refuses every entry, and counts the tries.
    #[derive(Clone, Default)]
    struct RefusingSystemLog(Arc<Mutex<u32>>);

    impl SystemLog for RefusingSystemLog {
        fn write(&self, _entry: &SystemLogEntry<'_>) -> io::Result<()> {
            *self.0.lock().unwrap() += 1;
            Err(io::Error::other("the system log is down"))
        }
    }

    #[test]
    fn each_line_is_copied_to_the_system_log_with_its_hash() {
        let temporary = TemporaryLog::new("mirror");
        let system_log = RecordingSystemLog::default();
        let log = AuditLog::open_mirrored(
            &temporary.path,
            AuditLimits::default(),
            Some(Box::new(system_log.clone())),
        )
        .unwrap();
        log.append(&sign_event("work"), at(1)).unwrap();
        let refused = AuditEvent {
            subject: Some("home".to_owned()),
            reason: Some("origin-not-allowed".to_owned()),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
        };
        log.append(&refused, at(2)).unwrap();

        let text = fs::read_to_string(&temporary.path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let mirrored = system_log.0.lock().unwrap();
        assert_eq!(mirrored.len(), 2, "(entries in the system log): received: {mirrored:?}");
        for (entry, line) in mirrored.iter().zip(&lines) {
            assert_eq!(entry.field("CHAVEIRO_ENTRY"), *line, "(copy of the line)");
            assert_eq!(entry.field("CHAVEIRO_ENTRY_HASH"), line_hash(line.as_bytes()));
        }
        assert_eq!(
            (mirrored[0].severity, mirrored[0].message.as_str()),
            (Severity::Info, "sign allowed work")
        );
        assert_eq!(
            (mirrored[1].severity, mirrored[1].message.as_str()),
            (Severity::Warning, "sign refused home (origin-not-allowed)")
        );
        assert_eq!(mirrored[1].field("CHAVEIRO_OUTCOME"), "refused");
    }

    #[test]
    fn a_system_log_that_refuses_entries_does_not_stop_the_audit_file() {
        let temporary = TemporaryLog::new("mirror-down");
        let system_log = RefusingSystemLog::default();
        let log = AuditLog::open_mirrored(
            &temporary.path,
            AuditLimits::default(),
            Some(Box::new(system_log.clone())),
        )
        .unwrap();
        log.append(&sign_event("one"), at(1)).unwrap();
        log.append(&sign_event("two"), at(2)).unwrap();

        assert_eq!(subjects(&log.recent(10).unwrap()), ["one", "two"]);
        assert_eq!(
            *system_log.0.lock().unwrap(),
            2,
            "(tries at the system log): expected one per record"
        );
        assert_eq!(log.verify_chain().unwrap(), []);
    }

    #[test]
    fn the_message_names_the_action_outcome_subject_and_reason_and_nothing_else() {
        let event = AuditEvent {
            subject: Some("work".to_owned()),
            subject_id: Some("SHA256:abc".to_owned()),
            purpose: Some("login root".to_owned()),
            host: Some("web1".to_owned()),
            reason: Some("timeout".to_owned()),
            ..AuditEvent::new(AuditAction::Reveal, AuditOutcome::Denied)
        };
        assert_eq!(system_log_message(&event), "reveal denied work (timeout)");
        assert_eq!(
            system_log_message(&AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)),
            "lock allowed"
        );
    }

    fn rewrite_lines(path: &Path, change: impl FnOnce(&mut Vec<String>)) {
        let mut lines: Vec<String> =
            fs::read_to_string(path).unwrap().lines().map(str::to_owned).collect();
        change(&mut lines);
        fs::write(path, lines.iter().map(|line| format!("{line}\n")).collect::<String>()).unwrap();
    }

    fn log_of_five(label: &str) -> (TemporaryLog, AuditLog) {
        let temporary = TemporaryLog::new(label);
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        for index in 0..5 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }
        (temporary, log)
    }

    #[test]
    fn an_untouched_log_has_no_chain_break() {
        let (_temporary, log) = log_of_five("chain-intact");
        assert_eq!(log.verify_chain().unwrap(), []);
        // An empty log has none either.
        let empty = TemporaryLog::new("chain-empty");
        let log = AuditLog::open(&empty.path, AuditLimits::default()).unwrap();
        assert_eq!(log.verify_chain().unwrap(), []);
    }

    #[test]
    fn an_edited_line_is_reported_at_the_line_after_it() {
        let (temporary, log) = log_of_five("chain-edit");
        rewrite_lines(&temporary.path, |lines| lines[1] = lines[1].replace("key-1", "key-9"));
        let breaks = log.verify_chain().unwrap();
        assert_eq!(breaks.len(), 1, "(breaks in a log with line 2 edited): received: {breaks:?}");
        assert_eq!(
            (breaks[0].file.as_str(), breaks[0].line, breaks[0].problem),
            ("audit.jsonl", Some(3), AuditChainProblem::Mismatch)
        );
    }

    #[test]
    fn a_removed_line_is_reported_at_the_line_that_followed_it() {
        let (temporary, log) = log_of_five("chain-remove");
        rewrite_lines(&temporary.path, |lines| {
            lines.remove(2);
        });
        let breaks = log.verify_chain().unwrap();
        assert_eq!(breaks.len(), 1, "(breaks in a log with line 3 removed): received: {breaks:?}");
        assert_eq!((breaks[0].line, breaks[0].problem), (Some(3), AuditChainProblem::Mismatch));
    }

    #[test]
    fn lines_cut_off_the_end_are_reported_as_a_tail_break() {
        let (temporary, log) = log_of_five("chain-tail");
        rewrite_lines(&temporary.path, |lines| lines.truncate(3));
        let breaks = log.verify_chain().unwrap();
        assert_eq!(breaks.len(), 1, "(breaks in a log cut after line 3): received: {breaks:?}");
        assert_eq!((breaks[0].line, breaks[0].problem), (None, AuditChainProblem::Tail));

        // The next record the agent writes names the line that was cut, and shows it too.
        log.append(&sign_event("after"), at(9)).unwrap();
        let breaks = log.verify_chain().unwrap();
        assert_eq!(
            breaks.iter().map(|found| (found.line, found.problem)).collect::<Vec<_>>(),
            [(Some(4), AuditChainProblem::Mismatch)]
        );
    }

    #[test]
    fn an_emptied_log_is_reported_as_a_tail_break() {
        let (temporary, log) = log_of_five("chain-emptied");
        fs::write(&temporary.path, b"").unwrap();
        let breaks = log.verify_chain().unwrap();
        assert_eq!(
            breaks
                .iter()
                .map(|found| (found.line, found.problem, found.found.clone()))
                .collect::<Vec<_>>(),
            [(None, AuditChainProblem::Tail, None)]
        );
    }

    #[test]
    fn the_chain_runs_across_rotated_files_and_a_missing_one_breaks_it() {
        let temporary = TemporaryLog::new("chain-rotate");
        let limits =
            AuditLimits { max_file_bytes: 400, rotated_files: 4, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..9 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }
        assert!(
            fs::metadata(log.rotated_path(2)).is_ok(),
            "(rotated files): expected at least two"
        );
        assert_eq!(log.verify_chain().unwrap(), []);

        // The file in the middle goes: the first line of the one after it names a line that is gone.
        fs::remove_file(log.rotated_path(2)).unwrap();
        let breaks = log.verify_chain().unwrap();
        assert_eq!(breaks.len(), 1, "received: {breaks:?}");
        assert_eq!((breaks[0].file.as_str(), breaks[0].line), ("audit.jsonl.1", Some(1)));
    }

    #[test]
    fn the_chain_goes_on_after_the_agent_restarts() {
        let (temporary, log) = log_of_five("chain-restart");
        drop(log);
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("six"), at(6)).unwrap();
        assert_eq!(log.verify_chain().unwrap(), []);
    }

    #[test]
    fn a_log_written_before_the_chain_existed_is_chained_from_the_next_record_on() {
        let temporary = TemporaryLog::new("chain-legacy");
        fs::create_dir_all(temporary.path.parent().unwrap()).unwrap();
        let old = "{\"time\":\"2026-12-07T17:09:14.000Z\",\"action\":\"sign\",\"outcome\":\"allowed\",\"subject\":\"old\"}";
        fs::write(&temporary.path, format!("{old}\n")).unwrap();
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("new"), at(1)).unwrap();

        assert_eq!(log.verify_chain().unwrap(), []);
        assert_eq!(subjects(&log.recent(10).unwrap()), ["old", "new"]);
        let text = fs::read_to_string(&temporary.path).unwrap();
        let chained = text.lines().nth(1).unwrap();
        assert!(
            chained.ends_with(&format!("\"prev\":\"{}\"}}", line_hash(old.as_bytes()))),
            "(first chained line): expected it to carry the hash of the old line | received: {chained}"
        );
    }

    #[test]
    fn a_line_cut_short_by_a_crash_is_ended_before_the_next_record_goes_after_it() {
        let (temporary, log) = log_of_five("chain-crash");
        drop(log);
        let mut file = OpenOptions::new().append(true).open(&temporary.path).unwrap();
        file.write_all(b"{\"time\":\"2026-12-07T17:0").unwrap();
        drop(file);

        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("after-crash"), at(7)).unwrap();
        assert_eq!(log.verify_chain().unwrap(), []);
        assert_eq!(
            subjects(&log.recent(10).unwrap()),
            ["key-0", "key-1", "key-2", "key-3", "key-4", "after-crash"],
            "(records after a crash): expected the new one on a line of its own"
        );
    }

    #[test]
    fn the_listener_hears_each_written_record_with_the_log_unlocked() {
        let temporary = TemporaryLog::new("listener");
        let log = Arc::new(AuditLog::open(&temporary.path, AuditLimits::default()).unwrap());
        let heard = Arc::new(Mutex::new(Vec::<usize>::new()));
        let (reader, record_of) = (Arc::clone(&log), Arc::clone(&heard));
        // The listener reads the log back, as a client woken by the event does: it would
        // wait for itself if the append still held the lock.
        log.on_append(move || {
            record_of.lock().unwrap().push(reader.recent(100).unwrap().len());
        });
        log.append(&sign_event("one"), at(1)).unwrap();
        log.append(&sign_event("two"), at(2)).unwrap();
        assert_eq!(
            *heard.lock().unwrap(),
            [1, 2],
            "(records on disk when the listener ran): expected one more each time"
        );
    }

    /// A log whose file takes no write: the handle is open for reading only.
    fn unwritable_log(temporary: &TemporaryLog, mirror: Option<Box<dyn SystemLog>>) -> AuditLog {
        let log = AuditLog::open_mirrored(&temporary.path, AuditLimits::default(), mirror).unwrap();
        log.open.lock().unwrap().file = File::open(&temporary.path).unwrap();
        log
    }

    #[test]
    fn a_record_that_could_not_be_written_is_not_announced() {
        let temporary = TemporaryLog::new("unwritten");
        let unwritable = unwritable_log(&temporary, None);
        let heard = Arc::new(Mutex::new(0_u32));
        let counter = Arc::clone(&heard);
        unwritable.on_append(move || *counter.lock().unwrap() += 1);
        assert!(
            unwritable.append(&sign_event("lost"), at(1)).is_err(),
            "(append to a read-only handle): expected an error"
        );
        assert_eq!(*heard.lock().unwrap(), 0, "(announcements after a failed write): expected 0");
    }

    #[test]
    fn a_record_the_file_did_not_take_still_reaches_the_system_log() {
        let temporary = TemporaryLog::new("unwritten-mirrored");
        let copies = Arc::new(Mutex::new(Vec::new()));
        let mirror = Box::new(RecordingSystemLog(Arc::clone(&copies)));
        let log = unwritable_log(&temporary, Some(mirror));

        assert!(
            log.append(&sign_event("lost"), at(1)).is_err(),
            "(append to a read-only handle): expected an error"
        );
        assert_eq!(copies.lock().unwrap().len(), 1, "(copies of the lost record): expected 1");

        // The file never had the line, so the next one does not name it.
        log.open.lock().unwrap().file = open_handles(&temporary.path).unwrap().0;
        log.append(&sign_event("kept"), at(2)).unwrap();
        assert_eq!(log.verify_chain().unwrap(), []);
    }

    /// Takes the first half of what is written to it, then has no room, as a full disk does.
    struct HalfFullFile(File);

    impl Write for HalfFullFile {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0.write_all(&buffer[..buffer.len() / 2])?;
            Err(io::ErrorKind::StorageFull.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_written_in_part_is_cut_off_again() {
        let temporary = TemporaryLog::new("partial");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("one"), at(1)).unwrap();
        let length = fs::metadata(&temporary.path).unwrap().len();

        let (file, cutter) = open_handles(&temporary.path).unwrap();
        let error =
            write_whole(&mut HalfFullFile(file), &cutter, b"a line cut short\n").unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::StorageFull, "(write): {error}");
        assert_eq!(fs::metadata(&temporary.path).unwrap().len(), length, "(length after the cut)");
        log.append(&sign_event("two"), at(2)).unwrap();
        assert_eq!(subjects(&log.recent(10).unwrap()), ["one", "two"]);
        assert_eq!(log.verify_chain().unwrap(), []);
    }

    #[test]
    fn a_rotation_that_fails_keeps_the_history_and_the_new_records() {
        let temporary = TemporaryLog::new("rotation-fails");
        // Each record fills the file, so each one rotates it.
        let limits = AuditLimits { max_file_bytes: 1, rotated_files: 3, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for (second, subject) in (1..).zip(["one", "two", "three"]) {
            log.append(&sign_event(subject), at(second)).unwrap();
        }
        // A directory with something in it where the oldest file goes can be neither
        // deleted nor replaced.
        let blocked = log.rotated_path(3);
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("in-the-way"), "").unwrap();

        for (second, subject) in (4..).zip(["four", "five", "six", "seven"]) {
            log.append(&sign_event(subject), at(second)).unwrap();
        }
        let all = ["one", "two", "three", "four", "five", "six", "seven"];
        let recent = log.recent(7).unwrap();
        assert_eq!(subjects(&recent), all, "(records while the rotation fails): expected all");

        fs::remove_dir_all(&blocked).unwrap();
        log.append(&sign_event("eight"), at(8)).unwrap();
        assert!(blocked.is_file(), "(rotation after the obstacle is gone): expected a file");
        assert_eq!(log.verify_chain().unwrap(), []);
    }

    #[test]
    fn a_rotation_goes_on_when_the_current_file_is_gone() {
        let temporary = TemporaryLog::new("rotation-missing");
        let limits = AuditLimits { max_file_bytes: 1, rotated_files: 2, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for (second, subject) in (1..).zip(["one", "two"]) {
            log.append(&sign_event(subject), at(second)).unwrap();
        }
        // What a rotation that moved the files and could not open the new one leaves: every
        // place is taken, and the oldest file is not in the way of anything.
        fs::rename(log.rotated_path(1), log.rotated_path(2)).unwrap();
        fs::rename(&temporary.path, log.rotated_path(1)).unwrap();

        log.append(&sign_event("three"), at(3)).unwrap();
        assert_eq!(subjects(&log.recent(10).unwrap()), ["one", "two", "three"]);
        assert_eq!(log.verify_chain().unwrap(), []);
    }

    #[test]
    fn reopening_continues_the_same_file() {
        let temporary = TemporaryLog::new("reopen");
        AuditLog::open(&temporary.path, AuditLimits::default())
            .unwrap()
            .append(&sign_event("one"), at(1))
            .unwrap();
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("two"), at(2)).unwrap();
        assert_eq!(subjects(&log.recent(10).unwrap()), ["one", "two"]);
    }

    #[test]
    fn sink_stamps_records_with_the_current_time() {
        let temporary = TemporaryLog::new("sink");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.record(sign_event("work"));
        let records = log.recent(1).unwrap();
        assert_eq!(subjects(&records), ["work"]);
        assert!(records[0].time.as_str() > "2026-01-01", "received: {}", records[0].time);
    }

    #[test]
    fn log_rotates_by_size_and_drops_the_oldest_file() {
        let temporary = TemporaryLog::new("rotate");
        // Each record is 165 bytes with its `prev`; two fit in a file.
        let limits =
            AuditLimits { max_file_bytes: 400, rotated_files: 2, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..7 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }

        // Seven records in pairs: 0-1 dropped, 2-3 in .2, 4-5 in .1, 6 current.
        assert_eq!(
            subjects(&log.recent(100).unwrap()),
            ["key-2", "key-3", "key-4", "key-5", "key-6"]
        );
        assert!(fs::metadata(log.rotated_path(2)).is_ok());
        assert!(fs::metadata(log.rotated_path(3)).is_err());
        assert!(fs::metadata(&temporary.path).unwrap().len() <= 400);
    }

    #[test]
    fn recent_returns_the_newest_records_across_files() {
        let temporary = TemporaryLog::new("recent");
        let limits =
            AuditLimits { max_file_bytes: 400, rotated_files: 4, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..7 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }
        assert_eq!(subjects(&log.recent(3).unwrap()), ["key-4", "key-5", "key-6"]);
        assert_eq!(subjects(&log.recent(1).unwrap()), ["key-6"]);
        assert!(log.recent(0).unwrap().is_empty());
    }

    #[test]
    fn last_lines_reads_only_the_end_and_keeps_whole_lines() {
        let read = |text: &[u8], wanted| {
            let lines = last_lines(&mut io::Cursor::new(text.to_vec()), wanted).unwrap();
            lines.iter().map(|line| String::from_utf8_lossy(line).into_owned()).collect::<Vec<_>>()
        };
        assert_eq!(read(b"a\nb\nc\n", 2), ["b", "c"]);
        assert_eq!(read(b"a\nb\nc\n", 9), ["a", "b", "c"], "(more wanted than there are)");
        assert_eq!(read(b"a\nb\nc", 2), ["b", "c"], "(last line cut short)");
        assert_eq!(read(b"a\n\n\nb\n", 5), ["a", "b"], "(empty lines)");
        assert!(read(b"", 3).is_empty(), "(empty file)");
        assert!(read(b"a\nb\n", 0).is_empty(), "(none wanted)");

        // Lines longer than a block, and a file of several blocks: whole lines only.
        let long = "x".repeat(usize::try_from(TAIL_BLOCK_BYTES).unwrap() + 7);
        let text = format!("first\n{long}\nlast\n");
        assert_eq!(read(text.as_bytes(), 1), ["last"]);
        assert_eq!(read(text.as_bytes(), 2), [long.as_str(), "last"]);
        assert_eq!(read(text.as_bytes(), 3), ["first", long.as_str(), "last"]);
    }

    /// A file that counts the bytes read from it.
    struct CountingFile {
        content: io::Cursor<Vec<u8>>,
        bytes_read: usize,
    }

    impl Read for CountingFile {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let read = self.content.read(buffer)?;
            self.bytes_read += read;
            Ok(read)
        }
    }

    impl Seek for CountingFile {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.content.seek(position)
        }
    }

    #[test]
    fn last_lines_of_a_large_file_read_one_block() {
        let line = format!("{}\n", "r".repeat(199));
        let content = line.repeat(50_000).into_bytes();
        let mut file = CountingFile { content: io::Cursor::new(content), bytes_read: 0 };
        let lines = last_lines(&mut file, 100).unwrap();
        assert_eq!(lines.len(), 100);
        let block = usize::try_from(TAIL_BLOCK_BYTES).unwrap();
        assert_eq!(
            file.bytes_read, block,
            "(10 MB log, 100 records wanted): expected one block read | received: {} bytes",
            file.bytes_read
        );
    }

    #[test]
    fn a_tail_of_several_blocks_joins_the_records_split_between_them() {
        // Numbered lines of a length that does not divide a block, so block edges fall
        // inside them, and no line end after the last.
        let line = |index: usize| format!("{index:05}{}", "r".repeat(96));
        let written: Vec<String> = (0..3_000).map(line).collect();
        let content = written.join("\n").into_bytes();
        let block = usize::try_from(TAIL_BLOCK_BYTES).unwrap();
        assert_ne!(content[content.len() - block - 1], b'\n', "(block edge): expected mid-line");
        let mut file = CountingFile { content: io::Cursor::new(content), bytes_read: 0 };

        let lines = last_lines(&mut file, 2_000).unwrap();

        assert_eq!(file.bytes_read, 4 * block, "(blocks read): expected four");
        let expected: Vec<&[u8]> = written[1_000..].iter().map(String::as_bytes).collect();
        assert_eq!(lines, expected);
    }

    #[test]
    fn records_of_leaves_out_the_lines_that_are_none() {
        let temporary = TemporaryLog::new("records-of");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("work"), at(1)).unwrap();
        let written = fs::read(&temporary.path).unwrap();
        let lines = [b"not json".to_vec(), written.trim_ascii_end().to_vec()];
        assert_eq!(subjects(&records_of(&lines)), ["work"]);
    }

    #[test]
    fn a_damaged_line_does_not_hide_older_records_of_its_file() {
        for (max_file_bytes, name) in [(1_000_000, "damaged-one-file"), (400, "damaged-rotated")] {
            let temporary = TemporaryLog::new(name);
            let limits = AuditLimits { max_file_bytes, rotated_files: 2, ..AuditLimits::default() };
            let log = AuditLog::open(&temporary.path, limits).unwrap();
            // With small files, two records fit in one: key-0 and key-1 are rotated.
            for index in 0..4 {
                log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
            }
            let mut file = OpenOptions::new().append(true).open(&temporary.path).unwrap();
            file.write_all(b"not json\nnot json\nnot json\n").unwrap();

            let tail = log.recent(2).unwrap();

            assert_eq!(subjects(&tail), ["key-2", "key-3"], "({name}): expected no gap");
        }
    }

    #[test]
    fn a_damaged_line_leaves_room_for_a_record_of_an_older_file() {
        let temporary = TemporaryLog::new("damaged-across-files");
        let limits =
            AuditLimits { max_file_bytes: 400, rotated_files: 2, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        // Two records fit in a file: key-0 and key-1 are rotated, key-2 is current.
        for index in 0..3 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }
        let mut file = OpenOptions::new().append(true).open(&temporary.path).unwrap();
        file.write_all(b"not json\n").unwrap();
        assert_eq!(subjects(&log.recent(2).unwrap()), ["key-1", "key-2"]);
    }

    #[test]
    fn keeping_no_rotated_files_starts_over_in_place() {
        let temporary = TemporaryLog::new("truncate");
        let limits =
            AuditLimits { max_file_bytes: 400, rotated_files: 0, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..3 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }
        assert_eq!(subjects(&log.recent(10).unwrap()), ["key-2"]);
    }

    #[test]
    fn rotated_files_past_the_age_limit_are_deleted() {
        let temporary = TemporaryLog::new("age");
        let limits = AuditLimits {
            max_file_bytes: 400,
            rotated_files: 3,
            max_age: Duration::from_secs(3600),
        };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..3 {
            log.append(&sign_event(&format!("key-{index}")), SystemTime::now()).unwrap();
        }
        assert!(fs::metadata(log.rotated_path(1)).is_ok());

        // Two hours from now the rotated file is too old.
        log.delete_expired(SystemTime::now() + Duration::from_secs(7200));
        assert!(fs::metadata(log.rotated_path(1)).is_err());
        assert_eq!(subjects(&log.recent(10).unwrap()), ["key-2"]);
    }

    #[test]
    fn damaged_lines_are_skipped_when_reading() {
        let temporary = TemporaryLog::new("damaged");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("before"), at(1)).unwrap();
        let mut file = OpenOptions::new().append(true).open(&temporary.path).unwrap();
        file.write_all(b"{\"time\":\"cut sho\nnot json\n").unwrap();
        log.append(&sign_event("after"), at(2)).unwrap();
        assert_eq!(subjects(&log.recent(10).unwrap()), ["before", "after"]);
    }

    #[cfg(unix)]
    #[test]
    fn log_and_its_directory_are_private_to_the_user() {
        use std::os::unix::fs::MetadataExt;
        let temporary = TemporaryLog::new("modes");
        let _log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        assert_eq!(fs::metadata(&temporary.path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(temporary.path.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
    }
}
