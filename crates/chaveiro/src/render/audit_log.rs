// SPDX-License-Identifier: GPL-3.0-or-later

//! `log`: the audit records and the check of their hash chain.

use std::time::UNIX_EPOCH;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::{tr, trn};
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_proto::{
    AuditAction, AuditChainBreak, AuditChainProblem, AuditOutcome, AuditRecord, local_time_words,
    parse_rfc3339_utc, utc_time_words,
};

use super::{Style, Tone, header_row, table};

const fn outcome_word(outcome: AuditOutcome) -> (&'static str, Tone) {
    let tone = match outcome {
        AuditOutcome::Allowed => Tone::Good,
        AuditOutcome::Denied | AuditOutcome::Refused => Tone::Bad,
        // Written by a newer agent: not known to be good or bad.
        AuditOutcome::Failed | AuditOutcome::Unknown => Tone::Warning,
    };
    (outcome.as_str(), tone)
}

/// `2026-12-07T17:09:14.123Z` in local time with the offset of that instant, without the
/// year and the fraction, which say little in a list of recent entries:
/// `12-07 14:09:14 UTC-03:00`. Without an offset it is the UTC time, `12-07 17:09:14 UTC`.
/// Anything that does not read as a log timestamp is shown as it is.
fn short_time(time: &str, offsets: &dyn UtcOffsets) -> String {
    let Some(unix_seconds) = parse_rfc3339_utc(time)
        .and_then(|instant| instant.duration_since(UNIX_EPOCH).ok())
        .map(|since_epoch| since_epoch.as_secs())
    else {
        return time.to_owned();
    };
    let words = match offsets.utc_offset_at(unix_seconds) {
        Some(offset) => local_time_words(unix_seconds, offset),
        None => utc_time_words(unix_seconds),
    };
    words.get(5..).unwrap_or(&words).to_owned()
}

/// `chaveiro log`: one line per record, oldest first. Times are local, each with the offset
/// from UTC it was written under, so that a change to summer time does not reorder them.
#[must_use]
pub fn audit_table(style: Style, records: &[AuditRecord], offsets: &dyn UtcOffsets) -> String {
    if records.is_empty() {
        return tr!("The audit log is empty.\n").to_owned();
    }
    let header = [
        tr!("column title" => "TIME"),
        tr!("column title" => "RESULT"),
        tr!("column title" => "WHAT"),
        tr!("column title" => "KEY"),
        tr!("column title" => "FOR"),
        tr!("column title" => "FROM"),
        tr!("column title" => "HOW"),
        tr!("column title" => "BY"),
    ];
    let mut rows = vec![header_row(&header)];
    for record in records {
        let event = &record.event;
        let (outcome, tone) = outcome_word(event.outcome);
        let purpose = match (&event.purpose, &event.host) {
            (Some(purpose), Some(host)) => {
                tr!("{purpose} at {host}", purpose = purpose, host = host)
            }
            (Some(purpose), None) => purpose.clone(),
            (None, Some(host)) => host.clone(),
            (None, None) => "-".to_owned(),
        };
        let purpose = match &event.program {
            Some(program) => {
                tr!("{purpose} for {program}", purpose = purpose, program = program)
            }
            None => purpose,
        };
        // An allowed use shows how it was approved; anything else shows why not.
        let how = event.reason.clone().or_else(|| event.approval.clone());
        let by =
            event.process.as_ref().map(|process| format!("{} ({})", process.name, process.pid));
        let dash = || "-".to_owned();
        rows.push(vec![
            (short_time(&record.time, offsets), Some(Tone::Dim)),
            (outcome.to_owned(), Some(tone)),
            (event.action.as_str().to_owned(), None),
            (event.subject.clone().unwrap_or_else(dash), Some(Tone::Strong)),
            (purpose, None),
            (event.origin.clone().unwrap_or_else(dash), None),
            (how.unwrap_or_else(dash), None),
            (by.unwrap_or_else(dash), Some(Tone::Dim)),
        ]);
    }
    let mut out = table(style, &rows);
    let refused_for_want_of_a_dialog = records.iter().any(|record| {
        record.event.action == AuditAction::Sign
            && record.event.outcome == AuditOutcome::Refused
            && record.event.reason.as_deref() == Some("no-prompter")
    });
    if refused_for_want_of_a_dialog {
        out.push_str(&style.paint(
            Tone::Dim,
            tr!(
                "\nno-prompter: no dialog could open. A key file: `chaveiro ssh unlock <key>` asks \
                 for the passphrase in a terminal; a key with gate = \"none\" then signs \
                 unattended. A key of the vault: `chaveiro vault unlock` asks for the master \
                 password in a terminal; a key whose item says `chaveiro.gate` = `none` then \
                 signs unattended.\n"
            ),
        ));
    }
    out
}

/// `chaveiro log --json`: the records as JSON Lines, the format of the log file.
#[must_use]
pub fn audit_json_lines(records: &[AuditRecord]) -> String {
    records
        .iter()
        .filter_map(|record| serde_json::to_string(record).ok())
        .map(|line| line + "\n")
        .collect()
}

/// How much of a hash the report shows: enough to find it in the system log, which has it
/// whole, without a line of 64 digits.
const SHOWN_HASH_DIGITS: usize = 16;

fn shown_hash(hash: &str) -> String {
    // Whoever edited the log wrote what stands where the hash should.
    let hash = without_disguises(hash);
    match hash.get(..SHOWN_HASH_DIGITS) {
        Some(start) if hash.len() > SHOWN_HASH_DIGITS => format!("{start}..."),
        _ => hash,
    }
}

/// What `chaveiro log` says when the hash chain of the audit log breaks: one paragraph per
/// place, naming the file and the line and the hash each side expected. Empty when the chain
/// holds.
#[must_use]
pub fn audit_chain_report(style: Style, breaks: &[AuditChainBreak]) -> String {
    if breaks.is_empty() {
        return String::new();
    }
    // Only this sentence is worded for the reader's language. The line under it for each
    // break has the form of a diagnostic, `expected … | received: …`, which stays English
    // whatever the language (see docs/configuration.md#language), with the file, the line
    // and the hashes a bug report needs.
    let headline = trn!(
        "The audit log was changed after it was written: its hash chain breaks in {count} place.",
        "The audit log was changed after it was written: its hash chain breaks in {count} places.",
        breaks.len() as u64,
        count = breaks.len()
    );
    let mut out = style.paint(Tone::Bad, &format!("{headline}\n"));
    for found in breaks {
        let at = match found.line {
            Some(line) => format!("{} line {line}", found.file),
            None => format!("{} end", found.file),
        };
        let expected = shown_hash(&found.expected);
        let seen = found.found.as_deref().map_or_else(|| "none".to_owned(), shown_hash);
        let what = match found.problem {
            AuditChainProblem::Mismatch => format!(
                "expected the hash of the line before it to be {expected} | received: {seen} \
                 (the line before it was edited, or lines between them were removed)"
            ),
            AuditChainProblem::Missing => format!(
                "expected the hash of the line before it to be {expected} | received: no hash \
                 (cut out: the lines before it carry one)"
            ),
            AuditChainProblem::Tail => format!(
                "expected the newest line to hash to {expected}, the one the agent wrote last | \
                 received: {seen} (lines were cut off the end of the log, or it was replaced)"
            ),
            AuditChainProblem::Unknown => format!(
                "expected {expected} | received: {seen} (a newer agent reports a problem this \
                 chaveiro does not know)"
            ),
        };
        out.push_str(&format!("  {at}: {what}\n"));
    }
    out
}

#[cfg(test)]
mod tests;
