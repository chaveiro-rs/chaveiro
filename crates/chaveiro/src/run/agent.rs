// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent itself: what `status` adds about WSL, `reload` and `log`.

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, SystemTime};

use chaveiro_core::audit::AuditRecord;
use chaveiro_core::timestamp::parse_rfc3339_utc;
use chaveiro_i18n::tr;
use chaveiro_proto::{Client, Request, Response};

use super::{Failure, daemon_status, send};
use crate::render::{self, Style};

/// What `chaveiro reload` says before it asks: the agent opens its dialog only when the
/// edit loosens something, and the command cannot know beforehand whether it does.
#[must_use]
pub fn reload_notice() -> &'static str {
    tr!("If the edit loosens a key or a setting, approve it in the chaveiro dialog.")
}

/// Whether [`reload_notice`] is worth printing for a reload of `config_file`: the file
/// reads and parses, so the agent gets as far as asking. For a file that does not, the
/// agent refuses at once and its error is all there is to read, so the notice would only
/// point at a dialog that never opens.
#[must_use]
pub fn reload_may_ask(config_file: &Path) -> bool {
    match std::fs::read_to_string(config_file) {
        Ok(text) => text.parse::<chaveiro_core::config::Config>().is_ok(),
        // No file is an empty configuration, which can loosen settings back to defaults.
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Whether to print [`reload_notice`] before a reload, judged on the file the agent says
/// it reads: the one it was started with, which `--config` may have moved from the default.
///
/// # Errors
///
/// See [`Failure`]: the agent did not answer its status.
pub fn reload_notice_wanted<S: Read + Write>(client: &mut Client<S>) -> Result<bool, Failure> {
    Ok(reload_may_ask(Path::new(&daemon_status(client)?.config_file)))
}

/// What `chaveiro reload` prints, and whether the agent still reports problems after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reloaded {
    /// The text to print.
    pub report: String,
    /// True when the configuration loaded but some of what it names did not: the command
    /// exits with status 1, as a script that reloads after an edit expects.
    pub problems_left: bool,
}

/// Asks the agent to read its configuration again.
///
/// # Errors
///
/// See [`Failure`]: the agent refused the file, or the approval its edit needed.
pub fn reload<S: Read + Write + Sync>(
    client: &mut Client<S>,
    style: Style,
) -> Result<Reloaded, Failure> {
    match send(client, &Request::Reload, None)? {
        Response::Reloaded { keys, problems } => Ok(Reloaded {
            report: render::reloaded(style, keys, &problems),
            problems_left: !problems.is_empty(),
        }),
        _ => Err(Failure::UnexpectedAnswer { request: Request::Reload.name() }),
    }
}

/// What `chaveiro log` prints, and whether the audit file still follows its hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    /// The entries, for standard output.
    pub listing: String,
    /// What the check of the hash chain found, for standard error: where it breaks, or that
    /// the agent cannot check it. Empty when the chain holds.
    pub findings: String,
    /// True when the chain breaks: the command exits with status 1, as a script that checks
    /// the log expects.
    pub chain_broken: bool,
}

/// The note for an agent that started before the audit log was chained.
fn chain_unchecked_note() -> &'static str {
    tr!("The agent is older than the hash chain of the audit log, so \
         the log was not checked for edits. Restart it to check: `chaveiro stop`, then start \
         `chaveiro-agent` again.\n")
}

/// Reads the last `lines` entries of the audit log, and asks the agent to check the log's hash
/// chain: a line edited or removed afterwards breaks it at the next line.
///
/// # Errors
///
/// See [`Failure`]: the agent did not answer, or refused.
pub fn log<S: Read + Write + Sync>(
    client: &mut Client<S>,
    style: Style,
    lines: u32,
    json: bool,
) -> Result<Logged, Failure> {
    let request = Request::AuditTail { limit: lines };
    let Response::AuditTail { records } = send(client, &request, None)? else {
        return Err(Failure::UnexpectedAnswer { request: request.name() });
    };
    let listing = if json {
        render::audit_json_lines(&records)
    } else {
        render::audit_table(style, &records, &chaveiro_platform::local_time::SystemUtcOffsets)
    };
    match send(client, &Request::AuditVerify, None) {
        Ok(Response::AuditChain { breaks }) => Ok(Logged {
            listing,
            findings: render::audit_chain_report(style, &breaks),
            chain_broken: !breaks.is_empty(),
        }),
        Ok(_) => Err(Failure::UnexpectedAnswer { request: Request::AuditVerify.name() }),
        // The entries are good; only the check is not on offer.
        Err(Failure::OlderAgent(_)) => {
            Ok(Logged { listing, findings: chain_unchecked_note().to_owned(), chain_broken: false })
        }
        Err(failure) => Err(failure),
    }
}

/// How far back `status` looks for requests from WSL that a key refused.
const WSL_REFUSAL_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// How many of the newest audit records it reads for them.
const WSL_REFUSAL_RECORDS: u32 = 200;

/// The keys that refused a request from WSL lately and still do not allow it. Empty also
/// when the agent cannot say: the status stands without the hint.
pub(super) fn wsl_refusals<S: Read + Write>(client: &mut Client<S>) -> Vec<String> {
    let tail = Request::AuditTail { limit: WSL_REFUSAL_RECORDS };
    let Ok(Response::AuditTail { records }) = client.call(&tail) else { return Vec::new() };
    let mut keys = refused_from_wsl(&records, SystemTime::now());
    if keys.is_empty() {
        return keys;
    }
    if let Ok(Response::SshKeys { keys: served }) = client.call(&Request::SshKeys) {
        keys.retain(|name| {
            !served.iter().any(|key| {
                &key.name == name && key.policy.origins.iter().any(|origin| origin == "wsl")
            })
        });
    }
    keys
}

/// The names of the keys `records` shows refusing WSL for its origin within the window.
fn refused_from_wsl(records: &[AuditRecord], now: SystemTime) -> Vec<String> {
    let from_wsl = |origin: &str| origin == "wsl" || origin.starts_with("wsl:");
    let mut keys: Vec<String> = records
        .iter()
        .filter(|record| {
            record.event.reason.as_deref() == Some("origin-not-allowed")
                && record.event.origin.as_deref().is_some_and(from_wsl)
                && parse_rfc3339_utc(&record.time).is_some_and(|time| {
                    now.duration_since(time).is_ok_and(|age| age <= WSL_REFUSAL_WINDOW)
                })
        })
        .filter_map(|record| record.event.subject.clone())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

#[cfg(test)]
mod tests;
