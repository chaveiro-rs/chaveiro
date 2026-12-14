// SPDX-License-Identifier: GPL-3.0-or-later

//! The Activity view: the agent's audit records, newest first, as the window lists,
//! filters and details them.
//!
//! The records arrive once per fetch from `audit-tail`, oldest first, and are kept here
//! newest first. The filter and the search run over what is loaded, in the window, so
//! typing never waits on the agent. Each record gets a lowercase haystack when it arrives,
//! the way [`crate::catalog::Catalog`] does for items.
//!
//! Records hold names, fingerprints and hosts, never a secret, so nothing here needs the
//! care the vault's fields do.

use std::sync::Arc;
use std::time::UNIX_EPOCH;

use chaveiro_i18n::tr;
use chaveiro_platform::local_time::{SystemUtcOffsets, UtcOffsets};
use chaveiro_proto::{AuditAction, AuditOutcome, AuditRecord, Response, parse_rfc3339_utc};

use crate::daemon::DaemonError;
use crate::view::{
    ActivityDetailView, ActivityFact, ActivityKind, ActivityRowView, ActivityScreen, ActivityView,
    Tone,
};
use crate::words;

/// How many of the newest records the window keeps.
pub const LOADED_RECORDS: usize = 500;

/// The `limit` of the request: one more than is kept, so that the window can tell whether
/// the log holds older records than the ones it shows.
pub const REQUESTED_RECORDS: u32 = 501;

/// Which records the list shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivityFilter {
    /// Every record.
    #[default]
    All,
    /// What did not go through: refused by policy, denied by the user or by a timeout, or
    /// failed after it was approved.
    Refused,
}

impl ActivityFilter {
    fn admits(self, outcome: AuditOutcome) -> bool {
        match self {
            Self::All => true,
            Self::Refused => outcome != AuditOutcome::Allowed,
        }
    }
}

/// One record and what the window reads of it.
#[derive(Debug, Clone)]
struct Entry {
    record: AuditRecord,
    /// The record's time as seconds since 1970; `None` for a time of another shape.
    unix_seconds: Option<u64>,
    /// Tells this record from its neighbours across fetches, so that the selection stays
    /// on it while newer records arrive above.
    identity: String,
    /// What a search reads, lowercase, one thing per line.
    haystack: String,
}

impl Entry {
    fn new(record: AuditRecord) -> Self {
        let unix_seconds = parse_rfc3339_utc(&record.time)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_secs());
        let event = &record.event;
        let mut haystack = String::new();
        let mut note = |text: &str| {
            haystack.push_str(&text.to_lowercase());
            haystack.push('\n');
        };
        note(event.action.as_str());
        note(event.outcome.as_str());
        note(outcome_word(event.outcome));
        // What a person reads in the row is searchable too: "forwarded", "dialog".
        note(&words::activity_title(event));
        note(&words::how_words(event));
        if let Some(origin) = &event.origin {
            note(&words::origin_words(origin));
        }
        // The names the log writes, so that what `chaveiro log` prints finds its row too.
        for text in [
            &event.subject,
            &event.subject_id,
            &event.purpose,
            &event.host,
            &event.origin,
            &event.reason,
            &event.approval,
        ]
        .into_iter()
        .flatten()
        {
            note(text);
        }
        if let Some(process) = &event.process {
            note(&process.name);
            process.ancestors.iter().for_each(|name| note(name));
        }
        let identity = format!(
            "{}|{}|{}|{}",
            record.time,
            event.process.as_ref().map_or(0, |process| process.pid),
            event.action.as_str(),
            event.subject_id.as_deref().or(event.subject.as_deref()).unwrap_or_default()
        );
        Self { record, unix_seconds, identity, haystack }
    }
}

/// How an outcome reads: quiet when it went through, amber when somebody or something
/// stopped it short of a policy decision, red when policy refused it.
const fn outcome_tone(outcome: AuditOutcome) -> Tone {
    match outcome {
        AuditOutcome::Allowed => Tone::Neutral,
        AuditOutcome::Refused => Tone::Danger,
        AuditOutcome::Denied | AuditOutcome::Failed | AuditOutcome::Unknown => Tone::Caution,
    }
}

const fn kind_of(action: AuditAction) -> ActivityKind {
    match action {
        AuditAction::Sign => ActivityKind::Sign,
        // A vault item read or written.
        AuditAction::Reveal | AuditAction::Write => ActivityKind::Reveal,
        AuditAction::Unlock | AuditAction::Lock | AuditAction::Policy => ActivityKind::Lock,
        AuditAction::Login | AuditAction::Logout | AuditAction::Sync => ActivityKind::Account,
        AuditAction::Mutate | AuditAction::Helper | AuditAction::Unknown => ActivityKind::Caution,
    }
}

/// The state of the Activity view. See the [module documentation](self).
#[derive(Debug, Default)]
pub struct ActivityLog {
    /// Newest first.
    entries: Vec<Entry>,
    /// The agent holds records older than these.
    older_exist: bool,
    /// An answer has arrived since the window last lost the agent.
    loaded: bool,
    /// A fetch is on its way.
    fetching: bool,
    /// The records are as of a fetch that began after the last thing that said the log
    /// grew. Starts false: nothing was read yet.
    fresh: bool,
    /// Why the last fetch gave no records.
    problem: Option<String>,
    filter: ActivityFilter,
    query: String,
    /// Indices of `entries` that pass the filter and the search.
    visible: Vec<usize>,
    /// The identity of the selected record.
    selected: Option<String>,
    detail_open: bool,
    /// Bumped each time `entries` is replaced, so that the window rebuilds its rows.
    generation: u64,
    /// Where local times come from.
    utc_offsets: OffsetSource,
}

/// The source of local time offsets the log shows times with: the system's by default.
struct OffsetSource(Arc<dyn UtcOffsets>);

impl Default for OffsetSource {
    fn default() -> Self {
        Self(Arc::new(SystemUtcOffsets))
    }
}

impl std::fmt::Debug for OffsetSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OffsetSource")
    }
}

impl ActivityLog {
    /// A log that shows local times with the offsets of `utc_offsets` instead of the
    /// system's.
    #[must_use]
    pub fn with_utc_offsets(utc_offsets: Arc<dyn UtcOffsets>) -> Self {
        Self { utc_offsets: OffsetSource(utc_offsets), ..Self::default() }
    }

    /// Whether a fetch is due: the log may have grown since it was read, and none is on its
    /// way. A fetch that is on its way and began before the growth does not count; the
    /// answer to it leaves the log stale, and this says yes again.
    #[must_use]
    pub const fn wants_fetch(&self) -> bool {
        !self.fetching && !self.fresh
    }

    /// Notes that a fetch begins now: whatever the log holds up to this moment is in the
    /// answer.
    pub const fn begin_fetch(&mut self) {
        self.fetching = true;
        self.fresh = true;
    }

    /// Notes that the log may have grown since it was read, without fetching.
    pub const fn mark_stale(&mut self) {
        self.fresh = false;
    }

    /// Whether the last fetch failed, so that opening the view tries again.
    #[must_use]
    pub const fn failed(&self) -> bool {
        self.problem.is_some()
    }

    /// The agent is out of reach: nothing of its log stays on screen.
    pub fn forget(&mut self) {
        // The generation only goes up: the window compares it to the one it built rows from.
        *self = Self {
            filter: self.filter,
            query: std::mem::take(&mut self.query),
            generation: self.generation + 1,
            ..Self::default()
        };
    }

    /// Takes in the answer to a fetch.
    pub fn finished(&mut self, outcome: Result<Response, DaemonError>) {
        self.fetching = false;
        match outcome {
            Ok(Response::AuditTail { mut records }) => {
                // The agent answers oldest first, with one record more than is kept when
                // it holds more.
                self.older_exist = records.len() > LOADED_RECORDS;
                let excess = records.len().saturating_sub(LOADED_RECORDS);
                records.drain(..excess);
                self.entries = records.into_iter().rev().map(Entry::new).collect();
                self.loaded = true;
                self.problem = None;
                self.generation += 1;
                self.refilter();
                // `fresh` stays as `begin_fetch` left it: false again if the log grew
                // while this answer was on its way.
            }
            Ok(_) => self.failed_with(tr!("The agent answered with something else.").to_owned()),
            Err(error) => {
                self.failed_with(words::refusal_words(tr!("read the activity log"), &error));
            }
        }
    }

    /// A fetch gave no records. What was listed before goes, so that the screen does not
    /// show records the agent just failed to confirm, and no fetch follows by itself: it
    /// would fail the same way, so only opening the view or "Try again" asks again.
    fn failed_with(&mut self, problem: String) {
        self.entries.clear();
        self.visible.clear();
        self.selected = None;
        self.detail_open = false;
        self.older_exist = false;
        self.loaded = false;
        self.problem = Some(problem);
        self.fresh = true;
        self.generation += 1;
    }

    /// Shows only the records that pass `filter`.
    pub fn set_filter(&mut self, filter: ActivityFilter) {
        if self.filter != filter {
            self.filter = filter;
            self.refilter();
        }
    }

    /// The filter in effect.
    #[must_use]
    pub const fn filter(&self) -> ActivityFilter {
        self.filter
    }

    /// The search text changed.
    pub fn set_query(&mut self, query: &str) {
        if self.query != query {
            query.clone_into(&mut self.query);
            self.refilter();
        }
    }

    /// The search text in effect.
    #[must_use]
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Recomputes the visible records. The selection stays on its record when that is
    /// still listed, and goes, with the detail, when it is not.
    fn refilter(&mut self) {
        let query = self.query.trim().to_lowercase();
        let words: Vec<&str> = query.split_whitespace().collect();
        self.visible = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                self.filter.admits(entry.record.event.outcome)
                    && words.iter().all(|word| entry.haystack.contains(word))
            })
            .map(|(index, _)| index)
            .collect();
        if self.selected_position().is_none() {
            self.selected = None;
            self.detail_open = false;
        }
    }

    /// The indices of `entries` the list shows, newest first.
    #[must_use]
    pub fn visible(&self) -> &[usize] {
        &self.visible
    }

    /// Bumped each time the records are replaced.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The position of the selected record in the visible list.
    #[must_use]
    pub fn selected_position(&self) -> Option<usize> {
        let identity = self.selected.as_deref()?;
        self.visible.iter().position(|index| {
            self.entries.get(*index).is_some_and(|entry| entry.identity == identity)
        })
    }

    /// Selects the record at `position` of the visible list.
    pub fn select_visible(&mut self, position: usize) {
        let identity = self
            .visible
            .get(position)
            .and_then(|index| self.entries.get(*index))
            .map(|entry| entry.identity.clone());
        if identity.is_some() {
            self.selected = identity;
        }
    }

    /// Moves the selection `delta` rows up (negative) or down, stopping at the ends. With
    /// nothing selected, the first move selects the first row going down, the last going up.
    pub fn move_selection(&mut self, delta: i32) {
        let Some(last) = self.visible.len().checked_sub(1) else { return };
        let target = match self.selected_position() {
            Some(current) if delta < 0 => current.saturating_sub(delta.unsigned_abs() as usize),
            Some(current) => current.saturating_add(delta.unsigned_abs() as usize).min(last),
            None if delta < 0 => last,
            None => 0,
        };
        self.select_visible(target);
    }

    /// Opens the detail of the selected record, selecting the first when none is.
    pub fn open_detail(&mut self) {
        if self.selected_position().is_none() {
            self.select_visible(0);
        }
        self.detail_open = self.selected_position().is_some();
    }

    /// Closes the detail. True when it was open.
    pub fn close_detail(&mut self) -> bool {
        std::mem::take(&mut self.detail_open)
    }

    /// Whether the detail is open.
    #[must_use]
    pub const fn detail_is_open(&self) -> bool {
        self.detail_open
    }

    /// How many records are loaded.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether none are loaded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every loaded record as a row, newest first, with times relative to `now_unix`.
    #[must_use]
    pub fn rows(&self, now_unix: u64) -> Vec<ActivityRowView> {
        let offsets = self.utc_offsets.0.as_ref();
        self.entries.iter().map(|entry| row_of(entry, now_unix, offsets)).collect()
    }

    /// What the view shows at `now_unix`, seconds since 1970.
    #[must_use]
    pub fn view(&self, now_unix: u64) -> ActivityView {
        let refused =
            self.entries.iter().filter(|entry| entry.record.event.outcome != AuditOutcome::Allowed);
        let refused_count = refused.count();
        let screen = if !self.loaded && self.problem.is_none() {
            ActivityScreen::Loading
        } else if self.entries.is_empty() {
            if self.problem.is_some() { ActivityScreen::Failed } else { ActivityScreen::Empty }
        } else {
            ActivityScreen::List
        };
        let detail = self
            .selected_position()
            .filter(|_| self.detail_open)
            .and_then(|position| self.visible.get(position))
            .and_then(|index| self.entries.get(*index))
            .map(|entry| detail_of(entry, now_unix, self.utc_offsets.0.as_ref()));
        ActivityView {
            screen,
            problem: self.problem.clone().unwrap_or_default(),
            filter: self.filter,
            total: self.entries.len(),
            refused: refused_count,
            visible: self.visible.len(),
            older_exist: self.older_exist,
            selected_position: self.selected_position(),
            detail,
            empty_text: self.empty_text(),
        }
    }

    /// The line shown where the list has nothing to list.
    fn empty_text(&self) -> String {
        if self.entries.is_empty() {
            return tr!(
                "Nothing has used your keys or vault since the agent started keeping this log."
            )
            .to_owned();
        }
        if !self.visible.is_empty() {
            return String::new();
        }
        match (self.filter, self.query.trim()) {
            (ActivityFilter::Refused, "") => {
                tr!("Nothing was refused in what is loaded.").to_owned()
            }
            (ActivityFilter::Refused, query) => {
                tr!(
                    "No refused record matches “{query}”. Search looks at keys, items, programs and hosts.",
                    query = query
                )
            }
            (ActivityFilter::All, query) => {
                tr!(
                    "No record matches “{query}”. Search looks at keys, items, programs and hosts.",
                    query = query
                )
            }
        }
    }
}

fn row_of(entry: &Entry, now_unix: u64, offsets: &dyn UtcOffsets) -> ActivityRowView {
    let event = &entry.record.event;
    let program =
        event.process.as_ref().map(|process| format!("{} ({})", process.name, process.pid));
    let purpose = match event.action {
        // A reveal names its field in the title, and the rest have no purpose.
        AuditAction::Sign => words::purpose_words(event.purpose.as_deref(), event.host.as_deref()),
        // What a policy edit changed: `gate confirm → none`. Quick unlock says it in the
        // title.
        AuditAction::Policy if words::quick_unlock_turned(event).is_none() => event.purpose.clone(),
        _ => None,
    };
    let origin = event.origin.as_deref().map(words::origin_words);
    let context: Vec<String> = [purpose, program, origin].into_iter().flatten().collect();
    ActivityRowView {
        tone: outcome_tone(event.outcome),
        kind: kind_of(event.action),
        title: words::activity_title(event),
        outcome: outcome_label(event.outcome),
        how: words::how_words(event),
        context: context.join(" · "),
        when: entry.unix_seconds.map_or_else(
            || entry.record.time.clone(),
            |then| {
                // The offset is asked only for the old records that show a date.
                words::ago_words(now_unix.saturating_sub(then))
                    .unwrap_or_else(|| words::date_words(then, offsets.utc_offset_at(then)))
            },
        ),
    }
}

/// The outcome in a word for the row's pill; nothing for what simply went through.
fn outcome_label(outcome: AuditOutcome) -> String {
    match outcome {
        AuditOutcome::Allowed => String::new(),
        other => outcome_word(other).to_owned(),
    }
}

/// The outcome as a capitalized word, in the language in use. The log itself keeps the
/// English `as_str` form.
fn outcome_word(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Allowed => tr!("outcome" => "Allowed"),
        AuditOutcome::Refused => tr!("outcome" => "Refused"),
        AuditOutcome::Denied => tr!("outcome" => "Denied"),
        AuditOutcome::Failed => tr!("outcome" => "Failed"),
        AuditOutcome::Unknown => tr!("outcome" => "Unknown"),
    }
}

fn detail_of(entry: &Entry, now_unix: u64, offsets: &dyn UtcOffsets) -> ActivityDetailView {
    let event = &entry.record.event;
    let mut facts = Vec::new();
    let mut fact = |label: &'static str, value: String, note: String, mono: bool| {
        if !value.is_empty() {
            facts.push(ActivityFact { label: label.to_owned(), value, note, mono });
        }
    };
    // Local time with its offset first, the one the user's clock showed; under it the UTC
    // time `chaveiro log --json` and the log file hold, and how long ago.
    let (when, exact) = match entry.unix_seconds {
        Some(then) => match offsets.utc_offset_at(then) {
            Some(offset) => {
                let utc = words::absolute_words(then, None);
                let note = match words::ago_words(now_unix.saturating_sub(then)) {
                    Some(ago) => format!("{utc} · {ago}"),
                    None => utc,
                };
                (words::absolute_words(then, Some(offset)), note)
            }
            None => (
                words::absolute_words(then, None),
                words::ago_words(now_unix.saturating_sub(then)).unwrap_or_default(),
            ),
        },
        None => (entry.record.time.clone(), String::new()),
    };
    fact(tr!("activity detail" => "When"), when, exact, false);
    fact(
        tr!("activity detail" => "Result"),
        outcome_word(event.outcome).to_owned(),
        String::new(),
        false,
    );
    // An allowed use says how it was approved; anything else says why not.
    if event.outcome == AuditOutcome::Allowed {
        let approval = event.approval.as_deref();
        fact(
            tr!("activity detail" => "Approval"),
            approval.map(words::approval_words).unwrap_or_default(),
            approval
                .filter(|raw| words::approval_words(raw) != *raw)
                .unwrap_or_default()
                .to_owned(),
            false,
        );
    }
    let reason = event.reason.as_deref();
    fact(
        if event.outcome == AuditOutcome::Allowed {
            tr!("activity detail" => "Because")
        } else {
            tr!("activity detail" => "Reason")
        },
        reason.map(words::reason_words).unwrap_or_default(),
        reason.filter(|raw| words::reason_words(raw) != *raw).unwrap_or_default().to_owned(),
        false,
    );
    let quick_unlock = words::quick_unlock_turned(event).is_some();
    let subject_label = match event.action {
        AuditAction::Policy if quick_unlock => tr!("activity detail" => "Account"),
        AuditAction::Sign | AuditAction::Policy => tr!("activity detail" => "Key"),
        AuditAction::Reveal => tr!("activity detail" => "Item"),
        _ => tr!("activity detail" => "Subject"),
    };
    fact(subject_label, event.subject.clone().unwrap_or_default(), String::new(), false);
    let id_label = if event.action == AuditAction::Reveal {
        tr!("activity detail" => "Item id")
    } else {
        tr!("activity detail" => "Fingerprint")
    };
    fact(id_label, event.subject_id.clone().unwrap_or_default(), String::new(), true);
    if event.action == AuditAction::Reveal {
        let field = event.purpose.as_deref();
        fact(
            tr!("activity detail" => "Field"),
            field.map(words::field_words).unwrap_or_default(),
            field.unwrap_or_default().to_owned(),
            false,
        );
    } else if !quick_unlock {
        let label = if event.action == AuditAction::Policy {
            tr!("activity detail" => "Changes")
        } else {
            tr!("activity detail" => "For")
        };
        fact(label, event.purpose.clone().unwrap_or_default(), String::new(), false);
    }
    fact(
        tr!("activity detail" => "Host"),
        event.host.clone().unwrap_or_default(),
        String::new(),
        false,
    );
    let origin = event.origin.as_deref();
    fact(
        tr!("activity detail" => "From"),
        origin.map(words::origin_words).unwrap_or_default(),
        origin.filter(|raw| words::origin_words(raw) != *raw).unwrap_or_default().to_owned(),
        false,
    );
    if let Some(process) = &event.process {
        fact(
            tr!("activity detail" => "Program"),
            format!("{} ({})", process.name, process.pid),
            String::new(),
            false,
        );
        fact(
            tr!("activity detail" => "Path"),
            process.executable.clone().unwrap_or_default(),
            String::new(),
            true,
        );
        fact(
            tr!("activity detail" => "Started from"),
            process.ancestors.join(", "),
            String::new(),
            false,
        );
    }
    ActivityDetailView {
        title: words::activity_title(event),
        tone: outcome_tone(event.outcome),
        kind: kind_of(event.action),
        facts,
    }
}

#[cfg(test)]
mod tests;
