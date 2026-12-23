// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings page: the settings of the agent, of its window and of each vault, read from
//! the agent and changed through it.
//!
//! The window never writes the configuration. Save sends what changed to the agent, which
//! writes the file, keeping its comments, and loads it; what loosens anything (a longer
//! timer, a lock event turned off, a weaker gate) is asked first in the agent's own dialog,
//! as a loosening reload is. The page then shows what the agent read back, and after a
//! reload reads it again, so a hand edit of the file shows here too.
//!
//! Every row is plain data: a heading, a fact or a control bound to one setting. The page
//! marks the changes it expects the agent to ask about, by the agent's own rules, so the
//! words before Save match the dialog after it; the agent decides.

use std::collections::{BTreeMap, BTreeSet};

use chaveiro_core::config_loosening::setting_loosens;
use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_i18n::tr;
use chaveiro_proto::{
    ConfigSettings, DaemonStatus, ErrorCode, Response, SOURCES_UNAPPROVED_REASON, SettingEdit,
    SettingValue, VaultKind,
};

use crate::daemon::DaemonError;
use crate::explanation::worded;
use crate::view::Tone;

/// The session events a vault can lock on, as the file names them.
const VAULT_EVENTS: [&str; 3] = ["screen-lock", "suspend", "logout"];

/// The gates `cli_gate` takes, as the file names them.
const CLI_GATES: [&str; 3] = ["none", "confirm", "master"];

/// The languages `[agent] language` takes; empty follows the system.
const LANGUAGES: [&str; 3] = ["", "en", "pt-BR"];

/// The values of `[update] channel`; empty follows the installed version.
const CHANNELS: [&str; 3] = ["", "stable", "beta"];

/// The values `[update] install` takes.
const INSTALLS: [&str; 2] = ["ask", "when-locked"];

/// A setting's value as the page holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Text(String),
    Flag(bool),
    Events(BTreeSet<String>),
}

/// What the user does to a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsInput {
    /// Typed text, for a text row.
    Text(String),
    /// A toggle turned on or off.
    Flag(bool),
    /// The choice at this index of a choice row.
    Choose(usize),
}

/// What a row of the page is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingRowKind {
    /// The title of a group of rows.
    #[default]
    Heading,
    /// Words only: what the page shows and does not change.
    Fact,
    /// A text field.
    Text,
    /// A toggle.
    Toggle,
    /// A choice of a few values.
    Choice,
}

/// One row of the page, as the window shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingRowView {
    /// What the row is.
    pub kind: SettingRowKind,
    /// Its name.
    pub label: String,
    /// What to know about it, under it; empty for none.
    pub note: String,
    /// A fact's words or a text field's text.
    pub value: String,
    /// A toggle's state.
    pub on: bool,
    /// A choice row's choices, in order.
    pub choices: Vec<String>,
    /// The index of the chosen one.
    pub chosen: usize,
    /// It differs from what the agent has.
    pub changed: bool,
    /// The change loosens: the agent asks first.
    pub loosens: bool,
    /// A fact that needs a look, such as a problem the agent reports.
    pub caution: bool,
}

/// Which screen of the page is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsScreen {
    /// The settings are being read.
    #[default]
    Loading,
    /// They could not be read: see [`SettingsView::problem`].
    Problem,
    /// They are on screen.
    Ready,
}

/// The Settings page, as the window shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsView {
    /// Which screen is up.
    pub screen: SettingsScreen,
    /// Why the settings could not be read.
    pub problem: String,
    /// Every row, in order.
    pub rows: Vec<SettingRowView>,
    /// What Save would change, one line each, with whether it loosens.
    pub changes: Vec<(String, bool)>,
    /// Save has something to send and nothing is in flight.
    pub can_save: bool,
    /// Save waits for the agent, maybe for its dialog.
    pub saving: bool,
    /// The outcome of the last save.
    pub notice: (Tone, String),
    /// Bumped each time the values on screen are replaced rather than typed: a read, a
    /// save, a revert. The window then builds its text fields again, since a field the
    /// user typed in no longer follows the value it was given.
    pub generation: u64,
}

/// What a row is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Binding {
    /// Nothing: a heading or a fact.
    None,
    /// The text of a setting.
    Text(String),
    /// A flag.
    Flag(String),
    /// One of `values`, shown as `labels`.
    Choice { setting: String, values: &'static [&'static str], labels: Vec<String> },
    /// Whether the events of a setting hold `event`.
    Event { setting: String, event: &'static str },
}

impl Binding {
    fn setting(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Text(setting) | Self::Flag(setting) => Some(setting),
            Self::Choice { setting, .. } | Self::Event { setting, .. } => Some(setting),
        }
    }
}

/// A row before the draft is applied to it.
#[derive(Debug, Clone)]
struct Row {
    kind: SettingRowKind,
    label: String,
    note: String,
    /// A fact's words.
    fact: String,
    caution: bool,
    binding: Binding,
}

impl Row {
    fn heading(label: String) -> Self {
        Self::fact_row(SettingRowKind::Heading, label, String::new(), String::new())
    }

    fn fact(label: String, fact: String, note: String) -> Self {
        Self::fact_row(SettingRowKind::Fact, label, fact, note)
    }

    fn fact_row(kind: SettingRowKind, label: String, fact: String, note: String) -> Self {
        Self { kind, label, note, fact, caution: false, binding: Binding::None }
    }

    fn bound(kind: SettingRowKind, label: String, note: String, binding: Binding) -> Self {
        Self { kind, label, note, fact: String::new(), caution: false, binding }
    }
}

/// Whether the page is waiting for the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Loading,
    Saving,
}

/// The page's state. See the [module documentation](self).
#[derive(Debug)]
pub struct SettingsPage {
    loaded: Option<ConfigSettings>,
    /// The values the user changed, by setting.
    draft: BTreeMap<String, Value>,
    phase: Phase,
    /// Bumped each time the agent says its configuration changed.
    changes_heard: u64,
    /// The `changes_heard` the settings on screen are as new as; `None` before the first
    /// answer. Behind `changes_heard`, the page reads again.
    read_at: Option<u64>,
    /// The `changes_heard` when the read or the save on its way was sent: its answer is no
    /// newer than that.
    sent_at: u64,
    problem: Option<String>,
    notice: Option<(Tone, String)>,
    /// See [`SettingsView::generation`].
    generation: u64,
    /// The way this system unlocks a vault without the master password: it decides which of
    /// the quick unlock rows are offered.
    mechanism: Mechanism,
    /// Why the window could not take `window.shortcut`; `None` while it holds it or there
    /// is none.
    shortcut_problem: Option<String>,
    /// Why this system offers no auto-type; `None` where it does.
    auto_type_problem: Option<&'static str>,
}

impl Default for SettingsPage {
    fn default() -> Self {
        Self {
            mechanism: Mechanism::of_this_system(),
            shortcut_problem: None,
            auto_type_problem: None,
            loaded: None,
            draft: BTreeMap::new(),
            phase: Phase::Idle,
            changes_heard: 0,
            read_at: None,
            sent_at: 0,
            problem: None,
            notice: None,
            generation: 0,
        }
    }
}

impl SettingsPage {
    /// Whether the settings should be read now: never read, or changed since.
    #[must_use]
    pub fn needs_fetch(&self) -> bool {
        self.read_at != Some(self.changes_heard) && self.phase == Phase::Idle
    }

    /// The agent's configuration changed: the page reads it again when it is next shown.
    pub fn mark_stale(&mut self) {
        self.changes_heard += 1;
    }

    /// Why the window could not take the shortcut in effect, shown under its field.
    pub fn set_shortcut_problem(&mut self, problem: Option<String>) {
        self.shortcut_problem = problem;
    }

    /// Why this system offers no auto-type, shown under its switch.
    pub fn set_auto_type_problem(&mut self, problem: Option<&'static str>) {
        self.auto_type_problem = problem;
    }

    /// A read is on its way.
    pub fn fetching(&mut self) {
        self.phase = Phase::Loading;
        self.sent_at = self.changes_heard;
    }

    /// The answer to a read. The draft stays: a reload that changed something else does not
    /// throw away what the user typed.
    pub fn fetched(&mut self, outcome: Result<Response, DaemonError>) {
        if self.phase == Phase::Loading {
            self.phase = Phase::Idle;
        }
        match outcome {
            Ok(Response::Settings(settings)) => {
                self.read_at = Some(self.sent_at);
                self.problem = None;
                self.take(*settings);
            }
            Ok(Response::Error(error)) if error.code == ErrorCode::UnknownRequest => {
                self.read_at = Some(self.sent_at);
                self.problem = Some(
                    tr!("This agent is older than the Settings page. Restart it with the new \
                         version to change its settings here; until then, change them in its \
                         configuration file.")
                    .to_owned(),
                );
            }
            Ok(Response::Error(error)) => self.problem = Some(error.message),
            Ok(other) => {
                self.problem = Some(format!(
                    "(settings): expected the agent's settings | received: {}",
                    response_name(&other)
                ));
            }
            Err(error) => self.problem = Some(error.to_string()),
        }
    }

    /// The settings `settings` as the page's starting point: the draft keeps only what still
    /// differs from them.
    fn take(&mut self, settings: ConfigSettings) {
        let values = values_of(&settings);
        self.draft.retain(|setting, value| values.get(setting).is_some_and(|now| now != value));
        self.loaded = Some(settings);
        self.generation += 1;
    }

    /// Applies `input` to the row at `index`. Rows that are not controls ignore it.
    pub fn edit(&mut self, index: usize, input: SettingsInput) {
        let Some(row) = self.rows(None).into_iter().nth(index) else { return };
        let loaded = self.loaded.as_ref().map(values_of).unwrap_or_default();
        let value = match (&row.binding, input) {
            (Binding::Text(_), SettingsInput::Text(text)) => Value::Text(text),
            (Binding::Flag(_), SettingsInput::Flag(on)) => Value::Flag(on),
            (Binding::Choice { values, .. }, SettingsInput::Choose(chosen)) => {
                let Some(value) = values.get(chosen) else { return };
                Value::Text((*value).to_owned())
            }
            (Binding::Event { setting, event }, SettingsInput::Flag(on)) => {
                let mut events = match self.draft.get(setting).or_else(|| loaded.get(setting)) {
                    Some(Value::Events(events)) => events.clone(),
                    _ => BTreeSet::new(),
                };
                if on {
                    events.insert((*event).to_owned());
                } else {
                    events.remove(*event);
                }
                Value::Events(events)
            }
            _ => return,
        };
        let Some(setting) = row.binding.setting().map(str::to_owned) else { return };
        self.notice = None;
        if loaded.get(&setting) == Some(&value) {
            self.draft.remove(&setting);
        } else {
            self.draft.insert(setting, value);
        }
    }

    /// Drops every change the user made.
    pub fn revert(&mut self) {
        self.draft.clear();
        self.notice = None;
        self.generation += 1;
    }

    /// What Save sends, or `None` when there is nothing to send or a save is in flight. The
    /// page then waits for [`SettingsPage::saved`].
    pub fn save(&mut self) -> Option<Vec<SettingEdit>> {
        if self.phase != Phase::Idle {
            return None;
        }
        let loaded = values_of(self.loaded.as_ref()?);
        let edits: Vec<SettingEdit> = self
            .draft
            .iter()
            .filter(|(setting, value)| loaded.get(*setting) != Some(*value))
            .map(|(setting, value)| SettingEdit {
                setting: setting.clone(),
                value: wire_value(setting, value),
            })
            .collect();
        if edits.is_empty() {
            return None;
        }
        self.phase = Phase::Saving;
        self.sent_at = self.changes_heard;
        self.notice = Some((Tone::Neutral, tr!("Waiting for the agent…").to_owned()));
        Some(edits)
    }

    /// The answer to a save.
    pub fn saved(&mut self, outcome: Result<Response, DaemonError>) {
        self.phase = Phase::Idle;
        self.notice = Some(match outcome {
            Ok(Response::SettingsSet { settings, changes }) => {
                self.draft.clear();
                self.take(*settings);
                self.read_at = Some(self.sent_at);
                if changes.is_empty() {
                    (Tone::Neutral, tr!("Nothing changed.").to_owned())
                } else {
                    (Tone::Good, tr!("Saved. The agent wrote its configuration file.").to_owned())
                }
            }
            Ok(Response::Error(error)) if error.code == ErrorCode::NotApproved => {
                (Tone::Caution, tr!("Not saved: the agent's dialog was not approved.").to_owned())
            }
            Ok(Response::Error(error))
                if error.reason.as_deref() == Some(SOURCES_UNAPPROVED_REASON) =>
            {
                (
                    Tone::Caution,
                    tr!("Not saved: a vault's server or database is not one you approved, and \
                         only a click could approve it here. Unlock or log in to the vault \
                         first, or approve it with `chaveiro reload`.")
                    .to_owned(),
                )
            }
            Ok(Response::Error(error)) if error.code == ErrorCode::UnknownRequest => (
                Tone::Danger,
                tr!("This agent is older than the Settings page and cannot change its settings.")
                    .to_owned(),
            ),
            Ok(Response::Error(error)) => {
                (Tone::Danger, tr!("Not saved: {reason}", reason = error.message))
            }
            Ok(other) => (
                Tone::Danger,
                format!(
                    "(settings-set): expected the settings written | received: {}",
                    response_name(&other)
                ),
            ),
            Err(error) => (Tone::Danger, tr!("Not saved: {reason}", reason = error.to_string())),
        });
    }

    /// Whether a change is waiting to be saved.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.draft.is_empty()
    }

    /// The page as the window shows it, with the measures and problems `status` reports.
    #[must_use]
    pub fn view(&self, status: Option<&DaemonStatus>) -> SettingsView {
        let notice = self.notice.clone().unwrap_or_default();
        let Some(settings) = &self.loaded else {
            return match &self.problem {
                Some(problem) => SettingsView {
                    screen: SettingsScreen::Problem,
                    problem: problem.clone(),
                    notice,
                    ..SettingsView::default()
                },
                None => SettingsView { notice, ..SettingsView::default() },
            };
        };
        let loaded = values_of(settings);
        let default_channel =
            settings.update.as_ref().map_or("", |update| update.default_channel.as_str());
        let mut changes = Vec::new();
        let rows = self
            .rows(status)
            .into_iter()
            .map(|row| {
                let mut view = SettingRowView {
                    kind: row.kind,
                    label: row.label.clone(),
                    note: row.note,
                    value: row.fact,
                    caution: row.caution,
                    ..SettingRowView::default()
                };
                let Some(setting) = row.binding.setting() else { return view };
                let before = loaded.get(setting).cloned();
                // The value on screen: the draft's, else the agent's.
                let now = self.draft.get(setting).cloned().or_else(|| before.clone());
                match (&row.binding, &now) {
                    (Binding::Text(_), Some(Value::Text(text))) => view.value.clone_from(text),
                    (Binding::Flag(_), Some(Value::Flag(on))) => view.on = *on,
                    (Binding::Choice { values, labels, .. }, Some(Value::Text(text))) => {
                        view.choices.clone_from(labels);
                        view.chosen = values.iter().position(|value| value == text).unwrap_or(0);
                    }
                    (Binding::Event { event, .. }, Some(Value::Events(events))) => {
                        view.on = events.contains(*event);
                    }
                    _ => {}
                }
                // An event row is changed when its own event is.
                let shown = |value: &Option<Value>| match (&row.binding, value) {
                    (Binding::Event { event, .. }, Some(Value::Events(events))) => {
                        Some(Value::Flag(events.contains(*event)))
                    }
                    (_, value) => value.clone(),
                };
                let (from, to) = (shown(&before), shown(&now));
                if from != to {
                    view.changed = true;
                    view.loosens =
                        loosens(setting, &row.binding, from.as_ref(), to.as_ref(), default_channel);
                    changes.push((
                        change_line(&row.label, &row.binding, from.as_ref(), to.as_ref()),
                        view.loosens,
                    ));
                }
                view
            })
            .collect();
        SettingsView {
            screen: SettingsScreen::Ready,
            problem: String::new(),
            rows,
            can_save: self.phase == Phase::Idle && !changes.is_empty(),
            changes,
            saving: self.phase == Phase::Saving,
            notice,
            generation: self.generation,
        }
    }

    /// Every row of the page, in order. The same settings give the same rows, so an index
    /// the window sends back names the row it showed.
    fn rows(&self, status: Option<&DaemonStatus>) -> Vec<Row> {
        let Some(loaded) = &self.loaded else { return Vec::new() };
        let mut rows = general_rows(loaded);
        add_auto_type_rows(&mut rows, loaded, self.auto_type_problem);
        // Last, so that it stands right under the field.
        add_shortcut_problem(&mut rows, self.shortcut_problem.as_deref());
        let several = loaded.vaults.len() > 1;
        for vault in &loaded.vaults {
            rows.extend(vault_rows(loaded, vault, several, self.mechanism));
        }
        rows.extend(update_rows(loaded, status));
        rows.extend(security_rows(loaded, status));
        rows
    }
}

/// The name of a response, for a message about an answer that does not fit.
fn response_name(response: &Response) -> String {
    serde_json::to_value(response)
        .ok()
        .and_then(|json| json.get("response").and_then(|name| name.as_str()).map(str::to_owned))
        .unwrap_or_default()
}

/// The rows of `[agent]` and `[window]`.
fn general_rows(loaded: &ConfigSettings) -> Vec<Row> {
    let text = |label: &str, note: &str, setting: &str| {
        Row::bound(
            SettingRowKind::Text,
            label.to_owned(),
            note.to_owned(),
            Binding::Text(setting.to_owned()),
        )
    };
    let flag = |label: &str, note: &str, setting: &str| {
        Row::bound(
            SettingRowKind::Toggle,
            label.to_owned(),
            note.to_owned(),
            Binding::Flag(setting.to_owned()),
        )
    };
    let prompter =
        loaded.agent.prompter.clone().unwrap_or_else(|| tr!("The bundled dialog").to_owned());
    vec![
        Row::heading(tr!("General").to_owned()),
        Row::bound(
            SettingRowKind::Choice,
            tr!("Language").to_owned(),
            tr!("Of the dialog, the window and the command line. Applies to the next dialog or \
                 window.")
            .to_owned(),
            Binding::Choice {
                setting: "agent.language".to_owned(),
                values: &LANGUAGES,
                labels: vec![
                    tr!("The system's").to_owned(),
                    "English".to_owned(),
                    "Português (Brasil)".to_owned(),
                ],
            },
        ),
        text(
            tr!("Dialog timeout"),
            tr!("How long a dialog waits before it denies, from 5s to 1m50s."),
            "agent.prompt_timeout",
        ),
        text(
            tr!("Allow this process for"),
            tr!("How long \"allow this process\" lasts, at most 5m. Longer asks first."),
            "agent.burst",
        ),
        flag(
            tr!("Allow screen capture"),
            tr!("Lets screenshots and screen sharing show the dialog and the window. Turning it \
                 on asks first."),
            "agent.allow_screen_capture",
        ),
        flag(
            tr!("Tray icon"),
            tr!("Closing the window hides it in the tray. Applies to the next window."),
            "window.tray",
        ),
        flag(
            tr!("Start in the tray"),
            tr!("The agent starts its window hidden in the tray. Read when the agent starts."),
            "window.start_in_tray",
        ),
        text(
            tr!("Global shortcut"),
            tr!("Opens the window on its search while the window runs, the tray included. Such \
                 as Ctrl+Alt+K; empty is off."),
            "window.shortcut",
        ),
        Row::fact(
            tr!("Start at login").to_owned(),
            "chaveiro autostart enable".to_owned(),
            tr!("Not a setting of the file: run `chaveiro autostart enable` or `disable`.")
                .to_owned(),
        ),
        Row::fact(
            tr!("Approval program").to_owned(),
            prompter,
            tr!("Change it in the configuration file: a program that answers the agent's \
                 questions is approved on its own.")
            .to_owned(),
        ),
    ]
}

/// The place right under the field of the global shortcut.
fn under_shortcut_field(rows: &[Row]) -> usize {
    rows.iter()
        .position(|row| row.binding.setting() == Some("window.shortcut"))
        .map_or(rows.len(), |field| field + 1)
}

/// Why the window has no shortcut, under its field.
fn add_shortcut_problem(rows: &mut Vec<Row>, problem: Option<&str>) {
    let Some(problem) = problem else { return };
    let mut row = Row::fact(tr!("The shortcut").to_owned(), problem.to_owned(), String::new());
    row.caution = true;
    rows.insert(under_shortcut_field(rows), row);
}

/// The switch of auto-type, after the shortcut it follows from, with why this system has
/// none. No row for an agent older than the setting.
fn add_auto_type_rows(rows: &mut Vec<Row>, loaded: &ConfigSettings, problem: Option<&str>) {
    if loaded.window.auto_type.is_none() {
        return;
    }
    let at = under_shortcut_field(rows);
    let switch = Row::bound(
        SettingRowKind::Toggle,
        tr!("Type into programs").to_owned(),
        tr!("After the global shortcut, offers to type a login's user name and password into \
             the program that was in front. Any program that reads the keyboard sees what is \
             typed. Turning it on asks first.")
        .to_owned(),
        Binding::Flag("window.auto_type".to_owned()),
    );
    rows.insert(at, switch);
    if let Some(problem) = problem {
        let mut row = Row::fact(tr!("Auto-type").to_owned(), problem.to_owned(), String::new());
        row.caution = true;
        rows.insert(at + 1, row);
    }
}

/// The rows of one vault. Its table names its settings: `vault.lock_after` or
/// `vaults.work.lock_after`.
fn vault_rows(
    loaded: &ConfigSettings,
    vault: &chaveiro_proto::SettingsVault,
    several: bool,
    mechanism: Mechanism,
) -> Vec<Row> {
    let setting = |key: &str| format!("{}.{key}", vault.table);
    let text = |label: &str, note: &str, key: &str| {
        Row::bound(
            SettingRowKind::Text,
            label.to_owned(),
            note.to_owned(),
            Binding::Text(setting(key)),
        )
    };
    let heading =
        if several { tr!("Vault {name}", name = vault.name) } else { tr!("Vault").to_owned() };
    let source = match &vault.email {
        Some(email) => format!("{} ({email})", vault.source),
        None => vault.source.clone(),
    };
    let event = |label: &str, event: &'static str| {
        Row::bound(
            SettingRowKind::Toggle,
            label.to_owned(),
            String::new(),
            Binding::Event { setting: setting("relock_on"), event },
        )
    };
    let mut rows = vec![
        Row::heading(heading),
        Row::fact(
            if vault.kind == VaultKind::Keepass {
                tr!("Database").to_owned()
            } else {
                tr!("Server").to_owned()
            },
            source,
            tr!(
                "Change it in {file}; the agent opens the vault when it starts, so restart the \
                 agent after.",
                file = loaded.config_file
            ),
        ),
        text(
            tr!("Lock after"),
            tr!("Idle time before the vault locks: a duration, or never. Longer asks first."),
            "lock_after",
        ),
        event(tr!("Lock when the screen locks"), "screen-lock"),
        event(tr!("Lock on suspend"), "suspend"),
        event(tr!("Lock on logout"), "logout"),
        Row::bound(
            SettingRowKind::Choice,
            tr!("Fields read from the command line").to_owned(),
            tr!("What `chaveiro vault get` needs for a secret field. Weaker asks first.")
                .to_owned(),
            Binding::Choice {
                setting: setting("cli_gate"),
                values: &CLI_GATES,
                labels: vec![
                    tr!("Nothing").to_owned(),
                    tr!("A click").to_owned(),
                    tr!("The master password").to_owned(),
                ],
            },
        ),
        text(
            tr!("Clear the clipboard after"),
            tr!("How long a copied secret stays on the clipboard. Longer asks first."),
            "clipboard_clear",
        ),
    ];
    if vault.kind != VaultKind::Keepass {
        rows.push(text(
            tr!("Sync every"),
            tr!("How often an unlocked vault is brought from the server, at least 1m."),
            "sync_interval",
        ));
    }
    rows.push(text(
        tr!("Quick unlock lasts"),
        tr!("How long quick unlock works after the master password, from 1h to 90d. Longer \
             asks first."),
        "quick_unlock_max_age",
    ));
    rows.push(Row::bound(
        SettingRowKind::Toggle,
        tr!("Quick unlock after a restart").to_owned(),
        tr!("Off, the first unlock after the agent starts takes the master password. Turning \
             it on asks first.")
        .to_owned(),
        Binding::Flag(setting("quick_unlock_after_restart")),
    ));
    // The Mac's login password is a choice of Touch ID; no other system has it to offer.
    if mechanism == Mechanism::TouchId {
        rows.push(Row::bound(
            SettingRowKind::Toggle,
            tr!("Quick unlock with the login password").to_owned(),
            tr!(
                "Off, only the fingerprints enrolled when quick unlock was turned on open it. On, \
                 anyone who knows this Mac's login password can unlock the vault without the \
                 master password, and a new fingerprint no longer turns quick unlock off. \
                 Turning it on asks first, and changing it asks for the master password to make \
                 a new key."
            )
            .to_owned(),
            Binding::Flag(setting("quick_unlock_login_password")),
        ));
    }
    rows
}

/// The rows of the Updates group: the release the agent's daily check found, with the command
/// that says how this install gets it, then `[update]`. The window installs nothing itself:
/// the command is run in a terminal, as a fact, the way "Start at login" names its command.
/// No group at all for an agent that reports no `[update]` while no release waits.
fn update_rows(loaded: &ConfigSettings, status: Option<&DaemonStatus>) -> Vec<Row> {
    let mut rows = waiting_update_rows(status);
    if let Some(update) = &loaded.update {
        rows.extend(update_setting_rows(&update.default_channel));
    }
    if !rows.is_empty() {
        rows.insert(0, Row::heading(tr!("Updates").to_owned()));
    }
    rows
}

/// The release that waits and how to install it; nothing when none does.
fn waiting_update_rows(status: Option<&DaemonStatus>) -> Vec<Row> {
    let Some(version) = status.and_then(|status| status.update_available.as_deref()) else {
        return Vec::new();
    };
    vec![
        Row::fact(
            tr!("Update available").to_owned(),
            version.to_owned(),
            tr!("This window installs nothing.").to_owned(),
        ),
        Row::fact(
            tr!("How to install it").to_owned(),
            "chaveiro update check".to_owned(),
            tr!("Run it in a terminal: it says how this install is updated, which depends on the \
                 package it came from.")
            .to_owned(),
        ),
    ]
}

/// The controls of `[update]`. `default_channel` is the channel of the installed version.
fn update_setting_rows(default_channel: &str) -> [Row; 3] {
    let channel = |name: &str| if name == "beta" { tr!("Beta") } else { tr!("Stable") }.to_owned();
    [
        Row::bound(
            SettingRowKind::Toggle,
            tr!("Look for updates").to_owned(),
            tr!("Once a day the agent asks the release feed. Turning it on asks first.").to_owned(),
            Binding::Flag("update.check".to_owned()),
        ),
        Row::bound(
            SettingRowKind::Choice,
            tr!("Release channel").to_owned(),
            tr!("Beta offers pre-releases too, and moving to it asks first. This version's \
                 follows the installed version; a channel you choose stays after updates. Moving \
                 to stable never installs an older version.")
            .to_owned(),
            Binding::Choice {
                setting: "update.channel".to_owned(),
                values: &CHANNELS,
                labels: vec![
                    tr!("This version's ({channel})", channel = channel(default_channel)),
                    channel("stable"),
                    channel("beta"),
                ],
            },
        ),
        Row::bound(
            SettingRowKind::Choice,
            tr!("Install updates").to_owned(),
            tr!("Whether `chaveiro update apply` asks before it installs. Nothing installs on \
                 its own. Installing without the question is approved first.")
            .to_owned(),
            Binding::Choice {
                setting: "update.install".to_owned(),
                values: &INSTALLS,
                labels: vec![
                    tr!("Ask first").to_owned(),
                    tr!("Without asking, once all is locked").to_owned(),
                ],
            },
        ),
    ]
}

/// The rows of the Security group, from the status: shown, never changed here.
fn security_rows(loaded: &ConfigSettings, status: Option<&DaemonStatus>) -> Vec<Row> {
    let mut rows = vec![Row::heading(tr!("Security").to_owned())];
    let Some(status) = status else {
        rows.push(Row::fact(
            tr!("Configuration file").to_owned(),
            loaded.config_file.clone(),
            String::new(),
        ));
        return rows;
    };
    let hardening = if status.hardening.is_empty() {
        tr!("None in effect").to_owned()
    } else {
        status.hardening.join(", ")
    };
    rows.push(Row::fact(tr!("Process protections").to_owned(), hardening, String::new()));
    if let Some(sealing) = &status.sealing {
        rows.push(Row::fact(
            tr!("Sealing of unlocked secrets").to_owned(),
            sealing.clone(),
            String::new(),
        ));
    }
    if let Some(configuration) = &status.configuration {
        let mut row = Row::fact(
            tr!("Approved configuration").to_owned(),
            if configuration.verified {
                tr!("Checked against what you approved").to_owned()
            } else {
                tr!("Not checked yet").to_owned()
            },
            worded(configuration.explanation.as_ref(), &configuration.detail),
        );
        row.caution = !configuration.verified;
        rows.push(row);
    }
    for problem in &status.problems {
        let message = worded(problem.explanation.as_ref(), &problem.message);
        let mut row = Row::fact(problem.subject.clone(), message, String::new());
        row.caution = true;
        rows.push(row);
    }
    rows.push(Row::fact(
        tr!("Configuration file").to_owned(),
        loaded.config_file.clone(),
        String::new(),
    ));
    rows
}

/// Every editable setting of `settings` with its value, by the name the file gives it.
fn values_of(settings: &ConfigSettings) -> BTreeMap<String, Value> {
    let text = |value: &str| Value::Text(value.to_owned());
    let mut values = BTreeMap::from([
        ("agent.language".to_owned(), text(settings.agent.language.as_deref().unwrap_or_default())),
        ("agent.prompt_timeout".to_owned(), text(&settings.agent.prompt_timeout)),
        ("agent.burst".to_owned(), text(&settings.agent.burst)),
        ("agent.allow_screen_capture".to_owned(), Value::Flag(settings.agent.allow_screen_capture)),
        ("window.tray".to_owned(), Value::Flag(settings.window.tray)),
        ("window.start_in_tray".to_owned(), Value::Flag(settings.window.start_in_tray)),
        (
            "window.shortcut".to_owned(),
            text(settings.window.shortcut.as_deref().unwrap_or_default()),
        ),
    ]);
    if let Some(auto_type) = settings.window.auto_type {
        values.insert("window.auto_type".to_owned(), Value::Flag(auto_type));
    }
    if let Some(update) = &settings.update {
        values.extend([
            ("update.check".to_owned(), Value::Flag(update.check)),
            ("update.channel".to_owned(), text(update.channel.as_deref().unwrap_or_default())),
            ("update.install".to_owned(), text(&update.install)),
        ]);
    }
    for vault in &settings.vaults {
        let table = &vault.table;
        values.extend([
            (format!("{table}.lock_after"), text(&vault.lock_after)),
            (
                format!("{table}.relock_on"),
                Value::Events(vault.relock_on.iter().cloned().collect()),
            ),
            (format!("{table}.cli_gate"), text(&vault.cli_gate)),
            (format!("{table}.clipboard_clear"), text(&vault.clipboard_clear)),
            (format!("{table}.sync_interval"), text(&vault.sync_interval)),
            (format!("{table}.quick_unlock_max_age"), text(&vault.quick_unlock_max_age)),
            (
                format!("{table}.quick_unlock_after_restart"),
                Value::Flag(vault.quick_unlock_after_restart),
            ),
            (
                format!("{table}.quick_unlock_login_password"),
                Value::Flag(vault.quick_unlock_login_password),
            ),
        ]);
    }
    values
}

/// `value` as the agent takes it for `setting`. The system's language and this version's
/// channel are no value at all: the setting leaves the file.
fn wire_value(setting: &str, value: &Value) -> Option<SettingValue> {
    match value {
        Value::Text(text)
            if matches!(setting, "agent.language" | "update.channel" | "window.shortcut")
                && text.trim().is_empty() =>
        {
            None
        }
        Value::Text(text) => Some(SettingValue::Text(text.trim().to_owned())),
        Value::Flag(on) => Some(SettingValue::Flag(*on)),
        // In the order the file lists them in the documentation.
        Value::Events(events) => Some(SettingValue::List(
            VAULT_EVENTS
                .iter()
                .filter(|event| events.contains(**event))
                .map(|event| (*event).to_owned())
                .collect(),
        )),
    }
}

/// Whether going from `from` to `to` loosens `setting`, by the rules of a reload. No channel
/// is `default_channel`, the one the agent then follows.
fn loosens(
    setting: &str,
    binding: &Binding,
    from: Option<&Value>,
    to: Option<&Value>,
    default_channel: &str,
) -> bool {
    // As a reload writes them, and trimmed as `wire_value` sends them. An event row holds
    // whether its own event is in the list.
    let written = |value: &Value| match (binding, value) {
        (Binding::Event { event, .. }, Value::Flag(true)) => format!("[{event}]"),
        (Binding::Event { .. }, Value::Flag(false)) => "[]".to_owned(),
        (_, Value::Flag(on)) => on.to_string(),
        (_, Value::Text(text)) if setting == "update.channel" && text.is_empty() => {
            default_channel.to_owned()
        }
        (_, Value::Text(text)) => text.trim().to_owned(),
        (_, Value::Events(events)) => {
            format!("[{}]", events.iter().cloned().collect::<Vec<_>>().join(", "))
        }
    };
    match (from, to) {
        (Some(from), Some(to)) => setting_loosens(setting, &written(from), &written(to)),
        _ => false,
    }
}

/// One line of what Save changes: `Lock after: 15m → 1h`.
fn change_line(label: &str, binding: &Binding, from: Option<&Value>, to: Option<&Value>) -> String {
    let words = |value: Option<&Value>| match (binding, value) {
        (Binding::Choice { values, labels, .. }, Some(Value::Text(text))) => values
            .iter()
            .position(|value| value == text)
            .and_then(|index| labels.get(index).cloned())
            .unwrap_or_else(|| text.clone()),
        (_, Some(Value::Text(text))) => text.trim().to_owned(),
        (_, Some(Value::Flag(true))) => tr!("on").to_owned(),
        (_, Some(Value::Flag(false))) => tr!("off").to_owned(),
        _ => String::new(),
    };
    tr!("{setting}: {from} → {to}", setting = label, from = words(from), to = words(to))
}

#[cfg(test)]
mod tests;
